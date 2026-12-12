//! HTTP/2 over cleartext through `Upgrade: h2c` (RFC 7540 §3.2): the HTTP/1.1 request that
//! asks for the upgrade becomes stream 1 of the HTTP/2 connection that follows the `101`.
//!
//! hyper's HTTP/2 server only speaks prior knowledge, so the upgraded connection is fed a
//! client preface it understands: the client's own preface, one SETTINGS frame carrying the
//! `HTTP2-Settings` header's settings followed by the client's, then a HEADERS frame opening
//! stream 1 with the original request, then the client's bytes as they come.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use base64::Engine as _;
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::debug;

use crate::forward::{HttpBody, empty_body};

/// The client connection preface (RFC 9113 §3.4).
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_HEADER: usize = 9;
const SETTINGS: u8 = 0x4;
const HEADERS: u8 = 0x1;
/// `END_STREAM | END_HEADERS`.
const END_STREAM_HEADERS: u8 = 0x5;
/// The default `SETTINGS_MAX_FRAME_SIZE`: stream 1's header block must fit one frame.
const MAX_BLOCK: usize = 16_384;
/// Longest client SETTINGS payload accepted (a client sends a handful of settings).
const MAX_SETTINGS: usize = 4096;

fn header_str<'r>(req: &'r Request<Incoming>, name: &str) -> Option<&'r str> {
    req.headers().get(name).and_then(|v| v.to_str().ok())
}

/// Whether `list` (a comma-separated header value) holds `token`, ignoring case.
fn lists(list: &str, token: &str) -> bool {
    list.split(',')
        .any(|t| t.trim().eq_ignore_ascii_case(token))
}

/// The decoded `HTTP2-Settings` of a request asking to upgrade to h2c; `None` when it does
/// not (it is then served as HTTP/1.1). Only bodiless requests upgrade.
pub(crate) fn wants_upgrade(req: &Request<Incoming>) -> Option<Vec<u8>> {
    if !header_str(req, "upgrade").is_some_and(|u| u.trim().eq_ignore_ascii_case("h2c")) {
        return None;
    }
    let connection: Vec<&str> = req
        .headers()
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if !connection.iter().any(|c| lists(c, "upgrade"))
        || !connection.iter().any(|c| lists(c, "http2-settings"))
    {
        return None;
    }
    let mut settings = req.headers().get_all("http2-settings").iter();
    let (Some(raw), None) = (settings.next(), settings.next()) else {
        return None;
    };
    if req.headers().contains_key(http::header::TRANSFER_ENCODING)
        || header_str(req, "content-length").is_some_and(|l| l.trim() != "0")
    {
        return None;
    }
    let raw = raw.to_str().ok()?.trim().trim_end_matches('=');
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .ok()?;
    (payload.len().is_multiple_of(6) && payload.len() <= MAX_SETTINGS).then_some(payload)
}

/// The HPACK block of stream 1: the request's pseudo-headers and its headers minus the
/// connection-specific ones; `None` when it does not fit one frame.
pub(crate) fn stream1_block(req: &Request<Incoming>) -> Option<Vec<u8>> {
    let fields = stream1_fields(req.method().as_str(), req.uri(), req.headers())?;
    let block = kage_http::hpack::encode(&fields);
    (block.len() <= MAX_BLOCK).then_some(block)
}

/// The header fields of stream 1 (see [`stream1_block`]); `:scheme` is the request's own
/// (`https` for an absolute `https://` target), `http` for origin-form.
fn stream1_fields(
    method: &str,
    uri: &http::Uri,
    headers: &http::HeaderMap,
) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    const DROPPED: &[&str] = &[
        "connection",
        "upgrade",
        "http2-settings",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "host",
    ];
    let authority = uri.authority().map(|a| a.as_str().to_owned()).or_else(|| {
        headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    })?;
    let path = uri.path_and_query().map_or("/", |p| p.as_str()).to_owned();
    let scheme = uri.scheme_str().unwrap_or("http").to_ascii_lowercase();
    let mut fields: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b":method".to_vec(), method.as_bytes().to_vec()),
        (b":scheme".to_vec(), scheme.into_bytes()),
        (b":authority".to_vec(), authority.into_bytes()),
        (b":path".to_vec(), path.into_bytes()),
    ];
    for (name, value) in headers {
        let name = name.as_str();
        if DROPPED.contains(&name)
            || (name == "te" && !value.as_bytes().eq_ignore_ascii_case(b"trailers"))
        {
            continue;
        }
        fields.push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
    }
    Some(fields)
}

fn frame_header(len: usize, kind: u8, flags: u8, stream: u32) -> [u8; FRAME_HEADER] {
    let l = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
    let s = stream.to_be_bytes();
    [l[1], l[2], l[3], kind, flags, s[0], s[1], s[2], s[3]]
}

/// The upgraded connection as hyper's HTTP/2 server should see it (see the module doc).
pub(crate) struct UpgradedIo<I> {
    inner: I,
    /// `HTTP2-Settings` and stream 1's block until the client's preface is in.
    pending: Option<(Vec<u8>, Vec<u8>)>,
    /// The client's bytes read so far, while its preface and first SETTINGS are incomplete.
    head: Vec<u8>,
    /// Bytes to hand out before reading on.
    out: Vec<u8>,
    pos: usize,
    /// When a client that has not sent its preface and SETTINGS is dropped.
    deadline: Pin<Box<tokio::time::Sleep>>,
}

impl<I> UpgradedIo<I> {
    pub(crate) fn new(inner: I, settings: Vec<u8>, block: Vec<u8>) -> Self {
        Self {
            inner,
            pending: Some((settings, block)),
            head: Vec::new(),
            out: Vec::new(),
            pos: 0,
            deadline: Box::pin(tokio::time::sleep(crate::upstream::HANDSHAKE_TIMEOUT)),
        }
    }

    /// Rewrites the client's preface once it is complete; `Ok(false)` while it is not.
    fn rewrite(&mut self) -> io::Result<bool> {
        let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, format!("h2c: {what}"));
        let n = self.head.len().min(PREFACE.len());
        if self.head[..n] != PREFACE[..n] {
            return Err(bad("the client did not send the HTTP/2 preface"));
        }
        let start = PREFACE.len();
        if self.head.len() < start + FRAME_HEADER {
            return Ok(false);
        }
        let h = &self.head[start..start + FRAME_HEADER];
        let len = usize::from(h[0]) << 16 | usize::from(h[1]) << 8 | usize::from(h[2]);
        if h[3] != SETTINGS || h[4] & 0x1 != 0 || h[5..9] != [0, 0, 0, 0] || len > MAX_SETTINGS {
            return Err(bad("the client's first frame is not SETTINGS"));
        }
        let end = start + FRAME_HEADER + len;
        if self.head.len() < end {
            return Ok(false);
        }
        let Some((settings, block)) = self.pending.take() else {
            return Ok(true);
        };
        let mut out = Vec::with_capacity(self.head.len() + settings.len() + block.len() + 18);
        out.extend_from_slice(PREFACE);
        out.extend_from_slice(&frame_header(settings.len() + len, SETTINGS, 0, 0));
        out.extend_from_slice(&settings);
        out.extend_from_slice(&self.head[start + FRAME_HEADER..end]);
        out.extend_from_slice(&frame_header(block.len(), HEADERS, END_STREAM_HEADERS, 1));
        out.extend_from_slice(&block);
        out.extend_from_slice(&self.head[end..]);
        self.head = Vec::new();
        self.out = out;
        self.pos = 0;
        Ok(true)
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for UpgradedIo<I> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.pos < this.out.len() {
                let n = buf.remaining().min(this.out.len() - this.pos);
                buf.put_slice(&this.out[this.pos..this.pos + n]);
                this.pos += n;
                if this.pos == this.out.len() {
                    this.out = Vec::new();
                    this.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.pending.is_none() {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.deadline.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "h2c: no HTTP/2 preface in time",
                )));
            }
            let mut chunk = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                // The client left before its preface: end of stream.
                return Poll::Ready(Ok(()));
            }
            this.head.extend_from_slice(rb.filled());
            this.rewrite()?;
        }
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for UpgradedIo<I> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// A boxed response future: lets a service hand itself to the connection it upgrades.
pub(crate) type ResponseFuture =
    Pin<Box<dyn Future<Output = Result<Response<HttpBody>, Infallible>> + Send>>;

/// Answers `101 Switching Protocols` and serves HTTP/2 with `service` on the upgraded
/// connection, starting with `req` as stream 1.
pub(crate) fn upgrade<S>(
    req: Request<Incoming>,
    settings: Vec<u8>,
    block: Vec<u8>,
    service: S,
) -> Response<HttpBody>
where
    S: hyper::service::Service<
            Request<Incoming>,
            Response = Response<HttpBody>,
            Error = Infallible,
        > + Send
        + 'static,
    S::Future: Send + 'static,
{
    tokio::spawn(async move {
        let upgraded =
            match tokio::time::timeout(crate::upstream::HANDSHAKE_TIMEOUT, hyper::upgrade::on(req))
                .await
            {
                Ok(Ok(u)) => u,
                Ok(Err(err)) => {
                    debug!("h2c upgrade failed: {err}");
                    return;
                }
                Err(_) => {
                    debug!("h2c upgrade timed out");
                    return;
                }
            };
        let io = UpgradedIo::new(TokioIo::new(upgraded), settings, block);
        if let Err(err) = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .max_concurrent_streams(100)
            .serve_connection(TokioIo::new(io), service)
            .await
        {
            debug!("h2c connection ended: {err}");
        }
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(http::header::CONNECTION, "Upgrade")
        .header(http::header::UPGRADE, "h2c")
        .body(empty_body())
        // INFALLIBLE: static status and headers.
        .expect("101 response")
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt as _;

    use super::*;

    #[tokio::test]
    async fn the_preface_gains_the_upgrade_settings_and_stream_1() {
        let mut client = PREFACE.to_vec();
        client.extend_from_slice(&frame_header(6, SETTINGS, 0, 0));
        client.extend_from_slice(&[0, 3, 0, 0, 0, 100]);
        client.extend_from_slice(b"rest");
        let mut io = UpgradedIo::new(&client[..], vec![0, 4, 0, 1, 0, 0], b"BLOCK".to_vec());
        let mut got = Vec::new();
        io.read_to_end(&mut got).await.expect("read");
        let mut want = PREFACE.to_vec();
        want.extend_from_slice(&frame_header(12, SETTINGS, 0, 0));
        want.extend_from_slice(&[0, 4, 0, 1, 0, 0, 0, 3, 0, 0, 0, 100]);
        want.extend_from_slice(&frame_header(5, HEADERS, END_STREAM_HEADERS, 1));
        want.extend_from_slice(b"BLOCK");
        want.extend_from_slice(b"rest");
        assert_eq!(got, want);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_client_times_out() {
        let (_keep, srv) = tokio::io::duplex(64);
        let mut io = UpgradedIo::new(srv, Vec::new(), Vec::new());
        let mut got = Vec::new();
        let err = io.read_to_end(&mut got).await.expect_err("timed out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn stream1_keeps_the_request_scheme() {
        let scheme = |u: &str| -> Vec<u8> {
            let mut h = http::HeaderMap::new();
            h.insert(http::header::HOST, "a.test".parse().expect("host"));
            stream1_fields("GET", &u.parse().expect("uri"), &h)
                .expect("fields")
                .into_iter()
                .find(|(k, _)| k == b":scheme")
                .expect(":scheme")
                .1
        };
        assert_eq!(scheme("https://a.test/x"), b"https");
        assert_eq!(scheme("/x"), b"http");
    }

    #[tokio::test]
    async fn a_client_without_the_preface_is_refused() {
        let mut io = UpgradedIo::new(
            &b"GET / HTTP/1.1\r\n\r\nxxxxxxxxxxxxxxxxxxxxx"[..],
            Vec::new(),
            Vec::new(),
        );
        let mut got = Vec::new();
        let err = io.read_to_end(&mut got).await.expect_err("not HTTP/2");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

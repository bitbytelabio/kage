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
    let has_te = headers.contains_key(http::header::TE);
    let te_trailers = has_te
        && headers
            .get_all(http::header::TE)
            .iter()
            .all(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"));
    let mut te_emitted = false;
    // RFC 9110 §7.6.1: fields the client's `Connection` nominates are hop-by-hop too.
    let nominated = kage_http::connection_nominated(
        headers
            .get_all(http::header::CONNECTION)
            .iter()
            .map(|v| v.as_bytes()),
    );
    for (name, value) in headers {
        let name = name.as_str();
        if DROPPED.contains(&name) {
            continue;
        }
        if name != "te" && nominated.iter().any(|n| n == name) {
            continue;
        }
        if name == "te" {
            if te_trailers && !te_emitted {
                fields.push((b"te".to_vec(), b"trailers".to_vec()));
                te_emitted = true;
            }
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
/// connection, starting with `req` as stream 1. When `stop` becomes `true` (or its sender drops),
/// the upgraded HTTP/2 connection is aborted.
pub(crate) fn upgrade<S>(
    req: Request<Incoming>,
    settings: Vec<u8>,
    block: Vec<u8>,
    service: S,
    stop: Option<tokio::sync::watch::Receiver<bool>>,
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
        if stop.as_ref().is_some_and(|rx| *rx.borrow()) {
            return;
        }
        let serve = async move {
            let upgraded = match tokio::time::timeout(
                crate::upstream::HANDSHAKE_TIMEOUT,
                hyper::upgrade::on(req),
            )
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
        };
        match stop {
            Some(mut rx) => {
                tokio::select! {
                    biased;
                    _ = rx.wait_for(|&c| c) => {}
                    () = serve => {}
                }
            }
            None => serve.await,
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

    #[test]
    fn stream1_drops_connection_nominated_headers() {
        let mut h = http::HeaderMap::new();
        h.insert(http::header::HOST, "a.test".parse().expect("host"));
        h.insert(
            http::header::CONNECTION,
            "Upgrade, HTTP2-Settings, X-Foo"
                .parse()
                .expect("connection"),
        );
        h.insert("x-foo", "1".parse().expect("x-foo"));
        h.insert("x-keep", "2".parse().expect("x-keep"));
        h.insert(http::header::TE, "trailers".parse().expect("te"));
        let fields = stream1_fields("GET", &"/x".parse().expect("uri"), &h).expect("fields");
        let has = |k: &[u8], v: &[u8]| fields.iter().any(|(fk, fv)| fk == k && fv == v);
        assert!(has(b"x-keep", b"2"), "{fields:?}");
        assert!(has(b"te", b"trailers"), "{fields:?}");
        assert!(!fields.iter().any(|(k, _)| k == b"x-foo"), "{fields:?}");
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

    #[test]
    fn stream1_normalizes_mixed_case_te_trailers_and_drops_other_te() {
        let te_values = |values: &[&str]| -> Vec<Vec<u8>> {
            let mut h = http::HeaderMap::new();
            h.insert(http::header::HOST, "a.test".parse().expect("host"));
            for v in values {
                h.append(http::header::TE, v.parse().expect("te"));
            }
            stream1_fields("GET", &"/x".parse().expect("uri"), &h)
                .expect("fields")
                .into_iter()
                .filter(|(k, _)| k == b"te")
                .map(|(_, v)| v)
                .collect()
        };
        assert_eq!(te_values(&["Trailers"]), vec![b"trailers".to_vec()]);
        assert_eq!(
            te_values(&["trailers", "TRAILERS"]),
            vec![b"trailers".to_vec()]
        );
        assert!(te_values(&["gzip"]).is_empty());
        assert!(te_values(&["trailers", "gzip"]).is_empty());
    }

    #[tokio::test]
    async fn h2c_stream1_with_mixed_case_te_trailers_and_stop_closes_connection() {
        use hyper::service::service_fn;
        use tokio::io::AsyncWriteExt as _;

        let (mut client, server) = tokio::io::duplex(1 << 16);
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let stop_rx_outer = stop_rx.clone();
        let srv_task = tokio::spawn(async move {
            let svc = service_fn(move |req: Request<Incoming>| {
                let stop_rx = stop_rx_outer.clone();
                async move {
                    if let Some(settings) = wants_upgrade(&req)
                        && let Some(block) = stream1_block(&req)
                    {
                        let inner = service_fn(|r: Request<Incoming>| async move {
                            let te = r
                                .headers()
                                .get(http::header::TE)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("x-seen-te", te)
                                    .body(crate::forward::full_body("ok"))
                                    .expect("resp"),
                            )
                        });
                        return Ok::<_, Infallible>(upgrade(
                            req,
                            settings,
                            block,
                            inner,
                            Some(stop_rx),
                        ));
                    }
                    Ok::<_, Infallible>(Response::new(empty_body()))
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), svc)
                .with_upgrades()
                .await;
        });

        client
            .write_all(
                b"GET /hello HTTP/1.1\r\n\
                  Host: a.test\r\n\
                  Connection: Upgrade, HTTP2-Settings\r\n\
                  Upgrade: h2c\r\n\
                  HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\
                  TE: Trailers\r\n\
                  \r\n",
            )
            .await
            .expect("write upgrade");
        let mut head = Vec::new();
        let mut tmp = [0u8; 512];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = client.read(&mut tmp).await.expect("read 101");
            assert!(n > 0, "unexpected EOF before 101");
            head.extend_from_slice(&tmp[..n]);
        }
        let head_str = String::from_utf8_lossy(&head);
        assert!(head_str.starts_with("HTTP/1.1 101"), "{head_str}");

        // Send HTTP/2 client preface + empty SETTINGS frame; expect stream 1 HEADERS + DATA
        // (not RST_STREAM PROTOCOL_ERROR).
        let mut preface = PREFACE.to_vec();
        preface.extend_from_slice(&frame_header(0, SETTINGS, 0, 0));
        client.write_all(&preface).await.expect("write preface");

        let mut h2_bytes = Vec::new();
        let got_stream1_data = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let n = client.read(&mut tmp).await.expect("read h2");
                assert!(n > 0, "h2 closed before stream 1 response");
                h2_bytes.extend_from_slice(&tmp[..n]);
                // Look for DATA frame (type 0x00) on stream 1 carrying "ok".
                let mut i = 0;
                while i + FRAME_HEADER <= h2_bytes.len() {
                    let flen = usize::from(h2_bytes[i]) << 16
                        | usize::from(h2_bytes[i + 1]) << 8
                        | usize::from(h2_bytes[i + 2]);
                    let ftype = h2_bytes[i + 3];
                    let sid = u32::from_be_bytes([
                        h2_bytes[i + 5],
                        h2_bytes[i + 6],
                        h2_bytes[i + 7],
                        h2_bytes[i + 8],
                    ]) & 0x7fff_ffff;
                    if i + FRAME_HEADER + flen > h2_bytes.len() {
                        break;
                    }
                    assert_ne!(ftype, 0x3, "unexpected RST_STREAM on stream {sid}");
                    let payload = &h2_bytes[i + FRAME_HEADER..i + FRAME_HEADER + flen];
                    if ftype == 0x0 && sid == 1 && payload == b"ok" {
                        return true;
                    }
                    i += FRAME_HEADER + flen;
                }
            }
        })
        .await
        .expect("stream 1 response in time");
        assert!(got_stream1_data);

        // Signaling stop must tear down the upgraded h2c connection promptly.
        let _ = stop_tx.send(true);
        let closed = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            let mut buf = [0u8; 256];
            loop {
                match client.read(&mut buf).await {
                    Ok(0) | Err(_) => return true,
                    Ok(_) => {}
                }
            }
        })
        .await
        .expect("h2c closed promptly after stop");
        assert!(closed);
        let _ = srv_task.await;
    }
}

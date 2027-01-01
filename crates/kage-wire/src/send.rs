//! One-shot exchanges: dial (scope-gated, optionally through an upstream proxy), TLS, and a
//! verbatim HTTP/1.1, single-stream HTTP/2 or HTTP/3 request.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kage_engine::BoxUpstreamIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::endpoint::Endpoint;
use crate::frame::{self, Frame};
use crate::http1::{ReadError, ResponseReader, decode_body_checked, read_response, split_message};
use crate::{Resolve, WireError};
use kage_http::hpack;

/// Our HTTP/2 receive window (stream and connection).
const H2_WINDOW: u32 = 1 << 30;
/// The RFC 9113 default window before SETTINGS / WINDOW_UPDATE.
const H2_DEFAULT_WINDOW: i64 = 65_535;
/// Largest DATA frame we send.
const H2_DATA_CHUNK: usize = 16_384;
/// Largest header block we accept.
const H2_MAX_HEADER_BLOCK: usize = 1 << 20;
const H2_STREAM: u32 = 1;
const H2_CANCEL: u32 = 0x8;

/// An HTTP/1 response as read off the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct H1Response {
    /// The bytes received, verbatim (interim heads included), capped at `max_response`.
    pub raw: Vec<u8>,
    pub status: u16,
    /// Final head fields in wire order, names as received.
    pub headers: Vec<(String, String)>,
    /// The body with transfer and content encodings removed.
    pub body: Vec<u8>,
    /// `raw` or `body` was cut at `max_response`.
    pub truncated: bool,
    /// A `Content-Encoding` was removed from `body`.
    pub decoded: bool,
}

/// A multiplexed (HTTP/2 or HTTP/3) response of a single stream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct H2Response {
    pub status: u16,
    /// Regular fields in received order (pseudo-headers removed).
    pub headers: Vec<(String, String)>,
    /// The body with the content encoding removed.
    pub body: Vec<u8>,
    /// `body` was cut at `max_response`.
    pub truncated: bool,
    /// A `Content-Encoding` was removed from `body`.
    pub decoded: bool,
}

/// Connects TCP to `addrs` in order, or to `host:port` when `addrs` is `None`, with
/// `TCP_NODELAY`.
pub async fn connect_tcp(
    addrs: Option<&[SocketAddr]>,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, WireError> {
    let tcp = match addrs {
        Some(addrs) => tokio::time::timeout(timeout, TcpStream::connect(addrs)).await,
        None => tokio::time::timeout(timeout, TcpStream::connect((host, port))).await,
    }
    .map_err(|_| WireError::Timeout)?
    .map_err(|e| WireError::Dial(e.to_string()))?;
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

/// Opens a connection to `ep`. `resolve`, when given, is always asked first (a scope gate);
/// without an upstream proxy the connection goes to the addresses it allowed. With
/// `upstream_proxy` the proxy is asked to connect to each allowed address in order (so it
/// cannot re-resolve the name), or to `host:port` when no gate was given. `tls` covers an
/// `https://` upstream proxy's certificate.
pub async fn dial(
    ep: &Endpoint,
    resolve: Option<&Resolve>,
    upstream_proxy: Option<&url::Url>,
    tls: &kage_engine::UpstreamTlsPolicy,
    timeout: Duration,
) -> Result<BoxUpstreamIo, WireError> {
    let allowed = match resolve {
        Some(resolve) => Some(gated_addrs(ep, resolve).await?),
        None => None,
    };
    if let Some(proxy) = upstream_proxy {
        let targets: Vec<String> = match &allowed {
            Some(addrs) => addrs.iter().map(SocketAddr::to_string).collect(),
            None => vec![ep.target()],
        };
        let mut last = WireError::Resolve(format!("no address allowed for {}", ep.host));
        // One deadline for every address: `timeout` bounds the whole dial.
        let deadline = tokio::time::Instant::now() + timeout;
        for target in targets {
            let dialed = tokio::time::timeout_at(
                deadline,
                kage_engine::dial_upstream(Some(proxy), &target, tls),
            )
            .await
            .map_err(|_| WireError::Timeout)
            .and_then(|r| r.map_err(|e| WireError::Dial(e.to_string())));
            match dialed {
                Ok(io) => return Ok(io),
                Err(e) => last = e,
            }
        }
        return Err(last);
    }
    let tcp = connect_tcp(allowed.as_deref(), &ep.host, ep.port, timeout).await?;
    Ok(Box::new(tcp))
}

async fn gated_addrs(ep: &Endpoint, resolve: &Resolve) -> Result<Vec<SocketAddr>, WireError> {
    let addrs = resolve(ep.host.clone(), ep.port)
        .await
        .map_err(WireError::Resolve)?;
    if addrs.is_empty() {
        return Err(WireError::Resolve(format!(
            "no address allowed for {}",
            ep.host
        )));
    }
    Ok(addrs)
}

/// The addresses a connection to `ep` may use: what `resolve` allows, else the system
/// resolver's answer.
pub async fn resolve_addrs(
    ep: &Endpoint,
    resolve: Option<&Resolve>,
) -> Result<Vec<SocketAddr>, WireError> {
    if let Some(resolve) = resolve {
        return gated_addrs(ep, resolve).await;
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((ep.host.as_str(), ep.port))
        .await
        .map_err(|e| WireError::Resolve(format!("{}: {e}", ep.host)))?
        .collect();
    if addrs.is_empty() {
        return Err(WireError::Resolve(format!("no address for {}", ep.host)));
    }
    Ok(addrs)
}

/// Opens a QUIC connection to `ep` offering ALPN `h3`. HTTP/3 only goes through an
/// `upstream_proxy` that relays UDP; any other is refused. `policy` decides verification, extra
/// CAs and the client certificate.
pub async fn dial_quic(
    ep: &Endpoint,
    resolve: Option<&Resolve>,
    upstream_proxy: Option<&url::Url>,
    policy: &kage_engine::UpstreamTlsPolicy,
    timeout: Duration,
) -> Result<kage_quic::quinn::Connection, WireError> {
    let socket =
        kage_engine::h3_socket(upstream_proxy).map_err(|e| WireError::Dial(e.to_string()))?;
    let crypto = kage_engine::quic_crypto(policy, &ep.target())
        .map_err(|e| WireError::Tls(e.to_string()))?;
    // A caller's resolver may wait on approval; the system resolver may not hang.
    let addrs = match resolve {
        Some(_) => resolve_addrs(ep, resolve).await?,
        None => tokio::time::timeout(timeout, resolve_addrs(ep, None))
            .await
            .map_err(|_| WireError::Timeout)??,
    };
    let host = ep.host.trim_matches(|c| c == '[' || c == ']');
    let mut opts = kage_quic::quic::DialOptions::new(addrs, host, crypto, timeout);
    opts.socket = socket;
    kage_quic::quic::dial(opts).await.map_err(|e| match e {
        kage_quic::quic::DialError::Timeout => WireError::Timeout,
        kage_quic::quic::DialError::Connection(c) => WireError::Tls(c.to_string()),
        other => WireError::Dial(other.to_string()),
    })
}

/// Sends one request on a QUIC connection as HTTP/3: `fields` go into one QPACK field section
/// exactly as given (literal names and values, no Huffman, no lowercasing), then `body` as one
/// DATA frame. `timeout` bounds the whole exchange.
pub async fn send_h3(
    conn: kage_quic::quinn::Connection,
    fields: &[(Vec<u8>, Vec<u8>)],
    body: &[u8],
    timeout: Duration,
    max_response: usize,
) -> Result<H2Response, WireError> {
    tokio::time::timeout(timeout, h3_exchange(conn, fields, body, max_response))
        .await
        .map_err(|_| WireError::Timeout)?
}

async fn h3_exchange(
    conn: kage_quic::quinn::Connection,
    fields: &[(Vec<u8>, Vec<u8>)],
    body: &[u8],
    max_response: usize,
) -> Result<H2Response, WireError> {
    use kage_quic::h3;

    struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);
    impl<T> Drop for AbortOnDrop<T> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    struct ResetOnDrop {
        send: kage_quic::quinn::SendStream,
        finished: bool,
    }
    impl ResetOnDrop {
        fn finish(&mut self) -> Result<(), kage_quic::quinn::ClosedStream> {
            self.send.finish()?;
            self.finished = true;
            Ok(())
        }
    }
    impl Drop for ResetOnDrop {
        fn drop(&mut self) {
            if !self.finished {
                let _ = self
                    .send
                    .reset(h3::frame::code(h3::frame::H3_REQUEST_CANCELLED));
            }
        }
    }

    let h3_err = |e: h3::H3Error| WireError::Protocol(format!("HTTP/3: {e}"));
    let (sender, driver) = h3::handshake(conn, &h3::ClientSpec::raw())
        .await
        .map_err(h3_err)?;
    let _driver = AbortOnDrop(tokio::spawn(driver));
    let stream = sender.open_raw().await.map_err(h3_err)?;
    let mut out = h3::frame::frame(
        h3::frame::HEADERS,
        &kage_quic::qpack::encode_literal(fields),
    );
    if !body.is_empty() {
        out.extend_from_slice(&h3::frame::header(h3::frame::DATA, body.len()));
        out.extend_from_slice(body);
    }
    let raw = {
        let mut send = ResetOnDrop {
            send: stream.send,
            finished: false,
        };
        let send_fut = async move {
            send.send
                .write_all(&out)
                .await
                .map_err(|e| WireError::Io(e.to_string()))?;
            send.finish().map_err(|e| WireError::Io(e.to_string()))
        };
        // Read past the cap so content decoding sees the whole body when it fits after decoding.
        let recv_fut = stream.recv.read(raw_cap(max_response));
        tokio::pin!(send_fut, recv_fut);

        tokio::select! {
            recv_res = &mut recv_fut => recv_res.map_err(h3_err)?,
            send_res = &mut send_fut => match (send_res, recv_fut.await) {
                (_, Ok(raw)) => raw,
                (Err(send_err), Err(h3::H3Error::Closed)) => return Err(send_err),
                (_, Err(recv_err)) => return Err(h3_err(recv_err)),
            },
        }
    };
    let mut head = format!("HTTP/3 {}\r\n", raw.status).into_bytes();
    for (n, v) in &raw.headers {
        head.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
    }
    head.extend_from_slice(b"\r\n");
    let (body, truncated, decoded) = finish_body(&head, raw.body, raw.truncated, max_response);
    Ok(H2Response {
        status: raw.status,
        headers: raw.headers,
        body,
        truncated,
        decoded,
    })
}

/// Runs a rustls handshake for `host` offering `alpn`; returns the stream and the negotiated
/// ALPN protocol. `verify` checks the server certificate against the platform roots;
/// `timeout` bounds the handshake.
pub async fn tls_rustls(
    io: BoxUpstreamIo,
    host: &str,
    alpn: &[&[u8]],
    verify: bool,
    timeout: Duration,
) -> Result<(BoxUpstreamIo, Option<Vec<u8>>), WireError> {
    let cfg =
        kage_engine::build_upstream_tls_config(!verify, alpn.iter().map(|p| p.to_vec()).collect())
            .map_err(|e| WireError::Tls(e.to_string()))?;
    tls_with_config(io, host, cfg, timeout).await
}

/// [`tls_rustls`] under an upstream TLS policy: its verification, extra CAs and the client
/// certificate for `target` (`host:port`).
pub async fn tls_with_policy(
    io: BoxUpstreamIo,
    host: &str,
    target: &str,
    alpn: &[&[u8]],
    policy: &kage_engine::UpstreamTlsPolicy,
    timeout: Duration,
) -> Result<(BoxUpstreamIo, Option<Vec<u8>>), WireError> {
    let cfg = policy
        .client_config(target, alpn.iter().map(|p| p.to_vec()).collect())
        .map_err(|e| WireError::Tls(e.to_string()))?;
    tls_with_config(io, host, cfg, timeout).await
}

async fn tls_with_config(
    io: BoxUpstreamIo,
    host: &str,
    cfg: tokio_rustls::rustls::ClientConfig,
    timeout: Duration,
) -> Result<(BoxUpstreamIo, Option<Vec<u8>>), WireError> {
    let name = kage_engine::server_name_for_upstream("", host)
        .map_err(|e| WireError::Tls(e.to_string()))?;
    let stream = tokio::time::timeout(timeout, TlsConnector::from(Arc::new(cfg)).connect(name, io))
        .await
        .map_err(|_| WireError::Timeout)?
        .map_err(|e| WireError::Tls(e.to_string()))?;
    let negotiated = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    Ok((Box::new(stream), negotiated))
}

/// Writes `request` verbatim and reads one response. `head_request` marks a response without
/// a body (HEAD). `timeout` bounds the whole exchange.
pub async fn send_h1(
    mut io: BoxUpstreamIo,
    request: &[u8],
    head_request: bool,
    timeout: Duration,
    max_response: usize,
) -> Result<H1Response, WireError> {
    let exchange = async move {
        io.write_all(request).await?;
        io.flush().await?;
        let mut reader = ResponseReader::new(Box::new(io), 16 * 1024);
        let mut raw = Vec::new();
        let mut truncated = false;
        let mut on_chunk = |chunk: &[u8]| {
            let room = max_response.saturating_sub(raw.len());
            if chunk.len() > room {
                truncated = true;
            }
            raw.extend_from_slice(&chunk[..chunk.len().min(room)]);
        };
        let resp = read_response(
            &mut reader,
            head_request,
            false,
            timeout,
            &mut on_chunk,
            &|_| {},
        )
        .await
        .map_err(|e| match e {
            ReadError::Timeout => WireError::Timeout,
            ReadError::Io(e) => WireError::Io(e.to_string()),
            other => WireError::Protocol(other.to_string()),
        })?;
        let head = &resp.head[crate::http1::skip_interim(&resp.head)..];
        let status = u16::try_from(crate::http1::status_code(head)).unwrap_or(0);
        let headers = split_message(head)
            .map(|(_, fields, _)| {
                fields
                    .into_iter()
                    .map(|(n, v)| {
                        (
                            String::from_utf8_lossy(n).into_owned(),
                            String::from_utf8_lossy(v).into_owned(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let decoded = resp.decoded;
        truncated |= resp.truncated;
        let mut body = resp.body;
        if body.len() > max_response {
            body.truncate(max_response);
            truncated = true;
        }
        Ok(H1Response {
            raw,
            status,
            headers,
            body,
            truncated,
            decoded,
        })
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| WireError::Timeout)?
}

/// Sends one request on a fresh HTTP/2 connection (stream 1): `fields` go into one header
/// block exactly as given (no lowercasing or validation), then `body` as DATA within the
/// peer's flow-control windows. `timeout` bounds the whole exchange.
pub async fn send_h2(
    io: BoxUpstreamIo,
    fields: &[(Vec<u8>, Vec<u8>)],
    body: &[u8],
    timeout: Duration,
    max_response: usize,
) -> Result<H2Response, WireError> {
    tokio::time::timeout(timeout, h2_exchange(io, fields, body, max_response))
        .await
        .map_err(|_| WireError::Timeout)?
}

struct H2State {
    conn_window: i64,
    stream_window: i64,
    initial_window: i64,
    max_frame: usize,
    status: Option<u16>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    truncated: bool,
    complete: bool,
    received: u64,
}

async fn h2_exchange(
    io: BoxUpstreamIo,
    fields: &[(Vec<u8>, Vec<u8>)],
    body: &[u8],
    max_response: usize,
) -> Result<H2Response, WireError> {
    let (mut rd, mut wr) = tokio::io::split(io);
    let mut hello = frame::PREFACE.to_vec();
    hello.extend(frame::settings(&[
        (frame::SETTINGS_ENABLE_PUSH, 0),
        (frame::SETTINGS_INITIAL_WINDOW_SIZE, H2_WINDOW),
    ]));
    hello.extend(frame::window_update(
        0,
        H2_WINDOW - H2_DEFAULT_WINDOW as u32,
    ));
    let block = hpack::encode(fields);
    hello.extend(frame::headers(
        H2_STREAM,
        &block,
        body.is_empty(),
        H2_DATA_CHUNK,
    ));
    wr.write_all(&hello).await?;
    wr.flush().await?;

    let mut st = H2State {
        conn_window: H2_DEFAULT_WINDOW,
        stream_window: H2_DEFAULT_WINDOW,
        initial_window: H2_DEFAULT_WINDOW,
        max_frame: H2_DATA_CHUNK,
        status: None,
        headers: Vec::new(),
        body: Vec::new(),
        truncated: false,
        complete: false,
        received: 0,
    };
    let mut decoder = loona_hpack::Decoder::new();
    decoder.set_max_allowed_table_size(4_096);
    let mut partial: Option<(bool, Vec<u8>)> = None;
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut sent = 0usize;
    loop {
        // Parse any frames already buffered first so SETTINGS/WINDOW_UPDATE take effect
        // before deciding whether the send windows allow more body bytes.
        loop {
            if frame::next_len(&buf).is_some_and(|n| n > 16_384) {
                return Err(WireError::Protocol(
                    "frame exceeds max frame size".to_owned(),
                ));
            }
            let Some(f) = frame::parse(&mut buf).map_err(|e| WireError::Protocol(e.to_string()))?
            else {
                break;
            };
            let reply = h2_frame(&mut st, f, &mut decoder, &mut partial, max_response)?;
            if !reply.is_empty() {
                wr.write_all(&reply).await?;
                wr.flush().await?;
            }
            if st.complete {
                let mut head = format!("HTTP/2 {}\r\n", st.status.unwrap_or(0)).into_bytes();
                for (n, v) in &st.headers {
                    head.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
                }
                head.extend_from_slice(b"\r\n");
                let (body, truncated, decoded) = finish_body(
                    &head,
                    std::mem::take(&mut st.body),
                    st.truncated,
                    max_response,
                );
                return Ok(H2Response {
                    status: st.status.unwrap_or(0),
                    headers: std::mem::take(&mut st.headers),
                    body,
                    truncated,
                    decoded,
                });
            }
        }

        // Body bytes the windows allow.
        let mut wrote_body = false;
        while sent < body.len() {
            let room = st.conn_window.min(st.stream_window);
            if room <= 0 {
                break;
            }
            let n = (body.len() - sent)
                .min(st.max_frame.min(H2_DATA_CHUNK))
                .min(usize::try_from(room).unwrap_or(usize::MAX));
            let end = sent + n == body.len();
            wr.write_all(&frame::data(H2_STREAM, &body[sent..sent + n], end))
                .await?;
            sent += n;
            st.conn_window -= n as i64;
            st.stream_window -= n as i64;
            wrote_body = true;
        }
        if wrote_body {
            wr.flush().await?;
        }

        let n = rd.read(&mut chunk).await?;
        if n == 0 {
            return Err(WireError::Protocol(
                "connection closed before the response ended".to_owned(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Raw (still encoded) body bytes kept: room for a compressed body whose decoded form fits
/// `max`.
fn raw_cap(max: usize) -> usize {
    max.saturating_mul(4).max(max)
}

/// The body decoded per `head`'s `Content-Encoding` and cut at `max`, whether anything was
/// cut (the raw read or the decoded output), and whether a coding was removed.
fn finish_body(head: &[u8], raw: Vec<u8>, raw_trunc: bool, max: usize) -> (Vec<u8>, bool, bool) {
    let (mut body, dec_trunc, decoded) = decode_body_checked(head, raw, max);
    let cut = body.len() > max;
    body.truncate(max);
    (body, raw_trunc || dec_trunc || cut, decoded)
}

/// Applies one received frame; returns the bytes to write back (ACKs, window updates).
fn h2_frame(
    st: &mut H2State,
    f: Frame,
    decoder: &mut loona_hpack::Decoder<'static>,
    partial: &mut Option<(bool, Vec<u8>)>,
    max_response: usize,
) -> Result<Vec<u8>, WireError> {
    if partial.is_some() && f.kind != frame::CONTINUATION {
        return Err(WireError::Protocol("expected CONTINUATION".to_owned()));
    }
    let mut reply = Vec::new();
    match f.kind {
        frame::SETTINGS if !f.has(frame::ACK) => {
            for [a, b, c, d, e, g] in f.payload.as_chunks::<6>().0 {
                let id = u16::from_be_bytes([*a, *b]);
                let v = u32::from_be_bytes([*c, *d, *e, *g]);
                match id {
                    frame::SETTINGS_INITIAL_WINDOW_SIZE => {
                        st.stream_window += i64::from(v) - st.initial_window;
                        st.initial_window = i64::from(v);
                    }
                    frame::SETTINGS_MAX_FRAME_SIZE => {
                        st.max_frame = (v as usize).clamp(16_384, (1 << 24) - 1);
                    }
                    _ => {}
                }
            }
            reply.extend(frame::settings_ack());
        }
        frame::PING if !f.has(frame::ACK) => {
            let payload: [u8; 8] = f
                .payload
                .get(..8)
                .and_then(|p| p.try_into().ok())
                .unwrap_or_default();
            reply.extend(frame::ping(payload, true));
        }
        frame::WINDOW_UPDATE => {
            let inc = f.payload.get(..4).map_or(0, |p| {
                u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff
            });
            if f.stream == 0 {
                st.conn_window += i64::from(inc);
            } else if f.stream == H2_STREAM {
                st.stream_window += i64::from(inc);
            }
        }
        frame::HEADERS if f.stream == H2_STREAM => {
            if f.payload.len() > H2_MAX_HEADER_BLOCK {
                return Err(WireError::Protocol("header block too large".to_owned()));
            }
            let end_headers = f.has(frame::END_HEADERS);
            *partial = Some((f.has(frame::END_STREAM), f.payload));
            if end_headers {
                h2_block(st, decoder, partial)?;
            }
        }
        frame::CONTINUATION => {
            let Some((_, block)) = partial.as_mut().filter(|_| f.stream == H2_STREAM) else {
                return Err(WireError::Protocol("unexpected CONTINUATION".to_owned()));
            };
            block.extend_from_slice(&f.payload);
            if block.len() > H2_MAX_HEADER_BLOCK {
                return Err(WireError::Protocol("header block too large".to_owned()));
            }
            if f.has(frame::END_HEADERS) {
                h2_block(st, decoder, partial)?;
            }
        }
        frame::DATA if f.stream == H2_STREAM => {
            let room = raw_cap(max_response).saturating_sub(st.body.len());
            if f.payload.len() > room {
                st.truncated = true;
            }
            st.body
                .extend_from_slice(&f.payload[..f.payload.len().min(room)]);
            st.received += f.wire_len as u64;
            if st.received > u64::from(H2_WINDOW / 2) {
                let inc = u32::try_from(st.received).unwrap_or(u32::MAX);
                st.received = 0;
                reply.extend(frame::window_update(0, inc));
                reply.extend(frame::window_update(H2_STREAM, inc));
            }
            if f.has(frame::END_STREAM) {
                st.complete = true;
            } else if st.truncated {
                reply.extend(frame::rst_stream(H2_STREAM, H2_CANCEL));
                st.complete = true;
            }
        }
        frame::RST_STREAM if f.stream == H2_STREAM => {
            let code = f
                .payload
                .get(..4)
                .map_or(0, |p| u32::from_be_bytes([p[0], p[1], p[2], p[3]]));
            // NO_ERROR after a complete response: the server answered before reading the
            // whole request (RFC 9113 section 8.1); the response stands.
            if !(st.complete && code == 0) {
                return Err(WireError::Protocol(format!("stream reset: {code}")));
            }
        }
        frame::GOAWAY if !st.complete => {
            let last = f.payload.get(..4).map_or(0, |p| {
                u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff
            });
            let code = f
                .payload
                .get(4..8)
                .map_or(0, |p| u32::from_be_bytes([p[0], p[1], p[2], p[3]]));
            // Graceful drain (RFC 9113 §6.8): if our stream was accepted, keep reading its reply.
            if last < H2_STREAM {
                return Err(WireError::Protocol(format!("GOAWAY: {code}")));
            }
        }
        _ => {}
    }
    Ok(reply)
}

/// Decodes a finished header block: the response head, or trailers once a status is known.
fn h2_block(
    st: &mut H2State,
    decoder: &mut loona_hpack::Decoder<'static>,
    partial: &mut Option<(bool, Vec<u8>)>,
) -> Result<(), WireError> {
    let Some((end_stream, block)) = partial.take() else {
        return Ok(());
    };
    let mut status = None;
    let mut regular = Vec::new();
    let mut decoded_bytes = 0usize;
    let mut too_large = false;
    decoder
        .decode_with_cb(&block, |n, v| {
            if too_large {
                return;
            }
            decoded_bytes = decoded_bytes
                .saturating_add(n.len())
                .saturating_add(v.len());
            if decoded_bytes > H2_MAX_HEADER_BLOCK {
                too_large = true;
                return;
            }
            if n.as_ref() == b":status" {
                status = std::str::from_utf8(&v).ok().and_then(|s| s.parse().ok());
            } else if !n.starts_with(b":") {
                regular.push((
                    String::from_utf8_lossy(&n).into_owned(),
                    String::from_utf8_lossy(&v).into_owned(),
                ));
            }
        })
        .map_err(|e| WireError::Protocol(format!("HPACK: {e:?}")))?;
    if too_large {
        return Err(WireError::Protocol("decoded headers too large".to_owned()));
    }
    match status {
        // Interim 1xx head: wait for the final one.
        Some(s) if (100..200).contains(&s) => {}
        Some(s) => {
            st.status = Some(s);
            st.headers = regular;
        }
        // Trailers.
        None if st.status.is_some() => st.headers.extend(regular),
        None => return Err(WireError::Protocol("response without :status".to_owned())),
    }
    if end_stream && st.status.is_some() {
        st.complete = true;
    }
    Ok(())
}

/// Turns a raw HTTP/1 request into HTTP/2 fields and its body: `:method`, `:scheme`,
/// `:authority` (the first `Host` value if present, else `authority`), `:path`, then every other
/// header in order, byte for byte (only the first `Host`, promoted to `:authority`, is omitted).
#[allow(clippy::type_complexity)]
pub fn h1_to_h2_fields(
    raw: &[u8],
    scheme: &str,
    authority: &str,
) -> Result<(Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>), WireError> {
    let (start, headers, body_at) = split_message(raw)
        .ok_or_else(|| WireError::Protocol("request has no blank line ending its head".into()))?;
    fn trim_leading_spaces(mut s: &[u8]) -> &[u8] {
        while let Some(rest) = s.strip_prefix(b" ") {
            s = rest;
        }
        s
    }
    let line = trim_leading_spaces(start);
    if line.is_empty() {
        return Err(WireError::Protocol("empty request line".into()));
    }
    let Some(sp) = line.iter().position(|&b| b == b' ') else {
        return Err(WireError::Protocol("request line has no target".into()));
    };
    let method = &line[..sp];
    let rest = trim_leading_spaces(&line[sp..]);
    if rest.is_empty() {
        return Err(WireError::Protocol("request line has no target".into()));
    }
    let rest_end = rest.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1);
    let rest_trimmed = &rest[..rest_end];
    let target = match rest_trimmed.iter().rposition(|&b| b == b' ') {
        Some(last_sp)
            if rest_trimmed[last_sp + 1..]
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"HTTP/")) =>
        {
            &rest_trimmed[..last_sp]
        }
        _ => rest,
    };
    // Absolute-form targets keep only their path and query. Only match a valid scheme prefix
    // (RFC 3986 §3.1) so origin-form paths with `://` in query parameters are not corrupted.
    let scheme_end = target.windows(3).position(|w| w == b"://").filter(|&i| {
        i > 0
            && target[0].is_ascii_alphabetic()
            && target[1..i]
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    });
    let mut path = match scheme_end {
        Some(i) => {
            let rest = &target[i + 3..];
            match rest.iter().position(|&b| b == b'/' || b == b'?') {
                Some(p) if rest[p] == b'/' => rest[p..].to_vec(),
                Some(p) => [&b"/"[..], &rest[p..]].concat(),
                None => Vec::new(),
            }
        }
        None => target.to_vec(),
    };
    if path.is_empty() {
        path.push(b'/');
    }
    let host = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(b"host"))
        .map(|(_, v)| v.to_vec())
        .unwrap_or_else(|| authority.as_bytes().to_vec());
    let mut fields = vec![
        (b":method".to_vec(), method.to_vec()),
        (b":scheme".to_vec(), scheme.as_bytes().to_vec()),
        (b":authority".to_vec(), host),
        (b":path".to_vec(), path),
    ];
    let mut skipped_host = false;
    for (n, v) in headers {
        if !skipped_host && n.eq_ignore_ascii_case(b"host") {
            skipped_host = true;
            continue;
        }
        fields.push((n.to_vec(), v.to_vec()));
    }
    Ok((fields, raw[body_at..].to_vec()))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    #[test]
    fn a_compressed_body_decodes_then_cuts_at_max() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&[b'a'; 3000]).unwrap();
        let raw = gz.finish().unwrap();
        let head = b"HTTP/2 200\r\ncontent-encoding: gzip\r\n\r\n";
        assert_eq!(
            finish_body(head, raw, false, 1000),
            (vec![b'a'; 1000], true, true)
        );
        assert!(raw_cap(1000) >= 4000);
    }

    #[test]
    fn a_truncated_compressed_body_decodes_its_prefix() {
        let text: Vec<u8> = (0..)
            .flat_map(|i: u32| format!("line {i} of a long text body {}\n", i * 7919).into_bytes())
            .take(256 << 10)
            .collect();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&text).unwrap();
        let mut raw = gz.finish().unwrap();
        raw.truncate(4096);
        let head = b"HTTP/2 200\r\ncontent-encoding: gzip\r\n\r\n";
        let (body, truncated) = crate::http1::decode_body_capped(head, raw, 1 << 20);
        assert!(truncated);
        assert!(!body.is_empty());
        assert!(text.starts_with(&body), "decoded bytes are a plain prefix");
    }

    #[test]
    fn zstd_bodies_decode() {
        let raw = zstd::stream::encode_all(&b"hello zstd"[..], 3).unwrap();
        let head = b"HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\n\r\n";
        assert_eq!(
            crate::http1::decode_body_capped(head, raw, 1 << 20),
            (b"hello zstd".to_vec(), false)
        );
    }

    #[tokio::test]
    async fn quic_never_goes_around_a_dead_relay() {
        let origin = kage_quic::testing::spawn_origin(|_| http::Response::default());
        let ep = Endpoint::parse(&format!("https://{origin}")).unwrap();
        let policy = kage_engine::UpstreamTlsPolicy::insecure();
        let relay = url::Url::parse("socks5h://us:token@127.0.0.1:1#udp").unwrap();
        let timeout = Duration::from_secs(5);
        let err = dial_quic(&ep, None, Some(&relay), &policy, timeout)
            .await
            .expect_err("the origin answers a direct dial");
        assert!(matches!(&err, WireError::Dial(_)), "{err}");
        assert!(!err.to_string().contains("token"), "{err}");
    }

    #[tokio::test]
    async fn a_silent_tls_server_times_out() {
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let _hold = tokio::spawn(async move {
            let (s, _) = ln.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(s);
        });
        let io: BoxUpstreamIo = Box::new(tokio::net::TcpStream::connect(addr).await.unwrap());
        let start = std::time::Instant::now();
        let res = tls_rustls(io, "localhost", &[], false, Duration::from_millis(300)).await;
        assert!(matches!(res, Err(WireError::Timeout)), "{:?}", res.err());
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn h1_to_h2_keeps_order_and_case() {
        let raw = b"POST /a?b=1 HTTP/1.1\r\nHost: h.test\r\nX-Upper: V\r\nTransfer-Encoding: chunked\r\n\r\nbody";
        let (fields, body) = h1_to_h2_fields(raw, "https", "fallback").unwrap();
        let names: Vec<&[u8]> = fields.iter().map(|(n, _)| n.as_slice()).collect();
        assert_eq!(
            names,
            [
                &b":method"[..],
                b":scheme",
                b":authority",
                b":path",
                b"X-Upper",
                b"Transfer-Encoding"
            ]
        );
        assert_eq!(fields[2].1, b"h.test");
        assert_eq!(fields[3].1, b"/a?b=1");
        assert_eq!(body, b"body");
    }

    #[test]
    fn h1_to_h2_absolute_form_and_fallback_authority() {
        let raw = b"GET http://x.test/p HTTP/1.1\r\n\r\n";
        let (fields, _) = h1_to_h2_fields(raw, "http", "x.test:8080").unwrap();
        assert_eq!(fields[2].1, b"x.test:8080");
        assert_eq!(fields[3].1, b"/p");
    }

    #[test]
    fn h1_to_h2_preserves_spaces_in_target() {
        let raw = b"GET /search?q=1 OR 1=1 HTTP/1.1\r\nHost: h.test\r\n\r\n";
        let (fields, _) = h1_to_h2_fields(raw, "https", "fallback").unwrap();
        assert_eq!(fields[0], (b":method".to_vec(), b"GET".to_vec()));
        assert_eq!(
            fields[3],
            (b":path".to_vec(), b"/search?q=1 OR 1=1".to_vec())
        );

        // Case-insensitive HTTP/ version token and leading/consecutive spaces around method.
        let raw = b"  POST   /a  b  c http/1.0\r\nHost: h.test\r\n\r\n";
        let (fields, _) = h1_to_h2_fields(raw, "https", "fallback").unwrap();
        assert_eq!(fields[0].1, b"POST");
        assert_eq!(fields[3].1, b"/a  b  c");

        // Missing HTTP version keeps the entire rest as target verbatim.
        let raw = b"GET /search?q=1 OR 1=1\r\nHost: h.test\r\n\r\n";
        let (fields, _) = h1_to_h2_fields(raw, "https", "fallback").unwrap();
        assert_eq!(fields[3].1, b"/search?q=1 OR 1=1");

        // Absolute-form target with spaces preserves spaces in path/query.
        let raw = b"GET http://x.test/search?q=1 OR 1=1 HTTP/1.1\r\n\r\n";
        let (fields, _) = h1_to_h2_fields(raw, "http", "x.test").unwrap();
        assert_eq!(fields[3].1, b"/search?q=1 OR 1=1");

        // Empty or targetless request lines still error.
        assert!(h1_to_h2_fields(b"   \r\n\r\n", "http", "h").is_err());
        assert!(h1_to_h2_fields(b"GET\r\n\r\n", "http", "h").is_err());
        assert!(h1_to_h2_fields(b"GET   \r\n\r\n", "http", "h").is_err());
    }

    #[test]
    fn h1_to_h2_preserves_duplicate_host_headers() {
        let raw = b"GET / HTTP/1.1\r\nHost: target.test\r\nX-Mid: 1\r\nHost: evil.test\r\nhost: third.test\r\n\r\n";
        let (fields, _) = h1_to_h2_fields(raw, "https", "fallback").unwrap();
        assert_eq!(
            fields,
            vec![
                (b":method".to_vec(), b"GET".to_vec()),
                (b":scheme".to_vec(), b"https".to_vec()),
                (b":authority".to_vec(), b"target.test".to_vec()),
                (b":path".to_vec(), b"/".to_vec()),
                (b"X-Mid".to_vec(), b"1".to_vec()),
                (b"Host".to_vec(), b"evil.test".to_vec()),
                (b"host".to_vec(), b"third.test".to_vec()),
            ]
        );
    }

    #[tokio::test]
    async fn send_h1_propagates_decompression_truncation() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct DuplexIo(tokio::io::DuplexStream);
        impl tokio::io::AsyncRead for DuplexIo {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        impl tokio::io::AsyncWrite for DuplexIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Pin::new(&mut self.0).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }
        impl kage_engine::UpstreamIo for DuplexIo {}

        let text: Vec<u8> = (0..)
            .flat_map(|i: u32| format!("line {i} of a long text body {}\n", i * 7919).into_bytes())
            .take(256 << 10)
            .collect();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&text).unwrap();
        let mut raw_gz = gz.finish().unwrap();
        raw_gz.truncate(4096);

        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            raw_gz.len()
        )
        .into_bytes();
        response.extend_from_slice(&raw_gz);

        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 1024];
            let _ = server.read(&mut req_buf).await.unwrap();
            server.write_all(&response).await.unwrap();
            server.shutdown().await.unwrap();
        });

        let io: BoxUpstreamIo = Box::new(DuplexIo(client));
        let resp = send_h1(
            io,
            b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
            false,
            Duration::from_secs(5),
            1 << 20,
        )
        .await
        .unwrap();
        server_task.await.unwrap();
        assert_eq!(resp.status, 200);
        assert!(resp.decoded);
        assert!(
            resp.truncated,
            "partial prefix from truncated gzip must set truncated=true"
        );
        assert!(!resp.body.is_empty());
        assert!(text.starts_with(&resp.body));
    }
}

//! WebSocket MITM handling.
//!
//! Covers both paths:
//! - `ws://` inside a plain CONNECT tunnel: reuses the CONNECT flow.
//! - `wss://` inside MITM TLS, and `ws(s)://` behind a reverse listener: spawns a new Flow for
//!   `websocket_start`.
//! - Client headers go upstream minus the WebSocket handshake headers and `Host`.
//! - Every handshake step is bounded by [`HANDSHAKE_TIMEOUT`].
//! - No message/frame size limits (`max_message_size: None, max_frame_size: None`), pings
//!   answered locally and not forwarded, close sends `Close(1000, "")`, message hooked before
//!   forwarding.

use std::sync::Arc;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use http::Uri;
use http::uri::PathAndQuery;
use kage_http::canonical_key;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};

use crate::addon::Addon;
use crate::breakpoint::{Breakpoint, Verdict, WsFrame};
use crate::connection::{ConnContext, ServerConn};
use crate::detect::{parse_http1_request_head, split_host_port, uri_addr, uri_host_port};
use crate::error::ProxyError;
use crate::flow::{Flow, FlowDoneGuard, FlowRequest, Headers, WebSocketData, WsInject};
use crate::forward::ProxyCore;
use crate::upstream::{
    BoxUpstreamIo, HANDSHAKE_TIMEOUT, UpstreamRequestInfo, server_name_for_upstream,
};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// How long a closing relay waits for the peer's remaining frames and Close reply.
const WS_CLOSE_DRAIN: std::time::Duration = std::time::Duration::from_secs(2);

/// Bounded WebSocketConfig (64 MiB message / 16 MiB frame) to prevent single-frame OOM.
pub(crate) fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(64 << 20))
        .max_frame_size(Some(16 << 20))
}

/// Computes `Sec-WebSocket-Accept` from a client `Sec-WebSocket-Key`.
pub(crate) fn ws_accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let sha1 = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    base64::engine::general_purpose::STANDARD.encode(sha1.as_ref())
}

/// Whether `h` asks for a WebSocket upgrade (RFC 6455 §4.1; `Connection` is a token list,
/// e.g. Firefox sends `keep-alive, Upgrade`). HTTP/2 has no `Upgrade`.
pub(crate) fn is_ws_upgrade(h: &http::HeaderMap, v: http::Version) -> bool {
    let has = |name: http::header::HeaderName, token: &str| {
        h.get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
    };
    v != http::Version::HTTP_2
        && has(http::header::CONNECTION, "upgrade")
        && has(http::header::UPGRADE, "websocket")
}

/// Headers the proxy's own upstream handshake sets: the client's are not forwarded.
fn is_ws_handshake_header(name: &str) -> bool {
    matches!(
        canonical_key(name).as_str(),
        "Upgrade"
            | "Connection"
            | "Sec-Websocket-Key"
            | "Sec-Websocket-Version"
            | "Sec-Websocket-Extensions"
            | "Host"
    )
}

/// Strips WebSocket handshake framing headers and `Host` before forwarding upstream, while
/// preserving `Sec-WebSocket-Protocol` so subprotocol negotiation succeeds.
pub(crate) fn clone_header_without_ws_handshake(h: &Headers) -> Headers {
    let mut out = Headers::new();
    for (k, vs) in h.iter() {
        if is_ws_handshake_header(k) {
            continue;
        }
        for v in vs {
            out.add(k, v.clone());
        }
    }
    out
}

/// Extracts negotiable/session response headers (`Sec-WebSocket-Protocol`, `Set-Cookie`) from an
/// upstream WebSocket `101 Switching Protocols` response to echo back to the client.
fn extract_101_forward_headers(
    resp: &tokio_tungstenite::tungstenite::handshake::client::Response,
) -> Vec<(http::header::HeaderName, http::header::HeaderValue)> {
    let mut out = Vec::new();
    for (name, val) in resp.headers() {
        let lower = name.as_str();
        if lower.eq_ignore_ascii_case("sec-websocket-protocol")
            || lower.eq_ignore_ascii_case("set-cookie")
        {
            out.push((name.clone(), val.clone()));
        }
    }
    out
}

/// The `ws://` URL of a plain WebSocket inside a CONNECT tunnel: the dialed CONNECT authority
/// plus the request's path and query.
fn plain_ws_url(connect_authority: &str, target: &str) -> Result<Uri, ProxyError> {
    let path = if target.contains("://") {
        target
            .parse::<Uri>()
            .ok()
            .and_then(|u| u.path_and_query().map(|p| p.as_str().to_owned()))
    } else {
        Some(target.to_owned())
    }
    .filter(|p| p.starts_with('/'))
    .unwrap_or_else(|| "/".to_owned());
    format!("ws://{connect_authority}{path}")
        .parse::<Uri>()
        .map_err(|e| ProxyError::WebSocket(format!("parse ws url: {e}")))
}

/// Handles a plain `ws://` upgrade inside a `CONNECT` tunnel, reusing the CONNECT `flow`.
pub(crate) async fn handle_plain_ws<C>(
    server_conn: BoxUpstreamIo,
    mut client_conn: C,
    mut initial_buf: Vec<u8>,
    mut flow: Flow,
    addons: Vec<Arc<dyn Addon>>,
    breakpoint: Option<Arc<dyn Breakpoint>>,
) -> Result<(), ProxyError>
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    // Read until complete HTTP/1 request head.
    let mut tmp = [0u8; 4096];
    let read_head = async {
        loop {
            if let Some(parsed) = parse_http1_request_head(&initial_buf) {
                return Ok::<_, ProxyError>(parsed);
            }
            if initial_buf.len() > 64 * 1024 {
                return Err(ProxyError::WebSocket(
                    "client WebSocket handshake header too large".to_owned(),
                ));
            }
            let n = client_conn
                .read(&mut tmp)
                .await
                .map_err(|e| ProxyError::WebSocket(format!("read client ws handshake: {e}")))?;
            if n == 0 {
                return Err(ProxyError::WebSocket(
                    "EOF reading client ws handshake".to_owned(),
                ));
            }
            initial_buf.extend_from_slice(&tmp[..n]);
        }
    };
    let head = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_head)
        .await
        .map_err(|_| ProxyError::WebSocket("client ws handshake timed out".to_owned()))??;

    let trailing = initial_buf.split_off(head.head_len);
    let host = head
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let sec_key = head
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| ProxyError::WebSocket("missing Sec-WebSocket-Key".to_owned()))?;

    let target_path = if head.target.contains("://") {
        head.target
            .parse::<Uri>()
            .ok()
            .and_then(|u| u.path_and_query().map(|pq| pq.as_str().to_owned()))
            .unwrap_or_else(|| "/".to_owned())
    } else {
        head.target.clone()
    };
    // The flow's URL is the dialed CONNECT authority plus the path, so the recorder and
    // `ws.send` see an absolute ws:// URL (the CONNECT flow's is authority-form).
    let connect_authority = uri_host_port(&flow.request.url).to_owned();
    flow.request.url = plain_ws_url(&connect_authority, &head.target)?;
    let server_url = format!("ws://{host}{target_path}");
    let mut upstream_req = server_url
        .into_client_request()
        .map_err(|e| ProxyError::WebSocket(format!("build upstream ws request: {e}")))?;
    // Forward the client's headers (cookies, auth, subprotocols) except the handshake's own.
    for (k, v) in &head.headers {
        if is_ws_handshake_header(k) {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            http::header::HeaderName::from_bytes(k.as_bytes()),
            http::header::HeaderValue::from_str(v),
        ) {
            upstream_req.headers_mut().append(name, val);
        }
    }

    let (server_ws, resp) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        tokio_tungstenite::client_async_with_config(upstream_req, server_conn, Some(ws_config())),
    )
    .await
    .map_err(|_| ProxyError::WebSocket("upstream ws handshake timed out".to_owned()))?
    .map_err(|e| ProxyError::WebSocket(format!("dial upstream ws: {e}")))?;

    // Write 101 Switching Protocols response, preserving negotiated subprotocol and cookies.
    let accept = ws_accept_key(sec_key);
    let mut reply = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
    );
    for (name, val) in extract_101_forward_headers(&resp) {
        if let Ok(v) = val.to_str() {
            reply.push_str(&format!("{}: {v}\r\n", canonical_key(name.as_str())));
        }
    }
    reply.push_str("\r\n");
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        client_conn
            .write_all(reply.as_bytes())
            .await
            .map_err(|e| ProxyError::WebSocket(format!("write client 101: {e}")))?;
        client_conn
            .flush()
            .await
            .map_err(|e| ProxyError::WebSocket(format!("flush client 101: {e}")))
    })
    .await
    .map_err(|_| ProxyError::WebSocket("write client 101 timed out".to_owned()))??;

    let client_stream = if trailing.is_empty() {
        WebSocketStream::from_raw_socket(client_conn, Role::Server, Some(ws_config())).await
    } else {
        WebSocketStream::from_partially_read(client_conn, trailing, Role::Server, Some(ws_config()))
            .await
    };

    flow.websocket = Some(Arc::new(WebSocketData::new()));
    let flow = Arc::new(flow);
    let _done_guard = FlowDoneGuard(flow.done());

    run_ws_hook_blocking(&addons, Arc::clone(&flow), WsHook::Start).await;
    forward_messages(client_stream, server_ws, flow, addons, breakpoint).await
}

/// Dials the upstream `wss://` (`tls`) or `ws://` (honoring upstream proxy and stripping
/// handshake headers) and returns the upstream WebSocket stream plus the
/// `Sec-WebSocket-Accept` value for the client 101 reply.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dial_upstream_wss(
    req: &FlowRequest,
    connect_authority: &str,
    conn_ctx: &Arc<ConnContext>,
    upstream_proxy_url: Option<&url::Url>,
    core: &ProxyCore,
    addons: &[Arc<dyn Addon>],
    tls: bool,
    retargeted: bool,
) -> Result<
    (
        WebSocketStream<BoxUpstreamIo>,
        String,
        Uri,
        Vec<(http::header::HeaderName, http::header::HeaderValue)>,
    ),
    ProxyError,
> {
    let sec_key = req.header.get("Sec-WebSocket-Key");
    if sec_key.trim().is_empty() {
        return Err(ProxyError::WebSocket(
            "missing Sec-WebSocket-Key".to_owned(),
        ));
    }
    // Prefer req.url authority (honoring addon rewrites); if the host matches CONNECT authority
    // without an explicit port while CONNECT specified a non-default port, retain CONNECT's port.
    let url_host_port = uri_host_port(&req.url);
    let mut host_str = if !url_host_port.is_empty() {
        url_host_port.to_owned()
    } else {
        req.raw.host.clone()
    };
    let (h, p) = split_host_port(&host_str);
    if p.is_none() {
        let (ch, cp) = split_host_port(connect_authority);
        if let Some(cp) = cp
            && h.eq_ignore_ascii_case(ch)
        {
            host_str = kage_scope::join_host_port(h, cp);
        }
    }
    let req_uri = req.url.path_and_query().map_or("/", PathAndQuery::as_str);
    let ws_scheme = if tls { "wss" } else { "ws" };
    let server_url_str = format!("{ws_scheme}://{host_str}{req_uri}");
    let parsed_url = server_url_str
        .parse::<Uri>()
        .map_err(|e| ProxyError::WebSocket(format!("parse wss url: {e}")))?;
    let target_addr = uri_addr(&parsed_url);

    let plain_conn = if retargeted {
        core.dial(upstream_proxy_url, &target_addr).await?
    } else {
        core.dial_for(conn_ctx, upstream_proxy_url, &target_addr)
            .await?
    };
    let server_conn = Arc::new(ServerConn::new(
        host_str.clone(),
        plain_conn.local_addr_opt(),
        plain_conn.peer_addr_opt(),
    ));
    conn_ctx.set_server_conn(server_conn);
    for addon in addons {
        addon.server_connected(conn_ctx);
    }

    let (hostname, _) = split_host_port(&host_str);
    // Client certificates follow the peer actually reached: an IP tunnel dials the tunnel's
    // address whatever the Host says, so without verification only that address may pick one.
    let cert_key = if !retargeted && conn_ctx.tunnel_dial.get().is_some() {
        crate::entry::cert_target(core, connect_authority, target_addr.clone())
    } else {
        target_addr.clone()
    };
    let conn = if tls {
        wss_upstream_tls(
            conn_ctx,
            plain_conn,
            hostname,
            upstream_proxy_url,
            &target_addr,
            &cert_key,
            core,
            retargeted,
        )
        .await?
    } else {
        plain_conn
    };

    let mut ws_req = server_url_str
        .as_str()
        .into_client_request()
        .map_err(|e| ProxyError::WebSocket(format!("build wss request: {e}")))?;
    let filtered = clone_header_without_ws_handshake(&req.header);
    for (k, vs) in filtered.iter() {
        if let Ok(name) = http::header::HeaderName::from_bytes(k.as_bytes()) {
            for v in vs {
                if let Ok(val) = http::header::HeaderValue::from_bytes(v) {
                    ws_req.headers_mut().append(name.clone(), val);
                }
            }
        }
    }

    let (server_ws, resp) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        tokio_tungstenite::client_async_with_config(ws_req, conn, Some(ws_config())),
    )
    .await
    .map_err(|_| ProxyError::WebSocket("upstream ws handshake timed out".to_owned()))?
    .map_err(|e| ProxyError::WebSocket(format!("dial wss upstream: {e}")))?;

    let accept = ws_accept_key(&sec_key);
    let extra_101 = extract_101_forward_headers(&resp);
    Ok((server_ws, accept, parsed_url, extra_101))
}

/// TLS for an upstream `wss://` dial: the client's mirrored fingerprint (ALPN `http/1.1`, as
/// browsers offer for WebSocket) when its hello is known, else rustls without ALPN. A failed
/// mirrored handshake re-dials `target_addr` once and falls back to rustls.
#[allow(clippy::too_many_arguments)]
async fn wss_upstream_tls(
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(unused_variables))]
    conn_ctx: &ConnContext,
    plain_conn: BoxUpstreamIo,
    hostname: &str,
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(unused_variables))]
    upstream_proxy_url: Option<&url::Url>,
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(unused_variables))] target_addr: &str,
    cert_key: &str,
    core: &ProxyCore,
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(unused_variables))] retargeted: bool,
) -> Result<BoxUpstreamIo, ProxyError> {
    #[cfg(feature = "browser-fingerprint")]
    let plain_conn = match conn_ctx.client_hello() {
        Some(spec) if core.mirror_ok(cert_key) => {
            let alpn = [b"http/1.1".to_vec()];
            let mirrored = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                crate::fingerprint::tls::connect(
                    plain_conn,
                    spec,
                    hostname,
                    &alpn,
                    &core.tls_policy(),
                ),
            )
            .await
            .unwrap_or_else(|_| {
                Err(ProxyError::Tls(
                    "wss upstream tls handshake: timed out".to_owned(),
                ))
            });
            match mirrored {
                Ok(tls) => return Ok(Box::new(tls)),
                Err(err) => {
                    tracing::debug!("mirrored wss upstream TLS failed, using rustls: {err}");
                    if retargeted {
                        core.dial(upstream_proxy_url, target_addr).await?
                    } else {
                        core.dial_for(conn_ctx, upstream_proxy_url, target_addr)
                            .await?
                    }
                }
            }
        }
        _ => plain_conn,
    };
    let tls_cfg = core.upstream_tls_config(cert_key, Vec::new())?;
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name = server_name_for_upstream(hostname, hostname)?;
    let tls_conn = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        connector.connect(server_name, plain_conn),
    )
    .await
    .map_err(|_| ProxyError::Tls("wss upstream tls handshake: timed out".to_owned()))?
    .map_err(|e| ProxyError::Tls(format!("wss upstream tls handshake: {e}")))?;
    Ok(Box::new(tls_conn))
}

/// Runs the post-upgrade `wss://` relay on a **new** Flow (distinct `id` from `Requestheaders`).
pub(crate) async fn run_upgraded_wss<C, S>(
    client_io: C,
    server_ws: WebSocketStream<S>,
    base_req: FlowRequest,
    wss_url: Uri,
    conn_ctx: Arc<ConnContext>,
    addons: Vec<Arc<dyn Addon>>,
    breakpoint: Option<Arc<dyn Breakpoint>>,
) -> Result<(), ProxyError>
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let client_ws =
        WebSocketStream::from_raw_socket(client_io, Role::Server, Some(ws_config())).await;
    let mut new_req = base_req;
    new_req.url = wss_url;
    let mut flow = Flow::new(conn_ctx, new_req);
    flow.websocket = Some(Arc::new(WebSocketData::new()));
    let flow = Arc::new(flow);
    let _done_guard = FlowDoneGuard(flow.done());

    run_ws_hook_blocking(&addons, Arc::clone(&flow), WsHook::Start).await;
    forward_messages(client_ws, server_ws, flow, addons, breakpoint).await
}

#[derive(Clone, Copy)]
enum WsHook {
    Start,
    Message,
    End,
}

async fn run_ws_hook_blocking(addons: &[Arc<dyn Addon>], flow: Arc<Flow>, kind: WsHook) {
    if addons.is_empty() {
        return;
    }
    let addons = addons.to_vec();
    let _ = tokio::task::spawn_blocking(move || {
        for addon in &addons {
            match kind {
                WsHook::Start => addon.websocket_start(&flow),
                WsHook::Message => addon.websocket_message(&flow),
                WsHook::End => addon.websocket_end(&flow),
            }
        }
    })
    .await;
}

/// The message to forward once the addons ran on message `idx`: its possibly edited content
/// (a text message no longer UTF-8 goes out as binary), or `None` when an addon dropped it.
fn hooked_message(
    ws: Option<&WebSocketData>,
    idx: Option<usize>,
    original: Message,
) -> Option<Message> {
    let (Some(ws), Some(i)) = (ws, idx) else {
        return Some(original);
    };
    match ws.message_state(i) {
        Some((_, true)) => None,
        Some((content, false)) => Some(match original {
            Message::Text(_) => match String::from_utf8(content) {
                Ok(s) => Message::Text(s.into()),
                Err(e) => Message::Binary(e.into_bytes().into()),
            },
            _ => Message::Binary(content.into()),
        }),
        None => Some(original),
    }
}

/// A frame as a wire message: text when not binary and still UTF-8.
fn frame_message(frame: WsFrame) -> Message {
    if frame.binary {
        return Message::Binary(frame.content.into());
    }
    match String::from_utf8(frame.content) {
        Ok(s) => Message::Text(s.into()),
        Err(e) => Message::Binary(e.into_bytes().into()),
    }
}

/// Shared state of one relay.
struct Relay {
    flow: Arc<Flow>,
    addons: Vec<Arc<dyn Addon>>,
    breakpoint: Option<Arc<dyn Breakpoint>>,
    /// Serializes `add_message` + addon `websocket_message` hook across c2s/s2c/injection so
    /// addons observe messages in strict order and cannot race mutations across directions.
    hook_lock: tokio::sync::Mutex<()>,
}

impl Relay {
    /// Runs the breakpoint (unless `injected`), logs the message, runs the addons, and returns
    /// what to forward (`None`: dropped).
    async fn process(&self, mut frame: WsFrame, injected: bool) -> Option<Message> {
        if !injected
            && let Some(bp) = &self.breakpoint
            && bp.websocket_message(&self.flow, &mut frame).await == Verdict::Drop
        {
            return None;
        }
        let _h = self.hook_lock.lock().await;
        let msg_type = if frame.binary { 2 } else { 1 };
        let from_client = frame.from_client;
        let idx = self.flow.websocket.as_ref().map(|ws| {
            if injected {
                ws.add_injected(msg_type, frame.content.clone(), from_client)
            } else {
                ws.add_message(msg_type, frame.content.clone(), from_client)
            }
        });
        run_ws_hook_blocking(&self.addons, Arc::clone(&self.flow), WsHook::Message).await;
        hooked_message(self.flow.websocket.as_deref(), idx, frame_message(frame))
    }
}

/// Bidirectional WebSocket message relay; operator messages queued through
/// [`WebSocketData::inject`] go out while it runs.
async fn forward_messages<C, S>(
    client_ws: WebSocketStream<C>,
    server_ws: WebSocketStream<S>,
    flow: Arc<Flow>,
    addons: Vec<Arc<dyn Addon>>,
    breakpoint: Option<Arc<dyn Breakpoint>>,
) -> Result<(), ProxyError>
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (client_sink, mut client_stream) = client_ws.split();
    let (server_sink, mut server_stream) = server_ws.split();
    let client_sink = tokio::sync::Mutex::new(client_sink);
    let server_sink = tokio::sync::Mutex::new(server_sink);
    let (inject_tx, mut inject_rx) = tokio::sync::mpsc::unbounded_channel();
    if let Some(ws) = &flow.websocket {
        ws.set_injector(Some(inject_tx));
    }
    let relay = Relay {
        flow: Arc::clone(&flow),
        addons,
        breakpoint,
        hook_lock: tokio::sync::Mutex::new(()),
    };

    let c2s = async {
        while let Some(item) = client_stream.next().await {
            let frame = match item {
                Ok(Message::Text(text)) => WsFrame {
                    from_client: true,
                    binary: false,
                    content: text.as_bytes().to_vec(),
                },
                Ok(Message::Binary(bin)) => WsFrame {
                    from_client: true,
                    binary: true,
                    content: bin.to_vec(),
                },
                Ok(Message::Ping(payload)) => {
                    // Gorilla answers pings locally and does not forward them.
                    let _ = client_sink.lock().await.send(Message::Pong(payload)).await;
                    continue;
                }
                Ok(Message::Pong(_) | Message::Frame(_)) => continue,
                Ok(Message::Close(cf)) => {
                    // Flush tungstenite's queued RFC 6455 Close reply back to the client.
                    let _ = client_sink.lock().await.flush().await;
                    let mut ssink = server_sink.lock().await;
                    let _ = ssink.send(Message::Close(forwardable_close(cf))).await;
                    let _ = ssink.flush().await;
                    return;
                }
                Err(_) => break,
            };
            let Some(out) = relay.process(frame, false).await else {
                continue;
            };
            if server_sink.lock().await.send(out).await.is_err() {
                break;
            }
        }
        let mut sink = server_sink.lock().await;
        let _ = sink.send(Message::Close(None)).await;
        let _ = sink.close().await;
    };

    let s2c = async {
        while let Some(item) = server_stream.next().await {
            let frame = match item {
                Ok(Message::Text(text)) => WsFrame {
                    from_client: false,
                    binary: false,
                    content: text.as_bytes().to_vec(),
                },
                Ok(Message::Binary(bin)) => WsFrame {
                    from_client: false,
                    binary: true,
                    content: bin.to_vec(),
                },
                Ok(Message::Ping(payload)) => {
                    let _ = server_sink.lock().await.send(Message::Pong(payload)).await;
                    continue;
                }
                Ok(Message::Pong(_) | Message::Frame(_)) => continue,
                Ok(Message::Close(cf)) => {
                    // Flush tungstenite's queued RFC 6455 Close reply back to the server.
                    let _ = server_sink.lock().await.flush().await;
                    let mut csink = client_sink.lock().await;
                    let _ = csink.send(Message::Close(forwardable_close(cf))).await;
                    let _ = csink.flush().await;
                    return;
                }
                Err(_) => break,
            };
            let Some(out) = relay.process(frame, false).await else {
                continue;
            };
            if client_sink.lock().await.send(out).await.is_err() {
                break;
            }
        }
        let mut sink = client_sink.lock().await;
        let _ = sink.send(Message::Close(None)).await;
        let _ = sink.close().await;
    };

    // Operator messages: logged and hooked like relayed ones, but never held.
    let inject = async {
        while let Some(m) = inject_rx.recv().await {
            let (to_server, out) = match m {
                WsInject::Message {
                    to_server,
                    binary,
                    content,
                } => {
                    let frame = WsFrame {
                        from_client: to_server,
                        binary,
                        content,
                    };
                    let Some(out) = relay.process(frame, true).await else {
                        continue;
                    };
                    (to_server, out)
                }
                // Control frames bypass the relay: not recorded, like peers' pings.
                WsInject::Ping { to_server, payload } => (to_server, Message::Ping(payload.into())),
                WsInject::Pong { to_server, payload } => (to_server, Message::Pong(payload.into())),
                WsInject::Close { code, reason, to } => {
                    let close = || {
                        Message::Close(Some(CloseFrame {
                            code: CloseCode::from(code),
                            reason: reason.as_str().into(),
                        }))
                    };
                    // One side: its Close reply reaches the other side through the relay,
                    // which then ends as when a peer closes.
                    if let Some(to_server) = to {
                        if to_server {
                            let mut sink = server_sink.lock().await;
                            let _ = sink.send(close()).await;
                            let _ = sink.flush().await;
                        } else {
                            let mut sink = client_sink.lock().await;
                            let _ = sink.send(close()).await;
                            let _ = sink.flush().await;
                        }
                        continue;
                    }
                    // Ends the relay within the drain even when a peer never reads or
                    // answers the Close.
                    let deadline = tokio::time::Instant::now() + WS_CLOSE_DRAIN;
                    let to_server = async {
                        let mut sink = server_sink.lock().await;
                        let _ = sink.send(close()).await;
                        let _ = sink.close().await;
                    };
                    let to_client = async {
                        let mut sink = client_sink.lock().await;
                        let _ = sink.send(close()).await;
                        let _ = sink.close().await;
                    };
                    let _ = tokio::time::timeout_at(deadline, async {
                        tokio::join!(to_server, to_client)
                    })
                    .await;
                    tokio::time::sleep_until(deadline).await;
                    return;
                }
            };
            if to_server {
                let _ = server_sink.lock().await.send(out).await;
            } else {
                let _ = client_sink.lock().await.send(out).await;
            }
        }
        // The sender lives on the flow until the relay ends: only a Close finishes it first.
        std::future::pending::<()>().await;
    };

    // Once one side finishes, allow a brief drain window for the peer's remaining in-flight
    // frames and Close reply before closing the bridge.
    let mut c2s = std::pin::pin!(c2s);
    let mut s2c = std::pin::pin!(s2c);
    let bridge = async {
        tokio::select! {
            () = &mut c2s => {
                let _ = tokio::time::timeout(WS_CLOSE_DRAIN, &mut s2c).await;
            }
            () = &mut s2c => {
                let _ = tokio::time::timeout(WS_CLOSE_DRAIN, &mut c2s).await;
            }
        }
    };
    tokio::select! {
        () = bridge => {}
        () = inject => {}
    }
    if let Some(ws) = &flow.websocket {
        ws.set_injector(None);
    }

    run_ws_hook_blocking(&relay.addons, flow, WsHook::End).await;
    Ok(())
}

/// Drops non-wire RFC 6455 close status codes (1005/1006/1015) so tungstenite never rejects the
/// forwarded Close frame.
fn forwardable_close(cf: Option<CloseFrame>) -> Option<CloseFrame> {
    cf.filter(|f| {
        !matches!(
            f.code,
            CloseCode::Status | CloseCode::Abnormal | CloseCode::Tls
        )
    })
}

/// Helper to build `UpstreamRequestInfo` for a WSS request.
pub(crate) fn wss_upstream_info(req: &FlowRequest) -> UpstreamRequestInfo {
    let host = if !req.raw.host.is_empty() {
        req.raw.host.clone()
    } else {
        uri_host_port(&req.url).to_owned()
    };
    UpstreamRequestInfo {
        method: req.method.clone(),
        host,
        url: req.url.clone(),
    }
}

#[cfg(test)]
mod plain_ws_tests {
    use super::plain_ws_url;

    #[test]
    fn plain_ws_url_is_absolute() {
        let u = |a: &str, t: &str| plain_ws_url(a, t).expect("url").to_string();
        assert_eq!(
            u("example.com:8080", "/chat?x=1"),
            "ws://example.com:8080/chat?x=1"
        );
        assert_eq!(
            u("example.com:80", "http://other/p"),
            "ws://example.com:80/p"
        );
        assert_eq!(u("h:1", "*"), "ws://h:1/");
        let parsed = url::Url::parse(&u("example.com:8080", "/chat")).expect("parse");
        assert_eq!(parsed.host_str(), Some("example.com"));
    }
}

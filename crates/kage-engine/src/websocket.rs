//! WebSocket MITM handling.
//!
//! Covers both paths:
//! - `ws://` inside a plain CONNECT tunnel: finishes the outer CONNECT flow and starts a new Flow
//!   for the inner WebSocket upgrade.
//! - `wss://` inside MITM TLS, `ws(s)://` on direct/invisible HTTP requests, and `ws(s)://` behind
//!   a reverse listener: spawns a new Flow for `websocket_start`.
//! - Client headers go upstream minus the WebSocket handshake headers (preserving `Host` edits).
//! - Every handshake step is bounded by [`HANDSHAKE_TIMEOUT`].
//! - Bounded message/frame limits, pings answered locally and not forwarded, close sends
//!   `Close(1000, "")`, message hooked before forwarding.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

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
use crate::flow::{
    Flow, FlowDoneGuard, FlowRequest, FlowResponse, Headers, ReceivedHead, UpstreamHead,
    WebSocketData, WebSocketMessage, WsInject,
};
use crate::forward::ProxyCore;
use crate::upstream::{
    BoxUpstreamIo, HANDSHAKE_TIMEOUT, UpstreamRequestInfo, server_name_for_upstream,
};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Maximum HTTP/1 request header size accepted for a plain `ws://` upgrade inside `CONNECT`.
pub(crate) const MAX_PLAIN_WS_HEAD: usize = 64 * 1024;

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

/// The heads of an upstream WebSocket handshake as sent and as answered.
#[derive(Debug, Clone)]
pub(crate) struct HandshakeHeads {
    pub(crate) sent: UpstreamHead,
    pub(crate) received: ReceivedHead,
}

impl HandshakeHeads {
    fn new(
        sent: http::HeaderMap,
        resp: &tokio_tungstenite::tungstenite::handshake::client::Response,
        peer: Option<SocketAddr>,
    ) -> Self {
        Self {
            sent: UpstreamHead {
                version: http::Version::HTTP_11,
                authority: None,
                headers: sent,
            },
            received: ReceivedHead {
                status: resp.status().as_u16(),
                headers: resp.headers().clone(),
                peer,
            },
        }
    }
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

/// Handles a plain `ws://` upgrade inside a `CONNECT` tunnel, finishing the outer `CONNECT` flow
/// and recording the inner WebSocket handshake on a new [`Flow`].
pub(crate) async fn handle_plain_ws<C>(
    server_conn: BoxUpstreamIo,
    mut client_conn: C,
    mut initial_buf: Vec<u8>,
    connect_flow: Flow,
    addons: Vec<Arc<dyn Addon>>,
    breakpoint: Option<Arc<dyn Breakpoint>>,
) -> Result<(), ProxyError>
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let connect_authority = uri_host_port(&connect_flow.request.url).to_owned();
    let conn_ctx = Arc::clone(&connect_flow.conn_context);
    connect_flow.finish();
    drop(connect_flow);

    // Read until complete HTTP/1 request head.
    let mut tmp = [0u8; 4096];
    let read_head = async {
        loop {
            if let Some(parsed) = parse_http1_request_head(&initial_buf) {
                return Ok::<_, ProxyError>(parsed);
            }
            if initial_buf.len() > MAX_PLAIN_WS_HEAD {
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
    // Build a new FlowRequest from the inner HTTP/1 WebSocket upgrade (not the outer CONNECT),
    // with an absolute ws:// URL derived from the dialed CONNECT authority plus the target path.
    let ws_url = plain_ws_url(&connect_authority, &head.target)?;
    let mut req_headers = Headers::new();
    let mut header_order = Vec::new();
    for (k, v) in &head.headers {
        req_headers.add(k, v.as_bytes().to_vec());
        let canon = canonical_key(k);
        if !header_order.contains(&canon) {
            header_order.push(canon);
        }
    }
    let raw_host = if !host.is_empty() {
        host.to_owned()
    } else {
        connect_authority.clone()
    };
    let mut ws_req = FlowRequest::new(
        head.method.clone(),
        ws_url,
        head.version.clone(),
        req_headers,
        raw_host,
    );
    ws_req.header_order = header_order;

    let upstream_host = if !host.is_empty() {
        host
    } else {
        connect_authority.as_str()
    };
    let server_url = format!("ws://{upstream_host}{target_path}");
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

    let sent = upstream_req.headers().clone();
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

    conn_ctx.flow_count.fetch_add(1, Ordering::Relaxed);
    let peer = conn_ctx.server_addr();
    let mut flow = Flow::new(conn_ctx, ws_req);
    flow.response = Some(FlowResponse::new(
        resp.status().as_u16(),
        Headers::from_http_headers(resp.headers()),
    ));
    let heads = HandshakeHeads::new(sent, &resp, peer);
    flow.upstream = Some(heads.sent);
    flow.received = Some(heads.received);
    flow.websocket = Some(Arc::new(WebSocketData::new()));
    let flow = Arc::new(flow);
    let _done_guard = FlowDoneGuard(flow.done());

    run_ws_hook_blocking(&addons, Arc::clone(&flow), WsHook::Start).await;
    forward_messages(client_stream, server_ws, flow, addons, breakpoint, None).await
}

/// Resolved dial target, TLS naming, and client-certificate key for an upstream WebSocket dial.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WssDialTarget {
    dial_addr: String,
    server_conn_addr: String,
    sni: String,
    target_host: String,
    cert_key: String,
    server_url_str: String,
    parsed_url: Uri,
}

fn resolve_wss_dial_target(
    req: &FlowRequest,
    connect_authority: &str,
    conn_ctx: &ConnContext,
    core: &ProxyCore,
    tls: bool,
    retargeted: bool,
) -> Result<WssDialTarget, ProxyError> {
    // Prefer req.url authority (honoring addon rewrites); if the host matches CONNECT authority
    // without an explicit port while CONNECT specified a non-default port, retain CONNECT's port.
    let url_host_port = uri_host_port(&req.url);
    let mut host_str = if !url_host_port.is_empty() {
        url_host_port.to_owned()
    } else if !req.raw.host.is_empty() {
        req.raw.host.clone()
    } else {
        connect_authority.to_owned()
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

    let default_port = if tls { "443" } else { "80" };
    let (dial_addr, server_conn_addr, sni, target_host, cert_key) =
        if !retargeted && !connect_authority.is_empty() {
            let (connect_host, connect_port) = split_host_port(connect_authority);
            let connect_addr =
                kage_scope::join_host_port(connect_host, connect_port.unwrap_or(default_port));
            let sni = conn_ctx
                .client_sni
                .get()
                .map(String::as_str)
                .unwrap_or(connect_host)
                .to_owned();
            // Client certificates follow the peer actually reached: an IP tunnel dials the
            // tunnel's address whatever the Host says, so without verification only that address
            // may pick one (preserving connect_authority's port).
            let cert_key = if conn_ctx.tunnel_dial.get().is_some() {
                let match_target = crate::entry::rule_target(
                    &connect_addr,
                    conn_ctx.client_sni.get().map(String::as_str),
                );
                crate::entry::cert_target(core, &connect_addr, match_target)
            } else {
                connect_addr.clone()
            };
            (
                connect_addr,
                connect_authority.to_owned(),
                sni,
                connect_host.to_owned(),
                cert_key,
            )
        } else {
            let hostname = split_host_port(&host_str).0.to_owned();
            (
                target_addr.clone(),
                host_str,
                hostname.clone(),
                hostname,
                target_addr,
            )
        };

    Ok(WssDialTarget {
        dial_addr,
        server_conn_addr,
        sni,
        target_host,
        cert_key,
        server_url_str,
        parsed_url,
    })
}

fn build_upstream_ws_request(
    server_url_str: &str,
    req: &FlowRequest,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request, ProxyError> {
    let mut ws_req = server_url_str
        .into_client_request()
        .map_err(|e| ProxyError::WebSocket(format!("build wss request: {e}")))?;
    let host_values: Vec<http::header::HeaderValue> = req
        .header
        .values("Host")
        .iter()
        .filter_map(|v| http::header::HeaderValue::from_bytes(v).ok())
        .collect();
    if !host_values.is_empty() {
        ws_req.headers_mut().remove(http::header::HOST);
        for val in host_values {
            ws_req.headers_mut().append(http::header::HOST, val);
        }
    }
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
    Ok(ws_req)
}

/// Dials the upstream `wss://` (`tls`) or `ws://` (honoring upstream proxy, `connect_authority`,
/// and `Host` header edits) and returns the upstream WebSocket stream, the
/// `Sec-WebSocket-Accept` value for the client 101 reply, the URL, the headers that reply
/// forwards and the handshake as sent and answered.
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
        HandshakeHeads,
    ),
    ProxyError,
> {
    let sec_key = req.header.get("Sec-WebSocket-Key");
    if sec_key.trim().is_empty() {
        return Err(ProxyError::WebSocket(
            "missing Sec-WebSocket-Key".to_owned(),
        ));
    }
    let target = resolve_wss_dial_target(req, connect_authority, conn_ctx, core, tls, retargeted)?;

    let plain_conn = if retargeted {
        core.dial(upstream_proxy_url, &target.dial_addr).await?
    } else {
        core.dial_for(conn_ctx, upstream_proxy_url, &target.dial_addr)
            .await?
    };
    let server_conn = Arc::new(ServerConn::new(
        target.server_conn_addr,
        plain_conn.local_addr_opt(),
        plain_conn.peer_addr_opt(),
    ));
    conn_ctx.set_server_conn(server_conn);
    for addon in addons {
        addon.server_connected(conn_ctx);
    }

    let conn = if tls {
        wss_upstream_tls(
            conn_ctx,
            plain_conn,
            &target.sni,
            &target.target_host,
            upstream_proxy_url,
            &target.dial_addr,
            &target.cert_key,
            core,
            retargeted,
        )
        .await?
    } else {
        plain_conn
    };

    let ws_req = build_upstream_ws_request(&target.server_url_str, req)?;
    let sent = ws_req.headers().clone();

    let (server_ws, resp) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        tokio_tungstenite::client_async_with_config(ws_req, conn, Some(ws_config())),
    )
    .await
    .map_err(|_| ProxyError::WebSocket("upstream ws handshake timed out".to_owned()))?
    .map_err(|e| ProxyError::WebSocket(format!("dial wss upstream: {e}")))?;

    let accept = ws_accept_key(&sec_key);
    let extra_101 = extract_101_forward_headers(&resp);
    let heads = HandshakeHeads::new(sent, &resp, conn_ctx.server_addr());
    Ok((server_ws, accept, target.parsed_url, extra_101, heads))
}

/// TLS for an upstream `wss://` dial: the client's mirrored fingerprint (ALPN `http/1.1`, as
/// browsers offer for WebSocket) when its hello is known, else rustls without ALPN. A failed
/// mirrored handshake re-dials `target_addr` once and falls back to rustls.
#[allow(clippy::too_many_arguments)]
async fn wss_upstream_tls(
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(unused_variables))]
    conn_ctx: &ConnContext,
    plain_conn: BoxUpstreamIo,
    sni: &str,
    target_host: &str,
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
            let tls_host = if sni.is_empty() { target_host } else { sni };
            let mirrored = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                crate::fingerprint::tls::connect(
                    plain_conn,
                    spec,
                    tls_host,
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
    let server_name = server_name_for_upstream(sni, target_host)?;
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
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_upgraded_wss<C, S>(
    client_io: C,
    server_ws: WebSocketStream<S>,
    base_req: FlowRequest,
    wss_url: Uri,
    heads: Option<HandshakeHeads>,
    conn_ctx: Arc<ConnContext>,
    addons: Vec<Arc<dyn Addon>>,
    breakpoint: Option<Arc<dyn Breakpoint>>,
    stop: Option<tokio::sync::watch::Receiver<bool>>,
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
    if let Some(h) = heads {
        flow.upstream = Some(h.sent);
        flow.received = Some(h.received);
    }
    flow.websocket = Some(Arc::new(WebSocketData::new()));
    let flow = Arc::new(flow);
    let _done_guard = FlowDoneGuard(flow.done());

    run_ws_hook_blocking(&addons, Arc::clone(&flow), WsHook::Start).await;
    forward_messages(client_ws, server_ws, flow, addons, breakpoint, stop).await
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
        let dropped = match &self.breakpoint {
            Some(bp) if !injected => {
                bp.websocket_message(&self.flow, &mut frame).await == Verdict::Drop
            }
            _ => false,
        };
        let _h = self.hook_lock.lock().await;
        let msg_type = if frame.binary { 2 } else { 1 };
        let idx = self.flow.websocket.as_ref().map(|ws| {
            ws.log(WebSocketMessage {
                msg_type,
                content: frame.content.clone(),
                original: frame.original.take(),
                edited_by: std::mem::take(&mut frame.edited_by),
                from_client: frame.from_client,
                timestamp: std::time::SystemTime::now(),
                dropped,
                injected,
            })
        });
        run_ws_hook_blocking(&self.addons, Arc::clone(&self.flow), WsHook::Message).await;
        if dropped {
            return None;
        }
        hooked_message(self.flow.websocket.as_deref(), idx, frame_message(frame))
    }
}

async fn wait_stop(stop: Option<&mut tokio::sync::watch::Receiver<bool>>) {
    match stop {
        Some(rx) => {
            let _ = rx.wait_for(|&c| c).await;
        }
        None => std::future::pending().await,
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
    mut stop: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<(), ProxyError>
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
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

    {
        let (client_sink, mut client_stream) = client_ws.split();
        let (server_sink, mut server_stream) = server_ws.split();
        let client_sink = tokio::sync::Mutex::new(client_sink);
        let server_sink = tokio::sync::Mutex::new(server_sink);

        let c2s = async {
            while let Some(item) = client_stream.next().await {
                let frame = match item {
                    Ok(Message::Text(text)) => WsFrame {
                        from_client: true,
                        binary: false,
                        content: text.as_bytes().to_vec(),
                        ..WsFrame::default()
                    },
                    Ok(Message::Binary(bin)) => WsFrame {
                        from_client: true,
                        binary: true,
                        content: bin.to_vec(),
                        ..WsFrame::default()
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
                        ..WsFrame::default()
                    },
                    Ok(Message::Binary(bin)) => WsFrame {
                        from_client: false,
                        binary: true,
                        content: bin.to_vec(),
                        ..WsFrame::default()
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
                            ..WsFrame::default()
                        };
                        let Some(out) = relay.process(frame, true).await else {
                            continue;
                        };
                        (to_server, out)
                    }
                    // Control frames bypass the relay: not recorded, like peers' pings.
                    WsInject::Ping { to_server, payload } => {
                        (to_server, Message::Ping(payload.into()))
                    }
                    WsInject::Pong { to_server, payload } => {
                        (to_server, Message::Pong(payload.into()))
                    }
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
            biased;
            () = wait_stop(stop.as_mut()) => {}
            () = bridge => {}
            () = inject => {}
        }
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
    let url_host = uri_host_port(&req.url);
    let host = if !url_host.is_empty() {
        url_host.to_owned()
    } else {
        req.raw.host.clone()
    };
    UpstreamRequestInfo {
        method: req.method.clone(),
        host,
        url: req.url.clone(),
    }
}

#[cfg(test)]
mod plain_ws_tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::Message;

    use super::{
        build_upstream_ws_request, handle_plain_ws, plain_ws_url, resolve_wss_dial_target,
        run_upgraded_wss, wss_upstream_info,
    };
    use crate::addon::Addon;
    use crate::connection::{ClientConn, ConnContext, TunnelDial};
    use crate::error::ProxyError;
    use crate::flow::{Flow, FlowRequest, Headers};
    use crate::upstream::UpstreamTlsPolicy;
    use crate::{Proxy, ProxyOptions};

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

    #[test]
    fn wss_upstream_info_prefers_rewritten_url_authority_over_stale_raw_host() {
        let mut req = FlowRequest::new(
            "GET".to_owned(),
            "https://orig.example/ws".parse().expect("uri"),
            "HTTP/1.1".to_owned(),
            Headers::new(),
            "orig.example".to_owned(),
        );
        req.url = "https://retargeted.example:8443/ws".parse().expect("uri");
        let info = wss_upstream_info(&req);
        assert_eq!(info.host, "retargeted.example:8443");

        req.url = "/relative".parse().expect("uri");
        let fallback = wss_upstream_info(&req);
        assert_eq!(fallback.host, "orig.example");
    }

    #[test]
    fn dial_target_uses_connect_authority_and_sni_when_not_retargeted() {
        let proxy = Proxy::new(ProxyOptions::default()).expect("proxy");
        let ctx = ConnContext::new(Arc::new(ClientConn::new(None)));
        let _ = ctx.client_sni.set("app.local".to_owned());

        let mut hdr = Headers::new();
        hdr.set("Host", b"vhost.internal".to_vec());
        let req = FlowRequest::new(
            "GET".to_owned(),
            "https://vhost.internal/ws".parse().expect("uri"),
            "HTTP/1.1".to_owned(),
            hdr,
            "vhost.internal".to_owned(),
        );

        let target =
            resolve_wss_dial_target(&req, "127.0.0.1:8443", &ctx, &proxy.core, true, false)
                .expect("target");
        assert_eq!(target.dial_addr, "127.0.0.1:8443");
        assert_eq!(target.server_conn_addr, "127.0.0.1:8443");
        assert_eq!(target.sni, "app.local");
        assert_eq!(target.target_host, "127.0.0.1");
        assert_eq!(target.cert_key, "127.0.0.1:8443");
        assert_eq!(target.parsed_url.to_string(), "wss://vhost.internal/ws");

        // Without client_sni, SNI falls back to connect_host and default port fills in.
        let ctx_no_sni = ConnContext::new(Arc::new(ClientConn::new(None)));
        let no_port_tls =
            resolve_wss_dial_target(&req, "127.0.0.1", &ctx_no_sni, &proxy.core, true, false)
                .expect("target");
        assert_eq!(no_port_tls.dial_addr, "127.0.0.1:443");
        assert_eq!(no_port_tls.sni, "127.0.0.1");
        let no_port_plain =
            resolve_wss_dial_target(&req, "127.0.0.1", &ctx_no_sni, &proxy.core, false, false)
                .expect("target");
        assert_eq!(no_port_plain.dial_addr, "127.0.0.1:80");

        // On serve_tunnel IP tunnels (`tunnel_dial.is_some()`), cert_key preserves port 8443
        // when upstream verification is enabled and falls back to connect_addr otherwise.
        let _ = ctx.tunnel_dial.set(TunnelDial(Arc::new(|_| {
            Box::pin(async { Err(ProxyError::UpstreamDial("unused".to_owned())) })
        })));
        let unverified =
            resolve_wss_dial_target(&req, "127.0.0.1:8443", &ctx, &proxy.core, true, false)
                .expect("unverified");
        assert_eq!(unverified.cert_key, "127.0.0.1:8443");

        proxy.set_upstream_tls(UpstreamTlsPolicy::new(true, Vec::new(), Vec::new()));
        let verified =
            resolve_wss_dial_target(&req, "127.0.0.1:8443", &ctx, &proxy.core, true, false)
                .expect("verified");
        assert_eq!(verified.cert_key, "app.local:8443");

        // Retargeted upgrades dial the rewritten URL authority instead of connect_authority.
        let mut retargeted_req = req.clone();
        retargeted_req.url = "wss://other.example:9443/ws".parse().expect("uri");
        let retargeted = resolve_wss_dial_target(
            &retargeted_req,
            "127.0.0.1:8443",
            &ctx,
            &proxy.core,
            true,
            true,
        )
        .expect("retargeted");
        assert_eq!(retargeted.dial_addr, "other.example:9443");
        assert_eq!(retargeted.sni, "other.example");
        assert_eq!(retargeted.cert_key, "other.example:9443");
    }

    #[test]
    fn upstream_ws_request_preserves_edited_and_multiple_host_headers() {
        let mut hdr = Headers::new();
        hdr.add("Host", b"edited.internal".to_vec());
        hdr.add("Host", b"second.internal".to_vec());
        hdr.set("X-Test", b"1".to_vec());
        let req = FlowRequest::new(
            "GET".to_owned(),
            "https://orig.example:8443/ws".parse().expect("uri"),
            "HTTP/1.1".to_owned(),
            hdr,
            "orig.example:8443".to_owned(),
        );
        let ws_req = build_upstream_ws_request("wss://orig.example:8443/ws", &req).expect("req");
        let hosts: Vec<&str> = ws_req
            .headers()
            .get_all(http::header::HOST)
            .iter()
            .map(|v| v.to_str().expect("utf8"))
            .collect();
        assert_eq!(hosts, vec!["edited.internal", "second.internal"]);
        assert_eq!(ws_req.headers()["x-test"], "1");

        // Without Host in req.header, tungstenite's auto-generated Host remains.
        let mut no_host = req;
        no_host.header.del("Host");
        let ws_req =
            build_upstream_ws_request("wss://orig.example:8443/ws", &no_host).expect("req");
        assert_eq!(ws_req.headers()[http::header::HOST], "orig.example:8443");
    }

    #[tokio::test]
    async fn handle_plain_ws_creates_new_flow_with_inner_head_and_finishes_connect() {
        #[derive(Default)]
        struct Capture {
            flow_id: Option<[u8; 16]>,
            method: String,
            proto: String,
            url: String,
            raw_host: String,
            headers: Headers,
            header_order: Vec<String>,
            resp_status: Option<u16>,
            resp_headers: Headers,
            ended: bool,
        }
        struct Spy(Arc<Mutex<Capture>>);
        impl Addon for Spy {
            fn websocket_start(&self, flow: &Flow) {
                let mut g = self.0.lock().expect("lock");
                g.flow_id = Some(flow.id);
                g.method = flow.request.method.clone();
                g.proto = flow.request.proto.clone();
                g.url = flow.request.url.to_string();
                g.raw_host = flow.request.raw.host.clone();
                g.headers = flow.request.header.clone();
                g.header_order = flow.request.header_order.clone();
                if let Some(r) = &flow.response {
                    g.resp_status = Some(r.status_code);
                    g.resp_headers = r.header.clone();
                }
            }
            fn websocket_end(&self, _flow: &Flow) {
                self.0.lock().expect("lock").ended = true;
            }
        }

        let (mut client_end, proxy_client) = tokio::io::duplex(1 << 16);
        let (proxy_server, server_end) = tokio::io::duplex(1 << 16);
        let server_task = tokio::spawn(async move {
            let cb = |_req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                      mut resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                resp.headers_mut().insert(
                    "x-server-ws",
                    http::HeaderValue::from_static("from-origin"),
                );
                resp.headers_mut().insert(
                    "sec-websocket-protocol",
                    http::HeaderValue::from_static("chat"),
                );
                Ok(resp)
            };
            let mut ws = tokio_tungstenite::accept_hdr_async(server_end, cb)
                .await
                .expect("accept ws");
            if let Some(Ok(Message::Text(t))) = ws.next().await {
                let _ = ws.send(Message::Text(format!("echo:{t}").into())).await;
            }
            let _ = ws.close(None).await;
        });

        let ctx = Arc::new(ConnContext::new(Arc::new(ClientConn::new(None))));
        let mut connect_hdrs = Headers::new();
        connect_hdrs.set("Proxy-Authorization", b"Basic secret".to_vec());
        connect_hdrs.set("X-Connect-Only", b"outer".to_vec());
        let connect_flow = Flow::new(
            Arc::clone(&ctx),
            FlowRequest::new(
                "CONNECT".to_owned(),
                crate::entry::authority_uri("127.0.0.1:9000"),
                "HTTP/1.1".to_owned(),
                connect_hdrs,
                "127.0.0.1:9000".to_owned(),
            ),
        );
        let connect_id = connect_flow.id;
        let connect_done = connect_flow.done();

        let cap = Arc::new(Mutex::new(Capture::default()));
        let addons: Vec<Arc<dyn Addon>> = vec![Arc::new(Spy(Arc::clone(&cap)))];
        let initial = b"GET /chat?room=1 HTTP/1.1\r\n\
            Host: ws.example\r\n\
            Cookie: sid=42\r\n\
            Origin: http://ws.example\r\n\
            Connection: Upgrade\r\n\
            Upgrade: websocket\r\n\
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
            Sec-WebSocket-Version: 13\r\n\
            Sec-WebSocket-Protocol: chat\r\n\
            \r\n"
            .to_vec();

        let proxy_task = tokio::spawn(async move {
            handle_plain_ws(
                Box::new(proxy_server),
                proxy_client,
                initial,
                connect_flow,
                addons,
                None,
            )
            .await
        });

        // Read the 101 reply on the client end and complete a WebSocket message round-trip.
        let mut head = Vec::new();
        let mut tmp = [0u8; 512];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = client_end.read(&mut tmp).await.expect("read 101");
            assert!(n > 0);
            head.extend_from_slice(&tmp[..n]);
        }
        let head_str = String::from_utf8_lossy(&head);
        assert!(head_str.starts_with("HTTP/1.1 101"), "{head_str}");
        let mut client_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            client_end,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;
        client_ws
            .send(Message::Text("hi".into()))
            .await
            .expect("send");
        let reply = client_ws.next().await.expect("reply").expect("msg ok");
        assert_eq!(reply.to_text().expect("text"), "echo:hi");
        let _ = client_ws.close(None).await;

        proxy_task
            .await
            .expect("proxy join")
            .expect("handle_plain_ws ok");
        server_task.await.expect("server join");

        assert!(connect_done.is_done(), "outer CONNECT flow must finish");
        let g = cap.lock().expect("lock");
        assert_ne!(g.flow_id, Some(connect_id), "must allocate a new Flow UUID");
        assert_eq!(g.method, "GET");
        assert_eq!(g.proto, "HTTP/1.1");
        assert_eq!(g.url, "ws://127.0.0.1:9000/chat?room=1");
        assert_eq!(g.raw_host, "ws.example");
        assert_eq!(g.headers.get("Cookie"), "sid=42");
        assert_eq!(g.headers.get("Origin"), "http://ws.example");
        assert!(!g.headers.has("Proxy-Authorization"));
        assert!(!g.headers.has("X-Connect-Only"));
        assert_eq!(
            &g.header_order[..3],
            &["Host".to_owned(), "Cookie".to_owned(), "Origin".to_owned()]
        );
        assert_eq!(g.resp_status, Some(101));
        assert_eq!(g.resp_headers.get("X-Server-Ws"), "from-origin");
        assert_eq!(g.resp_headers.get("Sec-Websocket-Protocol"), "chat");
        assert!(g.ended);
    }

    #[tokio::test]
    async fn run_upgraded_wss_closes_promptly_when_stop_fires() {
        let (client_end, proxy_client) = tokio::io::duplex(1 << 16);
        let (proxy_server, server_end) = tokio::io::duplex(1 << 16);

        let mut client_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            client_end,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;
        let server_ws_proxy = tokio_tungstenite::WebSocketStream::from_raw_socket(
            proxy_server,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;
        let mut origin_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            server_end,
            tokio_tungstenite::tungstenite::protocol::Role::Server,
            None,
        )
        .await;

        let ended = Arc::new(tokio::sync::Notify::new());
        struct EndSpy(Arc<tokio::sync::Notify>);
        impl Addon for EndSpy {
            fn websocket_end(&self, _flow: &Flow) {
                self.0.notify_one();
            }
        }
        let ctx = Arc::new(ConnContext::new(Arc::new(ClientConn::new(None))));
        let req = FlowRequest::new(
            "GET".to_owned(),
            "ws://a.test/ws".parse().expect("uri"),
            "HTTP/1.1".to_owned(),
            Headers::new(),
            "a.test".to_owned(),
        );
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let relay_task = tokio::spawn(run_upgraded_wss(
            proxy_client,
            server_ws_proxy,
            req,
            "ws://a.test/ws".parse().expect("uri"),
            None,
            ctx,
            vec![Arc::new(EndSpy(Arc::clone(&ended)))],
            None,
            Some(stop_rx),
        ));

        // Relay one message to prove the session is active, then fire stop.
        client_ws
            .send(Message::Text("ping".into()))
            .await
            .expect("send");
        let got = origin_ws.next().await.expect("origin msg").expect("ok");
        assert_eq!(got.to_text().expect("text"), "ping");

        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), ended.notified())
            .await
            .expect("websocket_end fires on stop");
        relay_task.await.expect("relay join").expect("relay ok");

        // Both client and origin observe closure without hanging.
        let client_closed = tokio::time::timeout(Duration::from_secs(1), client_ws.next())
            .await
            .expect("client closes promptly");
        assert!(matches!(client_closed, None | Some(Err(_))));
        let _ = origin_ws.get_mut().shutdown().await;
    }
}

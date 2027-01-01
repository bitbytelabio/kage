//! MITM forwarding pipeline: shared proxy state, upstream transport slots and the
//! `forward_flow` loop.

mod body;
mod hooks;
mod mitm;
mod request;
mod response;
mod stealth;

pub(crate) use body::{HttpBody, RecvBody, empty_body, full_body};
pub(crate) use mitm::{
    SingleCertResolver, UpstreamTarget, handle_https_mitm, hyper_h2, spawn_upstream_conn,
    upgrade_websocket,
};
#[cfg(feature = "browser-fingerprint")]
pub(crate) use request::SendFailure;
pub use response::client_response_headers;
pub(crate) use response::{build_client_response, empty_response, proxy_auth_required_response};

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use http::{Request, Response, StatusCode, Version};
use tokio::sync::Mutex as AsyncMutex;

use crate::addon::{Addon, BodyStream};
use crate::breakpoint::{Breakpoint, Verdict};
use crate::ca::SelfSignCa;
use crate::connection::{ConnContext, ServerConn};
use crate::detect::{body_allowed_for_status, uri_host_port};
use crate::error::{ProxyError, ProxyErrorKind};
use crate::flow::{Flow, FlowDoneGuard, FlowResponse, Headers, ReceivedHead, SseData};
use crate::sse::SseBodyStream;
use crate::upstream::UpstreamRequestInfo;
use body::{
    BufferedOrStream, SharedTrailers, buffer_body_up_to_limit, full_body_with_trailers,
    incoming_to_stream, new_shared_trailers, prepend_stream, single_chunk_stream,
    stream_to_http_body_with_trailers,
};
use hooks::{
    run_request_error, run_request_headers, run_request_hook, run_response_headers,
    run_response_hook, run_sse_start,
};
use request::{
    build_flow_request, build_outgoing_request, send_on_transport, send_separate_upstream,
    upstream_head,
};
use response::{is_upstream_close, strip_connection_close_header};

/// Shared proxy state passed into MITM / forward handlers.
pub(crate) struct ProxyCore {
    pub ca: Arc<SelfSignCa>,
    /// Upstream certificate verification and client certificates.
    pub tls: std::sync::RwLock<Arc<crate::upstream::UpstreamTlsPolicy>>,
    /// Invisible proxying: origin-form requests on the main port go to their `Host`, and TLS
    /// on the main port is intercepted for its SNI.
    pub invisible: std::sync::atomic::AtomicBool,
    pub stream_large_bodies: usize,
    pub addons: std::sync::RwLock<Vec<Arc<dyn Addon>>>,
    pub should_intercept: std::sync::RwLock<Option<crate::entry::ShouldInterceptFn>>,
    pub breakpoint: std::sync::RwLock<Option<Arc<dyn Breakpoint>>>,
    pub upstream_proxy: std::sync::RwLock<Option<crate::upstream::UpstreamProxyFn>>,
    /// Whether some host name may belong into a tunnel that its IP does not go to
    /// ([`crate::Proxy::set_host_routes`]).
    pub host_routes: std::sync::RwLock<Option<crate::entry::HostRoutesFn>>,
    pub static_upstream: Option<url::Url>,
    pub scope_gate: Option<Arc<dyn kage_scope::ScopeGate>>,
    pub upstream_h3: std::sync::RwLock<crate::UpstreamH3>,
    pub alt_svc: crate::altsvc::AltSvcCache,
    /// Optional TCP dialer override (e.g. macOS `--tun` `IP_BOUND_IF` binding) so direct dials,
    /// upstream proxy dials, and rewrite/intercept retargets do not self-loop into `utunN`.
    pub direct_tcp: std::sync::RwLock<Option<crate::upstream::DirectTcpDialFn>>,
    /// Set `false` while macOS `--tun` is active so unbound QUIC sockets do not loop into `utunN`.
    pub allow_tunnel_h3: std::sync::atomic::AtomicBool,
    /// Stealth normalization of scanner User-Agents and non-browser TLS/HTTP-2 fingerprints.
    pub stealth: bool,
}

impl ProxyCore {
    /// Dials `target_addr` through `proxy_url` (or directly), gated by `scope_gate` when set.
    pub(crate) async fn dial(
        &self,
        proxy_url: Option<&url::Url>,
        target_addr: &str,
    ) -> Result<crate::upstream::BoxUpstreamIo, ProxyError> {
        let tls = self.tls_policy();
        let direct_tcp = self
            .direct_tcp
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match &self.scope_gate {
            None => {
                crate::upstream::dial_upstream_with(
                    proxy_url,
                    target_addr,
                    &tls,
                    direct_tcp.as_ref(),
                )
                .await
            }
            Some(gate) => {
                crate::upstream::dial_gated_with(
                    gate.as_ref(),
                    proxy_url,
                    target_addr,
                    &tls,
                    direct_tcp.as_ref(),
                )
                .await
            }
        }
    }

    pub(crate) fn allow_tunnel_h3(&self) -> bool {
        self.allow_tunnel_h3
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Dials for a flow of `conn_ctx`: a tunnel from `Proxy::serve_tunnel` re-dials its own
    /// target through its front end (`target_addr` is ignored); other connections dial as
    /// [`Self::dial`].
    pub(crate) async fn dial_for(
        &self,
        conn_ctx: &crate::connection::ConnContext,
        proxy_url: Option<&url::Url>,
        target_addr: &str,
    ) -> Result<crate::upstream::BoxUpstreamIo, ProxyError> {
        match conn_ctx.tunnel_dial.get() {
            Some(d) => (d.0)(None).await,
            None => self.dial(proxy_url, target_addr).await,
        }
    }

    pub(crate) fn tls_policy(&self) -> Arc<crate::upstream::UpstreamTlsPolicy> {
        Arc::clone(&self.tls.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Whether the client's TLS fingerprint may be mirrored to `target` (`host:port`): the
    /// mirroring stack presents no client certificate, so targets that need one use rustls.
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(dead_code))]
    pub(crate) fn mirror_ok(&self, target: &str) -> bool {
        self.tls_policy().client_cert(target).is_none()
    }

    /// The rustls config of an upstream TLS connection to `target` (`host:port`).
    pub(crate) fn upstream_tls_config(
        &self,
        target: &str,
        alpn: Vec<Vec<u8>>,
    ) -> Result<rustls::ClientConfig, ProxyError> {
        self.tls_policy().client_config(target, alpn)
    }

    pub(crate) fn upstream_h3(&self) -> crate::UpstreamH3 {
        *self.upstream_h3.read().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn addons_snapshot(&self) -> Vec<Arc<dyn Addon>> {
        self.addons
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn breakpoint_snapshot(&self) -> Option<Arc<dyn Breakpoint>> {
        self.breakpoint
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn should_intercept(&self, req: &crate::entry::InterceptRequestInfo) -> bool {
        let guard = self
            .should_intercept
            .read()
            .unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(f) => f(req),
            None => true,
        }
    }

    pub(crate) fn resolve_upstream_proxy(
        &self,
        info: &UpstreamRequestInfo,
    ) -> Result<Option<url::Url>, ProxyError> {
        let cb = self
            .upstream_proxy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(f) = cb {
            return f(info);
        }
        Ok(self.static_upstream.clone())
    }
}

/// Per-client-connection upstream transport state.
#[derive(Clone)]
pub(crate) enum UpstreamTransport {
    /// Plain HTTP keep-alive: idle connections per `(scheme, host:port, upstream proxy)`;
    /// a request finding none ready dials another (no head-of-line blocking).
    PlainHttp(Arc<H1Pool>),
    /// MITM TLS (or tunneled) HTTP/1.1: live sender plus optional redialer when the upstream closes.
    MitmH1(Arc<H1Upstream>),
    /// MITM HTTP/1.1 to one fixed target for a multiplexed client (HTTP/3): pooled, so a long
    /// response never blocks another stream.
    PooledH1(Arc<PooledH1>),
    /// MITM TLS HTTP/2: multiplexed over the established TLS upstream connection, redialed when
    /// the server did not process a request.
    MitmH2(Arc<H2Upstream<HyperH2Sender>>),
    /// MITM TLS HTTP/2 through the `http2` client that mirrors the client's HTTP/2 preface.
    #[cfg(feature = "browser-fingerprint")]
    MitmH2Mirror(Arc<H2Upstream<MirrorH2Sender>>),
    /// HTTP/3 over QUIC, redialed once when the connection closed; over TCP from then on when
    /// the route in force carries no QUIC.
    H3(Arc<H3Upstream>),
}

impl UpstreamTransport {
    /// The transport the next request takes. Asked before the request is built for its version.
    async fn current(self) -> Result<Self, ProxyError> {
        if let Self::H3(up) = &self
            && let Some(tcp) = up.tcp().await?
        {
            return Ok(tcp);
        }
        Ok(self)
    }

    /// The upstream version requests on this transport are built for.
    fn version(&self) -> Version {
        match self {
            Self::MitmH2(_) => Version::HTTP_2,
            #[cfg(feature = "browser-fingerprint")]
            Self::MitmH2Mirror(_) => Version::HTTP_2,
            Self::H3(_) => Version::HTTP_3,
            Self::PlainHttp(_) | Self::MitmH1(_) | Self::PooledH1(_) => Version::HTTP_11,
        }
    }
}

/// Dials a fresh HTTP/3 upstream connection.
pub(crate) type H3DialFn = Arc<
    dyn Fn() -> BoxFuture<'static, Result<kage_quic::h3::SendRequest, ProxyError>> + Send + Sync,
>;

/// Dials the TCP transport that replaces an HTTP/3 one; `None` while the route in force carries
/// QUIC.
pub(crate) type H3TcpDialFn = Arc<
    dyn Fn() -> BoxFuture<'static, Result<Option<UpstreamTransport>, ProxyError>> + Send + Sync,
>;

/// An HTTP/3 upstream: the live sender plus how to dial another one, or its TCP replacement.
pub(crate) struct H3Upstream {
    pub(crate) sender: AsyncMutex<Option<kage_quic::h3::SendRequest>>,
    pub(crate) dial: H3DialFn,
    tcp: AsyncMutex<Option<UpstreamTransport>>,
    tcp_dial: H3TcpDialFn,
}

impl H3Upstream {
    pub(crate) fn new(
        sender: kage_quic::h3::SendRequest,
        dial: H3DialFn,
        tcp_dial: H3TcpDialFn,
    ) -> Self {
        Self {
            sender: AsyncMutex::new(Some(sender)),
            dial,
            tcp: AsyncMutex::new(None),
            tcp_dial,
        }
    }

    /// The TCP transport requests take once the QUIC connection closed and the route in force
    /// cannot carry another; `None`: HTTP/3.
    async fn tcp(&self) -> Result<Option<UpstreamTransport>, ProxyError> {
        let open = |s: &kage_quic::h3::SendRequest| !s.is_closed();
        if self.sender.lock().await.as_ref().is_some_and(open) {
            return Ok(None);
        }
        // Held across the dial: concurrent requests wait for this one connection.
        let mut tcp = self.tcp.lock().await;
        if tcp.is_none() {
            *tcp = (self.tcp_dial)().await?;
        }
        Ok(tcp.clone())
    }

    /// The live sender, redialed once when the connection closed.
    pub(crate) async fn sender(&self) -> Result<kage_quic::h3::SendRequest, ProxyError> {
        let mut guard = self.sender.lock().await;
        if let Some(s) = guard.as_ref()
            && !s.is_closed()
        {
            return Ok(s.clone());
        }
        let fresh = (self.dial)().await?;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }
}

/// The hyper HTTP/2 upstream sender.
pub(crate) type HyperH2Sender = hyper::client::conn::http2::SendRequest<HttpBody>;
/// The fingerprint-mirroring `http2` upstream sender.
#[cfg(feature = "browser-fingerprint")]
pub(crate) type MirrorH2Sender = http2::client::SendRequest<Bytes>;

/// Dials a fresh HTTP/2 upstream connection for the same client connection.
pub(crate) type H2DialFn<S> =
    Arc<dyn Fn() -> BoxFuture<'static, Result<S, ProxyError>> + Send + Sync>;

/// An HTTP/2 upstream: the live sender tagged with its dial generation, plus how to dial another.
pub(crate) struct H2Upstream<S> {
    live: AsyncMutex<(u64, S)>,
    dial: H2DialFn<S>,
}

impl<S: Clone> H2Upstream<S> {
    pub(crate) fn new(sender: S, dial: H2DialFn<S>) -> Self {
        Self {
            live: AsyncMutex::new((0, sender)),
            dial,
        }
    }

    /// The live sender and its generation.
    pub(crate) async fn current(&self) -> (u64, S) {
        self.live.lock().await.clone()
    }

    /// Replaces generation `seen` with a fresh dial; when another request already redialed,
    /// returns that sender instead of dialing again.
    pub(crate) async fn redial(&self, seen: u64) -> Result<S, ProxyError> {
        // Held across the dial: concurrent failures wait for this one connection.
        let mut live = self.live.lock().await;
        if live.0 == seen {
            let fresh = (self.dial)().await?;
            *live = (seen + 1, fresh);
        }
        Ok(live.1.clone())
    }
}

/// Dials a fresh HTTP/1.1 upstream connection for the same client connection.
pub(crate) type H1DialFn = Arc<
    dyn Fn() -> BoxFuture<
            'static,
            Result<hyper::client::conn::http1::SendRequest<HttpBody>, ProxyError>,
        > + Send
        + Sync,
>;

/// An HTTP/1.1 MITM/tunnel upstream: the live sender plus an optional redial callback.
pub(crate) struct H1Upstream {
    pub(crate) sender: AsyncMutex<Option<hyper::client::conn::http1::SendRequest<HttpBody>>>,
    pub(crate) dial: Option<H1DialFn>,
}

impl H1Upstream {
    pub(crate) fn new(
        sender: hyper::client::conn::http1::SendRequest<HttpBody>,
        dial: Option<H1DialFn>,
    ) -> Self {
        Self {
            sender: AsyncMutex::new(Some(sender)),
            dial,
        }
    }
}

/// Idle plain HTTP/1.1 upstream connections kept per client connection.
pub(crate) const H1_POOL_MAX_IDLE: usize = 8;

/// What a pooled connection reaches: `(scheme, host:port, upstream proxy URL)`.
pub(crate) type H1Key = (String, String, Option<String>);

/// A pooled connection and, when its pool serves several targets, whose it is.
type H1Conn = (
    hyper::client::conn::http1::SendRequest<HttpBody>,
    Option<Arc<ServerConn>>,
);

struct H1Slot {
    key: H1Key,
    conn: H1Conn,
}

/// Plain HTTP/1.1 upstream connections of one client connection. A connection is lent out
/// only while ready (its previous response fully read), so a long response never blocks
/// another request; the lock is never held across an await.
#[derive(Default)]
pub(crate) struct H1Pool {
    idle: std::sync::Mutex<Vec<H1Slot>>,
}

impl H1Pool {
    /// A ready, open connection for `key` (most recent first); closed ones are dropped.
    pub(crate) fn take(&self, key: &H1Key) -> Option<H1Conn> {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        idle.retain(|s| !s.conn.0.is_closed());
        let i = idle
            .iter()
            .rposition(|s| &s.key == key && s.conn.0.is_ready())?;
        Some(idle.remove(i).conn)
    }

    /// Keeps `conn` for reuse once its response is read; the oldest goes past the cap.
    pub(crate) fn put(&self, key: H1Key, conn: H1Conn) {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        idle.push(H1Slot { key, conn });
        if idle.len() > H1_POOL_MAX_IDLE {
            idle.remove(0);
        }
    }
}

/// MITM HTTP/1.1 to one fixed target for a multiplexed client (HTTP/3): each request takes a
/// ready pooled connection or dials another, so a long response never blocks another stream.
pub(crate) struct PooledH1 {
    pub(crate) idle: H1Pool,
    /// The key under the upstream route in force: a connection of an older route is not reused.
    pub(crate) key: H1KeyFn,
    pub(crate) dial: PooledH1DialFn,
}

/// Names the connection a request needs now.
pub(crate) type H1KeyFn = Arc<dyn Fn() -> Result<H1Key, ProxyError> + Send + Sync>;

/// Dials a fresh HTTP/1.1 upstream connection and names it by the route it took.
pub(crate) type PooledH1DialFn = Arc<
    dyn Fn() -> BoxFuture<
            'static,
            Result<(H1Key, hyper::client::conn::http1::SendRequest<HttpBody>), ProxyError>,
        > + Send
        + Sync,
>;

impl PooledH1 {
    pub(crate) async fn send(
        &self,
        req: Request<HttpBody>,
        is_head: bool,
    ) -> Result<Response<hyper::body::Incoming>, ProxyError> {
        let wanted = (self.key)()?;
        let (key, mut sender) = loop {
            match self.idle.take(&wanted) {
                Some((mut s, _)) => {
                    if s.ready().await.is_ok() {
                        break (wanted, s);
                    }
                }
                None => break (self.dial)().await?,
            }
        };
        sender
            .ready()
            .await
            .map_err(|e| crate::detect::map_hyper_error(&e, is_head))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| crate::detect::map_hyper_error(&e, is_head))?;
        if !is_upstream_close(&resp) {
            self.idle.put(key, (sender, None));
        }
        Ok(resp)
    }
}

/// Ends a flow the breakpoint dropped: addons see it fail (`request_error`, which releases
/// their per-flow state) and the client gets an empty `502`.
async fn dropped(addons: &[Arc<dyn Addon>], flow: &Flow) -> Response<HttpBody> {
    let err = ProxyError::Other("dropped by breakpoint".to_owned());
    run_request_error(addons, flow, &err).await;
    empty_response(StatusCode::BAD_GATEWAY)
}

/// Ends a flow whose upstream failed: addons see the error, the client a `502` (`407` when the
/// upstream proxy wants credentials).
async fn upstream_failed(
    addons: &[Arc<dyn Addon>],
    flow: &Flow,
    err: &ProxyError,
) -> Response<HttpBody> {
    run_request_error(addons, flow, err).await;
    if err.kind() == ProxyErrorKind::ProxyAuthRequired {
        return proxy_auth_required_response();
    }
    empty_response(StatusCode::BAD_GATEWAY)
}

/// Core HTTP request/response MITM pipeline (go-mitmproxy `attacker.attack`).
pub(crate) async fn forward_flow(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    transport: UpstreamTransport,
    default_scheme: &str,
    fallback_host: &str,
    req: Request<RecvBody>,
) -> Response<HttpBody> {
    let client_version = req.version();
    let flow_req = build_flow_request(&req, default_scheme, fallback_host);
    // Extensions carry hyper's original header case (`preserve_header_case`) to the upstream h1
    // client.
    let (parts, incoming_body) = req.into_parts();
    let client_extensions = parts.extensions;
    let flow = Flow::new(Arc::clone(&conn_ctx), flow_req);
    let mut done_guard = Some(FlowDoneGuard(flow.done()));
    conn_ctx.flow_count.fetch_add(1, Ordering::Relaxed);

    let orig_host = uri_host_port(&flow.request.url).to_owned();
    let orig_scheme = flow.request.url.scheme().cloned();
    let addons = core.addons_snapshot();
    let bp = core.breakpoint_snapshot();

    // 1. Requestheaders hook.
    let (mut flow, short_circuit) = run_request_headers(&addons, flow).await;
    if short_circuit {
        let resp = flow
            .response
            .clone()
            .unwrap_or_else(|| FlowResponse::new(200, Headers::new()));
        return build_client_response(&flow.request.method, resp, None, None, None, client_version);
    }

    if core.stealth {
        stealth::apply(&mut flow.request);
    }

    // 2. Buffer request body up to exact StreamLargeBodies (5 MiB) threshold.
    let mut req_body_stream: Option<BodyStream> = None;
    let mut req_stream_trailers: Option<SharedTrailers> = None;
    let mut buffered_req_body: Option<Vec<u8>> = None;

    if !flow.stream {
        match buffer_body_up_to_limit(incoming_body, core.stream_large_bodies).await {
            Ok(BufferedOrStream::Buffered { body, trailers }) => {
                flow.request.body = body;
                flow.request.trailers = trailers.map(|t| Headers::from_http_headers(&t));
                let (next_flow, sc) = run_request_hook(&addons, flow).await;
                flow = next_flow;
                if sc {
                    let resp = flow
                        .response
                        .clone()
                        .unwrap_or_else(|| FlowResponse::new(200, Headers::new()));
                    return build_client_response(
                        &flow.request.method,
                        resp,
                        None,
                        None,
                        None,
                        client_version,
                    );
                }
                if let Some(bp) = &bp
                    && bp.request(&mut flow).await == Verdict::Drop
                {
                    return dropped(&addons, &flow).await;
                }
                buffered_req_body = Some(flow.request.body.clone());
            }
            Ok(BufferedOrStream::Streamed { stream, trailers }) => {
                flow.stream = true;
                req_body_stream = Some(stream);
                req_stream_trailers = Some(trailers);
            }
            Err(err) => {
                run_request_error(&addons, &flow, &err).await;
                return empty_response(StatusCode::BAD_GATEWAY);
            }
        }
    } else {
        let shared = new_shared_trailers();
        req_body_stream = Some(incoming_to_stream(incoming_body, Arc::clone(&shared)));
        req_stream_trailers = Some(shared);
    }

    // 3. StreamRequestModifier hook (called exactly once per flow).
    // A fully buffered body is kept (refcounted) so an unprocessed HTTP/2 request can be resent.
    let buffered_req_trailers = flow
        .request
        .trailers
        .as_ref()
        .filter(|t| !t.is_empty())
        .map(Headers::to_http_headers);
    let (outgoing_body, replay): (HttpBody, Option<Bytes>) = if let Some(mut s) = req_body_stream {
        for addon in &addons {
            s = addon.stream_request_modifier(&flow, s);
        }
        (
            stream_to_http_body_with_trailers(s, req_stream_trailers, None),
            None,
        )
    } else if addons.is_empty() {
        let body = Bytes::from(buffered_req_body.unwrap_or_default());
        (
            full_body_with_trailers(body.clone(), buffered_req_trailers),
            Some(body),
        )
    } else {
        let mut s = single_chunk_stream(buffered_req_body.unwrap_or_default());
        for addon in &addons {
            s = addon.stream_request_modifier(&flow, s);
        }
        // A body of one chunk, as it is unless an addon splits it, is not copied.
        let mut collected = BytesMut::new();
        let mut exceeded = false;
        while let Some(item) = s.next().await {
            match item {
                Ok(chunk) => {
                    if collected.is_empty() {
                        collected = chunk.into();
                    } else {
                        collected.extend_from_slice(&chunk);
                    }
                    if collected.len() >= core.stream_large_bodies {
                        exceeded = true;
                        break;
                    }
                }
                Err(err) => {
                    run_request_error(&addons, &flow, &err).await;
                    return empty_response(StatusCode::BAD_GATEWAY);
                }
            }
        }
        if exceeded {
            let shared = buffered_req_trailers.map(|t| Arc::new(std::sync::Mutex::new(Some(t))));
            (
                stream_to_http_body_with_trailers(
                    prepend_stream(collected.into(), s),
                    shared,
                    None,
                ),
                None,
            )
        } else {
            let body = collected.freeze();
            (
                full_body_with_trailers(body.clone(), buffered_req_trailers),
                Some(body),
            )
        }
    };

    // 4. Decide separate client vs connection client.
    let use_separate = flow.use_separate_client
        || uri_host_port(&flow.request.url) != orig_host
        || flow.request.url.scheme() != orig_scheme.as_ref();

    let is_head = flow.request.method.eq_ignore_ascii_case("HEAD");
    flow.timings.upstream_start = Some(std::time::Instant::now());
    let (transport, version) = if use_separate {
        (transport, Version::HTTP_11)
    } else {
        match transport.current().await {
            Ok(t) => {
                let version = t.version();
                (t, version)
            }
            Err(err) => return upstream_failed(&addons, &flow, &err).await,
        }
    };
    let use_h2 = version != Version::HTTP_11;

    let outgoing_req = match build_outgoing_request(&flow.request, outgoing_body, version) {
        Ok(mut r) => {
            if !use_h2 {
                r.extensions_mut().extend(client_extensions);
            }
            r
        }
        Err(err) => {
            run_request_error(&addons, &flow, &err).await;
            return empty_response(StatusCode::BAD_GATEWAY);
        }
    };

    if !addons.is_empty() {
        flow.upstream = Some(upstream_head(&outgoing_req));
    }
    // 5. Send upstream.
    let upstream_res = if use_separate {
        send_separate_upstream(&core, &conn_ctx, &flow.request, outgoing_req).await
    } else {
        let res = send_on_transport(
            &core,
            &conn_ctx,
            &transport,
            &flow.request,
            outgoing_req,
            replay,
        )
        .await;
        res.map(|r| (r, conn_ctx.server_addr()))
    };

    let (proxy_res, peer) = match upstream_res {
        Ok(r) => r,
        Err(err) => return upstream_failed(&addons, &flow, &err).await,
    };
    flow.timings.response_headers = Some(std::time::Instant::now());

    // 6. Populate FlowResponse and run Responseheaders hook.
    if core.upstream_h3() != crate::UpstreamH3::Off
        && flow.request.url.scheme_str() == Some("https")
    {
        let authority = crate::altsvc::key(
            crate::detect::uri_hostname(&flow.request.url),
            flow.request.url.port_u16().unwrap_or(443),
        );
        for v in proxy_res.headers().get_all(http::header::ALT_SVC) {
            if let Ok(v) = v.to_str() {
                core.alt_svc.learn(&authority, v);
            }
        }
    }
    let upstream_close = is_upstream_close(&proxy_res);
    let mut resp_headers = Headers::from_http_headers(proxy_res.headers());
    // When an HTTP/1.1 upstream signals `Connection: close`, record `flow_resp.close = true`
    // and strip the `"close"` token from `resp_headers` (removing the header if empty) so
    // addons/recordings see the connection-independent headers, while
    // `build_client_response` still emits `Connection: close` to the client via `resp.close`.
    if upstream_close && !matches!(proxy_res.version(), Version::HTTP_2 | Version::HTTP_3) {
        strip_connection_close_header(&mut resp_headers);
    }
    let status_code = proxy_res.status().as_u16();
    if !addons.is_empty() {
        flow.received = Some(ReceivedHead {
            status: status_code,
            headers: proxy_res.headers().clone(),
            peer,
        });
    }
    let mut flow_resp = FlowResponse::new(status_code, resp_headers);
    flow_resp.close = upstream_close;
    flow.response = Some(flow_resp);

    let (mut flow, short_circuit) = run_response_headers(&addons, flow).await;
    if short_circuit {
        let resp = flow
            .response
            .clone()
            .unwrap_or_else(|| FlowResponse::new(status_code, Headers::new()));
        return build_client_response(&flow.request.method, resp, None, None, None, client_version);
    }

    // 7. Detect SSE (`Content-Type` contains `text/event-stream`, ASCII case-insensitive),
    // only when the response is allowed to carry a body (never for HEAD / 1xx / 204 / 304).
    let effective_status = flow
        .response
        .as_ref()
        .map_or(status_code, |r| r.status_code);
    let body_allowed = !is_head && body_allowed_for_status(effective_status);
    let is_sse = body_allowed
        && flow.response.as_ref().is_some_and(|r| {
            r.header
                .get("Content-Type")
                .to_ascii_lowercase()
                .contains("text/event-stream")
        });
    if is_sse {
        flow.stream = true;
        flow.sse = Some(Arc::new(SseData::new()));
        flow = run_sse_start(&addons, flow).await;
    }

    // 8. Buffer response body (unless stream) up to StreamLargeBodies (5 MiB).
    let upstream_body = proxy_res.into_body();
    let mut resp_stream: Option<BodyStream> = None;
    let mut resp_stream_trailers: Option<SharedTrailers> = None;

    if !body_allowed {
        flow.stream = false;
        if let Some(resp) = flow.response.as_mut() {
            resp.body = Some(Vec::new());
        }
        flow.timings.response_done = flow.timings.response_headers;
        if let Some(bp) = &bp
            && bp.response(&mut flow).await == Verdict::Drop
        {
            return dropped(&addons, &flow).await;
        }
        flow = run_response_hook(&addons, flow).await;
    } else if !flow.stream {
        match buffer_body_up_to_limit(upstream_body, core.stream_large_bodies).await {
            Ok(BufferedOrStream::Buffered { body, trailers }) => {
                if let Some(resp) = flow.response.as_mut() {
                    resp.body = Some(body);
                    resp.trailers = trailers.map(|t| Headers::from_http_headers(&t));
                }
                flow.timings.response_done = Some(std::time::Instant::now());
                if let Some(bp) = &bp
                    && bp.response(&mut flow).await == Verdict::Drop
                {
                    return dropped(&addons, &flow).await;
                }
                flow = run_response_hook(&addons, flow).await;
            }
            Ok(BufferedOrStream::Streamed { stream, trailers }) => {
                flow.stream = true;
                resp_stream = Some(stream);
                resp_stream_trailers = Some(trailers);
            }
            Err(err) => {
                run_request_error(&addons, &flow, &err).await;
                return empty_response(StatusCode::BAD_GATEWAY);
            }
        }
    } else {
        let shared = new_shared_trailers();
        resp_stream = Some(incoming_to_stream(upstream_body, Arc::clone(&shared)));
        resp_stream_trailers = Some(shared);
    }

    // 9. Wrap SSE stream and apply StreamResponseModifier.
    let method = flow.request.method.clone();
    let (resp_meta, final_stream, stream_done_guard) = if let Some(mut s) = resp_stream {
        let flow = Arc::new(flow);
        if is_sse {
            s = Box::pin(SseBodyStream::new(s, Arc::clone(&flow), addons.clone()));
        }
        for addon in &addons {
            s = addon.stream_response_modifier(&flow, s);
        }
        // Move FlowDoneGuard into the returned streaming body so `flow.done()` fires only when
        // the stream actually ends or drops.
        (flow.response.clone(), Some(s), done_guard.take())
    } else {
        // Addons see the buffered body on the flow, then it goes to the client without a copy.
        for addon in &addons {
            let _ = addon.stream_response_modifier(&flow, Box::pin(futures_util::stream::empty()));
        }
        (flow.response, None, None)
    };

    build_client_response(
        &method,
        resp_meta.unwrap_or_else(|| FlowResponse::new(status_code, Headers::new())),
        final_stream,
        resp_stream_trailers,
        stream_done_guard,
        client_version,
    )
}

#[cfg(test)]
mod pooled_h1_tests {
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use http_body_util::BodyExt as _;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[tokio::test]
    async fn a_streaming_response_does_not_block_the_next_request() {
        let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = ln.local_addr().expect("addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&accepts);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = ln.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    loop {
                        let mut buf = vec![0u8; 4096];
                        let mut head = Vec::new();
                        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                            let Ok(n) = s.read(&mut buf).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            head.extend_from_slice(&buf[..n]);
                        }
                        if head.starts_with(b"GET /slow") {
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
                                .await;
                            // Held open: the response never ends.
                            tokio::time::sleep(Duration::from_secs(3600)).await;
                            return;
                        }
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                });
            }
        });
        let route = Arc::new(std::sync::Mutex::new(None));
        let key: H1KeyFn = {
            let route = Arc::clone(&route);
            Arc::new(move || {
                let proxy_url: Option<String> = route.lock().expect("route").clone();
                Ok(("https".to_owned(), addr.to_string(), proxy_url))
            })
        };
        let named = Arc::clone(&key);
        let dial: PooledH1DialFn = Arc::new(move || {
            let key = named();
            Box::pin(async move {
                let s = TcpStream::connect(addr)
                    .await
                    .map_err(|e| ProxyError::UpstreamDial(e.to_string()))?;
                let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s))
                    .await
                    .map_err(|e| ProxyError::UpstreamDial(e.to_string()))?;
                tokio::spawn(conn);
                Ok((key?, sender))
            })
        });
        let pooled = PooledH1 {
            idle: H1Pool::default(),
            key,
            dial,
        };
        let get = |path: &str| {
            Request::get(path)
                .header("host", "x")
                .body(empty_body())
                .expect("request")
        };
        let slow = pooled.send(get("/slow"), false).await.expect("slow");
        assert_eq!(slow.status(), StatusCode::OK);
        let fast = tokio::time::timeout(Duration::from_secs(2), pooled.send(get("/fast"), false))
            .await
            .expect("not blocked by the streaming response")
            .expect("fast");
        assert_eq!(fast.status(), StatusCode::OK);
        assert_eq!(accepts.load(Ordering::SeqCst), 2);
        fast.collect().await.expect("read to its end");

        // The idle connection serves its own route only.
        let dials = [
            (Some("socks5h://127.0.0.1:1".to_owned()), 3),
            (Some("socks5h://127.0.0.1:1".to_owned()), 3),
            (None, 3),
        ];
        for (proxy_url, want) in dials {
            *route.lock().expect("route") = proxy_url.clone();
            let resp = pooled.send(get("/fast"), false).await.expect("fast");
            resp.collect().await.expect("read to its end");
            assert_eq!(accepts.load(Ordering::SeqCst), want, "{proxy_url:?}");
        }
        drop(slow);
    }
}

//! Proxy entry listener, CONNECT dispatch, and lifecycle.

use std::convert::Infallible;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use http::uri::Authority;
use http::{Method, Request, Response, StatusCode, Uri};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::debug;

use crate::addon::Addon;
use crate::ca::SelfSignCa;
use crate::connection::{ClientConn, ConnContext, ServerConn, TunnelDial};
use crate::detect::{
    DEFAULT_STREAM_LARGE_BODIES, DIRECT_REQUEST_BODY, HelloScan, MAX_HELLO_RECORDS, is_tls,
    is_websocket_plain, proto_string, scan_client_hello,
};
use crate::error::ProxyError;
use crate::flow::{Flow, FlowDoneGuard, FlowRequest, FlowResponse, Headers};
use crate::forward::{
    H1DialFn, H1Upstream, HttpBody, ProxyCore, RecvBody, UpstreamTarget, UpstreamTransport,
    build_client_response, empty_body, empty_response, forward_flow, full_body, handle_https_mitm,
    spawn_upstream_conn,
};
use crate::upstream::{BoxUpstreamIo, PrefixedStream, UpstreamProxyFn, UpstreamRequestInfo};
use crate::websocket::handle_plain_ws;

/// Request summary passed to the `should_intercept` rule.
#[derive(Debug, Clone)]
pub struct InterceptRequestInfo {
    pub method: String,
    pub host: String,
    /// The `CONNECT` target in authority form.
    pub url: Uri,
}

/// Callback deciding whether a `CONNECT` tunnel should be MITM-intercepted (`true`) or
/// blindly tunneled (`false`).
pub type ShouldInterceptFn = Arc<dyn Fn(&InterceptRequestInfo) -> bool + Send + Sync>;

/// Callback of [`Proxy::set_host_routes`].
pub type HostRoutesFn = Arc<dyn Fn() -> bool + Send + Sync>;

/// Configuration options for [`Proxy`].
#[derive(Clone)]
pub struct ProxyOptions {
    /// Listen address (e.g. `"127.0.0.1:8788"` or `"127.0.0.1:0"`).
    pub addr: String,
    /// Body size threshold (`>=` switches flow to stream mode). Defaults to `5 << 20` (5 MiB).
    pub stream_large_bodies: usize,
    /// Skip upstream TLS certificate verification (`true` in kage).
    pub ssl_insecure: bool,
    /// Directory of the CA files ([`crate::CA_KEY_FILE`], [`crate::CA_CERT_FILE`]). `None`
    /// creates an in-memory CA.
    pub ca_root_path: Option<PathBuf>,
    /// Optional static upstream proxy URL (ignored if `set_upstream_proxy` is set).
    pub upstream: Option<String>,
    /// Asked where every upstream connection may go before dialing; `None` dials directly.
    /// See `ProxyError::Blocked` for refusals; a pinned route also applies through an upstream
    /// proxy (the proxy is asked for each pinned IP, never the name).
    pub scope_gate: Option<Arc<dyn kage_scope::ScopeGate>>,
    /// When requests of HTTP/1 and HTTP/2 clients go upstream over HTTP/3.
    pub upstream_h3: crate::UpstreamH3,
    /// Rewrites scanner User-Agents and mirrors a browser TLS/HTTP-2 profile for non-browser
    /// clients. Off by default; the server opts in.
    pub stealth: bool,
}

impl Default for ProxyOptions {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1:8788".to_owned(),
            stream_large_bodies: DEFAULT_STREAM_LARGE_BODIES,
            ssl_insecure: true,
            ca_root_path: None,
            upstream: None,
            scope_gate: None,
            upstream_h3: crate::UpstreamH3::Off,
            stealth: false,
        }
    }
}

impl fmt::Debug for ProxyOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyOptions")
            .field("addr", &self.addr)
            .field("stream_large_bodies", &self.stream_large_bodies)
            .field("ssl_insecure", &self.ssl_insecure)
            .field("ca_root_path", &self.ca_root_path)
            .field("upstream", &self.upstream)
            .field("scope_gate", &self.scope_gate.is_some())
            .field("upstream_h3", &self.upstream_h3)
            .field("stealth", &self.stealth)
            .finish()
    }
}

/// kage's MITM proxy server (`kage-engine`).
pub struct Proxy {
    opts: ProxyOptions,
    pub(crate) core: Arc<ProxyCore>,
    shutdown: watch::Sender<bool>,
    bound_addr: std::sync::RwLock<Option<SocketAddr>>,
}

impl Proxy {
    /// Creates a new proxy, initializing or loading the self-signed CA.
    pub fn new(mut opts: ProxyOptions) -> Result<Arc<Self>, ProxyError> {
        if opts.stream_large_bodies == 0 {
            opts.stream_large_bodies = DEFAULT_STREAM_LARGE_BODIES;
        }
        let ca = match &opts.ca_root_path {
            Some(dir) => Arc::new(SelfSignCa::open(dir)?),
            None => Arc::new(SelfSignCa::new_memory()?),
        };
        let static_upstream = match &opts.upstream {
            Some(raw) if !raw.trim().is_empty() => {
                Some(url::Url::parse(raw.trim()).map_err(|e| {
                    ProxyError::UpstreamDial(format!("parse upstream {raw:?}: {e}"))
                })?)
            }
            _ => None,
        };
        let core = Arc::new(ProxyCore {
            ca,
            tls: std::sync::RwLock::new(Arc::new(if opts.ssl_insecure {
                crate::upstream::UpstreamTlsPolicy::insecure()
            } else {
                crate::upstream::UpstreamTlsPolicy::new(true, Vec::new(), Vec::new())
            })),
            invisible: std::sync::atomic::AtomicBool::new(false),
            stream_large_bodies: opts.stream_large_bodies,
            addons: std::sync::RwLock::new(Vec::new()),
            should_intercept: std::sync::RwLock::new(None),
            breakpoint: std::sync::RwLock::new(None),
            upstream_proxy: std::sync::RwLock::new(None),
            host_routes: std::sync::RwLock::new(None),
            static_upstream,
            scope_gate: opts.scope_gate.clone(),
            upstream_h3: std::sync::RwLock::new(opts.upstream_h3),
            alt_svc: crate::altsvc::AltSvcCache::default(),
            direct_tcp: std::sync::RwLock::new(None),
            allow_tunnel_h3: std::sync::atomic::AtomicBool::new(true),
            stealth: opts.stealth,
        });
        let (shutdown, _) = watch::channel(false);
        Ok(Arc::new(Self {
            opts,
            core,
            shutdown,
            bound_addr: std::sync::RwLock::new(None),
        }))
    }

    /// Registers an addon hook implementation.
    pub fn add_addon(&self, addon: Arc<dyn Addon>) {
        self.core
            .addons
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .push(addon);
    }

    /// Sets (or clears with `None`) the breakpoint that may hold buffered flows.
    pub fn set_breakpoint(&self, bp: Option<Arc<dyn crate::breakpoint::Breakpoint>>) {
        *self
            .core
            .breakpoint
            .write()
            .unwrap_or_else(|e| e.into_inner()) = bp;
    }

    /// Sets the `CONNECT` interception predicate (default: intercept all).
    pub fn set_should_intercept_rule(&self, rule: ShouldInterceptFn) {
        *self
            .core
            .should_intercept
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(rule);
    }

    /// Sets the dynamic upstream proxy selector (`None` = direct dial, never reads env).
    pub fn set_upstream_proxy(&self, func: UpstreamProxyFn) {
        *self
            .core
            .upstream_proxy
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(func);
    }

    /// Tells whether some host name may belong into a tunnel that its IP does not go to. While
    /// one does, a connection to an IP must not go out before its TLS name is known: a `CONNECT`
    /// is answered before its upstream is dialed (a failed dial closes it instead of a `502`),
    /// and a tunnel whose client never completes its hello is closed, not relayed.
    pub fn set_host_routes(&self, func: HostRoutesFn) {
        *self
            .core
            .host_routes
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(func);
    }

    /// Replaces the upstream TLS policy (verification, extra CAs, client certificates); new
    /// upstream connections use it.
    pub fn set_upstream_tls(&self, policy: crate::upstream::UpstreamTlsPolicy) {
        *self.core.tls.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(policy);
    }

    /// The upstream TLS policy in force.
    pub fn upstream_tls(&self) -> Arc<crate::upstream::UpstreamTlsPolicy> {
        self.core.tls_policy()
    }

    /// Turns invisible proxying on the main port on or off (see [`ProxyOptions`]).
    pub fn set_invisible(&self, on: bool) {
        self.core.invisible.store(on, Ordering::Relaxed);
    }

    /// Sets when HTTP/1 and HTTP/2 clients' requests go upstream over HTTP/3.
    pub fn set_upstream_h3(&self, policy: crate::UpstreamH3) {
        *self
            .core
            .upstream_h3
            .write()
            .unwrap_or_else(|e| e.into_inner()) = policy;
    }

    /// Sets (or clears) a custom outbound TCP dialer for direct and upstream-proxy connections
    /// (e.g. macOS `--tun` sockets bound to the host's physical interface).
    pub fn set_direct_tcp_dialer(&self, dial: Option<crate::upstream::DirectTcpDialFn>) {
        *self
            .core
            .direct_tcp
            .write()
            .unwrap_or_else(|e| e.into_inner()) = dial;
    }

    /// Enables or disables outbound `--upstream-h3` upgrades (disabled while macOS `--tun` is
    /// active so unbound UDP/QUIC sockets cannot self-loop into `utunN`).
    pub fn set_allow_tunnel_h3(&self, allow: bool) {
        self.core.allow_tunnel_h3.store(allow, Ordering::Relaxed);
    }

    /// Returns the CA used for MITM leaf signing.
    pub fn ca(&self) -> &Arc<SelfSignCa> {
        &self.core.ca
    }

    /// Returns the bound listener address once started.
    pub fn bound_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.read().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn shutdown_rx(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// Signals the accept loop to stop (used in tests and clean shutdown).
    pub fn close(&self) {
        self.shutdown.send_replace(true);
    }

    /// Binds `opts.addr` and runs the proxy accept loop until [`Self::close`] is called.
    pub async fn start(self: &Arc<Self>) -> Result<(), ProxyError> {
        let addr = if self.opts.addr.is_empty() {
            "127.0.0.1:80".to_owned()
        } else if self.opts.addr.starts_with(':') {
            format!("0.0.0.0{}", self.opts.addr)
        } else {
            self.opts.addr.clone()
        };
        let listener = TcpListener::bind(&addr).await?;
        self.serve_listener(listener).await
    }

    /// Runs the accept loop on a pre-bound [`TcpListener`].
    pub async fn serve_listener(self: &Arc<Self>, listener: TcpListener) -> Result<(), ProxyError> {
        if let Ok(local) = listener.local_addr() {
            *self.bound_addr.write().unwrap_or_else(|e| e.into_inner()) = Some(local);
        }
        self.accept(listener, None).await;
        Ok(())
    }

    /// Serves `listener` as another port of this proxy, whose clients all are `source`
    /// ([`ClientConn::source`]). It is for clients that cannot name themselves: a browser sends
    /// `Proxy-Authorization` only after a `407`, an app on a phone never. Ends with the proxy or
    /// when the future is dropped; connections already open go on.
    pub async fn serve_tagged(&self, listener: TcpListener, source: Arc<str>) {
        self.accept(listener, Some(source)).await;
    }

    async fn accept(&self, listener: TcpListener, source: Option<Arc<str>>) {
        let mut shutdown_rx = self.shutdown.subscribe();
        loop {
            if *shutdown_rx.borrow() {
                return;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        return;
                    }
                }
                res = listener.accept() => {
                    let (stream, remote) = match res {
                        Ok(pair) => pair,
                        Err(err) => {
                            debug!("proxy accept error: {err}");
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let (core, source) = (Arc::clone(&self.core), source.clone());
                    tokio::spawn(async move {
                        handle_client_connection(core, stream, remote, source).await;
                    });
                }
            }
        }
    }
}

/// Future of a [`TunnelDialFn`].
pub type TunnelDialFuture = Pin<Box<dyn Future<Output = Result<BoxUpstreamIo, ProxyError>> + Send>>;

/// Dials a tunnel's target again the way its front end dialed it (gate, pacing): used for the
/// TLS fallback after a failed mirrored handshake and for `wss` upgrades inside the tunnel.
/// With a [`RouteHint`] the dial goes that route instead of the one the address picks.
pub type TunnelDialFn = Arc<dyn Fn(Option<RouteHint>) -> TunnelDialFuture + Send + Sync>;

/// The route a tunnel's TLS name picks when it differs from the dialed address's: through
/// this upstream proxy, or direct (`None`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteHint(pub Option<url::Url>);

/// What [`Proxy::serve_tunnel`] did with a connection.
pub enum TunnelOutcome<C> {
    /// Served as intercepted HTTP or HTTPS; its exchanges went through the addons.
    Handled,
    /// Not intercepted, or not HTTP: the caller relays these streams. `client` replays the
    /// bytes already read from it.
    Opaque {
        client: PrefixedStream<C>,
        upstream: BoxUpstreamIo,
    },
}

impl Proxy {
    /// Serves a client connection that already reached `authority` through another front end
    /// (a SOCKS5 CONNECT, a transparent redirect), with `upstream` dialed to it: TLS is
    /// intercepted like a CONNECT tunnel, plain HTTP/1 requests are proxied over `upstream`
    /// (whatever their `Host`), anything else (plain WebSocket, server-first protocols that
    /// send nothing within [`TUNNEL_PEEK_TIMEOUT`]) is handed back for relaying. Addons see
    /// the tunnel as a CONNECT request with `connect_headers` (e.g. a `Proxy-Authorization`
    /// built from SOCKS5 credentials). Re-dials (mirrored-TLS fallback, `wss` upgrades) go to
    /// `authority` through `dial`, whatever the request's `Host` says.
    pub async fn serve_tunnel<C>(
        &self,
        client: C,
        remote: Option<SocketAddr>,
        authority: String,
        connect_headers: Headers,
        upstream: BoxUpstreamIo,
        dial: TunnelDialFn,
    ) -> TunnelOutcome<C>
    where
        C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        serve_tunnel_core(
            Arc::clone(&self.core),
            client,
            remote,
            authority,
            connect_headers,
            upstream,
            dial,
        )
        .await
    }
}

/// [`Proxy::serve_tunnel`] on the shared proxy state.
pub(crate) async fn serve_tunnel_core<C>(
    core: Arc<ProxyCore>,
    client: C,
    remote: Option<SocketAddr>,
    authority: String,
    connect_headers: Headers,
    upstream: BoxUpstreamIo,
    dial: TunnelDialFn,
) -> TunnelOutcome<C>
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let client_conn = Arc::new(ClientConn::new(remote));
    let conn_ctx = Arc::new(ConnContext::new(Arc::clone(&client_conn)));
    let connect_url = authority_uri(&authority);
    let mut client = client;
    let mut upstream = upstream;
    let mut initial = Vec::with_capacity(4096);
    let mut server_initial = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut srv_tmp = [0u8; 4096];
    let mut peek_until = tokio::time::Instant::now() + TUNNEL_PEEK_TIMEOUT;
    let by_ip = core.should_intercept(&InterceptRequestInfo {
        method: "CONNECT".to_owned(),
        host: authority.clone(),
        url: connect_url.clone(),
    });
    // A tunnel to an IP (transparent, TUN, `kage run`) is also matched by the name its client
    // asks for in the TLS hello, on any port: host rules (passthrough, `--only`, upstream
    // routes) apply to TLS wherever it runs. Racing `upstream.read` avoids stalling
    // server-first protocols (SSH/SMTP/MySQL); a non-TLS first flight ends the peek at once.
    let (host, _) = crate::detect::split_host_port(&authority);
    let mut server_first = false;
    let sni = if host.parse::<std::net::IpAddr>().is_ok() {
        let peek = if core.has_host_routes() {
            let peek = read_routed_sni(
                &mut client,
                &mut upstream,
                &mut initial,
                &mut server_initial,
            )
            .await;
            // The rest of a short first word gets its time, however late it began.
            peek_until = tokio::time::Instant::now() + TUNNEL_PEEK_TIMEOUT;
            peek
        } else {
            Ok(read_hello_sni(
                &mut client,
                &mut upstream,
                &mut initial,
                &mut server_initial,
                peek_until,
            )
            .await)
        };
        match peek {
            Ok(HelloPeek::Sni(name)) => Some(name),
            Ok(HelloPeek::None) => None,
            Ok(HelloPeek::ServerFirst) => {
                server_first = true;
                None
            }
            Err(err) => {
                debug!("tunnel to {authority} closed: {err}");
                return TunnelOutcome::Handled;
            }
        }
    } else {
        None
    };
    if server_first {
        return TunnelOutcome::Opaque {
            client: PrefixedStream::new(initial, client),
            upstream: wrap_upstream(server_initial, upstream),
        };
    }
    let match_target = rule_target(&authority, sni.as_deref());
    // Resolve host-based upstream routes against SNI (falling back to the dialed IP). When an
    // SNI route picks a different upstream proxy (or `direct`) than the IP dial used, redial
    // through that route so both intercepted and passthrough IP tunnels honor host routes.
    let by_addr = tunnel_route(&authority, None);
    let by_name = tunnel_route(&authority, sni.as_deref());
    let hint = match route_hint(&core, &by_name, &by_addr) {
        Ok(hint) => hint,
        // An unknown route is not a direct one.
        Err(err) => {
            debug!("no upstream for {match_target} ({authority}): {err}");
            return TunnelOutcome::Handled;
        }
    };
    if hint.is_some() {
        // The front end dials again, through the name's route: its pacing and dialer apply.
        drop(upstream);
        match tokio::time::timeout(SNI_REDIAL_TIMEOUT, dial(hint))
            .await
            .unwrap_or_else(|_| {
                Err(ProxyError::UpstreamDial(format!(
                    "dial {authority}: timed out"
                )))
            }) {
            Ok(routed) => upstream = routed,
            Err(err) => {
                debug!("sni-routed upstream dial for {match_target} ({authority}) failed: {err}");
                return TunnelOutcome::Handled;
            }
        }
    }
    let redial: TunnelDialFn = {
        let (core, by_name) = (Arc::clone(&core), by_name.clone());
        Arc::new(move |_| match route_hint(&core, &by_name, &by_addr) {
            Ok(hint) => dial(hint),
            Err(err) => Box::pin(async move { Err(err) }),
        })
    };
    let _ = conn_ctx.tunnel_dial.set(TunnelDial(redial));
    // The rules see both names (`url` keeps the dialed address): a passthrough of either wins.
    let intercept = if match_target == authority {
        by_ip
    } else {
        core.should_intercept(&InterceptRequestInfo {
            method: "CONNECT".to_owned(),
            host: match_target.clone(),
            url: connect_url.clone(),
        })
    };
    conn_ctx.intercept.store(intercept, Ordering::Relaxed);
    if !intercept {
        return TunnelOutcome::Opaque {
            client: PrefixedStream::new(initial, client),
            upstream: wrap_upstream(server_initial, upstream),
        };
    }

    while initial.len() < 3 {
        if initial.is_empty() {
            tokio::select! {
                res = client.read(&mut tmp) => match res {
                    Ok(n) if n > 0 => initial.extend_from_slice(&tmp[..n]),
                    _ => {
                        return TunnelOutcome::Opaque {
                            client: PrefixedStream::new(initial, client),
                            upstream: wrap_upstream(server_initial, upstream),
                        };
                    }
                },
                res = upstream.read(&mut srv_tmp) => {
                    if let Ok(n) = res && n > 0 {
                        server_initial.extend_from_slice(&srv_tmp[..n]);
                    }
                    return TunnelOutcome::Opaque {
                        client: PrefixedStream::new(initial, client),
                        upstream: wrap_upstream(server_initial, upstream),
                    };
                }
                () = tokio::time::sleep_until(peek_until) => {
                    return TunnelOutcome::Opaque {
                        client: PrefixedStream::new(initial, client),
                        upstream: wrap_upstream(server_initial, upstream),
                    };
                }
            }
        } else {
            match tokio::time::timeout_at(peek_until, client.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => initial.extend_from_slice(&tmp[..n]),
                _ => {
                    return TunnelOutcome::Opaque {
                        client: PrefixedStream::new(initial, client),
                        upstream: wrap_upstream(server_initial, upstream),
                    };
                }
            }
        }
    }
    // If client sent only the start of a method name (e.g. "PROP" of "PROPFIND"), read briefly
    // until a non-uppercase byte arrives before checking `looks_like_http1`.
    while !is_tls(&initial) && initial.len() <= 16 && initial.iter().all(u8::is_ascii_uppercase) {
        match tokio::time::timeout(std::time::Duration::from_millis(25), client.read(&mut tmp))
            .await
        {
            Ok(Ok(n)) if n > 0 => initial.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }
    let server_conn = Arc::new(ServerConn::new(
        authority.clone(),
        upstream.local_addr_opt(),
        upstream.peer_addr_opt(),
    ));

    if is_tls(&initial) {
        for addon in core.addons_snapshot() {
            addon.client_connected(&client_conn);
        }
        let disconnect_guard = Arc::new(ClientDisconnectGuard {
            core: Arc::clone(&core),
            client: client_conn,
        });
        run_connect_hooks(
            &core,
            &conn_ctx,
            &authority,
            connect_url.clone(),
            connect_headers,
        )
        .await;
        conn_ctx.set_server_conn(server_conn);
        for addon in core.addons_snapshot() {
            addon.server_connected(&conn_ctx);
        }
        conn_ctx.client_conn.set_tls(true);
        let target = UpstreamTarget {
            route: by_name,
            addr: cert_target(&core, &authority, match_target),
        };
        let prefixed = PrefixedStream::new(initial, client);
        handle_https_mitm(
            core,
            conn_ctx,
            authority,
            prefixed,
            upstream,
            target,
            disconnect_guard,
        )
        .await;
        return TunnelOutcome::Handled;
    }

    if !looks_like_http1(&initial) {
        return TunnelOutcome::Opaque {
            client: PrefixedStream::new(initial, client),
            upstream,
        };
    }
    // A request head split across reads: wait briefly for its end before judging it.
    while initial.len() < 16 * 1024 && crate::detect::find_header_end(&initial).is_none() {
        match tokio::time::timeout(std::time::Duration::from_millis(50), client.read(&mut tmp))
            .await
        {
            Ok(Ok(n)) if n > 0 => initial.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }
    if is_websocket_plain(&initial) || !is_http1_request_line(&initial) {
        return TunnelOutcome::Opaque {
            client: PrefixedStream::new(initial, client),
            upstream,
        };
    }
    for addon in core.addons_snapshot() {
        addon.client_connected(&client_conn);
    }
    let disconnect_guard = Arc::new(ClientDisconnectGuard {
        core: Arc::clone(&core),
        client: client_conn,
    });
    run_connect_hooks(&core, &conn_ctx, &authority, connect_url, connect_headers).await;
    conn_ctx.set_server_conn(server_conn);
    for addon in core.addons_snapshot() {
        addon.server_connected(&conn_ctx);
    }
    let redial = conn_ctx.tunnel_dial();
    let client = PrefixedStream::new(initial, client);
    serve_tunneled_http(
        core,
        conn_ctx,
        authority,
        client,
        upstream,
        redial,
        disconnect_guard,
    )
    .await;
    TunnelOutcome::Handled
}

/// Serves the plain HTTP/1 a client sends in its tunnel to `authority` over `upstream`, the
/// connection dialed (and gated) for it, or one `redial` opens: a `Host` naming another server
/// cannot redirect it.
async fn serve_tunneled_http<C>(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    authority: String,
    client: PrefixedStream<C>,
    upstream: BoxUpstreamIo,
    redial: Option<TunnelDialFn>,
    disconnect_guard: Arc<ClientDisconnectGuard>,
) where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (sender, h1_conn) = match hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .preserve_header_case(true)
        .handshake(TokioIo::new(upstream))
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            debug!("tunneled upstream h1 handshake failed: {err}");
            return;
        }
    };
    spawn_upstream_conn(&core, &conn_ctx, h1_conn);
    let redial_fn: Option<H1DialFn> = redial.map(|dial| {
        let core_r = Arc::clone(&core);
        let ctx_r = Arc::clone(&conn_ctx);
        let auth_r = authority.clone();
        let f: H1DialFn = Arc::new(move || {
            let dial = Arc::clone(&dial);
            let core_r = Arc::clone(&core_r);
            let ctx_r = Arc::clone(&ctx_r);
            let auth_r = auth_r.clone();
            Box::pin(async move {
                let up = dial(None).await?;
                let sc = Arc::new(ServerConn::new(
                    auth_r,
                    up.local_addr_opt(),
                    up.peer_addr_opt(),
                ));
                ctx_r.set_server_conn(sc);
                for addon in core_r.addons_snapshot() {
                    addon.server_connected(&ctx_r);
                }
                let (sender, h1_conn) = hyper::client::conn::http1::Builder::new()
                    .title_case_headers(true)
                    .preserve_header_case(true)
                    .handshake(TokioIo::new(up))
                    .await
                    .map_err(|e| ProxyError::UpstreamDial(format!("tunneled h1 handshake: {e}")))?;
                spawn_upstream_conn(&core_r, &ctx_r, h1_conn);
                Ok(sender)
            })
        });
        f
    });
    let transport = UpstreamTransport::MitmH1(Arc::new(H1Upstream::new(sender, redial_fn)));
    let tunnel_target = conn_ctx
        .must_inspect()
        .then(|| authority.strip_suffix(":80").unwrap_or(&authority).parse())
        .and_then(Result::<http::uri::Authority, _>::ok);
    let service = service_fn(move |mut req: Request<Incoming>| {
        let core = Arc::clone(&core);
        let ctx = Arc::clone(&conn_ctx);
        let transport = transport.clone();
        let authority = authority.clone();
        let guard = Arc::clone(&disconnect_guard);
        // Whoever has to see everything is told where it goes, not what its `Host` says.
        if let Some(target) = &tunnel_target {
            let mut parts = std::mem::take(req.uri_mut()).into_parts();
            parts.scheme = Some(http::uri::Scheme::HTTP);
            parts.authority = Some(target.clone());
            parts
                .path_and_query
                .get_or_insert_with(|| http::uri::PathAndQuery::from_static("/"));
            // INFALLIBLE: it has all its parts.
            *req.uri_mut() = Uri::from_parts(parts).unwrap_or_default();
        }
        async move {
            if crate::websocket::is_ws_upgrade(req.headers(), req.version()) {
                return Ok(crate::forward::upgrade_websocket(
                    core, ctx, &authority, false, guard, None, req,
                )
                .await);
            }
            Ok::<Response<HttpBody>, Infallible>(
                forward_flow(
                    core,
                    ctx,
                    transport,
                    "http",
                    &authority,
                    req.map(RecvBody::Hyper),
                )
                .await,
            )
        }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .title_case_headers(true)
        .preserve_header_case(true)
        .keep_alive(true);
    if let Err(err) = builder
        .serve_connection(TokioIo::new(client), service)
        .with_upgrades()
        .await
    {
        debug!("tunneled HTTP connection ended: {err}");
    }
}

/// Shows a front end's tunnel to addons as a CONNECT request with `connect_headers`.
pub(crate) async fn run_connect_hooks(
    core: &Arc<ProxyCore>,
    conn_ctx: &Arc<ConnContext>,
    authority: &str,
    connect_url: Uri,
    connect_headers: Headers,
) {
    let addons = core.addons_snapshot();
    if addons.is_empty() {
        return;
    }
    let mut flow = Flow::new(
        Arc::clone(conn_ctx),
        FlowRequest::new(
            "CONNECT".to_owned(),
            connect_url,
            "HTTP/1.1".to_owned(),
            connect_headers,
            authority.to_owned(),
        ),
    );
    let flow = tokio::task::spawn_blocking(move || {
        for addon in &addons {
            addon.request_headers(&mut flow);
        }
        flow
    })
    .await;
    if let Ok(flow) = flow {
        flow.finish();
    }
}

/// How long a tunnel waits for the client's first bytes before relaying it as is (a protocol
/// where the server speaks first).
pub const TUNNEL_PEEK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
/// That wait in a tunnel that is not relayed unread ([`ConnContext::require_inspection`]).
const INSPECTED_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// An HTTP/1 request line start: 3 to 16 uppercase letters and a space (covers WebDAV/extension methods).
fn looks_like_http1(b: &[u8]) -> bool {
    let method_len = b.iter().take_while(|c| c.is_ascii_uppercase()).count();
    (3..=16).contains(&method_len) && b.get(method_len) == Some(&b' ')
}

/// A complete HTTP/1.0 or HTTP/1.1 request line (RTSP, SIP and line protocols are not).
fn is_http1_request_line(b: &[u8]) -> bool {
    let Some(end) = b.windows(2).position(|w| w == b"\r\n") else {
        return false;
    };
    let line = &b[..end];
    line.ends_with(b" HTTP/1.1") || line.ends_with(b" HTTP/1.0")
}

pub(crate) struct ClientDisconnectGuard {
    pub(crate) core: Arc<ProxyCore>,
    pub(crate) client: Arc<ClientConn>,
}

impl Drop for ClientDisconnectGuard {
    fn drop(&mut self) {
        for addon in self.core.addons_snapshot() {
            addon.client_disconnected(&self.client);
        }
    }
}

async fn handle_client_connection(
    core: Arc<ProxyCore>,
    stream: TcpStream,
    remote: SocketAddr,
    source: Option<Arc<str>>,
) {
    let local = stream.local_addr().ok();
    if source.is_none()
        && core.invisible.load(Ordering::Relaxed)
        && let Some(sni) = peek_tls_sni(&stream).await
    {
        let port = original_dst_port(&stream, local).unwrap_or(443);
        serve_invisible_tls(core, stream, remote, local, sni, port).await;
        return;
    }
    let client_conn = Arc::new(ClientConn {
        source,
        ..ClientConn::new(Some(remote))
    });
    let conn_ctx = Arc::new(ConnContext::new(Arc::clone(&client_conn)));

    for addon in core.addons_snapshot() {
        addon.client_connected(&client_conn);
    }
    let disconnect_guard = Arc::new(ClientDisconnectGuard {
        core: Arc::clone(&core),
        client: client_conn,
    });

    let transport = UpstreamTransport::PlainHttp(Arc::default());
    let core_srv = Arc::clone(&core);
    let ctx_srv = Arc::clone(&conn_ctx);
    let guard_srv = Arc::clone(&disconnect_guard);

    let service = service_fn(move |req: Request<Incoming>| {
        let core = Arc::clone(&core_srv);
        let ctx = Arc::clone(&ctx_srv);
        let transport = transport.clone();
        let guard = Arc::clone(&guard_srv);
        async move {
            Ok::<Response<HttpBody>, Infallible>(
                serve_entry_http(core, ctx, transport, guard, local, req).await,
            )
        }
    });

    // HTTP/1.1, plus HTTP/2 with prior knowledge (h2c) from clients that start with the h2
    // preface.
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .title_case_headers(true)
        .preserve_header_case(true)
        .keep_alive(true);
    if let Err(err) = builder
        .serve_connection_with_upgrades(TokioIo::new(stream), service)
        .await
    {
        debug!("client connection ended: {err}");
    }
}

/// How long invisible mode waits for a client's first TLS record.
pub(crate) const PEEK_HELLO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Longest the re-dial of an IP tunnel through its TLS name's route may take.
const SNI_REDIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The SNI of a client that starts with a TLS ClientHello (`Some(None)`: TLS without SNI),
/// peeked without consuming (a hello spanning several records included, up to
/// [`MAX_HELLO_RECORDS`]); `None` for anything else.
async fn peek_tls_sni(stream: &TcpStream) -> Option<Option<String>> {
    let mut buf = vec![0u8; 5 + 16 * 1024];
    let deadline = tokio::time::Instant::now() + PEEK_HELLO_TIMEOUT;
    loop {
        let n = tokio::time::timeout_at(deadline, stream.peek(&mut buf))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        match scan_client_hello(&buf[..n]) {
            HelloScan::NotTls => return None,
            HelloScan::Hello(msg) => return Some(crate::detect::sni_alpn(&msg).0),
            HelloScan::Incomplete if n == buf.len() => {
                if buf.len() >= MAX_HELLO_RECORDS {
                    return None;
                }
                buf.resize((buf.len() * 2).min(MAX_HELLO_RECORDS), 0);
                continue;
            }
            HelloScan::Incomplete => {}
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        // `peek` returns at once while bytes are buffered; wait for the rest of the hello.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// The port a NAT redirect (iptables `REDIRECT`) sent this connection to, when it differs from
/// where it arrived; `None` without one (and off Linux).
#[cfg(target_os = "linux")]
fn original_dst_port(stream: &TcpStream, local: Option<SocketAddr>) -> Option<u16> {
    let sa = nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::OriginalDst).ok()?;
    let ip = std::net::Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
    let orig = SocketAddr::from((ip, u16::from_be(sa.sin_port)));
    let here = local.map(|l| SocketAddr::new(l.ip().to_canonical(), l.port()));
    (orig.port() != 0 && Some(orig) != here).then_some(orig.port())
}

#[cfg(not(target_os = "linux"))]
fn original_dst_port(_stream: &TcpStream, _local: Option<SocketAddr>) -> Option<u16> {
    None
}

/// Whether a dial to `peer` came back to the listener at `local` (a redirect loop).
fn is_self_addr(peer: SocketAddr, local: SocketAddr) -> bool {
    // A dual-stack listener sees IPv4 clients as IPv4-mapped IPv6.
    let (p, l) = (peer.ip().to_canonical(), local.ip().to_canonical());
    peer.port() == local.port() && (p == l || p.is_loopback() || p.is_unspecified())
}

/// Invisible TLS on the main port: the client reached kage instead of `sni:port` (DNS or hosts
/// override, or a NAT redirect from `port`), so the connection is intercepted as a CONNECT to
/// its SNI would be.
async fn serve_invisible_tls(
    core: Arc<ProxyCore>,
    stream: TcpStream,
    remote: SocketAddr,
    local: Option<SocketAddr>,
    sni: Option<String>,
    port: u16,
) {
    let Some(sni) = sni.filter(|s| !s.is_empty()) else {
        debug!("invisible TLS client sent no SNI; closing");
        return;
    };
    let authority = kage_scope::join_host_port(&sni, &port.to_string());
    let route = tunnel_route(&authority, None);
    let RoutedConn {
        io: upstream,
        proxy_url,
    } = match core.dial_route(&route, &authority).await {
        Ok(u) => u,
        Err(err) => {
            debug!("invisible TLS dial {authority}: {err}");
            return;
        }
    };
    if proxy_url.is_none()
        && upstream
            .peer_addr_opt()
            .zip(local)
            .is_some_and(|(peer, local)| is_self_addr(peer, local))
    {
        debug!("invisible TLS {authority} resolves to the proxy itself; closing");
        return;
    }
    let dial: TunnelDialFn = {
        let (core, authority) = (Arc::clone(&core), authority.clone());
        Arc::new(move |hint: Option<RouteHint>| {
            let (core, route, authority) = (Arc::clone(&core), route.clone(), authority.clone());
            Box::pin(async move {
                match hint {
                    Some(RouteHint(proxy_url)) => core.dial(proxy_url.as_ref(), &authority).await,
                    None => Ok(core.dial_route(&route, &authority).await?.io),
                }
            })
        })
    };
    let outcome = serve_tunnel_core(
        core,
        stream,
        Some(remote),
        authority,
        Headers::new(),
        upstream,
        dial,
    )
    .await;
    if let TunnelOutcome::Opaque {
        mut client,
        mut upstream,
    } = outcome
    {
        let _ = copy_bidirectional(&mut client, &mut upstream).await;
    }
}

/// Whether an origin-form request's `Host` names the proxy itself (a direct request, or a
/// loop in invisible mode).
fn host_is_proxy(host: &str, local: Option<SocketAddr>) -> bool {
    let Some(local) = local else {
        return false;
    };
    let (h, p) = crate::detect::split_host_port(host);
    let port = p.and_then(|p| p.parse::<u16>().ok()).unwrap_or(80);
    if port != local.port() {
        return false;
    }
    let h = h.trim_matches(|c| c == '[' || c == ']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| is_self_addr(SocketAddr::new(ip, port), local))
}

/// Whether `host` (default port 80) resolves to the address the client reached the proxy on.
async fn resolves_to_proxy(host: &str, local: Option<SocketAddr>) -> bool {
    let Some(local) = local else {
        return false;
    };
    let (h, p) = crate::detect::split_host_port(host);
    let port = p.and_then(|p| p.parse::<u16>().ok()).unwrap_or(80);
    if port != local.port() {
        return false;
    }
    let h = h.trim_matches(|c| c == '[' || c == ']');
    match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host((h, port)),
    )
    .await
    {
        Ok(Ok(mut addrs)) => addrs.any(|a| is_self_addr(a, local)),
        _ => false,
    }
}

/// Serves one request of the main port. Boxed: an h2c upgrade serves its HTTP/2 streams with this
/// same function.
fn serve_entry_http(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    transport: UpstreamTransport,
    disconnect_guard: Arc<ClientDisconnectGuard>,
    local: Option<SocketAddr>,
    req: Request<Incoming>,
) -> Pin<Box<dyn std::future::Future<Output = Response<HttpBody>> + Send>> {
    Box::pin(serve_entry_request(
        core,
        conn_ctx,
        transport,
        disconnect_guard,
        local,
        req,
    ))
}

async fn serve_entry_request(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    transport: UpstreamTransport,
    disconnect_guard: Arc<ClientDisconnectGuard>,
    local: Option<SocketAddr>,
    req: Request<Incoming>,
) -> Response<HttpBody> {
    if req.method() == Method::CONNECT {
        return handle_connect(core, conn_ctx, disconnect_guard, req).await;
    }

    // An origin-form request: a non-proxy client in invisible mode goes to its `Host`; a direct
    // request to the proxy gets a 400 with the exact Chinese body.
    if req.uri().scheme().is_none() || req.uri().authority().is_none() {
        let host = req
            .headers()
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let invisible = core.invisible.load(Ordering::Relaxed)
            && !host.is_empty()
            && !host_is_proxy(host, local);
        if !invisible {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(full_body(DIRECT_REQUEST_BODY))
                // INFALLIBLE: static status and header.
                .expect("direct request 400 response");
        }
        // A name the client was redirected with may resolve to this proxy too (hosts file on
        // the proxy machine): forwarding would loop.
        if core
            .resolve_upstream_proxy(&UpstreamRequestInfo {
                method: req.method().as_str().to_owned(),
                host: host.to_owned(),
                url: req.uri().clone(),
            })
            .is_ok_and(|p| p.is_none())
            && resolves_to_proxy(host, local).await
        {
            return Response::builder()
                .status(StatusCode::LOOP_DETECTED)
                .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(full_body(
                    "proxy: invisible request loops back to the proxy\n",
                ))
                // INFALLIBLE: static status and header.
                .expect("loop 508 response");
        }
    }

    if crate::websocket::is_ws_upgrade(req.headers(), req.version()) {
        let authority = req
            .uri()
            .authority()
            .map(|a| a.as_str().to_owned())
            .or_else(|| {
                req.headers()
                    .get(http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        let tls = req
            .uri()
            .scheme_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("wss"));
        return crate::forward::upgrade_websocket(
            core,
            conn_ctx,
            &authority,
            tls,
            disconnect_guard,
            None,
            req,
        )
        .await;
    }

    // `Upgrade: h2c` on a proxied (absolute-form) or invisible request (past the self-loop
    // checks above): the rest of the connection is HTTP/2, this request its stream 1.
    let absolute = req.uri().scheme().is_some() && req.uri().authority().is_some();
    if (absolute || core.invisible.load(Ordering::Relaxed))
        && let Some(settings) = crate::h2c::wants_upgrade(&req)
        && let Some(block) = crate::h2c::stream1_block(&req)
    {
        let service = service_fn(move |r: Request<Incoming>| -> crate::h2c::ResponseFuture {
            let (core, ctx, transport, guard) = (
                Arc::clone(&core),
                Arc::clone(&conn_ctx),
                transport.clone(),
                Arc::clone(&disconnect_guard),
            );
            Box::pin(
                async move { Ok(serve_entry_http(core, ctx, transport, guard, local, r).await) },
            )
        });
        return crate::h2c::upgrade(req, settings, block, service, None);
    }

    forward_flow(
        core,
        conn_ctx,
        transport,
        "http",
        "",
        req.map(RecvBody::Hyper),
    )
    .await
}

/// `host:port` as an authority-form target; the default target `/` when it is no valid
/// authority (the dial then fails on the address itself).
/// The `host:port` interception, passthrough and client-certificate rules match for a tunnel
/// to `authority`: `sni:port` when `authority` is an IP literal and the client named a host,
/// else `authority`.
pub(crate) fn rule_target(authority: &str, sni: Option<&str>) -> String {
    let (host, port) = crate::detect::split_host_port(authority);
    let name = sni
        .map(|s| s.trim().trim_end_matches('.'))
        .filter(|s| !s.is_empty() && s.parse::<std::net::IpAddr>().is_err());
    match name {
        Some(n) if host.parse::<std::net::IpAddr>().is_ok() => {
            kage_scope::join_host_port(&n.to_ascii_lowercase(), port.unwrap_or("443"))
        }
        _ => authority.to_owned(),
    }
}

/// What picks the upstream of a tunnel to `addr` (`host:port`): the name its TLS hello asks for
/// when `addr` is an IP, then `addr`. The settings may change while the client stays connected,
/// so every dial resolves it again.
pub(crate) fn tunnel_route(addr: &str, sni: Option<&str>) -> UpstreamRequestInfo {
    UpstreamRequestInfo {
        method: "CONNECT".to_owned(),
        host: rule_target(addr, sni),
        url: authority_uri(addr),
    }
}

/// What a front end, which routes by address, needs to dial the way `by_name` goes now: `None`
/// when both go the same way.
fn route_hint(
    core: &ProxyCore,
    by_name: &UpstreamRequestInfo,
    by_addr: &UpstreamRequestInfo,
) -> Result<Option<RouteHint>, ProxyError> {
    let named = core.resolve_upstream_proxy(by_name)?;
    let dialed = core.resolve_upstream_proxy(by_addr)?;
    Ok((named != dialed).then_some(RouteHint(named)))
}

/// A connection and the upstream proxy it goes through.
pub(crate) struct RoutedConn {
    pub(crate) io: BoxUpstreamIo,
    pub(crate) proxy_url: Option<url::Url>,
}

impl ProxyCore {
    /// Whether the TLS name of a connection to an IP may belong into a tunnel, so nothing may go
    /// out before it is known ([`Proxy::set_host_routes`]).
    fn has_host_routes(&self) -> bool {
        self.host_routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|f| f())
    }

    /// Dials `target_addr` through the upstream that `route` picks now.
    pub(crate) async fn dial_route(
        &self,
        route: &UpstreamRequestInfo,
        target_addr: &str,
    ) -> Result<RoutedConn, ProxyError> {
        let proxy_url = self.resolve_upstream_proxy(route)?;
        let io = self.dial(proxy_url.as_ref(), target_addr).await?;
        Ok(RoutedConn { io, proxy_url })
    }
}

/// The `host:port` client-certificate rules match for a tunnel: the hello's name only when the
/// upstream certificate is verified (the server proves it is that host before a client
/// certificate goes out), else the dialed `authority`.
pub(crate) fn cert_target(core: &ProxyCore, authority: &str, match_target: String) -> String {
    if core.tls_policy().verifies() {
        match_target
    } else {
        authority.to_owned()
    }
}

enum HelloPeek {
    Sni(String),
    None,
    ServerFirst,
}

fn wrap_upstream(prefix: Vec<u8>, upstream: BoxUpstreamIo) -> BoxUpstreamIo {
    if prefix.is_empty() {
        upstream
    } else {
        Box::new(PrefixedStream::new(prefix, upstream))
    }
}

/// Reads the client's first bytes into `initial` until `deadline`; when they start a TLS
/// handshake, reads on until the whole ClientHello (at most `MAX_HELLO_RECORDS`) and returns
/// its SNI. While `initial` is still empty, races `upstream.read()` so server-first protocols
/// (SSH/SMTP/MySQL banners) bail out immediately instead of stalling until `deadline`.
async fn read_hello_sni<C: AsyncRead + Unpin>(
    client: &mut C,
    upstream: &mut BoxUpstreamIo,
    initial: &mut Vec<u8>,
    server_initial: &mut Vec<u8>,
    deadline: tokio::time::Instant,
) -> HelloPeek {
    if initial.is_empty() {
        let mut tmp = [0u8; 4096];
        let mut srv_tmp = [0u8; 4096];
        tokio::select! {
            res = client.read(&mut tmp) => match res {
                Ok(n) if n > 0 => initial.extend_from_slice(&tmp[..n]),
                _ => return HelloPeek::None,
            },
            res = upstream.read(&mut srv_tmp) => {
                if let Ok(n) = res && n > 0 {
                    server_initial.extend_from_slice(&srv_tmp[..n]);
                }
                return HelloPeek::ServerFirst;
            }
            () = tokio::time::sleep_until(deadline) => return HelloPeek::None,
        }
    }
    match complete_hello(client, initial, deadline).await {
        HelloScan::Hello(m) => match crate::detect::sni_alpn(&m).0 {
            Some(name) => HelloPeek::Sni(name),
            None => HelloPeek::None,
        },
        HelloScan::NotTls | HelloScan::Incomplete => HelloPeek::None,
    }
}

/// Reads on after the client's first bytes in `initial` until they hold its whole ClientHello
/// (at most `MAX_HELLO_RECORDS`), are not TLS, or `deadline` passed.
async fn complete_hello<C: AsyncRead + Unpin>(
    client: &mut C,
    initial: &mut Vec<u8>,
    deadline: tokio::time::Instant,
) -> HelloScan {
    let mut tmp = [0u8; 4096];
    loop {
        let scan = scan_client_hello(initial);
        if scan != HelloScan::Incomplete || initial.len() >= MAX_HELLO_RECORDS {
            return scan;
        }
        match tokio::time::timeout_at(deadline, client.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => initial.extend_from_slice(&tmp[..n]),
            _ => return HelloScan::Incomplete,
        }
    }
}

/// How long a tunnel to an IP may stay silent on both sides while its TLS name may belong into
/// another tunnel.
const SILENT_TUNNEL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// [`read_hello_sni`] while the name may belong into a tunnel ([`Proxy::set_host_routes`]): a
/// slow or silent client is not one without a name. An error when the name stays unknown.
async fn read_routed_sni<C: AsyncRead + Unpin>(
    client: &mut C,
    upstream: &mut BoxUpstreamIo,
    initial: &mut Vec<u8>,
    server_initial: &mut Vec<u8>,
) -> Result<HelloPeek, ProxyError> {
    let first = first_word(client, upstream, initial, server_initial);
    match tokio::time::timeout(SILENT_TUNNEL_TIMEOUT, first).await {
        Ok(first) => match first? {
            FirstWord::Client => Ok(hello_sni(client, initial)
                .await?
                .map_or(HelloPeek::None, HelloPeek::Sni)),
            FirstWord::Server => Ok(HelloPeek::ServerFirst),
            FirstWord::Nobody => Err(ProxyError::Other("ended without a word".to_owned())),
        },
        Err(_) => Err(ProxyError::Other("neither side spoke".to_owned())),
    }
}

enum FirstWord {
    Client,
    Server,
    /// One side hung up.
    Nobody,
}

/// Waits for the first bytes of either side, into `initial` or `server_initial`. A server that
/// hangs up did not speak: a hello after that must not follow it.
async fn first_word<C: AsyncRead + Unpin>(
    client: &mut C,
    upstream: &mut BoxUpstreamIo,
    initial: &mut Vec<u8>,
    server_initial: &mut Vec<u8>,
) -> std::io::Result<FirstWord> {
    let mut tmp = [0u8; 4096];
    let mut srv_tmp = [0u8; 4096];
    let (n, word) = tokio::select! {
        biased;
        read = client.read(&mut tmp) => {
            let n = read?;
            initial.extend_from_slice(&tmp[..n]);
            (n, FirstWord::Client)
        }
        read = upstream.read(&mut srv_tmp) => {
            let n = read?;
            server_initial.extend_from_slice(&srv_tmp[..n]);
            (n, FirstWord::Server)
        }
    };
    Ok(if n == 0 { FirstWord::Nobody } else { word })
}

/// The name in the hello that starts with the client's first bytes in `initial`; `None` when
/// they are not TLS or name no host. A hello that does not complete is an error: its name, and
/// so its route, is unknown.
async fn hello_sni<C: AsyncRead + Unpin>(
    client: &mut C,
    initial: &mut Vec<u8>,
) -> Result<Option<String>, ProxyError> {
    let deadline = tokio::time::Instant::now() + PEEK_HELLO_TIMEOUT;
    match complete_hello(client, initial, deadline).await {
        HelloScan::Hello(m) => Ok(crate::detect::sni_alpn(&m).0),
        HelloScan::NotTls => Ok(None),
        HelloScan::Incomplete => Err(ProxyError::Tls("incomplete client hello".to_owned())),
    }
}

/// How long a `CONNECT` to an IP waits for the client to speak before it dials by the address
/// (a protocol where the server speaks first).
const SILENT_CLIENT_GRACE: std::time::Duration = std::time::Duration::from_millis(500);

/// The upstream of a `CONNECT` to the IP in `target_addr` while host routes exist: the name in
/// the client's hello picks the route, as in [`Proxy::serve_tunnel`], so nothing is dialed
/// before it is known. `None` when a side hung up without a word. What either side already said
/// is in `initial` and `server_initial`.
async fn dial_by_hello<C: AsyncRead + Unpin>(
    core: &ProxyCore,
    client: &mut C,
    target_addr: &str,
    initial: &mut Vec<u8>,
    server_initial: &mut Vec<u8>,
) -> Result<Option<BoxUpstreamIo>, ProxyError> {
    let by_addr = tunnel_route(target_addr, None);
    let mut tmp = [0u8; 4096];
    let mut dialed = None;
    match tokio::time::timeout(SILENT_CLIENT_GRACE, client.read(&mut tmp)).await {
        Ok(read) => match read? {
            0 => return Ok(None),
            n => initial.extend_from_slice(&tmp[..n]),
        },
        // The client may wait for a server that speaks first (SMTP, MySQL): dial by the
        // address's own route and see who speaks. A late hello whose name has another route
        // still goes there: only this TCP handshake went out by the address's route.
        Err(_) => {
            let mut upstream = core.dial_route(&by_addr, target_addr).await?.io;
            match first_word(client, &mut upstream, initial, server_initial).await? {
                FirstWord::Client => dialed = Some(upstream),
                FirstWord::Server => return Ok(Some(upstream)),
                FirstWord::Nobody => return Ok(None),
            }
        }
    }
    let sni = hello_sni(client, initial).await?;
    let by_name = tunnel_route(target_addr, sni.as_deref());
    if let Some(upstream) = dialed
        && route_hint(core, &by_name, &by_addr)?.is_none()
    {
        return Ok(Some(upstream));
    }
    Ok(Some(core.dial_route(&by_name, target_addr).await?.io))
}

pub(crate) fn authority_uri(host_port: &str) -> Uri {
    host_port
        .parse::<Authority>()
        .map_or_else(|_| Uri::default(), Uri::from)
}

async fn handle_connect(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    disconnect_guard: Arc<ClientDisconnectGuard>,
    mut req: Request<Incoming>,
) -> Response<HttpBody> {
    let authority = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_owned())
        .or_else(|| {
            req.headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        })
        .unwrap_or_default();

    let connect_url = if req.uri().authority().is_some() {
        req.uri().clone()
    } else {
        authority_uri(&authority)
    };

    let should_intercept = core.should_intercept(&InterceptRequestInfo {
        method: "CONNECT".to_owned(),
        host: authority.clone(),
        url: connect_url.clone(),
    });
    conn_ctx
        .intercept
        .store(should_intercept, Ordering::Relaxed);

    let flow_req = FlowRequest::new(
        "CONNECT".to_owned(),
        connect_url.clone(),
        proto_string(req.version()).to_owned(),
        Headers::from_http_headers(req.headers()),
        authority.clone(),
    );
    let mut flow = Flow::new(Arc::clone(&conn_ctx), flow_req);

    // Fire Requestheaders (the capture layer strips Proxy-Authorization and marks pace here).
    let client_version = req.version();
    let addons = core.addons_snapshot();
    if !addons.is_empty() {
        let addons_bg = addons.clone();
        let fallback_done = flow.done();
        flow = match tokio::task::spawn_blocking(move || {
            for addon in &addons_bg {
                addon.request_headers(&mut flow);
                if flow.response.is_some() {
                    break;
                }
            }
            flow
        })
        .await
        {
            Ok(f) => f,
            Err(_) => {
                fallback_done.finish();
                return empty_response(StatusCode::BAD_GATEWAY);
            }
        };
        if let Some(resp) = flow.response.clone() {
            flow.finish();
            return build_client_response(
                &flow.request.method,
                resp,
                None,
                None,
                None,
                client_version,
            );
        }
    }

    // An addon that has to see everything outweighs a passthrough that set in meanwhile.
    let should_intercept = should_intercept || conn_ctx.must_inspect();
    conn_ctx
        .intercept
        .store(should_intercept, Ordering::Relaxed);

    // Dial-first CONNECT for both passthrough and MITM, but for an IP whose hello may name a
    // host that belongs into a tunnel.
    let target_addr = match crate::detect::split_host_port(&authority) {
        (_, Some(_)) => authority.clone(),
        (host, None) => kage_scope::join_host_port(host, "443"),
    };
    let route = tunnel_route(&target_addr, None);
    let to_ip = crate::detect::split_host_port(&target_addr)
        .0
        .parse::<std::net::IpAddr>()
        .is_ok();
    let dialed = if to_ip && core.has_host_routes() {
        None
    } else {
        match core.dial_route(&route, &target_addr).await {
            Ok(c) => Some(c.io),
            Err(err) => {
                for addon in &addons {
                    addon.http_connect_error(&flow, &err);
                }
                flow.finish();
                if matches!(err, ProxyError::ProxyAuthRequired(_)) {
                    return crate::forward::proxy_auth_required_response();
                }
                return empty_response(StatusCode::BAD_GATEWAY);
            }
        }
    };
    let connected = {
        let (conn_ctx, authority, addons) =
            (Arc::clone(&conn_ctx), authority.clone(), addons.clone());
        move |upstream: &BoxUpstreamIo| {
            if !should_intercept {
                return;
            }
            conn_ctx.set_server_conn(Arc::new(ServerConn::new(
                authority.clone(),
                upstream.local_addr_opt(),
                upstream.peer_addr_opt(),
            )));
            for addon in &addons {
                addon.server_connected(&conn_ctx);
            }
        }
    };
    if let Some(upstream) = &dialed {
        connected(upstream);
    }

    flow.response = Some(FlowResponse::new(200, Headers::new()));
    if !addons.is_empty() {
        let addons_bg = addons.clone();
        let fallback_done = flow.done();
        flow = match tokio::task::spawn_blocking(move || {
            for addon in &addons_bg {
                addon.response_headers(&mut flow);
            }
            flow
        })
        .await
        {
            Ok(f) => f,
            Err(_) => {
                fallback_done.finish();
                return empty_response(StatusCode::BAD_GATEWAY);
            }
        };
    }

    let on_upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        // Hold the disconnect guard for the full lifetime of the upgraded tunnel so
        // `Addon::client_disconnected` does not fire prematurely on CONNECT upgrade.
        let disconnect_guard = disconnect_guard;
        // A client that never completes the upgrade must not hold the dialed upstream forever.
        let upgraded = match tokio::time::timeout(PEEK_HELLO_TIMEOUT, on_upgrade).await {
            Ok(Ok(u)) => u,
            Ok(Err(err)) => {
                debug!("CONNECT upgrade failed: {err}");
                flow.finish();
                return;
            }
            Err(_) => {
                debug!("CONNECT upgrade timed out");
                flow.finish();
                return;
            }
        };
        let mut client_io = TokioIo::new(upgraded);
        let mut initial = Vec::with_capacity(4096);
        let mut up_initial = Vec::new();
        let mut upstream = match dialed {
            Some(upstream) => upstream,
            None => {
                let dialed = dial_by_hello(
                    &core,
                    &mut client_io,
                    &target_addr,
                    &mut initial,
                    &mut up_initial,
                )
                .await;
                match dialed {
                    Ok(Some(upstream)) => {
                        connected(&upstream);
                        upstream
                    }
                    Ok(None) => {
                        flow.finish();
                        return;
                    }
                    Err(err) => {
                        debug!("CONNECT {authority}: {err}");
                        for addon in &addons {
                            addon.http_connect_error(&flow, &err);
                        }
                        flow.finish();
                        return;
                    }
                }
            }
        };

        if !should_intercept {
            let _done = FlowDoneGuard(flow.done());
            let mut client = PrefixedStream::new(initial, client_io);
            let mut up = PrefixedStream::new(up_initial, upstream);
            let _ = copy_bidirectional(&mut client, &mut up).await;
            return;
        }

        // Peek first bytes from client after 200 Connection Established, bounded by
        // TUNNEL_PEEK_TIMEOUT and raced against upstream readability so server-speaks-first
        // protocols (SSH, SMTP, IMAP, MySQL, FTP) immediately enter blind tunneling without hang.
        let mut tmp = [0u8; 4096];
        let mut up_tmp = [0u8; 4096];
        let must_inspect = conn_ctx.must_inspect();
        let peek_deadline = tokio::time::Instant::now()
            + if must_inspect {
                INSPECTED_IDLE_TIMEOUT
            } else {
                TUNNEL_PEEK_TIMEOUT
            };
        let mut client_eof = false;
        while initial.len() < 3 && up_initial.is_empty() {
            let step = tokio::time::timeout_at(peek_deadline, async {
                tokio::select! {
                    r = client_io.read(&mut tmp) => Ok(r),
                    r = upstream.read(&mut up_tmp) => Err(r),
                }
            })
            .await;
            match step {
                Ok(Ok(Ok(0))) => {
                    client_eof = true;
                    break;
                }
                Ok(Ok(Ok(n))) => initial.extend_from_slice(&tmp[..n]),
                Ok(Ok(Err(err))) => {
                    debug!("CONNECT peek error: {err}");
                    flow.finish();
                    return;
                }
                Ok(Err(Ok(n))) => {
                    if n > 0 {
                        up_initial.extend_from_slice(&up_tmp[..n]);
                    }
                    break;
                }
                Ok(Err(Err(_))) | Err(_) => break,
            }
        }

        if client_eof && initial.is_empty() && up_initial.is_empty() {
            flow.finish();
            return;
        }

        if up_initial.is_empty() && is_tls(&initial) {
            conn_ctx.client_conn.set_tls(true);
            flow.finish();
            let prefixed = PrefixedStream::new(initial, client_io);
            let target = UpstreamTarget {
                route,
                addr: target_addr,
            };
            handle_https_mitm(
                core,
                conn_ctx,
                authority,
                prefixed,
                upstream,
                target,
                disconnect_guard,
            )
            .await;
            return;
        }

        if must_inspect {
            flow.finish();
            if !up_initial.is_empty() || initial.is_empty() {
                debug!("CONNECT {authority}: not HTTP, and not relayed unread");
                return;
            }
            let redial: TunnelDialFn = {
                let core = Arc::clone(&core);
                Arc::new(move |_| {
                    let (core, route, target) =
                        (Arc::clone(&core), route.clone(), target_addr.clone());
                    Box::pin(async move { Ok(core.dial_route(&route, &target).await?.io) })
                })
            };
            let client = PrefixedStream::new(initial, client_io);
            serve_tunneled_http(
                core,
                conn_ctx,
                authority,
                client,
                upstream,
                Some(redial),
                disconnect_guard,
            )
            .await;
            return;
        }

        // If client sent a partial "GET" (3 bytes) of a plain WebSocket upgrade, read 1+ more
        // bytes briefly so `initial.starts_with(b"GET ")` can match.
        if up_initial.is_empty()
            && !client_eof
            && initial.len() < 4
            && b"GET ".starts_with(&initial)
            && let Ok(Ok(n)) = tokio::time::timeout(
                std::time::Duration::from_millis(25),
                client_io.read(&mut tmp),
            )
            .await
            && n > 0
        {
            initial.extend_from_slice(&tmp[..n]);
        }

        // If client started an HTTP upgrade request split across TCP frames or with large headers,
        // read up to `MAX_PLAIN_WS_HEAD` within a bounded deadline before deciding plain WS vs
        // blind tunnel.
        if up_initial.is_empty()
            && !client_eof
            && initial.starts_with(b"GET ")
            && crate::detect::find_header_end(&initial).is_none()
        {
            let head_deadline = tokio::time::Instant::now() + TUNNEL_PEEK_TIMEOUT;
            while initial.len() < crate::websocket::MAX_PLAIN_WS_HEAD
                && crate::detect::find_header_end(&initial).is_none()
            {
                let remaining =
                    head_deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let step = remaining.min(std::time::Duration::from_millis(50));
                match tokio::time::timeout(step, client_io.read(&mut tmp)).await {
                    Ok(Ok(n)) if n > 0 => initial.extend_from_slice(&tmp[..n]),
                    _ => break,
                }
            }
        }

        if !up_initial.is_empty() {
            let _done = FlowDoneGuard(flow.done());
            let mut prefixed_client = PrefixedStream::new(initial, client_io);
            let mut prefixed_up = PrefixedStream::new(up_initial, upstream);
            let _ = copy_bidirectional(&mut prefixed_client, &mut prefixed_up).await;
            return;
        }

        if is_websocket_plain(&initial) {
            let addons_ws = core.addons_snapshot();
            if let Err(err) = handle_plain_ws(
                upstream,
                client_io,
                initial,
                flow,
                addons_ws,
                core.breakpoint_snapshot(),
            )
            .await
            {
                debug!("plain WebSocket handle error: {err}");
            }
            return;
        }

        // Blind TCP tunnel (unrecorded non-TLS, non-WS traffic inside CONNECT).
        let _done = FlowDoneGuard(flow.done());
        let mut prefixed = PrefixedStream::new(initial, client_io);
        let mut up = upstream;
        let _ = copy_bidirectional(&mut prefixed, &mut up).await;
    });

    // HTTP/1.1 200 OK (hyper automatically omits Content-Length on 2xx to CONNECT).
    Response::builder()
        .status(StatusCode::OK)
        .body(empty_body())
        // INFALLIBLE: static 200 empty response.
        .expect("CONNECT 200 response")
}

#[cfg(test)]
mod tunnel_tests {
    use super::*;

    #[test]
    fn rule_target_prefers_sni_for_ip_literals() {
        assert_eq!(
            rule_target("93.184.216.34:443", Some("Example.com.")),
            "example.com:443"
        );
        assert_eq!(
            rule_target("[2001:db8::1]:8443", Some("a.test")),
            "a.test:8443"
        );
        assert_eq!(
            rule_target("example.org:443", Some("a.test")),
            "example.org:443"
        );
        assert_eq!(rule_target("1.2.3.4:443", Some("5.6.7.8")), "1.2.3.4:443");
        assert_eq!(rule_target("1.2.3.4:443", None), "1.2.3.4:443");
        assert_eq!(rule_target("1.2.3.4:443", Some("")), "1.2.3.4:443");
    }

    impl crate::upstream::UpstreamIo for tokio::io::DuplexStream {}

    #[tokio::test]
    async fn ip_tunnel_rules_see_sni() {
        use crate::detect::hello_fixtures::{client_hello, record};
        use tokio::io::AsyncWriteExt as _;
        let proxy = crate::Proxy::new(crate::ProxyOptions::default()).expect("proxy");
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let s2 = Arc::clone(&seen);
        proxy.set_should_intercept_rule(Arc::new(move |info: &InterceptRequestInfo| {
            s2.lock()
                .expect("lock")
                .push(format!("{} {}", info.host, info.url));
            false
        }));
        let (mut client_end, client) = tokio::io::duplex(1 << 16);
        let (up, _up_peer) = tokio::io::duplex(1 << 16);
        let hello = record(&client_hello("a.test"));
        client_end.write_all(&hello).await.expect("hello");
        let dial: TunnelDialFn =
            Arc::new(|_| Box::pin(async { Err(ProxyError::UpstreamDial("no dial".to_owned())) }));
        let out = proxy
            .serve_tunnel(
                client,
                None,
                "127.0.0.1:443".to_owned(),
                Headers::new(),
                Box::new(up),
                dial,
            )
            .await;
        // The address alone first, then the hello's name with the dialed address.
        assert_eq!(
            *seen.lock().expect("lock"),
            ["127.0.0.1:443 127.0.0.1:443", "a.test:443 127.0.0.1:443"]
        );
        let TunnelOutcome::Opaque { mut client, .. } = out else {
            panic!("not opaque");
        };
        let mut got = vec![0u8; hello.len()];
        client.read_exact(&mut got).await.expect("replayed");
        assert_eq!(got, hello);
    }

    /// `serve_tunnel` to an IP while the name `a.test` goes through [`named_upstream`].
    struct IpTunnel {
        client: tokio::io::DuplexStream,
        /// The far end of the connection dialed by the address's route.
        by_addr: tokio::io::DuplexStream,
        hints: Arc<std::sync::Mutex<Vec<Option<RouteHint>>>>,
        served: tokio::task::JoinHandle<TunnelOutcome<tokio::io::DuplexStream>>,
        started: tokio::time::Instant,
    }

    fn named_upstream() -> url::Url {
        url::Url::parse("socks5h://us:t@127.0.0.1:1#udp").expect("url")
    }

    impl IpTunnel {
        fn open(host_routes: bool, intercept: bool) -> Self {
            let proxy = crate::Proxy::new(crate::ProxyOptions::default()).expect("proxy");
            proxy.set_upstream_proxy(Arc::new(|info| {
                Ok((info.host == "a.test:443").then(named_upstream))
            }));
            proxy.set_host_routes(Arc::new(move || host_routes));
            proxy.set_should_intercept_rule(Arc::new(move |_| intercept));
            let (client, served) = tokio::io::duplex(1 << 16);
            let (up, by_addr) = tokio::io::duplex(1 << 16);
            let hints = Arc::new(std::sync::Mutex::new(Vec::new()));
            let log = Arc::clone(&hints);
            let dial: TunnelDialFn = Arc::new(move |hint| {
                log.lock().expect("lock").push(hint);
                Box::pin(async { Ok(Box::new(tokio::io::duplex(64).0) as BoxUpstreamIo) })
            });
            let started = tokio::time::Instant::now();
            let served = tokio::spawn(async move {
                let to = "192.0.2.7:443".to_owned();
                proxy
                    .serve_tunnel(served, None, to, Headers::new(), Box::new(up), dial)
                    .await
            });
            Self {
                client,
                by_addr,
                hints,
                served,
                started,
            }
        }

        /// What `serve_tunnel` decided, after how long; nothing went to the address before.
        async fn outcome(
            &mut self,
        ) -> (TunnelOutcome<tokio::io::DuplexStream>, std::time::Duration) {
            let out = (&mut self.served).await.expect("serve_tunnel");
            let mut got = [0u8; 64];
            let sent = tokio::time::timeout(
                std::time::Duration::from_millis(1),
                self.by_addr.read(&mut got),
            );
            assert!(
                !matches!(sent.await, Ok(Ok(n)) if n > 0),
                "sent by the address's route"
            );
            (out, self.started.elapsed())
        }

        /// The dials `serve_tunnel` asked its front end for.
        fn dials(&self) -> Vec<Option<RouteHint>> {
            self.hints.lock().expect("lock").clone()
        }
    }

    const LATE: std::time::Duration = std::time::Duration::from_millis(2500);

    #[tokio::test(start_paused = true)]
    async fn a_slow_or_late_hello_goes_by_its_names_route() {
        use crate::detect::hello_fixtures::{client_hello, record};
        use tokio::io::AsyncWriteExt as _;
        let hello = record(&client_hello("a.test"));
        // A lone first byte, a cut record, and a client silent at first.
        for first in [1, 20, 0] {
            let mut tunnel = IpTunnel::open(true, false);
            let (head, rest) = hello.split_at(first);
            tunnel.client.write_all(head).await.expect("first part");
            tokio::time::sleep(LATE).await;
            tunnel.client.write_all(rest).await.expect("the rest");
            let (out, _) = tunnel.outcome().await;
            assert_eq!(tunnel.dials(), [Some(RouteHint(Some(named_upstream())))]);
            let TunnelOutcome::Opaque { mut client, .. } = out else {
                panic!("{first} bytes first: closed");
            };
            let mut got = vec![0u8; hello.len()];
            client.read_exact(&mut got).await.expect("replayed");
            assert_eq!(got, hello);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_unknown_name_closes_the_tunnel() {
        use crate::detect::hello_fixtures::{client_hello, record};
        use tokio::io::AsyncWriteExt as _;
        for intercept in [true, false] {
            // A hello that only trickles in gets no more time than a stalled one.
            let mut tunnel = IpTunnel::open(true, intercept);
            for byte in &record(&client_hello("a.test"))[..5] {
                tunnel.client.write_all(&[*byte]).await.expect("trickle");
                tokio::time::sleep(std::time::Duration::from_millis(900)).await;
            }
            let (out, after) = tunnel.outcome().await;
            assert!(matches!(out, TunnelOutcome::Handled), "incomplete hello");
            assert_eq!(after.as_secs(), 5);
            assert_eq!(tunnel.dials(), []);

            let mut tunnel = IpTunnel::open(true, intercept);
            let (out, after) = tunnel.outcome().await;
            assert!(matches!(out, TunnelOutcome::Handled), "silence");
            assert_eq!(after.as_secs(), 120);

            // A server that gives up on a silent client did not speak first.
            let mut tunnel = IpTunnel::open(true, intercept);
            tunnel.by_addr.shutdown().await.expect("server hangs up");
            let (out, _) = tunnel.outcome().await;
            assert!(matches!(out, TunnelOutcome::Handled), "server gone");
            assert_eq!(tunnel.dials(), []);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn other_protocols_to_an_ip_are_relayed_at_once() {
        use tokio::io::AsyncWriteExt as _;
        for intercept in [true, false] {
            let mut tunnel = IpTunnel::open(true, intercept);
            let binary = b"\x16\x0a\x00\x05hello";
            tunnel.client.write_all(binary).await.expect("binary");
            let (out, after) = tunnel.outcome().await;
            let TunnelOutcome::Opaque { mut client, .. } = out else {
                panic!("closed");
            };
            assert_eq!(after.as_secs(), 0);
            let mut got = [0u8; 9];
            client.read_exact(&mut got).await.expect("replayed");
            assert_eq!(&got, binary);

            let mut tunnel = IpTunnel::open(true, intercept);
            tokio::time::sleep(LATE).await;
            tunnel
                .by_addr
                .write_all(b"220 ready")
                .await
                .expect("banner");
            let (out, _) = tunnel.outcome().await;
            let TunnelOutcome::Opaque { mut upstream, .. } = out else {
                panic!("closed");
            };
            let mut got = [0u8; 9];
            upstream.read_exact(&mut got).await.expect("replayed");
            assert_eq!(&got, b"220 ready");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn without_host_routes_a_silent_tunnel_is_relayed_after_the_short_peek() {
        use tokio::io::AsyncWriteExt as _;
        for first in [&b""[..], b"\x16\x03\x01"] {
            let mut tunnel = IpTunnel::open(false, false);
            tunnel.client.write_all(first).await.expect("first bytes");
            let (out, after) = tunnel.outcome().await;
            assert!(matches!(out, TunnelOutcome::Opaque { .. }), "{first:?}");
            assert_eq!(after.as_secs(), TUNNEL_PEEK_TIMEOUT.as_secs());
            assert_eq!(tunnel.dials(), []);
        }
    }

    #[test]
    fn a_dial_back_to_the_listener_is_a_loop() {
        let local: SocketAddr = "192.168.1.5:8080".parse().unwrap();
        assert!(is_self_addr("127.0.0.1:8080".parse().unwrap(), local));
        assert!(is_self_addr("192.168.1.5:8080".parse().unwrap(), local));
        assert!(!is_self_addr("192.168.1.9:8080".parse().unwrap(), local));
        assert!(!is_self_addr("127.0.0.1:443".parse().unwrap(), local));
        let mapped: SocketAddr = "[::ffff:192.168.1.5]:443".parse().unwrap();
        assert!(is_self_addr("192.168.1.5:443".parse().unwrap(), mapped));
    }

    #[test]
    fn http1_detection_rejects_other_line_protocols() {
        assert!(looks_like_http1(b"GET / HTTP/1.1\r\n"));
        assert!(is_http1_request_line(
            b"GET /a?b HTTP/1.1\r\nHost: x\r\n\r\n"
        ));
        assert!(is_http1_request_line(b"POST / HTTP/1.0\r\n"));
        assert!(!is_http1_request_line(b"OPTIONS rtsp://cam/ RTSP/1.0\r\n"));
        assert!(!is_http1_request_line(b"INVITE sip:a@b SIP/2.0\r\n"));
        assert!(!is_http1_request_line(b"SET k v\r\n"));
        assert!(!is_http1_request_line(b"GET / HTTP/1.1"));
        assert!(!looks_like_http1(b"\x16\x03\x01"));
    }

    #[tokio::test]
    async fn dual_stack_ipv4_mapped_self_loop_guards_match_canonically() {
        let dual_local: SocketAddr = "[::ffff:192.168.1.5]:8080".parse().unwrap();
        let v4_local: SocketAddr = "192.168.1.5:8080".parse().unwrap();

        assert!(host_is_proxy("192.168.1.5:8080", Some(dual_local)));
        assert!(host_is_proxy("[::ffff:192.168.1.5]:8080", Some(v4_local)));
        assert!(host_is_proxy("0.0.0.0:8080", Some(dual_local)));
        assert!(!host_is_proxy("192.168.1.9:8080", Some(dual_local)));
        assert!(!host_is_proxy("192.168.1.5:9090", Some(dual_local)));

        assert!(resolves_to_proxy("192.168.1.5:8080", Some(dual_local)).await);
        assert!(resolves_to_proxy("0.0.0.0:8080", Some(dual_local)).await);
        assert!(!resolves_to_proxy("192.168.1.9:8080", Some(dual_local)).await);
    }

    #[tokio::test]
    async fn serve_entry_upgrades_plain_ws_in_invisible_and_direct_proxy_modes() {
        use futures_util::{SinkExt as _, StreamExt as _};
        use tokio_tungstenite::tungstenite::Message;

        for (invisible, req_uri) in [
            (true, "ws://example.test:8080/ws"),
            (false, "http://example.test:8080/ws"),
        ] {
            let proxy = crate::Proxy::new(crate::ProxyOptions::default()).expect("proxy");
            proxy.set_invisible(invisible);

            let dialed = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let dialed_cb = Arc::clone(&dialed);
            proxy.set_direct_tcp_dialer(Some(Arc::new(move |addr: String| {
                dialed_cb.lock().expect("lock").push(addr);
                Box::pin(async move {
                    let (proxy_side, origin_side) = tokio::io::duplex(1 << 16);
                    tokio::spawn(async move {
                        let mut ws = tokio_tungstenite::accept_async(origin_side)
                            .await
                            .expect("origin accept ws");
                        while let Some(Ok(msg)) = ws.next().await {
                            if let Ok(t) = msg.to_text() {
                                let _ = ws.send(Message::Text(format!("ok:{t}").into())).await;
                            } else if msg.is_close() {
                                break;
                            }
                        }
                    });
                    Ok::<BoxUpstreamIo, std::io::Error>(Box::new(proxy_side))
                })
            })));

            let (client_io, server_io) = tokio::io::duplex(1 << 16);
            let core = Arc::clone(&proxy.core);
            let srv = tokio::spawn(async move {
                let client_conn = Arc::new(ClientConn::new(None));
                let conn_ctx = Arc::new(ConnContext::new(Arc::clone(&client_conn)));
                let guard = Arc::new(ClientDisconnectGuard {
                    core: Arc::clone(&core),
                    client: client_conn,
                });
                let transport = UpstreamTransport::PlainHttp(Arc::default());
                let svc = service_fn(move |req: Request<Incoming>| {
                    let (core, ctx, transport, guard) = (
                        Arc::clone(&core),
                        Arc::clone(&conn_ctx),
                        transport.clone(),
                        Arc::clone(&guard),
                    );
                    async move {
                        Ok::<_, Infallible>(
                            serve_entry_http(core, ctx, transport, guard, None, req).await,
                        )
                    }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(TokioIo::new(server_io), svc)
                    .await;
            });

            if invisible {
                // Origin-form request (what an invisible-mode client actually sends).
                let req = http::Request::builder()
                    .uri(req_uri)
                    .header("Host", "example.test:8080")
                    .header("Connection", "Upgrade")
                    .header("Upgrade", "websocket")
                    .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
                    .header("Sec-WebSocket-Version", "13")
                    .body(())
                    .expect("ws req");
                let (mut ws, resp) = tokio_tungstenite::client_async(req, client_io)
                    .await
                    .expect("invisible ws handshake");
                assert_eq!(resp.status(), 101);
                ws.send(Message::Text("hello".into())).await.expect("send");
                let reply = ws.next().await.expect("reply").expect("ok");
                assert_eq!(reply.to_text().expect("text"), "ok:hello");
                let _ = ws.close(None).await;
            } else {
                // Absolute-form direct HTTP proxy WebSocket upgrade request.
                use tokio::io::AsyncWriteExt as _;
                let mut client_io = client_io;
                let raw = format!(
                    "GET {req_uri} HTTP/1.1\r\n\
                     Host: example.test:8080\r\n\
                     Connection: Upgrade\r\n\
                     Upgrade: websocket\r\n\
                     Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                     Sec-WebSocket-Version: 13\r\n\
                     \r\n"
                );
                client_io.write_all(raw.as_bytes()).await.expect("write");
                let mut head = Vec::new();
                let mut tmp = [0u8; 512];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = client_io.read(&mut tmp).await.expect("read 101");
                    assert!(n > 0);
                    head.extend_from_slice(&tmp[..n]);
                }
                let head_str = String::from_utf8_lossy(&head);
                assert!(head_str.starts_with("HTTP/1.1 101"), "{head_str}");
                let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                    client_io,
                    tokio_tungstenite::tungstenite::protocol::Role::Client,
                    None,
                )
                .await;
                ws.send(Message::Text("direct".into())).await.expect("send");
                let reply = ws.next().await.expect("reply").expect("ok");
                assert_eq!(reply.to_text().expect("text"), "ok:direct");
                let _ = ws.close(None).await;
            }

            assert_eq!(*dialed.lock().expect("lock"), vec!["example.test:8080"]);
            srv.abort();
        }
    }

    #[tokio::test]
    async fn connect_plain_ws_with_headers_over_4096_bytes_is_captured_not_blind_tunneled() {
        use futures_util::{SinkExt as _, StreamExt as _};
        use tokio::io::AsyncWriteExt as _;
        use tokio_tungstenite::tungstenite::Message;

        struct StartCounter(Arc<std::sync::atomic::AtomicUsize>);
        impl crate::addon::Addon for StartCounter {
            fn websocket_start(&self, _flow: &Flow) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let proxy = crate::Proxy::new(crate::ProxyOptions::default()).expect("proxy");
        let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        proxy.add_addon(Arc::new(StartCounter(Arc::clone(&starts))));
        proxy.set_direct_tcp_dialer(Some(Arc::new(|_addr: String| {
            Box::pin(async move {
                let (proxy_side, origin_side) = tokio::io::duplex(1 << 16);
                tokio::spawn(async move {
                    let mut ws = tokio_tungstenite::accept_async(origin_side)
                        .await
                        .expect("origin accept ws");
                    while let Some(Ok(msg)) = ws.next().await {
                        if let Ok(t) = msg.to_text() {
                            let _ = ws.send(Message::Text(format!("big:{t}").into())).await;
                        } else if msg.is_close() {
                            break;
                        }
                    }
                });
                Ok::<BoxUpstreamIo, std::io::Error>(Box::new(proxy_side))
            })
        })));

        let (mut client_io, server_io) = tokio::io::duplex(1 << 17);
        let core = Arc::clone(&proxy.core);
        let srv = tokio::spawn(async move {
            let client_conn = Arc::new(ClientConn::new(None));
            let conn_ctx = Arc::new(ConnContext::new(Arc::clone(&client_conn)));
            let guard = Arc::new(ClientDisconnectGuard {
                core: Arc::clone(&core),
                client: client_conn,
            });
            let transport = UpstreamTransport::PlainHttp(Arc::default());
            let svc = service_fn(move |req: Request<Incoming>| {
                let (core, ctx, transport, guard) = (
                    Arc::clone(&core),
                    Arc::clone(&conn_ctx),
                    transport.clone(),
                    Arc::clone(&guard),
                );
                async move {
                    Ok::<_, Infallible>(
                        serve_entry_http(core, ctx, transport, guard, None, req).await,
                    )
                }
            });
            let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(server_io), svc)
                .await;
        });

        client_io
            .write_all(b"CONNECT ws.example:80 HTTP/1.1\r\nHost: ws.example:80\r\n\r\n")
            .await
            .expect("write connect");
        let mut resp = Vec::new();
        let mut tmp = [0u8; 512];
        while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = client_io.read(&mut tmp).await.expect("read 200");
            assert!(n > 0);
            resp.extend_from_slice(&tmp[..n]);
        }
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));

        // Send a plain ws:// upgrade with >8 KiB of Cookie headers split across multiple writes.
        let big_cookie = "a".repeat(8 * 1024);
        let ws_head = format!(
            "GET /ws HTTP/1.1\r\n\
             Host: ws.example:80\r\n\
             Cookie: session={big_cookie}\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             \r\n"
        );
        assert!(ws_head.len() > 4096);
        let (part1, part2) = ws_head.as_bytes().split_at(4096);
        client_io.write_all(part1).await.expect("write part1");
        tokio::task::yield_now().await;
        client_io.write_all(part2).await.expect("write part2");

        let mut ws_resp = Vec::new();
        while !ws_resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = client_io.read(&mut tmp).await.expect("read 101");
            assert!(n > 0);
            ws_resp.extend_from_slice(&tmp[..n]);
        }
        assert!(String::from_utf8_lossy(&ws_resp).starts_with("HTTP/1.1 101"));

        let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            client_io,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;
        ws.send(Message::Text("ok".into())).await.expect("send");
        let reply = ws.next().await.expect("reply").expect("ok");
        assert_eq!(reply.to_text().expect("text"), "big:ok");
        let _ = ws.close(None).await;

        assert_eq!(
            starts.load(Ordering::SeqCst),
            1,
            "large-header plain WS over CONNECT must fire websocket_start instead of blind tunneling"
        );
        srv.abort();
    }
}

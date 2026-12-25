//! Client-side QUIC MITM: decrypts the client's first flight to read its ClientHello, then
//! terminates QUIC + HTTP/3 with a leaf from the kage CA and forwards every request through
//! the normal flow pipeline over an HTTP/3 upstream (or TCP when QUIC is unavailable), both
//! through the target's upstream proxy when it has one.
//!
//! Front ends (reverse listener, SOCKS5 UDP, transparent UDP) hand [`Proxy::serve_quic`] the
//! client's datagrams through a [`QuicClientIo`]; datagrams that are not an interceptable QUIC
//! connection come back as [`QuicOutcome::Opaque`] for relaying.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use hyper_util::rt::TokioIo;
use kage_quic::h3;
use kage_quic::quic::{self, InitialParser, InitialStatus};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tracing::debug;

use crate::ca::SelfSignCa;
use crate::connection::{ClientConn, ConnContext, ServerConn};
use crate::detect::split_host_port;
use crate::entry::{
    ClientDisconnectGuard, InterceptRequestInfo, Proxy, RoutedConn, authority_uri,
    run_connect_hooks, tunnel_route,
};
use crate::error::ProxyError;
use crate::flow::Headers;
use crate::forward::{
    H1Key, H1KeyFn, H1Pool, H2DialFn, H2Upstream, H3DialFn, H3TcpDialFn, H3Upstream, HyperH2Sender,
    PooledH1, PooledH1DialFn, ProxyCore, RecvBody, UpstreamTransport, forward_flow, hyper_h2,
    spawn_upstream_conn,
};
use crate::udp::{h3_socket, relays_udp};
use crate::upstream::{UpstreamRequestInfo, server_name_for_upstream};

/// Resolves where a QUIC connection's target may be reached (scope-gated for UDP).
pub type QuicResolveFn =
    Arc<dyn Fn() -> BoxFuture<'static, Result<Vec<SocketAddr>, ProxyError>> + Send + Sync>;

/// The client side of one QUIC flow: datagrams from the client, and how to answer it.
pub struct QuicClientIo {
    pub rx: mpsc::Receiver<Bytes>,
    pub tx: Arc<dyn Fn(Bytes) + Send + Sync>,
}

/// What [`Proxy::serve_quic`] did with a flow.
pub enum QuicOutcome {
    /// Intercepted as HTTP/3 until the client connection closed.
    Handled,
    /// Not an interceptable QUIC connection: relay `buffered` (already read) and then `rx`.
    Opaque {
        buffered: Vec<Bytes>,
        rx: mpsc::Receiver<Bytes>,
        /// The name in the ClientHello, when it could be read.
        sni: Option<String>,
    },
}

/// How long the client gets to send its whole first flight.
pub const QUIC_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an upstream QUIC dial may take before falling back to TCP.
const QUIC_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
/// How long to wait for the client's HTTP/3 connection start before dialing upstream HTTP/3.
const H3_CAPTURE_WAIT: Duration = Duration::from_millis(300);
/// Idle timeout of the client-side QUIC connection.
const CLIENT_IDLE: Duration = Duration::from_secs(30);

/// Issues leaves from the kage CA for the SNI of each handshake (`fallback` without SNI).
#[derive(Debug)]
pub(crate) struct CaResolver {
    ca: Arc<SelfSignCa>,
    fallback: String,
}

impl CaResolver {
    pub(crate) fn new(ca: Arc<SelfSignCa>, fallback: String) -> Self {
        Self { ca, fallback }
    }
}

impl ResolvesServerCert for CaResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().unwrap_or(&self.fallback);
        match self.ca.get_cert(name) {
            Ok(c) => Some(c),
            Err(err) => {
                debug!("quic leaf for {name}: {err}");
                None
            }
        }
    }
}

/// A rustls QUIC server config answering with CA leaves, TLS 1.3, `alpn`.
pub(crate) fn quic_server_crypto(
    ca: Arc<SelfSignCa>,
    fallback: String,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<quinn::crypto::rustls::QuicServerConfig>, ProxyError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ProxyError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(CaResolver::new(ca, fallback)));
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg.alpn_protocols = alpn;
    quinn::crypto::rustls::QuicServerConfig::try_from(cfg)
        .map(Arc::new)
        .map_err(|e| ProxyError::Tls(e.to_string()))
}

fn host_of(authority: &str) -> String {
    split_host_port(authority)
        .0
        .trim_matches(|c| c == '[' || c == ']')
        .to_owned()
}

impl Proxy {
    /// A resolver for UDP flows to `authority`: the scope gate's route when one is set, else
    /// the system resolver.
    pub fn udp_resolver(&self, authority: String) -> QuicResolveFn {
        self.core.udp_resolver(authority)
    }

    /// Serves one client QUIC flow that targets `authority` (`host:port`): see the module docs.
    /// `client` is the client's address and `local` the address it sent to. Addons see the
    /// flow as a CONNECT request with `connect_headers`.
    pub async fn serve_quic(
        &self,
        client: SocketAddr,
        local: SocketAddr,
        authority: String,
        connect_headers: Headers,
        resolve: QuicResolveFn,
        io: QuicClientIo,
    ) -> QuicOutcome {
        let QuicClientIo { mut rx, tx } = io;
        let core = Arc::clone(&self.core);

        // 1. The client's first flight.
        let mut buffered = Vec::new();
        let mut parser = InitialParser::new();
        let deadline = tokio::time::Instant::now() + QUIC_HELLO_TIMEOUT;
        let initial = loop {
            let Ok(Some(d)) = tokio::time::timeout_at(deadline, rx.recv()).await else {
                return QuicOutcome::Opaque {
                    buffered,
                    rx,
                    sni: None,
                };
            };
            let status = parser.feed(&d);
            buffered.push(d);
            match status {
                InitialStatus::NeedMore => {}
                InitialStatus::Complete(ci) => break ci,
                InitialStatus::NotQuic => {
                    return QuicOutcome::Opaque {
                        buffered,
                        rx,
                        sni: None,
                    };
                }
            }
        };

        // 2. Its SNI and ALPN.
        let (sni, alpn) = crate::detect::sni_alpn(&initial.client_hello);

        // An embedder that cannot dial QUIC upstream safely (a macOS TUN device would carry
        // the dial back into itself) gets the flow back to relay on its own bound socket.
        if !core.allow_tunnel_h3() {
            return QuicOutcome::Opaque { buffered, rx, sni };
        }

        // 3. Intercept, or relay: rules match the hello's name for a flow to an IP.
        let connect_url = authority_uri(&authority);
        let match_target = crate::entry::rule_target(&authority, sni.as_deref());
        // The rules see both names (`url` keeps the dialed address): a passthrough of either
        // wins.
        let intercept = core.should_intercept(&InterceptRequestInfo {
            method: "CONNECT".to_owned(),
            host: match_target.clone(),
            url: connect_url.clone(),
        });
        if !intercept || !alpn.iter().any(|p| p == b"h3") {
            return QuicOutcome::Opaque { buffered, rx, sni };
        }

        // 4. Connection context.
        let client_conn = Arc::new(ClientConn::new(Some(client)));
        let conn_ctx = Arc::new(ConnContext::new(Arc::clone(&client_conn)));
        conn_ctx
            .intercept
            .store(true, std::sync::atomic::Ordering::Relaxed);
        for addon in core.addons_snapshot() {
            addon.client_connected(&client_conn);
        }
        let _disconnect_guard = ClientDisconnectGuard {
            core: Arc::clone(&core),
            client: client_conn,
        };
        run_connect_hooks(&core, &conn_ctx, &authority, connect_url, connect_headers).await;
        conn_ctx.client_conn.set_tls(true);
        conn_ctx
            .client_conn
            .set_negotiated_protocol("h3".to_owned());
        #[cfg(feature = "browser-fingerprint")]
        crate::fingerprint::quic::capture_client(&conn_ctx, &initial, &authority);

        let host = sni.clone().unwrap_or_else(|| host_of(&authority));

        // 7 (started early). Upstream QUIC dial while the client handshakes.
        let route = tunnel_route(&authority, sni.as_deref());
        let proxy_url = match core.resolve_upstream_proxy(&route) {
            Ok(p) => p,
            Err(err) => {
                debug!("quic upstream proxy for {authority}: {err}");
                return QuicOutcome::Handled;
            }
        };
        let cert_tgt = crate::entry::cert_target(&core, &authority, match_target);
        struct AbortHandle<T>(Option<tokio::task::JoinHandle<T>>);
        impl<T> Drop for AbortHandle<T> {
            fn drop(&mut self) {
                if let Some(h) = self.0.take() {
                    h.abort();
                }
            }
        }
        // An upstream proxy that relays no UDP leaves only TCP.
        let dialer = proxy_url.as_ref().is_none_or(relays_udp).then(|| {
            UpstreamQuic::new(&core, &conn_ctx, &host, &cert_tgt, &resolve, route.clone())
        });
        let mut quic_dial = AbortHandle(
            dialer
                .clone()
                .map(|dialer| tokio::spawn(async move { dialer.connect().await })),
        );

        // 5. Accept the client connection on a virtual socket.
        let ca = Arc::clone(&core.ca);
        let leaf_name = host.clone();
        let _ = tokio::task::spawn_blocking(move || ca.get_cert(&leaf_name)).await;
        let server_crypto =
            match quic_server_crypto(Arc::clone(&core.ca), host.clone(), vec![b"h3".to_vec()]) {
                Ok(c) => c,
                Err(err) => {
                    debug!("quic server config: {err}");
                    return QuicOutcome::Handled;
                }
            };
        let mut server_cfg = quinn::ServerConfig::with_crypto(server_crypto);
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(CLIENT_IDLE.try_into().ok());
        server_cfg.transport_config(Arc::new(transport));
        let (vsock, inbound) = quic::virtual_socket(local, Arc::new(move |_, b| tx(b)));
        for d in buffered {
            let _ = inbound.send((client, d));
        }
        tokio::spawn(async move {
            while let Some(d) = rx.recv().await {
                if inbound.send((client, d)).is_err() {
                    return;
                }
            }
        });
        let endpoint = match quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            vsock,
            Arc::new(quinn::TokioRuntime),
        ) {
            Ok(ep) => ep,
            Err(err) => {
                debug!("quic client endpoint: {err}");
                return QuicOutcome::Handled;
            }
        };
        let accepted = tokio::time::timeout(QUIC_HELLO_TIMEOUT, async {
            endpoint.accept().await?.await.ok()
        })
        .await;
        let Ok(Some(client_quic)) = accepted else {
            debug!("client quic handshake for {authority} failed");
            return QuicOutcome::Handled;
        };

        // 6. HTTP/3 to the client.
        let mut server = match tokio::time::timeout(
            crate::upstream::HANDSHAKE_TIMEOUT,
            h3::accept(client_quic, h3::default_server_settings()),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                debug!("client h3 setup: {err}");
                return QuicOutcome::Handled;
            }
            Err(_) => {
                debug!("client h3 setup timed out");
                return QuicOutcome::Handled;
            }
        };
        let mut capture = server.capture();

        // 7. The upstream transport.
        let transport = match dialer.zip(quic_dial.0.take()) {
            Some((dialer, mut dial)) => {
                let conn = match tokio::time::timeout(QUIC_UPSTREAM_TIMEOUT, &mut dial).await {
                    Ok(Ok(Ok(conn))) => Some(conn),
                    Ok(Ok(Err(err))) => {
                        debug!("upstream quic {authority}: {err}; falling back to TCP");
                        None
                    }
                    Ok(Err(_)) => {
                        debug!("upstream quic {authority} task failed; falling back to TCP");
                        None
                    }
                    Err(_) => {
                        dial.abort();
                        debug!("upstream quic {authority} timed out; falling back to TCP");
                        None
                    }
                };
                match conn {
                    Some(conn) => {
                        let _ = tokio::time::timeout(
                            H3_CAPTURE_WAIT,
                            capture.wait_for(Option::is_some),
                        )
                        .await;
                        let spec = upstream_spec(&conn_ctx, capture.borrow().as_ref());
                        let tcp = TcpTarget {
                            authority: authority.clone(),
                            cert_target: cert_tgt.clone(),
                            sni: host.clone(),
                            route: route.clone(),
                        };
                        match h3_upstream(&core, &conn_ctx, &authority, conn, spec, dialer, tcp)
                            .await
                        {
                            Ok(t) => t,
                            Err(err) => {
                                debug!("upstream h3 {authority}: {err}");
                                return QuicOutcome::Handled;
                            }
                        }
                    }
                    None => {
                        match tcp_upstream(&core, &conn_ctx, &authority, &cert_tgt, &host, &route)
                            .await
                        {
                            Ok(t) => t,
                            Err(err) => {
                                debug!("upstream tcp fallback {authority}: {err}");
                                return QuicOutcome::Handled;
                            }
                        }
                    }
                }
            }
            None => {
                match tcp_upstream(&core, &conn_ctx, &authority, &cert_tgt, &host, &route).await {
                    Ok(t) => t,
                    Err(err) => {
                        debug!("upstream tcp {authority}: {err}");
                        return QuicOutcome::Handled;
                    }
                }
            }
        };
        #[cfg(feature = "browser-fingerprint")]
        if let Some(c) = capture.borrow().as_ref() {
            crate::fingerprint::quic::capture_client_h3(&conn_ctx, c);
        }

        // 8. Forward every request.
        while let Some(next) = server.next_request().await {
            let (req, respond) = match next {
                Ok(pair) => pair,
                Err(err) => {
                    debug!("client h3 request: {err}");
                    continue;
                }
            };
            let core = Arc::clone(&core);
            let ctx = Arc::clone(&conn_ctx);
            let transport = transport.clone();
            let authority = authority.clone();
            tokio::spawn(async move {
                let resp = forward_flow(
                    core,
                    ctx,
                    transport,
                    "https",
                    &authority,
                    req.map(RecvBody::H3),
                )
                .await;
                if let Err(err) = respond.send(resp).await {
                    debug!("client h3 response: {err}");
                }
            });
        }
        drop(endpoint);
        QuicOutcome::Handled
    }
}

impl ProxyCore {
    /// A resolver for UDP flows to `authority`: the scope gate's route when one is set, else
    /// the system resolver.
    pub(crate) fn udp_resolver(&self, authority: String) -> QuicResolveFn {
        let gate = self.scope_gate.clone();
        Arc::new(move || {
            let gate = gate.clone();
            let authority = authority.clone();
            Box::pin(async move {
                let dial_err = |e: &dyn std::fmt::Display| {
                    ProxyError::UpstreamDial(format!("dial udp {authority}: {e}"))
                };
                let addrs: Vec<SocketAddr> = match gate {
                    Some(gate) => {
                        let route = gate
                            .route("udp".to_owned(), authority.clone())
                            .await
                            .map_err(|err| match err {
                                kage_scope::GateError::Blocked { code, message } => {
                                    ProxyError::Blocked { code, message }
                                }
                                kage_scope::GateError::Other(e) => dial_err(&e),
                            })?;
                        let (host, port) =
                            kage_scope::split_host_port(&authority).map_err(|e| dial_err(&e))?;
                        let port: u16 = port.parse().map_err(|e| dial_err(&e))?;
                        // The gate may wait on a person; the DNS after it may not hang.
                        tokio::time::timeout(
                            kage_scope::RESOLVE_TIMEOUT,
                            kage_scope::resolve_route(route, host, port),
                        )
                        .await
                        .map_err(|_| dial_err(&"dns timed out"))?
                        .map_err(|e| dial_err(&e))?
                    }
                    None => tokio::time::timeout(
                        kage_scope::RESOLVE_TIMEOUT,
                        tokio::net::lookup_host(authority.as_str()),
                    )
                    .await
                    .map_err(|_| dial_err(&"dns timed out"))?
                    .map_err(|e| dial_err(&e))?
                    .collect(),
                };
                if addrs.is_empty() {
                    return Err(dial_err(&"the route allows no address"));
                }
                Ok(addrs)
            })
        })
    }
}

/// The HTTP/3 connection start sent upstream: the client's own when mirroring, else plain.
pub(crate) fn upstream_spec(
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(unused_variables))]
    conn_ctx: &ConnContext,
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(unused_variables))] capture: Option<
        &h3::ClientH3Capture,
    >,
) -> h3::ClientSpec {
    #[cfg(feature = "browser-fingerprint")]
    if crate::fingerprint::enabled() {
        return crate::fingerprint::quic::upstream_h3_spec(conn_ctx, capture);
    }
    h3::ClientSpec::raw()
}

/// Everything needed to dial the upstream QUIC connection again.
#[derive(Clone)]
pub(crate) struct UpstreamQuic {
    core: Arc<ProxyCore>,
    /// [`tunnel_route`].
    route: UpstreamRequestInfo,
    resolve: QuicResolveFn,
    server_name: String,
    crypto: Arc<dyn quinn::crypto::ClientConfig>,
    transport: Arc<quinn::TransportConfig>,
    endpoint: quinn::EndpointConfig,
    dcid_len: Option<u8>,
}

impl UpstreamQuic {
    /// Mirrors the client's QUIC fingerprint when it was captured, else plain rustls.
    /// `server_name` is the SNI; `target` (`host:port`) picks the TLS policy's client
    /// certificate (and so whether mirroring, which presents none, is allowed); `route` picks
    /// the upstream proxy at each dial.
    pub(crate) fn new(
        core: &Arc<ProxyCore>,
        #[cfg_attr(not(feature = "browser-fingerprint"), allow(unused_variables))]
        conn_ctx: &ConnContext,
        server_name: &str,
        target: &str,
        resolve: &QuicResolveFn,
        route: UpstreamRequestInfo,
    ) -> Self {
        #[cfg(feature = "browser-fingerprint")]
        if core.mirror_ok(target)
            && let Some(m) = crate::fingerprint::quic::mirror_for(conn_ctx, core.tls_policy())
        {
            return Self {
                core: Arc::clone(core),
                route,
                resolve: Arc::clone(resolve),
                server_name: server_name.to_owned(),
                crypto: m.crypto,
                transport: m.transport,
                endpoint: m.endpoint,
                dcid_len: m.dcid_len,
            };
        }
        Self {
            core: Arc::clone(core),
            route,
            resolve: Arc::clone(resolve),
            server_name: server_name.to_owned(),
            crypto: upstream_quic_crypto(core, target),
            transport: Arc::new(quinn::TransportConfig::default()),
            endpoint: quinn::EndpointConfig::default(),
            dcid_len: None,
        }
    }

    pub(crate) async fn connect(&self) -> Result<quinn::Connection, ProxyError> {
        let addrs = (self.resolve)().await?;
        let proxy_url = self.core.resolve_upstream_proxy(&self.route)?;
        let mut opts = quic::DialOptions::new(
            addrs,
            self.server_name.clone(),
            Arc::clone(&self.crypto),
            QUIC_UPSTREAM_TIMEOUT,
        );
        opts.transport = Arc::clone(&self.transport);
        opts.endpoint = self.endpoint.clone();
        opts.dcid_len = self.dcid_len;
        opts.socket = h3_socket(proxy_url.as_ref())?;
        quic::dial(opts).await.map_err(|e| match e {
            quic::DialError::Connection(c) => ProxyError::Tls(format!("upstream quic: {c}")),
            other => ProxyError::UpstreamDial(format!("upstream quic: {other}")),
        })
    }
}

/// What [`tcp_upstream`] needs to reach the target of an HTTP/3 upstream over TCP.
pub(crate) struct TcpTarget {
    /// `host:port`.
    pub(crate) authority: String,
    pub(crate) cert_target: String,
    pub(crate) sni: String,
    /// [`tunnel_route`] of the TCP port, which `Alt-Svc` may have changed for QUIC.
    pub(crate) route: UpstreamRequestInfo,
}

/// Wraps a dialed upstream QUIC connection as an HTTP/3 transport (fires the server hooks).
/// `tcp` is where requests go once it closed on a route that carries no QUIC.
pub(crate) async fn h3_upstream(
    core: &Arc<ProxyCore>,
    conn_ctx: &Arc<ConnContext>,
    authority: &str,
    conn: quinn::Connection,
    spec: h3::ClientSpec,
    dialer: UpstreamQuic,
    tcp: TcpTarget,
) -> Result<UpstreamTransport, ProxyError> {
    let sender = h3_handshake(core, conn_ctx, authority, conn, &spec).await?;
    let tcp_dial: H3TcpDialFn = {
        let (core, ctx) = (Arc::clone(core), Arc::clone(conn_ctx));
        let (quic_route, tcp) = (dialer.route.clone(), Arc::new(tcp));
        Arc::new(move || {
            let (core, ctx) = (Arc::clone(&core), Arc::clone(&ctx));
            let (quic_route, tcp) = (quic_route.clone(), Arc::clone(&tcp));
            Box::pin(async move {
                // QUIC to another port may only go where the target itself goes.
                let proxy_url = core.resolve_upstream_proxy(&tcp.route)?;
                if proxy_url.as_ref().is_none_or(relays_udp)
                    && core.resolve_upstream_proxy(&quic_route)? == proxy_url
                {
                    return Ok(None);
                }
                tcp_upstream(
                    &core,
                    &ctx,
                    &tcp.authority,
                    &tcp.cert_target,
                    &tcp.sni,
                    &tcp.route,
                )
                .await
                .map(Some)
            })
        })
    };
    let (core_d, ctx_d, authority_d) =
        (Arc::clone(core), Arc::clone(conn_ctx), authority.to_owned());
    let dial: H3DialFn = Arc::new(move || {
        let (core, ctx, authority, dialer, spec) = (
            Arc::clone(&core_d),
            Arc::clone(&ctx_d),
            authority_d.clone(),
            dialer.clone(),
            spec.clone(),
        );
        Box::pin(async move {
            let conn = dialer.connect().await?;
            h3_handshake(&core, &ctx, &authority, conn, &spec).await
        })
    });
    Ok(UpstreamTransport::H3(Arc::new(H3Upstream::new(
        sender, dial, tcp_dial,
    ))))
}

async fn h3_handshake(
    core: &Arc<ProxyCore>,
    conn_ctx: &Arc<ConnContext>,
    authority: &str,
    conn: quinn::Connection,
    spec: &h3::ClientSpec,
) -> Result<h3::SendRequest, ProxyError> {
    let server_conn = Arc::new(ServerConn::new(
        authority.to_owned(),
        conn.local_ip().map(|ip| SocketAddr::new(ip, 0)),
        Some(conn.remote_address()),
    ));
    conn_ctx.set_server_conn(server_conn);
    let addons = core.addons_snapshot();
    for addon in &addons {
        addon.server_connected(conn_ctx);
    }
    for addon in &addons {
        addon.tls_established_server(conn_ctx);
    }
    let closed = conn.clone();
    let (sender, driver) = tokio::time::timeout(
        crate::upstream::HANDSHAKE_TIMEOUT,
        h3::handshake(conn, spec),
    )
    .await
    .map_err(|_| ProxyError::UpstreamDial("upstream h3 handshake: timed out".to_owned()))?
    .map_err(|e| ProxyError::UpstreamDial(format!("upstream h3 handshake: {e}")))?;
    tokio::spawn(driver);
    spawn_upstream_conn(core, conn_ctx, async move { closed.closed().await });
    Ok(sender)
}

/// TCP + TLS (ALPN `h2`, `http/1.1`) to `authority`, as HTTP/2 or HTTP/1.1. Every dial, the
/// later ones too, goes through the upstream `route` picks then.
pub(crate) async fn tcp_upstream(
    core: &Arc<ProxyCore>,
    conn_ctx: &Arc<ConnContext>,
    authority: &str,
    cert_target: &str,
    sni: &str,
    route: &UpstreamRequestInfo,
) -> Result<UpstreamTransport, ProxyError> {
    let (RoutedConn { io, proxy_url }, negotiated) =
        tcp_upstream_tls(core, conn_ctx, authority, cert_target, sni, route).await?;
    if negotiated.as_deref() == Some(b"h2") {
        let sender = hyper_h2(core, conn_ctx, io).await?;
        let (core_d, ctx_d, authority_d, cert_d, sni_d, route_d) = (
            Arc::clone(core),
            Arc::clone(conn_ctx),
            authority.to_owned(),
            cert_target.to_owned(),
            sni.to_owned(),
            route.clone(),
        );
        let dial: H2DialFn<HyperH2Sender> = Arc::new(move || {
            let (core, ctx, authority, cert_target, sni, route) = (
                Arc::clone(&core_d),
                Arc::clone(&ctx_d),
                authority_d.clone(),
                cert_d.clone(),
                sni_d.clone(),
                route_d.clone(),
            );
            Box::pin(async move {
                let (conn, negotiated) =
                    tcp_upstream_tls(&core, &ctx, &authority, &cert_target, &sni, &route).await?;
                if negotiated.as_deref() != Some(b"h2") {
                    return Err(ProxyError::UpstreamDial(format!(
                        "redialed upstream {authority} did not negotiate h2"
                    )));
                }
                hyper_h2(&core, &ctx, conn.io).await
            })
        });
        return Ok(UpstreamTransport::MitmH2(Arc::new(H2Upstream::new(
            sender, dial,
        ))));
    }
    let (sender, conn) = hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .preserve_header_case(true)
        .handshake(TokioIo::new(io))
        .await
        .map_err(|e| ProxyError::UpstreamDial(format!("upstream h1 handshake: {e}")))?;
    spawn_upstream_conn(core, conn_ctx, conn);
    // The H3 client multiplexes streams over this transport: pooled HTTP/1.1 connections, so
    // a long (or streaming) response never holds the others.
    let idle = H1Pool::default();
    idle.put(h1_key(authority, proxy_url.as_ref()), (sender, None));
    let key: H1KeyFn = {
        let (core, authority, route) = (Arc::clone(core), authority.to_owned(), route.clone());
        Arc::new(move || {
            let proxy_url = core.resolve_upstream_proxy(&route)?;
            Ok(h1_key(&authority, proxy_url.as_ref()))
        })
    };
    let (core_r, ctx_r, auth_r, cert_r, sni_r, route_r) = (
        Arc::clone(core),
        Arc::clone(conn_ctx),
        authority.to_owned(),
        cert_target.to_owned(),
        sni.to_owned(),
        route.clone(),
    );
    let dial: PooledH1DialFn = Arc::new(move || {
        let (core, ctx, authority, cert_target, sni, route) = (
            Arc::clone(&core_r),
            Arc::clone(&ctx_r),
            auth_r.clone(),
            cert_r.clone(),
            sni_r.clone(),
            route_r.clone(),
        );
        Box::pin(async move {
            let (RoutedConn { io, proxy_url }, negotiated) =
                tcp_upstream_tls(&core, &ctx, &authority, &cert_target, &sni, &route).await?;
            if negotiated.as_deref() == Some(b"h2") {
                return Err(ProxyError::UpstreamDial(format!(
                    "redialed upstream {authority} negotiated h2"
                )));
            }
            let (sender, conn) = hyper::client::conn::http1::Builder::new()
                .title_case_headers(true)
                .preserve_header_case(true)
                .handshake(TokioIo::new(io))
                .await
                .map_err(|e| ProxyError::UpstreamDial(format!("upstream h1 handshake: {e}")))?;
            spawn_upstream_conn(&core, &ctx, conn);
            Ok((h1_key(&authority, proxy_url.as_ref()), sender))
        })
    });
    Ok(UpstreamTransport::PooledH1(Arc::new(PooledH1 {
        idle,
        key,
        dial,
    })))
}

/// [`ProxyCore::dial_for`] through the upstream `route` picks now.
async fn dial_tcp(
    core: &ProxyCore,
    conn_ctx: &ConnContext,
    authority: &str,
    route: &UpstreamRequestInfo,
) -> Result<RoutedConn, ProxyError> {
    let proxy_url = core.resolve_upstream_proxy(route)?;
    let io = core
        .dial_for(conn_ctx, proxy_url.as_ref(), authority)
        .await?;
    Ok(RoutedConn { io, proxy_url })
}

/// The pool key of an HTTPS connection to `authority` through `proxy_url`.
fn h1_key(authority: &str, proxy_url: Option<&url::Url>) -> H1Key {
    (
        "https".to_owned(),
        authority.to_owned(),
        proxy_url.map(ToString::to_string),
    )
}

/// TCP + TLS (ALPN `h2`, `http/1.1`) to `authority` with the server hooks, through the upstream
/// `route` picks now; returns the TLS stream and the negotiated ALPN protocol.
async fn tcp_upstream_tls(
    core: &Arc<ProxyCore>,
    conn_ctx: &Arc<ConnContext>,
    authority: &str,
    cert_target: &str,
    sni: &str,
    route: &UpstreamRequestInfo,
) -> Result<(RoutedConn, Option<Vec<u8>>), ProxyError> {
    let tcp = dial_tcp(core, conn_ctx, authority, route).await?;
    let server_conn = Arc::new(ServerConn::new(
        authority.to_owned(),
        tcp.io.local_addr_opt(),
        tcp.io.peer_addr_opt(),
    ));
    conn_ctx.set_server_conn(server_conn);
    let addons = core.addons_snapshot();
    for addon in &addons {
        addon.server_connected(conn_ctx);
    }
    let alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let host = if sni.is_empty() {
        host_of(authority)
    } else {
        sni.to_owned()
    };
    #[cfg(feature = "browser-fingerprint")]
    let mirrored = match crate::fingerprint::quic::tcp_mirror_spec(conn_ctx) {
        Some(spec) if core.mirror_ok(cert_target) => {
            match tokio::time::timeout(
                crate::upstream::HANDSHAKE_TIMEOUT,
                crate::fingerprint::tls::connect(tcp.io, &spec, &host, &alpn, &core.tls_policy()),
            )
            .await
            .unwrap_or_else(|_| {
                Err(ProxyError::Tls(
                    "upstream tls handshake: timed out".to_owned(),
                ))
            }) {
                Ok(tls) => {
                    let negotiated = tls.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
                    let conn = RoutedConn {
                        io: Box::new(tls),
                        proxy_url: tcp.proxy_url,
                    };
                    Ok((conn, negotiated))
                }
                Err(err) => {
                    debug!("mirrored upstream TLS failed, retrying with rustls: {err}");
                    Err(dial_tcp(core, conn_ctx, authority, route).await?)
                }
            }
        }
        _ => Err(tcp),
    };
    #[cfg(not(feature = "browser-fingerprint"))]
    let mirrored: Result<_, RoutedConn> = Err(tcp);
    let (conn, negotiated): (RoutedConn, Option<Vec<u8>>) = match mirrored {
        Ok(pair) => pair,
        Err(tcp) => {
            let cfg = core.upstream_tls_config(cert_target, alpn)?;
            let name = server_name_for_upstream(sni, &host)?;
            let tls = tokio::time::timeout(
                crate::upstream::HANDSHAKE_TIMEOUT,
                TlsConnector::from(Arc::new(cfg)).connect(name, tcp.io),
            )
            .await
            .map_err(|_| ProxyError::Tls("upstream tls handshake: timed out".to_owned()))?
            .map_err(|e| ProxyError::Tls(format!("upstream tls handshake: {e}")))?;
            let negotiated = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
            let conn = RoutedConn {
                io: Box::new(tls),
                proxy_url: tcp.proxy_url,
            };
            (conn, negotiated)
        }
    };
    for addon in &addons {
        addon.tls_established_server(conn_ctx);
    }
    Ok((conn, negotiated))
}

/// QUIC client crypto for an upstream H3 connection to `target` (`host:port`): the upstream
/// TLS policy (verification, extra CAs, client certificate); plain rustls with the policy's
/// verification only if that config cannot be built.
fn upstream_quic_crypto(core: &ProxyCore, target: &str) -> Arc<dyn quinn::crypto::ClientConfig> {
    let policy = core.tls_policy();
    crate::upstream::quic_crypto(&policy, target).unwrap_or_else(|e| {
        debug!("upstream QUIC crypto for {target}: {e}");
        quic::rustls_client_crypto(!policy.verifies(), vec![b"h3".to_vec()])
    })
}

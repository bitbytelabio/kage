//! TLS MITM acceptor: client-hello inspection, upstream TLS dial, leaf issuance and inner HTTP serving.

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use http::{HeaderValue, Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};
use tracing::debug;

#[cfg(feature = "browser-fingerprint")]
use super::MirrorH2Sender;
use super::body::{HttpBody, empty_body};
use super::hooks::{run_request_error, run_request_headers};
use super::request::build_flow_request;
use super::response::{build_client_response, empty_response};
use super::{
    H1DialFn, H1Upstream, H2DialFn, H2Upstream, HyperH2Sender, ProxyCore, UpstreamTransport,
    forward_flow,
};
use crate::connection::{ConnContext, ServerConn};
use crate::detect::split_host_port;
use crate::entry::ClientDisconnectGuard;
use crate::error::ProxyError;
use crate::flow::{Flow, FlowResponse, Headers};
#[cfg(feature = "browser-fingerprint")]
use crate::upstream::PrefixedStream;
use crate::upstream::{
    BoxUpstreamIo, HANDSHAKE_TIMEOUT, UpstreamRequestInfo, server_name_for_upstream,
};
use crate::websocket::{dial_upstream_wss, is_ws_upgrade, run_upgraded_wss, wss_upstream_info};

/// Resolver returning a single pre-generated leaf [`CertifiedKey`] regardless of SNI.
#[derive(Debug)]
pub(crate) struct SingleCertResolver(pub(crate) Arc<CertifiedKey>);

impl ResolvesServerCert for SingleCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// The CONNECT target, so a failed mirrored handshake or a closed upstream can re-dial.
pub(crate) struct UpstreamTarget {
    /// [`crate::entry::tunnel_route`].
    pub(crate) route: UpstreamRequestInfo,
    pub(crate) addr: String,
}

impl UpstreamTarget {
    /// Dials the target again, on the route in force now.
    async fn dial(
        &self,
        core: &ProxyCore,
        conn_ctx: &ConnContext,
    ) -> Result<BoxUpstreamIo, ProxyError> {
        let proxy_url = core.resolve_upstream_proxy(&self.route)?;
        core.dial_for(conn_ctx, proxy_url.as_ref(), &self.addr)
            .await
    }
}

/// Raw client-bytes capture for this tunnel (`KAGE_FP_DUMP_DIR`).
#[cfg(feature = "browser-fingerprint")]
type DumpSlot = Option<crate::fingerprint::Dump>;
#[cfg(not(feature = "browser-fingerprint"))]
type DumpSlot = Option<Infallible>;

/// Records the client's actual hello capture, while substituting only the upstream mirroring spec
/// (and enabling H2 substitution) when stealth mode sees a non-browser ClientHello.
#[cfg(feature = "browser-fingerprint")]
fn record_client_hello(
    stealth: bool,
    conn_ctx: &ConnContext,
    client_raw: &[u8],
    client_spec: crate::fingerprint::hello::HelloSpec,
) {
    client_spec.report_unknown();
    let _ = conn_ctx
        .client_hello_raw
        .set(crate::connection::HelloCapture {
            raw: client_raw.to_vec(),
            ja4: client_spec.ja4(),
            identity: client_spec.identity(),
        });
    let upstream_spec = if stealth
        && let Some(sub) = crate::fingerprint::profiles::stealth_hello_for(&client_spec)
    {
        let _ = conn_ctx.stealth_h2_substitute.set(true);
        sub
    } else {
        client_spec
    };
    let _ = conn_ctx.client_hello.set(upstream_spec);
}

/// Performs client-hello inspection, upstream TLS handshake, leaf cert issuance, and serves
/// inner HTTP/1 or HTTP/2 over the MITM TLS tunnel (`attacker.httpsTlsDial`).
///
/// With the `browser-fingerprint` feature the raw ClientHello is read first and stored on the
/// connection, so every upstream TLS dial for it mirrors the client's fingerprint.
pub(crate) async fn handle_https_mitm<C>(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    connect_authority: String,
    client_io: C,
    upstream_tcp: BoxUpstreamIo,
    target: UpstreamTarget,
    disconnect_guard: Arc<ClientDisconnectGuard>,
) where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    #[cfg(feature = "browser-fingerprint")]
    if crate::fingerprint::enabled() {
        use crate::fingerprint::Dump;
        use crate::fingerprint::hello::{HelloSpec, read_client_hello};

        let mut client_io = client_io;
        let raw = match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_client_hello(&mut client_io))
            .await
        {
            Ok(Ok(raw)) => raw,
            Ok(Err(err)) => {
                debug!("client hello read failed: {err}");
                return;
            }
            Err(_) => {
                debug!("client hello read timed out");
                return;
            }
        };
        let client_raw = raw;
        let spec = HelloSpec::parse_records(&client_raw);
        let dump = Dump::new(
            spec.as_ref()
                .and_then(|s| s.server_name.as_deref())
                .unwrap_or(&connect_authority),
        );
        if let Some(d) = &dump {
            d.write("hello", &client_raw);
        }
        if let Some(client_spec) = spec {
            record_client_hello(core.stealth, &conn_ctx, &client_raw, client_spec);
        }
        let client_io = PrefixedStream::new(client_raw, client_io);
        mitm_tunnel(
            core,
            conn_ctx,
            connect_authority,
            client_io,
            upstream_tcp,
            target,
            dump,
            disconnect_guard,
        )
        .await;
        return;
    }
    mitm_tunnel(
        core,
        conn_ctx,
        connect_authority,
        client_io,
        upstream_tcp,
        target,
        None,
        disconnect_guard,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn mitm_tunnel<C>(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    connect_authority: String,
    client_io: C,
    upstream_tcp: BoxUpstreamIo,
    mut target: UpstreamTarget,
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(unused_variables))] dump: DumpSlot,
    disconnect_guard: Arc<ClientDisconnectGuard>,
) where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), client_io);
    let start = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor).await {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            debug!("client TLS ClientHello failed: {err}");
            return;
        }
        Err(_) => {
            debug!("client TLS ClientHello timed out");
            return;
        }
    };

    let ch = start.client_hello();
    let sni = ch.server_name().unwrap_or("").to_owned();
    if !sni.is_empty() {
        let _ = conn_ctx.client_sni.set(sni.clone());
        // A tunnel to an IP is dialed again by the name's route.
        target.route.host = crate::entry::rule_target(&target.route.host, Some(&sni));
    }
    let client_alpn: Vec<Vec<u8>> = ch
        .alpn()
        .map(|it| it.map(|p| p.to_vec()).collect())
        .unwrap_or_default();

    // Upstream HTTP/3 when the policy asks for it and the origin answers over QUIC; the
    // client keeps its own protocol.
    let (target_host, _) = split_host_port(&connect_authority);
    let h3_transport = upstream_h3(&core, &conn_ctx, &connect_authority, &sni, &target).await;
    let (server_tls, negotiated_alpn) = if h3_transport.is_some() {
        drop(upstream_tcp);
        let proto: &[u8] = if client_alpn.iter().any(|p| p == b"h2") {
            b"h2"
        } else {
            b"http/1.1"
        };
        (None, Some(proto.to_vec()))
    } else {
        // Upstream TLS handshake mirroring client SNI and ALPN (TLS 1.2/1.3 per ADR-034).
        match upstream_tls(
            &core,
            &conn_ctx,
            &sni,
            target_host,
            &client_alpn,
            upstream_tcp,
            &target,
        )
        .await
        {
            Ok((tls, alpn)) => (Some(tls), alpn),
            Err(err) => {
                debug!("upstream TLS handshake failed: {err}");
                return;
            }
        }
    };

    let negotiated_str = negotiated_alpn
        .as_deref()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    conn_ctx
        .client_conn
        .set_negotiated_protocol(negotiated_str.clone());

    if h3_transport.is_none() {
        for addon in &core.addons_snapshot() {
            addon.tls_established_server(&conn_ctx);
        }
    }

    // Issue leaf cert for ClientHello SNI; fall back to target_host when SNI is omitted (e.g.
    // IP-literal HTTPS per RFC 6066 §3).
    let ca = Arc::clone(&core.ca);
    let cert_name = if sni.is_empty() {
        target_host.to_owned()
    } else {
        sni.clone()
    };
    let cert_res = tokio::task::spawn_blocking(move || ca.get_cert(&cert_name)).await;
    let certified = match cert_res {
        Ok(Ok(c)) => c,
        Ok(Err(err)) => {
            debug!("ca.get_cert failed: {err}");
            return;
        }
        Err(err) => {
            debug!("ca.get_cert join error: {err}");
            return;
        }
    };

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_cfg =
        match ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions() {
            Ok(b) => b
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SingleCertResolver(certified))),
            Err(err) => {
                debug!("build client ServerConfig failed: {err}");
                return;
            }
        };
    server_cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    if let Some(proto) = &negotiated_alpn {
        server_cfg.alpn_protocols = vec![proto.clone()];
    }

    let client_tls = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        start.into_stream(Arc::new(server_cfg)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Err(_) => {
            debug!("client TLS handshake timed out");
            return;
        }
        Ok(Err(err)) => {
            debug!("client TLS handshake failed: {err}");
            // Auto-passthrough key: a tunnel to an IP matched by its hello's name pins the
            // pair `ip|name` (a shared CDN IP keeps intercepting its other names, and a spoofed
            // name on one IP cannot blind every other client's CONNECT to that name); anything
            // else pins the authority it was asked for, which is what its next CONNECT checks.
            let (host, _) = split_host_port(&connect_authority);
            let pin_host = if conn_ctx.tunnel_dial.get().is_some()
                && !sni.is_empty()
                && host.parse::<std::net::IpAddr>().is_ok()
            {
                format!(
                    "{}|{}",
                    host.trim_matches(['[', ']']),
                    sni.trim_end_matches('.')
                )
            } else {
                connect_authority.clone()
            };
            for addon in &core.addons_snapshot() {
                addon.client_tls_failed(&conn_ctx, &pin_host, &err);
            }
            return;
        }
    };

    if let Some(transport) = h3_transport {
        serve_client(
            core,
            conn_ctx,
            connect_authority,
            client_tls,
            transport,
            &dump,
            disconnect_guard,
        )
        .await;
        return;
    }
    let Some(server_tls) = server_tls else {
        return;
    };

    if negotiated_str == "h2" {
        let redial = Arc::new(H2Redial {
            core: Arc::clone(&core),
            conn_ctx: Arc::clone(&conn_ctx),
            authority: connect_authority.clone(),
            sni: sni.clone(),
            target_host: target_host.to_owned(),
            client_alpn,
            target,
        });
        #[cfg(feature = "browser-fingerprint")]
        if crate::fingerprint::enabled() {
            use crate::fingerprint::h2tap::{H2Spec, tap_client_h2};

            let mut client_tls = client_tls;
            let (spec, tapped) = tap_client_h2(&mut client_tls).await;
            if let Some(d) = &dump {
                d.write("h2", &tapped);
            }
            let substitute = core.stealth
                && conn_ctx
                    .stealth_h2_substitute
                    .get()
                    .copied()
                    .unwrap_or(false);
            let spec = if substitute {
                crate::fingerprint::profiles::stealth_h2_spec().or(spec)
            } else {
                spec
            };
            if let Some(s) = &spec {
                let _ = conn_ctx
                    .client_h2
                    .set((serde_json::to_string(s).unwrap_or_default(), s.akamai()));
            }
            let spec = spec.unwrap_or_else(H2Spec::chrome);
            let sender = match mirror_h2(&core, &conn_ctx, &spec, server_tls).await {
                Ok(sender) => sender,
                Err(err) => {
                    debug!("upstream h2 handshake failed: {err}");
                    return;
                }
            };
            let dial: H2DialFn<MirrorH2Sender> = Arc::new(move || {
                let (redial, spec) = (Arc::clone(&redial), spec.clone());
                Box::pin(async move {
                    let io = redial.tls().await?;
                    mirror_h2(&redial.core, &redial.conn_ctx, &spec, io).await
                })
            });
            let transport =
                UpstreamTransport::MitmH2Mirror(Arc::new(H2Upstream::new(sender, dial)));
            let client_io = PrefixedStream::new(tapped, client_tls);
            serve_client_h2(
                core,
                conn_ctx,
                connect_authority,
                client_io,
                transport,
                disconnect_guard,
            )
            .await;
            return;
        }

        let sender = match hyper_h2(&core, &conn_ctx, server_tls).await {
            Ok(sender) => sender,
            Err(err) => {
                debug!("upstream h2 handshake failed: {err}");
                return;
            }
        };
        let dial: H2DialFn<HyperH2Sender> = Arc::new(move || {
            let redial = Arc::clone(&redial);
            Box::pin(async move {
                let io = redial.tls().await?;
                hyper_h2(&redial.core, &redial.conn_ctx, io).await
            })
        });
        let transport = UpstreamTransport::MitmH2(Arc::new(H2Upstream::new(sender, dial)));
        serve_client_h2(
            core,
            conn_ctx,
            connect_authority,
            client_tls,
            transport,
            disconnect_guard,
        )
        .await;
    } else if !negotiated_str.is_empty()
        && negotiated_str != "http/1.1"
        && negotiated_str != "http/1.0"
    {
        if conn_ctx.must_inspect() {
            debug!("{negotiated_str} in a tunnel to {connect_authority} is not relayed unread");
            return;
        }
        // Non-HTTP ALPN protocol (e.g., mqtt, dot, postgresql): bridge TLS streams opaquely.
        let mut client_tls = client_tls;
        let mut server_tls = server_tls;
        let _ = tokio::io::copy_bidirectional(&mut client_tls, &mut server_tls).await;
    } else {
        let (sender, h1_conn) = match hyper::client::conn::http1::Builder::new()
            .title_case_headers(true)
            .preserve_header_case(true)
            .handshake(TokioIo::new(server_tls))
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                debug!("upstream h1 handshake failed: {err}");
                return;
            }
        };
        spawn_upstream_conn(&core, &conn_ctx, h1_conn);

        let redial = Arc::new(H2Redial {
            core: Arc::clone(&core),
            conn_ctx: Arc::clone(&conn_ctx),
            authority: connect_authority.clone(),
            sni,
            target_host: target_host.to_owned(),
            client_alpn: vec![b"http/1.1".to_vec()],
            target,
        });
        let h1_dial: H1DialFn = Arc::new(move || {
            let redial = Arc::clone(&redial);
            Box::pin(async move {
                let io = redial.tls_h1().await?;
                let (sender, h1_conn) = hyper::client::conn::http1::Builder::new()
                    .title_case_headers(true)
                    .preserve_header_case(true)
                    .handshake(TokioIo::new(io))
                    .await
                    .map_err(|e| ProxyError::UpstreamDial(format!("upstream h1 handshake: {e}")))?;
                spawn_upstream_conn(&redial.core, &redial.conn_ctx, h1_conn);
                Ok(sender)
            })
        });
        let transport = UpstreamTransport::MitmH1(Arc::new(H1Upstream::new(sender, Some(h1_dial))));
        let service = mitm_service(
            core,
            conn_ctx,
            connect_authority,
            transport,
            disconnect_guard,
        );
        let mut h1_builder = hyper::server::conn::http1::Builder::new();
        h1_builder
            .title_case_headers(true)
            .preserve_header_case(true)
            .keep_alive(true);
        if let Err(err) = h1_builder
            .serve_connection(TokioIo::new(client_tls), service)
            .with_upgrades()
            .await
        {
            debug!("client h1 MITM serve ended: {err}");
        }
    }
}

/// Resolves the `Alt-Svc` cache key (by `server_name`: SNI falling back to `host`), effective
/// TLS SNI, and UDP dial target (`host:h3_port`) for an upstream HTTP/3 upgrade. `proxy` is the
/// upstream proxy of the tunnel.
fn resolve_h3_target<'a>(
    core: &ProxyCore,
    authority: &'a str,
    sni: &'a str,
    policy: crate::UpstreamH3,
    proxy: Option<&url::Url>,
) -> Option<(String, &'a str, String, u16)> {
    let (host, port) = split_host_port(authority);
    let port: u16 = port.and_then(|p| p.parse().ok()).unwrap_or(443);
    let same_upstream = |target: String, dialed: &str| {
        let info = UpstreamRequestInfo {
            method: "CONNECT".to_owned(),
            host: target,
            url: crate::entry::authority_uri(dialed),
        };
        core.resolve_upstream_proxy(&info)
            .is_ok_and(|p| p.as_ref() == proxy)
    };
    // A tunnel to an IP: the hello's name may have a route (an upstream proxy) the IP did
    // not; QUIC would dial around it, so the TCP path (which routes by SNI) is taken.
    if !sni.is_empty() && sni != host {
        let named = crate::altsvc::key(sni, port);
        if !same_upstream(named.clone(), &named) {
            return None;
        }
    }
    let server_name = if sni.is_empty() { host } else { sni };
    let key = crate::altsvc::key(server_name, port);
    if core.alt_svc.in_backoff(&key) {
        return None;
    }
    let (cache_key, h3_port) = match policy {
        crate::UpstreamH3::Force => (key, port),
        crate::UpstreamH3::AltSvc => {
            if let Some(p) = core.alt_svc.h3_port(&key) {
                (key, p)
            } else if !sni.is_empty() && !sni.eq_ignore_ascii_case(host) {
                // `forward_flow` learns `Alt-Svc` under the HTTP request's `Host` origin; when a
                // client sends a different `Host` (e.g. `Host: 127.0.0.1:<port>` with SNI
                // `localhost`), fall back to the tunnel host key only when `sni` is not backed off.
                let host_key = crate::altsvc::key(host, port);
                if core.alt_svc.in_backoff(&host_key) {
                    return None;
                }
                (host_key.clone(), core.alt_svc.h3_port(&host_key)?)
            } else {
                return None;
            }
        }
        crate::UpstreamH3::Off => return None,
    };
    let h3_authority = crate::altsvc::key(host, h3_port);
    // The advertised port may have a route of its own, which QUIC would dial around too.
    if h3_port != port && !same_upstream(crate::altsvc::key(server_name, h3_port), &h3_authority) {
        return None;
    }
    Some((cache_key, server_name, h3_authority, h3_port))
}

/// The HTTP/3 upstream for a TCP client per the upstream-h3 policy, or `None` (policy off, an
/// upstream proxy that relays no UDP, no fresh `Alt-Svc` entry, recent QUIC failure, or the QUIC
/// dial failed).
async fn upstream_h3(
    core: &Arc<ProxyCore>,
    conn_ctx: &Arc<ConnContext>,
    authority: &str,
    sni: &str,
    target: &UpstreamTarget,
) -> Option<UpstreamTransport> {
    let policy = core.upstream_h3();
    if policy == crate::UpstreamH3::Off || !core.allow_tunnel_h3() {
        return None;
    }
    let proxy = core.resolve_upstream_proxy(&target.route).ok()?;
    if !proxy.as_ref().is_none_or(crate::udp::relays_udp) {
        return None;
    }
    let (key, server_name, h3_authority, h3_port) =
        resolve_h3_target(core, authority, sni, policy, proxy.as_ref())?;
    let resolve = core.udp_resolver(h3_authority.clone());
    let (cert_host, _) = split_host_port(&target.addr);
    let h3_cert_target = crate::altsvc::key(cert_host, h3_port);
    let dialer = crate::quic::UpstreamQuic::new(
        core,
        conn_ctx,
        server_name,
        &h3_cert_target,
        &resolve,
        UpstreamRequestInfo {
            method: "CONNECT".to_owned(),
            host: crate::altsvc::key(server_name, h3_port),
            url: crate::entry::authority_uri(&h3_authority),
        },
    );
    let conn = match tokio::time::timeout(QUIC_UPGRADE_TIMEOUT, dialer.connect()).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(err)) => {
            debug!("upstream http/3 to {authority} failed, using TCP: {err}");
            core.alt_svc.mark_failed(&key);
            return None;
        }
        Err(_) => {
            debug!("upstream http/3 to {authority} timed out, using TCP");
            core.alt_svc.mark_failed(&key);
            return None;
        }
    };
    let spec = crate::quic::upstream_spec(conn_ctx, None);
    let (host, port) = split_host_port(authority);
    let tcp = crate::quic::TcpTarget {
        authority: kage_scope::join_host_port(host, port.unwrap_or("443")),
        cert_target: target.addr.clone(),
        sni: sni.to_owned(),
        route: target.route.clone(),
    };
    match crate::quic::h3_upstream(core, conn_ctx, authority, conn, spec, dialer, tcp).await {
        Ok(t) => Some(t),
        Err(err) => {
            debug!("upstream http/3 to {authority} failed, using TCP: {err}");
            core.alt_svc.mark_failed(&key);
            None
        }
    }
}

/// How long an upstream HTTP/3 attempt may take before the TCP path is used.
const QUIC_UPGRADE_TIMEOUT: Duration = Duration::from_secs(3);

/// Serves the client's TLS connection (HTTP/2 or HTTP/1.1 by its ALPN) over `transport`.
async fn serve_client<I>(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    connect_authority: String,
    client_tls: tokio_rustls::server::TlsStream<I>,
    transport: UpstreamTransport,
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(unused_variables))] dump: &DumpSlot,
    disconnect_guard: Arc<ClientDisconnectGuard>,
) where
    I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let h2 = client_tls.get_ref().1.alpn_protocol() == Some(b"h2");
    if h2 {
        #[cfg(feature = "browser-fingerprint")]
        if crate::fingerprint::enabled() {
            use crate::fingerprint::h2tap::tap_client_h2;

            let mut client_tls = client_tls;
            let (spec, tapped) = tap_client_h2(&mut client_tls).await;
            if let Some(d) = dump {
                d.write("h2", &tapped);
            }
            let substitute = core.stealth
                && conn_ctx
                    .stealth_h2_substitute
                    .get()
                    .copied()
                    .unwrap_or(false);
            let spec = if substitute {
                crate::fingerprint::profiles::stealth_h2_spec().or(spec)
            } else {
                spec
            };
            if let Some(s) = &spec {
                let _ = conn_ctx
                    .client_h2
                    .set((serde_json::to_string(s).unwrap_or_default(), s.akamai()));
            }
            let client_io = PrefixedStream::new(tapped, client_tls);
            serve_client_h2(
                core,
                conn_ctx,
                connect_authority,
                client_io,
                transport,
                disconnect_guard,
            )
            .await;
            return;
        }
        serve_client_h2(
            core,
            conn_ctx,
            connect_authority,
            client_tls,
            transport,
            disconnect_guard,
        )
        .await;
        return;
    }
    let service = mitm_service(
        core,
        conn_ctx,
        connect_authority,
        transport,
        disconnect_guard,
    );
    let mut h1_builder = hyper::server::conn::http1::Builder::new();
    h1_builder
        .title_case_headers(true)
        .preserve_header_case(true)
        .keep_alive(true);
    if let Err(err) = h1_builder
        .serve_connection(TokioIo::new(client_tls), service)
        .with_upgrades()
        .await
    {
        debug!("client h1 MITM serve ended: {err}");
    }
}

/// Upstream TLS on `upstream_tcp`: the client's mirrored fingerprint (BoringSSL) when its hello
/// is known, else rustls. A failed mirrored handshake re-dials once and falls back to rustls.
/// Returns the stream and the negotiated ALPN protocol.
async fn upstream_tls(
    core: &ProxyCore,
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(unused_variables))]
    conn_ctx: &ConnContext,
    sni: &str,
    target_host: &str,
    client_alpn: &[Vec<u8>],
    upstream_tcp: BoxUpstreamIo,
    target: &UpstreamTarget,
) -> Result<(BoxUpstreamIo, Option<Vec<u8>>), ProxyError> {
    #[cfg(feature = "browser-fingerprint")]
    let upstream_tcp = match conn_ctx.client_hello() {
        Some(spec) if core.mirror_ok(&target.addr) => {
            let host = if sni.is_empty() { target_host } else { sni };
            let mirrored = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                crate::fingerprint::tls::connect(
                    upstream_tcp,
                    spec,
                    host,
                    client_alpn,
                    &core.tls_policy(),
                ),
            )
            .await
            .unwrap_or_else(|_| {
                Err(ProxyError::Tls(
                    "upstream tls handshake: timed out".to_owned(),
                ))
            });
            match mirrored {
                Ok(tls) => {
                    let alpn = tls.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
                    return Ok((Box::new(tls), alpn));
                }
                Err(err) => {
                    debug!("mirrored upstream TLS failed, retrying with rustls: {err}");
                    target.dial(core, conn_ctx).await?
                }
            }
        }
        _ => upstream_tcp,
    };

    let cfg = core.upstream_tls_config(&target.addr, client_alpn.to_vec())?;
    let server_name = server_name_for_upstream(sni, target_host)?;
    let tls = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        TlsConnector::from(Arc::new(cfg)).connect(server_name, upstream_tcp),
    )
    .await
    .map_err(|_| ProxyError::Tls("upstream tls handshake: timed out".to_owned()))?
    .map_err(|e| ProxyError::Tls(format!("upstream tls handshake: {e}")))?;
    let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    Ok((Box::new(tls), alpn))
}

/// What redialing a MITM HTTP/2 upstream needs: the CONNECT target and the client's TLS
/// parameters.
struct H2Redial {
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    authority: String,
    sni: String,
    target_host: String,
    client_alpn: Vec<Vec<u8>>,
    target: UpstreamTarget,
}

impl H2Redial {
    /// A fresh TCP + TLS upstream that negotiated `h2`, with the same server hooks as the
    /// first dial.
    async fn tls(&self) -> Result<BoxUpstreamIo, ProxyError> {
        let tcp = self.target.dial(&self.core, &self.conn_ctx).await?;
        self.conn_ctx.set_server_conn(Arc::new(ServerConn::new(
            self.authority.clone(),
            tcp.local_addr_opt(),
            tcp.peer_addr_opt(),
        )));
        let addons = self.core.addons_snapshot();
        for addon in &addons {
            addon.server_connected(&self.conn_ctx);
        }
        let (tls, alpn) = upstream_tls(
            &self.core,
            &self.conn_ctx,
            &self.sni,
            &self.target_host,
            &self.client_alpn,
            tcp,
            &self.target,
        )
        .await?;
        if alpn.as_deref() != Some(b"h2") {
            return Err(ProxyError::UpstreamDial(format!(
                "redialed upstream {} did not negotiate h2",
                self.authority
            )));
        }
        for addon in &addons {
            addon.tls_established_server(&self.conn_ctx);
        }
        Ok(tls)
    }

    /// A fresh TCP + TLS upstream for HTTP/1.1 keep-alive redial.
    async fn tls_h1(&self) -> Result<BoxUpstreamIo, ProxyError> {
        let tcp = self.target.dial(&self.core, &self.conn_ctx).await?;
        self.conn_ctx.set_server_conn(Arc::new(ServerConn::new(
            self.authority.clone(),
            tcp.local_addr_opt(),
            tcp.peer_addr_opt(),
        )));
        let addons = self.core.addons_snapshot();
        for addon in &addons {
            addon.server_connected(&self.conn_ctx);
        }
        let (tls, _alpn) = upstream_tls(
            &self.core,
            &self.conn_ctx,
            &self.sni,
            &self.target_host,
            &self.client_alpn,
            tcp,
            &self.target,
        )
        .await?;
        for addon in &addons {
            addon.tls_established_server(&self.conn_ctx);
        }
        Ok(tls)
    }
}

/// HTTP/2 handshake (hyper) on `io`; the connection is driven by [`spawn_upstream_conn`].
pub(crate) async fn hyper_h2(
    core: &Arc<ProxyCore>,
    conn_ctx: &Arc<ConnContext>,
    io: BoxUpstreamIo,
) -> Result<HyperH2Sender, ProxyError> {
    let (sender, conn) = tokio::time::timeout(
        crate::upstream::HANDSHAKE_TIMEOUT,
        hyper::client::conn::http2::Builder::new(TokioExecutor::new()).handshake(TokioIo::new(io)),
    )
    .await
    .map_err(|_| ProxyError::UpstreamDial("upstream h2 handshake: timed out".to_owned()))?
    .map_err(|e| ProxyError::UpstreamDial(format!("upstream h2 handshake: {e}")))?;
    spawn_upstream_conn(core, conn_ctx, conn);
    Ok(sender)
}

/// HTTP/2 handshake mirroring the client's preface `spec` on `io`; the connection is driven by
/// [`spawn_upstream_conn`].
#[cfg(feature = "browser-fingerprint")]
async fn mirror_h2(
    core: &Arc<ProxyCore>,
    conn_ctx: &Arc<ConnContext>,
    spec: &crate::fingerprint::h2tap::H2Spec,
    io: BoxUpstreamIo,
) -> Result<MirrorH2Sender, ProxyError> {
    let (sender, conn) = tokio::time::timeout(
        crate::upstream::HANDSHAKE_TIMEOUT,
        spec.client_builder().handshake::<_, bytes::Bytes>(io),
    )
    .await
    .map_err(|_| ProxyError::UpstreamDial("upstream h2 handshake: timed out".to_owned()))?
    .map_err(|e| ProxyError::UpstreamDial(format!("upstream h2 handshake: {e}")))?;
    spawn_upstream_conn(core, conn_ctx, conn);
    Ok(sender)
}

/// Drives an upstream connection task and reports `server_disconnected` when it ends.
pub(crate) fn spawn_upstream_conn<F>(core: &Arc<ProxyCore>, conn_ctx: &Arc<ConnContext>, conn: F)
where
    F: Future + Send + 'static,
{
    let conn_ctx = Arc::clone(conn_ctx);
    let core = Arc::clone(core);
    tokio::spawn(async move {
        let _ = conn.await;
        for addon in core.addons_snapshot() {
            addon.server_disconnected(&conn_ctx);
        }
    });
}

/// The hyper service answering the client inside the MITM tunnel.
fn mitm_service(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    connect_authority: String,
    transport: UpstreamTransport,
    disconnect_guard: Arc<ClientDisconnectGuard>,
) -> impl hyper::service::Service<
    Request<Incoming>,
    Response = Response<HttpBody>,
    Error = Infallible,
    Future = impl Future<Output = Result<Response<HttpBody>, Infallible>> + Send,
> + Clone {
    service_fn(move |req: Request<Incoming>| {
        let core = Arc::clone(&core);
        let ctx = Arc::clone(&conn_ctx);
        let transport = transport.clone();
        let auth = connect_authority.clone();
        let guard = Arc::clone(&disconnect_guard);
        async move {
            Ok::<Response<HttpBody>, Infallible>(
                serve_mitm_http(core, ctx, transport, auth, true, guard, req).await,
            )
        }
    })
}

/// Serves the client's HTTP/2 connection inside the MITM tunnel.
async fn serve_client_h2<I>(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    connect_authority: String,
    client_io: I,
    transport: UpstreamTransport,
    disconnect_guard: Arc<ClientDisconnectGuard>,
) where
    I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let service = mitm_service(
        core,
        conn_ctx,
        connect_authority,
        transport,
        disconnect_guard,
    );
    let mut h2_builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    h2_builder.max_concurrent_streams(100);
    if let Err(err) = h2_builder
        .serve_connection(TokioIo::new(client_io), service)
        .await
    {
        debug!("client h2 serve ended: {err}");
    }
}

/// Inner HTTP handler inside a MITM TLS tunnel (handles `wss://` upgrade vs normal `forward_flow`).
async fn serve_mitm_http(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    transport: UpstreamTransport,
    connect_authority: String,
    is_https: bool,
    disconnect_guard: Arc<ClientDisconnectGuard>,
    req: Request<Incoming>,
) -> Response<HttpBody> {
    if is_https && is_ws_upgrade(req.headers(), req.version()) {
        return upgrade_websocket(
            core,
            conn_ctx,
            &connect_authority,
            true,
            disconnect_guard,
            None,
            req,
        )
        .await;
    }
    let default_scheme = if is_https { "https" } else { "http" };
    forward_flow(
        core,
        conn_ctx,
        transport,
        default_scheme,
        &connect_authority,
        req.map(super::RecvBody::Hyper),
    )
    .await
}

/// Answers a client's WebSocket upgrade on a server connection (MITM tunnel, direct/invisible
/// HTTP request, or reverse listener): runs the request hooks, dials the upstream `wss://` (`tls`)
/// or `ws://` before upgrading the client, then relays messages on a new flow. A failed upstream
/// dial is a request error and answers `502` (`407` when the upstream proxy wants credentials).
/// `disconnect_guard` is held until the relay ends: the client is connected while it runs. When
/// `stop` becomes `true` (or its sender drops), the upgraded relay terminates.
pub(crate) async fn upgrade_websocket(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    authority: &str,
    tls: bool,
    disconnect_guard: Arc<ClientDisconnectGuard>,
    stop: Option<tokio::sync::watch::Receiver<bool>>,
    mut req: Request<Incoming>,
) -> Response<HttpBody> {
    let scheme = if tls { "https" } else { "http" };
    let flow_req = build_flow_request(&req, scheme, authority);
    let orig_host = crate::detect::uri_host_port(&flow_req.url).to_owned();
    let orig_scheme = flow_req.url.scheme().cloned();
    let flow = Flow::new(Arc::clone(&conn_ctx), flow_req);
    conn_ctx.flow_count.fetch_add(1, Ordering::Relaxed);
    let addons = core.addons_snapshot();

    let (mut flow, short_circuit) = run_request_headers(&addons, flow).await;
    if short_circuit {
        let resp = flow
            .response
            .clone()
            .unwrap_or_else(|| FlowResponse::new(200, Headers::new()));
        flow.finish();
        return build_client_response(&flow.request.method, resp, None, None, None, req.version());
    }
    if core.stealth {
        super::stealth::apply(&mut flow.request);
    }
    let base_req = flow.request.clone();
    let retargeted = crate::detect::uri_host_port(&base_req.url) != orig_host
        || base_req.url.scheme() != orig_scheme.as_ref();
    let effective_tls = base_req.url.scheme_str().map_or(tls, |s| {
        s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("wss")
    });

    // The dial goes to the tunnel's address whatever the `Host` says, so its route does too.
    let (host, port) = split_host_port(authority);
    let default_port = if tls { "443" } else { "80" };
    let tunnel_addr = kage_scope::join_host_port(host, port.unwrap_or(default_port));
    let route = if retargeted
        || authority.is_empty()
        || crate::detect::uri_addr(&base_req.url).eq_ignore_ascii_case(&tunnel_addr)
    {
        wss_upstream_info(&base_req)
    } else {
        crate::entry::tunnel_route(&tunnel_addr, conn_ctx.client_sni.get().map(String::as_str))
    };

    // Dial the upstream before upgrading the client.
    let dialed = match core.resolve_upstream_proxy(&route) {
        Ok(proxy_url) => {
            dial_upstream_wss(
                &base_req,
                authority,
                &conn_ctx,
                proxy_url.as_ref(),
                &core,
                &addons,
                effective_tls,
                retargeted,
            )
            .await
        }
        Err(err) => Err(err),
    };
    let (server_ws, accept, ws_url, extra_101_headers, heads) = match dialed {
        Ok(v) => v,
        Err(err) => {
            debug!("websocket upstream dial error: {err}");
            let auth = matches!(err, ProxyError::ProxyAuthRequired(_));
            run_request_error(&addons, &flow, &err).await;
            flow.finish();
            return if auth {
                super::proxy_auth_required_response()
            } else {
                empty_response(StatusCode::BAD_GATEWAY)
            };
        }
    };
    flow.finish();

    let on_upgrade = hyper::upgrade::on(&mut req);
    let breakpoint = core.breakpoint_snapshot();
    tokio::spawn(async move {
        let _disconnect_guard = disconnect_guard;
        if stop.as_ref().is_some_and(|rx| *rx.borrow()) {
            return;
        }
        let mut stop_upgrade = stop.clone();
        let upgraded = match tokio::select! {
            biased;
            () = async {
                match stop_upgrade.as_mut() {
                    Some(rx) => {
                        let _ = rx.wait_for(|&c| c).await;
                    }
                    None => std::future::pending().await,
                }
            } => None,
            res = tokio::time::timeout(HANDSHAKE_TIMEOUT, on_upgrade) => Some(res),
        } {
            Some(Ok(Ok(upgraded))) => upgraded,
            Some(Ok(Err(err))) => {
                debug!("websocket client upgrade failed: {err}");
                return;
            }
            Some(Err(_)) => {
                debug!("websocket client upgrade timed out");
                return;
            }
            None => return,
        };
        let _ = run_upgraded_wss(
            TokioIo::new(upgraded),
            server_ws,
            base_req,
            ws_url,
            Some(heads),
            conn_ctx,
            addons,
            breakpoint,
            stop,
        )
        .await;
    });

    let mut builder = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade");
    if let Ok(val) = HeaderValue::from_str(&accept) {
        builder = builder.header("Sec-WebSocket-Accept", val);
    }
    for (name, val) in extra_101_headers {
        builder = builder.header(name, val);
    }
    builder
        .body(empty_body())
        .unwrap_or_else(|_| empty_response(StatusCode::BAD_GATEWAY))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::resolve_h3_target;
    use crate::{Proxy, ProxyOptions, UpstreamH3};

    const IP: &str = "93.184.216.34:443";

    #[test]
    fn upstream_h3_keys_alt_svc_and_backoff_by_sni_while_dialing_tunnel_host() {
        let proxy = Proxy::new(ProxyOptions::default()).expect("proxy");
        let core = &proxy.core;
        let sni_key = crate::altsvc::key("example.com", 443);
        core.alt_svc.learn(&sni_key, r#"h3=":8443"; ma=60"#);

        // IP tunnel (`93.184.216.34:443`) with SNI `example.com` finds the hostname entry and
        // targets UDP on the tunnel IP with the advertised H3 port.
        let resolved = resolve_h3_target(core, IP, "example.com", UpstreamH3::AltSvc, None);
        assert_eq!(
            resolved,
            Some((
                "example.com:443".to_owned(),
                "example.com",
                "93.184.216.34:8443".to_owned(),
                8443,
            ))
        );

        // Backoff on the raw IP key does not mask the SNI entry; backoff on the SNI key does.
        core.alt_svc
            .mark_failed(&crate::altsvc::key("93.184.216.34", 443));
        assert!(resolve_h3_target(core, IP, "example.com", UpstreamH3::AltSvc, None).is_some());
        core.alt_svc.mark_failed(&sni_key);
        assert!(resolve_h3_target(core, IP, "example.com", UpstreamH3::AltSvc, None).is_none());

        // Empty SNI falls back to the tunnel host.
        let ip_key = crate::altsvc::key("10.0.0.1", 443);
        core.alt_svc.learn(&ip_key, r#"h3=":443"; ma=60"#);
        assert_eq!(
            resolve_h3_target(core, "10.0.0.1:443", "", UpstreamH3::AltSvc, None),
            Some((
                "10.0.0.1:443".to_owned(),
                "10.0.0.1",
                "10.0.0.1:443".to_owned(),
                443,
            ))
        );
    }

    #[test]
    fn upstream_h3_needs_the_tunnels_own_upstream_for_the_name_and_the_port() {
        let url = |s: &str| url::Url::parse(s).expect("url");
        let us = url("socks5h://us:t@127.0.0.1:1#udp");
        let jp = url("socks5h://jp:t@127.0.0.1:1#udp");
        let proxy = Proxy::new(ProxyOptions::default()).expect("proxy");
        let (name, port) = (us.clone(), jp.clone());
        proxy.set_upstream_proxy(Arc::new(move |info| match info.host.as_str() {
            "broken.test:443" => Err(crate::ProxyError::Other("no route".to_owned())),
            "direct.test:443" => Ok(None),
            // An own route for the advertised port.
            "us.test:8443" => Ok(Some(port.clone())),
            _ => Ok(Some(name.clone())),
        }));
        let core = &proxy.core;
        let force = |sni, proxy| resolve_h3_target(core, IP, sni, UpstreamH3::Force, proxy);
        assert!(force("us.test", Some(&us)).is_some());
        assert!(force("us.test", Some(&jp)).is_none(), "another tunnel");
        assert!(force("us.test", None).is_none(), "the name has a tunnel");
        assert!(force("direct.test", None).is_some());
        assert!(force("direct.test", Some(&us)).is_none());
        assert!(force("broken.test", None).is_none());

        let alt = || resolve_h3_target(core, IP, "us.test", UpstreamH3::AltSvc, Some(&us));
        let key = crate::altsvc::key("us.test", 443);
        core.alt_svc.learn(&key, r#"h3=":443""#);
        assert!(alt().is_some());
        core.alt_svc.learn(&key, r#"h3=":8443""#);
        assert!(alt().is_none(), "port 8443 goes through the other tunnel");
    }

    #[cfg(feature = "browser-fingerprint")]
    #[test]
    fn record_client_hello_keeps_actual_capture_and_substitutes_only_upstream_spec() {
        use super::record_client_hello;
        use crate::connection::{ClientConn, ConnContext};
        use crate::fingerprint::hello::{EXT_ALPN, EXT_SERVER_NAME, HelloSpec};

        let non_browser = HelloSpec {
            legacy_version: 0x0303,
            cipher_suites: vec![0x1301, 0x1302, 0xc02f],
            extensions: vec![EXT_SERVER_NAME, EXT_ALPN],
            server_name: Some("target.example".to_owned()),
            alpn: vec![b"http/1.1".to_vec()],
            ..HelloSpec::default()
        };
        let raw = b"raw-client-hello-bytes";
        let stealth_profile =
            crate::fingerprint::profiles::by_id(crate::stealth::PROFILE_ID).expect("profile");

        let sub_ctx = ConnContext::new(Arc::new(ClientConn::new(None)));
        record_client_hello(true, &sub_ctx, raw, non_browser.clone());
        let cap = sub_ctx.client_hello_raw.get().expect("capture stored");
        assert_eq!(cap.raw, raw);
        assert_eq!(cap.ja4, non_browser.ja4());
        assert_eq!(cap.identity, non_browser.identity());
        assert_eq!(sub_ctx.client_hello(), Some(&stealth_profile.tcp_hello));
        assert_eq!(sub_ctx.stealth_h2_substitute.get(), Some(&true));

        let off_ctx = ConnContext::new(Arc::new(ClientConn::new(None)));
        record_client_hello(false, &off_ctx, raw, non_browser.clone());
        assert_eq!(off_ctx.client_hello(), Some(&non_browser));
        assert_eq!(off_ctx.stealth_h2_substitute.get(), None);

        let browser = HelloSpec::parse_records(include_bytes!(
            "../../tests/fixtures/hello/firefox161-macos.bin"
        ))
        .expect("firefox fixture");
        let browser_ctx = ConnContext::new(Arc::new(ClientConn::new(None)));
        record_client_hello(true, &browser_ctx, raw, browser.clone());
        let browser_cap = browser_ctx.client_hello_raw.get().expect("capture stored");
        assert_eq!(browser_cap.raw, raw);
        assert_eq!(browser_cap.ja4, browser.ja4());
        assert_eq!(browser_cap.identity, browser.identity());
        assert_eq!(browser_ctx.client_hello(), Some(&browser));
        assert_eq!(browser_ctx.stealth_h2_substitute.get(), None);
    }
}

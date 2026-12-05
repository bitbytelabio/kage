//! TLS MITM acceptor: client-hello inspection, upstream TLS dial, leaf issuance and inner HTTP serving.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use http::{HeaderValue, Request, Response, StatusCode, Version};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};
use tracing::debug;

use super::body::{HttpBody, empty_body};
use super::hooks::run_request_headers;
use super::request::build_flow_request;
use super::response::{build_client_response, empty_response};
use super::{ProxyCore, UpstreamTransport, attack};
use crate::connection::ConnContext;
use crate::detect::split_host_port;
use crate::flow::{Flow, FlowResponse, Headers};
use crate::upstream::{BoxUpstreamIo, build_upstream_tls_config, server_name_for_upstream};
use crate::websocket::{dial_upstream_wss, run_upgraded_wss, wss_upstream_info};

/// Resolver returning a single pre-generated leaf [`CertifiedKey`] regardless of SNI.
#[derive(Debug)]
struct SingleCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for SingleCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// Performs client-hello inspection, upstream TLS handshake, leaf cert issuance, and serves
/// inner HTTP/1 or HTTP/2 over the MITM TLS tunnel (`attacker.httpsTlsDial`).
pub(crate) async fn handle_https_mitm<C>(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    connect_authority: String,
    client_io: C,
    upstream_tcp: BoxUpstreamIo,
) where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), client_io);
    let start = match acceptor.await {
        Ok(s) => s,
        Err(err) => {
            debug!("client TLS ClientHello failed: {err}");
            return;
        }
    };

    let ch = start.client_hello();
    let sni = ch.server_name().unwrap_or("").to_owned();
    let client_alpn: Vec<Vec<u8>> = ch
        .alpn()
        .map(|it| it.map(|p| p.to_vec()).collect())
        .unwrap_or_default();

    // Upstream TLS handshake mirroring client SNI and ALPN (TLS 1.2/1.3 per ADR-034).
    let upstream_tls_cfg = match build_upstream_tls_config(core.ssl_insecure, client_alpn) {
        Ok(c) => c,
        Err(err) => {
            debug!("build upstream TLS config failed: {err}");
            return;
        }
    };
    let (target_host, _) = split_host_port(&connect_authority);
    let server_name = match server_name_for_upstream(&sni, target_host) {
        Ok(sn) => sn,
        Err(err) => {
            debug!("server_name_for_upstream failed: {err}");
            return;
        }
    };
    let connector = TlsConnector::from(Arc::new(upstream_tls_cfg));
    let server_tls = match connector.connect(server_name, upstream_tcp).await {
        Ok(s) => s,
        Err(err) => {
            debug!("upstream TLS handshake failed: {err}");
            return;
        }
    };

    let negotiated_alpn = server_tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());
    let negotiated_str = negotiated_alpn
        .as_deref()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    conn_ctx
        .client_conn
        .set_negotiated_protocol(negotiated_str.clone());

    let addons = core.addons_snapshot();
    for addon in &addons {
        addon.tls_established_server(&conn_ctx);
    }

    // Issue leaf cert for ClientHello SNI (empty SNI -> empty DNS SAN, ADR-034).
    let ca = Arc::clone(&core.ca);
    let sni_for_cert = sni.clone();
    let cert_res = tokio::task::spawn_blocking(move || ca.get_cert(&sni_for_cert)).await;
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

    let client_tls = match start.into_stream(Arc::new(server_cfg)).await {
        Ok(s) => s,
        Err(err) => {
            debug!("client TLS handshake failed: {err}");
            return;
        }
    };

    if negotiated_str == "h2" {
        let (sender, h2_conn) = match hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(server_tls))
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                debug!("upstream h2 handshake failed: {err}");
                return;
            }
        };
        let conn_ctx_close = Arc::clone(&conn_ctx);
        let core_close = Arc::clone(&core);
        tokio::spawn(async move {
            let _ = h2_conn.await;
            for addon in core_close.addons_snapshot() {
                addon.server_disconnected(&conn_ctx_close);
            }
        });

        let transport = UpstreamTransport::MitmH2(sender);
        let core_srv = Arc::clone(&core);
        let ctx_srv = Arc::clone(&conn_ctx);
        let auth_srv = connect_authority;
        let service = service_fn(move |req: Request<Incoming>| {
            let core = Arc::clone(&core_srv);
            let ctx = Arc::clone(&ctx_srv);
            let transport = transport.clone();
            let auth = auth_srv.clone();
            async move {
                Ok::<Response<HttpBody>, Infallible>(
                    serve_mitm_http(core, ctx, transport, auth, true, req).await,
                )
            }
        });

        let mut h2_builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        h2_builder.max_concurrent_streams(100);
        if let Err(err) = h2_builder
            .serve_connection(TokioIo::new(client_tls), service)
            .await
        {
            debug!("client h2 serve ended: {err}");
        }
    } else {
        let (sender, h1_conn) = match hyper::client::conn::http1::Builder::new()
            .title_case_headers(true)
            .handshake(TokioIo::new(server_tls))
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                debug!("upstream h1 handshake failed: {err}");
                return;
            }
        };
        let conn_ctx_close = Arc::clone(&conn_ctx);
        let core_close = Arc::clone(&core);
        tokio::spawn(async move {
            let _ = h1_conn.await;
            for addon in core_close.addons_snapshot() {
                addon.server_disconnected(&conn_ctx_close);
            }
        });

        let transport = UpstreamTransport::MitmH1(Arc::new(AsyncMutex::new(Some(sender))));
        let core_srv = Arc::clone(&core);
        let ctx_srv = Arc::clone(&conn_ctx);
        let auth_srv = connect_authority;
        let service = service_fn(move |req: Request<Incoming>| {
            let core = Arc::clone(&core_srv);
            let ctx = Arc::clone(&ctx_srv);
            let transport = transport.clone();
            let auth = auth_srv.clone();
            async move {
                Ok::<Response<HttpBody>, Infallible>(
                    serve_mitm_http(core, ctx, transport, auth, true, req).await,
                )
            }
        });

        let mut h1_builder = hyper::server::conn::http1::Builder::new();
        h1_builder.title_case_headers(true).keep_alive(true);
        if let Err(err) = h1_builder
            .serve_connection(TokioIo::new(client_tls), service)
            .with_upgrades()
            .await
        {
            debug!("client h1 MITM serve ended: {err}");
        }
    }
}

/// Inner HTTP handler inside a MITM TLS tunnel (handles `wss://` upgrade vs normal `attack`).
async fn serve_mitm_http(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    transport: UpstreamTransport,
    connect_authority: String,
    is_https: bool,
    mut req: Request<Incoming>,
) -> Response<HttpBody> {
    // Check WSS upgrade: inside MITM TLS, `Connection` MUST equal `Upgrade` (case-insensitive)
    // and `Upgrade` MUST equal `websocket` (case-insensitive).
    let is_wss = is_https
        && req.version() != Version::HTTP_2
        && req
            .headers()
            .get(http::header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("Upgrade"))
        && req
            .headers()
            .get(http::header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));

    if is_wss {
        let flow_req = build_flow_request(&req, "https", &connect_authority);
        let flow = Flow::new(Arc::clone(&conn_ctx), flow_req);
        conn_ctx.flow_count.fetch_add(1, Ordering::Relaxed);
        let addons = core.addons_snapshot();

        let (flow, short_circuit) = run_request_headers(&addons, flow).await;
        if short_circuit {
            let resp = flow
                .response
                .clone()
                .unwrap_or_else(|| FlowResponse::new(200, Headers::new()));
            flow.finish();
            return build_client_response(&flow.request.method, resp, None, req.version());
        }
        let base_req = flow.request.clone();
        flow.finish();

        // Dial upstream WSS before upgrading the client.
        let up_info = wss_upstream_info(&base_req);
        let proxy_url = match core.resolve_upstream_proxy(&up_info) {
            Ok(p) => p,
            Err(err) => {
                debug!("wss upstream proxy error: {err}");
                return empty_response(StatusCode::OK);
            }
        };
        let (server_ws, accept, wss_url) = match dial_upstream_wss(
            &base_req,
            &conn_ctx,
            proxy_url.as_ref(),
            core.ssl_insecure,
            &addons,
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                debug!("wss upstream dial error: {err}");
                // A failed upstream dial answers the client with an empty 200.
                return empty_response(StatusCode::OK);
            }
        };

        let on_upgrade = hyper::upgrade::on(&mut req);
        let addons_task = addons;
        let conn_ctx_task = Arc::clone(&conn_ctx);
        tokio::spawn(async move {
            match on_upgrade.await {
                Ok(upgraded) => {
                    let _ = run_upgraded_wss(
                        TokioIo::new(upgraded),
                        server_ws,
                        base_req,
                        wss_url,
                        conn_ctx_task,
                        addons_task,
                    )
                    .await;
                }
                Err(err) => {
                    debug!("wss client upgrade failed: {err}");
                }
            }
        });

        let mut builder = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("Upgrade", "websocket")
            .header("Connection", "Upgrade");
        if let Ok(val) = HeaderValue::from_str(&accept) {
            builder = builder.header("Sec-WebSocket-Accept", val);
        }
        return builder
            .body(empty_body())
            .unwrap_or_else(|_| empty_response(StatusCode::BAD_GATEWAY));
    }

    let default_scheme = if is_https { "https" } else { "http" };
    attack(
        core,
        conn_ctx,
        transport,
        default_scheme,
        &connect_authority,
        req,
    )
    .await
}

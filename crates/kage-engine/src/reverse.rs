//! Reverse proxy listener: clients talk to kage as if it were `target`. Each connection may be
//! TLS (terminated with a leaf for its SNI, else the target host; ALPN `h2` or `http/1.1`) or
//! plain (HTTP/1.1 or h2c); every request goes to the target with its `Host` rewritten,
//! through the addons and breakpoint like proxied traffic.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use http::{Request, Response, Uri, Version};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::OnceCell;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};
use tracing::debug;

use crate::connection::{ClientConn, ConnContext, ServerConn};
use crate::entry::{ClientDisconnectGuard, PEEK_HELLO_TIMEOUT, Proxy};
use crate::error::ProxyError;
use crate::forward::{
    H2DialFn, H2Upstream, HttpBody, HyperH2Sender, ProxyCore, RecvBody, SingleCertResolver,
    UpstreamTransport, forward_flow, hyper_h2, upgrade_websocket,
};
use crate::upstream::{HANDSHAKE_TIMEOUT, UpstreamRequestInfo, server_name_for_upstream};
use crate::websocket::is_ws_upgrade;

/// Where a reverse listener sends its clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverseTarget {
    /// `http` or `https`.
    pub scheme: String,
    /// `host:port` dialed.
    pub authority: String,
    /// The host (leaf certificate name when the client sends no SNI).
    pub host: String,
    /// The `Host` header sent upstream (`host`, with the port unless it is the default).
    pub host_header: String,
}

impl ReverseTarget {
    /// Parses `http://host[:port]` or `https://host[:port]` (a path is ignored).
    pub fn parse(raw: &str) -> Result<Self, ProxyError> {
        let u = url::Url::parse(raw.trim())
            .map_err(|e| ProxyError::Other(format!("reverse target {raw:?}: {e}")))?;
        let scheme = u.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(ProxyError::Other(format!(
                "reverse target must be http:// or https://, got {raw:?}"
            )));
        }
        let host = u
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| ProxyError::Other(format!("reverse target {raw:?} has no host")))?
            .to_owned();
        let port = u.port_or_known_default().unwrap_or(80);
        let bare = host.trim_matches(|c| c == '[' || c == ']').to_owned();
        let authority = kage_scope::join_host_port(&bare, &port.to_string());
        let host_header = match u.port() {
            Some(p) => kage_scope::join_host_port(&bare, &p.to_string()),
            None => host.clone(),
        };
        Ok(Self {
            scheme,
            authority,
            host: bare,
            host_header,
        })
    }
}

impl Proxy {
    /// Serves reverse-proxy clients accepted on `listener` until [`Proxy::close`] or `stop`
    /// completes; `stop` also closes the connections it accepted.
    pub async fn serve_reverse(
        self: &Arc<Self>,
        listener: TcpListener,
        target: ReverseTarget,
        stop: impl std::future::Future<Output = ()> + Send,
    ) -> Result<(), ProxyError> {
        let target = Arc::new(target);
        let mut shutdown = self.shutdown_rx();
        let mut stop = std::pin::pin!(stop);
        // Ends the accepted connections when the listener stops (not only on proxy close).
        let (closed_tx, closed) = tokio::sync::watch::channel(false);
        loop {
            if *shutdown.borrow() {
                let _ = closed_tx.send(true);
                return Ok(());
            }
            tokio::select! {
                () = &mut stop => {
                    let _ = closed_tx.send(true);
                    return Ok(());
                }
                _ = shutdown.changed() => {}
                res = listener.accept() => {
                    let (stream, remote) = match res {
                        Ok(pair) => pair,
                        Err(err) => {
                            debug!("reverse accept error: {err}");
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let core = Arc::clone(&self.core);
                    let target = Arc::clone(&target);
                    let mut closed = closed.clone();
                    let conn_closed = closed.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            () = reverse_conn(core, stream, remote, target, conn_closed) => {}
                            _ = closed.wait_for(|&c| c) => {}
                        }
                    });
                }
            }
        }
    }
}

async fn reverse_conn(
    core: Arc<ProxyCore>,
    stream: TcpStream,
    remote: SocketAddr,
    target: Arc<ReverseTarget>,
    closed: tokio::sync::watch::Receiver<bool>,
) {
    let client_conn = Arc::new(ClientConn::new(Some(remote)));
    let conn_ctx = Arc::new(ConnContext::new(Arc::clone(&client_conn)));
    for addon in core.addons_snapshot() {
        addon.client_connected(&client_conn);
    }
    let disconnect_guard = Arc::new(ClientDisconnectGuard {
        core: Arc::clone(&core),
        client: client_conn,
    });
    let mut first = [0u8; 1];
    let tls = match tokio::time::timeout(PEEK_HELLO_TIMEOUT, stream.peek(&mut first)).await {
        Ok(Ok(1)) => first[0] == 0x16,
        Ok(Ok(_) | Err(_)) => false,
        // A client that sends nothing is closed.
        Err(_) => return,
    };
    if !tls {
        serve(
            core,
            conn_ctx,
            stream,
            target,
            true,
            disconnect_guard,
            closed,
        )
        .await;
        return;
    }
    let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
    let start = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor).await {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            debug!("reverse client TLS ClientHello failed: {err}");
            return;
        }
        Err(_) => {
            debug!("reverse client TLS ClientHello timed out");
            return;
        }
    };
    let sni = start.client_hello().server_name().unwrap_or("").to_owned();
    let name = if sni.is_empty() {
        target.host.clone()
    } else {
        sni
    };
    let ca = Arc::clone(&core.ca);
    let certified = match tokio::task::spawn_blocking(move || ca.get_cert(&name)).await {
        Ok(Ok(c)) => c,
        Ok(Err(err)) => {
            debug!("reverse leaf certificate: {err}");
            return;
        }
        Err(err) => {
            debug!("reverse leaf certificate join: {err}");
            return;
        }
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg =
        match ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions() {
            Ok(b) => b
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SingleCertResolver(certified))),
            Err(err) => {
                debug!("reverse ServerConfig: {err}");
                return;
            }
        };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, start.into_stream(Arc::new(cfg))).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            debug!("reverse client TLS handshake failed: {err}");
            return;
        }
        Err(_) => {
            debug!("reverse client TLS handshake timed out");
            return;
        }
    };
    conn_ctx.client_conn.set_tls(true);
    let proto = tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    conn_ctx
        .client_conn
        .set_negotiated_protocol(String::from_utf8_lossy(&proto).into_owned());
    serve(core, conn_ctx, tls, target, false, disconnect_guard, closed).await;
}

/// Per-connection state of the reverse service.
#[derive(Clone)]
struct ReverseConn {
    core: Arc<ProxyCore>,
    ctx: Arc<ConnContext>,
    pool: UpstreamTransport,
    /// HTTP/2 upstream for HTTP/2 clients, dialed on first use (`None`: it did not negotiate h2).
    h2: Arc<OnceCell<Option<UpstreamTransport>>>,
    target: Arc<ReverseTarget>,
    /// Cleartext client connection: `Upgrade: h2c` is honoured.
    plain: bool,
    /// Held by every request and upgraded connection: the client is connected until the last
    /// one ends.
    disconnect_guard: Arc<ClientDisconnectGuard>,
    /// Signals upgraded h2c and WebSocket tasks to close when the reverse listener stops.
    closed: tokio::sync::watch::Receiver<bool>,
}

impl ReverseConn {
    fn service(
        &self,
    ) -> impl hyper::service::Service<
        Request<Incoming>,
        Response = Response<HttpBody>,
        Error = Infallible,
        Future = crate::h2c::ResponseFuture,
    > + Clone
    + Send
    + 'static {
        let conn = self.clone();
        service_fn(
            move |req: Request<Incoming>| -> crate::h2c::ResponseFuture {
                Box::pin(conn.clone().handle(req))
            },
        )
    }

    async fn handle(self, req: Request<Incoming>) -> Result<Response<HttpBody>, Infallible> {
        let Self {
            core,
            ctx,
            pool,
            h2,
            target,
            plain,
            disconnect_guard,
            closed,
        } = self.clone();
        if plain
            && let Some(settings) = crate::h2c::wants_upgrade(&req)
            && let Some(block) = crate::h2c::stream1_block(&req)
        {
            let service = Self {
                plain: false,
                ..self
            }
            .service();
            return Ok(crate::h2c::upgrade(
                req,
                settings,
                block,
                service,
                Some(closed),
            ));
        }
        let req = retarget(req, &target);
        let tls = target.scheme == "https";
        if is_ws_upgrade(req.headers(), req.version()) {
            return Ok(upgrade_websocket(
                core,
                ctx,
                &target.authority,
                tls,
                disconnect_guard,
                Some(closed),
                req,
            )
            .await);
        }
        // gRPC needs HTTP/2 end to end (trailers); a plain target gets h2c only for it.
        let wants_h2 = req.version() == Version::HTTP_2 && (tls || is_grpc(req.headers()));
        let transport = if wants_h2 {
            // A target that answered without h2 is remembered; a failed dial is retried
            // by the next request.
            match h2
                .get_or_try_init(|| reverse_h2(&core, &ctx, &target))
                .await
            {
                Ok(Some(t)) => t.clone(),
                Ok(None) => pool,
                Err(err) => {
                    debug!("reverse h2 upstream {}: {err}", target.authority);
                    pool
                }
            }
        } else {
            pool
        };
        Ok(forward_flow(
            core,
            ctx,
            transport,
            &target.scheme,
            &target.authority,
            req.map(RecvBody::Hyper),
        )
        .await)
    }
}

/// Serves HTTP/1.1 or HTTP/2 on `io`, sending every request to `target`; a `plain` (not TLS)
/// connection may upgrade to h2c.
async fn serve<C>(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    io: C,
    target: Arc<ReverseTarget>,
    plain: bool,
    disconnect_guard: Arc<ClientDisconnectGuard>,
    closed: tokio::sync::watch::Receiver<bool>,
) where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let service = ReverseConn {
        core,
        ctx: conn_ctx,
        pool: UpstreamTransport::PlainHttp(Arc::default()),
        h2: Arc::default(),
        target,
        plain,
        disconnect_guard,
        closed,
    }
    .service();
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .title_case_headers(true)
        .preserve_header_case(true)
        .keep_alive(true);
    if let Err(err) = builder
        .serve_connection_with_upgrades(TokioIo::new(io), service)
        .await
    {
        debug!("reverse client connection ended: {err}");
    }
}

/// A gRPC request (`content-type: application/grpc...`).
fn is_grpc(h: &http::HeaderMap) -> bool {
    h.get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/grpc"))
}

/// An HTTP/2 upstream to `target`, redialed when the server did not process a request;
/// `Ok(None)` when the target answered without HTTP/2.
async fn reverse_h2(
    core: &Arc<ProxyCore>,
    conn_ctx: &Arc<ConnContext>,
    target: &Arc<ReverseTarget>,
) -> Result<Option<UpstreamTransport>, ProxyError> {
    let Some(sender) = dial_h2(core, conn_ctx, target).await? else {
        return Ok(None);
    };
    let (core, conn_ctx, target) = (Arc::clone(core), Arc::clone(conn_ctx), Arc::clone(target));
    let dial: H2DialFn<HyperH2Sender> = Arc::new(move || {
        let (core, conn_ctx, target) = (
            Arc::clone(&core),
            Arc::clone(&conn_ctx),
            Arc::clone(&target),
        );
        Box::pin(async move {
            dial_h2(&core, &conn_ctx, &target).await?.ok_or_else(|| {
                ProxyError::UpstreamDial(format!("{} did not negotiate h2", target.authority))
            })
        })
    });
    Ok(Some(UpstreamTransport::MitmH2(Arc::new(H2Upstream::new(
        sender, dial,
    )))))
}

/// Dials `target` for HTTP/2: TLS offering `h2` and `http/1.1` (`Ok(None)` unless `h2` is
/// chosen), or h2c with prior knowledge for `http://`. A dial that ends without a connection
/// reports `server_disconnected` after its `server_connected`.
async fn dial_h2(
    core: &Arc<ProxyCore>,
    conn_ctx: &Arc<ConnContext>,
    target: &ReverseTarget,
) -> Result<Option<HyperH2Sender>, ProxyError> {
    let url: Uri = format!("{}://{}/", target.scheme, target.authority)
        .parse()
        .map_err(|e| ProxyError::Other(format!("reverse target uri: {e}")))?;
    let info = UpstreamRequestInfo {
        method: "CONNECT".to_owned(),
        host: target.authority.clone(),
        url,
    };
    let proxy_url = core.resolve_upstream_proxy(&info)?;
    let tcp = core.dial(proxy_url.as_ref(), &target.authority).await?;
    conn_ctx.set_server_conn(Arc::new(ServerConn::new(
        target.authority.clone(),
        tcp.local_addr_opt(),
        tcp.peer_addr_opt(),
    )));
    let addons = core.addons_snapshot();
    for addon in &addons {
        addon.server_connected(conn_ctx);
    }
    let handshake = async {
        if target.scheme != "https" {
            return hyper_h2(core, conn_ctx, tcp).await.map(Some);
        }
        let cfg = core.upstream_tls_config(
            &target.authority,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )?;
        let name = server_name_for_upstream("", &target.host)?;
        let tls = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            TlsConnector::from(Arc::new(cfg)).connect(name, tcp),
        )
        .await
        .map_err(|_| ProxyError::Tls("upstream tls handshake: timed out".to_owned()))?
        .map_err(|e| ProxyError::Tls(format!("upstream tls handshake: {e}")))?;
        if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Ok(None);
        }
        hyper_h2(core, conn_ctx, Box::new(tls)).await.map(Some)
    };
    let res = handshake.await;
    if !matches!(res, Ok(Some(_))) {
        for addon in &addons {
            addon.server_disconnected(conn_ctx);
        }
    }
    res
}

/// `req` aimed at `target`: absolute URI on the target and its `Host` header.
fn retarget<B>(mut req: Request<B>, target: &ReverseTarget) -> Request<B> {
    let pq = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    if let Ok(uri) = Uri::builder()
        .scheme(target.scheme.as_str())
        .authority(target.host_header.as_str())
        .path_and_query(pq.as_str())
        .build()
    {
        *req.uri_mut() = uri;
    }
    if let Ok(v) = http::HeaderValue::from_str(&target.host_header) {
        req.headers_mut().insert(http::header::HOST, v);
    }
    req
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets_and_retargets_requests() {
        let t = ReverseTarget::parse("https://api.example.com/ignored").expect("https");
        assert_eq!(
            (
                t.scheme.as_str(),
                t.authority.as_str(),
                t.host_header.as_str()
            ),
            ("https", "api.example.com:443", "api.example.com")
        );
        let t2 = ReverseTarget::parse("http://127.0.0.1:8081").expect("http");
        assert_eq!(
            (t2.authority.as_str(), t2.host_header.as_str()),
            ("127.0.0.1:8081", "127.0.0.1:8081")
        );
        assert!(ReverseTarget::parse("ftp://x").is_err());
        assert!(ReverseTarget::parse("nope").is_err());

        let req = Request::builder()
            .uri("/a/b?c=1")
            .header("host", "localhost:9000")
            .body(())
            .expect("request");
        let r = retarget(req, &t);
        assert_eq!(r.uri().to_string(), "https://api.example.com/a/b?c=1");
        assert_eq!(r.headers()["host"], "api.example.com");
    }

    #[test]
    fn retargets_options_asterisk_without_corrupting_authority() {
        let default_port = ReverseTarget::parse("https://api.example.com").expect("https");
        let explicit_port = ReverseTarget::parse("https://127.0.0.1:8443").expect("https port");
        let ipv6 = ReverseTarget::parse("http://[::1]:8080").expect("ipv6");

        for (target, scheme, auth) in [
            (&default_port, "https", "api.example.com"),
            (&explicit_port, "https", "127.0.0.1:8443"),
            (&ipv6, "http", "[::1]:8080"),
        ] {
            let req = Request::builder()
                .method("OPTIONS")
                .uri("*")
                .header("host", "listener.local:9000")
                .body(())
                .expect("request");
            let r = retarget(req, target);
            assert_eq!(r.uri().scheme_str(), Some(scheme));
            assert_eq!(r.uri().authority().map(|a| a.as_str()), Some(auth));
            assert_eq!(r.uri().path_and_query().map(|p| p.as_str()), Some("*"));
            assert_eq!(r.headers()[http::header::HOST], auth);
        }
    }
}

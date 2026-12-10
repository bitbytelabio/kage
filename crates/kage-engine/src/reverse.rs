//! Reverse proxy listener: clients talk to kage as if it were `target`. Each connection may be
//! TLS (terminated with a leaf for its SNI, else the target host; ALPN `h2` or `http/1.1`) or
//! plain (HTTP/1.1 or h2c); every request goes to the target with its `Host` rewritten,
//! through the addons and breakpoint like proxied traffic.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use http::{Request, Response, Uri};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::LazyConfigAcceptor;
use tracing::debug;

use crate::connection::{ClientConn, ConnContext};
use crate::entry::{ClientDisconnectGuard, Proxy};
use crate::error::ProxyError;
use crate::forward::{
    HttpBody, ProxyCore, RecvBody, SingleCertResolver, UpstreamTransport, forward_flow,
};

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
        let authority = crate::detect::join_host_port(&bare, &port.to_string());
        let host_header = match u.port() {
            Some(p) => crate::detect::join_host_port(&bare, &p.to_string()),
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
    /// Serves reverse-proxy clients accepted on `listener` until [`Proxy::close`].
    pub async fn serve_reverse(
        self: &Arc<Self>,
        listener: TcpListener,
        target: ReverseTarget,
    ) -> Result<(), ProxyError> {
        let target = Arc::new(target);
        let mut shutdown = self.shutdown_rx();
        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            tokio::select! {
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
                    tokio::spawn(async move { reverse_conn(core, stream, remote, target).await });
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
) {
    let client_conn = Arc::new(ClientConn::new(Some(remote)));
    let conn_ctx = Arc::new(ConnContext::new(Arc::clone(&client_conn)));
    for addon in core.addons_snapshot() {
        addon.client_connected(&client_conn);
    }
    let guard = ClientDisconnectGuard {
        core: Arc::clone(&core),
        client: client_conn,
    };
    let mut first = [0u8; 1];
    let tls = matches!(stream.peek(&mut first).await, Ok(1) if first[0] == 0x16);
    if !tls {
        serve(core, conn_ctx, stream, target).await;
        drop(guard);
        return;
    }
    let start = match LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream).await {
        Ok(s) => s,
        Err(err) => {
            debug!("reverse client TLS ClientHello failed: {err}");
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
    let tls = match start.into_stream(Arc::new(cfg)).await {
        Ok(s) => s,
        Err(err) => {
            debug!("reverse client TLS handshake failed: {err}");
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
    serve(core, conn_ctx, tls, target).await;
    drop(guard);
}

/// Serves HTTP/1.1 or HTTP/2 on `io`, sending every request to `target`.
async fn serve<C>(
    core: Arc<ProxyCore>,
    conn_ctx: Arc<ConnContext>,
    io: C,
    target: Arc<ReverseTarget>,
) where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let transport = UpstreamTransport::PlainHttp(Arc::new(AsyncMutex::new(None)));
    let service = service_fn(move |req: Request<Incoming>| {
        let core = Arc::clone(&core);
        let ctx = Arc::clone(&conn_ctx);
        let transport = transport.clone();
        let target = Arc::clone(&target);
        async move {
            let req = retarget(req, &target);
            Ok::<Response<HttpBody>, Infallible>(
                forward_flow(
                    core,
                    ctx,
                    transport,
                    &target.scheme,
                    &target.authority,
                    req.map(RecvBody::Hyper),
                )
                .await,
            )
        }
    });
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

/// `req` aimed at `target`: absolute URI on the target and its `Host` header.
fn retarget<B>(mut req: Request<B>, target: &ReverseTarget) -> Request<B> {
    let pq = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    if let Ok(uri) = format!("{}://{}{pq}", target.scheme, target.host_header).parse::<Uri>() {
        *req.uri_mut() = uri;
    }
    if let Ok(v) = http::HeaderValue::from_str(&target.host_header) {
        req.headers_mut().insert(http::header::HOST, v);
    }
    // An HTTP/2 client's request goes upstream as HTTP/1.1.
    *req.version_mut() = http::Version::HTTP_11;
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
}

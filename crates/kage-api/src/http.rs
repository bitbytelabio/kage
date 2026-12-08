//! A minimal HTTP/1.1 and HTTP/2 client that keeps binary bodies and HTTP/2 trailers.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use url::Url;

/// Resolves a host and port to the only addresses the client may connect to (same shape as
/// `kage_intruder::Resolve`).
pub type Resolve = Arc<
    dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, String>> + Send>>
        + Send
        + Sync,
>;

/// HTTP version of a [`Connection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Http1,
    Http2,
}

/// Connection settings.
#[derive(Clone)]
pub struct ClientConfig {
    /// Address resolution (and gating); `None` uses the system resolver.
    pub resolve: Option<Resolve>,
    /// Bound of connecting and of each request.
    pub timeout: Duration,
    pub verify_certificates: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            resolve: None,
            timeout: Duration::from_secs(30),
            verify_certificates: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct HttpRequest {
    pub method: String,
    /// Absolute `http(s)://` URL; its origin must be the connection's.
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct HttpResponse {
    pub status: u16,
    /// Lowercase names in arrival order.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// HTTP/2 (or chunked HTTP/1.1) trailers, lowercase names.
    pub trailers: Vec<(String, String)>,
    /// The body was cut at the caller's `max_body`.
    pub truncated: bool,
}

enum Sender {
    H1(http1::SendRequest<Full<Bytes>>),
    H2(http2::SendRequest<Full<Bytes>>),
}

/// One open HTTP connection to a single origin.
pub struct Connection {
    sender: Sender,
    origin: String,
    timeout: Duration,
}

/// `scheme://host:port` of `u`, with the default port filled in.
fn origin_of(u: &Url) -> String {
    format!(
        "{}://{}:{}",
        u.scheme(),
        u.host_str().unwrap_or_default(),
        u.port_or_known_default().unwrap_or_default()
    )
}

fn parse_http_url(url: &str) -> Result<Url, String> {
    let u = Url::parse(url).map_err(|e| format!("invalid URL {url}: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!(
            "unsupported URL scheme {} (http or https)",
            u.scheme()
        ));
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err(format!("URL {url} has no host"));
    }
    Ok(u)
}

impl Connection {
    /// Connects to the origin of `url`: TCP (through `cfg.resolve`), TLS for `https` (ALPN
    /// `h2` or `http/1.1`), then the HTTP handshake. Plain `http` with [`Version::Http2`] is
    /// h2c with prior knowledge.
    pub async fn open(cfg: &ClientConfig, url: &str, version: Version) -> Result<Self, String> {
        let u = parse_http_url(url)?;
        let host = u.host_str().unwrap_or_default();
        let bare = host.trim_matches(|c| c == '[' || c == ']').to_owned();
        let port = u.port_or_known_default().unwrap_or(80);
        let addrs: Vec<SocketAddr> = match &cfg.resolve {
            Some(resolve) => resolve(bare.clone(), port).await?,
            None => tokio::net::lookup_host((bare.as_str(), port))
                .await
                .map_err(|e| format!("resolve {bare}: {e}"))?
                .collect(),
        };
        if addrs.is_empty() {
            return Err(format!("no addresses for {bare}"));
        }
        let tls = u.scheme() == "https";
        let verify = cfg.verify_certificates;
        let connect = async {
            let tcp = TcpStream::connect(&addrs[..])
                .await
                .map_err(|e| format!("connect {bare}:{port}: {e}"))?;
            let _ = tcp.set_nodelay(true);
            if !tls {
                return handshake(tcp, version).await;
            }
            let alpn: Vec<Vec<u8>> = match version {
                Version::Http2 => vec![b"h2".to_vec()],
                Version::Http1 => vec![b"http/1.1".to_vec()],
            };
            let tls_cfg = kage_mitm::build_upstream_tls_config(!verify, alpn)
                .map_err(|e| format!("TLS config: {e}"))?;
            let name = kage_mitm::server_name_for_upstream("", &bare)
                .map_err(|e| format!("TLS server name {bare}: {e}"))?;
            let stream = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
                .connect(name, tcp)
                .await
                .map_err(|e| format!("TLS handshake with {bare}:{port}: {e}"))?;
            if version == Version::Http2 {
                let negotiated = stream.get_ref().1.alpn_protocol();
                if negotiated != Some(b"h2".as_slice()) {
                    let shown = negotiated.map_or_else(
                        || "none".to_owned(),
                        |p| String::from_utf8_lossy(p).into_owned(),
                    );
                    return Err(format!("server did not negotiate h2 (ALPN: {shown})"));
                }
            }
            handshake(stream, version).await
        };
        let sender = tokio::time::timeout(cfg.timeout, connect)
            .await
            .map_err(|_| format!("connect {bare}:{port} timed out"))??;
        Ok(Self {
            sender,
            origin: origin_of(&u),
            timeout: cfg.timeout,
        })
    }

    /// The connection was closed by the peer or failed.
    pub fn is_closed(&self) -> bool {
        match &self.sender {
            Sender::H1(s) => s.is_closed(),
            Sender::H2(s) => s.is_closed(),
        }
    }

    /// `scheme://host:port` this connection talks to.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Sends `req` and reads the whole response (body capped at `max_body` bytes) within the
    /// connection timeout.
    pub async fn send(
        &mut self,
        req: HttpRequest,
        max_body: usize,
    ) -> Result<HttpResponse, String> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, self.send_inner(req, max_body))
            .await
            .map_err(|_| "request timed out".to_owned())?
    }

    async fn send_inner(
        &mut self,
        req: HttpRequest,
        max_body: usize,
    ) -> Result<HttpResponse, String> {
        let u = parse_http_url(&req.url)?;
        if origin_of(&u) != self.origin {
            return Err(format!(
                "request URL {} is not on the connection origin {}",
                req.url, self.origin
            ));
        }
        let method = http::Method::from_bytes(req.method.as_bytes())
            .map_err(|_| format!("invalid method {}", req.method))?;
        let h2 = matches!(self.sender, Sender::H2(_));
        let uri = if h2 {
            u.as_str().to_owned()
        } else {
            match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_owned(),
            }
        };
        let mut builder = http::Request::builder().method(method).uri(uri);
        if !h2
            && !req
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("host"))
        {
            let authority = match u.port() {
                Some(p) => format!("{}:{p}", u.host_str().unwrap_or_default()),
                None => u.host_str().unwrap_or_default().to_owned(),
            };
            builder = builder.header(http::header::HOST, authority);
        }
        for (k, v) in &req.headers {
            let name = http::HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| format!("invalid header name {k}"))?;
            let value = http::HeaderValue::from_str(v)
                .map_err(|_| format!("invalid value of header {k}"))?;
            builder = builder.header(name, value);
        }
        let request = builder
            .body(Full::new(Bytes::from(req.body)))
            .map_err(|e| format!("build request: {e}"))?;
        let resp = match &mut self.sender {
            Sender::H1(s) => {
                s.ready().await.map_err(|e| format!("connection: {e}"))?;
                s.send_request(request).await
            }
            Sender::H2(s) => {
                s.ready().await.map_err(|e| format!("connection: {e}"))?;
                s.send_request(request).await
            }
        }
        .map_err(|e| format!("request failed: {e}"))?;

        let status = resp.status().as_u16();
        let headers = header_pairs(resp.headers());
        let mut body = resp.into_body();
        let mut out = Vec::new();
        let mut trailers = Vec::new();
        let mut truncated = false;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| format!("read response body: {e}"))?;
            match frame.into_data() {
                Ok(data) => {
                    let room = max_body.saturating_sub(out.len());
                    if data.len() > room {
                        out.extend_from_slice(&data[..room]);
                        truncated = true;
                        break;
                    }
                    out.extend_from_slice(&data);
                }
                Err(frame) => {
                    if let Ok(t) = frame.into_trailers() {
                        trailers.extend(header_pairs(&t));
                    }
                }
            }
        }
        Ok(HttpResponse {
            status,
            headers,
            body: out,
            trailers,
            truncated,
        })
    }
}

fn header_pairs(h: &http::HeaderMap) -> Vec<(String, String)> {
    h.iter()
        .map(|(k, v)| {
            (
                k.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

async fn handshake<S>(io: S, version: Version) -> Result<Sender, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(io);
    match version {
        Version::Http2 => {
            let (sender, conn) = http2::Builder::new(TokioExecutor::new())
                .handshake(io)
                .await
                .map_err(|e| format!("HTTP/2 handshake: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(Sender::H2(sender))
        }
        Version::Http1 => {
            let (sender, conn) = http1::handshake(io)
                .await
                .map_err(|e| format!("HTTP/1.1 handshake: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(Sender::H1(sender))
        }
    }
}

/// Sends one HTTP request; the GraphQL helpers run over any implementation.
pub trait Transport: Send + Sync {
    fn send<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, String>>;
}

/// A [`Transport`] over one [`Connection`], opened on first use and reopened when the URL's
/// origin changes or the peer closed it.
pub struct ClientTransport {
    cfg: ClientConfig,
    version: Version,
    max_body: usize,
    conn: tokio::sync::Mutex<Option<Connection>>,
}

impl ClientTransport {
    pub fn new(cfg: ClientConfig, version: Version, max_body: usize) -> Self {
        Self {
            cfg,
            version,
            max_body,
            conn: tokio::sync::Mutex::new(None),
        }
    }
}

impl Transport for ClientTransport {
    fn send<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, String>> {
        Box::pin(async move {
            let origin = origin_of(&parse_http_url(&req.url)?);
            let mut guard = self.conn.lock().await;
            let stale = guard
                .as_ref()
                .is_none_or(|c| c.is_closed() || c.origin() != origin);
            if stale {
                *guard = Some(Connection::open(&self.cfg, &req.url, self.version).await?);
            }
            let conn = guard.as_mut().ok_or("connection unavailable")?;
            conn.send(req, self.max_body).await
        })
    }
}

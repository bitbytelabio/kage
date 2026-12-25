//! A minimal HTTP/1.1, HTTP/2 and HTTP/3 client that keeps binary bodies and trailers.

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
    /// HTTP/3 over QUIC (https only).
    Http3,
}

/// Connection settings.
#[derive(Clone)]
pub struct ClientConfig {
    /// Address resolution (and gating); `None` uses the system resolver.
    pub resolve: Option<Resolve>,
    /// Bound of connecting and of each request.
    pub timeout: Duration,
    pub verify_certificates: bool,
    /// Upstream TLS policy (extra CAs, client certificates); `verify_certificates` still
    /// forces verification on. `None`: system roots, no client certificate.
    pub tls_policy: Option<Arc<kage_engine::UpstreamTlsPolicy>>,
    /// Upstream proxy the connection goes through (`--upstream`/`net.routes`); `None`: direct.
    /// HTTP/3 needs one that relays UDP.
    pub upstream: Option<url::Url>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            resolve: None,
            timeout: Duration::from_secs(30),
            verify_certificates: false,
            tls_policy: None,
            upstream: None,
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
    H3(kage_quic::h3::SendRequest),
}

/// One HTTP connection to a single origin; a connection the peer closed (`Connection: close`,
/// HTTP/2 GOAWAY) is reopened on the next request.
pub struct Connection {
    sender: Sender,
    origin: String,
    cfg: ClientConfig,
    url: String,
    version: Version,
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
    /// h2c with prior knowledge. [`Version::Http3`] dials QUIC (ALPN `h3`) and needs `https`.
    pub async fn open(cfg: &ClientConfig, url: &str, version: Version) -> Result<Self, String> {
        let u = parse_http_url(url)?;
        if version == Version::Http3 && u.scheme() != "https" {
            return Err("HTTP/3 needs https".to_owned());
        }
        let h3_socket = match version {
            Version::Http3 => {
                kage_engine::h3_socket(cfg.upstream.as_ref()).map_err(|e| e.to_string())?
            }
            Version::Http1 | Version::Http2 => None,
        };
        let host = u.host_str().unwrap_or_default();
        let bare = host.trim_matches(|c| c == '[' || c == ']').to_owned();
        let port = u.port_or_known_default().unwrap_or(80);
        let tls = u.scheme() == "https";
        let verify = cfg.verify_certificates;
        let policy = match &cfg.tls_policy {
            Some(p) => p.or_verify(verify),
            None if verify => kage_engine::UpstreamTlsPolicy::new(true, Vec::new(), Vec::new()),
            None => kage_engine::UpstreamTlsPolicy::insecure(),
        };
        let target = if bare.contains(':') {
            format!("[{bare}]:{port}")
        } else {
            format!("{bare}:{port}")
        };
        let connect = async {
            // Without a gate the proxy resolves the name (socks5h, CONNECT by name): no local
            // lookup leaks around it. QUIC has to dial an address, through a relay too.
            let by_name =
                version != Version::Http3 && cfg.resolve.is_none() && cfg.upstream.is_some();
            let addrs: Vec<SocketAddr> = match &cfg.resolve {
                Some(resolve) => resolve(bare.clone(), port).await?,
                None if by_name => Vec::new(),
                None => tokio::net::lookup_host((bare.as_str(), port))
                    .await
                    .map_err(|e| format!("resolve {bare}: {e}"))?
                    .collect(),
            };
            if addrs.is_empty() && !by_name {
                return Err(format!("no addresses for {bare}"));
            }
            if version == Version::Http3 {
                return h3_connect(addrs, &bare, &target, &policy, cfg.timeout, h3_socket).await;
            }
            let tcp: kage_engine::BoxUpstreamIo = match &cfg.upstream {
                // Each allowed address through the proxy, else the name (the whole connect has
                // one deadline).
                Some(proxy) => {
                    let dests: Vec<String> = if by_name {
                        vec![target.clone()]
                    } else {
                        addrs.iter().map(ToString::to_string).collect()
                    };
                    let mut last = format!("no addresses for {bare}");
                    let mut io = None;
                    for a in &dests {
                        match kage_engine::dial_upstream(Some(proxy), a, &policy).await {
                            Ok(c) => {
                                io = Some(c);
                                break;
                            }
                            Err(e) => {
                                let mut shown = proxy.clone();
                                let _ = shown.set_password(None);
                                last = format!("connect {bare}:{port} via {shown}: {e}");
                            }
                        }
                    }
                    io.ok_or(last)?
                }
                None => {
                    let tcp = TcpStream::connect(&addrs[..])
                        .await
                        .map_err(|e| format!("connect {bare}:{port}: {e}"))?;
                    let _ = tcp.set_nodelay(true);
                    Box::new(tcp)
                }
            };
            if !tls {
                return handshake(tcp, version).await;
            }
            let alpn: Vec<Vec<u8>> = match version {
                Version::Http2 => vec![b"h2".to_vec()],
                Version::Http1 | Version::Http3 => vec![b"http/1.1".to_vec()],
            };
            let tls_cfg = policy
                .client_config(&target, alpn)
                .map_err(|e| format!("TLS config: {e}"))?;
            let name = kage_engine::server_name_for_upstream("", &bare)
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
            cfg: cfg.clone(),
            url: url.to_owned(),
            version,
        })
    }

    /// Waits until the connection takes a request, reopening it once when the peer closed it.
    /// A request is only dispatched after this succeeds, so the retry never sends twice.
    async fn ready(&mut self) -> Result<(), String> {
        let ok = match &mut self.sender {
            Sender::H1(s) => s.ready().await.is_ok(),
            Sender::H2(s) => s.ready().await.is_ok(),
            Sender::H3(s) => !s.is_closed(),
        };
        if ok {
            return Ok(());
        }
        self.sender = Self::open(&self.cfg, &self.url, self.version).await?.sender;
        match &mut self.sender {
            Sender::H1(s) => s.ready().await,
            Sender::H2(s) => s.ready().await,
            Sender::H3(_) => Ok(()),
        }
        .map_err(|e| format!("connection: {e}"))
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
        let timeout = self.cfg.timeout;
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
        // Multiplexed versions carry the authority in `:authority` (absolute URI without userinfo/fragment, no Host).
        let h2 = matches!(self.sender, Sender::H2(_) | Sender::H3(_));
        let uri = if h2 {
            let mut clean = u.clone();
            let _ = clean.set_username("");
            let _ = clean.set_password(None);
            clean.set_fragment(None);
            clean.as_str().to_owned()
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
            if h2
                && (k.eq_ignore_ascii_case("host")
                    || k.eq_ignore_ascii_case("connection")
                    || k.eq_ignore_ascii_case("keep-alive")
                    || k.eq_ignore_ascii_case("proxy-connection")
                    || k.eq_ignore_ascii_case("transfer-encoding")
                    || k.eq_ignore_ascii_case("upgrade"))
            {
                continue;
            }
            let name = http::HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| format!("invalid header name {k}"))?;
            let value = http::HeaderValue::from_str(v)
                .map_err(|_| format!("invalid value of header {k}"))?;
            builder = builder.header(name, value);
        }
        let request = builder
            .body(Full::new(Bytes::from(req.body)))
            .map_err(|e| format!("build request: {e}"))?;
        self.ready().await?;
        let failed = |e: &dyn std::fmt::Display| format!("request failed: {e}");
        match &mut self.sender {
            Sender::H1(s) => {
                let resp = s.send_request(request).await.map_err(|e| failed(&e))?;
                read_response(resp, max_body).await
            }
            Sender::H2(s) => {
                let resp = s.send_request(request).await.map_err(|e| failed(&e))?;
                read_response(resp, max_body).await
            }
            Sender::H3(s) => {
                let resp = s.send(request).await.map_err(|e| failed(&e))?;
                read_response(resp, max_body).await
            }
        }
    }
}

/// Reads a whole response; the body is capped at `max_body`.
async fn read_response<B>(resp: http::Response<B>, max_body: usize) -> Result<HttpResponse, String>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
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

/// Dials QUIC to `addrs` (on the sockets `socket` opens, when given) and runs the HTTP/3
/// handshake (no browser shaping).
async fn h3_connect(
    addrs: Vec<SocketAddr>,
    host: &str,
    target: &str,
    policy: &kage_engine::UpstreamTlsPolicy,
    timeout: Duration,
    socket: Option<kage_quic::quic::SocketFactory>,
) -> Result<Sender, String> {
    let crypto =
        kage_engine::quic_crypto(policy, target).map_err(|e| format!("QUIC TLS config: {e}"))?;
    let mut opts = kage_quic::quic::DialOptions::new(addrs, host, crypto, timeout);
    opts.socket = socket;
    let conn = kage_quic::quic::dial(opts)
        .await
        .map_err(|e| format!("connect {host}: {e}"))?;
    let (sender, driver) = kage_quic::h3::handshake(conn, &kage_quic::h3::ClientSpec::raw())
        .await
        .map_err(|e| format!("HTTP/3 handshake: {e}"))?;
    tokio::spawn(driver);
    Ok(Sender::H3(sender))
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
        Version::Http3 => Err("HTTP/3 does not run over TCP".to_owned()),
    }
}

/// Sends one HTTP request; the GraphQL helpers run over any implementation.
pub trait Transport: Send + Sync {
    fn send<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, String>>;
}

/// A [`Transport`] over one [`Connection`], opened on first use and replaced when the URL's
/// origin changes.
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
            let stale = guard.as_ref().is_none_or(|c| c.origin() != origin);
            if stale {
                *guard = Some(Connection::open(&self.cfg, &req.url, self.version).await?);
            }
            let conn = guard.as_mut().ok_or("connection unavailable")?;
            conn.send(req, self.max_body).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn open_uses_upstream_proxy() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let proxy_addr = ln.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let (mut s, _) = ln.accept().await.expect("accept");
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).await.expect("read");
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .expect("reply");
            let line = String::from_utf8_lossy(&got)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned();
            (line, s)
        });
        let cfg = ClientConfig {
            upstream: Some(url::Url::parse(&format!("http://{proxy_addr}")).expect("url")),
            ..ClientConfig::default()
        };
        // The proxy gets the name: nothing is looked up locally.
        Connection::open(&cfg, "http://target.invalid:9/", Version::Http1)
            .await
            .expect("open through the proxy");
        let (line, _keep) = srv.await.expect("server");
        assert_eq!(line, "CONNECT target.invalid:9 HTTP/1.1");
        let err = Connection::open(&cfg, "https://127.0.0.1:9/", Version::Http3)
            .await
            .map(drop)
            .expect_err("no h3 through a proxy");
        assert!(err.contains("upstream proxy"), "{err}");
    }

    #[tokio::test]
    async fn open_https_proxy_honors_verify_certificates() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio_rustls::rustls;

        #[derive(Debug)]
        struct FixedCert(Arc<rustls::sign::CertifiedKey>);
        impl rustls::server::ResolvesServerCert for FixedCert {
            fn resolve(
                &self,
                _: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(Arc::clone(&self.0))
            }
        }

        let ca = kage_engine::SelfSignCa::new_memory().expect("ca");
        let leaf = ca.get_cert("127.0.0.1").expect("leaf");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCert(leaf)));
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

        let ln = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let proxy_addr = ln.local_addr().expect("addr");
        let _srv = tokio::spawn(async move {
            while let Ok((tcp, _)) = ln.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut got = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        let Ok(n) = tls.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        got.extend_from_slice(&buf[..n]);
                    }
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await;
                    let _ = tls.flush().await;
                    // Keep stream alive until client drops.
                    let _ = tls.read(&mut buf).await;
                });
            }
        });

        let proxy_url = url::Url::parse(&format!("https://{proxy_addr}")).expect("url");

        // 1. verify_certificates = true with tls_policy = None must reject untrusted proxy cert.
        let cfg_verify = ClientConfig {
            verify_certificates: true,
            tls_policy: None,
            upstream: Some(proxy_url.clone()),
            ..ClientConfig::default()
        };
        let err = Connection::open(&cfg_verify, "http://target.invalid:9/", Version::Http1)
            .await
            .map(drop)
            .expect_err("untrusted https proxy must be rejected when verify_certificates=true");
        assert!(
            err.contains("TLS") || err.contains("tls") || err.contains("certificate"),
            "{err}"
        );

        // 2. verify_certificates = true must override an insecure tls_policy for the proxy too.
        let cfg_override = ClientConfig {
            verify_certificates: true,
            tls_policy: Some(Arc::new(kage_engine::UpstreamTlsPolicy::insecure())),
            upstream: Some(proxy_url.clone()),
            ..ClientConfig::default()
        };
        assert!(
            Connection::open(&cfg_override, "http://target.invalid:9/", Version::Http1)
                .await
                .is_err(),
            "verify_certificates=true must force verification even over insecure tls_policy"
        );

        // 3. Trusting the test CA with verify_certificates = true succeeds.
        let trusted = kage_engine::UpstreamTlsPolicy::new(
            false,
            vec![ca.root_cert_der().clone()],
            Vec::new(),
        );
        let cfg_trusted = ClientConfig {
            verify_certificates: true,
            tls_policy: Some(Arc::new(trusted)),
            upstream: Some(proxy_url.clone()),
            ..ClientConfig::default()
        };
        Connection::open(&cfg_trusted, "http://target.invalid:9/", Version::Http1)
            .await
            .expect("trusted CA should succeed");

        // 4. verify_certificates = false with tls_policy = None allows self-signed proxy.
        let cfg_insecure = ClientConfig {
            verify_certificates: false,
            tls_policy: None,
            upstream: Some(proxy_url),
            ..ClientConfig::default()
        };
        Connection::open(&cfg_insecure, "http://target.invalid:9/", Version::Http1)
            .await
            .expect("insecure config should accept self-signed proxy");
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn http3_round_trip_keeps_trailers() {
        let addr = kage_quic::testing::spawn_origin(|req| {
            let mut t = http::HeaderMap::new();
            t.insert("grpc-status", http::HeaderValue::from_static("0"));
            let mut resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(Bytes::from(format!(
                    "{} {} {}",
                    req.method,
                    req.uri,
                    req.body.len()
                )))
                .expect("response");
            resp.extensions_mut()
                .insert(kage_quic::testing::Trailers(t));
            resp
        });
        let url = format!("https://127.0.0.1:{}/svc/M", addr.port());
        let mut conn = Connection::open(&ClientConfig::default(), &url, Version::Http3)
            .await
            .expect("open");
        for _ in 0..2 {
            let resp = conn
                .send(
                    HttpRequest {
                        method: "POST".into(),
                        url: url.clone(),
                        headers: vec![("te".into(), "trailers".into())],
                        body: b"abc".to_vec(),
                    },
                    1 << 20,
                )
                .await
                .expect("send");
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body, format!("POST {url} 3").as_bytes());
            assert_eq!(resp.trailers, [("grpc-status".to_owned(), "0".to_owned())]);
        }
        let err = Connection::open(
            &ClientConfig::default(),
            "http://127.0.0.1:1/",
            Version::Http3,
        )
        .await
        .err();
        assert_eq!(err.as_deref(), Some("HTTP/3 needs https"));
    }

    #[tokio::test]
    async fn a_dead_relay_fails_every_version_without_its_password() {
        let origin = kage_quic::testing::spawn_origin(|_| http::Response::default());
        let cfg = ClientConfig {
            upstream: Some(Url::parse("socks5h://us:token@127.0.0.1:1#udp").expect("url")),
            ..ClientConfig::default()
        };
        // The origin answers a direct HTTP/3 dial.
        for version in [Version::Http1, Version::Http2, Version::Http3] {
            let err = Connection::open(&cfg, &format!("https://{origin}/"), version)
                .await
                .map(drop)
                .expect_err("the relay is dead");
            assert!(
                err.contains("socks5 dial 127.0.0.1:1"),
                "{version:?}: {err}"
            );
            assert!(!err.contains("token"), "{version:?}: {err}");
        }
    }

    #[tokio::test]
    async fn reopens_a_connection_the_peer_closed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
                        )
                        .await;
                    let _ = s.shutdown().await;
                });
            }
        });
        let url = format!("http://{addr}/x");
        let mut conn = Connection::open(&ClientConfig::default(), &url, Version::Http1)
            .await
            .expect("open");
        for i in 0..3 {
            let req = HttpRequest {
                method: "POST".into(),
                url: url.clone(),
                headers: Vec::new(),
                body: b"a".to_vec(),
            };
            let resp = conn.send(req, 1024).await;
            assert_eq!(resp.map(|r| r.body), Ok(b"ok".to_vec()), "request {i}");
        }
    }
}

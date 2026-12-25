//! Upstream connection dialing: direct TCP, hand-written SOCKS5 client, and HTTP/HTTPS CONNECT
//! client.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use http::Uri;
use kage_scope::{GateError, Route};
use percent_encoding::percent_decode_str;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::detect::{find_header_end, split_host_port, url_addr, url_hostname};
use crate::error::ProxyError;

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
/// Bound of one TLS or WebSocket handshake, with a client or an upstream.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Bidirectional async stream returned by [`dial_upstream`].
pub trait UpstreamIo: AsyncRead + AsyncWrite + Send + Unpin + 'static {
    fn local_addr_opt(&self) -> Option<SocketAddr> {
        None
    }
    fn peer_addr_opt(&self) -> Option<SocketAddr> {
        None
    }
}

/// Boxed upstream connection.
pub type BoxUpstreamIo = Box<dyn UpstreamIo>;

impl UpstreamIo for BoxUpstreamIo {
    fn local_addr_opt(&self) -> Option<SocketAddr> {
        (**self).local_addr_opt()
    }
    fn peer_addr_opt(&self) -> Option<SocketAddr> {
        (**self).peer_addr_opt()
    }
}

impl UpstreamIo for TcpStream {
    fn local_addr_opt(&self) -> Option<SocketAddr> {
        self.local_addr().ok()
    }
    fn peer_addr_opt(&self) -> Option<SocketAddr> {
        self.peer_addr().ok()
    }
}

/// Stream wrapper prepending already-buffered bytes before delegating to the inner stream.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset < self.prefix.len() {
            let rem = &self.prefix[self.offset..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: UpstreamIo> UpstreamIo for PrefixedStream<S> {
    fn local_addr_opt(&self) -> Option<SocketAddr> {
        self.inner.local_addr_opt()
    }
    fn peer_addr_opt(&self) -> Option<SocketAddr> {
        self.inner.peer_addr_opt()
    }
}

impl<S: UpstreamIo> UpstreamIo for tokio_rustls::client::TlsStream<S> {
    fn local_addr_opt(&self) -> Option<SocketAddr> {
        self.get_ref().0.local_addr_opt()
    }
    fn peer_addr_opt(&self) -> Option<SocketAddr> {
        self.get_ref().0.peer_addr_opt()
    }
}

#[cfg(feature = "browser-fingerprint")]
impl<S: UpstreamIo> UpstreamIo for tokio_btls::SslStream<S> {
    fn local_addr_opt(&self) -> Option<SocketAddr> {
        self.get_ref().local_addr_opt()
    }
    fn peer_addr_opt(&self) -> Option<SocketAddr> {
        self.get_ref().peer_addr_opt()
    }
}

/// Request metadata passed to the dynamic upstream proxy callback.
#[derive(Debug, Clone)]
pub struct UpstreamRequestInfo {
    pub method: String,
    pub host: String,
    /// The request target ([`crate::FlowRequest::url`]); the dialed `host:port` in authority
    /// form for `CONNECT`.
    pub url: Uri,
}

/// Dynamic upstream proxy callback. Returning `Ok(None)` dials directly (never reads env).
pub type UpstreamProxyFn =
    Arc<dyn Fn(&UpstreamRequestInfo) -> Result<Option<url::Url>, ProxyError> + Send + Sync>;

/// Custom rustls certificate verifier accepting all certificates (`SslInsecure: true`).
#[derive(Debug)]
pub(crate) struct NoCertificateVerifier;

impl ServerCertVerifier for NoCertificateVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a rustls `ClientConfig` (TLS 1.2/1.3 via `aws_lc_rs` per ADR-034).
pub fn build_upstream_tls_config(
    ssl_insecure: bool,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ClientConfig, ProxyError> {
    let policy = if ssl_insecure {
        UpstreamTlsPolicy::insecure()
    } else {
        UpstreamTlsPolicy::new(true, Vec::new(), Vec::new())
    };
    policy.client_config("", alpn_protocols)
}

static NATIVE_ROOTS: std::sync::LazyLock<Arc<rustls::RootCertStore>> =
    std::sync::LazyLock::new(|| {
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        Arc::new(roots)
    });

/// A client certificate presented to the upstream hosts a rule matches.
#[derive(Clone)]
pub struct ClientCertRule {
    /// Host rule as the operator wrote it (`host`, `*.suffix`, `host:port`…).
    pub rule: String,
    /// Decides whether a `host:port` target matches.
    pub matches: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    pub key: Arc<rustls::sign::CertifiedKey>,
}

impl std::fmt::Debug for ClientCertRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientCertRule")
            .field("rule", &self.rule)
            .finish()
    }
}

/// How upstream TLS is set up: certificate verification (system roots plus extra CAs) and
/// client certificates per host.
#[derive(Clone, Debug)]
pub struct UpstreamTlsPolicy {
    verify: bool,
    /// System roots plus the extra CAs; `None` without extra CAs.
    roots: Option<Arc<rustls::RootCertStore>>,
    /// The extra CAs themselves (for BoringSSL), `None` without any.
    extra_roots: Option<Arc<[CertificateDer<'static>]>>,
    client_certs: Vec<ClientCertRule>,
}

impl Default for UpstreamTlsPolicy {
    fn default() -> Self {
        Self::insecure()
    }
}

impl UpstreamTlsPolicy {
    /// Accepts any upstream certificate and presents none.
    pub fn insecure() -> Self {
        Self {
            verify: false,
            roots: None,
            extra_roots: None,
            client_certs: Vec::new(),
        }
    }

    /// `verify`: check upstream certificates against the system roots and `extra_roots`.
    /// `client_certs`: the first rule matching a target presents its certificate.
    pub fn new(
        verify: bool,
        extra_roots: Vec<CertificateDer<'static>>,
        client_certs: Vec<ClientCertRule>,
    ) -> Self {
        let roots = (!extra_roots.is_empty()).then(|| {
            let mut store = (*NATIVE_ROOTS).as_ref().clone();
            for c in &extra_roots {
                let _ = store.add(c.clone());
            }
            Arc::new(store)
        });
        Self {
            verify,
            roots,
            extra_roots: (!extra_roots.is_empty()).then(|| Arc::from(extra_roots)),
            client_certs,
        }
    }

    /// Whether upstream certificates are verified.
    pub fn verifies(&self) -> bool {
        self.verify
    }

    /// The extra trust anchors beyond the system roots.
    pub fn extra_roots(&self) -> Option<&Arc<[CertificateDer<'static>]>> {
        self.extra_roots.as_ref()
    }

    /// This policy with verification forced on when `verify` is set (a caller asking for it).
    #[must_use]
    pub fn or_verify(&self, verify: bool) -> Self {
        let mut p = self.clone();
        p.verify |= verify;
        p
    }

    /// The client certificate for `target` (`host:port` or `host`).
    pub fn client_cert(&self, target: &str) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.client_certs
            .iter()
            .find(|r| (r.matches)(target))
            .map(|r| Arc::clone(&r.key))
    }

    /// A rustls config for `target` (`host:port`; empty: no client certificate).
    pub fn client_config(
        &self,
        target: &str,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<ClientConfig, ProxyError> {
        self.config_with(target, alpn_protocols, rustls::DEFAULT_VERSIONS)
    }

    /// As [`Self::client_config`], TLS 1.3 only (QUIC).
    pub fn client_config_tls13(
        &self,
        target: &str,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<ClientConfig, ProxyError> {
        self.config_with(target, alpn_protocols, &[&rustls::version::TLS13])
    }

    fn config_with(
        &self,
        target: &str,
        alpn_protocols: Vec<Vec<u8>>,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Result<ClientConfig, ProxyError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|e| ProxyError::Tls(e.to_string()))?;
        let builder = if self.verify {
            builder.with_root_certificates(Arc::clone(self.roots.as_ref().unwrap_or(&NATIVE_ROOTS)))
        } else {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertificateVerifier))
        };
        let mut cfg = match (!target.is_empty())
            .then(|| self.client_cert(target))
            .flatten()
        {
            Some(key) => builder.with_client_cert_resolver(Arc::new(FixedClientCert(key))),
            None => builder.with_no_client_auth(),
        };
        cfg.alpn_protocols = alpn_protocols;
        if std::env::var_os("SSLKEYLOGFILE").is_some() {
            cfg.key_log = Arc::new(rustls::KeyLogFile::new());
        }
        Ok(cfg)
    }
}

#[derive(Debug)]
struct FixedClientCert(Arc<rustls::sign::CertifiedKey>);

impl rustls::client::ResolvesClientCert for FixedClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Loads a client certificate from PEM: the certificate chain (leaf first) and its private
/// key (PKCS#8, PKCS#1 or SEC1), from one file or two.
pub fn load_client_cert(
    cert_pem: &[u8],
    key_pem: Option<&[u8]>,
) -> Result<Arc<rustls::sign::CertifiedKey>, ProxyError> {
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| ProxyError::Tls(format!("client certificate PEM: {e}")))?;
    if chain.is_empty() {
        return Err(ProxyError::Tls(
            "no CERTIFICATE block in the client certificate".to_owned(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.unwrap_or(cert_pem))
        .map_err(|e| ProxyError::Tls(format!("client key PEM: {e}")))?;
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| ProxyError::Tls(format!("client key: {e}")))?;
    let ck = rustls::sign::CertifiedKey::new(chain, signer);
    ck.keys_match()
        .map_err(|e| ProxyError::Tls(format!("client certificate and key do not match: {e}")))?;
    Ok(Arc::new(ck))
}

/// The PEM chain (leaf first) and PKCS#8 `PRIVATE KEY` of a PKCS#12 file, ready for
/// [`load_client_cert`]. Imports under the strict policy, so legacy RC2-40 files fail like a
/// wrong password.
pub fn p12_to_pem(bytes: &[u8], password: &str) -> Result<Vec<u8>, ProxyError> {
    use p12_keystore::{KeyStore, Pkcs12ImportPolicy};
    let ks = KeyStore::from_pkcs12(bytes, password, Pkcs12ImportPolicy::Strict)
        .map_err(|e| ProxyError::Tls(format!("PKCS#12 file: {e}")))?;
    let (_, chain) = ks
        .private_key_chain()
        .filter(|(_, chain)| !chain.certs().is_empty())
        .ok_or_else(|| {
            ProxyError::Tls("no private key with its certificate in the PKCS#12 file".to_owned())
        })?;
    let mut blocks: Vec<pem::Pem> = chain
        .certs()
        .iter()
        .map(|c| pem::Pem::new("CERTIFICATE", c.as_der().to_vec()))
        .collect();
    blocks.push(pem::Pem::new("PRIVATE KEY", chain.key().as_der().to_vec()));
    Ok(pem::encode_many(&blocks).into_bytes())
}

/// QUIC client crypto (TLS 1.3, ALPN `h3`) for `target` (`host:port`) under `policy`:
/// verification, extra CAs and the client certificate the policy holds for `target`.
pub fn quic_crypto(
    policy: &UpstreamTlsPolicy,
    target: &str,
) -> Result<Arc<dyn quinn::crypto::ClientConfig>, ProxyError> {
    let cfg = policy.client_config_tls13(target, vec![b"h3".to_vec()])?;
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(cfg)
        .map_err(|e| ProxyError::Tls(format!("QUIC TLS config: {e}")))?;
    Ok(Arc::new(quic))
}

/// Loads every certificate of a PEM bundle (extra trust anchors).
pub fn load_ca_bundle(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, ProxyError> {
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .map_err(|e| ProxyError::Tls(format!("CA PEM: {e}")))?;
    if certs.is_empty() {
        return Err(ProxyError::Tls(
            "no CERTIFICATE block in the CA bundle".to_owned(),
        ));
    }
    Ok(certs)
}

/// Builds a `ServerName` for upstream TLS from SNI or target host (IP literals send no SNI).
pub fn server_name_for_upstream(
    sni: &str,
    target_host: &str,
) -> Result<ServerName<'static>, ProxyError> {
    let candidate = if !sni.is_empty() { sni } else { target_host };
    let trimmed = candidate.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    if !trimmed.is_empty()
        && let Ok(name) = ServerName::try_from(trimmed.to_owned())
    {
        return Ok(name);
    }
    Err(ProxyError::Tls(format!(
        "invalid upstream TLS server name: {candidate:?}"
    )))
}

/// Custom TCP dialer used when connecting directly or to an upstream proxy (e.g. macOS `--tun`
/// sockets bound with `IP_BOUND_IF`).
pub type DirectTcpDialFn = Arc<
    dyn Fn(String) -> Pin<Box<dyn std::future::Future<Output = io::Result<BoxUpstreamIo>> + Send>>
        + Send
        + Sync,
>;

async fn connect_tcp(
    addr: &str,
    direct_tcp: Option<&DirectTcpDialFn>,
) -> io::Result<BoxUpstreamIo> {
    match direct_tcp {
        Some(f) => f(addr.to_owned()).await,
        None => Ok(Box::new(TcpStream::connect(addr).await?)),
    }
}

/// Dials `target_addr` (`host:port`) directly or through `proxy_url` (`http://`, `https://`,
/// `socks5://`, `socks5h://`, `socks4://`, `socks4a://`).
pub async fn dial_upstream(
    proxy_url: Option<&url::Url>,
    target_addr: &str,
    tls: &UpstreamTlsPolicy,
) -> Result<BoxUpstreamIo, ProxyError> {
    dial_upstream_with(proxy_url, target_addr, tls, None).await
}

/// Like [`dial_upstream`], using `direct_tcp` (when set) for the underlying TCP connection to
/// the target or upstream proxy.
pub async fn dial_upstream_with(
    proxy_url: Option<&url::Url>,
    target_addr: &str,
    tls: &UpstreamTlsPolicy,
    direct_tcp: Option<&DirectTcpDialFn>,
) -> Result<BoxUpstreamIo, ProxyError> {
    let Some(proxy) = proxy_url else {
        let tcp = tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            connect_tcp(target_addr, direct_tcp),
        )
        .await
        .map_err(|_| ProxyError::UpstreamDial(format!("dial tcp {target_addr}: timed out")))?
        .map_err(|e| ProxyError::UpstreamDial(format!("dial tcp {target_addr}: {e}")))?;
        return Ok(tcp);
    };

    match proxy.scheme() {
        // Domain names always go to the proxy unresolved, so `socks5` and `socks5h` match.
        "socks5" | "socks5h" => dial_socks5_upstream_with(proxy, target_addr, direct_tcp).await,
        "socks4" => dial_socks4_upstream_with(proxy, target_addr, false, direct_tcp).await,
        "socks4a" => dial_socks4_upstream_with(proxy, target_addr, true, direct_tcp).await,
        "http" | "https" => {
            dial_http_connect_upstream_with(proxy, target_addr, tls, direct_tcp).await
        }
        other => Err(ProxyError::UpstreamDial(format!(
            "unsupported proxy scheme {other:?}"
        ))),
    }
}

#[cfg(test)]
pub(crate) async fn dial_gated(
    gate: &dyn kage_scope::ScopeGate,
    proxy_url: Option<&url::Url>,
    target_addr: &str,
    tls: &UpstreamTlsPolicy,
) -> Result<BoxUpstreamIo, ProxyError> {
    dial_gated_with(gate, proxy_url, target_addr, tls, None).await
}

/// [`dial_upstream_with`] after asking `gate` where `target_addr` may go: a refusal fails with
/// [`ProxyError::Blocked`]; a direct dial connects only to the route's addresses (a pinned
/// route's IPs in order, or the system resolver's answer). Through an upstream proxy a pinned
/// route asks the proxy for each allowed IP in order (no re-resolution by the proxy, so a
/// rebinding name cannot swap the address); a system route sends the name.
pub(crate) async fn dial_gated_with(
    gate: &dyn kage_scope::ScopeGate,
    proxy_url: Option<&url::Url>,
    target_addr: &str,
    tls: &UpstreamTlsPolicy,
    direct_tcp: Option<&DirectTcpDialFn>,
) -> Result<BoxUpstreamIo, ProxyError> {
    let dial_err = |e: &dyn std::fmt::Display| {
        ProxyError::UpstreamDial(format!("dial tcp {target_addr}: {e}"))
    };
    let route = gate
        .route("tcp".to_owned(), target_addr.to_owned())
        .await
        .map_err(|err| match err {
            GateError::Blocked { code, message } => ProxyError::Blocked { code, message },
            GateError::Other(e) => dial_err(&e),
        })?;
    let (host, port) = kage_scope::split_host_port(target_addr).map_err(|e| dial_err(&e))?;
    if proxy_url.is_some() {
        let Route::Pinned(ips) = route else {
            return dial_upstream_with(proxy_url, target_addr, tls, direct_tcp).await;
        };
        // One deadline for every pinned address, as the direct path has.
        let deadline = tokio::time::Instant::now() + UPSTREAM_CONNECT_TIMEOUT;
        let mut last = dial_err(&"the route allows no address");
        for ip in ips {
            let pinned = kage_scope::join_host_port(&ip.to_string(), port);
            match tokio::time::timeout_at(
                deadline,
                dial_upstream_with(proxy_url, &pinned, tls, direct_tcp),
            )
            .await
            {
                Ok(Ok(io)) => return Ok(io),
                Ok(Err(e)) => last = e,
                Err(_) => return Err(dial_err(&"timed out")),
            }
        }
        return Err(last);
    }
    let port: u16 = port.parse().map_err(|e| dial_err(&e))?;
    let direct = async {
        let addrs = kage_scope::resolve_route(route, host, port)
            .await
            .map_err(|e| dial_err(&e))?;
        if addrs.is_empty() {
            return Err(dial_err(&"the route allows no address"));
        }
        if let Some(f) = direct_tcp {
            let mut last = dial_err(&"the route allows no address");
            for a in addrs {
                match f(a.to_string()).await {
                    Ok(io) => return Ok(io),
                    Err(e) => last = dial_err(&e),
                }
            }
            return Err(last);
        }
        let tcp = TcpStream::connect(&addrs[..])
            .await
            .map_err(|e| dial_err(&e))?;
        Ok(Box::new(tcp) as BoxUpstreamIo)
    };
    tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, direct)
        .await
        .map_err(|_| dial_err(&"timed out"))?
}

/// Hand-written SOCKS5 client:
/// - Always offers `{0x00, 0x02}`.
/// - If server selects `0x02` and URL has no user/empty user or password -> `"invalid username/password"`.
/// - Domain names are sent unresolved (`ATYP = 0x03`).
/// - Dial failures return clean `Err(ProxyError::UpstreamDial)` (never panics, ADR-034).
pub async fn dial_socks5_upstream(
    proxy_url: &url::Url,
    target_addr: &str,
) -> Result<BoxUpstreamIo, ProxyError> {
    dial_socks5_upstream_with(proxy_url, target_addr, None).await
}

async fn dial_socks5_upstream_with(
    proxy_url: &url::Url,
    target_addr: &str,
    direct_tcp: Option<&DirectTcpDialFn>,
) -> Result<BoxUpstreamIo, ProxyError> {
    tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        dial_socks5_upstream_inner(proxy_url, target_addr, direct_tcp),
    )
    .await
    .map_err(|_| ProxyError::UpstreamDial("context deadline exceeded".to_owned()))?
}

async fn dial_socks5_upstream_inner(
    proxy_url: &url::Url,
    target_addr: &str,
    direct_tcp: Option<&DirectTcpDialFn>,
) -> Result<BoxUpstreamIo, ProxyError> {
    let proxy_addr = url_addr(proxy_url);
    let mut conn = connect_tcp(&proxy_addr, direct_tcp)
        .await
        .map_err(|e| ProxyError::UpstreamDial(format!("socks5 dial {proxy_addr}: {e}")))?;

    socks5_auth(&mut conn, proxy_url).await?;
    socks5_request(&mut conn, Socks5Cmd::Connect, target_addr).await?;
    Ok(conn)
}

/// A SOCKS5 request command (RFC 1928 §4).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Socks5Cmd {
    Connect,
    UdpAssociate,
}

impl Socks5Cmd {
    fn code(self) -> u8 {
        match self {
            Self::Connect => 0x01,
            Self::UdpAssociate => 0x03,
        }
    }

    /// Its name in error texts.
    fn name(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::UdpAssociate => "udp associate",
        }
    }
}

/// Appends the SOCKS5 address type and address of `ip` (RFC 1928 §5).
pub(crate) fn push_socks5_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
}

/// The SOCKS5 greeting on `conn`, and the login with the URL's credentials when the server
/// asks for one.
pub(crate) async fn socks5_auth<S>(conn: &mut S, proxy_url: &url::Url) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Always offer {0x00 (no-auth), 0x02 (user/pass)} .
    conn.write_all(&[0x05, 0x02, 0x00, 0x02])
        .await
        .map_err(|e| ProxyError::UpstreamDial(format!("socks5 greeting write: {e}")))?;

    let mut sel = [0u8; 2];
    conn.read_exact(&mut sel)
        .await
        .map_err(|e| ProxyError::UpstreamDial(format!("socks5 greeting read: {e}")))?;
    if sel[0] != 0x05 {
        return Err(ProxyError::UpstreamDial(format!(
            "unexpected socks5 version {}",
            sel[0]
        )));
    }

    match sel[1] {
        0x00 => {}
        0x02 => {
            let user: Vec<u8> = percent_decode_str(proxy_url.username()).collect();
            let pass: Vec<u8> = proxy_url
                .password()
                .map(|p| percent_decode_str(p).collect())
                .unwrap_or_default();
            if user.is_empty() || user.len() > 255 || pass.is_empty() || pass.len() > 255 {
                return Err(ProxyError::UpstreamDial(
                    "invalid username/password".to_owned(),
                ));
            }
            let mut auth_msg = Vec::with_capacity(3 + user.len() + pass.len());
            auth_msg.push(0x01);
            auth_msg.push(user.len() as u8);
            auth_msg.extend_from_slice(&user);
            auth_msg.push(pass.len() as u8);
            auth_msg.extend_from_slice(&pass);
            conn.write_all(&auth_msg)
                .await
                .map_err(|e| ProxyError::UpstreamDial(format!("socks5 auth write: {e}")))?;

            let mut auth_resp = [0u8; 2];
            conn.read_exact(&mut auth_resp)
                .await
                .map_err(|e| ProxyError::UpstreamDial(format!("socks5 auth read: {e}")))?;
            if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
                return Err(ProxyError::UpstreamDial(
                    "socks5 username/password authentication failed".to_owned(),
                ));
            }
        }
        0xFF => {
            return Err(ProxyError::UpstreamDial(
                "socks5 no acceptable authentication methods".to_owned(),
            ));
        }
        other => {
            return Err(ProxyError::UpstreamDial(format!(
                "socks5 unsupported authentication method {other:#x}"
            )));
        }
    }
    Ok(())
}

/// Sends `cmd` for `target_addr` (`host:port`) on an authenticated `conn`; returns the address
/// the server's reply names, `None` when that is a domain name.
pub(crate) async fn socks5_request<S>(
    conn: &mut S,
    cmd: Socks5Cmd,
    target_addr: &str,
) -> Result<Option<SocketAddr>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let what = cmd.name();
    let (host, port_opt) = split_host_port(target_addr);
    let port: u16 = port_opt
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| ProxyError::UpstreamDial(format!("invalid target port in {target_addr}")))?;

    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[0x05, cmd.code(), 0x00]); // VER=5, CMD, RSV=0
    if let Ok(ip) = host.parse::<IpAddr>() {
        push_socks5_ip(&mut req, ip);
    } else {
        let host_bytes = host.as_bytes();
        if host_bytes.is_empty() || host_bytes.len() > 255 {
            return Err(ProxyError::UpstreamDial(format!(
                "socks5 invalid domain length for {host:?}"
            )));
        }
        req.push(0x03);
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&port.to_be_bytes());

    conn.write_all(&req)
        .await
        .map_err(|e| ProxyError::UpstreamDial(format!("socks5 {what} write: {e}")))?;

    let mut hdr = [0u8; 4];
    conn.read_exact(&mut hdr)
        .await
        .map_err(|e| ProxyError::UpstreamDial(format!("socks5 {what} reply read: {e}")))?;
    if hdr[0] != 0x05 {
        return Err(ProxyError::UpstreamDial(format!(
            "socks5 unexpected reply version {}",
            hdr[0]
        )));
    }
    if hdr[1] != 0x00 {
        return Err(ProxyError::UpstreamDial(format!(
            "socks5 {what} failed with reply code {:#x}",
            hdr[1]
        )));
    }

    Ok(match hdr[3] {
        0x01 => {
            let mut addr = [0u8; 6];
            conn.read_exact(&mut addr)
                .await
                .map_err(|e| ProxyError::UpstreamDial(format!("socks5 reply addr read: {e}")))?;
            let [a, b, c, d, hi, lo] = addr;
            Some(SocketAddr::from((
                [a, b, c, d],
                u16::from_be_bytes([hi, lo]),
            )))
        }
        0x03 => {
            let mut len = [0u8; 1];
            conn.read_exact(&mut len)
                .await
                .map_err(|e| ProxyError::UpstreamDial(format!("socks5 reply domain len: {e}")))?;
            let mut skip = vec![0u8; usize::from(len[0]) + 2];
            conn.read_exact(&mut skip)
                .await
                .map_err(|e| ProxyError::UpstreamDial(format!("socks5 reply domain read: {e}")))?;
            None
        }
        0x04 => {
            let mut addr = [0u8; 18];
            conn.read_exact(&mut addr)
                .await
                .map_err(|e| ProxyError::UpstreamDial(format!("socks5 reply ipv6 read: {e}")))?;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&addr[..16]);
            Some(SocketAddr::from((
                ip,
                u16::from_be_bytes([addr[16], addr[17]]),
            )))
        }
        atyp => {
            return Err(ProxyError::UpstreamDial(format!(
                "socks5 reply unknown address type {atyp:#x}"
            )));
        }
    })
}

/// HTTP/HTTPS `CONNECT` upstream client.
pub async fn dial_http_connect_upstream(
    proxy_url: &url::Url,
    target_addr: &str,
    tls: &UpstreamTlsPolicy,
) -> Result<BoxUpstreamIo, ProxyError> {
    dial_http_connect_upstream_with(proxy_url, target_addr, tls, None).await
}

async fn dial_http_connect_upstream_with(
    proxy_url: &url::Url,
    target_addr: &str,
    tls: &UpstreamTlsPolicy,
    direct_tcp: Option<&DirectTcpDialFn>,
) -> Result<BoxUpstreamIo, ProxyError> {
    // P2-5: reject CRLF/whitespace/control characters in CONNECT request-target/Host.
    if target_addr.is_empty()
        || target_addr
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ProxyError::Malformed(format!(
            "invalid proxy CONNECT target address: {target_addr:?}"
        )));
    }

    let proxy_addr = url_addr(proxy_url);
    let handshake = async {
        let tcp = connect_tcp(&proxy_addr, direct_tcp)
            .await
            .map_err(|e| ProxyError::UpstreamDial(format!("dial proxy {proxy_addr}: {e}")))?;

        let mut conn: BoxUpstreamIo = if proxy_url.scheme() == "https" {
            // The proxy's certificate is checked like an origin's (extra CAs, client cert).
            let cfg = tls.client_config(&proxy_addr, Vec::new())?;
            let connector = TlsConnector::from(Arc::new(cfg));
            let host = url_hostname(proxy_url);
            let server_name = server_name_for_upstream(host, host)?;
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| ProxyError::Tls(format!("upstream https proxy handshake: {e}")))?;
            Box::new(tls)
        } else {
            tcp
        };

        let mut req = format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n");
        if !proxy_url.username().is_empty() || proxy_url.password().is_some() {
            // The credentials are sent percent-encoded as in the URL (`user[:pass]`).
            let mut userinfo = proxy_url.username().to_owned();
            if let Some(pass) = proxy_url.password() {
                userinfo.push(':');
                userinfo.push_str(pass);
            }
            let encoded = base64::engine::general_purpose::STANDARD.encode(userinfo.as_bytes());
            req.push_str("Proxy-Authorization: Basic ");
            req.push_str(&encoded);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");

        conn.write_all(req.as_bytes())
            .await
            .map_err(|e| ProxyError::UpstreamDial(format!("proxy CONNECT write: {e}")))?;

        let mut buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 1024];
        let (head_end, sep_len) = loop {
            if let Some(found) = find_header_end(&buf) {
                break found;
            }
            if buf.len() > 64 * 1024 {
                return Err(ProxyError::UpstreamDial(
                    "proxy CONNECT response header too large".to_owned(),
                ));
            }
            let n = conn
                .read(&mut tmp)
                .await
                .map_err(|e| ProxyError::UpstreamDial(format!("proxy CONNECT read: {e}")))?;
            if n == 0 {
                return Err(ProxyError::UpstreamDial(
                    "unexpected EOF reading proxy CONNECT response".to_owned(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| {
            ProxyError::Malformed("non-UTF-8 proxy CONNECT response head".to_owned())
        })?;
        let status_line = head.lines().next().unwrap_or("").trim_end_matches('\r');
        // Status line: "HTTP/1.1 200 Connection Established"
        let Some((_proto, rest)) = status_line.split_once(' ') else {
            return Err(ProxyError::Malformed(format!(
                "malformed proxy CONNECT status line: {status_line:?}"
            )));
        };
        let rest = rest.trim_start();
        let (code_str, reason) = match rest.split_once(' ') {
            Some((c, r)) => (c, Some(r)),
            None => (rest, None),
        };
        let status_code: u16 = code_str.parse().map_err(|_| {
            ProxyError::Malformed(format!("malformed proxy CONNECT status code: {code_str:?}"))
        })?;

        if status_code != 200 {
            let text = match reason {
                Some(t) if !t.is_empty() => t.to_owned(),
                _ if status_code == 407 => "Proxy Authentication Required".to_owned(),
                _ => format!("HTTP {status_code}"),
            };
            if text.contains("Proxy Authentication Required") || status_code == 407 {
                return Err(ProxyError::ProxyAuthRequired(text));
            }
            return Err(ProxyError::UpstreamDial(text));
        }

        let trailing = buf.split_off(head_end + sep_len);
        if trailing.is_empty() {
            Ok(conn)
        } else {
            Ok(Box::new(PrefixedStream::new(trailing, conn)) as BoxUpstreamIo)
        }
    };

    tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, handshake)
        .await
        .map_err(|_| ProxyError::UpstreamDial("context deadline exceeded".to_owned()))?
}

/// SOCKS4 client. `remote_dns` (SOCKS4a) sends the host name for the proxy to resolve;
/// otherwise the name is resolved here and must give an IPv4 address. The URL's user name is
/// sent as the SOCKS4 user id.
pub async fn dial_socks4_upstream(
    proxy_url: &url::Url,
    target_addr: &str,
    remote_dns: bool,
) -> Result<BoxUpstreamIo, ProxyError> {
    dial_socks4_upstream_with(proxy_url, target_addr, remote_dns, None).await
}

async fn dial_socks4_upstream_with(
    proxy_url: &url::Url,
    target_addr: &str,
    remote_dns: bool,
    direct_tcp: Option<&DirectTcpDialFn>,
) -> Result<BoxUpstreamIo, ProxyError> {
    tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        dial_socks4_inner(proxy_url, target_addr, remote_dns, direct_tcp),
    )
    .await
    .map_err(|_| ProxyError::UpstreamDial("context deadline exceeded".to_owned()))?
}

async fn dial_socks4_inner(
    proxy_url: &url::Url,
    target_addr: &str,
    remote_dns: bool,
    direct_tcp: Option<&DirectTcpDialFn>,
) -> Result<BoxUpstreamIo, ProxyError> {
    let (host, port_opt) = split_host_port(target_addr);
    let port: u16 = port_opt
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| ProxyError::UpstreamDial(format!("invalid target port in {target_addr}")))?;
    let host = host.trim_matches(|c| c == '[' || c == ']');
    let user: Vec<u8> = percent_decode_str(proxy_url.username()).collect();
    if user.contains(&0) {
        return Err(ProxyError::UpstreamDial(
            "socks4 user id contains NUL".to_owned(),
        ));
    }
    let mut req = vec![0x04, 0x01];
    req.extend_from_slice(&port.to_be_bytes());
    let literal = host.parse::<IpAddr>().ok();
    let mut trailer = Vec::new();
    match literal {
        Some(IpAddr::V4(v4)) => req.extend_from_slice(&v4.octets()),
        Some(IpAddr::V6(_)) => {
            return Err(ProxyError::UpstreamDial(
                "socks4 cannot reach IPv6 targets".to_owned(),
            ));
        }
        None if remote_dns => {
            if host.is_empty() || host.len() > 255 || host.as_bytes().contains(&0) {
                return Err(ProxyError::UpstreamDial(format!(
                    "socks4a invalid host {host:?}"
                )));
            }
            req.extend_from_slice(&[0, 0, 0, 1]);
            trailer.extend_from_slice(host.as_bytes());
            trailer.push(0);
        }
        None => {
            let v4 = tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| ProxyError::UpstreamDial(format!("socks4 resolve {host}: {e}")))?
                .find_map(|a| match a.ip() {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                })
                .ok_or_else(|| {
                    ProxyError::UpstreamDial(format!("socks4: {host} has no IPv4 address"))
                })?;
            req.extend_from_slice(&v4.octets());
        }
    }
    req.extend_from_slice(&user);
    req.push(0);
    req.extend_from_slice(&trailer);

    let proxy_addr = url_addr(proxy_url);
    let mut conn = connect_tcp(&proxy_addr, direct_tcp)
        .await
        .map_err(|e| ProxyError::UpstreamDial(format!("socks4 dial {proxy_addr}: {e}")))?;
    conn.write_all(&req)
        .await
        .map_err(|e| ProxyError::UpstreamDial(format!("socks4 request write: {e}")))?;
    let mut reply = [0u8; 8];
    conn.read_exact(&mut reply)
        .await
        .map_err(|e| ProxyError::UpstreamDial(format!("socks4 reply read: {e}")))?;
    if reply[0] != 0x00 || reply[1] != 0x5a {
        return Err(ProxyError::UpstreamDial(format!(
            "socks4 connect rejected with code {:#x}",
            reply[1]
        )));
    }
    Ok(Box::new(conn))
}

#[cfg(test)]
mod socks4_tests {
    use super::*;
    use tokio::net::TcpListener;

    /// A one-shot SOCKS4 server: returns the request it read and grants it, then echoes.
    async fn serve_once(ln: TcpListener) -> Vec<u8> {
        let (mut s, _) = ln.accept().await.expect("accept");
        let mut buf = vec![0u8; 512];
        let mut got = Vec::new();
        // VN CD PORT IP, then NUL-terminated user id (and host for 4a).
        loop {
            let n = s.read(&mut buf).await.expect("read");
            got.extend_from_slice(&buf[..n]);
            let nuls = got.iter().skip(8).filter(|b| **b == 0).count();
            let want = if got.get(4..7) == Some(&[0, 0, 0]) && got.get(7) != Some(&0) {
                2
            } else {
                1
            };
            if n == 0 || nuls >= want {
                break;
            }
        }
        s.write_all(&[0, 0x5a, 0, 0, 0, 0, 0, 0])
            .await
            .expect("reply");
        let n = s.read(&mut buf).await.expect("read payload");
        s.write_all(&buf[..n]).await.expect("echo");
        got
    }

    #[tokio::test]
    async fn socks4_and_4a_requests() {
        let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = ln.local_addr().expect("addr");
        let srv = tokio::spawn(serve_once(ln));
        let proxy = url::Url::parse(&format!("socks4://bob@{addr}")).expect("url");
        let mut c = dial_upstream(
            Some(&proxy),
            "10.1.2.3:8080",
            &UpstreamTlsPolicy::insecure(),
        )
        .await
        .expect("dial");
        c.write_all(b"hi").await.expect("write");
        let mut echo = [0u8; 2];
        c.read_exact(&mut echo).await.expect("echo");
        assert_eq!(&echo, b"hi");
        let req = srv.await.expect("server");
        assert_eq!(
            req,
            [&[4u8, 1, 0x1f, 0x90, 10, 1, 2, 3][..], b"bob\0"].concat()
        );

        let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = ln.local_addr().expect("addr");
        let srv = tokio::spawn(serve_once(ln));
        let proxy = url::Url::parse(&format!("socks4a://{addr}")).expect("url");
        let mut c = dial_upstream(
            Some(&proxy),
            "example.test:443",
            &UpstreamTlsPolicy::insecure(),
        )
        .await
        .expect("dial 4a");
        c.write_all(b"ok").await.expect("write");
        let mut echo = [0u8; 2];
        c.read_exact(&mut echo).await.expect("echo");
        let req = srv.await.expect("server");
        assert_eq!(
            req,
            [&[4u8, 1, 1, 0xbb, 0, 0, 0, 1, 0][..], b"example.test\0"].concat()
        );

        let v4_only = url::Url::parse("socks4://127.0.0.1:1").expect("url");
        assert!(
            dial_upstream(Some(&v4_only), "[::1]:443", &UpstreamTlsPolicy::insecure())
                .await
                .is_err(),
            "SOCKS4 has no IPv6 address type"
        );
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;
    use tokio::net::TcpListener;

    struct PinLoopback;

    impl kage_scope::ScopeGate for PinLoopback {
        fn route(
            &self,
            _network: String,
            _addr: String,
        ) -> kage_scope::BoxFuture<'static, Result<Route, GateError>> {
            Box::pin(async { Ok(Route::Pinned(vec![IpAddr::from([127, 0, 0, 1])])) })
        }
    }

    #[tokio::test]
    async fn pinned_route_reaches_the_upstream_proxy_as_the_ip() {
        let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = ln.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let (mut s, _) = ln.accept().await.expect("accept");
            let mut buf = vec![0u8; 1024];
            let mut got = Vec::new();
            while find_header_end(&got).is_none() {
                let n = s.read(&mut buf).await.expect("read");
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .expect("reply");
            String::from_utf8_lossy(&got)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned()
        });
        let proxy = url::Url::parse(&format!("http://{addr}")).expect("url");
        dial_gated(
            &PinLoopback,
            Some(&proxy),
            "pinned.invalid:443",
            &UpstreamTlsPolicy::insecure(),
        )
        .await
        .expect("dial through the proxy");
        assert_eq!(
            srv.await.expect("server"),
            "CONNECT 127.0.0.1:443 HTTP/1.1",
            "the proxy must be asked for the pinned IP, not the name"
        );
    }

    struct PinTwice;

    impl kage_scope::ScopeGate for PinTwice {
        fn route(
            &self,
            _network: String,
            _addr: String,
        ) -> kage_scope::BoxFuture<'static, Result<Route, GateError>> {
            Box::pin(async {
                Ok(Route::Pinned(vec![
                    IpAddr::from([127, 0, 0, 1]),
                    IpAddr::from([127, 0, 0, 1]),
                ]))
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn pinned_ips_share_one_deadline() {
        let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = ln.local_addr().expect("addr");
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&accepts);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = ln.accept().await {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                held.push(s);
            }
        });
        let proxy = url::Url::parse(&format!("http://{addr}")).expect("url");
        let t0 = tokio::time::Instant::now();
        let res = dial_gated(
            &PinTwice,
            Some(&proxy),
            "x.invalid:443",
            &UpstreamTlsPolicy::insecure(),
        )
        .await;
        assert!(res.is_err());
        // Two addresses with a timeout each would take twice as long.
        assert!(t0.elapsed() < UPSTREAM_CONNECT_TIMEOUT + Duration::from_secs(1));
        assert!(accepts.load(std::sync::atomic::Ordering::SeqCst) <= 1);
    }

    #[tokio::test]
    async fn connect_sends_no_user_agent() {
        let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = ln.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let (mut s, _) = ln.accept().await.expect("accept");
            let mut buf = vec![0u8; 1024];
            let mut got = Vec::new();
            while find_header_end(&got).is_none() {
                let n = s.read(&mut buf).await.expect("read");
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .expect("reply");
            String::from_utf8_lossy(&got).into_owned()
        });
        let proxy = url::Url::parse(&format!("http://{addr}")).expect("url");
        dial_upstream(
            Some(&proxy),
            "example.test:443",
            &UpstreamTlsPolicy::insecure(),
        )
        .await
        .expect("dial");
        let head = srv.await.expect("server");
        assert!(!head.to_ascii_lowercase().contains("user-agent"), "{head}");
    }
}

#[cfg(test)]
mod https_proxy_tests {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::TcpListener;

    /// An `https://` CONNECT proxy whose certificate a private CA issued.
    async fn tls_connect_proxy() -> (url::Url, CertificateDer<'static>) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
        let cert = CertificateDer::from(ck.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("server cert");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = ln.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((sock, _)) = ln.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut s) = acceptor.accept(sock).await else {
                        return;
                    };
                    let mut buf = vec![0u8; 1024];
                    let mut got = Vec::new();
                    while find_header_end(&got).is_none() {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = s
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await;
                    let _ = s.flush().await;
                });
            }
        });
        let url = url::Url::parse(&format!("https://localhost:{port}")).expect("url");
        (url, cert)
    }

    #[tokio::test]
    async fn https_proxy_certificate_is_checked_with_the_policys_cas() {
        let (proxy, ca) = tls_connect_proxy().await;
        dial_upstream(
            Some(&proxy),
            "example.test:443",
            &UpstreamTlsPolicy::new(true, vec![ca], Vec::new()),
        )
        .await
        .expect("the extra CA verifies the proxy");
        assert!(
            dial_upstream(
                Some(&proxy),
                "example.test:443",
                &UpstreamTlsPolicy::new(true, Vec::new(), Vec::new()),
            )
            .await
            .is_err(),
            "the system roots alone reject the proxy"
        );
    }
}

#[cfg(test)]
mod p12_tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn p12_imports_to_pem_and_matches() {
        use p12_keystore::{Certificate, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain};
        let ck = rcgen::generate_simple_self_signed(vec!["mtls.test".to_owned()]).expect("cert");
        let chain = PrivateKeyChain::new(
            "k1",
            PrivateKey::from_der(&ck.signing_key.serialize_der()).expect("PKCS#8"),
            [Certificate::from_der(ck.cert.der()).expect("DER")],
        );
        let mut ks = KeyStore::new();
        ks.add_entry("client", KeyStoreEntry::PrivateKeyChain(chain));
        let p12 = ks.writer("pw").write().expect("PKCS#12");
        let pem = p12_to_pem(&p12, "pw").expect("import");
        let text = String::from_utf8_lossy(&pem);
        assert!(
            text.starts_with("-----BEGIN CERTIFICATE-----"),
            "leaf first: {text}"
        );
        assert!(text.contains("-----BEGIN PRIVATE KEY-----"));
        load_client_cert(&pem, None).expect("the PEM loads and its key matches");
        assert_matches!(
            p12_to_pem(&p12, "nope"),
            Err(ProxyError::Tls(ref m)) if m.starts_with("PKCS#12 file: "),
            "a wrong password"
        );
    }
}

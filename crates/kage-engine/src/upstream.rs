//! Upstream connection dialing: direct TCP, hand-written SOCKS5 client, and HTTP/HTTPS CONNECT
//! client.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use http::Uri;
use kage_scope::GateError;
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
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ProxyError::Tls(e.to_string()))?;

    let mut cfg = if ssl_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerifier))
            .with_no_client_auth()
    } else {
        static NATIVE_ROOTS: std::sync::LazyLock<Arc<rustls::RootCertStore>> =
            std::sync::LazyLock::new(|| {
                let mut roots = rustls::RootCertStore::empty();
                let native = rustls_native_certs::load_native_certs();
                for cert in native.certs {
                    let _ = roots.add(cert);
                }
                Arc::new(roots)
            });
        builder
            .with_root_certificates(Arc::clone(&NATIVE_ROOTS))
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn_protocols;
    if std::env::var_os("SSLKEYLOGFILE").is_some() {
        cfg.key_log = Arc::new(rustls::KeyLogFile::new());
    }
    Ok(cfg)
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

/// Dials `target_addr` (`host:port`) directly or through `proxy_url` (`http://`, `https://`, `socks5://`).
pub async fn dial_upstream(
    proxy_url: Option<&url::Url>,
    target_addr: &str,
    ssl_insecure: bool,
) -> Result<BoxUpstreamIo, ProxyError> {
    let Some(proxy) = proxy_url else {
        let tcp = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(target_addr))
            .await
            .map_err(|_| ProxyError::UpstreamDial(format!("dial tcp {target_addr}: timed out")))?
            .map_err(|e| ProxyError::UpstreamDial(format!("dial tcp {target_addr}: {e}")))?;
        return Ok(Box::new(tcp));
    };

    match proxy.scheme() {
        "socks5" => dial_socks5_upstream(proxy, target_addr).await,
        "http" | "https" => dial_http_connect_upstream(proxy, target_addr, ssl_insecure).await,
        other => Err(ProxyError::UpstreamDial(format!(
            "unsupported proxy scheme {other:?}"
        ))),
    }
}

/// [`dial_upstream`] after asking `gate` where `target_addr` may go: a refusal fails with
/// [`ProxyError::Blocked`]; a direct dial connects only to the route's addresses (a pinned
/// route's IPs in order, or the system resolver's answer). Through an upstream proxy the gate
/// may still refuse, but the proxy resolves the name itself, so a pinned route is not applied.
pub(crate) async fn dial_gated(
    gate: &dyn kage_scope::ScopeGate,
    proxy_url: Option<&url::Url>,
    target_addr: &str,
    ssl_insecure: bool,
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
    if proxy_url.is_some() {
        return dial_upstream(proxy_url, target_addr, ssl_insecure).await;
    }
    let (host, port) = kage_scope::split_host_port(target_addr).map_err(|e| dial_err(&e))?;
    let port: u16 = port.parse().map_err(|e| dial_err(&e))?;
    let addrs = kage_scope::resolve_route(route, host, port)
        .await
        .map_err(|e| dial_err(&e))?;
    if addrs.is_empty() {
        return Err(dial_err(&"the route allows no address"));
    }
    let tcp = TcpStream::connect(&addrs[..])
        .await
        .map_err(|e| dial_err(&e))?;
    Ok(Box::new(tcp))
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
    tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        dial_socks5_upstream_inner(proxy_url, target_addr),
    )
    .await
    .map_err(|_| ProxyError::UpstreamDial("context deadline exceeded".to_owned()))?
}

async fn dial_socks5_upstream_inner(
    proxy_url: &url::Url,
    target_addr: &str,
) -> Result<BoxUpstreamIo, ProxyError> {
    let proxy_addr = url_addr(proxy_url);
    let mut conn = TcpStream::connect(&proxy_addr)
        .await
        .map_err(|e| ProxyError::UpstreamDial(format!("socks5 dial {proxy_addr}: {e}")))?;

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

    let (host, port_opt) = split_host_port(target_addr);
    let port: u16 = port_opt
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| ProxyError::UpstreamDial(format!("invalid target port in {target_addr}")))?;

    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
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
        .map_err(|e| ProxyError::UpstreamDial(format!("socks5 connect write: {e}")))?;

    let mut hdr = [0u8; 4];
    conn.read_exact(&mut hdr)
        .await
        .map_err(|e| ProxyError::UpstreamDial(format!("socks5 connect reply read: {e}")))?;
    if hdr[0] != 0x05 {
        return Err(ProxyError::UpstreamDial(format!(
            "socks5 unexpected reply version {}",
            hdr[0]
        )));
    }
    if hdr[1] != 0x00 {
        return Err(ProxyError::UpstreamDial(format!(
            "socks5 connect failed with reply code {:#x}",
            hdr[1]
        )));
    }

    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            conn.read_exact(&mut skip)
                .await
                .map_err(|e| ProxyError::UpstreamDial(format!("socks5 reply addr read: {e}")))?;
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
        }
        0x04 => {
            let mut skip = [0u8; 18];
            conn.read_exact(&mut skip)
                .await
                .map_err(|e| ProxyError::UpstreamDial(format!("socks5 reply ipv6 read: {e}")))?;
        }
        atyp => {
            return Err(ProxyError::UpstreamDial(format!(
                "socks5 reply unknown address type {atyp:#x}"
            )));
        }
    }

    Ok(Box::new(conn))
}

/// HTTP/HTTPS `CONNECT` upstream client.
pub async fn dial_http_connect_upstream(
    proxy_url: &url::Url,
    target_addr: &str,
    ssl_insecure: bool,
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
        let tcp = TcpStream::connect(&proxy_addr)
            .await
            .map_err(|e| ProxyError::UpstreamDial(format!("dial proxy {proxy_addr}: {e}")))?;

        let mut conn: BoxUpstreamIo = if proxy_url.scheme() == "https" {
            let cfg = build_upstream_tls_config(ssl_insecure, Vec::new())?;
            let connector = TlsConnector::from(Arc::new(cfg));
            let host = url_hostname(proxy_url);
            let server_name = server_name_for_upstream(host, host)?;
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| ProxyError::Tls(format!("upstream https proxy handshake: {e}")))?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };

        let mut req = format!(
            "CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\nUser-Agent: Go-http-client/1.1\r\n"
        );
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

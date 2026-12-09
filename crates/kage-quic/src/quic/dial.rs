//! Outgoing QUIC connections: one endpoint (UDP socket) per connection, like Chrome, so
//! zero-length source connection ids stay unambiguous.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ConnectionId, Endpoint, EndpointConfig, TokioRuntime, TransportConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::time::Instant;

/// Inputs of [`dial`].
pub struct DialOptions {
    /// Candidate addresses, tried in order.
    pub addrs: Vec<SocketAddr>,
    /// SNI / certificate name.
    pub server_name: String,
    pub crypto: Arc<dyn quinn::crypto::ClientConfig>,
    pub transport: Arc<TransportConfig>,
    pub endpoint: EndpointConfig,
    /// Length of the client's initial destination connection id (at least 8 is used).
    pub dcid_len: Option<u8>,
    /// QUIC version to offer.
    pub version: u32,
    /// Budget for the whole dial, across all addresses.
    pub timeout: Duration,
}

impl DialOptions {
    /// Defaults for a plain (non-fingerprinted) QUIC v1 dial.
    pub fn new(
        addrs: Vec<SocketAddr>,
        server_name: impl Into<String>,
        crypto: Arc<dyn quinn::crypto::ClientConfig>,
        timeout: Duration,
    ) -> Self {
        Self {
            addrs,
            server_name: server_name.into(),
            crypto,
            transport: Arc::new(TransportConfig::default()),
            endpoint: EndpointConfig::default(),
            dcid_len: None,
            version: 1,
            timeout,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DialError {
    #[error("no address to dial")]
    NoAddrs,
    #[error("bind udp socket: {0}")]
    Bind(#[source] std::io::Error),
    #[error("quic connect: {0}")]
    Connect(#[from] quinn::ConnectError),
    #[error("quic handshake: {0}")]
    Connection(#[from] quinn::ConnectionError),
    #[error("quic dial timed out")]
    Timeout,
}

/// Dials the first reachable address within `opts.timeout`, splitting the budget evenly
/// across the addresses still to try.
pub async fn dial(opts: DialOptions) -> Result<quinn::Connection, DialError> {
    if opts.addrs.is_empty() {
        return Err(DialError::NoAddrs);
    }
    let deadline = Instant::now() + opts.timeout;
    let mut client = quinn::ClientConfig::new(opts.crypto.clone());
    client.transport_config(opts.transport.clone());
    client.version(opts.version);
    if let Some(len) = opts.dcid_len {
        let len = usize::from(len.clamp(8, 20));
        client.initial_dst_cid_provider(Arc::new(move || {
            let mut b = vec![0u8; len];
            getrandom::fill(&mut b).expect("OS random source");
            ConnectionId::new(&b)
        }));
    }
    let mut last = DialError::Timeout;
    let n = opts.addrs.len();
    for (i, addr) in opts.addrs.iter().enumerate() {
        // Unanswered UDP never fails fast: give each remaining address an equal share.
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            last = DialError::Timeout;
            break;
        }
        let attempt_deadline = Instant::now() + left / u32::try_from(n - i).unwrap_or(u32::MAX);
        let bind: SocketAddr = if addr.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let sock = match std::net::UdpSocket::bind(bind) {
            Ok(s) => s,
            Err(e) => {
                // Skip unavailable address family (e.g. IPv6 on an IPv4-only host).
                last = DialError::Bind(e);
                continue;
            }
        };
        let ep = match Endpoint::new(opts.endpoint.clone(), None, sock, Arc::new(TokioRuntime)) {
            Ok(ep) => ep,
            Err(e) => {
                last = DialError::Bind(e);
                continue;
            }
        };
        let connecting = match ep.connect_with(client.clone(), *addr, &opts.server_name) {
            Ok(c) => c,
            Err(e) => {
                last = e.into();
                continue;
            }
        };
        match tokio::time::timeout_at(attempt_deadline, connecting).await {
            Ok(Ok(conn)) => return Ok(conn),
            Ok(Err(e)) => last = e.into(),
            Err(_) => last = DialError::Timeout,
        }
    }
    Err(last)
}

/// A rustls-backed QUIC client crypto config: TLS 1.3, native roots (or no verification when
/// `insecure`), and the given ALPN list.
pub fn rustls_client_crypto(
    insecure: bool,
    alpn: Vec<Vec<u8>>,
) -> Arc<dyn quinn::crypto::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("aws-lc-rs supports TLS 1.3");
    let mut cfg = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth()
    } else {
        static NATIVE_ROOTS: std::sync::LazyLock<Arc<rustls::RootCertStore>> =
            std::sync::LazyLock::new(|| {
                let mut roots = rustls::RootCertStore::empty();
                for cert in rustls_native_certs::load_native_certs().certs {
                    let _ = roots.add(cert);
                }
                Arc::new(roots)
            });
        builder
            .with_root_certificates(Arc::clone(&NATIVE_ROOTS))
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn;
    if std::env::var_os("SSLKEYLOGFILE").is_some() {
        cfg.key_log = Arc::new(rustls::KeyLogFile::new());
    }
    Arc::new(QuicClientConfig::try_from(cfg).expect("TLS 1.3 with an initial suite is enabled"))
}

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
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

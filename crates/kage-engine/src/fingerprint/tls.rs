//! BoringSSL upstream client configured from the client's [`HelloSpec`], so the upstream
//! ClientHello carries the client's own cipher/group/sigalg lists, GREASE, extension order,
//! ALPS, certificate compression, ECH GREASE and trust anchors.
//
// Knob order and the Chrome fallback values follow wreq `src/tls/conn.rs` and wreq-util
// `src/emulate/profile/chrome/tls.rs` (Apache-2.0, https://github.com/0x676e67/wreq,
// https://github.com/0x676e67/wreq-util).

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};

use btls::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, ClientSession, ExtensionType, KeyShare,
    NameType, SslCipher, SslConnector, SslMethod, SslOptions, SslSignatureAlgorithm, SslVerifyMode,
    SslVersion, Tls13Cipher,
};
use btls::x509::X509;
use btls::x509::store::{X509Store, X509StoreBuilder};
use tokio_btls::SslStream;
use tracing::debug;

use super::hello::{
    EXT_ALPS, EXT_ALPS_OLD, EXT_ECH, EXT_PRE_SHARED_KEY, EXT_PSK_KEY_EXCHANGE_MODES,
    EXT_RENEGOTIATION_INFO, EXT_SCT, EXT_SERVER_NAME, EXT_SESSION_TICKET, EXT_STATUS_REQUEST,
    HelloSpec, is_grease,
};
use crate::error::ProxyError;
use crate::upstream::{BoxUpstreamIo, UpstreamTlsPolicy};

/// Chrome 133+ TLS 1.2 cipher suites (after the three TLS 1.3 suites), used when none of the
/// client's TLS 1.2 suites is supported by BoringSSL.
const CHROME_TLS12_CIPHERS: &[u16] = &[
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];
const CHROME_TLS13_CIPHERS: &[u16] = &[0x1301, 0x1302, 0x1303];
/// X25519MLKEM768, X25519, P-256, P-384.
const CHROME_GROUPS: &[u16] = &[0x11ec, 0x001d, 0x0017, 0x0018];
const CHROME_SIGALGS: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];

/// Signature algorithms BoringSSL can verify (`SslSignatureAlgorithm` constants).
const SUPPORTED_SIGALGS: &[u16] = &[
    0x0201, 0x0203, 0x0401, 0x0403, 0x0501, 0x0503, 0x0601, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807,
    0x0904, 0x0905, 0x0906,
];

/// Extension types BoringSSL emits and accepts in `SSL_CTX_set_extension_order`.
const ORDERABLE_EXTENSIONS: &[u16] = &[
    0x0000, 0x0005, 0x000a, 0x000b, 0x000d, 0x0010, 0x0012, 0x0015, 0x0017, 0x001b, 0x001c, 0x0022,
    0x0023, 0x0029, 0x002a, 0x002b, 0x002d, 0x0033, 0x0039, 0x4469, 0x44cd, 0xca34, 0xfe0d, 0xff01,
];

/// Cached connectors (one per distinct context-level profile).
const CONNECTOR_CACHE_SIZE: usize = 64;
/// Resumable sessions kept per connector.
const SESSION_CACHE_SIZE: usize = 256;

fn group_name(id: u16) -> Option<&'static str> {
    Some(match id {
        0x0017 => "P-256",
        0x0018 => "P-384",
        0x0019 => "P-521",
        0x001d => "X25519",
        0x11eb => "SecP256r1MLKEM768",
        0x11ec => "X25519MLKEM768",
        0x11ed => "SecP384r1MLKEM1024",
        0x6399 => "X25519Kyber768Draft00",
        0xfe32 => "P256Kyber768Draft00",
        0x0202 => "MLKEM1024",
        0x0100 => "ffdhe2048",
        0x0101 => "ffdhe3072",
        _ => return None,
    })
}

fn key_share(id: u16) -> Option<KeyShare> {
    Some(match id {
        0x0017 => KeyShare::P256,
        0x0018 => KeyShare::P384,
        0x0019 => KeyShare::P521,
        0x001d => KeyShare::X25519,
        0x11eb => KeyShare::P256_MLKEM768,
        0x11ec => KeyShare::X25519_MLKEM768,
        0x11ed => KeyShare::P384_MLKEM1024,
        0x6399 => KeyShare::X25519_KYBER768_DRAFT00,
        0xfe32 => KeyShare::P256_KYBER768_DRAFT00,
        0x0202 => KeyShare::MLKEM1024,
        0x0100 => KeyShare::FFDHE2048,
        0x0101 => KeyShare::FFDHE3072,
        _ => return None,
    })
}

fn tls13_cipher(id: u16) -> Option<Tls13Cipher> {
    Some(match id {
        0x1301 => Tls13Cipher::AES_128_GCM_SHA256,
        0x1302 => Tls13Cipher::AES_256_GCM_SHA384,
        0x1303 => Tls13Cipher::CHACHA20_POLY1305_SHA256,
        _ => return None,
    })
}

/// Extra trust anchors of a profile, compared by identity (one policy, one list).
#[derive(Debug, Clone, Default)]
pub(crate) struct ExtraRoots(Option<Arc<[rustls::pki_types::CertificateDer<'static>]>>);

impl PartialEq for ExtraRoots {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for ExtraRoots {}

/// Context-level (`SSL_CTX`) settings derived from a hello; equal profiles share a connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CtxProfile {
    min_version: u16,
    max_version: u16,
    tls12_ciphers: String,
    tls13_ciphers: Vec<u16>,
    curves: String,
    sigalgs: Vec<u16>,
    grease: bool,
    grease_sigalgs: bool,
    permute_extensions: bool,
    extension_order: Vec<u16>,
    ocsp_stapling: bool,
    signed_cert_timestamps: bool,
    session_ticket: bool,
    psk_dhe_ke: bool,
    renegotiation_info: bool,
    cert_compression: Vec<u16>,
    record_size_limit: Option<u16>,
    delegated_credentials: String,
    trust_anchors: Option<Vec<u8>>,
    resumption: bool,
    verify: bool,
    /// CAs trusted beyond the system roots (with `verify`).
    extra_roots: ExtraRoots,
    /// A QUIC context: TLS 1.3 only, handshake driven through [`super::quic::QuicCallbacks`].
    quic: bool,
}

impl CtxProfile {
    pub(crate) fn from_spec(spec: &HelloSpec, policy: &UpstreamTlsPolicy) -> Self {
        let max_version = spec.max_version().clamp(0x0301, 0x0304);
        let mut min_version = spec.min_version().clamp(0x0301, max_version);

        let tls13_ciphers: Vec<u16> = spec
            .cipher_suites
            .iter()
            .copied()
            .filter(|&c| tls13_cipher(c).is_some())
            .collect();
        let mut tls12: Vec<&'static str> = tls12_cipher_names(&spec.cipher_suites);
        if tls12.is_empty() {
            if max_version >= 0x0304 && !tls13_ciphers.is_empty() {
                // A TLS 1.3-only client: offer no TLS 1.2 suites either.
                min_version = 0x0304;
            } else {
                tls12 = tls12_cipher_names(CHROME_TLS12_CIPHERS);
            }
        }
        let tls13_ciphers = if tls13_ciphers.is_empty() && max_version >= 0x0304 {
            CHROME_TLS13_CIPHERS.to_vec()
        } else {
            tls13_ciphers
        };

        let mut curves: Vec<&str> = spec
            .supported_groups
            .iter()
            .filter_map(|&g| group_name(g))
            .collect();
        if curves.is_empty() {
            curves = CHROME_GROUPS
                .iter()
                .filter_map(|&g| group_name(g))
                .collect();
        }

        let mut sigalgs: Vec<u16> = spec
            .signature_algorithms
            .iter()
            .copied()
            .filter(|s| SUPPORTED_SIGALGS.contains(s))
            .collect();
        if sigalgs.is_empty() {
            sigalgs = CHROME_SIGALGS.to_vec();
        }

        let grease = spec.uses_grease();
        // Chromium (GREASE) randomizes the extension order per connection since Chrome 110;
        // other clients send a fixed order that BoringSSL reproduces for the extensions it knows.
        let extension_order = if grease {
            Vec::new()
        } else {
            spec.extensions
                .iter()
                .copied()
                .filter(|e| ORDERABLE_EXTENSIONS.contains(e))
                .collect()
        };

        let delegated_credentials = spec
            .delegated_credentials
            .iter()
            .filter_map(|&s| SslSignatureAlgorithm::from(s).name())
            .collect::<Vec<_>>()
            .join(":");

        Self {
            min_version,
            max_version,
            tls12_ciphers: tls12.join(":"),
            tls13_ciphers,
            curves: curves.join(":"),
            sigalgs,
            grease,
            grease_sigalgs: spec.signature_algorithms.iter().any(|&s| is_grease(s)),
            permute_extensions: grease,
            extension_order,
            ocsp_stapling: spec.has_extension(EXT_STATUS_REQUEST),
            signed_cert_timestamps: spec.has_extension(EXT_SCT),
            session_ticket: spec.has_extension(EXT_SESSION_TICKET),
            psk_dhe_ke: spec.has_extension(EXT_PSK_KEY_EXCHANGE_MODES),
            renegotiation_info: spec.has_extension(EXT_RENEGOTIATION_INFO),
            cert_compression: spec.cert_compression.clone(),
            record_size_limit: spec.record_size_limit,
            delegated_credentials,
            trust_anchors: spec.trust_anchors.clone(),
            resumption: max_version >= 0x0304 && spec.psk_modes.contains(&1),
            verify: policy.verifies(),
            extra_roots: ExtraRoots(policy.extra_roots().cloned()),
            quic: false,
        }
    }

    /// The profile of a QUIC hello: TLS 1.3 only, no session resumption.
    pub(crate) fn from_quic_spec(spec: &HelloSpec, policy: &UpstreamTlsPolicy) -> Self {
        let mut p = Self::from_spec(spec, policy);
        p.quic = true;
        p.min_version = 0x0304;
        p.max_version = 0x0304;
        p.tls12_ciphers = String::new();
        p.resumption = false;
        p
    }

    fn build(&self) -> Result<CachedConnector, btls::error::ErrorStack> {
        let sessions: Arc<Mutex<Vec<(String, ClientSession)>>> = Arc::default();
        let mut b = SslConnector::bare_builder(SslMethod::tls())?;
        if self.quic {
            b.set_quic_method(super::quic::QuicCallbacks)?;
        }
        if self.verify {
            match &self.extra_roots.0 {
                Some(extra) => b.set_cert_store(cert_store_with(extra)),
                None => b.set_cert_store_ref(native_cert_store()),
            }
            b.set_verify(SslVerifyMode::PEER);
        } else {
            b.set_verify(SslVerifyMode::NONE);
        }
        for &alg in &self.cert_compression {
            match alg {
                1 => b.add_certificate_compression_algorithm(ZlibDecompressor)?,
                2 => b.add_certificate_compression_algorithm(BrotliDecompressor)?,
                3 => b.add_certificate_compression_algorithm(ZstdDecompressor)?,
                _ => {}
            }
        }
        if let Some(ids) = &self.trust_anchors {
            b.set_requested_trust_anchors(ids)?;
        }
        b.set_min_proto_version(SslVersion::try_from(self.min_version).ok())?;
        b.set_max_proto_version(SslVersion::try_from(self.max_version).ok())?;
        if self.ocsp_stapling {
            b.enable_ocsp_stapling();
        }
        if self.signed_cert_timestamps {
            b.enable_signed_cert_timestamps();
        }
        if !self.session_ticket {
            b.set_options(SslOptions::NO_TICKET);
        }
        if !self.psk_dhe_ke && self.max_version >= 0x0304 {
            b.set_options(SslOptions::NO_PSK_DHE_KE);
        }
        if !self.renegotiation_info {
            b.set_options(SslOptions::NO_RENEGOTIATION);
        }
        b.set_grease_enabled(self.grease);
        b.set_grease_sigalgs_enabled(self.grease_sigalgs);
        b.set_permute_extensions(self.permute_extensions);
        b.set_curves_list(&self.curves)?;
        let sigalgs: Vec<SslSignatureAlgorithm> = self
            .sigalgs
            .iter()
            .map(|&s| SslSignatureAlgorithm::from(s))
            .collect();
        b.set_verify_algorithm_prefs(&sigalgs)?;
        if !self.tls12_ciphers.is_empty() {
            b.set_cipher_list(&self.tls12_ciphers)?;
        }
        let tls13: Vec<Tls13Cipher> = self
            .tls13_ciphers
            .iter()
            .filter_map(|&c| tls13_cipher(c))
            .collect();
        b.set_tls13_ciphers(&tls13)?;
        if !self.delegated_credentials.is_empty() {
            b.set_delegated_credentials(&self.delegated_credentials)?;
        }
        if let Some(limit) = self.record_size_limit {
            b.set_record_size_limit(limit);
        }
        if !self.extension_order.is_empty() {
            let order: Vec<ExtensionType> = self
                .extension_order
                .iter()
                .map(|&e| ExtensionType::from(e))
                .collect();
            b.set_extension_permutation(&order)?;
        }
        if let Some(log) = keylog_file() {
            b.set_keylog_callback(move |_, line| {
                let mut file = log.lock().expect("keylog writes do not panic");
                let _ = writeln!(file, "{line}");
            });
        }
        if self.resumption {
            let store = Arc::clone(&sessions);
            b.set_client_session_callback(move |ssl, session| {
                let Some(host) = ssl.servername(NameType::HOST_NAME).map(str::to_owned) else {
                    return;
                };
                let mut sessions = store.lock().expect("session cache ops do not panic");
                sessions.retain(|(h, _)| *h != host);
                if sessions.len() >= SESSION_CACHE_SIZE {
                    sessions.remove(0);
                }
                sessions.push((host, session));
            });
        }
        Ok(CachedConnector {
            profile: self.clone(),
            connector: b.build(),
            sessions,
        })
    }
}

fn tls12_cipher_names(suites: &[u16]) -> Vec<&'static str> {
    suites
        .iter()
        .filter(|&&c| !is_grease(c) && tls13_cipher(c).is_none())
        .filter_map(|&c| SslCipher::from_value(c)?.standard_name())
        .collect()
}

pub(crate) struct CachedConnector {
    profile: CtxProfile,
    pub(crate) connector: SslConnector,
    /// Single-use TLS 1.3 sessions by SNI, oldest first.
    sessions: Arc<Mutex<Vec<(String, ClientSession)>>>,
}

impl CachedConnector {
    fn take_session(&self, host: &str) -> Option<ClientSession> {
        let mut sessions = self
            .sessions
            .lock()
            .expect("session cache ops do not panic");
        let idx = sessions.iter().position(|(h, _)| h == host)?;
        Some(sessions.remove(idx).1)
    }
}

/// Returns the connector for `profile`, building and caching it on a miss (LRU).
pub(crate) fn connector_for(profile: CtxProfile) -> Result<Arc<CachedConnector>, ProxyError> {
    static CACHE: LazyLock<Mutex<Vec<Arc<CachedConnector>>>> = LazyLock::new(Mutex::default);
    {
        let mut cache = CACHE.lock().expect("connector cache ops do not panic");
        if let Some(idx) = cache.iter().position(|c| c.profile == profile) {
            let hit = cache.remove(idx);
            cache.push(Arc::clone(&hit));
            return Ok(hit);
        }
    }
    let built = Arc::new(
        profile
            .build()
            .map_err(|e| ProxyError::Tls(format!("configure upstream BoringSSL: {e}")))?,
    );
    let mut cache = CACHE.lock().expect("connector cache ops do not panic");
    if cache.len() >= CONNECTOR_CACHE_SIZE {
        cache.remove(0);
    }
    cache.push(Arc::clone(&built));
    Ok(built)
}

/// Performs the upstream TLS handshake on `io` with the fingerprint of `spec`.
///
/// `host` is the SNI / verification name (IP literals send no SNI), `alpn` the protocols to
/// offer (ALPS is only offered for protocols in `alpn`).
pub(crate) async fn connect(
    io: BoxUpstreamIo,
    spec: &HelloSpec,
    host: &str,
    alpn: &[Vec<u8>],
    policy: &UpstreamTlsPolicy,
) -> Result<SslStream<BoxUpstreamIo>, ProxyError> {
    let entry = connector_for(CtxProfile::from_spec(spec, policy))?;
    let ssl = configure_ssl(&entry, spec, host, alpn, policy.verifies())?;
    let mut stream =
        SslStream::new(ssl, io).map_err(|e| ProxyError::Tls(format!("upstream tls: {e}")))?;
    Pin::new(&mut stream)
        .connect()
        .await
        .map_err(|e| ProxyError::Tls(format!("upstream tls handshake: {e}")))?;
    Ok(stream)
}

/// The per-connection settings of a mirrored hello (SNI, ALPN, ALPS, ECH GREASE, key shares,
/// resumption) on a fresh `Ssl` from `entry`.
pub(crate) fn configure_ssl(
    entry: &CachedConnector,
    spec: &HelloSpec,
    host: &str,
    alpn: &[Vec<u8>],
    verify: bool,
) -> Result<btls::ssl::Ssl, ProxyError> {
    let tls_err = |e: &dyn std::fmt::Display| ProxyError::Tls(format!("upstream tls: {e}"));
    let host = host.trim_start_matches('[').trim_end_matches(']');

    let mut cfg = entry.connector.configure().map_err(|e| tls_err(&e))?;
    cfg.set_use_server_name_indication(spec.has_extension(EXT_SERVER_NAME));
    cfg.set_verify_hostname(verify);
    if !alpn.is_empty() {
        let mut wire = Vec::with_capacity(alpn.iter().map(|p| p.len() + 1).sum());
        for proto in alpn {
            if let Ok(len) = u8::try_from(proto.len()) {
                wire.push(len);
                wire.extend_from_slice(proto);
            }
        }
        cfg.set_alpn_protos(&wire).map_err(|e| tls_err(&e))?;
    }
    let mut alps_set = false;
    for proto in spec.alps.iter().filter(|p| alpn.contains(p)) {
        cfg.add_application_settings(proto, None)
            .map_err(|e| tls_err(&e))?;
        alps_set = true;
    }
    if alps_set {
        cfg.set_alps_use_new_codepoint(
            spec.has_extension(EXT_ALPS) || !spec.has_extension(EXT_ALPS_OLD),
        );
    }
    if spec.has_extension(EXT_ECH) {
        cfg.set_enable_ech_grease(true);
    }
    let shares: Option<Vec<KeyShare>> = spec
        .key_share_groups
        .iter()
        .filter(|&&g| !is_grease(g))
        .map(|&g| key_share(g))
        .collect();
    if let Some(shares) = shares.filter(|s| !s.is_empty())
        && let Err(err) = cfg.set_client_key_shares(&shares)
    {
        debug!("upstream key shares {shares:?} rejected, using BoringSSL default: {err}");
    }
    if spec.has_extension(EXT_PRE_SHARED_KEY)
        && let Some(session) = entry.take_session(host)
    {
        cfg.set_client_session(session);
    }

    cfg.into_ssl(host).map_err(|e| tls_err(&e))
}

/// The system roots, parsed once.
static NATIVE_X509: LazyLock<Vec<X509>> = LazyLock::new(|| {
    rustls_native_certs::load_native_certs()
        .certs
        .iter()
        .filter_map(|c| X509::from_der(c).ok())
        .collect()
});

/// Native root store for verifying upstream certificates (only when verifying).
fn native_cert_store() -> &'static X509Store {
    static STORE: LazyLock<X509Store> = LazyLock::new(|| cert_store_with(&[]));
    &STORE
}

/// The system roots plus `extra` (certificates BoringSSL cannot parse are skipped).
fn cert_store_with(extra: &[rustls::pki_types::CertificateDer<'static>]) -> X509Store {
    let mut builder = X509StoreBuilder::new().expect("allocating an X509_STORE");
    for x509 in NATIVE_X509.iter() {
        let _ = builder.add_cert(x509.clone());
    }
    for cert in extra {
        if let Ok(x509) = X509::from_der(cert) {
            let _ = builder.add_cert(x509);
        }
    }
    builder.build()
}

/// `SSLKEYLOGFILE` sink shared by all connectors.
fn keylog_file() -> Option<Arc<Mutex<File>>> {
    static FILE: LazyLock<Option<Arc<Mutex<File>>>> = LazyLock::new(|| {
        let path = std::env::var_os("SSLKEYLOGFILE")?;
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok()
            .map(|f| Arc::new(Mutex::new(f)))
    });
    FILE.clone()
}

/// RFC 8879 brotli certificate decompression (Chrome's only algorithm).
struct BrotliDecompressor;

impl CertificateCompressor for BrotliDecompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        brotli_decompressor::BrotliDecompress(&mut &input[..], output)
    }
}

/// RFC 8879 zlib certificate decompression (Firefox offers it first).
struct ZlibDecompressor;

impl CertificateCompressor for ZlibDecompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZLIB;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        let mut decoder = flate2::write::ZlibDecoder::new(output);
        decoder.write_all(input)?;
        decoder.finish().map(|_| ())
    }
}

/// RFC 8879 zstd certificate decompression (Firefox offers it last).
struct ZstdDecompressor;

impl CertificateCompressor for ZstdDecompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZSTD;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        zstd::stream::copy_decode(input, output)
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use serde_json::Value;
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::fingerprint::hello::{EXT_PADDING, read_client_hello};

    const CHROME_158: &[u8] = include_bytes!("../../tests/fixtures/hello/chrome158-macos.bin");
    const FIREFOX_161: &[u8] = include_bytes!("../../tests/fixtures/hello/firefox161-macos.bin");
    const EDGE_158_WINDOWS: &[u8] =
        include_bytes!("../../tests/fixtures/hello/edge158-windows.bin");
    const CURL_8_7_1: &[u8] =
        include_bytes!("../../tests/fixtures/hello/curl8.7.1-macos-libressl.bin");
    const PRESETS: &str = include_str!("../../tests/fixtures/chrome/presets.json");

    /// Runs the mirrored BoringSSL client against a listener that records its ClientHello.
    async fn mirrored(spec: &HelloSpec) -> HelloSpec {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let capture = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            read_client_hello(&mut sock).await.expect("read hello")
        });
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let host = spec
            .server_name
            .clone()
            .unwrap_or_else(|| "127.0.0.1".into());
        let alpn = spec.alpn.clone();
        let spec_owned = spec.clone();
        let client = tokio::spawn(async move {
            let _ = connect(
                Box::new(tcp),
                &spec_owned,
                &host,
                &alpn,
                &UpstreamTlsPolicy::insecure(),
            )
            .await;
        });
        let raw = capture.await.expect("capture task");
        client.abort();
        HelloSpec::parse_records(&raw).expect("mirrored hello parses")
    }

    /// The mirrored client verifies against the policy's extra CAs, not only the system roots.
    #[tokio::test]
    async fn mirrored_connect_trusts_the_policys_extra_cas() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
        let cert = CertificateDer::from(ck.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("server cert");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(sock).await;
                });
            }
        });
        let spec = HelloSpec::parse_records(CHROME_158).expect("fixture");
        let dial = |policy: UpstreamTlsPolicy| {
            let spec = spec.clone();
            async move {
                let tcp = TcpStream::connect(addr).await.expect("connect");
                connect(Box::new(tcp), &spec, "localhost", &[], &policy)
                    .await
                    .map(|_| ())
            }
        };
        dial(UpstreamTlsPolicy::new(true, vec![cert], Vec::new()))
            .await
            .expect("the extra CA verifies the upstream");
        assert!(
            dial(UpstreamTlsPolicy::new(true, Vec::new(), Vec::new()))
                .await
                .is_err(),
            "system roots alone reject a private CA"
        );
    }

    fn non_grease(v: &[u16]) -> Vec<u16> {
        v.iter().copied().filter(|&x| !is_grease(x)).collect()
    }

    fn sorted(mut v: Vec<u16>) -> Vec<u16> {
        v.sort_unstable();
        v
    }

    #[tokio::test]
    async fn chromium_captures_are_reproduced() {
        for (raw, ja4) in [
            (CHROME_158, "t13d1517h2_8daaf6152771_cb7bf5808d99"),
            (EDGE_158_WINDOWS, "t13d1516h2_8daaf6152771_806a8c22fdea"),
        ] {
            assert_reproduced(raw, ja4).await;
        }
    }

    #[tokio::test]
    async fn nist_mlkem_groups_and_key_shares_are_mirrored() {
        let mut client = HelloSpec::parse_records(CHROME_158).expect("fixture");
        client.supported_groups = vec![0x11eb, 0x11ed, 0x001d, 0x0017];
        client.key_share_groups = vec![0x11eb, 0x11ed];
        let up = mirrored(&client).await;
        assert_eq!(non_grease(&up.supported_groups), client.supported_groups);
        assert_eq!(non_grease(&up.key_share_groups), client.key_share_groups);
    }

    async fn assert_reproduced(raw: &[u8], ja4: &str) {
        let client = HelloSpec::parse_records(raw).expect("fixture");
        let up = mirrored(&client).await;
        assert_eq!(up.ja4(), ja4);
        assert_eq!(up.ja4(), client.ja4());
        assert_eq!(up.cipher_suites.len(), client.cipher_suites.len());
        assert_eq!(
            non_grease(&up.cipher_suites),
            non_grease(&client.cipher_suites)
        );
        assert_eq!(up.supported_groups.len(), client.supported_groups.len());
        assert_eq!(
            non_grease(&up.supported_groups),
            non_grease(&client.supported_groups)
        );
        assert_eq!(
            non_grease(&up.key_share_groups),
            non_grease(&client.key_share_groups)
        );
        assert_eq!(
            up.signature_algorithms.len(),
            client.signature_algorithms.len()
        );
        assert_eq!(up.alpn, client.alpn);
        assert_eq!(up.alps, client.alps);
        assert_eq!(up.cert_compression, client.cert_compression);
        assert_eq!(up.trust_anchors, client.trust_anchors);
        assert_eq!(up.psk_modes, client.psk_modes);
        assert_eq!(up.extensions.len(), client.extensions.len());
        assert!(
            up.extensions.iter().any(|&e| is_grease(e)),
            "GREASE extensions present"
        );
    }

    /// Non-Chromium clients: the mirror keeps cipher order, groups, sigalgs BoringSSL supports and
    /// the extension order of the extensions BoringSSL sends.
    #[tokio::test]
    async fn fixed_order_clients_keep_their_order() {
        for raw in [FIREFOX_161, CURL_8_7_1] {
            let client = HelloSpec::parse_records(raw).expect("fixture");
            let up = mirrored(&client).await;
            let want_ciphers: Vec<u16> = client
                .cipher_suites
                .iter()
                .copied()
                .filter(|&c| tls13_cipher(c).is_some() || SslCipher::from_value(c).is_some())
                .collect();
            assert_eq!(
                up.cipher_suites,
                want_ciphers,
                "ciphers for {}",
                client.ja4()
            );
            assert!(!up.uses_grease());
            let ordered: Vec<u16> = client
                .extensions
                .iter()
                .copied()
                .filter(|e| up.extensions.contains(e))
                .collect();
            let up_known: Vec<u16> = up
                .extensions
                .iter()
                .copied()
                .filter(|e| client.extensions.contains(e))
                .collect();
            assert_eq!(up_known, ordered, "extension order for {}", client.ja4());
        }
    }

    /// BoringSSL pads hellos of 256-511 bytes, and the length varies per connection (ECH GREASE
    /// payload), so a capture may or may not carry `padding`; compare without it.
    fn without_padding(mut spec: HelloSpec) -> HelloSpec {
        spec.extensions.retain(|&e| e != EXT_PADDING);
        spec
    }

    fn spec_from_preset(p: &Value) -> HelloSpec {
        let tls = &p["tls"];
        let u16s = |k: &str| -> Vec<u16> {
            tls[k]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_u64())
                        .map(|v| v as u16)
                        .collect()
                })
                .unwrap_or_default()
        };
        let trust_anchors = tls["trust_anchors_b64"].as_str().map(|b| {
            base64::engine::general_purpose::STANDARD
                .decode(b)
                .expect("fixture trust anchors are base64")
        });
        HelloSpec {
            legacy_version: tls["legacy_version"].as_u64().unwrap_or(0x0303) as u16,
            cipher_suites: u16s("cipher_suites"),
            // PSK needs a prior session; the offline handshake is always fresh.
            extensions: u16s("extensions")
                .into_iter()
                .filter(|&e| e != EXT_PRE_SHARED_KEY)
                .collect(),
            server_name: Some("fixture.example".into()),
            supported_groups: u16s("supported_groups"),
            signature_algorithms: u16s("signature_algorithms"),
            supported_versions: u16s("supported_versions"),
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            alps: vec![b"h2".to_vec()],
            cert_compression: u16s("cert_compression"),
            psk_modes: tls["psk_key_exchange_modes"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_u64())
                        .map(|v| v as u8)
                        .collect()
                })
                .unwrap_or_default(),
            trust_anchors,
            ..HelloSpec::default()
        }
    }

    /// Every undisputed Chromium desktop preset (tlsprint, cross-checked against
    /// curl-impersonate) is reproduced: JA4 of the mirrored hello equals the preset's JA4.
    #[tokio::test]
    async fn chromium_presets_are_reproduced() {
        let presets: Vec<Value> = serde_json::from_str(PRESETS).expect("presets.json");
        let mut checked = 0;
        for p in presets
            .iter()
            .filter(|p| p["disputed"] != Value::Bool(true))
        {
            let spec = without_padding(spec_from_preset(p));
            let up = without_padding(mirrored(&spec).await);
            assert_eq!(
                sorted(non_grease(&up.extensions)),
                sorted(non_grease(&spec.extensions)),
                "{}",
                p["key"]
            );
            assert_eq!(up.ja4(), spec.ja4(), "{}", p["key"]);
            checked += 1;
            let major: u32 = p["version"]
                .as_str()
                .and_then(|v| v.split('.').next()?.parse().ok())
                .unwrap_or(0);
            if p["product"] == "chrome" && (152..=158).contains(&major) {
                assert_eq!(
                    up.ja4(),
                    "t13d1517h2_8daaf6152771_cb7bf5808d99",
                    "{}",
                    p["key"]
                );
            }
            if p["product"] == "chrome" && (133..=151).contains(&major) {
                assert_eq!(
                    up.ja4(),
                    "t13d1516h2_8daaf6152771_d8a2da3f94cd",
                    "{}",
                    p["key"]
                );
            }
        }
        assert!(checked >= 20, "only {checked} presets checked");
    }
}

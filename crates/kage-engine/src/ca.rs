//! Self-signed MITM CA and leaf certificate generator.
//!
//! A CA directory holds [`CA_KEY_FILE`] (private key, then root cert) and [`CA_CERT_FILE`] (the
//! root cert alone, what clients trust):
//! - Reads `kage-ca.pem` (first PEM block = private key regardless of label, PKCS#8 then
//!   PKCS#1 RSA fallback, rejects non-RSA; second PEM block = root CA cert).
//! - Never rewrites cert files when `kage-ca.pem` already exists.
//! - Chmods `kage-ca.pem` to `0600` on every open (Unix).
//! - Generates RSA-2048 CA with `O=Kage, CN=Kage CA`, serial `unix_nanos / 100_000`,
//!   validity `-48h/+3y`, BasicConstraints CA, KeyUsage `CertSign | CRLSign`, all 8 standard EKUs,
//!   and writes `kage-ca.pem` and `kage-ca-cert.pem`.
//! - Issues leaf certificates reusing the CA keypair, `O=Kage, CN=<cn>`, serial
//!   `unix_nanos / 100_000`, validity `-48h/+1y`, EKU `serverAuth + clientAuth`, no KeyUsage,
//!   AKI enabled, IP SAN if `cn` parses as IP else DNS SAN (keeping empty DNS SAN for empty SNI
//!   per ADR-034), behind a 100-entry LRU cache with singleflight deduplication.

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256, RsaKeySize, SanType,
    SerialNumber,
};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer};
use time::{Duration as TimeDuration, OffsetDateTime};

use crate::error::CaError;

/// The CA's private key followed by its root certificate (PEM, mode 0600).
pub const CA_KEY_FILE: &str = "kage-ca.pem";
/// The root certificate alone (PEM): the file clients trust.
pub const CA_CERT_FILE: &str = "kage-ca-cert.pem";
/// `O=` of the root and of every leaf.
const CA_ORG: &str = "Kage";
const LEAF_CACHE_CAPACITY: usize = 100;

struct LruCache {
    entries: Vec<(String, Arc<CertifiedKey>, OffsetDateTime)>,
    capacity: usize,
}

impl LruCache {
    fn new(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            capacity,
        }
    }

    fn get(&mut self, key: &str, now: OffsetDateTime) -> Option<Arc<CertifiedKey>> {
        let pos = self.entries.iter().position(|(k, _, _)| k == key)?;
        let item = self.entries.remove(pos);
        // Regenerate leaf certs within 24 hours of expiry on long-running daemons.
        if now + TimeDuration::hours(24) >= item.2 {
            return None;
        }
        let val = Arc::clone(&item.1);
        self.entries.push(item);
        Some(val)
    }

    fn insert(&mut self, key: String, val: Arc<CertifiedKey>, not_after: OffsetDateTime) {
        if let Some(pos) = self.entries.iter().position(|(k, _, _)| k == &key) {
            self.entries.remove(pos);
        } else if self.entries.len() >= self.capacity {
            self.entries.remove(0);
        }
        self.entries.push((key, val, not_after));
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

struct InflightCall {
    state: Mutex<Option<Result<Arc<CertifiedKey>, Arc<CaError>>>>,
    cvar: Condvar,
}

impl InflightCall {
    fn new() -> Self {
        Self {
            state: Mutex::new(None),
            cvar: Condvar::new(),
        }
    }

    fn finish(&self, res: Result<Arc<CertifiedKey>, Arc<CaError>>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(res);
        self.cvar.notify_all();
    }

    fn wait(&self) -> Result<Arc<CertifiedKey>, Arc<CaError>> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(res) = guard.as_ref() {
                return res.clone();
            }
            guard = self.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Self-signed MITM CA managing root persistence and cached leaf issuance.
pub struct SelfSignCa {
    store_path: Option<PathBuf>,
    root_cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    signing_key: Arc<dyn rustls::sign::SigningKey>,
    cache: Mutex<LruCache>,
    inflight: Mutex<HashMap<String, Arc<InflightCall>>>,
}

impl std::fmt::Debug for SelfSignCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelfSignCa")
            .field("store_path", &self.store_path)
            .finish()
    }
}

impl SelfSignCa {
    /// Creates an in-memory self-signed CA (never persisted to disk).
    pub fn new_memory() -> Result<Self, CaError> {
        let (key_pair, cert_der, issuer, signing_key) = generate_root_ca()?;
        drop(key_pair);
        Ok(Self {
            store_path: None,
            root_cert_der: cert_der,
            issuer,
            signing_key,
            cache: Mutex::new(LruCache::new(LEAF_CACHE_CAPACITY)),
            inflight: Mutex::new(HashMap::new()),
        })
    }

    /// Loads an existing CA from `store_path` or generates and persists a new one.
    pub fn open(store_path: impl AsRef<Path>) -> Result<Self, CaError> {
        let dir = ensure_store_dir(store_path.as_ref())?;
        let ca_file = dir.join(CA_KEY_FILE);

        if ca_file.exists() {
            let meta = fs::metadata(&ca_file)?;
            if !meta.is_file() {
                return Err(CaError::NotRegularFile { path: ca_file });
            }
            enforce_key_mode_0600(&ca_file)?;
            let raw = fs::read(&ca_file)?;
            let (root_cert_der, issuer, signing_key) = load_ca_pem(&raw)?;
            return Ok(Self {
                store_path: Some(dir),
                root_cert_der,
                issuer,
                signing_key,
                cache: Mutex::new(LruCache::new(LEAF_CACHE_CAPACITY)),
                inflight: Mutex::new(HashMap::new()),
            });
        }

        let (key_pem, cert_der, issuer, signing_key) = generate_root_ca()?;
        let cert_pem = encode_cert_pem(&cert_der);

        let mut combined = String::with_capacity(key_pem.len() + cert_pem.len());
        combined.push_str(&key_pem);
        combined.push_str(&cert_pem);
        write_key_file_0600(&ca_file, combined.as_bytes())?;
        enforce_key_mode_0600(&ca_file)?;

        fs::write(dir.join(CA_CERT_FILE), cert_pem.as_bytes())?;

        Ok(Self {
            store_path: Some(dir),
            root_cert_der: cert_der,
            issuer,
            signing_key,
            cache: Mutex::new(LruCache::new(LEAF_CACHE_CAPACITY)),
            inflight: Mutex::new(HashMap::new()),
        })
    }

    /// Directory where the CA files live, if disk-backed.
    pub fn store_path(&self) -> Option<&Path> {
        self.store_path.as_deref()
    }

    /// Path to [`CA_CERT_FILE`] if disk-backed.
    pub fn ca_cert_path(&self) -> Option<PathBuf> {
        self.store_path.as_ref().map(|d| d.join(CA_CERT_FILE))
    }

    /// Root CA certificate DER bytes.
    pub fn root_cert_der(&self) -> &CertificateDer<'static> {
        &self.root_cert_der
    }

    /// Root CA certificate PEM text.
    pub fn root_cert_pem(&self) -> String {
        encode_cert_pem(&self.root_cert_der)
    }

    /// Returns a cached (100-entry LRU + singleflight) leaf `CertifiedKey` for `common_name`.
    pub fn get_cert(&self, common_name: &str) -> Result<Arc<CertifiedKey>, CaError> {
        let now = OffsetDateTime::now_utc();
        {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = cache.get(common_name, now) {
                return Ok(hit);
            }
        }

        // Lock ordering is always `inflight` -> `cache` to close the cache/inflight TOCTOU
        // without risking deadlock.
        let (call, is_leader) = {
            let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            {
                let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(hit) = cache.get(common_name, now) {
                    return Ok(hit);
                }
            }
            if let Some(existing) = inflight.get(common_name) {
                (Arc::clone(existing), false)
            } else {
                let slot = Arc::new(InflightCall::new());
                inflight.insert(common_name.to_owned(), Arc::clone(&slot));
                (slot, true)
            }
        };

        if !is_leader {
            return call.wait().map_err(CaError::Shared);
        }

        // RAII guard ensures `inflight` is cleaned up and waiters are woken with an error
        // even if `dummy_cert` panics or exits early (P2-2).
        struct InflightGuard<'a> {
            inflight: &'a Mutex<HashMap<String, Arc<InflightCall>>>,
            key: String,
            call: Arc<InflightCall>,
            completed: bool,
        }
        impl Drop for InflightGuard<'_> {
            fn drop(&mut self) {
                if !self.completed {
                    let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                    map.remove(&self.key);
                    drop(map);
                    self.call.finish(Err(Arc::new(CaError::GenerationAborted)));
                }
            }
        }
        let mut inflight_guard = InflightGuard {
            inflight: &self.inflight,
            key: common_name.to_owned(),
            call: Arc::clone(&call),
            completed: false,
        };

        let result = self.dummy_cert_with_expiry(common_name);
        {
            let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            if let Ok((cert, not_after)) = &result {
                let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.insert(common_name.to_owned(), Arc::clone(cert), *not_after);
            }
            inflight.remove(common_name);
        }
        inflight_guard.completed = true;

        match result {
            Ok((cert, _)) => {
                call.finish(Ok(Arc::clone(&cert)));
                Ok(cert)
            }
            Err(err) => {
                let err = Arc::new(err);
                call.finish(Err(Arc::clone(&err)));
                Err(CaError::Shared(err))
            }
        }
    }

    /// Generates an uncached leaf `CertifiedKey` for `common_name`, reusing the CA keypair.
    pub fn dummy_cert(&self, common_name: &str) -> Result<Arc<CertifiedKey>, CaError> {
        self.dummy_cert_with_expiry(common_name).map(|(c, _)| c)
    }

    fn dummy_cert_with_expiry(
        &self,
        common_name: &str,
    ) -> Result<(Arc<CertifiedKey>, OffsetDateTime), CaError> {
        let now = OffsetDateTime::now_utc();
        let not_after = now + TimeDuration::days(365);
        let mut params = CertificateParams::default();
        params.serial_number = Some(serial_from_now());

        let mut dn = DistinguishedName::new();
        // RDN order: O before CN.
        dn.push(DnType::OrganizationName, CA_ORG);
        dn.push(DnType::CommonName, common_name);
        params.distinguished_name = dn;

        params.not_before = now - TimeDuration::hours(48);
        params.not_after = not_after;
        params.is_ca = IsCa::NoCa;
        params.key_usages = Vec::new();
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.use_authority_key_identifier_extension = true;

        let ip_candidate = common_name.trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else if let Ok(ia5) = Ia5String::try_from(common_name) {
            params.subject_alt_names = vec![SanType::DnsName(ia5)];
        }

        let leaf = params.signed_by(self.issuer.key(), &self.issuer)?;
        // The root rides along so clients that pin it by SPKI (Chromium's
        // `--ignore-certificate-errors-spki-list`) see it in the presented chain.
        let ck = CertifiedKey::new(
            vec![leaf.der().clone(), self.root_cert_der.clone()],
            Arc::clone(&self.signing_key),
        );
        Ok((Arc::new(ck), not_after))
    }

    /// Number of leaf certificates currently held in the LRU cache.
    pub fn cache_len(&self) -> usize {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

fn ensure_store_dir(path: &Path) -> Result<PathBuf, CaError> {
    let dir = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    match fs::metadata(&dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(CaError::NotDirectory { path: dir });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(&dir)?;
        }
        Err(e) => return Err(CaError::Io(e)),
    }
    Ok(dir)
}

#[cfg(unix)]
fn write_key_file_0600(path: &Path, bytes: &[u8]) -> Result<(), CaError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_key_file_0600(path: &Path, bytes: &[u8]) -> Result<(), CaError> {
    fs::write(path, bytes)?;
    Ok(())
}

#[cfg(unix)]
fn enforce_key_mode_0600(path: &Path) -> Result<(), CaError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::metadata(path)?;
    if (meta.permissions().mode() & 0o777) != 0o600 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn enforce_key_mode_0600(_path: &Path) -> Result<(), CaError> {
    Ok(())
}

fn serial_from_now() -> SerialNumber {
    // RFC 5280 §4.1.2.2: unique positive integer <= 20 octets. Use 16 CSPRNG bytes so concurrent
    // leaf signings across domains never collide (avoiding SEC_ERROR_REUSED_ISSUER_AND_SERIAL).
    let mut buf = [0u8; 16];
    if aws_lc_rs::rand::fill(&mut buf).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        buf = nanos.to_be_bytes();
    }
    buf[0] &= 0x7f;
    if buf.iter().all(|&b| b == 0) {
        buf[15] = 1;
    }
    let first_nonzero = buf.iter().position(|&b| b != 0).unwrap_or(15);
    SerialNumber::from_slice(&buf[first_nonzero..])
}

fn encode_cert_pem(der: &CertificateDer<'_>) -> String {
    let cfg = pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF);
    pem::encode_config(&pem::Pem::new("CERTIFICATE", der.as_ref().to_vec()), cfg)
}

type GeneratedCa = (
    String,
    CertificateDer<'static>,
    Issuer<'static, KeyPair>,
    Arc<dyn rustls::sign::SigningKey>,
);

type LoadedCa = (
    CertificateDer<'static>,
    Issuer<'static, KeyPair>,
    Arc<dyn rustls::sign::SigningKey>,
);

fn generate_root_ca() -> Result<GeneratedCa, CaError> {
    let key_pair = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048)?;
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der)?;
    let key_pem = key_pair.serialize_pem();

    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params.serial_number = Some(serial_from_now());

    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, CA_ORG);
    dn.push(DnType::CommonName, "Kage CA");
    params.distinguished_name = dn;

    params.not_before = now - TimeDuration::hours(48);
    params.not_after = now + TimeDuration::days(365 * 3);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::EmailProtection,
        ExtendedKeyUsagePurpose::TimeStamping,
        ExtendedKeyUsagePurpose::CodeSigning,
        // MicrosoftCommercialCodeSigning (1.3.6.1.4.1.311.2.1.22)
        ExtendedKeyUsagePurpose::Other(vec![1, 3, 6, 1, 4, 1, 311, 2, 1, 22]),
        // MicrosoftServerGatedCrypto (1.3.6.1.4.1.311.10.3.3)
        ExtendedKeyUsagePurpose::Other(vec![1, 3, 6, 1, 4, 1, 311, 10, 3, 3]),
        // NetscapeServerGatedCrypto (2.16.840.1.113730.4.1)
        ExtendedKeyUsagePurpose::Other(vec![2, 16, 840, 1, 113730, 4, 1]),
    ];
    params.key_identifier_method = KeyIdMethod::Sha256;

    let cert = params.self_signed(&key_pair)?;
    let cert_der = cert.der().clone();
    let issuer = Issuer::from_ca_cert_der(&cert_der, key_pair)?;
    Ok((key_pem, cert_der, issuer, signing_key))
}

fn load_ca_pem(raw: &[u8]) -> Result<LoadedCa, CaError> {
    let blocks = pem::parse_many(raw)?;
    if blocks.is_empty() {
        return Err(CaError::MissingPemBlock("PRIVATE KEY"));
    }
    if blocks.len() < 2 {
        return Err(CaError::MissingPemBlock("CERTIFICATE"));
    }

    let key_bytes = blocks[0].contents();
    let cert_bytes = blocks[1].contents();

    // Try PKCS#8 RSA first, then PKCS#1 RSA fallback; reject non-RSA keys.
    let (key_pair, key_der) = if aws_lc_rs::rsa::KeyPair::from_pkcs8(key_bytes).is_ok() {
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes.to_vec()));
        let kp = KeyPair::from_der_and_sign_algo(&der, &PKCS_RSA_SHA256)?;
        (kp, der)
    } else if aws_lc_rs::rsa::KeyPair::from_der(key_bytes).is_ok() {
        let der = PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(key_bytes.to_vec()));
        let kp = KeyPair::from_der_and_sign_algo(&der, &PKCS_RSA_SHA256)?;
        (kp, der)
    } else {
        return Err(CaError::UnsupportedKey);
    };

    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der)?;

    // Validate X.509 certificate structure explicitly before creating Issuer.
    let (_rem, _x509) = x509_parser::parse_x509_certificate(cert_bytes)
        .map_err(|source| CaError::InvalidCertificate { source })?;

    let cert_der = CertificateDer::from(cert_bytes.to_vec());
    let issuer = Issuer::from_ca_cert_der(&cert_der, key_pair)?;
    Ok((cert_der, issuer, signing_key))
}

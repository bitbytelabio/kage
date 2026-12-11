//! Client keys on a PKCS#11 token (smart card, HSM, SoftHSM): the private key never leaves the
//! token; rustls asks it for each handshake signature.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as P11Error, RvError};
use cryptoki::mechanism::rsa::{PkcsMgfType, PkcsPssParams};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use rustls::pki_types::CertificateDer;
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};

use crate::ProxyError;

/// Where a PKCS#11 key lives.
#[derive(Debug, Clone)]
pub struct Pkcs11Spec {
    /// The PKCS#11 module (`.so` / `.dylib`).
    pub module: PathBuf,
    /// Token label; empty: the first token holding the key.
    pub token: String,
    /// Label (`CKA_LABEL`) of the private key, and of its certificate on the token.
    pub key: String,
    /// User PIN; `None` when the token needs no login.
    pub pin: Option<String>,
}

/// Loaded modules: each is initialized once per process.
static MODULES: LazyLock<Mutex<HashMap<PathBuf, Pkcs11>>> = LazyLock::new(Mutex::default);
/// Logins a token refused (module, token, key and PIN hashed): never retried, so reloading the
/// TLS policy cannot spend the token's PIN tries. A changed PIN is a new entry.
static PIN_REFUSED: LazyLock<Mutex<std::collections::HashSet<Vec<u8>>>> =
    LazyLock::new(Mutex::default);

fn pin_key(spec: &Pkcs11Spec) -> Vec<u8> {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    for part in [
        spec.module.to_string_lossy().as_bytes(),
        spec.token.as_bytes(),
        spec.key.as_bytes(),
        spec.pin.as_deref().unwrap_or_default().as_bytes(),
    ] {
        ctx.update(&(part.len() as u64).to_be_bytes());
        ctx.update(part);
    }
    ctx.finish().as_ref().to_vec()
}

fn tls(what: impl std::fmt::Display) -> ProxyError {
    ProxyError::Tls(what.to_string())
}

fn module(path: &Path) -> Result<Pkcs11, ProxyError> {
    let mut m = MODULES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = m.get(path) {
        return Ok(p.clone());
    }
    let p =
        Pkcs11::new(path).map_err(|e| tls(format!("PKCS#11 module {}: {e}", path.display())))?;
    match p.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) | Err(P11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
        Err(e) => return Err(tls(format!("PKCS#11 module {}: {e}", path.display()))),
    }
    m.insert(path.to_path_buf(), p.clone());
    Ok(p)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Rsa,
    P256,
    P384,
}

/// DER `OBJECT IDENTIFIER` of the named curves (`CKA_EC_PARAMS`).
const P256_OID: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384_OID: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

const RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
];

impl KeyKind {
    fn schemes(self) -> &'static [SignatureScheme] {
        match self {
            Self::Rsa => RSA_SCHEMES,
            Self::P256 => &[SignatureScheme::ECDSA_NISTP256_SHA256],
            Self::P384 => &[SignatureScheme::ECDSA_NISTP384_SHA384],
        }
    }
}

/// RSA schemes the token's mechanisms allow, PSS first; `true` when PKCS#1 v1.5 goes through
/// raw `CKM_RSA_PKCS` over a DigestInfo.
fn rsa_schemes(m: &[MechanismType]) -> (Vec<SignatureScheme>, bool) {
    let mut out = Vec::new();
    for (mech, scheme) in [
        (
            MechanismType::SHA256_RSA_PKCS_PSS,
            SignatureScheme::RSA_PSS_SHA256,
        ),
        (
            MechanismType::SHA384_RSA_PKCS_PSS,
            SignatureScheme::RSA_PSS_SHA384,
        ),
        (
            MechanismType::SHA512_RSA_PKCS_PSS,
            SignatureScheme::RSA_PSS_SHA512,
        ),
        (
            MechanismType::SHA256_RSA_PKCS,
            SignatureScheme::RSA_PKCS1_SHA256,
        ),
        (
            MechanismType::SHA384_RSA_PKCS,
            SignatureScheme::RSA_PKCS1_SHA384,
        ),
        (
            MechanismType::SHA512_RSA_PKCS,
            SignatureScheme::RSA_PKCS1_SHA512,
        ),
    ] {
        if m.contains(&mech) {
            out.push(scheme);
        }
    }
    let pkcs1 = |s: &SignatureScheme| {
        matches!(
            s,
            SignatureScheme::RSA_PKCS1_SHA256
                | SignatureScheme::RSA_PKCS1_SHA384
                | SignatureScheme::RSA_PKCS1_SHA512
        )
    };
    if !out.iter().any(pkcs1) && m.contains(&MechanismType::RSA_PKCS) {
        out.extend([
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]);
        return (out, true);
    }
    (out, false)
}

/// DER `DigestInfo` prefixes (RFC 8017 §9.2) for raw `CKM_RSA_PKCS` signing.
const DIGESTINFO_SHA256: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const DIGESTINFO_SHA384: [u8; 19] = [
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];
const DIGESTINFO_SHA512: [u8; 19] = [
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

/// Runs blocking token I/O without stalling a multi-thread runtime's worker (rustls signs
/// synchronously inside handshakes driven on Tokio workers).
fn token_io<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

#[derive(Debug)]
struct P11Key {
    session: Arc<Mutex<Session>>,
    key: ObjectHandle,
    kind: KeyKind,
    /// Schemes this token can sign, preferred first.
    schemes: Vec<SignatureScheme>,
    /// PKCS#1 v1.5 goes through raw `CKM_RSA_PKCS`.
    raw_pkcs1: bool,
}

impl SigningKey for P11Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = *self.schemes.iter().find(|s| offered.contains(s))?;
        Some(Box::new(P11Signer {
            session: Arc::clone(&self.session),
            key: self.key,
            scheme,
            raw_pkcs1: self.raw_pkcs1,
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self.kind {
            KeyKind::Rsa => SignatureAlgorithm::RSA,
            KeyKind::P256 | KeyKind::P384 => SignatureAlgorithm::ECDSA,
        }
    }
}

#[derive(Debug)]
struct P11Signer {
    session: Arc<Mutex<Session>>,
    key: ObjectHandle,
    scheme: SignatureScheme,
    raw_pkcs1: bool,
}

fn pss(hash: MechanismType, mgf: PkcsMgfType, len: u64) -> PkcsPssParams {
    PkcsPssParams {
        hash_alg: hash,
        mgf,
        s_len: len.into(),
    }
}

impl Signer for P11Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        use aws_lc_rs::digest;
        let raw = |prefix: &[u8], alg: &'static digest::Algorithm| {
            let mut v = prefix.to_vec();
            v.extend_from_slice(digest::digest(alg, message).as_ref());
            (Mechanism::RsaPkcs, v, false)
        };
        let (mechanism, input, ecdsa) = match self.scheme {
            SignatureScheme::RSA_PKCS1_SHA256 if self.raw_pkcs1 => {
                raw(&DIGESTINFO_SHA256, &digest::SHA256)
            }
            SignatureScheme::RSA_PKCS1_SHA384 if self.raw_pkcs1 => {
                raw(&DIGESTINFO_SHA384, &digest::SHA384)
            }
            SignatureScheme::RSA_PKCS1_SHA512 if self.raw_pkcs1 => {
                raw(&DIGESTINFO_SHA512, &digest::SHA512)
            }
            SignatureScheme::RSA_PSS_SHA256 => (
                Mechanism::Sha256RsaPkcsPss(pss(
                    MechanismType::SHA256,
                    PkcsMgfType::MGF1_SHA256,
                    32,
                )),
                message.to_vec(),
                false,
            ),
            SignatureScheme::RSA_PSS_SHA384 => (
                Mechanism::Sha384RsaPkcsPss(pss(
                    MechanismType::SHA384,
                    PkcsMgfType::MGF1_SHA384,
                    48,
                )),
                message.to_vec(),
                false,
            ),
            SignatureScheme::RSA_PSS_SHA512 => (
                Mechanism::Sha512RsaPkcsPss(pss(
                    MechanismType::SHA512,
                    PkcsMgfType::MGF1_SHA512,
                    64,
                )),
                message.to_vec(),
                false,
            ),
            SignatureScheme::RSA_PKCS1_SHA256 => {
                (Mechanism::Sha256RsaPkcs, message.to_vec(), false)
            }
            SignatureScheme::RSA_PKCS1_SHA384 => {
                (Mechanism::Sha384RsaPkcs, message.to_vec(), false)
            }
            SignatureScheme::RSA_PKCS1_SHA512 => {
                (Mechanism::Sha512RsaPkcs, message.to_vec(), false)
            }
            // Tokens sign a digest with plain CKM_ECDSA; the TLS signature is DER.
            SignatureScheme::ECDSA_NISTP256_SHA256 => (
                Mechanism::Ecdsa,
                digest::digest(&digest::SHA256, message).as_ref().to_vec(),
                true,
            ),
            SignatureScheme::ECDSA_NISTP384_SHA384 => (
                Mechanism::Ecdsa,
                digest::digest(&digest::SHA384, message).as_ref().to_vec(),
                true,
            ),
            other => {
                return Err(rustls::Error::General(format!(
                    "PKCS#11 key cannot sign {other:?}"
                )));
            }
        };
        // One signature at a time per session (PKCS#11), off the async workers.
        let sig = token_io(|| {
            let session = self.session.lock().unwrap_or_else(|e| e.into_inner());
            session.sign(&mechanism, self.key, &input)
        })
        .map_err(|e| rustls::Error::General(format!("PKCS#11 sign: {e}")))?;
        Ok(if ecdsa { ecdsa_raw_to_der(&sig) } else { sig })
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// A DER `INTEGER` of the big-endian unsigned `n`.
fn der_uint(n: &[u8]) -> Vec<u8> {
    let start = n
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(n.len().saturating_sub(1));
    let n = &n[start.min(n.len())..];
    let pad = n.first().is_none_or(|&b| b & 0x80 != 0);
    let mut out = vec![0x02];
    der_len(&mut out, n.len() + usize::from(pad));
    if pad {
        out.push(0);
    }
    out.extend_from_slice(n);
    out
}

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
}

/// `r‖s` (as CKM_ECDSA returns it) → DER `SEQUENCE { INTEGER r, INTEGER s }`.
fn ecdsa_raw_to_der(raw: &[u8]) -> Vec<u8> {
    let (r, s) = raw.split_at(raw.len() / 2);
    let body: Vec<u8> = [der_uint(r), der_uint(s)].concat();
    let mut out = vec![0x30];
    der_len(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

/// The kind of the private key `key`, from its `CKA_KEY_TYPE` and `CKA_EC_PARAMS`.
fn kind_of(session: &Session, key: ObjectHandle, label: &str) -> Result<KeyKind, ProxyError> {
    let unsupported = || {
        tls(format!(
            "PKCS#11 key {label}: only RSA and ECDSA P-256/P-384 keys are supported"
        ))
    };
    let attrs = session
        .get_attributes(key, &[AttributeType::KeyType, AttributeType::EcParams])
        .map_err(|e| tls(format!("PKCS#11 key {label}: {e}")))?;
    let mut key_type = None;
    let mut params = None;
    for a in attrs {
        match a {
            Attribute::KeyType(t) => key_type = Some(t),
            Attribute::EcParams(p) => params = Some(p),
            _ => {}
        }
    }
    match key_type {
        Some(t) if t == KeyType::RSA => Ok(KeyKind::Rsa),
        Some(t) if t == KeyType::EC => match params.as_deref() {
            Some(P256_OID) => Ok(KeyKind::P256),
            Some(P384_OID) => Ok(KeyKind::P384),
            _ => Err(unsupported()),
        },
        _ => Err(unsupported()),
    }
}

/// The certificate stored on the token under `label`.
fn token_cert(session: &Session, label: &str) -> Result<CertificateDer<'static>, ProxyError> {
    let found = session
        .find_objects(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::Label(label.as_bytes().to_vec()),
        ])
        .map_err(|e| tls(format!("PKCS#11 certificate {label}: {e}")))?;
    let Some(&obj) = found.first() else {
        return Err(tls(format!(
            "no certificate labelled {label} on the token; pass the chain as cert"
        )));
    };
    let value = session
        .get_attributes(obj, &[AttributeType::Value])
        .map_err(|e| tls(format!("PKCS#11 certificate {label}: {e}")))?
        .into_iter()
        .find_map(|a| match a {
            Attribute::Value(v) => Some(v),
            _ => None,
        })
        .ok_or_else(|| tls(format!("PKCS#11 certificate {label} has no value")))?;
    Ok(CertificateDer::from(value))
}

/// Checks that `key` signs for the leaf of `chain`: a test signature verified against the
/// leaf's public key.
fn check_match(key: &P11Key, leaf: &CertificateDer<'_>) -> Result<(), ProxyError> {
    use aws_lc_rs::signature;
    let mismatch = || tls("PKCS#11 key does not match the certificate");
    let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|e| tls(format!("client certificate: {e}")))?;
    let public = cert.public_key().subject_public_key.data.to_vec();
    let mut msg = [0u8; 32];
    aws_lc_rs::rand::fill(&mut msg[..]).map_err(|_| tls("random test message"))?;
    let scheme = *key.schemes.first().ok_or_else(mismatch)?;
    let signer = key.choose_scheme(&[scheme]).ok_or_else(mismatch)?;
    let sig = signer
        .sign(&msg)
        .map_err(|e| tls(format!("PKCS#11 test signature: {e}")))?;
    let alg: &dyn signature::VerificationAlgorithm = match scheme {
        SignatureScheme::RSA_PSS_SHA256 => &signature::RSA_PSS_2048_8192_SHA256,
        SignatureScheme::RSA_PSS_SHA384 => &signature::RSA_PSS_2048_8192_SHA384,
        SignatureScheme::RSA_PSS_SHA512 => &signature::RSA_PSS_2048_8192_SHA512,
        SignatureScheme::RSA_PKCS1_SHA256 => &signature::RSA_PKCS1_2048_8192_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384 => &signature::RSA_PKCS1_2048_8192_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512 => &signature::RSA_PKCS1_2048_8192_SHA512,
        SignatureScheme::ECDSA_NISTP256_SHA256 => &signature::ECDSA_P256_SHA256_ASN1,
        SignatureScheme::ECDSA_NISTP384_SHA384 => &signature::ECDSA_P384_SHA384_ASN1,
        _ => return Err(mismatch()),
    };
    signature::UnparsedPublicKey::new(alg, &public)
        .verify(&msg, &sig)
        .map_err(|_| mismatch())
}

/// Whether the (not logged-in) session sees a certificate or public key labelled `label`.
fn has_public_object(session: &Session, label: &str) -> bool {
    [ObjectClass::CERTIFICATE, ObjectClass::PUBLIC_KEY]
        .into_iter()
        .any(|class| {
            session
                .find_objects(&[
                    Attribute::Class(class),
                    Attribute::Label(label.as_bytes().to_vec()),
                ])
                .is_ok_and(|o| !o.is_empty())
        })
}

/// Loads the PKCS#11 private key `spec` names, with its chain from `chain_pem` or else the
/// token's certificate of the same label.
pub fn load_pkcs11_key(
    spec: &Pkcs11Spec,
    chain_pem: Option<&[u8]>,
) -> Result<Arc<CertifiedKey>, ProxyError> {
    use rustls::pki_types::pem::PemObject;
    let refused = pin_key(spec);
    if PIN_REFUSED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&refused)
    {
        return Err(tls(
            "PKCS#11 login was refused before with this PIN; not retried (change the PIN secret)",
        ));
    }
    let ctx = module(&spec.module)?;
    let pin = spec.pin.clone().map(AuthPin::from);
    let slots = ctx
        .get_slots_with_token()
        .map_err(|e| tls(format!("PKCS#11 slots: {e}")))?;
    let named = !spec.token.trim().is_empty();
    for slot in slots {
        if named {
            let info = ctx
                .get_token_info(slot)
                .map_err(|e| tls(format!("PKCS#11 token info: {e}")))?;
            if info.label().trim() != spec.token.trim() {
                continue;
            }
        }
        let session = match ctx.open_ro_session(slot) {
            Ok(s) => s,
            // Without a token label, slots holding no usable token are skipped.
            Err(_) if !named => continue,
            Err(e) => return Err(tls(format!("PKCS#11 session: {e}"))),
        };
        if let Some(pin) = &pin {
            // Without a token label, only the token holding the key's public object gets the PIN.
            if !named && !has_public_object(&session, &spec.key) {
                continue;
            }
            match session.login(UserType::User, Some(pin)) {
                Ok(()) | Err(P11Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
                Err(e) => {
                    if matches!(
                        e,
                        P11Error::Pkcs11(
                            RvError::PinIncorrect
                                | RvError::PinInvalid
                                | RvError::PinLenRange
                                | RvError::PinExpired
                                | RvError::PinLocked,
                            _
                        )
                    ) {
                        PIN_REFUSED
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(refused);
                    }
                    return Err(tls(format!("PKCS#11 login: {e}")));
                }
            }
        }
        let keys = session
            .find_objects(&[
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::Label(spec.key.as_bytes().to_vec()),
            ])
            .map_err(|e| tls(format!("PKCS#11 key {}: {e}", spec.key)))?;
        let Some(&key) = keys.first() else {
            if named {
                break;
            }
            continue;
        };
        let kind = kind_of(&session, key, &spec.key)?;
        let (schemes, raw_pkcs1) = match kind {
            KeyKind::Rsa => match ctx.get_mechanism_list(slot) {
                Ok(m) => rsa_schemes(&m),
                Err(_) => (RSA_SCHEMES.to_vec(), false),
            },
            KeyKind::P256 | KeyKind::P384 => (kind.schemes().to_vec(), false),
        };
        if schemes.is_empty() {
            return Err(tls(
                "PKCS#11 token signs neither RSA-PSS nor PKCS#1 v1.5 with SHA-256/384/512",
            ));
        }
        let chain: Vec<CertificateDer<'static>> = match chain_pem {
            Some(pem) => CertificateDer::pem_slice_iter(pem)
                .collect::<Result<_, _>>()
                .map_err(|e| tls(format!("client certificate PEM: {e}")))?,
            None => vec![token_cert(&session, &spec.key)?],
        };
        let Some(leaf) = chain.first().cloned() else {
            return Err(tls("no CERTIFICATE block in the client certificate"));
        };
        let signer = P11Key {
            session: Arc::new(Mutex::new(session)),
            key,
            kind,
            schemes,
            raw_pkcs1,
        };
        check_match(&signer, &leaf)?;
        return Ok(Arc::new(CertifiedKey::new(chain, Arc::new(signer))));
    }
    Err(tls(format!(
        "no PKCS#11 private key labelled {}{}",
        spec.key,
        if named {
            format!(" on token {}", spec.token)
        } else {
            String::new()
        }
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_schemes_fall_back_to_pkcs1() {
        assert_eq!(
            rsa_schemes(&[MechanismType::RSA_PKCS]),
            (
                vec![
                    SignatureScheme::RSA_PKCS1_SHA256,
                    SignatureScheme::RSA_PKCS1_SHA384,
                    SignatureScheme::RSA_PKCS1_SHA512
                ],
                true
            )
        );
        assert_eq!(
            rsa_schemes(&[
                MechanismType::SHA256_RSA_PKCS_PSS,
                MechanismType::SHA256_RSA_PKCS
            ]),
            (
                vec![
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::RSA_PKCS1_SHA256
                ],
                false
            )
        );
        assert!(rsa_schemes(&[]).0.is_empty());
        assert_eq!(DIGESTINFO_SHA256.len(), 19);
    }

    #[test]
    fn raw_ecdsa_signatures_become_der() {
        // r has its high bit set (needs a 0x00), s has leading zeros (stripped).
        let mut raw = vec![0x80; 32];
        raw.extend(std::iter::repeat_n(0, 30).chain([0x01, 0x02]));
        let der = ecdsa_raw_to_der(&raw);
        assert_eq!(&der[..2], &[0x30, 2 + 33 + 2 + 2]);
        assert_eq!(&der[2..5], &[0x02, 33, 0x00]);
        assert_eq!(&der[der.len() - 4..], &[0x02, 2, 0x01, 0x02]);
        // An all-zero half is INTEGER 0.
        assert_eq!(der_uint(&[0, 0]), vec![0x02, 1, 0]);
    }
}

//! A software WebAuthn authenticator whose every byte can be bent (WebAuthn Level 3).
//!
//! - Authenticator data: `rpIdHash(32) ‖ flags ‖ signCount(4, BE) ‖ [aaguid(16) ‖ credIdLen(2)
//!   ‖ credId ‖ COSE key] ‖ [extensions]`; flags UP=0x01, UV=0x04, BE=0x08, BS=0x10, AT=0x40,
//!   ED=0x80. Any field can be overridden: flags, counter (rollback included), rpIdHash,
//!   clientDataJSON (raw), type, origin, crossOrigin, topOrigin.
//! - Assertion signatures cover `authenticatorData ‖ SHA-256(clientDataJSON)`.
//! - Attestation `none` or `packed` self-attestation (signed with the credential key, no x5c).
//! - Algorithms: ES256 (-7), EdDSA (-8), RS256 (-257), from PKCS#8 keys (what CDP
//!   `WebAuthn.addCredential` takes).

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256,
    RsaKeyPair, RsaPublicKeyComponents,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value as Cbor;
use coset::{CborSerializable, CoseKey, CoseKeyBuilder, iana};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[cfg(feature = "store")]
use crate::Vault;
use crate::record::PasskeyRecord;
use crate::util::{Result, VaultError, random_bytes};

pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_BE: u8 = 0x08;
pub const FLAG_BS: u8 = 0x10;
pub const FLAG_AT: u8 = 0x40;
pub const FLAG_ED: u8 = 0x80;

/// A COSE signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    Es256,
    EdDsa,
    Rs256,
}

impl Alg {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "es256" | "-7" | "" => Some(Self::Es256),
            "eddsa" | "ed25519" | "-8" => Some(Self::EdDsa),
            "rs256" | "-257" => Some(Self::Rs256),
            _ => None,
        }
    }

    pub fn cose(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::EdDsa => -8,
            Self::Rs256 => -257,
        }
    }

    pub fn from_cose(id: i64) -> Option<Self> {
        match id {
            -7 => Some(Self::Es256),
            -8 => Some(Self::EdDsa),
            -257 => Some(Self::Rs256),
            _ => None,
        }
    }
}

fn invalid(m: impl Into<String>) -> VaultError {
    VaultError::Invalid(m.into())
}

/// `UP,UV,BE,BS,AT,ED` names (comma or `|` separated) or a byte (`0x45`, `69`).
pub fn parse_flags(s: &str) -> Result<u8> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x") {
        return u8::from_str_radix(h, 16).map_err(|_| invalid("flags: bad hex byte"));
    }
    if let Ok(n) = s.parse::<u8>() {
        return Ok(n);
    }
    let mut f = 0u8;
    for name in s.split([',', '|', ' ']).filter(|n| !n.is_empty()) {
        f |= match name.to_ascii_uppercase().as_str() {
            "UP" => FLAG_UP,
            "UV" => FLAG_UV,
            "BE" => FLAG_BE,
            "BS" => FLAG_BS,
            "AT" => FLAG_AT,
            "ED" => FLAG_ED,
            other => return Err(invalid(format!("flags: unknown flag {other}"))),
        };
    }
    Ok(f)
}

/// Generates a PKCS#8 private key.
pub fn generate_pkcs8(alg: Alg) -> Result<Vec<u8>> {
    let rng = SystemRandom::new();
    let e = |_| invalid("key generation failed");
    Ok(match alg {
        Alg::Es256 => EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(e)?
            .as_ref()
            .to_vec(),
        Alg::EdDsa => Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(e)?
            .as_ref()
            .to_vec(),
        Alg::Rs256 => {
            let kp = RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).map_err(e)?;
            let der: Pkcs8V1Der<'_> = kp.as_der().map_err(e)?;
            der.as_ref().to_vec()
        }
    })
}

/// The COSE public key of a PKCS#8 private key.
pub fn cose_public_key(alg: Alg, pkcs8: &[u8]) -> Result<Vec<u8>> {
    let rej = |e: aws_lc_rs::error::KeyRejected| invalid(format!("private key rejected: {e}"));
    let key: CoseKey = match alg {
        Alg::Es256 => {
            let kp =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8).map_err(rej)?;
            let p = kp.public_key().as_ref();
            if p.len() != 65 || p[0] != 4 {
                return Err(invalid("unexpected P-256 public key encoding"));
            }
            CoseKeyBuilder::new_ec2_pub_key(
                iana::EllipticCurve::P_256,
                p[1..33].to_vec(),
                p[33..].to_vec(),
            )
            .algorithm(iana::Algorithm::ES256)
            .build()
        }
        Alg::EdDsa => {
            let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8).map_err(rej)?;
            CoseKeyBuilder::new_okp_key()
                .param(
                    iana::OkpKeyParameter::Crv as i64,
                    Cbor::from(iana::EllipticCurve::Ed25519 as i64),
                )
                .param(
                    iana::OkpKeyParameter::X as i64,
                    Cbor::Bytes(kp.public_key().as_ref().to_vec()),
                )
                .algorithm(iana::Algorithm::EdDSA)
                .build()
        }
        Alg::Rs256 => {
            let kp = RsaKeyPair::from_pkcs8(pkcs8).map_err(rej)?;
            let c: RsaPublicKeyComponents<Vec<u8>> = kp.public_key().into();
            let mut k = CoseKey {
                kty: coset::KeyType::Assigned(iana::KeyType::RSA),
                alg: Some(coset::Algorithm::Assigned(iana::Algorithm::RS256)),
                ..CoseKey::default()
            };
            k.params.push((
                coset::Label::Int(iana::RsaKeyParameter::N as i64),
                Cbor::Bytes(c.n),
            ));
            k.params.push((
                coset::Label::Int(iana::RsaKeyParameter::E as i64),
                Cbor::Bytes(c.e),
            ));
            k
        }
    };
    key.to_vec()
        .map_err(|e| invalid(format!("COSE encode: {e}")))
}

/// Signs `msg` with a PKCS#8 key (ES256: ASN.1 DER, as WebAuthn expects).
pub fn sign_raw(alg: Alg, pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let rej = |e: aws_lc_rs::error::KeyRejected| invalid(format!("private key rejected: {e}"));
    let rng = SystemRandom::new();
    Ok(match alg {
        Alg::Es256 => EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8)
            .map_err(rej)?
            .sign(&rng, msg)
            .map_err(|_| invalid("sign failed"))?
            .as_ref()
            .to_vec(),
        Alg::EdDsa => Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8)
            .map_err(rej)?
            .sign(msg)
            .as_ref()
            .to_vec(),
        Alg::Rs256 => {
            let kp = RsaKeyPair::from_pkcs8(pkcs8).map_err(rej)?;
            let mut sig = vec![0u8; kp.public_modulus_len()];
            kp.sign(&RSA_PKCS1_SHA256, &rng, msg, &mut sig)
                .map_err(|_| invalid("sign failed"))?;
            sig
        }
    })
}

/// Builds authenticator data.
pub fn auth_data(
    rp_id_hash: &[u8],
    flags: u8,
    sign_count: u32,
    attested: Option<(&[u8], &[u8], &[u8])>,
    extensions: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(37 + 128);
    out.extend_from_slice(rp_id_hash);
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    if let Some((aaguid, cred_id, cose)) = attested {
        out.extend_from_slice(aaguid);
        out.extend_from_slice(
            &u16::try_from(cred_id.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(cred_id);
        out.extend_from_slice(cose);
    }
    if let Some(ext) = extensions {
        out.extend_from_slice(ext);
    }
    out
}

/// `CollectedClientData` JSON in WebAuthn key order.
pub fn client_data(
    typ: &str,
    challenge: &[u8],
    origin: &str,
    cross_origin: bool,
    top_origin: Option<&str>,
) -> String {
    let mut s = format!(
        r#"{{"type":{},"challenge":{},"origin":{},"crossOrigin":{cross_origin}"#,
        json!(typ),
        json!(URL_SAFE_NO_PAD.encode(challenge)),
        json!(origin)
    );
    if let Some(t) = top_origin {
        s.push_str(&format!(r#","topOrigin":{}"#, json!(t)));
    }
    s.push('}');
    s
}

fn b64u(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

/// Decodes base64url (padded or not) or standard base64.
pub fn decode_b64(s: &str) -> Result<Vec<u8>> {
    let t = s.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t))
        .map_err(|_| invalid("not base64/base64url"))
}

/// What a new passkey looks like.
#[derive(Debug, Clone)]
pub struct NewPasskey {
    pub account: String,
    pub rp_id: String,
    pub alg: Alg,
    pub discoverable: bool,
    pub be: bool,
    pub bs: bool,
    /// 16 bytes; zeros when empty.
    pub aaguid: Vec<u8>,
    /// Random 16 bytes when empty.
    pub credential_id: Vec<u8>,
    /// Random 16 bytes when empty (≤ 64 bytes per spec; longer is allowed for tests).
    pub user_handle: Vec<u8>,
    pub user_name: String,
    /// `None`: no counter.
    pub sign_count: Option<u32>,
    /// A key to use instead of a generated one.
    pub private_key_pkcs8: Option<Vec<u8>>,
    pub origin: String,
}

impl Default for NewPasskey {
    fn default() -> Self {
        Self {
            account: String::new(),
            rp_id: String::new(),
            alg: Alg::Es256,
            discoverable: true,
            be: false,
            bs: false,
            aaguid: Vec::new(),
            credential_id: Vec::new(),
            user_handle: Vec::new(),
            user_name: String::new(),
            sign_count: Some(0),
            private_key_pkcs8: None,
            origin: "vault".to_owned(),
        }
    }
}

/// How an assertion moves the counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counter {
    /// Add this much (normally 1) and store it.
    Add(u32),
    /// Sign with the stored value, unchanged.
    Keep,
    /// Sign with this value and store it (rollback, jumps).
    Set(u32),
}

impl Counter {
    /// `+1`, `keep` or a number.
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("keep") {
            return Ok(Self::Keep);
        }
        if let Some(n) = s.strip_prefix('+') {
            return n
                .parse()
                .map(Self::Add)
                .map_err(|_| invalid("counter: +N, keep or N"));
        }
        s.parse()
            .map(Self::Set)
            .map_err(|_| invalid("counter: +N, keep or N"))
    }
}

/// Ceremony overrides; `None` fields take the honest value.
#[derive(Debug, Clone, Default)]
pub struct Ceremony {
    pub origin: String,
    pub challenge: Vec<u8>,
    pub flags: Option<u8>,
    pub rp_id_hash: Option<Vec<u8>>,
    /// Raw clientDataJSON sent verbatim.
    pub client_data: Option<String>,
    /// `type` of the client data (`webauthn.create` / `webauthn.get` by default).
    pub typ: Option<String>,
    pub cross_origin: bool,
    pub top_origin: Option<String>,
    /// Assertions only.
    pub counter: Option<Counter>,
    /// Registration only: `none` (default) or `packed` (self attestation).
    pub attestation: Option<String>,
    /// Assertions: the userHandle to return instead of the stored one (empty: omit).
    pub user_handle: Option<Vec<u8>>,
}

fn default_flags(p: &PasskeyRecord) -> u8 {
    let mut f = FLAG_UP | FLAG_UV;
    if p.be {
        f |= FLAG_BE;
    }
    if p.bs {
        f |= FLAG_BS;
    }
    f
}

fn alg_of(p: &PasskeyRecord) -> Result<Alg> {
    Alg::from_cose(p.alg).ok_or_else(|| invalid(format!("unsupported alg {}", p.alg)))
}

/// A new passkey record, not stored: `id` and `created` are 0 (the store assigns them). The
/// key is generated unless `n` gives one; an empty credential id or user handle is random.
pub fn build(n: &NewPasskey) -> Result<PasskeyRecord> {
    if n.rp_id.trim().is_empty() {
        return Err(invalid("rp id is empty"));
    }
    let pkcs8 = match &n.private_key_pkcs8 {
        Some(k) => k.clone(),
        None => generate_pkcs8(n.alg)?,
    };
    let cose = cose_public_key(n.alg, &pkcs8)?;
    let aaguid = if n.aaguid.is_empty() {
        vec![0u8; 16]
    } else {
        n.aaguid.clone()
    };
    if aaguid.len() != 16 {
        return Err(invalid("aaguid must be 16 bytes"));
    }
    let credential_id = if n.credential_id.is_empty() {
        random_bytes(16)?
    } else {
        n.credential_id.clone()
    };
    let user_handle = if n.user_handle.is_empty() {
        random_bytes(16)?
    } else {
        n.user_handle.clone()
    };
    Ok(PasskeyRecord {
        id: 0,
        account: n.account.clone(),
        rp_id: n.rp_id.trim().to_owned(),
        credential_id,
        user_handle,
        user_name: n.user_name.clone(),
        alg: n.alg.cose(),
        private_key_pkcs8: pkcs8,
        public_key_cose: cose,
        sign_count: n.sign_count,
        aaguid,
        be: n.be,
        bs: n.bs,
        discoverable: n.discoverable,
        large_blob: None,
        origin: n.origin.clone(),
        created: 0,
        last_used: None,
    })
}

/// A registration response (`navigator.credentials.create` result JSON) for `p`.
pub fn register(p: &PasskeyRecord, c: &Ceremony) -> Result<Value> {
    let alg = alg_of(p)?;
    let cd = match &c.client_data {
        Some(raw) => raw.clone(),
        None => client_data(
            c.typ.as_deref().unwrap_or("webauthn.create"),
            &c.challenge,
            &c.origin,
            c.cross_origin,
            c.top_origin.as_deref(),
        ),
    };
    let rp_hash = c
        .rp_id_hash
        .clone()
        .unwrap_or_else(|| Sha256::digest(p.rp_id.as_bytes()).to_vec());
    let flags = c.flags.unwrap_or_else(|| default_flags(p) | FLAG_AT);
    let count = p.sign_count.unwrap_or(0);
    let ad = auth_data(
        &rp_hash,
        flags,
        count,
        Some((&p.aaguid, &p.credential_id, &p.public_key_cose)),
        None,
    );
    let fmt = c.attestation.as_deref().unwrap_or("none");
    let att_stmt = match fmt {
        "none" => Cbor::Map(Vec::new()),
        "packed" | "packed-self" => {
            let mut msg = ad.clone();
            msg.extend_from_slice(&Sha256::digest(cd.as_bytes()));
            Cbor::Map(vec![
                (Cbor::Text("alg".into()), Cbor::from(p.alg)),
                (
                    Cbor::Text("sig".into()),
                    Cbor::Bytes(sign_raw(alg, &p.private_key_pkcs8, &msg)?),
                ),
            ])
        }
        other => {
            return Err(invalid(format!(
                "attestation must be none or packed, got {other}"
            )));
        }
    };
    let att = Cbor::Map(vec![
        (
            Cbor::Text("fmt".into()),
            Cbor::Text(if fmt == "none" { "none" } else { "packed" }.into()),
        ),
        (Cbor::Text("attStmt".into()), att_stmt),
        (Cbor::Text("authData".into()), Cbor::Bytes(ad.clone())),
    ]);
    let mut att_bytes = Vec::new();
    ciborium::into_writer(&att, &mut att_bytes).map_err(|e| invalid(format!("CBOR: {e}")))?;
    Ok(json!({
        "id": b64u(&p.credential_id),
        "rawId": b64u(&p.credential_id),
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": b64u(cd.as_bytes()),
            "attestationObject": b64u(&att_bytes),
            "authenticatorData": b64u(&ad),
            "transports": ["internal"],
            "publicKeyAlgorithm": p.alg,
        },
        "clientExtensionResults": {},
    }))
}

/// The counter after an assertion that moves `stored` as `c` says (`None`: counterless,
/// which `Add` and `Keep` leave so and `Set` gives a counter). `Add` saturates at `u32::MAX`.
#[must_use]
pub fn next_count(stored: Option<u32>, c: Counter) -> Option<u32> {
    match c {
        Counter::Add(k) => stored.map(|n| n.saturating_add(k)),
        Counter::Keep => stored,
        Counter::Set(n) => Some(n),
    }
}

/// An assertion (`navigator.credentials.get` result JSON) for `p`, signed with `count`
/// (the counter after this assertion; see [`next_count`]).
pub fn assert(p: &PasskeyRecord, c: &Ceremony, count: u32) -> Result<Value> {
    let alg = alg_of(p)?;
    let cd = match &c.client_data {
        Some(raw) => raw.clone(),
        None => client_data(
            c.typ.as_deref().unwrap_or("webauthn.get"),
            &c.challenge,
            &c.origin,
            c.cross_origin,
            c.top_origin.as_deref(),
        ),
    };
    let rp_hash = c
        .rp_id_hash
        .clone()
        .unwrap_or_else(|| Sha256::digest(p.rp_id.as_bytes()).to_vec());
    let flags = c.flags.unwrap_or_else(|| default_flags(p));
    let ad = auth_data(&rp_hash, flags, count, None, None);
    let mut msg = ad.clone();
    msg.extend_from_slice(&Sha256::digest(cd.as_bytes()));
    let sig = sign_raw(alg, &p.private_key_pkcs8, &msg)?;
    let uh = c
        .user_handle
        .clone()
        .unwrap_or_else(|| p.user_handle.clone());
    Ok(json!({
        "id": b64u(&p.credential_id),
        "rawId": b64u(&p.credential_id),
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": b64u(cd.as_bytes()),
            "authenticatorData": b64u(&ad),
            "signature": b64u(&sig),
            "userHandle": if uh.is_empty() { Value::Null } else { Value::String(b64u(&uh)) },
        },
        "clientExtensionResults": {},
        "signCount": count,
    }))
}

#[cfg(feature = "store")]
impl Vault {
    /// Creates and stores a passkey (key generated unless given).
    pub fn passkey_new(&self, n: &NewPasskey) -> Result<PasskeyRecord> {
        self.passkey_insert(&build(n)?)
    }

    /// An assertion (`navigator.credentials.get` result JSON) for `p`; the counter moves as
    /// `c.counter` says (default `+1`, or stays 0 for a counterless credential).
    pub fn passkey_sign(&self, p: &PasskeyRecord, c: &Ceremony) -> Result<(Value, PasskeyRecord)> {
        alg_of(p)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        // The stored counter moves first, atomically: two signs never share a count, and a
        // stale `p` cannot roll it back. A counterless credential signs with 0.
        let count = self
            .passkey_count(p.id, c.counter.unwrap_or(Counter::Add(1)), now)?
            .unwrap_or(0);
        let resp = assert(p, c, count)?;
        Ok((resp, self.passkey_get(p.id)?))
    }
}

/// Signs arbitrary `auth_data ‖ client_data_hash` with a passkey's key.
pub fn forge(p: &PasskeyRecord, auth_data: &[u8], client_data_hash: &[u8]) -> Result<Vec<u8>> {
    let alg = alg_of(p)?;
    let mut msg = auth_data.to_vec();
    msg.extend_from_slice(client_data_hash);
    sign_raw(alg, &p.private_key_pkcs8, &msg)
}

/// Exports a passkey's private key: `pkcs8` (base64url DER), `jwk` (EC/OKP/RSA public + `d`
/// where derivable is out of scope: the JWK carries the public key and the PKCS#8 as `kage_pkcs8`)
/// or `cose` (the public key).
pub fn export(p: &PasskeyRecord, format: &str) -> Result<Value> {
    Ok(match format {
        "pkcs8" | "" => {
            json!({"format": "pkcs8", "alg": p.alg, "pkcs8": b64u(&p.private_key_pkcs8), "credential_id": b64u(&p.credential_id), "rp_id": p.rp_id, "user_handle": b64u(&p.user_handle), "sign_count": p.sign_count})
        }
        "cose" => json!({"format": "cose", "alg": p.alg, "cose": b64u(&p.public_key_cose)}),
        "jwk" => {
            let key = CoseKey::from_slice(&p.public_key_cose)
                .map_err(|e| invalid(format!("COSE: {e}")))?;
            let param = |l: i64| {
                key.params
                    .iter()
                    .find(|(k, _)| *k == coset::Label::Int(l))
                    .and_then(|(_, v)| v.as_bytes().cloned())
                    .map(|b| b64u(&b))
            };
            let mut jwk = match Alg::from_cose(p.alg) {
                Some(Alg::Es256) => {
                    json!({"kty": "EC", "crv": "P-256", "x": param(-2), "y": param(-3), "alg": "ES256"})
                }
                Some(Alg::EdDsa) => {
                    json!({"kty": "OKP", "crv": "Ed25519", "x": param(-2), "alg": "EdDSA"})
                }
                Some(Alg::Rs256) => {
                    json!({"kty": "RSA", "n": param(-1), "e": param(-2), "alg": "RS256"})
                }
                None => return Err(invalid("unsupported alg")),
            };
            jwk["kid"] = json!(b64u(&p.credential_id));
            jwk["kage_pkcs8"] = json!(b64u(&p.private_key_pkcs8));
            json!({"format": "jwk", "jwk": jwk})
        }
        other => {
            return Err(invalid(format!(
                "format must be pkcs8, jwk or cose, got {other}"
            )));
        }
    })
}

#[cfg(all(test, feature = "store"))]
mod tests;

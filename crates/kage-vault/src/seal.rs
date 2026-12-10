//! Optional at-rest sealing: `"enc:v1:" + base64(nonce12 ‖ ciphertext ‖ tag)`, AES-256-GCM with
//! AAD `"<table>.<column>"` (the format FUJIN uses, so its values decrypt here too).

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// Prefix of a sealed value.
pub const PREFIX: &str = "enc:v1:";

/// Why sealing or opening failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    #[error("key must be 32 bytes (hex or base64)")]
    BadKey,
    #[error("sealed value is malformed")]
    Malformed,
    #[error("sealed value does not authenticate (wrong key or AAD)")]
    Auth,
    #[error("random nonce: {0}")]
    Random(String),
}

/// A 256-bit sealing key.
pub struct SealKey(LessSafeKey);

impl std::fmt::Debug for SealKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealKey(‹redacted›)")
    }
}

impl SealKey {
    pub fn from_bytes(b: &[u8]) -> Result<Self, SealError> {
        let k = UnboundKey::new(&AES_256_GCM, b).map_err(|_| SealError::BadKey)?;
        Ok(Self(LessSafeKey::new(k)))
    }

    /// Parses 64 hex digits or base64 of 32 bytes (surrounding whitespace ignored).
    pub fn parse(s: &str) -> Result<Self, SealError> {
        let s = s.trim();
        let raw = hex::decode(s)
            .ok()
            .filter(|b| b.len() == 32)
            .or_else(|| STANDARD.decode(s).ok().filter(|b| b.len() == 32))
            .ok_or(SealError::BadKey)?;
        Self::from_bytes(&raw)
    }

    /// A fresh random key, as hex.
    pub fn generate_hex() -> Result<String, SealError> {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| SealError::Random(e.to_string()))?;
        Ok(hex::encode(b))
    }

    pub fn seal(&self, aad: &str, plain: &[u8]) -> Result<String, SealError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|e| SealError::Random(e.to_string()))?;
        let mut buf = plain.to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.as_bytes()),
                &mut buf,
            )
            .map_err(|_| SealError::Auth)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        Ok(format!("{PREFIX}{}", STANDARD.encode(out)))
    }

    pub fn open(&self, aad: &str, sealed: &str) -> Result<Vec<u8>, SealError> {
        let raw = STANDARD
            .decode(sealed.strip_prefix(PREFIX).ok_or(SealError::Malformed)?)
            .map_err(|_| SealError::Malformed)?;
        if raw.len() < NONCE_LEN + 16 {
            return Err(SealError::Malformed);
        }
        let (n, ct) = raw.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(n).map_err(|_| SealError::Malformed)?;
        let mut buf = ct.to_vec();
        let plain = self
            .0
            .open_in_place(nonce, Aad::from(aad.as_bytes()), &mut buf)
            .map_err(|_| SealError::Auth)?;
        Ok(plain.to_vec())
    }
}

/// Whether `v` is a sealed value.
pub fn is_sealed(v: &[u8]) -> bool {
    v.starts_with(PREFIX.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_aad_binding() {
        let k = SealKey::parse(&SealKey::generate_hex().unwrap()).unwrap();
        let s = k.seal("secrets.value", b"hunter2").unwrap();
        assert!(s.starts_with(PREFIX));
        assert_eq!(k.open("secrets.value", &s).unwrap(), b"hunter2");
        assert_eq!(k.open("otp.secret", &s), Err(SealError::Auth));
        let other = SealKey::parse(&SealKey::generate_hex().unwrap()).unwrap();
        assert_eq!(other.open("secrets.value", &s), Err(SealError::Auth));
        assert!(SealKey::parse("short").is_err());
    }
}

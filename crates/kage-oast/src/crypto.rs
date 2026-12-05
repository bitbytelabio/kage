//! Interactsh payload crypto: RSA-OAEP(SHA-256) wraps the session AES key,
//! every interaction is AES encrypted with its 16-byte IV prepended. The
//! v1.x server uses CTR mode (128-bit big-endian counter); pre-1.0 used CFB.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cfb_mode::cipher::KeyIvInit;
use ctr::cipher::StreamCipher;
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use rsa::{Oaep, PrivateKey, PublicKey};
use sha2::Sha256;

use crate::Error;

const IV_LEN: usize = 16;

/// Block cipher mode of the `data` entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Ctr,
    Cfb,
}

pub(crate) fn rng() -> getrandom::rand_core::UnwrapErr<getrandom::SysRng> {
    getrandom::rand_core::UnwrapErr(getrandom::SysRng)
}

/// Generates the RSA-2048 keypair a session registers with.
pub(crate) fn generate_key() -> Result<PrivateKey, Error> {
    PrivateKey::new(&mut rng(), 2048).map_err(|e| Error::Crypto(format!("generate RSA key: {e}")))
}

/// Base64 of the SPKI PEM, the `public-key` field of `/register`.
pub(crate) fn public_key_field(key: &PrivateKey) -> Result<String, Error> {
    let pem = key
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| Error::Crypto(format!("encode public key: {e}")))?;
    Ok(STANDARD.encode(pem.as_bytes()))
}

/// Decodes the base64 `aes_key` of a poll response and unwraps it with RSA-OAEP SHA-256.
pub(crate) fn decrypt_aes_key(key: &PrivateKey, aes_key_b64: &str) -> Result<Vec<u8>, Error> {
    let wrapped = STANDARD
        .decode(aes_key_b64.trim())
        .map_err(|e| Error::Decode(format!("aes_key base64: {e}")))?;
    key.decrypt(Oaep::<Sha256>::new(), &wrapped)
        .map_err(|e| Error::Crypto(format!("RSA-OAEP decrypt aes_key: {e}")))
}

/// Decrypts one base64 `data` entry: 16-byte IV followed by the ciphertext.
pub(crate) fn decrypt_entry(aes_key: &[u8], entry_b64: &str, mode: Mode) -> Result<Vec<u8>, Error> {
    let raw = STANDARD
        .decode(entry_b64.trim())
        .map_err(|e| Error::Decode(format!("data entry base64: {e}")))?;
    if raw.len() < IV_LEN {
        return Err(Error::Decode("data entry shorter than its IV".into()));
    }
    let (iv, ct) = raw.split_at(IV_LEN);
    let mut buf = ct.to_vec();
    let bad_key = |e| Error::Crypto(format!("AES key/IV: {e}"));
    match (aes_key.len(), mode) {
        (32, Mode::Ctr) => ctr::Ctr128BE::<aes::Aes256>::new_from_slices(aes_key, iv)
            .map_err(bad_key)?
            .apply_keystream(&mut buf),
        (24, Mode::Ctr) => ctr::Ctr128BE::<aes::Aes192>::new_from_slices(aes_key, iv)
            .map_err(bad_key)?
            .apply_keystream(&mut buf),
        (16, Mode::Ctr) => ctr::Ctr128BE::<aes::Aes128>::new_from_slices(aes_key, iv)
            .map_err(bad_key)?
            .apply_keystream(&mut buf),
        (32, Mode::Cfb) => cfb_mode::Decryptor::<aes::Aes256>::new_from_slices(aes_key, iv)
            .map_err(bad_key)?
            .decrypt(&mut buf),
        (24, Mode::Cfb) => cfb_mode::Decryptor::<aes::Aes192>::new_from_slices(aes_key, iv)
            .map_err(bad_key)?
            .decrypt(&mut buf),
        (16, Mode::Cfb) => cfb_mode::Decryptor::<aes::Aes128>::new_from_slices(aes_key, iv)
            .map_err(bad_key)?
            .decrypt(&mut buf),
        (n, _) => return Err(Error::Crypto(format!("unsupported AES key length {n}"))),
    }
    Ok(buf)
}

/// Server side of the scheme: wraps `aes_key` for `public` (base64 output).
#[cfg_attr(not(feature = "mock"), allow(dead_code))]
pub(crate) fn encrypt_aes_key(public: &PublicKey, aes_key: &[u8]) -> Result<String, Error> {
    let ct = public
        .encrypt(&mut rng(), Oaep::<Sha256>::new(), aes_key)
        .map_err(|e| Error::Crypto(format!("RSA-OAEP encrypt: {e}")))?;
    Ok(STANDARD.encode(ct))
}

/// Server side of the scheme: AES-256 in `mode` with a random IV prepended (base64 output).
#[cfg_attr(not(feature = "mock"), allow(dead_code))]
pub(crate) fn encrypt_entry(aes_key: &[u8; 32], plain: &[u8], mode: Mode) -> Result<String, Error> {
    let mut iv = [0u8; IV_LEN];
    getrandom::fill(&mut iv).map_err(|e| Error::Crypto(format!("random IV: {e}")))?;
    let mut buf = plain.to_vec();
    match mode {
        Mode::Ctr => {
            ctr::Ctr128BE::<aes::Aes256>::new(aes_key.into(), &iv.into()).apply_keystream(&mut buf)
        }
        Mode::Cfb => {
            cfb_mode::Encryptor::<aes::Aes256>::new(aes_key.into(), &iv.into()).encrypt(&mut buf)
        }
    }
    let mut out = iv.to_vec();
    out.extend_from_slice(&buf);
    Ok(STANDARD.encode(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::DecodePublicKey;

    #[test]
    fn rsa_oaep_and_aes_cfb_roundtrip() {
        let key = generate_key().unwrap();
        let pem = STANDARD.decode(public_key_field(&key).unwrap()).unwrap();
        let pem = String::from_utf8(pem).unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----"), "{pem}");
        let public = PublicKey::from_public_key_pem(&pem).unwrap();

        let aes_key = *b"0123456789abcdef0123456789abcdef";
        let wrapped = encrypt_aes_key(&public, &aes_key).unwrap();
        assert_eq!(decrypt_aes_key(&key, &wrapped).unwrap(), aes_key);

        let plain = br#"{"protocol":"dns","unique-id":"x","raw-request":"longer than one block"}"#;
        for mode in [Mode::Ctr, Mode::Cfb] {
            let entry = encrypt_entry(&aes_key, plain, mode).unwrap();
            assert_eq!(
                decrypt_entry(&aes_key, &entry, mode).unwrap(),
                plain,
                "{mode:?}"
            );
        }
    }

    #[test]
    fn modes_match_nist_vectors() {
        // NIST SP 800-38A F.5.5 CTR-AES256 and F.3.17 CFB128-AES256, two blocks each.
        let key: [u8; 32] =
            hex_bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let plain: [u8; 32] =
            hex_bytes("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let cases = [
            (
                Mode::Ctr,
                "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
                "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5",
            ),
            (
                Mode::Cfb,
                "000102030405060708090a0b0c0d0e0f",
                "dc7e84bfda79164b7ecd8486985d386039ffed143b28b1c832113c6331e5407b",
            ),
        ];
        for (mode, iv, ct) in cases {
            let mut raw = hex_bytes::<16>(iv).to_vec();
            raw.extend_from_slice(&hex_bytes::<32>(ct));
            let got = decrypt_entry(&key, &STANDARD.encode(raw), mode).unwrap();
            assert_eq!(got, plain, "{mode:?}");
        }
    }

    #[test]
    fn rejects_bad_entries() {
        let key = [7u8; 32];
        assert!(matches!(
            decrypt_entry(&key, "!!", Mode::Ctr),
            Err(Error::Decode(_))
        ));
        assert!(matches!(
            decrypt_entry(&key, &STANDARD.encode([0u8; 4]), Mode::Ctr),
            Err(Error::Decode(_))
        ));
        assert!(matches!(
            decrypt_entry(&[0u8; 5], &STANDARD.encode([0u8; 20]), Mode::Cfb),
            Err(Error::Crypto(_))
        ));
        let rsa = generate_key().unwrap();
        assert!(matches!(
            decrypt_aes_key(&rsa, &STANDARD.encode([1u8; 256])),
            Err(Error::Crypto(_))
        ));
    }

    fn hex_bytes<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }
}

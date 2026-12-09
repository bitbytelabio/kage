//! Hash, MAC, cipher, TOTP and JWT helpers of the script stdlib. Bad input throws.

use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
use base64::Engine as _;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hmac::{Hmac, Mac};
use md5::Md5;
use rhai::{Blob, Dynamic, Engine, INT, Map};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::stdlib::{BASE64_URL, Fallible, json_compact, with_bytes};

/// Longest output of `random_bytes`.
const MAX_RANDOM_BYTES: INT = 4096;

pub(crate) fn register(engine: &mut Engine) {
    engine
        .register_fn("md5", |data: Dynamic| digest::<Md5>(&data, "md5"))
        .register_fn("md5_hex", |data: Dynamic| {
            digest::<Md5>(&data, "md5_hex").map(hex::encode)
        })
        .register_fn("sha1", |data: Dynamic| digest::<Sha1>(&data, "sha1"))
        .register_fn("sha1_hex", |data: Dynamic| {
            digest::<Sha1>(&data, "sha1_hex").map(hex::encode)
        })
        .register_fn("sha512", |data: Dynamic| digest::<Sha512>(&data, "sha512"))
        .register_fn("sha512_hex", |data: Dynamic| {
            digest::<Sha512>(&data, "sha512_hex").map(hex::encode)
        })
        .register_fn("hmac_sha1", |key: Dynamic, data: Dynamic| {
            hmac_dyn::<Hmac<Sha1>>(&key, &data, "hmac_sha1")
        })
        .register_fn("hmac_sha1_hex", |key: Dynamic, data: Dynamic| {
            hmac_dyn::<Hmac<Sha1>>(&key, &data, "hmac_sha1_hex").map(hex::encode)
        })
        .register_fn("hmac_sha512", |key: Dynamic, data: Dynamic| {
            hmac_dyn::<Hmac<Sha512>>(&key, &data, "hmac_sha512")
        })
        .register_fn("hmac_sha512_hex", |key: Dynamic, data: Dynamic| {
            hmac_dyn::<Hmac<Sha512>>(&key, &data, "hmac_sha512_hex").map(hex::encode)
        })
        .register_fn(
            "aes_gcm_encrypt",
            |key: Dynamic, nonce: Dynamic, plaintext: Dynamic, aad: Dynamic| {
                aes_gcm(&key, &nonce, &plaintext, &aad, true, "aes_gcm_encrypt")
            },
        )
        .register_fn(
            "aes_gcm_decrypt",
            |key: Dynamic, nonce: Dynamic, data: Dynamic, aad: Dynamic| {
                aes_gcm(&key, &nonce, &data, &aad, false, "aes_gcm_decrypt")
            },
        )
        .register_fn(
            "aes_cbc_encrypt",
            |key: Dynamic, iv: Dynamic, plaintext: Dynamic| {
                aes_cbc(&key, &iv, &plaintext, true, "aes_cbc_encrypt")
            },
        )
        .register_fn(
            "aes_cbc_decrypt",
            |key: Dynamic, iv: Dynamic, data: Dynamic| {
                aes_cbc(&key, &iv, &data, false, "aes_cbc_decrypt")
            },
        )
        .register_fn("random_bytes", random_bytes)
        .register_fn("base32_encode", |data: Dynamic| {
            with_bytes(&data, "base32_encode", |b| data_encoding::BASE32.encode(b))
        })
        .register_fn("base32_decode", |text: &str| {
            base32_decode(text, "base32_decode")
        })
        .register_fn("unix_time", unix_time)
        .register_fn("totp", |secret: &str| totp(secret, &Map::new()))
        .register_fn("totp", |secret: &str, opts: Map| totp(secret, &opts))
        .register_fn("jwt_decode", jwt_decode)
        .register_fn("jwt_sign", jwt_sign);
}

fn digest<D: Digest>(data: &Dynamic, func: &str) -> Fallible<Blob> {
    with_bytes(data, func, |b| D::digest(b).to_vec())
}

/// MAC of `data` under `key`; HMAC takes any key length.
pub(crate) fn hmac_dyn<M: Mac + KeyInit>(
    key: &Dynamic,
    data: &Dynamic,
    func: &str,
) -> Fallible<Blob> {
    let mut mac = with_bytes(key, func, <M as KeyInit>::new_from_slice)?
        .map_err(|e| format!("{func}: {e}"))?;
    with_bytes(data, func, |b| mac.update(b))?;
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hmac_raw<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Vec<u8> {
    // HMAC accepts keys of any length, so this never fails.
    let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn bytes(value: &Dynamic, func: &str) -> Fallible<Vec<u8>> {
    with_bytes(value, func, <[u8]>::to_vec)
}

/// AES-GCM with a 12-byte nonce; the ciphertext carries the 16-byte tag at its end.
fn aes_gcm(
    key: &Dynamic,
    nonce: &Dynamic,
    data: &Dynamic,
    aad: &Dynamic,
    encrypt: bool,
    func: &str,
) -> Fallible<Blob> {
    let key = bytes(key, func)?;
    let nonce = bytes(nonce, func)?;
    let data = bytes(data, func)?;
    let aad = bytes(aad, func)?;
    if nonce.len() != 12 {
        return Err(format!("{func}: nonce must be 12 bytes").into());
    }
    let payload = Payload {
        msg: &data,
        aad: &aad,
    };
    let out = match key.len() {
        16 => {
            let cipher = Aes128Gcm::new_from_slice(&key).map_err(|e| format!("{func}: {e}"))?;
            let nonce = aes_gcm::Nonce::try_from(nonce.as_slice())
                .map_err(|_| format!("{func}: nonce must be 12 bytes"))?;
            if encrypt {
                cipher.encrypt(&nonce, payload)
            } else {
                cipher.decrypt(&nonce, payload)
            }
        }
        32 => {
            let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("{func}: {e}"))?;
            let nonce = aes_gcm::Nonce::try_from(nonce.as_slice())
                .map_err(|_| format!("{func}: nonce must be 12 bytes"))?;
            if encrypt {
                cipher.encrypt(&nonce, payload)
            } else {
                cipher.decrypt(&nonce, payload)
            }
        }
        _ => return Err(format!("{func}: key must be 16 or 32 bytes").into()),
    };
    out.map_err(|_| {
        if encrypt {
            format!("{func}: encryption failed").into()
        } else {
            format!("{func}: authentication failed").into()
        }
    })
}

/// AES-CBC with PKCS#7 padding.
fn aes_cbc(
    key: &Dynamic,
    iv: &Dynamic,
    data: &Dynamic,
    encrypt: bool,
    func: &str,
) -> Fallible<Blob> {
    fn run<C: cbc::cipher::BlockCipherEncrypt + cbc::cipher::BlockCipherDecrypt + KeyInit>(
        key: &[u8],
        iv: &[u8],
        data: &[u8],
        encrypt: bool,
        func: &str,
    ) -> Fallible<Blob>
    where
        cbc::Encryptor<C>: KeyIvInit + BlockModeEncrypt,
        cbc::Decryptor<C>: KeyIvInit + BlockModeDecrypt,
    {
        if encrypt {
            let enc = cbc::Encryptor::<C>::new_from_slices(key, iv)
                .map_err(|e| format!("{func}: {e}"))?;
            Ok(enc.encrypt_padded_vec::<Pkcs7>(data))
        } else {
            let dec = cbc::Decryptor::<C>::new_from_slices(key, iv)
                .map_err(|e| format!("{func}: {e}"))?;
            dec.decrypt_padded_vec::<Pkcs7>(data)
                .map_err(|_| format!("{func}: bad padding").into())
        }
    }
    let key = bytes(key, func)?;
    let iv = bytes(iv, func)?;
    let data = bytes(data, func)?;
    if iv.len() != 16 {
        return Err(format!("{func}: iv must be 16 bytes").into());
    }
    match key.len() {
        16 => run::<aes::Aes128>(&key, &iv, &data, encrypt, func),
        24 => run::<aes::Aes192>(&key, &iv, &data, encrypt, func),
        32 => run::<aes::Aes256>(&key, &iv, &data, encrypt, func),
        _ => Err(format!("{func}: key must be 16, 24 or 32 bytes").into()),
    }
}

fn random_bytes(n: INT) -> Fallible<Blob> {
    if !(0..=MAX_RANDOM_BYTES).contains(&n) {
        return Err("random_bytes: length must be 0..=4096".into());
    }
    let mut out = vec![0u8; usize::try_from(n).unwrap_or_default()];
    getrandom::fill(&mut out).map_err(|e| format!("random_bytes: {e}"))?;
    Ok(out)
}

/// RFC 4648 base32, any case, whitespace ignored, padding optional.
fn base32_decode(text: &str, func: &str) -> Fallible<Blob> {
    let mut norm: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    while !norm.len().is_multiple_of(8) {
        norm.push('=');
    }
    data_encoding::BASE32
        .decode(norm.as_bytes())
        .map_err(|e| format!("{func}: {e}").into())
}

fn unix_time() -> INT {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| INT::try_from(d.as_secs()).unwrap_or(INT::MAX))
}

/// RFC 6238 code of `secret_b32`. Options: `digits` (6..=8), `period` (seconds), `algorithm`
/// (`SHA1`, `SHA256`, `SHA512`) and `time` (unix seconds; now by default).
fn totp(secret_b32: &str, opts: &Map) -> Fallible<String> {
    let int_opt = |name: &str, default: INT| -> Fallible<INT> {
        match opts.get(name) {
            None => Ok(default),
            Some(v) => v
                .as_int()
                .map_err(|t| format!("totp: {name} must be an integer, got {t}").into()),
        }
    };
    let digits = int_opt("digits", 6)?;
    if !(6..=8).contains(&digits) {
        return Err("totp: digits must be 6..=8".into());
    }
    let period = int_opt("period", 30)?;
    if period <= 0 {
        return Err("totp: period must be positive".into());
    }
    let time = int_opt("time", unix_time())?;
    let time = u64::try_from(time).map_err(|_| "totp: time must not be negative")?;
    let algorithm = match opts.get("algorithm") {
        None => "SHA1".to_owned(),
        Some(v) => v
            .clone()
            .into_string()
            .map_err(|t| format!("totp: algorithm must be a string, got {t}"))?
            .to_ascii_uppercase(),
    };
    let key = base32_decode(secret_b32, "totp").map_err(|_| "totp: secret is not valid base32")?;
    let counter = (time / period.unsigned_abs()).to_be_bytes();
    let h = match algorithm.as_str() {
        "SHA1" => hmac_raw::<Hmac<Sha1>>(&key, &counter),
        "SHA256" => hmac_raw::<Hmac<Sha256>>(&key, &counter),
        "SHA512" => hmac_raw::<Hmac<Sha512>>(&key, &counter),
        other => {
            return Err(
                format!("totp: unsupported algorithm {other} (SHA1, SHA256, SHA512)").into(),
            );
        }
    };
    let o = usize::from(h[h.len() - 1] & 0x0f);
    let bin = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    let digits = u32::try_from(digits).unwrap_or(6);
    Ok(format!(
        "{:0width$}",
        bin % 10u32.pow(digits),
        width = digits as usize
    ))
}

/// Splits a JWT without verifying it.
fn jwt_decode(token: &str) -> Fallible<Map> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    let [header, payload, signature] = parts.as_slice() else {
        return Err("jwt_decode: expected three dot-separated parts".into());
    };
    let json_part = |part: &str, name: &str| -> Fallible<Dynamic> {
        let raw = BASE64_URL
            .decode(part)
            .map_err(|e| format!("jwt_decode: {name}: {e}"))?;
        serde_json::from_slice(&raw).map_err(|e| format!("jwt_decode: {name}: {e}").into())
    };
    let mut out = Map::new();
    out.insert("header".into(), json_part(header, "header")?);
    out.insert("payload".into(), json_part(payload, "payload")?);
    let sig = BASE64_URL
        .decode(signature)
        .map_err(|e| format!("jwt_decode: signature: {e}"))?;
    out.insert("signature".into(), Dynamic::from_blob(sig));
    out.insert("signing_input".into(), format!("{header}.{payload}").into());
    Ok(out)
}

/// Signs `header` and `payload` with the HMAC named by `header.alg`, or none.
fn jwt_sign(header: Map, payload: Map, key: Dynamic) -> Fallible<String> {
    let alg = match header.get("alg") {
        None => return Err("jwt_sign: header.alg is required".into()),
        Some(v) => v
            .clone()
            .into_string()
            .map_err(|_| "jwt_sign: header.alg is required")?,
    };
    let head = BASE64_URL.encode(json_compact(&Dynamic::from_map(header), "jwt_sign")?);
    let body = BASE64_URL.encode(json_compact(&Dynamic::from_map(payload), "jwt_sign")?);
    let signing_input = format!("{head}.{body}");
    let data = Dynamic::from(signing_input.clone());
    let sig = match alg.as_str() {
        "HS256" => hmac_dyn::<Hmac<Sha256>>(&key, &data, "jwt_sign")?,
        "HS384" => hmac_dyn::<Hmac<Sha384>>(&key, &data, "jwt_sign")?,
        "HS512" => hmac_dyn::<Hmac<Sha512>>(&key, &data, "jwt_sign")?,
        a if a.eq_ignore_ascii_case("none") => Vec::new(),
        other => {
            return Err(
                format!("jwt_sign: unsupported alg {other} (HS256, HS384, HS512, none)").into(),
            );
        }
    };
    Ok(format!("{signing_input}.{}", BASE64_URL.encode(sig)))
}

//! Hash, MAC, cipher, TOTP and JWT helpers of the script stdlib. Bad input throws.

use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
use aws_lc_rs::{aead as lc_aead, hkdf as lc_hkdf};
use base64::Engine as _;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit,
    StreamCipher,
};
use hmac::{Hmac, Mac};
use md5::Md5;
use rhai::{Blob, Dynamic, Engine, INT, Map};
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};

use crate::stdlib::{BASE64_URL, Fallible, json_compact, with_bytes, with_text};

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
            "chacha20_poly1305_encrypt",
            |key: Dynamic, nonce: Dynamic, plaintext: Dynamic, aad: Dynamic| {
                chacha20_poly1305(
                    &key,
                    &nonce,
                    &plaintext,
                    &aad,
                    true,
                    "chacha20_poly1305_encrypt",
                )
            },
        )
        .register_fn(
            "chacha20_poly1305_decrypt",
            |key: Dynamic, nonce: Dynamic, data: Dynamic, aad: Dynamic| {
                chacha20_poly1305(
                    &key,
                    &nonce,
                    &data,
                    &aad,
                    false,
                    "chacha20_poly1305_decrypt",
                )
            },
        )
        .register_fn(
            "hkdf",
            |ikm: Dynamic, salt: Dynamic, info: Dynamic, len: INT| {
                hkdf(&ikm, &salt, &info, len, "sha256")
            },
        )
        .register_fn(
            "hkdf",
            |ikm: Dynamic, salt: Dynamic, info: Dynamic, len: INT, alg: &str| {
                hkdf(&ikm, &salt, &info, len, alg)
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
        .register_fn("base32_encode", |data: Dynamic| -> Fallible<String> {
            with_bytes(&data, "base32_encode", |b| {
                if data_encoding::BASE32.encode_len(b.len()) > crate::engine::MAX_DATA_BYTES {
                    return Err(crate::codec::too_large());
                }
                Ok(data_encoding::BASE32.encode(b))
            })?
        })
        .register_fn("base32_decode", |data: Dynamic| -> Fallible<Blob> {
            with_text(&data, "base32_decode", |t| {
                base32_decode_with(&data_encoding::BASE32, t, "base32_decode")
            })?
        })
        .register_fn("unix_time", unix_time)
        .register_fn("totp", |secret: &str| totp(secret, &Map::new()))
        .register_fn("totp", |secret: &str, opts: Map| totp(secret, &opts))
        .register_fn("jwt_decode", |data: Dynamic| -> Fallible<Map> {
            with_text(&data, "jwt_decode", jwt_decode)?
        })
        .register_fn("jwt_sign", jwt_sign)
        .register_fn("hash", |data: Dynamic, alg: &str| hash(&data, alg))
        .register_fn("hmac", |key: Dynamic, data: Dynamic, alg: &str| {
            hmac(&key, &data, alg)
        })
        .register_fn("aes_ecb_encrypt", |key: Dynamic, data: Dynamic| {
            aes_ecb(&key, &data, true, "aes_ecb_encrypt")
        })
        .register_fn("aes_ecb_decrypt", |key: Dynamic, data: Dynamic| {
            aes_ecb(&key, &data, false, "aes_ecb_decrypt")
        })
        .register_fn(
            "aes_ctr_encrypt",
            |key: Dynamic, iv: Dynamic, data: Dynamic| aes_ctr(&key, &iv, &data, "aes_ctr_encrypt"),
        )
        .register_fn(
            "aes_ctr_decrypt",
            |key: Dynamic, iv: Dynamic, data: Dynamic| aes_ctr(&key, &iv, &data, "aes_ctr_decrypt"),
        )
        .register_fn(
            "aes_cfb_encrypt",
            |key: Dynamic, iv: Dynamic, data: Dynamic| {
                aes_cfb(&key, &iv, &data, true, "aes_cfb_encrypt")
            },
        )
        .register_fn(
            "aes_cfb_decrypt",
            |key: Dynamic, iv: Dynamic, data: Dynamic| {
                aes_cfb(&key, &iv, &data, false, "aes_cfb_decrypt")
            },
        )
        .register_fn(
            "des_cbc_encrypt",
            |key: Dynamic, iv: Dynamic, data: Dynamic| {
                des_cbc(&key, &iv, &data, true, "des_cbc_encrypt")
            },
        )
        .register_fn(
            "des_cbc_decrypt",
            |key: Dynamic, iv: Dynamic, data: Dynamic| {
                des_cbc(&key, &iv, &data, false, "des_cbc_decrypt")
            },
        )
        .register_fn("des_ecb_encrypt", |key: Dynamic, data: Dynamic| {
            des_ecb(&key, &data, true, "des_ecb_encrypt")
        })
        .register_fn("des_ecb_decrypt", |key: Dynamic, data: Dynamic| {
            des_ecb(&key, &data, false, "des_ecb_decrypt")
        })
        .register_fn("rc4", |key: Dynamic, data: Dynamic| rc4(&key, &data))
        .register_fn("xor", |key: Dynamic, data: Dynamic| xor(&key, &data));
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

pub(crate) fn bytes(value: &Dynamic, func: &str) -> Fallible<Vec<u8>> {
    with_bytes(value, func, <[u8]>::to_vec)
}

/// ChaCha20-Poly1305 (RFC 8439) with a 12-byte nonce; the ciphertext carries the 16-byte tag at
/// its end, as with AES-GCM.
fn chacha20_poly1305(
    key: &Dynamic,
    nonce: &Dynamic,
    data: &Dynamic,
    aad: &Dynamic,
    encrypt: bool,
    func: &str,
) -> Fallible<Blob> {
    let key = bytes(key, func)?;
    let nonce = bytes(nonce, func)?;
    let mut buf = bytes(data, func)?;
    let aad = bytes(aad, func)?;
    let key = lc_aead::UnboundKey::new(&lc_aead::CHACHA20_POLY1305, &key)
        .map(lc_aead::LessSafeKey::new)
        .map_err(|_| format!("{func}: key must be 32 bytes"))?;
    let nonce = lc_aead::Nonce::try_assume_unique_for_key(&nonce)
        .map_err(|_| format!("{func}: nonce must be 12 bytes"))?;
    let aad = lc_aead::Aad::from(aad);
    if encrypt {
        key.seal_in_place_append_tag(nonce, aad, &mut buf)
            .map_err(|_| format!("{func}: encryption failed"))?;
    } else {
        let plain_len = key
            .open_in_place(nonce, aad, &mut buf)
            .map_err(|_| format!("{func}: authentication failed"))?
            .len();
        buf.truncate(plain_len);
    }
    Ok(buf)
}

/// Output length of an HKDF expansion.
struct HkdfLen(usize);

impl lc_hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// RFC 5869 HKDF (extract, then expand) over the digest named by `alg`. An empty salt is the
/// RFC's absent salt.
fn hkdf(ikm: &Dynamic, salt: &Dynamic, info: &Dynamic, len: INT, alg: &str) -> Fallible<Blob> {
    const F: &str = "hkdf";
    let (algorithm, hash_len) = match normalize_alg(alg).as_str() {
        "sha1" => (lc_hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY, 20),
        "sha256" => (lc_hkdf::HKDF_SHA256, 32),
        "sha384" => (lc_hkdf::HKDF_SHA384, 48),
        "sha512" => (lc_hkdf::HKDF_SHA512, 64),
        _ => {
            return Err(format!(
                "hkdf: unsupported algorithm {alg} (sha1, sha256, sha384, sha512)"
            )
            .into());
        }
    };
    let max = 255 * hash_len;
    let len = usize::try_from(len)
        .ok()
        .filter(|n| (1..=max).contains(n))
        .ok_or_else(|| format!("hkdf: length must be 1..={max}"))?;
    let ikm = bytes(ikm, F)?;
    let salt = bytes(salt, F)?;
    let info = bytes(info, F)?;
    let mut out = vec![0u8; len];
    lc_hkdf::Salt::new(algorithm, &salt)
        .extract(&ikm)
        .expand(&[info.as_slice()], HkdfLen(len))
        .and_then(|okm| okm.fill(&mut out))
        .map_err(|_| format!("hkdf: length must be 1..={max}"))?;
    Ok(out)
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
    let key = bytes(key, func)?;
    let iv = bytes(iv, func)?;
    let data = bytes(data, func)?;
    check_iv(&iv, 16, func)?;
    match key.len() {
        16 => cbc_run::<aes::Aes128>(&key, &iv, &data, encrypt, func),
        24 => cbc_run::<aes::Aes192>(&key, &iv, &data, encrypt, func),
        32 => cbc_run::<aes::Aes256>(&key, &iv, &data, encrypt, func),
        _ => Err(aes_key_error(func)),
    }
}

fn check_iv(iv: &[u8], len: usize, func: &str) -> Fallible<()> {
    if iv.len() == len {
        Ok(())
    } else {
        Err(format!("{func}: iv must be {len} bytes").into())
    }
}

fn aes_key_error(func: &str) -> Box<rhai::EvalAltResult> {
    format!("{func}: key must be 16, 24 or 32 bytes").into()
}

fn des_key_error(func: &str) -> Box<rhai::EvalAltResult> {
    format!("{func}: key must be 8, 16 or 24 bytes").into()
}

/// CBC with PKCS#7 padding over block cipher `C`.
fn cbc_run<C: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit>(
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
        let enc =
            cbc::Encryptor::<C>::new_from_slices(key, iv).map_err(|e| format!("{func}: {e}"))?;
        Ok(enc.encrypt_padded_vec::<Pkcs7>(data))
    } else {
        let dec =
            cbc::Decryptor::<C>::new_from_slices(key, iv).map_err(|e| format!("{func}: {e}"))?;
        dec.decrypt_padded_vec::<Pkcs7>(data)
            .map_err(|_| format!("{func}: bad padding").into())
    }
}

/// ECB with PKCS#7 padding over block cipher `C`.
fn ecb_run<C: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit>(
    key: &[u8],
    data: &[u8],
    encrypt: bool,
    func: &str,
) -> Fallible<Blob>
where
    ecb::Encryptor<C>: KeyInit + BlockModeEncrypt,
    ecb::Decryptor<C>: KeyInit + BlockModeDecrypt,
{
    if encrypt {
        let enc = <ecb::Encryptor<C> as KeyInit>::new_from_slice(key)
            .map_err(|e| format!("{func}: {e}"))?;
        Ok(enc.encrypt_padded_vec::<Pkcs7>(data))
    } else {
        let dec = <ecb::Decryptor<C> as KeyInit>::new_from_slice(key)
            .map_err(|e| format!("{func}: {e}"))?;
        dec.decrypt_padded_vec::<Pkcs7>(data)
            .map_err(|_| format!("{func}: bad padding").into())
    }
}

/// AES-ECB with PKCS#7 padding.
fn aes_ecb(key: &Dynamic, data: &Dynamic, encrypt: bool, func: &str) -> Fallible<Blob> {
    let key = bytes(key, func)?;
    let data = bytes(data, func)?;
    match key.len() {
        16 => ecb_run::<aes::Aes128>(&key, &data, encrypt, func),
        24 => ecb_run::<aes::Aes192>(&key, &data, encrypt, func),
        32 => ecb_run::<aes::Aes256>(&key, &data, encrypt, func),
        _ => Err(aes_key_error(func)),
    }
}

/// AES-CTR with a 128-bit big-endian counter; encryption and decryption are the same.
fn aes_ctr(key: &Dynamic, iv: &Dynamic, data: &Dynamic, func: &str) -> Fallible<Blob> {
    let key = bytes(key, func)?;
    let iv = bytes(iv, func)?;
    let mut buf = bytes(data, func)?;
    check_iv(&iv, 16, func)?;
    let applied = match key.len() {
        16 => ctr::Ctr128BE::<aes::Aes128>::new_from_slices(&key, &iv)
            .map(|mut c| c.apply_keystream(&mut buf)),
        24 => ctr::Ctr128BE::<aes::Aes192>::new_from_slices(&key, &iv)
            .map(|mut c| c.apply_keystream(&mut buf)),
        32 => ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&key, &iv)
            .map(|mut c| c.apply_keystream(&mut buf)),
        _ => return Err(aes_key_error(func)),
    };
    applied.map_err(|e| format!("{func}: {e}"))?;
    Ok(buf)
}

/// AES-CFB-128 without padding.
fn aes_cfb(
    key: &Dynamic,
    iv: &Dynamic,
    data: &Dynamic,
    encrypt: bool,
    func: &str,
) -> Fallible<Blob> {
    let key = bytes(key, func)?;
    let iv = bytes(iv, func)?;
    let mut buf = bytes(data, func)?;
    check_iv(&iv, 16, func)?;
    let applied = match (key.len(), encrypt) {
        (16, true) => cfb_mode::Encryptor::<aes::Aes128>::new_from_slices(&key, &iv)
            .map(|c| c.encrypt(&mut buf)),
        (24, true) => cfb_mode::Encryptor::<aes::Aes192>::new_from_slices(&key, &iv)
            .map(|c| c.encrypt(&mut buf)),
        (32, true) => cfb_mode::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv)
            .map(|c| c.encrypt(&mut buf)),
        (16, false) => cfb_mode::Decryptor::<aes::Aes128>::new_from_slices(&key, &iv)
            .map(|c| c.decrypt(&mut buf)),
        (24, false) => cfb_mode::Decryptor::<aes::Aes192>::new_from_slices(&key, &iv)
            .map(|c| c.decrypt(&mut buf)),
        (32, false) => cfb_mode::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv)
            .map(|c| c.decrypt(&mut buf)),
        _ => return Err(aes_key_error(func)),
    };
    applied.map_err(|e| format!("{func}: {e}"))?;
    Ok(buf)
}

/// DES (8-byte key) or 3DES (16 or 24 bytes) in CBC mode with PKCS#7 padding.
fn des_cbc(
    key: &Dynamic,
    iv: &Dynamic,
    data: &Dynamic,
    encrypt: bool,
    func: &str,
) -> Fallible<Blob> {
    let key = bytes(key, func)?;
    let iv = bytes(iv, func)?;
    let data = bytes(data, func)?;
    check_iv(&iv, 8, func)?;
    match key.len() {
        8 => cbc_run::<des::Des>(&key, &iv, &data, encrypt, func),
        16 => cbc_run::<des::TdesEde2>(&key, &iv, &data, encrypt, func),
        24 => cbc_run::<des::TdesEde3>(&key, &iv, &data, encrypt, func),
        _ => Err(des_key_error(func)),
    }
}

/// DES or 3DES in ECB mode with PKCS#7 padding.
fn des_ecb(key: &Dynamic, data: &Dynamic, encrypt: bool, func: &str) -> Fallible<Blob> {
    let key = bytes(key, func)?;
    let data = bytes(data, func)?;
    match key.len() {
        8 => ecb_run::<des::Des>(&key, &data, encrypt, func),
        16 => ecb_run::<des::TdesEde2>(&key, &data, encrypt, func),
        24 => ecb_run::<des::TdesEde3>(&key, &data, encrypt, func),
        _ => Err(des_key_error(func)),
    }
}

/// RC4 keystream XORed into `data`; the key is 1..=256 bytes.
fn rc4(key: &Dynamic, data: &Dynamic) -> Fallible<Blob> {
    let key = bytes(key, "rc4")?;
    let mut buf = bytes(data, "rc4")?;
    if !(1..=256).contains(&key.len()) {
        return Err("rc4: key must be 1..=256 bytes".into());
    }
    let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, usize::from(j));
    }
    let (mut i, mut j) = (0u8, 0u8);
    for b in &mut buf {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[usize::from(i)]);
        s.swap(usize::from(i), usize::from(j));
        *b ^= s[usize::from(s[usize::from(i)].wrapping_add(s[usize::from(j)]))];
    }
    Ok(buf)
}

/// `data` XORed with `key` repeated.
fn xor(key: &Dynamic, data: &Dynamic) -> Fallible<Blob> {
    let key = bytes(key, "xor")?;
    if key.is_empty() {
        return Err("xor: key must not be empty".into());
    }
    with_bytes(data, "xor", |b| {
        b.iter()
            .zip(key.iter().cycle())
            .map(|(d, k)| d ^ k)
            .collect()
    })
}

/// Lowercase `alg` without `-`, `_` and `/`, so `SHA-512/256` is `sha512256`.
pub(crate) fn normalize_alg(alg: &str) -> String {
    alg.chars()
        .filter(|c| !matches!(c, '-' | '_' | '/'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Digest or checksum of `data` named by `alg`.
fn hash(data: &Dynamic, alg: &str) -> Fallible<Blob> {
    const F: &str = "hash";
    match normalize_alg(alg).as_str() {
        "md4" => digest::<md4::Md4>(data, F),
        "md5" => digest::<Md5>(data, F),
        "sha1" => digest::<Sha1>(data, F),
        "sha224" => digest::<Sha224>(data, F),
        "sha256" => digest::<Sha256>(data, F),
        "sha384" => digest::<Sha384>(data, F),
        "sha512" => digest::<Sha512>(data, F),
        "sha512224" => digest::<Sha512_224>(data, F),
        "sha512256" => digest::<Sha512_256>(data, F),
        "sha3224" => digest::<sha3::Sha3_224>(data, F),
        "sha3256" => digest::<sha3::Sha3_256>(data, F),
        "sha3384" => digest::<sha3::Sha3_384>(data, F),
        "sha3512" => digest::<sha3::Sha3_512>(data, F),
        "keccak256" => digest::<sha3::Keccak256>(data, F),
        "ripemd160" => digest::<ripemd::Ripemd160>(data, F),
        "blake2b" => digest::<blake2::Blake2b512>(data, F),
        "blake2s" => digest::<blake2::Blake2s256>(data, F),
        "crc32" => with_bytes(data, F, |b| crc32fast::hash(b).to_be_bytes().to_vec()),
        "adler32" => with_bytes(data, F, |b| adler32(b).to_be_bytes().to_vec()),
        _ => Err(format!("hash: unsupported algorithm {alg}").into()),
    }
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    // 5552 bytes is the longest run before `b` can overflow a u32.
    for chunk in data.chunks(5552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    b << 16 | a
}

/// HMAC of `data` under `key` with the digest named by `alg`.
fn hmac(key: &Dynamic, data: &Dynamic, alg: &str) -> Fallible<Blob> {
    const F: &str = "hmac";
    match normalize_alg(alg).as_str() {
        "md5" => hmac_dyn::<Hmac<Md5>>(key, data, F),
        "sha1" => hmac_dyn::<Hmac<Sha1>>(key, data, F),
        "sha224" => hmac_dyn::<Hmac<Sha224>>(key, data, F),
        "sha256" => hmac_dyn::<Hmac<Sha256>>(key, data, F),
        "sha384" => hmac_dyn::<Hmac<Sha384>>(key, data, F),
        "sha512" => hmac_dyn::<Hmac<Sha512>>(key, data, F),
        _ => Err(format!("hmac: unsupported algorithm {alg}").into()),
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

/// RFC 4648 base32 in `enc`'s alphabet, any case, whitespace ignored, padding optional.
pub(crate) fn base32_decode_with(
    enc: &data_encoding::Encoding,
    text: &str,
    func: &str,
) -> Fallible<Blob> {
    let mut norm: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    while !norm.len().is_multiple_of(8) {
        norm.push('=');
    }
    enc.decode(norm.as_bytes())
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
    let key = base32_decode_with(&data_encoding::BASE32, secret_b32, "totp")
        .map_err(|_| "totp: secret is not valid base32")?;
    let alg = kage_vault::otp::Algorithm::parse(&algorithm)
        .ok_or_else(|| format!("totp: unsupported algorithm {algorithm} (SHA1, SHA256, SHA512)"))?;
    let digits = u32::try_from(digits).unwrap_or(6);
    Ok(kage_vault::otp::totp(
        alg,
        &key,
        i64::try_from(time).unwrap_or(i64::MAX),
        period.unsigned_abs(),
        0,
        digits,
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

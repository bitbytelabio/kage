//! Public-key helpers of the script stdlib: RSA encryption and signature checks, ECDSA and
//! Ed25519 signing. Keys are PEM text, or DER bytes passed as a BLOB. Bad input throws; a
//! signature that does not verify is `false`.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self as lc_sig, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair};
use rhai::{Blob, Dynamic, Engine, Map};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use rsa::{Oaep, PublicKey};
use sha1::Sha1;
use sha2::digest::{Digest, FixedOutputReset};
use sha2::{Sha224, Sha256, Sha384, Sha512};

use crate::crypto::{bytes, normalize_alg};
use crate::stdlib::Fallible;

/// ECDSA signing algorithms with ASN.1 DER signatures, tried in order; the curve picks the hash.
static ECDSA_DER: [&EcdsaSigningAlgorithm; 4] = [
    &lc_sig::ECDSA_P256_SHA256_ASN1_SIGNING,
    &lc_sig::ECDSA_P384_SHA384_ASN1_SIGNING,
    &lc_sig::ECDSA_P521_SHA512_ASN1_SIGNING,
    &lc_sig::ECDSA_P256K1_SHA256_ASN1_SIGNING,
];

/// The algorithms of [`ECDSA_DER`] with fixed-width `r ‖ s` signatures.
static ECDSA_RAW: [&EcdsaSigningAlgorithm; 4] = [
    &lc_sig::ECDSA_P256_SHA256_FIXED_SIGNING,
    &lc_sig::ECDSA_P384_SHA384_FIXED_SIGNING,
    &lc_sig::ECDSA_P521_SHA512_FIXED_SIGNING,
    &lc_sig::ECDSA_P256K1_SHA256_FIXED_SIGNING,
];

pub(crate) fn register(engine: &mut Engine) {
    engine
        .register_fn("rsa_encrypt", |key: Dynamic, data: Dynamic| {
            rsa_encrypt(&key, &data, &Map::new())
        })
        .register_fn("rsa_encrypt", |key: Dynamic, data: Dynamic, opts: Map| {
            rsa_encrypt(&key, &data, &opts)
        })
        .register_fn("rsa_verify", |key: Dynamic, data: Dynamic, sig: Dynamic| {
            rsa_verify(&key, &data, &sig, &Map::new())
        })
        .register_fn(
            "rsa_verify",
            |key: Dynamic, data: Dynamic, sig: Dynamic, opts: Map| {
                rsa_verify(&key, &data, &sig, &opts)
            },
        )
        .register_fn("ecdsa_sign", |key: Dynamic, data: Dynamic| {
            ecdsa_sign(&key, &data, &Map::new())
        })
        .register_fn("ecdsa_sign", |key: Dynamic, data: Dynamic, opts: Map| {
            ecdsa_sign(&key, &data, &opts)
        })
        .register_fn("ed25519_sign", |key: Dynamic, data: Dynamic| {
            ed25519_sign(&key, &data)
        });
}

/// A key argument as DER, with the tag of the PEM block it came from.
struct KeyInput {
    label: Option<String>,
    der: Vec<u8>,
}

/// Reads PEM text (the first block tagged one of `tags`, so a leading `EC PARAMETERS` block is
/// skipped) or DER bytes in a BLOB.
fn key_input(v: &Dynamic, func: &str, tags: &[&str]) -> Fallible<KeyInput> {
    let raw = bytes(v, func)?;
    if raw.trim_ascii_start().starts_with(b"-----BEGIN") {
        let blocks = pem::parse_many(&raw).map_err(|e| format!("{func}: bad PEM: {e}"))?;
        let found: Vec<&str> = blocks.iter().map(pem::Pem::tag).collect();
        let Some(block) = blocks.iter().find(|p| tags.contains(&p.tag())) else {
            let found = if found.is_empty() {
                "none".to_owned()
            } else {
                found.join(", ")
            };
            return Err(format!(
                "{func}: expected a {} PEM block, found {found}",
                tags.join(" or ")
            )
            .into());
        };
        return Ok(KeyInput {
            label: Some(block.tag().to_owned()),
            der: block.contents().to_vec(),
        });
    }
    if v.is_string() {
        return Err(format!(
            "{func}: a key string must be PEM; pass DER keys and raw seeds as a BLOB \
             (base64_decode or hex_decode them first)"
        )
        .into());
    }
    Ok(KeyInput {
        label: None,
        der: raw,
    })
}

/// Fails on an option outside `known`, so a misspelt option does not fall back to a default.
fn check_opts(opts: &Map, known: &[&str], func: &str) -> Fallible<()> {
    match opts.keys().find(|k| !known.contains(&k.as_str())) {
        Some(k) => Err(format!("{func}: unknown option {k} ({})", known.join(", ")).into()),
        None => Ok(()),
    }
}

/// A string option, lowercased.
fn str_opt(opts: &Map, name: &str, func: &str) -> Fallible<Option<String>> {
    opts.get(name)
        .map(|v| {
            v.clone()
                .into_string()
                .map(|s| s.to_ascii_lowercase())
                .map_err(|_| format!("{func}: {name} must be a string").into())
        })
        .transpose()
}

/// A digest RSA padding can use.
#[derive(Clone, Copy)]
enum RsaHash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

/// The digest named by option `name`, or `default` when it is absent.
fn hash_opt(opts: &Map, name: &str, default: RsaHash, func: &str) -> Fallible<RsaHash> {
    let Some(h) = str_opt(opts, name, func)? else {
        return Ok(default);
    };
    Ok(match normalize_alg(&h).as_str() {
        "sha1" => RsaHash::Sha1,
        "sha224" => RsaHash::Sha224,
        "sha256" => RsaHash::Sha256,
        "sha384" => RsaHash::Sha384,
        "sha512" => RsaHash::Sha512,
        _ => {
            return Err(format!(
                "{func}: unsupported hash {h} (sha1, sha224, sha256, sha384, sha512)"
            )
            .into());
        }
    })
}

/// An RSA public key: SPKI (`PUBLIC KEY`) or PKCS#1 (`RSA PUBLIC KEY`); untagged DER may be
/// either.
fn rsa_public_key(v: &Dynamic, func: &str) -> Fallible<PublicKey> {
    let key = key_input(v, func, &["PUBLIC KEY", "RSA PUBLIC KEY"])?;
    let parsed = match key.label.as_deref() {
        Some("RSA PUBLIC KEY") => PublicKey::from_pkcs1_der(&key.der).map_err(|e| e.to_string()),
        Some(_) => PublicKey::from_public_key_der(&key.der).map_err(|e| e.to_string()),
        None => {
            return PublicKey::from_public_key_der(&key.der)
                .or_else(|_| PublicKey::from_pkcs1_der(&key.der))
                .map_err(|_| format!("{func}: not an RSA public key (SPKI or PKCS#1 DER)").into());
        }
    };
    parsed.map_err(|e| format!("{func}: not an RSA public key: {e}").into())
}

/// RSA encryption with PKCS#1 v1.5 (default) or OAEP padding. OAEP options: `hash` (default
/// SHA-1), `mgf1_hash` (default `hash`) and `label` (default empty).
fn rsa_encrypt(key: &Dynamic, data: &Dynamic, opts: &Map) -> Fallible<Blob> {
    const F: &str = "rsa_encrypt";
    check_opts(opts, &["padding", "hash", "mgf1_hash", "label"], F)?;
    let oaep = match str_opt(opts, "padding", F)?.as_deref() {
        None | Some("pkcs1") => false,
        Some("oaep") => true,
        Some(_) => return Err("rsa_encrypt: padding must be pkcs1 or oaep".into()),
    };
    if !oaep
        && ["hash", "mgf1_hash", "label"]
            .iter()
            .any(|k| opts.contains_key(*k))
    {
        return Err("rsa_encrypt: hash, mgf1_hash and label need padding: \"oaep\"".into());
    }
    let key = rsa_public_key(key, F)?;
    let data = bytes(data, F)?;
    let out = if oaep {
        let hash = hash_opt(opts, "hash", RsaHash::Sha1, F)?;
        let mgf1 = hash_opt(opts, "mgf1_hash", hash, F)?;
        let label = match opts.get("label") {
            Some(l) => bytes(l, F)?,
            None => Vec::new(),
        };
        match hash {
            RsaHash::Sha1 => oaep_encrypt::<Sha1>(&key, &data, mgf1, label),
            RsaHash::Sha224 => oaep_encrypt::<Sha224>(&key, &data, mgf1, label),
            RsaHash::Sha256 => oaep_encrypt::<Sha256>(&key, &data, mgf1, label),
            RsaHash::Sha384 => oaep_encrypt::<Sha384>(&key, &data, mgf1, label),
            RsaHash::Sha512 => oaep_encrypt::<Sha512>(&key, &data, mgf1, label),
        }
    } else {
        key.pkcs1v15_encrypt(&data)
    };
    out.map_err(|e| format!("{F}: {e}").into())
}

/// OAEP over digest `D` with MGF1 over `mgf1`.
fn oaep_encrypt<D: Digest + FixedOutputReset>(
    key: &PublicKey,
    data: &[u8],
    mgf1: RsaHash,
    label: Vec<u8>,
) -> rsa::Result<Vec<u8>> {
    match mgf1 {
        RsaHash::Sha1 => oaep_run::<D, Sha1>(key, data, label),
        RsaHash::Sha224 => oaep_run::<D, Sha224>(key, data, label),
        RsaHash::Sha256 => oaep_run::<D, Sha256>(key, data, label),
        RsaHash::Sha384 => oaep_run::<D, Sha384>(key, data, label),
        RsaHash::Sha512 => oaep_run::<D, Sha512>(key, data, label),
    }
}

fn oaep_run<D, M>(key: &PublicKey, data: &[u8], label: Vec<u8>) -> rsa::Result<Vec<u8>>
where
    D: Digest + FixedOutputReset,
    M: Digest + FixedOutputReset,
{
    key.encrypt(
        &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        Oaep::<D, M>::new_with_mgf_hash_and_label(label),
        data,
    )
}

/// Checks an RSA signature with PKCS#1 v1.5 (default) or PSS padding over `hash` (default
/// SHA-256). PSS detects the salt length.
fn rsa_verify(key: &Dynamic, data: &Dynamic, sig: &Dynamic, opts: &Map) -> Fallible<bool> {
    const F: &str = "rsa_verify";
    check_opts(opts, &["padding", "hash"], F)?;
    let pss = match str_opt(opts, "padding", F)?.as_deref() {
        None | Some("pkcs1") => false,
        Some("pss") => true,
        Some(_) => return Err("rsa_verify: padding must be pkcs1 or pss".into()),
    };
    let hash = hash_opt(opts, "hash", RsaHash::Sha256, F)?;
    let key = rsa_public_key(key, F)?;
    let data = bytes(data, F)?;
    let sig = bytes(sig, F)?;
    Ok(if pss {
        match hash {
            RsaHash::Sha1 => pss_verify::<Sha1>(key, &data, &sig),
            RsaHash::Sha224 => pss_verify::<Sha224>(key, &data, &sig),
            RsaHash::Sha256 => pss_verify::<Sha256>(key, &data, &sig),
            RsaHash::Sha384 => pss_verify::<Sha384>(key, &data, &sig),
            RsaHash::Sha512 => pss_verify::<Sha512>(key, &data, &sig),
        }
    } else {
        match hash {
            RsaHash::Sha1 => key.pkcs1v15_verify::<Sha1>(&data, &sig),
            RsaHash::Sha224 => key.pkcs1v15_verify::<Sha224>(&data, &sig),
            RsaHash::Sha256 => key.pkcs1v15_verify::<Sha256>(&data, &sig),
            RsaHash::Sha384 => key.pkcs1v15_verify::<Sha384>(&data, &sig),
            RsaHash::Sha512 => key.pkcs1v15_verify::<Sha512>(&data, &sig),
        }
        .is_ok()
    })
}

fn pss_verify<D: Digest + FixedOutputReset>(key: PublicKey, data: &[u8], sig: &[u8]) -> bool {
    rsa::pss::Signature::try_from(sig).is_ok_and(|sig| {
        rsa::pss::VerifyingKey::<D>::new_with_auto_salt_len(key)
            .verify(data, &sig)
            .is_ok()
    })
}

/// ECDSA signature by a P-256, P-384, P-521 or secp256k1 key (PKCS#8 or SEC1), over the hash
/// the curve pairs with. `format`: `der` (default) or `raw` (`r ‖ s`).
fn ecdsa_sign(key: &Dynamic, data: &Dynamic, opts: &Map) -> Fallible<Blob> {
    const F: &str = "ecdsa_sign";
    check_opts(opts, &["format"], F)?;
    let algs = match str_opt(opts, "format", F)?.as_deref() {
        None | Some("der") => &ECDSA_DER,
        Some("raw") => &ECDSA_RAW,
        Some(_) => return Err("ecdsa_sign: format must be der or raw".into()),
    };
    let key = key_input(key, F, &["PRIVATE KEY", "EC PRIVATE KEY"])?;
    let data = bytes(data, F)?;
    let pair = algs
        .iter()
        .find_map(|alg| EcdsaKeyPair::from_private_key_der(alg, &key.der).ok())
        .ok_or("ecdsa_sign: not an EC private key on P-256, P-384, P-521 or secp256k1")?;
    let sig = pair
        .sign(&SystemRandom::new(), &data)
        .map_err(|_| "ecdsa_sign: signing failed")?;
    Ok(sig.as_ref().to_vec())
}

/// Ed25519 signature by a 32-byte seed, a 64-byte seed and public key (BLOBs), or a PKCS#8
/// key.
fn ed25519_sign(key: &Dynamic, data: &Dynamic) -> Fallible<Blob> {
    const F: &str = "ed25519_sign";
    const BAD_KEY: &str = "ed25519_sign: expected a 32-byte seed, a 64-byte seed and public key, \
                           or a PKCS#8 Ed25519 key";
    let key = key_input(key, F, &["PRIVATE KEY"])?;
    let data = bytes(data, F)?;
    let pair = match (key.label.is_none(), key.der.len()) {
        (true, 32) => Ed25519KeyPair::from_seed_unchecked(&key.der).map_err(|_| BAD_KEY)?,
        (true, 64) => {
            let (seed, public) = key.der.split_at(32);
            Ed25519KeyPair::from_seed_and_public_key(seed, public)
                .map_err(|_| "ed25519_sign: the public half does not match the seed")?
        }
        _ => Ed25519KeyPair::from_pkcs8_maybe_unchecked(&key.der).map_err(|_| BAD_KEY)?,
    };
    Ok(pair.sign(&data).as_ref().to_vec())
}

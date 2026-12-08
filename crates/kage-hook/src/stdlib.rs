//! Helper functions scripts can call besides Rhai's own. Bad input throws.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};

use base64::Engine as _;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use regex::{Regex, RegexBuilder};
use rhai::{Array, Blob, Dynamic, Engine, EvalAltResult, ImmutableString, Map};
use sha2::{Digest, Sha256};

type Fallible<T> = Result<T, Box<EvalAltResult>>;

/// Longest regex pattern a script may compile.
const MAX_PATTERN_BYTES: usize = 1024;
/// Compiled size limit of one regex.
const MAX_REGEX_SIZE: usize = 1 << 20;
/// Patterns kept compiled per thread, so a pattern used in a loop compiles once.
const REGEX_CACHE_LEN: usize = 16;

/// URL-safe alphabet; encodes without padding, decodes with or without it.
const BASE64_URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Compiled patterns, oldest first.
type RegexCache = VecDeque<(Box<str>, Regex)>;

thread_local! {
    static REGEX_CACHE: RefCell<RegexCache> = const { RefCell::new(VecDeque::new()) };
}

pub(crate) fn register(engine: &mut Engine) {
    engine
        .register_fn("regex_is_match", |pattern: &str, text: &str| {
            with_regex(pattern, |re| re.is_match(text))
        })
        .register_fn("regex_find", |pattern: &str, text: &str| {
            with_regex(pattern, |re| {
                re.find(text).map_or(Dynamic::UNIT, |m| m.as_str().into())
            })
        })
        .register_fn("regex_find_all", |pattern: &str, text: &str| {
            with_regex(pattern, |re| {
                re.find_iter(text)
                    .map(|m| Dynamic::from(m.as_str().to_owned()))
                    .collect::<Array>()
            })
        })
        // One array per match: index 0 is the whole match, index i group i (`()` when the
        // group did not take part).
        .register_fn("regex_captures_all", |pattern: &str, text: &str| {
            with_regex(pattern, |re| {
                re.captures_iter(text)
                    .map(|caps| {
                        Dynamic::from_array(
                            caps.iter()
                                .map(|g| {
                                    g.map_or(Dynamic::UNIT, |m| {
                                        Dynamic::from(m.as_str().to_owned())
                                    })
                                })
                                .collect::<Array>(),
                        )
                    })
                    .collect::<Array>()
            })
        })
        .register_fn(
            "regex_replace_all",
            |pattern: &str, text: &str, replacement: &str| {
                with_regex(pattern, |re| re.replace_all(text, replacement).into_owned())
            },
        )
        .register_fn("json_encode", |value: Dynamic| -> Fallible<String> {
            serde_json::to_string(&value).map_err(|e| format!("json_encode: {e}").into())
        })
        .register_fn("json_decode", |text: &str| -> Fallible<Dynamic> {
            serde_json::from_str(text).map_err(|e| format!("json_decode: {e}").into())
        })
        .register_fn("base64_encode", |data: Dynamic| {
            with_bytes(&data, "base64_encode", |b| STANDARD.encode(b))
        })
        .register_fn("base64_decode", |text: &str| -> Fallible<Blob> {
            STANDARD
                .decode(text)
                .map_err(|e| format!("base64_decode: {e}").into())
        })
        .register_fn("base64url_encode", |data: Dynamic| {
            with_bytes(&data, "base64url_encode", |b| BASE64_URL.encode(b))
        })
        .register_fn("base64url_decode", |text: &str| -> Fallible<Blob> {
            BASE64_URL
                .decode(text)
                .map_err(|e| format!("base64url_decode: {e}").into())
        })
        .register_fn("hex_encode", |data: Dynamic| {
            with_bytes(&data, "hex_encode", |b| hex::encode(b))
        })
        .register_fn("hex_decode", |text: &str| -> Fallible<Blob> {
            hex::decode(text).map_err(|e| format!("hex_decode: {e}").into())
        })
        .register_fn("url_encode", |text: &str| -> String {
            form_urlencoded::byte_serialize(text.as_bytes()).collect()
        })
        .register_fn("url_decode", url_decode)
        .register_fn("query_parse", query_parse)
        .register_fn("query_encode", query_encode)
        .register_fn("sha256", |data: Dynamic| {
            with_bytes(&data, "sha256", |b| Sha256::digest(b).to_vec())
        })
        .register_fn("sha256_hex", |data: Dynamic| {
            with_bytes(&data, "sha256_hex", |b| hex::encode(Sha256::digest(b)))
        })
        .register_fn("hmac_sha256", |key: Dynamic, data: Dynamic| {
            hmac_sha256(&key, &data, "hmac_sha256")
        })
        .register_fn("hmac_sha256_hex", |key: Dynamic, data: Dynamic| {
            hmac_sha256(&key, &data, "hmac_sha256_hex").map(hex::encode)
        });
}

/// Runs `f` on the compiled `pattern`.
fn with_regex<R>(pattern: &str, f: impl FnOnce(&Regex) -> R) -> Fallible<R> {
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(format!("regex pattern exceeds {MAX_PATTERN_BYTES} bytes").into());
    }
    REGEX_CACHE.with_borrow_mut(|cache| {
        if let Some((_, re)) = cache.iter().find(|(p, _)| **p == *pattern) {
            return Ok(f(re));
        }
        let re = RegexBuilder::new(pattern)
            .size_limit(MAX_REGEX_SIZE)
            .build()
            .map_err(|e| format!("invalid regex: {e}"))?;
        let out = f(&re);
        if cache.len() == REGEX_CACHE_LEN {
            cache.pop_front();
        }
        cache.push_back((pattern.into(), re));
        Ok(out)
    })
}

/// Runs `f` on the bytes of a BLOB or of a string's UTF-8.
fn with_bytes<R>(value: &Dynamic, func: &str, f: impl FnOnce(&[u8]) -> R) -> Fallible<R> {
    if let Some(blob) = value.read_lock::<Blob>() {
        return Ok(f(&blob));
    }
    if let Some(s) = value.read_lock::<ImmutableString>() {
        return Ok(f(s.as_bytes()));
    }
    Err(format!(
        "{func}: expected a string or BLOB, got {}",
        value.type_name()
    )
    .into())
}

fn hmac_sha256(key: &Dynamic, data: &Dynamic, func: &str) -> Fallible<Blob> {
    let mut mac = with_bytes(key, func, Hmac::<Sha256>::new_from_slice)?
        .map_err(|e| format!("{func}: {e}"))?;
    with_bytes(data, func, |b| mac.update(b))?;
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Decodes `application/x-www-form-urlencoded` text: `+` is a space and `%XX` a byte. A `%`
/// not followed by two hex digits throws.
fn url_decode(text: &str) -> Fallible<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hi = bytes.get(i + 1).copied().and_then(hex_digit);
                let lo = bytes.get(i + 2).copied().and_then(hex_digit);
                let (Some(hi), Some(lo)) = (hi, lo) else {
                    let end = (i + 3).min(bytes.len());
                    let bad = String::from_utf8_lossy(&bytes[i..end]);
                    return Err(format!("url_decode: invalid escape {bad:?}").into());
                };
                out.push(hi << 4 | lo);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn hex_digit(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// Parses a query string into a map of name to the array of its values, in order.
fn query_parse(query: &str) -> Map {
    let mut pairs: BTreeMap<String, Array> = BTreeMap::new();
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        pairs
            .entry(name.into_owned())
            .or_default()
            .push(value.into_owned().into());
    }
    pairs
        .into_iter()
        .map(|(name, values)| (name.into(), Dynamic::from_array(values)))
        .collect()
}

/// Encodes a map as a query string, names sorted. An array value repeats the name once per
/// element; a `()` value is left out.
fn query_encode(params: Map) -> String {
    let mut out = form_urlencoded::Serializer::new(String::new());
    for (name, value) in &params {
        if let Some(values) = value.read_lock::<Array>() {
            for v in values.iter() {
                out.append_pair(name, &v.to_string());
            }
        } else if !value.is_unit() {
            out.append_pair(name, &value.to_string());
        }
    }
    out.finish()
}

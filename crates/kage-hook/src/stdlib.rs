//! Helper functions scripts can call besides Rhai's own. Bad input throws.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::io;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use regex::{Captures, Regex, RegexBuilder};
use rhai::{Array, Blob, Dynamic, Engine, EvalAltResult, ImmutableString, Map};
use sha2::{Digest, Sha256};

use crate::engine::MAX_DATA_BYTES;

type Fallible<T> = Result<T, Box<EvalAltResult>>;

/// Longest regex pattern a script may compile.
const MAX_PATTERN_BYTES: usize = 1024;
/// Compiled size limit of one regex.
const MAX_REGEX_SIZE: usize = 1 << 20;
/// Maximum total elements produced by `regex_find_all` or `regex_captures_all`.
const MAX_REGEX_ELEMENTS: usize = 16_384;
/// Patterns kept compiled per thread, so a pattern used in a loop compiles once; sized above the
/// built-in scan scripts' distinct patterns (~230).
const REGEX_CACHE_LEN: usize = 512;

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
            with_regex_fallible(pattern, |re| {
                let mut out = Array::new();
                let mut total_bytes = 0usize;
                for m in re.find_iter(text) {
                    if out.len() >= MAX_REGEX_ELEMENTS {
                        return Err(format!(
                            "regex_find_all: match count exceeds {MAX_REGEX_ELEMENTS}"
                        )
                        .into());
                    }
                    total_bytes = total_bytes.saturating_add(m.as_str().len());
                    if total_bytes > MAX_DATA_BYTES {
                        return Err(format!(
                            "regex_find_all: output exceeds {MAX_DATA_BYTES} bytes"
                        )
                        .into());
                    }
                    out.push(Dynamic::from(m.as_str().to_owned()));
                }
                Ok(out)
            })
        })
        // One array per match: index 0 is the whole match, index i group i (`()` when the
        // group did not take part).
        .register_fn("regex_captures_all", |pattern: &str, text: &str| {
            with_regex_fallible(pattern, |re| {
                let mut out = Array::new();
                let mut total_items = 0usize;
                let mut total_bytes = 0usize;
                for caps in re.captures_iter(text) {
                    let mut group_arr = Array::with_capacity(caps.len());
                    for g in caps.iter() {
                        total_items += 1;
                        if total_items > MAX_REGEX_ELEMENTS {
                            return Err(format!(
                                "regex_captures_all: capture count exceeds {MAX_REGEX_ELEMENTS}"
                            )
                            .into());
                        }
                        if let Some(m) = g {
                            total_bytes = total_bytes.saturating_add(m.as_str().len());
                            if total_bytes > MAX_DATA_BYTES {
                                return Err(format!(
                                    "regex_captures_all: output exceeds {MAX_DATA_BYTES} bytes"
                                )
                                .into());
                            }
                            group_arr.push(Dynamic::from(m.as_str().to_owned()));
                        } else {
                            group_arr.push(Dynamic::UNIT);
                        }
                    }
                    out.push(Dynamic::from_array(group_arr));
                }
                Ok(out)
            })
        })
        .register_fn(
            "regex_replace_all",
            |pattern: &str, text: &str, replacement: &str| {
                with_regex_fallible(pattern, |re| {
                    replace_all_bounded(re, text, replacement, MAX_DATA_BYTES).ok_or_else(|| {
                        format!("regex_replace_all: output exceeds {MAX_DATA_BYTES} bytes").into()
                    })
                })
            },
        )
        .register_fn("json_encode", |value: Dynamic| -> Fallible<String> {
            let mut w = BoundedWriter::new(MAX_DATA_BYTES);
            serde_json::to_writer(&mut w, &value)
                .map_err(|e| format!("json_encode: {e}"))?;
            String::from_utf8(w.buf).map_err(|e| format!("json_encode: {e}").into())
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
    with_regex_fallible(pattern, |re| Ok(f(re)))
}

fn with_regex_fallible<R>(pattern: &str, f: impl FnOnce(&Regex) -> Fallible<R>) -> Fallible<R> {
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(format!("regex pattern exceeds {MAX_PATTERN_BYTES} bytes").into());
    }
    REGEX_CACHE.with_borrow_mut(|cache| {
        if let Some((_, re)) = cache.iter().find(|(p, _)| **p == *pattern) {
            return f(re);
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
        out
    })
}

struct BoundedWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl BoundedWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
        }
    }
}

impl io::Write for BoundedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            return Err(io::Error::other(format!(
                "output exceeds {} bytes",
                self.limit
            )));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn push_str_bounded(dst: &mut String, s: &str, limit: usize) -> bool {
    if dst.len().saturating_add(s.len()) > limit {
        return false;
    }
    dst.push_str(s);
    true
}

fn replace_all_bounded(re: &Regex, text: &str, replacement: &str, limit: usize) -> Option<String> {
    let mut dst = String::new();
    let mut last = 0usize;
    let tmpl = replacement.as_bytes();
    for caps in re.captures_iter(text) {
        let m = caps.get(0).expect("group 0 is the whole match");
        if !push_str_bounded(&mut dst, &text[last..m.start()], limit) {
            return None;
        }
        if !expand_str_bounded(&caps, replacement, tmpl, &mut dst, limit) {
            return None;
        }
        last = m.end();
    }
    if !push_str_bounded(&mut dst, &text[last..], limit) {
        return None;
    }
    Some(dst)
}

fn expand_str_bounded(
    caps: &Captures<'_>,
    replacement: &str,
    tmpl: &[u8],
    dst: &mut String,
    limit: usize,
) -> bool {
    let mut i = 0;
    while i < tmpl.len() {
        let Some(rel) = tmpl[i..].iter().position(|&b| b == b'$') else {
            return push_str_bounded(dst, &replacement[i..], limit);
        };
        if !push_str_bounded(dst, &replacement[i..i + rel], limit) {
            return false;
        }
        i += rel + 1;
        if i >= tmpl.len() {
            return push_str_bounded(dst, "$", limit);
        }
        match tmpl[i] {
            b'$' => {
                if !push_str_bounded(dst, "$", limit) {
                    return false;
                }
                i += 1;
            }
            b'{' => {
                let start = i + 1;
                if let Some(rel_end) = tmpl[start..].iter().position(|&b| b == b'}') {
                    let name = &replacement[start..start + rel_end];
                    i = start + rel_end + 1;
                    if let Some(m) = resolve_capture_str(caps, name)
                        && !push_str_bounded(dst, m, limit)
                    {
                        return false;
                    }
                } else {
                    if !push_str_bounded(dst, "${", limit) {
                        return false;
                    }
                    i = start;
                }
            }
            b if b.is_ascii_alphanumeric() || b == b'_' => {
                let start = i;
                while i < tmpl.len() && (tmpl[i].is_ascii_alphanumeric() || tmpl[i] == b'_') {
                    i += 1;
                }
                let name = &replacement[start..i];
                if let Some(m) = resolve_capture_str(caps, name)
                    && !push_str_bounded(dst, m, limit)
                {
                    return false;
                }
            }
            _ => {
                if !push_str_bounded(dst, "$", limit) {
                    return false;
                }
            }
        }
    }
    true
}

fn resolve_capture_str<'t>(caps: &Captures<'t>, name: &str) -> Option<&'t str> {
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
        let idx: usize = name.parse().ok()?;
        caps.get(idx).map(|m| m.as_str())
    } else {
        caps.name(name).map(|m| m.as_str())
    }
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
/// element; a `()` value is left out. Fails if the encoded output exceeds `MAX_DATA_BYTES`.
fn query_encode(params: Map) -> Fallible<String> {
    let mut out = String::new();
    let append = |out: &mut String, k: &str, v: &str| -> Fallible<()> {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        ser.append_pair(k, v);
        let pair = ser.finish();
        let sep = usize::from(!out.is_empty());
        if out.len().saturating_add(sep).saturating_add(pair.len()) > MAX_DATA_BYTES {
            return Err(format!("query_encode: output exceeds {MAX_DATA_BYTES} bytes").into());
        }
        if sep > 0 {
            out.push('&');
        }
        out.push_str(&pair);
        Ok(())
    };
    for (name, value) in &params {
        if let Some(values) = value.read_lock::<Array>() {
            for v in values.iter() {
                append(&mut out, name, &v.to_string())?;
            }
        } else if !value.is_unit() {
            append(&mut out, name, &value.to_string())?;
        }
    }
    Ok(out)
}

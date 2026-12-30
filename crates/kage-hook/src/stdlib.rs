//! Helper functions scripts can call besides Rhai's own. Bad input throws.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::io;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use hmac::Hmac;
use regex::{Captures, Regex, RegexBuilder};
use rhai::{Array, Blob, Dynamic, Engine, EvalAltResult, ImmutableString, Map};
use sha2::{Digest, Sha256};

use crate::crypto::hmac_dyn;
use crate::engine::MAX_DATA_BYTES;

pub(crate) type Fallible<T> = Result<T, Box<EvalAltResult>>;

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
pub(crate) const BASE64_URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Standard alphabet; decodes with or without padding.
pub(crate) const BASE64_STD_LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Changes `s` with `edit` and returns it.
fn edited(s: &mut ImmutableString, edit: impl FnOnce(&str) -> String) -> ImmutableString {
    *s = edit(s).into();
    s.clone()
}

/// Rhai's own `replace` and `trim` change the string and return nothing, so
/// `s = s.replace(a, b)`, which works in most languages, leaves `s` empty. These return it too.
fn register_edits(engine: &mut Engine) {
    engine
        .register_fn("trim", |s: &mut ImmutableString| {
            edited(s, |s| s.trim().to_owned())
        })
        .register_fn("replace", |s: &mut ImmutableString, a: &str, b: &str| {
            edited(s, |s| s.replace(a, b))
        })
        .register_fn("replace", |s: &mut ImmutableString, a: &str, b: char| {
            edited(s, |s| s.replace(a, b.encode_utf8(&mut [0; 4])))
        })
        .register_fn("replace", |s: &mut ImmutableString, a: char, b: &str| {
            edited(s, |s| s.replace(a, b))
        })
        .register_fn("replace", |s: &mut ImmutableString, a: char, b: char| {
            edited(s, |s| s.replace(a, b.encode_utf8(&mut [0; 4])))
        });
}

/// Compiled patterns, oldest first.
type RegexCache = VecDeque<(Box<str>, Regex)>;

thread_local! {
    static REGEX_CACHE: RefCell<RegexCache> = const { RefCell::new(VecDeque::new()) };
}

pub(crate) fn register(engine: &mut Engine) {
    register_edits(engine);
    crate::verdict::register(engine);
    engine
        .register_fn(
            "regex_is_match",
            |pattern: &str, text: Dynamic| -> Fallible<bool> {
                with_text(&text, "regex_is_match", |text| {
                    with_regex(pattern, |re| re.is_match(text))
                })?
            },
        )
        .register_fn(
            "regex_find",
            |pattern: &str, text: Dynamic| -> Fallible<Dynamic> {
                with_text(&text, "regex_find", |text| {
                    with_regex(pattern, |re| {
                        re.find(text).map_or(Dynamic::UNIT, |m| m.as_str().into())
                    })
                })?
            },
        )
        .register_fn(
            "regex_find_all",
            |pattern: &str, text: Dynamic| -> Fallible<Array> {
                with_text(&text, "regex_find_all", |text| {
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
                })?
            },
        )
        // One array per match: index 0 is the whole match, index i group i (`()` when the
        // group did not take part).
        .register_fn(
            "regex_captures_all",
            |pattern: &str, text: Dynamic| -> Fallible<Array> {
                with_text(&text, "regex_captures_all", |text| {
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
                })?
            },
        )
        .register_fn(
            "regex_replace_all",
            |pattern: &str, text: Dynamic, replacement: &str| -> Fallible<String> {
                with_text(&text, "regex_replace_all", |text| {
                    with_regex_fallible(pattern, |re| {
                        replace_all_bounded(re, text, replacement, MAX_DATA_BYTES).ok_or_else(
                            || {
                                format!("regex_replace_all: output exceeds {MAX_DATA_BYTES} bytes")
                                    .into()
                            },
                        )
                    })
                })?
            },
        )
        .register_fn("json_encode", |value: Dynamic| -> Fallible<String> {
            String::from_utf8(json_compact(&value, "json_encode")?)
                .map_err(|e| format!("json_encode: {e}").into())
        })
        .register_fn("json_decode", |data: Dynamic| -> Fallible<Dynamic> {
            let v = with_bytes(&data, "json_decode", |b| {
                serde_json::from_slice::<Dynamic>(b)
            })?
            .map_err(|e| format!("json_decode: {e}"))?;
            check_shape(&v, "json_decode")?;
            Ok(v)
        })
        .register_fn("base64_encode", |data: Dynamic| -> Fallible<String> {
            with_bytes(&data, "base64_encode", |b| {
                if b.len().div_ceil(3).saturating_mul(4) > MAX_DATA_BYTES {
                    return Err(crate::codec::too_large());
                }
                Ok(STANDARD.encode(b))
            })?
        })
        .register_fn("base64_decode", |data: Dynamic| -> Fallible<Blob> {
            with_bytes(&data, "base64_decode", |b| {
                base64_decode_with(&BASE64_STD_LENIENT, b, "base64_decode")
            })?
        })
        .register_fn("base64url_encode", |data: Dynamic| -> Fallible<String> {
            with_bytes(&data, "base64url_encode", |b| {
                if b.len().div_ceil(3).saturating_mul(4) > MAX_DATA_BYTES {
                    return Err(crate::codec::too_large());
                }
                Ok(BASE64_URL.encode(b))
            })?
        })
        .register_fn("base64url_decode", |data: Dynamic| -> Fallible<Blob> {
            with_bytes(&data, "base64url_decode", |b| {
                base64_decode_with(&BASE64_URL, b, "base64url_decode")
            })?
        })
        .register_fn("hex_encode", |data: Dynamic| -> Fallible<String> {
            with_bytes(&data, "hex_encode", |b| {
                if b.len().saturating_mul(2) > MAX_DATA_BYTES {
                    return Err(crate::codec::too_large());
                }
                Ok(hex::encode(b))
            })?
        })
        .register_fn("hex_decode", |data: Dynamic| -> Fallible<Blob> {
            with_bytes(&data, "hex_decode", |b| {
                crate::codec::hex_decode_lenient(b, "hex_decode")
            })?
        })
        .register_fn("url_encode", |data: Dynamic| -> Fallible<String> {
            with_bytes(&data, "url_encode", |b| {
                let mut out = String::with_capacity(b.len().min(MAX_DATA_BYTES));
                for piece in form_urlencoded::byte_serialize(b) {
                    if !push_str_bounded(&mut out, piece, MAX_DATA_BYTES) {
                        return Err(crate::codec::too_large());
                    }
                }
                Ok(out)
            })?
        })
        .register_fn("url_decode", |data: Dynamic| -> Fallible<String> {
            let out = with_bytes(&data, "url_decode", |b| {
                crate::codec::percent_decode(b, true, "url_decode")
            })??;
            crate::codec::capped(String::from_utf8_lossy(&out).into_owned())
        })
        .register_fn("query_parse", |data: Dynamic| -> Fallible<Map> {
            with_bytes(&data, "query_parse", query_parse)?
        })
        .register_fn("query_encode", query_encode)
        // Browser (WHATWG) resolution, as for a Location header: backslashes, stripped
        // tabs/newlines, `//host`. "" when unparsable or hostless.
        .register_fn("url_host", |base: &str, href: &str| -> String {
            url::Url::parse(base)
                .and_then(|b| b.join(href))
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_default()
        })
        .register_fn("sha256", |data: Dynamic| {
            with_bytes(&data, "sha256", |b| Sha256::digest(b).to_vec())
        })
        .register_fn("sha256_hex", |data: Dynamic| {
            with_bytes(&data, "sha256_hex", |b| hex::encode(Sha256::digest(b)))
        })
        .register_fn("hmac_sha256", |key: Dynamic, data: Dynamic| {
            hmac_dyn::<Hmac<Sha256>>(&key, &data, "hmac_sha256")
        })
        .register_fn("hmac_sha256_hex", |key: Dynamic, data: Dynamic| {
            hmac_dyn::<Hmac<Sha256>>(&key, &data, "hmac_sha256_hex").map(hex::encode)
        });
    crate::crypto::register(engine);
    crate::pubkey::register(engine);
    crate::protobuf::register(engine);
    crate::codec::register(engine);
    crate::compress::register(engine);
    crate::bake::register(engine);
    crate::offline::register(engine);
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

pub(crate) struct BoundedWriter {
    pub(crate) buf: Vec<u8>,
    limit: usize,
}

impl BoundedWriter {
    pub(crate) fn new(limit: usize) -> Self {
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
pub(crate) fn with_bytes<R>(
    value: &Dynamic,
    func: &str,
    f: impl FnOnce(&[u8]) -> R,
) -> Fallible<R> {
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

/// Compact JSON of `value`, bounded by `MAX_DATA_BYTES`.
pub(crate) fn json_compact(value: &Dynamic, func: &str) -> Fallible<Vec<u8>> {
    let mut w = BoundedWriter::new(MAX_DATA_BYTES);
    serde_json::to_writer(&mut w, value).map_err(|e| format!("{func}: {e}"))?;
    Ok(w.buf)
}

/// Runs `f` on a string, or on a BLOB holding valid UTF-8.
pub(crate) fn with_text<R>(value: &Dynamic, func: &str, f: impl FnOnce(&str) -> R) -> Fallible<R> {
    if let Some(s) = value.read_lock::<ImmutableString>() {
        return Ok(f(&s));
    }
    if let Some(blob) = value.read_lock::<Blob>() {
        return match std::str::from_utf8(&blob) {
            Ok(s) => Ok(f(s)),
            Err(_) => Err(format!("{func}: input is not valid UTF-8").into()),
        };
    }
    Err(format!(
        "{func}: expected a string or BLOB, got {}",
        value.type_name()
    )
    .into())
}

/// Decodes base64 with `engine`, ignoring ASCII whitespace.
pub(crate) fn base64_decode_with(
    engine: &GeneralPurpose,
    input: &[u8],
    func: &str,
) -> Fallible<Vec<u8>> {
    let compact: Vec<u8>;
    let input = if input.iter().any(u8::is_ascii_whitespace) {
        compact = input
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        &compact[..]
    } else {
        input
    };
    engine
        .decode(input)
        .map_err(|e| format!("{func}: {e}").into())
}

/// Parses a query string into a map of name to the array of its values, in order.
fn query_parse(query: &[u8]) -> Fallible<Map> {
    let mut pairs: BTreeMap<String, Array> = BTreeMap::new();
    for (name, value) in form_urlencoded::parse(query) {
        let name = name.into_owned();
        if !pairs.contains_key(&name) && pairs.len() >= MAX_MAP_ENTRIES {
            return Err(format!("query_parse: more than {MAX_MAP_ENTRIES} names").into());
        }
        pairs
            .entry(name)
            .or_default()
            .push(value.into_owned().into());
    }
    Ok(pairs
        .into_iter()
        .map(|(name, values)| (name.into(), Dynamic::from_array(values)))
        .collect())
}

/// Entries of a script map (the engine's `set_max_map_size`, which native results bypass).
pub(crate) const MAX_MAP_ENTRIES: usize = 1_000;

/// Fails when `v` holds a map over [`MAX_MAP_ENTRIES`] or, strings, BLOBs and entries
/// counted, more than `MAX_DATA_BYTES` (a native result bypasses the engine's own limits).
pub(crate) fn check_shape(v: &Dynamic, func: &str) -> Fallible<()> {
    shape_bytes(v, func).map(|_| ())
}

/// The bytes `v` holds as [`check_shape`] counts them; fails past its bounds.
pub(crate) fn shape_bytes(v: &Dynamic, func: &str) -> Fallible<usize> {
    const MAX_SHAPE_DEPTH: usize = 256;
    fn spend(budget: &mut usize, n: usize, func: &str) -> Fallible<()> {
        *budget = budget
            .checked_sub(n)
            .ok_or_else(|| format!("{func}: value exceeds {MAX_DATA_BYTES} bytes"))?;
        Ok(())
    }
    fn walk(v: &Dynamic, depth: usize, budget: &mut usize, func: &str) -> Fallible<()> {
        if depth > MAX_SHAPE_DEPTH {
            return Err(
                format!("{func}: maps and arrays nested deeper than {MAX_SHAPE_DEPTH}").into(),
            );
        }
        if let Some(s) = v.read_lock::<ImmutableString>() {
            return spend(budget, s.len(), func);
        }
        if let Some(b) = v.read_lock::<Blob>() {
            return spend(budget, b.len(), func);
        }
        if let Some(a) = v.read_lock::<Array>() {
            spend(budget, a.len(), func)?;
            for x in a.iter() {
                walk(x, depth + 1, budget, func)?;
            }
            return Ok(());
        }
        if let Some(m) = v.read_lock::<Map>() {
            if m.len() > MAX_MAP_ENTRIES {
                return Err(
                    format!("{func}: a map holds more than {MAX_MAP_ENTRIES} entries").into(),
                );
            }
            spend(budget, m.len(), func)?;
            for (k, x) in m.iter() {
                spend(budget, k.len(), func)?;
                walk(x, depth + 1, budget, func)?;
            }
            return Ok(());
        }
        spend(budget, 8, func)
    }
    let mut budget = MAX_DATA_BYTES;
    walk(v, 0, &mut budget, func)?;
    Ok(MAX_DATA_BYTES - budget)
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

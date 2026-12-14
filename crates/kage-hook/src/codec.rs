//! Text and byte encodings of the script stdlib. Bad input throws.

use std::fmt::Write as _;

use rhai::{Blob, Dynamic, Engine, EvalAltResult, Position};

use crate::engine::MAX_DATA_BYTES;
use crate::stdlib::{Fallible, with_bytes, with_text};

/// Longest decoded payload of a base58 or base62 conversion, which is quadratic in length.
const MAX_RADIX_BYTES: usize = 4096;
/// Longest encoded base58 or base62 input accepted by [`radix_decode`] (covers the ~1.366×
/// base58 expansion of [`MAX_RADIX_BYTES`], at most 5594 characters).
const MAX_RADIX_ENCODED: usize = 5600;
const BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub(crate) fn register(engine: &mut Engine) {
    bytes_to_text(engine, "binary_encode", |b| binary_encode(b, " "));
    bytes_to_text(engine, "octal_encode", |b| octal_encode(b, " "));
    bytes_to_text(engine, "decimal_encode", |b| decimal_encode(b, " "));
    text_to_blob(engine, "binary_decode", binary_decode);
    text_to_blob(engine, "octal_decode", octal_decode);
    text_to_blob(engine, "decimal_decode", decimal_decode);
    bytes_to_text(engine, "base32hex_encode", |b| {
        if data_encoding::BASE32HEX.encode_len(b.len()) > MAX_DATA_BYTES {
            return Err(too_large());
        }
        Ok(data_encoding::BASE32HEX.encode(b))
    });
    text_to_blob(engine, "base32hex_decode", |t| {
        crate::crypto::base32_decode_with(&data_encoding::BASE32HEX, t, "base32hex_decode")
    });
    bytes_to_text(engine, "base58_encode", |b| {
        radix_encode(BASE58, b, "base58_encode")
    });
    text_to_blob(engine, "base58_decode", |t| {
        radix_decode(BASE58, t, "base58_decode")
    });
    bytes_to_text(engine, "base62_encode", |b| {
        radix_encode(BASE62, b, "base62_encode")
    });
    text_to_blob(engine, "base62_decode", |t| {
        radix_decode(BASE62, t, "base62_decode")
    });
    bytes_to_text(engine, "base85_encode", base85_encode);
    text_to_blob(engine, "base85_decode", base85_decode);
    bytes_to_text(engine, "url_encode_all", url_encode_all);
    bytes_to_text(engine, "percent_encode", percent_encode);
    bytes_to_blob(engine, "percent_decode", |b| {
        percent_decode(b, false, "percent_decode")
    });
    text_to_text(engine, "html_encode", html_encode);
    text_to_text(engine, "html_encode_all", |t| {
        html_encode_all(t, "hex", "html_encode_all")
    });
    text_to_text(engine, "html_decode", |t| Ok(html_decode(t)));
    text_to_text(engine, "unicode_escape", |t| {
        unicode_escape(t, "\\u", false, "unicode_escape")
    });
    text_to_text(engine, "unicode_escape_all", |t| {
        unicode_escape(t, "\\u", true, "unicode_escape_all")
    });
    text_to_text(engine, "unicode_unescape", |t| Ok(unicode_unescape(t)));
    text_to_text(engine, "string_escape", string_escape);
    text_to_text(engine, "string_unescape", |t| Ok(string_unescape(t)));
    text_to_text(engine, "punycode_encode", |t| {
        idna::domain_to_ascii(t).map_err(|_| "punycode_encode: invalid domain".into())
    });
    text_to_text(engine, "punycode_decode", |t| {
        let (out, res) = idna::domain_to_unicode(t);
        res.map(|()| out)
            .map_err(|_| "punycode_decode: invalid domain".into())
    });
    text_to_text(engine, "rot13", |t| Ok(rot13(t)));
    text_to_text(engine, "rot47", |t| Ok(rot47(t)));

    engine
        .register_fn(
            "hex_encode",
            |data: Dynamic, sep: &str| -> Fallible<String> {
                with_bytes(&data, "hex_encode", |b| {
                    join_bytes(b, sep, 2, |out, byte| write!(out, "{byte:02x}"))
                })?
            },
        )
        .register_fn(
            "binary_encode",
            |data: Dynamic, sep: &str| -> Fallible<String> {
                with_bytes(&data, "binary_encode", |b| binary_encode(b, sep))?
            },
        )
        .register_fn(
            "octal_encode",
            |data: Dynamic, sep: &str| -> Fallible<String> {
                with_bytes(&data, "octal_encode", |b| octal_encode(b, sep))?
            },
        )
        .register_fn(
            "decimal_encode",
            |data: Dynamic, sep: &str| -> Fallible<String> {
                with_bytes(&data, "decimal_encode", |b| decimal_encode(b, sep))?
            },
        )
        .register_fn(
            "html_encode_all",
            |data: Dynamic, format: &str| -> Fallible<String> {
                with_text(&data, "html_encode_all", |t| {
                    html_encode_all(t, format, "html_encode_all")
                })?
            },
        )
        .register_fn(
            "unicode_escape",
            |data: Dynamic, prefix: &str| -> Fallible<String> {
                with_text(&data, "unicode_escape", |t| {
                    unicode_escape(t, prefix, false, "unicode_escape")
                })?
            },
        )
        .register_fn(
            "unicode_escape_all",
            |data: Dynamic, prefix: &str| -> Fallible<String> {
                with_text(&data, "unicode_escape_all", |t| {
                    unicode_escape(t, prefix, true, "unicode_escape_all")
                })?
            },
        )
        .register_fn(
            "text_encode",
            |data: Dynamic, charset: &str| -> Fallible<Blob> {
                capped(with_text(&data, "text_encode", |t| {
                    text_encode(t, charset)
                })??)
            },
        )
        .register_fn(
            "text_decode",
            |data: Dynamic, charset: &str| -> Fallible<String> {
                capped(with_bytes(&data, "text_decode", |b| {
                    text_decode(b, charset)
                })??)
            },
        );
}

/// `out` when it is at most `MAX_DATA_BYTES`: native results bypass Rhai's size checks, and a
/// chain of growing conversions would otherwise double without bound.
pub(crate) fn capped<T: AsRef<[u8]>>(out: T) -> Fallible<T> {
    if out.as_ref().len() > MAX_DATA_BYTES {
        return Err(too_large());
    }
    Ok(out)
}

/// Registers `name(data)` over the bytes of a string or BLOB.
fn bytes_to_text(engine: &mut Engine, name: &'static str, f: fn(&[u8]) -> Fallible<String>) {
    engine.register_fn(name, move |data: Dynamic| -> Fallible<String> {
        capped(with_bytes(&data, name, f)??)
    });
}

/// Registers `name(data)` over the bytes of a string or BLOB.
fn bytes_to_blob(engine: &mut Engine, name: &'static str, f: fn(&[u8]) -> Fallible<Blob>) {
    engine.register_fn(name, move |data: Dynamic| -> Fallible<Blob> {
        capped(with_bytes(&data, name, f)??)
    });
}

/// Registers `name(text)` over a string or a UTF-8 BLOB.
fn text_to_text(engine: &mut Engine, name: &'static str, f: fn(&str) -> Fallible<String>) {
    engine.register_fn(name, move |data: Dynamic| -> Fallible<String> {
        capped(with_text(&data, name, f)??)
    });
}

/// Registers `name(text)` over a string or a UTF-8 BLOB.
fn text_to_blob(engine: &mut Engine, name: &'static str, f: fn(&str) -> Fallible<Blob>) {
    engine.register_fn(name, move |data: Dynamic| -> Fallible<Blob> {
        capped(with_text(&data, name, f)??)
    });
}

/// Formats each byte with `fmt` (at most `width` chars), joined by `sep`.
///
/// A long `sep` multiplies the output, so its bound is checked before anything is allocated; an
/// output above `MAX_DATA_BYTES` fails like Rhai's own size check.
fn join_bytes(
    data: &[u8],
    sep: &str,
    width: usize,
    fmt: impl Fn(&mut String, u8) -> std::fmt::Result,
) -> Fallible<String> {
    let bound = data
        .len()
        .saturating_mul(width)
        .saturating_add(data.len().saturating_sub(1).saturating_mul(sep.len()));
    if bound > MAX_DATA_BYTES {
        return Err(
            EvalAltResult::ErrorDataTooLarge("Length of string".into(), Position::NONE).into(),
        );
    }
    let mut out = String::with_capacity(bound);
    for (i, &b) in data.iter().enumerate() {
        if i > 0 {
            out.push_str(sep);
        }
        // Writing to a String never fails.
        let _ = fmt(&mut out, b);
    }
    Ok(out)
}

fn binary_encode(data: &[u8], sep: &str) -> Fallible<String> {
    join_bytes(data, sep, 8, |out, b| write!(out, "{b:08b}"))
}

fn octal_encode(data: &[u8], sep: &str) -> Fallible<String> {
    join_bytes(data, sep, 3, |out, b| write!(out, "{b:o}"))
}

fn decimal_encode(data: &[u8], sep: &str) -> Fallible<String> {
    join_bytes(data, sep, 3, |out, b| write!(out, "{b}"))
}

/// Strips `0x`, `0X` and `\x` prefixes, ASCII whitespace and `: , ; -` separators, then decodes
/// the remaining hex digits.
pub(crate) fn hex_decode_lenient(input: &[u8], func: &str) -> Fallible<Vec<u8>> {
    let mut digits = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        let next = input.get(i + 1).copied();
        if (b == b'0' && matches!(next, Some(b'x' | b'X'))) || (b == b'\\' && next == Some(b'x')) {
            i += 2;
            continue;
        }
        if !(b.is_ascii_whitespace() || matches!(b, b':' | b',' | b';' | b'-')) {
            digits.push(b);
        }
        i += 1;
    }
    hex::decode(digits).map_err(|e| format!("{func}: {e}").into())
}

fn binary_decode(text: &str) -> Fallible<Blob> {
    let bits: Vec<u8> = text
        .bytes()
        .filter(|b| !(b.is_ascii_whitespace() || matches!(b, b',' | b';' | b':')))
        .collect();
    if !bits.len().is_multiple_of(8) || bits.iter().any(|b| !matches!(b, b'0' | b'1')) {
        return Err("binary_decode: expected groups of 8 binary digits".into());
    }
    Ok(bits
        .chunks(8)
        .map(|group| group.iter().fold(0u8, |acc, &bit| acc << 1 | (bit - b'0')))
        .collect())
}

/// Parses `text` split on ASCII whitespace and `seps` into bytes written in `radix`.
fn radix_tokens(text: &str, seps: &[char], radix: u32, func: &str) -> Fallible<Blob> {
    text.split(|c: char| c.is_ascii_whitespace() || seps.contains(&c))
        .filter(|tok| !tok.is_empty())
        .map(|tok| {
            u8::from_str_radix(tok, radix)
                .map_err(|_| format!("{func}: invalid byte {tok:?}").into())
        })
        .collect()
}

fn octal_decode(text: &str) -> Fallible<Blob> {
    radix_tokens(text, &[',', ';', ':', '\\'], 8, "octal_decode")
}

fn decimal_decode(text: &str) -> Fallible<Blob> {
    radix_tokens(text, &[',', ';', ':'], 10, "decimal_decode")
}

/// Big-number conversion of `data` to `alphabet`; each leading zero byte is one `alphabet[0]`.
fn radix_encode(alphabet: &[u8], data: &[u8], func: &str) -> Fallible<String> {
    if data.len() > MAX_RADIX_BYTES {
        return Err(format!("{func}: input exceeds {MAX_RADIX_BYTES} bytes").into());
    }
    let base = alphabet.len() as u32;
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    // Digits in `base`, least significant first.
    let mut digits: Vec<u8> = Vec::with_capacity(data.len() * 2);
    for &byte in &data[zeros..] {
        let mut carry = u32::from(byte);
        for d in &mut digits {
            carry += u32::from(*d) << 8;
            *d = (carry % base) as u8;
            carry /= base;
        }
        while carry > 0 {
            digits.push((carry % base) as u8);
            carry /= base;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(std::iter::repeat_n(char::from(alphabet[0]), zeros));
    out.extend(
        digits
            .iter()
            .rev()
            .map(|&d| char::from(alphabet[usize::from(d)])),
    );
    Ok(out)
}

/// Inverse of [`radix_encode`].
fn radix_decode(alphabet: &[u8], text: &str, func: &str) -> Fallible<Blob> {
    if text.len() > MAX_RADIX_ENCODED {
        return Err(format!("{func}: input exceeds {MAX_RADIX_ENCODED} bytes").into());
    }
    let base = alphabet.len() as u32;
    let mut zeros: usize = 0;
    // Bytes, least significant first.
    let mut bytes: Vec<u8> = Vec::with_capacity(text.len());
    for c in text.chars() {
        let Some(value) = alphabet.iter().position(|&a| char::from(a) == c) else {
            return Err(format!("{func}: invalid character {c:?}").into());
        };
        if value == 0 && bytes.is_empty() {
            zeros += 1;
            continue;
        }
        let mut carry = value as u32;
        for b in &mut bytes {
            carry += u32::from(*b) * base;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    if zeros.saturating_add(bytes.len()) > MAX_RADIX_BYTES {
        return Err(format!("{func}: output exceeds {MAX_RADIX_BYTES} bytes").into());
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Ok(out)
}

/// Rhai's `ErrorDataTooLarge` for native encoders whose return values bypass `set_max_string_size`.
pub(crate) fn too_large() -> Box<EvalAltResult> {
    EvalAltResult::ErrorDataTooLarge("Length of string".into(), Position::NONE).into()
}

/// Ascii85 without the `<~ ~>` wrapper; an all-zero group is `z`.
fn base85_encode(data: &[u8]) -> Fallible<String> {
    let bound = data.len().div_ceil(4).saturating_mul(5);
    if bound > MAX_DATA_BYTES {
        return Err(too_large());
    }
    let mut out = String::with_capacity(bound);
    for chunk in data.chunks(4) {
        let mut group = [0u8; 4];
        group[..chunk.len()].copy_from_slice(chunk);
        let mut value = u32::from_be_bytes(group);
        if chunk.len() == 4 && value == 0 {
            out.push('z');
            continue;
        }
        let mut digits = [0u8; 5];
        for d in digits.iter_mut().rev() {
            *d = (value % 85) as u8;
            value /= 85;
        }
        out.extend(digits[..=chunk.len()].iter().map(|&d| char::from(b'!' + d)));
    }
    Ok(out)
}

/// Ascii85 with an optional `<~ ~>` wrapper; whitespace ignored.
fn base85_decode(text: &str) -> Fallible<Blob> {
    fn push_group(out: &mut Vec<u8>, group: &[u8; 5], len: usize) -> Fallible<()> {
        let value = group.iter().fold(0u64, |acc, &d| acc * 85 + u64::from(d));
        let value =
            u32::try_from(value).map_err(|_| "base85_decode: group out of range".to_owned())?;
        out.extend_from_slice(&value.to_be_bytes()[..len]);
        Ok(())
    }
    let text = text.trim();
    let text = text.strip_prefix("<~").unwrap_or(text);
    let text = text.strip_suffix("~>").unwrap_or(text);
    let mut out = Vec::with_capacity(text.len() / 5 * 4 + 4);
    let mut group = [0u8; 5];
    let mut n = 0;
    for c in text.chars() {
        match c {
            c if c.is_ascii_whitespace() => {}
            'z' if n == 0 => out.extend_from_slice(&[0; 4]),
            'z' => return Err("base85_decode: misplaced z".into()),
            '!'..='u' => {
                group[n] = c as u8 - b'!';
                n += 1;
                if n == 5 {
                    push_group(&mut out, &group, 4)?;
                    n = 0;
                }
            }
            c => return Err(format!("base85_decode: invalid character {c:?}").into()),
        }
    }
    match n {
        0 => {}
        1 => return Err("base85_decode: truncated group".into()),
        _ => {
            group[n..].fill(84);
            push_group(&mut out, &group, n - 1)?;
        }
    }
    Ok(out)
}

fn push_percent(out: &mut String, b: u8) {
    // Writing to a String never fails.
    let _ = write!(out, "%{b:02X}");
}

fn url_encode_all(data: &[u8]) -> Fallible<String> {
    let bound = data.len().saturating_mul(3);
    if bound > MAX_DATA_BYTES {
        return Err(too_large());
    }
    let mut out = String::with_capacity(bound);
    for &b in data {
        push_percent(&mut out, b);
    }
    Ok(out)
}

/// RFC 3986: unreserved characters kept, every other byte `%XX`.
fn percent_encode(data: &[u8]) -> Fallible<String> {
    let mut out = String::with_capacity(data.len().min(MAX_DATA_BYTES));
    for &b in data {
        let add = if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            1
        } else {
            3
        };
        if out.len() + add > MAX_DATA_BYTES {
            return Err(too_large());
        }
        if add == 1 {
            out.push(char::from(b));
        } else {
            push_percent(&mut out, b);
        }
    }
    Ok(out)
}

/// Decodes `%XX` escapes, and `+` as a space when `plus_as_space`. A `%` not followed by two
/// hex digits throws.
pub(crate) fn percent_decode(input: &[u8], plus_as_space: bool, func: &str) -> Fallible<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'+' if plus_as_space => out.push(b' '),
            b'%' => {
                let hi = input.get(i + 1).copied().and_then(hex_digit);
                let lo = input.get(i + 2).copied().and_then(hex_digit);
                let (Some(hi), Some(lo)) = (hi, lo) else {
                    let end = (i + 3).min(input.len());
                    let bad = String::from_utf8_lossy(&input[i..end]);
                    return Err(format!("{func}: invalid escape {bad:?}").into());
                };
                out.push(hi << 4 | lo);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    Ok(out)
}

fn hex_digit(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

fn html_encode(text: &str) -> Fallible<String> {
    let mut out = String::with_capacity(text.len().min(MAX_DATA_BYTES));
    for c in text.chars() {
        let piece: Option<&str> = match c {
            '&' => Some("&amp;"),
            '<' => Some("&lt;"),
            '>' => Some("&gt;"),
            '"' => Some("&quot;"),
            '\'' => Some("&#x27;"),
            _ => None,
        };
        let add = piece.map_or(c.len_utf8(), str::len);
        if out.len() + add > MAX_DATA_BYTES {
            return Err(too_large());
        }
        match piece {
            Some(s) => out.push_str(s),
            None => out.push(c),
        }
    }
    Ok(out)
}

fn html_encode_all(text: &str, format: &str, func: &str) -> Fallible<String> {
    let hex = match format {
        "hex" => true,
        "dec" => false,
        _ => return Err(format!("{func}: format must be \"hex\" or \"dec\"").into()),
    };
    let mut out = String::with_capacity(text.len().saturating_mul(6).min(MAX_DATA_BYTES));
    for c in text.chars() {
        // Writing to a String never fails.
        let _ = if hex {
            write!(out, "&#x{:x};", u32::from(c))
        } else {
            write!(out, "&#{};", u32::from(c))
        };
        if out.len() > MAX_DATA_BYTES {
            return Err(too_large());
        }
    }
    Ok(out)
}

/// Decodes named HTML5, decimal and hex character references.
pub(crate) fn html_decode(text: &str) -> String {
    html_escape::decode_html_entities(text).into_owned()
}

/// Writes non-ASCII chars (every char when `all`) as `{prefix}XXXX` UTF-16 code units.
fn unicode_escape(text: &str, prefix: &str, all: bool, func: &str) -> Fallible<String> {
    if prefix != "\\u" && prefix != "%u" {
        return Err(format!("{func}: prefix must be \"\\\\u\" or \"%u\"").into());
    }
    let mut out = String::with_capacity(text.len().saturating_mul(2).min(MAX_DATA_BYTES));
    let mut units = [0u16; 2];
    for c in text.chars() {
        if !all && c.is_ascii() {
            if out.len() + 1 > MAX_DATA_BYTES {
                return Err(too_large());
            }
            out.push(c);
            continue;
        }
        let encoded = c.encode_utf16(&mut units);
        if out.len() + encoded.len() * (prefix.len() + 4) > MAX_DATA_BYTES {
            return Err(too_large());
        }
        for unit in encoded {
            // Writing to a String never fails.
            let _ = write!(out, "{prefix}{unit:04x}");
        }
    }
    Ok(out)
}

/// The UTF-16 unit of a `\uXXXX` (or `%uXXXX` when `percent`) escape at `i`.
fn escape_u4(b: &[u8], i: usize, percent: bool) -> Option<u16> {
    let lead = *b.get(i)?;
    if !(lead == b'\\' || (percent && lead == b'%')) || b.get(i + 1) != Some(&b'u') {
        return None;
    }
    let digits = b.get(i + 2..i + 6)?;
    digits
        .iter()
        .try_fold(0u16, |acc, &d| Some(acc << 4 | u16::from(hex_digit(d)?)))
}

/// The char of a `\u{H…}` escape (1 to 6 hex digits) at `i`, and the escape's length.
fn escape_u_brace(b: &[u8], i: usize) -> Option<(char, usize)> {
    if b.get(i..i + 3)? != b"\\u{" {
        return None;
    }
    let start = i + 3;
    let len = b[start..].iter().take(7).position(|&d| d == b'}')?;
    if !(1..=6).contains(&len) {
        return None;
    }
    let value = b[start..start + len]
        .iter()
        .try_fold(0u32, |acc, &d| Some(acc << 4 | u32::from(hex_digit(d)?)))?;
    Some((char::from_u32(value)?, len + 4))
}

/// Appends pending UTF-16 units; a lone surrogate becomes U+FFFD.
fn flush_units(units: &mut Vec<u16>, out: &mut String) {
    out.extend(
        char::decode_utf16(units.drain(..)).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER)),
    );
}

/// Decodes `\uXXXX`, `%uXXXX` and `\u{H…}`; everything else is copied unchanged.
pub(crate) fn unicode_unescape(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut units = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if let Some(unit) = escape_u4(b, i, true) {
            units.push(unit);
            i += 6;
            continue;
        }
        flush_units(&mut units, &mut out);
        if let Some((c, len)) = escape_u_brace(b, i) {
            out.push(c);
            i += len;
            continue;
        }
        let Some(c) = text[i..].chars().next() else {
            break;
        };
        out.push(c);
        i += c.len_utf8();
    }
    flush_units(&mut units, &mut out);
    out
}

fn string_escape(text: &str) -> Fallible<String> {
    let mut out = String::with_capacity(text.len().saturating_add(8).min(MAX_DATA_BYTES));
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c < ' ' || c == '\u{7f}' => {
                // Writing to a String never fails.
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c => out.push(c),
        }
        if out.len() > MAX_DATA_BYTES {
            return Err(too_large());
        }
    }
    Ok(out)
}

/// Decodes C/JavaScript string escapes; an unknown `\c` is `c` and a trailing `\` is kept.
fn string_unescape(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut units = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if let Some(unit) = escape_u4(b, i, false) {
            units.push(unit);
            i += 6;
            continue;
        }
        flush_units(&mut units, &mut out);
        if let Some((c, len)) = escape_u_brace(b, i) {
            out.push(c);
            i += len;
            continue;
        }
        if b[i] == b'\\' {
            let Some(next) = text[i + 1..].chars().next() else {
                out.push('\\');
                break;
            };
            let mapped = match next {
                'n' => Some('\n'),
                'r' => Some('\r'),
                't' => Some('\t'),
                'b' => Some('\u{8}'),
                'f' => Some('\u{c}'),
                'v' => Some('\u{b}'),
                '0' => Some('\0'),
                'x' => b
                    .get(i + 2..i + 4)
                    .and_then(|h| Some(hex_digit(h[0])? << 4 | hex_digit(h[1])?))
                    .map(char::from),
                _ => None,
            };
            match (next, mapped) {
                ('x', Some(c)) => {
                    out.push(c);
                    i += 4;
                }
                (_, Some(c)) => {
                    out.push(c);
                    i += 2;
                }
                (c, None) => {
                    out.push(c);
                    i += 1 + c.len_utf8();
                }
            }
            continue;
        }
        let Some(c) = text[i..].chars().next() else {
            break;
        };
        out.push(c);
        i += c.len_utf8();
    }
    flush_units(&mut units, &mut out);
    out
}

/// Whether `label` names true ISO-8859-1 (WHATWG maps these labels to windows-1252).
fn is_latin1(label: &str) -> bool {
    matches!(label, "latin1" | "iso-8859-1" | "iso8859-1")
}

fn charset_encoding(
    label: &str,
    charset: &str,
    func: &str,
) -> Fallible<&'static encoding_rs::Encoding> {
    encoding_rs::Encoding::for_label(label.as_bytes())
        .ok_or_else(|| format!("{func}: unknown charset {charset}").into())
}

fn text_encode(text: &str, charset: &str) -> Fallible<Blob> {
    let label = charset.trim().to_ascii_lowercase();
    let unmappable = || format!("text_encode: character not representable in {charset}").into();
    if is_latin1(&label) {
        return text
            .chars()
            .map(|c| u8::try_from(u32::from(c)).map_err(|_| unmappable()))
            .collect();
    }
    let encoding = charset_encoding(&label, charset, "text_encode")?;
    if encoding == encoding_rs::UTF_16LE || encoding == encoding_rs::UTF_16BE {
        let le = encoding == encoding_rs::UTF_16LE;
        return Ok(text
            .encode_utf16()
            .flat_map(|u| if le { u.to_le_bytes() } else { u.to_be_bytes() })
            .collect());
    }
    let (out, _, had_unmappable) = encoding.encode(text);
    if had_unmappable {
        return Err(unmappable());
    }
    Ok(out.into_owned())
}

fn text_decode(data: &[u8], charset: &str) -> Fallible<String> {
    let label = charset.trim().to_ascii_lowercase();
    if is_latin1(&label) {
        return Ok(encoding_rs::mem::decode_latin1(data).into_owned());
    }
    let encoding = charset_encoding(&label, charset, "text_decode")?;
    Ok(encoding.decode_without_bom_handling(data).0.into_owned())
}

fn rot13(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'a'..='z' => char::from((c as u8 - b'a' + 13) % 26 + b'a'),
            'A'..='Z' => char::from((c as u8 - b'A' + 13) % 26 + b'A'),
            c => c,
        })
        .collect()
}

fn rot47(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '!'..='~' => char::from((c as u8 - b'!' + 47) % 94 + b'!'),
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radix_base58_and_base62_round_trip_up_to_4096_bytes() {
        // 3,500 bytes, worst-case 4,096 x 0xff (expands to 5,594 base58 / 5,504 base62 chars),
        // and 4,096 x 0x00 must all round-trip cleanly.
        let pseudo_random: Vec<u8> = (0..3500usize)
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 3)) & 0xff) as u8)
            .collect();
        let max_ff = vec![0xffu8; MAX_RADIX_BYTES];
        let max_zero = vec![0x00u8; MAX_RADIX_BYTES];

        for (label, alpha) in [("base58", BASE58), ("base62", BASE62)] {
            for payload in [&pseudo_random, &max_ff, &max_zero] {
                let encoded = radix_encode(alpha, payload, label).expect("encode");
                assert!(
                    encoded.len() <= MAX_RADIX_ENCODED,
                    "{label} len={}",
                    encoded.len()
                );
                let decoded = radix_decode(alpha, &encoded, label).expect("decode");
                assert_eq!(decoded, *payload, "{label} len={}", payload.len());
            }

            // Encode rejects > 4096 bytes.
            let over = vec![0x42u8; MAX_RADIX_BYTES + 1];
            let err = radix_encode(alpha, &over, label).unwrap_err().to_string();
            assert!(err.contains("input exceeds 4096 bytes"), "{label}: {err}");

            // Decode rejects > 5600 encoded chars.
            let zero_char = char::from(alpha[0]);
            let too_long = zero_char.to_string().repeat(MAX_RADIX_ENCODED + 1);
            let err = radix_decode(alpha, &too_long, label)
                .unwrap_err()
                .to_string();
            assert!(err.contains("input exceeds 5600 bytes"), "{label}: {err}");

            // Decode rejects <= 5600 chars whose decoded output exceeds 4096 bytes.
            let over_zeros = zero_char.to_string().repeat(MAX_RADIX_BYTES + 1);
            let err = radix_decode(alpha, &over_zeros, label)
                .unwrap_err()
                .to_string();
            assert!(err.contains("output exceeds 4096 bytes"), "{label}: {err}");

            let max_char = char::from(*alpha.last().unwrap());
            let over_digits = max_char.to_string().repeat(MAX_RADIX_ENCODED);
            let err = radix_decode(alpha, &over_digits, label)
                .unwrap_err()
                .to_string();
            assert!(err.contains("output exceeds 4096 bytes"), "{label}: {err}");
        }
    }
}

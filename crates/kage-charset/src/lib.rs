//! Charset of HTTP bodies, so kage reads non-UTF-8 text as the site meant it.
//!
//! [`sniff`] is a port of jsdom/html-encoding-sniffer (the WHATWG prescan; see `UPSTREAM.md`).
//! The rest is kage's: which encoding a body uses ([`body_encoding`]: BOM, `charset` label,
//! `<meta>`/XML declaration, then UTF-8 or a chardetng guess), and decoding and encoding text
//! with it ([`decode`], [`decode_part`], [`decode_clipped`], [`decode_message`], [`encode`]).

#![forbid(unsafe_code)]

pub mod sniff;

use std::borrow::Cow;

use chardetng::{EncodingDetector, Iso2022JpDetection, Utf8Detection};
pub use encoding_rs::Encoding;
use encoding_rs::{CoderResult, REPLACEMENT, UTF_8, UTF_16BE, UTF_16LE};

use crate::sniff::SniffOptions;

/// Bytes chardetng reads from an unlabeled non-UTF-8 body.
pub const GUESS_LIMIT: usize = 64 * 1024;

/// Bytes of an HTML page the `<meta>` prescan reads (the WHATWG limit).
const PRESCAN_LIMIT: usize = 1024;

/// The `charset` parameter of a Content-Type (the first one, quotes stripped).
pub fn charset_label(content_type: &str) -> Option<&str> {
    content_type.split(';').skip(1).find_map(|param| {
        let (name, value) = param.split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("charset") {
            return None;
        }
        let value = value.trim();
        Some(
            value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(value),
        )
    })
}

/// The encoding a `charset` label names; an unknown label and the `replacement` labels
/// (`iso-2022-kr`, …) count as none.
fn label_encoding(content_type: &str) -> Option<&'static Encoding> {
    charset_label(content_type).and_then(|l| Encoding::for_label_no_replacement(l.as_bytes()))
}

/// The essence of a Content-Type: `text/html` → HTML, `text/xml`, `application/xml` or any
/// `+xml` → XML.
enum Markup {
    Html,
    Xml,
    Other,
}

fn markup(content_type: &str) -> Markup {
    let essence = content_type.split(';').next().unwrap_or_default().trim();
    let is = |s: &str| essence.eq_ignore_ascii_case(s);
    let plus_xml =
        essence.len() > 4 && essence.as_bytes()[essence.len() - 4..].eq_ignore_ascii_case(b"+xml");
    if is("text/html") {
        Markup::Html
    } else if is("text/xml") || is("application/xml") || plus_xml {
        Markup::Xml
    } else {
        Markup::Other
    }
}

/// Whether `b` is UTF-8, a character cut at the end allowed.
fn is_utf8(b: &[u8]) -> bool {
    match std::str::from_utf8(b) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(),
    }
}

/// The encoding of a whole body (byte 0 first), per the WHATWG order:
///
/// 1. HTML (`text/html`) and XML (`text/xml`, `application/xml`, any `+xml`) essences:
///    [`sniff::sniff`] = BOM > label > `<meta>` prescan (1024 bytes) / XML declaration.
/// 2. Other types: the BOM, then the label.
///
/// The label is [`charset_label`] through `Encoding::for_label_no_replacement`: an unknown or
/// replacement label counts as none, as does a `replacement` the sniff finds.
///
/// 3. Nothing found: UTF-8 when the bytes are UTF-8 (a character cut at the end still counts);
///    else chardetng's guess from the first [`GUESS_LIMIT`] bytes.
pub fn body_encoding(content_type: &str, body: &[u8]) -> &'static Encoding {
    let label = label_encoding(content_type);
    let found = match markup(content_type) {
        m @ (Markup::Html | Markup::Xml) => {
            let o = SniffOptions {
                xml: matches!(m, Markup::Xml),
                transport_label: label.and(charset_label(content_type)).map(str::as_bytes),
                default_encoding: None,
                max_prescan_bytes: Some(PRESCAN_LIMIT),
            };
            sniff::sniff(body, &o).filter(|&e| e != REPLACEMENT)
        }
        Markup::Other => Encoding::for_bom(body).map(|(e, _)| e).or(label),
    };
    if let Some(e) = found {
        return e;
    }
    if is_utf8(body) {
        return UTF_8;
    }
    let mut detector = EncodingDetector::new(Iso2022JpDetection::Deny);
    detector.feed(&body[..body.len().min(GUESS_LIMIT)], true);
    detector.guess(None, Utf8Detection::Allow)
}

/// The encoding of a window that does not start the body: the label, else UTF-8.
pub fn part_encoding(content_type: &str) -> &'static Encoding {
    label_encoding(content_type).unwrap_or(UTF_8)
}

/// A whole body as text: [`body_encoding`], BOM removed. Borrowed when the bytes are already
/// valid UTF-8 (or ASCII in an ASCII-compatible encoding).
pub fn decode<'a>(content_type: &str, body: &'a [u8]) -> Cow<'a, str> {
    body_encoding(content_type, body)
        .decode_with_bom_removal(body)
        .0
}

/// A window not at byte 0 as text: [`part_encoding`], no BOM handling.
pub fn decode_part<'a>(content_type: &str, part: &'a [u8]) -> Cow<'a, str> {
    part_encoding(content_type)
        .decode_without_bom_handling(part)
        .0
}

/// At most `max` UTF-8 bytes of `bytes` decoded with `encoding`, and the raw bytes consumed:
/// at least 1 when `bytes` is not empty, so paging with a tiny `max` always moves on (a lone
/// malformed byte then still shows as U+FFFD; the start of a longer character shows nothing).
pub fn decode_clipped(encoding: &'static Encoding, bytes: &[u8], max: usize) -> (String, usize) {
    // Room for the output of one raw byte (U+FFFD, or a held character completed).
    const STEP: usize = 32;
    let mut decoder = encoding.new_decoder_without_bom_handling();
    let mut buf = vec![0u8; max];
    let Ok(dst) = std::str::from_utf8_mut(&mut buf) else {
        unreachable!("zero bytes are UTF-8");
    };
    // encoding_rs stops while the worst case of the next character no longer fits, before
    // reading it: what it read is all written.
    let (result, read, written, _) = decoder.decode_to_str(bytes, dst, true);
    let mut out = dst[..written].to_owned();
    let mut done = read;
    if result == CoderResult::OutputFull {
        // Fill the last few bytes one raw byte at a time; bytes that start a character count
        // once the character fits.
        let mut step = String::with_capacity(STEP);
        for (i, b) in bytes.iter().enumerate().skip(read) {
            step.clear();
            let last = i + 1 == bytes.len();
            let _ = decoder.decode_to_string(std::slice::from_ref(b), &mut step, last);
            if step.is_empty() {
                continue;
            }
            if out.len() + step.len() > max {
                break;
            }
            out.push_str(&step);
            done = i + 1;
        }
    }
    if done > 0 || bytes.is_empty() {
        return (out, done);
    }
    // No room for the first character: one raw byte, decoded as far as it goes alone.
    let mut decoder = encoding.new_decoder_without_bom_handling();
    let mut one = String::with_capacity(STEP);
    let _ = decoder.decode_to_string(&bytes[..1], &mut one, false);
    (one, 1)
}

/// The end of the head of a raw HTTP message and the length of its blank-line separator: the
/// earliest `\r\n\r\n` or `\n\n`.
fn head_end(raw: &[u8]) -> Option<(usize, usize)> {
    let crlf = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let lf = raw.windows(2).position(|w| w == b"\n\n");
    match (crlf, lf) {
        (Some(c), Some(l)) if l < c => Some((l, 2)),
        (Some(c), _) => Some((c, 4)),
        (None, Some(l)) => Some((l, 2)),
        (None, None) => None,
    }
}

/// A raw HTTP message (head, blank line, body) as text: the head lossy UTF-8, the body
/// [`decode`]d with the head's Content-Type. Without a blank line, all lossy UTF-8.
pub fn decode_message(raw: &[u8]) -> String {
    let Some((end, sep)) = head_end(raw) else {
        return String::from_utf8_lossy(raw).into_owned();
    };
    let head = String::from_utf8_lossy(&raw[..end]);
    let body = &raw[end + sep..];
    let text = decode(head_content_type(&head), body);
    let mut out = String::with_capacity(head.len() + sep + text.len());
    out.push_str(&head);
    out.push_str(&String::from_utf8_lossy(&raw[end..end + sep]));
    out.push_str(&text);
    out
}

/// The value of the first `Content-Type:` line of a head (any line, the name before the first
/// `:` trimmed, ASCII case-insensitive), trimmed; `""` when none.
pub fn head_content_type(head: &str) -> &str {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(n, _)| n.trim().eq_ignore_ascii_case("content-type"))
        .map_or("", |(_, v)| v.trim())
}

/// `text` in `encoding`. UTF-8 is borrowed; UTF-16LE/BE are written here (encoding_rs encodes
/// those as UTF-8); other encodings go through `Encoding::encode`, where a character the
/// encoding lacks becomes a numeric character reference.
pub fn encode<'a>(encoding: &'static Encoding, text: &'a str) -> Cow<'a, [u8]> {
    if encoding == UTF_8 {
        Cow::Borrowed(text.as_bytes())
    } else if encoding == UTF_16LE {
        Cow::Owned(text.encode_utf16().flat_map(u16::to_le_bytes).collect())
    } else if encoding == UTF_16BE {
        Cow::Owned(text.encode_utf16().flat_map(u16::to_be_bytes).collect())
    } else {
        encoding.encode(text).0
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use encoding_rs::{EUC_KR, SHIFT_JIS, WINDOWS_1251};

    use super::*;

    fn sjis(s: &str) -> Vec<u8> {
        SHIFT_JIS.encode(s).0.into_owned()
    }

    fn euckr(s: &str) -> Vec<u8> {
        EUC_KR.encode(s).0.into_owned()
    }

    fn cp1251(s: &str) -> Vec<u8> {
        WINDOWS_1251.encode(s).0.into_owned()
    }

    fn utf16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn cat(a: &[u8], b: &[u8]) -> Vec<u8> {
        [a, b].concat()
    }

    #[test]
    fn decodes_labels_meta_declarations_and_guesses() {
        assert_eq!(
            decode("text/html; charset=Shift_JIS", &sjis("検索テスト")),
            "検索テスト"
        );
        let meta = cat(b"<meta charset=\"euc-kr\">", &euckr("한국어"));
        assert!(decode("text/html", &meta).contains("한국어"));
        let text = "日本語のテキスト".repeat(20);
        assert_eq!(decode("text/plain", &sjis(&text)), text);
        assert_eq!(
            decode("text/plain; charset=\"windows-1252\"", b"caf\xe9"),
            "café"
        );
        assert_eq!(decode("text/plain", b"\xef\xbb\xbfhi"), "hi");
        assert_eq!(
            decode("text/html; charset=UTF-16LE", &utf16le("<p>x</p>")),
            "<p>x</p>"
        );
        let xml = cat(
            b"<?xml version=\"1.0\" encoding=\"windows-1251\"?>",
            &cp1251("тест"),
        );
        assert!(decode("application/xml", &xml).contains("тест"));
        assert_matches!(decode("text/plain", "ok é".as_bytes()), Cow::Borrowed(_));
        assert_eq!(decode("text/plain; charset=iso-2022-kr", b"abc"), "abc");
        assert_eq!(
            decode_part("text/plain; charset=Shift_JIS", &sjis("部分")),
            "部分"
        );
    }

    #[test]
    fn clipped_decoding_always_moves_on() {
        assert_eq!(decode_clipped(UTF_8, "aé".as_bytes(), 2), ("a".into(), 1));
        assert_eq!(decode_clipped(UTF_8, b"\xff", 2), ("\u{fffd}".into(), 1));
        assert_eq!(decode_clipped(UTF_8, "é".as_bytes(), 1), (String::new(), 1));
        assert_eq!(decode_clipped(UTF_8, b"", 4), (String::new(), 0));
        // 20 invalid bytes are 60 UTF-8 bytes of U+FFFD: 30 fit 10.
        let (s, n) = decode_clipped(UTF_8, &[0xff; 20], 30);
        assert_eq!((s.chars().count(), n), (10, 10));
        // "hi" + one U+FFFD fill 5 of 6 bytes.
        assert_eq!(
            decode_clipped(UTF_8, b"hi\xff\xfeok", 6),
            ("hi\u{fffd}".into(), 3)
        );
        assert_eq!(
            decode_clipped(UTF_8, "😀abc".as_bytes(), 2),
            (String::new(), 1)
        );
        assert_eq!(
            decode_clipped(SHIFT_JIS, &sjis("検索"), 3),
            ("検".into(), 2)
        );
    }

    #[test]
    fn clipped_pages_reassemble_the_text() {
        let text = "aé検索テスト😀한국어 x";
        for (encoding, bytes) in [
            (UTF_8, text.as_bytes().to_vec()),
            (SHIFT_JIS, sjis("aé検索テスト x")),
            (EUC_KR, euckr("a한국어 x")),
            (UTF_16LE, utf16le(text)),
        ] {
            let whole = encoding.decode_without_bom_handling(&bytes).0;
            for max in 4..=9 {
                let (mut out, mut pos) = (String::new(), 0);
                while pos < bytes.len() {
                    let (page, n) = decode_clipped(encoding, &bytes[pos..], max);
                    assert!(n > 0, "{} max {max}: no progress", encoding.name());
                    assert!(page.len() <= max, "{} max {max}: {page:?}", encoding.name());
                    out.push_str(&page);
                    pos += n;
                }
                assert_eq!(out, whole, "{} max {max}", encoding.name());
            }
        }
    }

    #[test]
    fn messages_and_heads() {
        let msg = cat(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=Shift_JIS\r\n\r\n",
            &sjis("テスト"),
        );
        assert!(decode_message(&msg).ends_with("テスト"));
        assert!(decode_message(&msg).starts_with("HTTP/1.1 200 OK\r\n"));
        assert_eq!(
            decode_message(b"no blank line \xff"),
            "no blank line \u{fffd}"
        );
        assert_eq!(
            head_content_type("GET http://a:1/ HTTP/1.1\nContent-Type: x/y\n"),
            "x/y"
        );
        assert_eq!(head_content_type("HTTP 200\nX: y"), "");
        assert_eq!(
            charset_label("text/html; q=1; charset=\"utf-8\""),
            Some("utf-8")
        );
        assert_eq!(charset_label("text/html"), None);
    }

    #[test]
    fn encode_round_trips_the_decoded_text() {
        for (ct, body) in [
            ("text/plain; charset=Shift_JIS", sjis("検索テスト")),
            ("text/plain; charset=UTF-16LE", utf16le("<p>x é</p>")),
        ] {
            let text = decode(ct, &body);
            let again = encode(body_encoding(ct, &body), &text);
            assert_eq!(decode(ct, &again), text, "{ct}");
        }
        assert_matches!(encode(UTF_8, "x"), Cow::Borrowed(b"x"));
    }
}

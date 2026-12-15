//! [kage-mime] HTTP layer over the detection table: `Content-Type` and extension lookups, the
//! text/binary verdict for a declared type plus a body head, and a conservative sniff for an
//! undeclared body. Kage-only; upstream has no equivalent.

use std::collections::HashMap;
use std::sync::LazyLock;

use crate::tree::{
    DECLARED_ONLY, ROOT, html_markup, is_binary_data_byte, is_utf8_prefix, utf16_root, xml_prolog,
};
use crate::{
    MimeType, READ_LIMIT, TEXT_HTML, TEXT_HTML_BASE, TEXT_UTF8, TEXT_XML, TEXT_XML_BASE, detect,
};

/// One `Content-Type` essence of the table.
struct TypeEntry {
    /// Lowercase essence (`type/subtype`, no parameters).
    key: Box<str>,
    /// First node in visit order declaring the essence (as its type or an alias).
    node: &'static MimeType,
    /// Whether any node declaring the essence is text.
    text: bool,
}

/// One file extension of the table.
struct ExtEntry {
    /// Lowercase extension without the leading `.`.
    key: Box<str>,
    node: &'static MimeType,
}

/// Both lookups, sorted by key for binary search.
struct Index {
    types: Vec<TypeEntry>,
    exts: Vec<ExtEntry>,
}

static INDEX: LazyLock<Index> = LazyLock::new(build_index);

fn build_index() -> Index {
    let mut nodes: Vec<(&'static MimeType, usize)> = Vec::new();
    ROOT.visit(0, &mut |node, depth| nodes.push((node, depth)));
    nodes.extend(DECLARED_ONLY.iter().map(|&node| (node, 1)));

    let mut types: HashMap<String, (&'static MimeType, bool)> = HashMap::new();
    for &(node, _) in &nodes {
        let text = node.kind().is_text();
        for mime in std::iter::once(node.mime()).chain(node.aliases().iter().copied()) {
            let key = essence(mime.as_bytes());
            if key.is_empty() {
                continue;
            }
            let key = String::from_utf8_lossy(key).to_ascii_lowercase();
            types.entry(key).or_insert((node, false)).1 |= text;
        }
    }
    let mut types: Vec<TypeEntry> = types
        .into_iter()
        .map(|(key, (node, text))| TypeEntry {
            key: key.into_boxed_str(),
            node,
            text,
        })
        .collect();
    types.sort_unstable_by(|a, b| a.key.cmp(&b.key));

    // Pass 1: primary extensions, first node in visit order wins.
    let mut exts: HashMap<String, &'static MimeType> = HashMap::new();
    for &(node, _) in &nodes {
        if let Some(key) = ext_key(node.extension()) {
            exts.entry(key).or_insert(node);
        }
    }
    // Pass 2: extension aliases for keys pass 1 left unset; deepest node wins, ties go to the
    // first in visit order.
    let mut aliases: HashMap<String, (&'static MimeType, usize)> = HashMap::new();
    for &(node, depth) in &nodes {
        for ext in node.extension_aliases() {
            let Some(key) = ext_key(ext) else { continue };
            if exts.contains_key(&key) {
                continue;
            }
            aliases
                .entry(key)
                .and_modify(|best| {
                    if depth > best.1 {
                        *best = (node, depth);
                    }
                })
                .or_insert((node, depth));
        }
    }
    exts.extend(aliases.into_iter().map(|(key, (node, _))| (key, node)));
    let mut exts: Vec<ExtEntry> = exts
        .into_iter()
        .map(|(key, node)| ExtEntry {
            key: key.into_boxed_str(),
            node,
        })
        .collect();
    exts.sort_unstable_by(|a, b| a.key.cmp(&b.key));

    Index { types, exts }
}

fn ext_key(ext: &str) -> Option<String> {
    let ext = ext.strip_prefix('.').unwrap_or(ext);
    (!ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

/// The bytes before `;`, ASCII-trimmed.
fn essence(content_type: &[u8]) -> &[u8] {
    content_type
        .split(|&b| b == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii()
}

fn lower(bytes: &[u8]) -> impl Iterator<Item = u8> + Clone + '_ {
    bytes.iter().map(u8::to_ascii_lowercase)
}

/// An index entry, sorted and searched by its lowercase key.
trait Keyed {
    fn key(&self) -> &str;
}

impl Keyed for TypeEntry {
    fn key(&self) -> &str {
        &self.key
    }
}

impl Keyed for ExtEntry {
    fn key(&self) -> &str {
        &self.key
    }
}

/// Binary search of `entries` (sorted by key) for the key spelled by `query`.
fn find<T: Keyed>(entries: &[T], query: impl Iterator<Item = u8> + Clone) -> Option<&T> {
    entries
        .binary_search_by(|entry| entry.key().bytes().cmp(query.clone()))
        .ok()
        .map(|i| &entries[i])
}

/// The type entry for an essence: exact, else its RFC 6838 `+suffix` as `application/<suffix>`.
fn lookup_entry(essence: &[u8]) -> Option<&'static TypeEntry> {
    if essence.is_empty() {
        return None;
    }
    let types = &INDEX.types;
    if let Some(entry) = find(types, lower(essence)) {
        return Some(entry);
    }
    let slash = essence.iter().position(|&b| b == b'/')?;
    let subtype = &essence[slash + 1..];
    let plus = subtype.iter().rposition(|&b| b == b'+')?;
    let suffix = &subtype[plus + 1..];
    if suffix.is_empty() {
        return None;
    }
    find(types, b"application/".iter().copied().chain(lower(suffix)))
}

/// The table entry for a `Content-Type` value: parameters ignored, case-insensitive, aliases
/// included; an unknown `type/x+suffix` resolves through `application/suffix` (`+json`, `+xml`,
/// `+zip` …).
pub fn lookup(content_type: impl AsRef<[u8]>) -> Option<&'static MimeType> {
    lookup_entry(essence(content_type.as_ref())).map(|entry| entry.node)
}

/// The table entry for a file extension, with or without its leading `.`, case-insensitive.
pub fn by_extension(ext: &str) -> Option<&'static MimeType> {
    let ext = ext.strip_prefix('.').unwrap_or(ext);
    if ext.is_empty() {
        return None;
    }
    find(&INDEX.exts, lower(ext.as_bytes())).map(|entry| entry.node)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Declared {
    Text,
    Binary,
    Unknown,
}

/// What a `Content-Type` says about its body: top-level `text` is text (RFC 2046 §4.1), a known
/// type is text or binary per the table, anything else leaves it to the bytes.
fn declared(content_type: &[u8]) -> Declared {
    let essence = essence(content_type);
    if essence.is_empty() {
        return Declared::Unknown;
    }
    let top = essence.split(|&b| b == b'/').next().unwrap_or_default();
    if top.trim_ascii().eq_ignore_ascii_case(b"text") {
        return Declared::Text;
    }
    match lookup_entry(essence) {
        Some(entry) if entry.text => Declared::Text,
        Some(_) => Declared::Binary,
        None => Declared::Unknown,
    }
}

/// Whether a body is binary, from its declared `Content-Type` (may be empty) and its head (only
/// the first [`READ_LIMIT`] bytes are read).
///
/// A type the table knows as binary is binary whatever the bytes. A UTF-16 body (a UTF-16
/// byte-order mark, or a UTF-16 `charset`) is judged by its code units: text unless one is a
/// WHATWG binary data character or an unpaired surrogate. Otherwise a WHATWG binary data byte
/// makes it binary and UTF-8 (a character cut at the window end allowed) makes it text; other
/// 8-bit bytes are text only under a declared text type.
pub fn is_binary(content_type: impl AsRef<[u8]>, head: &[u8]) -> bool {
    let content_type = content_type.as_ref();
    let declared = declared(content_type);
    if declared == Declared::Binary {
        return true;
    }
    let head = &head[..head.len().min(READ_LIMIT)];
    if head.is_empty() {
        return false;
    }
    // UTF-16 text is full of NUL bytes: its code units decide (kage-charset decodes it).
    let utf16 = match utf16_root(head) {
        Some(_) => Some((head[0] == 0xff, &head[2..])),
        None => declared_utf16(content_type).map(|le| (le, head)),
    };
    if let Some((le, units)) = utf16 {
        return !utf16_text(units, le);
    }
    if head.iter().any(|&b| is_binary_data_byte(b)) {
        return true;
    }
    if is_utf8_prefix(head) {
        return false;
    }
    declared != Declared::Text
}

/// Whether `units` (UTF-16, little-endian when `le`) read as text: no WHATWG binary data
/// character and no unpaired surrogate. A unit or surrogate pair cut at the end is allowed.
fn utf16_text(units: &[u8], le: bool) -> bool {
    let (chunks, _) = units.as_chunks::<2>();
    let mut high = false;
    for &pair in chunks {
        let u = if le {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        };
        let is_low = (0xdc00..=0xdfff).contains(&u);
        if high != is_low {
            return false;
        }
        high = (0xd800..=0xdbff).contains(&u);
        if u8::try_from(u).is_ok_and(is_binary_data_byte) {
            return false;
        }
    }
    true
}

/// The byte order the `charset` parameter of `content_type` (quotes stripped, any ASCII case)
/// names when it is a WHATWG label of UTF-16: `Some(true)` for UTF-16LE, `Some(false)` for
/// UTF-16BE.
fn declared_utf16(content_type: &[u8]) -> Option<bool> {
    const LE: [&[u8]; 7] = [
        b"utf-16",
        b"utf-16le",
        b"unicode",
        b"unicodefeff",
        b"ucs-2",
        b"csunicode",
        b"iso-10646-ucs-2",
    ];
    const BE: [&[u8]; 2] = [b"utf-16be", b"unicodefffe"];
    let params = content_type.split(|&b| b == b';').skip(1);
    for param in params {
        let Some(eq) = param.iter().position(|&b| b == b'=') else {
            continue;
        };
        if !param[..eq].trim_ascii().eq_ignore_ascii_case(b"charset") {
            continue;
        }
        let value = param[eq + 1..].trim_ascii();
        let value = value
            .strip_prefix(b"\"")
            .and_then(|v| v.strip_suffix(b"\""))
            .unwrap_or(value);
        let is = |labels: &[&[u8]]| labels.iter().any(|l| value.eq_ignore_ascii_case(l));
        return if is(&LE) {
            Some(true)
        } else if is(&BE) {
            Some(false)
        } else {
            None
        };
    }
    None
}

/// The `Content-Type` for an undeclared body, from its head (only the first [`READ_LIMIT`] bytes
/// are read). Conservative, like Go's `DetectContentType`: UTF-8 text is `text/html`, `text/xml`
/// or `text/plain` only, never a script or document type; 8-bit (non-UTF-8) HTML is still
/// `text/html`; other bodies get their detected type.
pub fn sniff_content_type(head: &[u8]) -> &'static str {
    let head = &head[..head.len().min(READ_LIMIT)];
    if head.is_empty() {
        return TEXT_UTF8;
    }
    if let Some(root) = utf16_root(head) {
        return root.mime();
    }
    let node = detect(head);
    let textual = !head.iter().any(|&b| is_binary_data_byte(b));
    if textual && is_utf8_prefix(head) {
        if node.is(TEXT_HTML_BASE) {
            TEXT_HTML
        } else if node.is(TEXT_XML_BASE) || xml_prolog(head) {
            TEXT_XML
        } else {
            TEXT_UTF8
        }
    } else if textual && html_markup(head) {
        // Upstream detects HTML only under UTF-8; Go's sniffer does not require it.
        TEXT_HTML
    } else {
        node.mime()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::*;

    #[test]
    fn binary_verdict() {
        assert!(!is_binary("image/svg+xml", b"<svg onload=alert(1)></svg>"));
        assert!(!is_binary("image/svg+xml", b""));
        assert!(!is_binary("model/gltf+json", br#"{"asset":{}}"#));
        assert!(!is_binary("application/vnd.api+json", b""));
        assert!(is_binary("application/zip", b""));
        assert!(is_binary("Application/PDF; x=1", b"%PDF-1.7\n"));
        assert!(is_binary("application/msgpack", &[0x81, 0xa1, 0x61, 0x01]));
        assert!(is_binary("application/x-protobuf", b""));
        assert!(is_binary("", &[0x08, 0x01]));
        assert!(is_binary("text/plain", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"));
        assert!(!is_binary(
            "text/html; charset=ISO-8859-1",
            b"<p>Caf\xe9</p>"
        ));
        assert!(is_binary("", b"<p>Caf\xe9</p>"));
        let mut cut = vec![b'a'; READ_LIMIT - 1];
        cut.extend_from_slice("é".as_bytes());
        assert!(!is_binary("", &cut));
        assert!(!is_binary("text/plain", b"\xff\xfeh\0i\0"));
        assert!(!is_binary("text/plain", b"\xff\xfe\x2d\x4e\x87\x65"));
        assert!(!is_binary("text/html; charset=UTF-16LE", b"<\0p\0>\0"));
        assert!(!is_binary("text/html; charset=\"utf-16\"", b"\0<\0p\0>"));
        assert!(is_binary("application/pdf", b"\xff\xfeh\0"));
        // UTF-32LE shares the FF FE mark: its NUL units are binary.
        assert!(is_binary("", b"\xff\xfe\0\0<\0\0\0"));
        // An unpaired surrogate is not text; a pair cut at the window end is.
        assert!(is_binary("text/plain", b"\xff\xfe\x00\xd8x\0"));
        assert!(!is_binary("text/plain", b"\xff\xfex\0\x3d\xd8"));
        assert!(!is_binary("text/plain; charset=utf-16be", b"\0<\0p\0>"));
        assert!(!is_binary("", b""));
        assert!(!is_binary("application/x-unknown", b"hello"));
        assert!(!is_binary("text/x-3d-model", b"3DGeometry"));
        assert!(!is_binary(
            "application/x-pem-file",
            b"-----BEGIN CERTIFICATE REQUEST-----\n"
        ));
        assert!(!is_binary("text/plain", b"\x1b[31mred\x1b[0m\tok\r\n\x0c"));
        assert!(!is_binary(
            "application/pgp-keys",
            b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
        ));
        assert!(!is_binary(
            "application/pgp-signature",
            b"-----BEGIN PGP SIGNATURE-----\n"
        ));
        assert!(is_binary("application/pgp-keys", &[0x99, 0x01, 0x0d, 0x04]));
    }

    #[test]
    fn lookup_content_types() {
        let mime = |ct: &str| lookup(ct).map(MimeType::mime);
        assert_eq!(mime("Text/HTML; charset=utf-8"), Some(TEXT_HTML));
        assert_eq!(mime("application/x-javascript"), Some(TEXT_JAVASCRIPT));
        assert_eq!(mime("application/problem+json"), Some(APPLICATION_JSON));
        assert_eq!(mime("text/css"), Some(TEXT_CSS));
        assert_eq!(
            mime("application/vnd.google.protobuf"),
            Some(APPLICATION_X_PROTOBUF)
        );
        assert_eq!(mime("application/vnd.msgpack"), Some(APPLICATION_MSGPACK));
        assert_eq!(mime("application/font-woff"), Some(FONT_WOFF));
        assert_eq!(mime(""), None);
        assert_eq!(mime("nonsense"), None);
        assert_eq!(mime("application/x-nope"), None);
    }

    #[test]
    fn lookup_extensions() {
        let mime = |ext: &str| by_extension(ext).map(MimeType::mime);
        assert_eq!(mime("txt"), Some(TEXT_UTF8));
        assert_eq!(mime(".HTML"), Some(TEXT_HTML));
        assert_eq!(mime("htm"), Some(TEXT_HTML));
        assert_eq!(mime("jpeg"), Some(IMAGE_JPEG));
        assert_eq!(mime("mjs"), Some(TEXT_JAVASCRIPT));
        assert_eq!(mime("css"), Some(TEXT_CSS));
        assert_eq!(mime("json"), Some(APPLICATION_JSON));
        assert_eq!(mime("xml"), Some(TEXT_XML));
        assert_eq!(mime("svg"), Some(IMAGE_SVG_XML));
        assert_eq!(mime(""), None);
        assert_eq!(mime("."), None);
        assert_eq!(mime("nope"), None);
    }

    #[test]
    fn sniffs_conservatively() {
        assert_eq!(
            sniff_content_type(b"  <!DOCTYPE html><html></html>"),
            TEXT_HTML
        );
        assert_eq!(
            sniff_content_type(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"),
            IMAGE_PNG
        );
        assert_eq!(sniff_content_type(&"plain é".as_bytes()[..7]), TEXT_UTF8);
        assert_eq!(
            sniff_content_type(b"<!DOCTYPE html><html><p>Caf\xe9</p></html>"),
            TEXT_HTML
        );
        assert_eq!(
            sniff_content_type(&[0x80, 0x81, 0, 0]),
            APPLICATION_OCTET_STREAM
        );
        assert_eq!(
            sniff_content_type(b"<?xml version=\"1.0\"?><rss version=\"2.0\"></rss>"),
            TEXT_XML
        );
        assert_eq!(
            sniff_content_type(b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>"),
            TEXT_UTF8
        );
        assert_eq!(sniff_content_type(b"solid cube\n"), TEXT_UTF8);
        assert_eq!(sniff_content_type(b"#!/bin/sh\necho hi\n"), TEXT_UTF8);
        assert_eq!(sniff_content_type(b"\xff\xfeh\0i\0"), TEXT_UTF16_LE);
        assert_eq!(sniff_content_type(b""), TEXT_UTF8);
        assert_eq!(
            sniff_content_type(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"),
            APPLICATION_PDF
        );
    }
}

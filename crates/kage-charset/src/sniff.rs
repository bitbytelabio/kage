//! [kage-charset] Port of `lib/html-encoding-sniffer.js` (jsdom/html-encoding-sniffer 7.0.0): the
//! WHATWG encoding sniffing of an HTML byte stream (BOM, transport label, `<meta>` prescan, XML
//! declaration) and WebKit's XML variant. Function by function; JS `undefined` reads past the
//! end are bounds-checked reads that compare unequal.

use encoding_rs::{Encoding, UTF_8, UTF_16BE, UTF_16LE, WINDOWS_1252, X_USER_DEFINED};

/// Options of [`sniff`] (upstream's second argument).
#[derive(Clone, Copy, Debug)]
pub struct SniffOptions<'a> {
    /// WebKit XML mode; HTML otherwise.
    pub xml: bool,
    /// `transportLayerEncodingLabel`.
    pub transport_label: Option<&'a [u8]>,
    /// `defaultEncoding`; `None`: report nothing when nothing is found.
    pub default_encoding: Option<&'static Encoding>,
    /// `maxPrescanBytes`; `None` = Infinity. Ignored in XML mode.
    pub max_prescan_bytes: Option<usize>,
}

impl SniffOptions<'_> {
    /// Upstream's HTML defaults: windows-1252, a 1024-byte meta prescan.
    pub const HTML: Self = Self {
        xml: false,
        transport_label: None,
        default_encoding: Some(WINDOWS_1252),
        max_prescan_bytes: Some(1024),
    };
    /// Upstream's XML defaults: UTF-8.
    pub const XML: Self = Self {
        xml: true,
        transport_label: None,
        default_encoding: Some(UTF_8),
        max_prescan_bytes: None,
    };
}

/// The encoding of `bytes` (upstream's exported function): the BOM, then the transport label,
/// then (HTML) the UTF-16 `<?x` signatures, the `<meta>` prescan and the XML declaration, or
/// (XML, from eight bytes on) the signatures and the XML declaration; else the default.
pub fn sniff(bytes: &[u8], o: &SniffOptions<'_>) -> Option<&'static Encoding> {
    // [kage-charset] Upstream's RangeError/TypeError argument checks are dropped: the types
    // enforce them, and `max_prescan_bytes` is ignored in XML mode.
    let mut encoding = Encoding::for_bom(bytes).map(|(e, _)| e);
    if encoding.is_none()
        && let Some(label) = o.transport_label
    {
        encoding = Encoding::for_label(label);
    }
    if o.xml {
        // Follow WebKit's XML encoding sniffing until https://github.com/whatwg/html/issues/12968
        // is resolved. WebKit waits for eight bytes before checking the six-byte UTF-16 `<?x`
        // signatures or an XML declaration.
        if encoding.is_none() && bytes.len() >= 8 {
            encoding = if utf16le_signature(bytes) {
                Some(UTF_16LE)
            } else if utf16be_signature(bytes) {
                Some(UTF_16BE)
            } else {
                xml_declaration_encoding(bytes)
            };
        }
    } else if encoding.is_none() {
        encoding = prescan_html_encoding(bytes, o.max_prescan_bytes);
    }
    encoding.or(o.default_encoding)
}

/// A bounds-checked read: `None` past the end (JS `undefined`).
fn at(b: &[u8], i: usize) -> Option<u8> {
    b.get(i).copied()
}

/// The six-byte UTF-16LE `<?x` signature.
fn utf16le_signature(b: &[u8]) -> bool {
    b.starts_with(&[0x3c, 0x00, 0x3f, 0x00, 0x78, 0x00])
}

/// The six-byte UTF-16BE `<?x` signature.
fn utf16be_signature(b: &[u8]) -> bool {
    b.starts_with(&[0x00, 0x3c, 0x00, 0x3f, 0x00, 0x78])
}

/// <https://html.spec.whatwg.org/multipage/parsing.html#prescan-a-byte-stream-to-determine-its-encoding>
fn prescan_html_encoding(b: &[u8], max_prescan_bytes: Option<usize>) -> Option<&'static Encoding> {
    // Six-byte UTF-16 `<?x` signatures.
    if utf16le_signature(b) {
        return Some(UTF_16LE);
    }
    if utf16be_signature(b) {
        return Some(UTF_16BE);
    }
    let end = max_prescan_bytes.map_or(b.len(), |m| m.min(b.len()));
    // The XML declaration scan is not subject to the meta prescan's byte limit.
    prescan_meta_charset(&b[..end]).or_else(|| xml_declaration_encoding(b))
}

fn prescan_meta_charset(b: &[u8]) -> Option<&'static Encoding> {
    let l = b.len();
    let mut i = 0;
    while i < l {
        if b[i] == b'<' {
            let (c1, c2, c3, c4, c5) = (
                at(b, i + 1),
                at(b, i + 2),
                at(b, i + 3),
                at(b, i + 4),
                at(b, i + 5),
            );
            let is = |c: Option<u8>, lower: u8| c.is_some_and(|c| c.to_ascii_lowercase() == lower);
            if c1 == Some(b'!') && c2 == Some(b'-') && c3 == Some(b'-') {
                // `<!--`: skip to `-->`.
                i += 4;
                while i < l {
                    if b[i] == b'>' && b[i - 1] == b'-' && b[i - 2] == b'-' {
                        break;
                    }
                    i += 1;
                }
            } else if is(c1, b'm')
                && is(c2, b'e')
                && is(c3, b't')
                && is(c4, b'a')
                && (is_space(c5) || c5 == Some(b'/'))
            {
                // "meta" + space or /
                i += 6;
                let mut attribute_list: Vec<Vec<u8>> = Vec::new();
                let mut got_pragma = false;
                let mut need_pragma: Option<bool> = None;
                let mut charset: Option<&'static Encoding> = None;
                loop {
                    let attr_res = get_attribute(b, i, l);
                    // Reaching the prescan limit aborts the entire prescan, including attribute
                    // processing.
                    if attr_res.i >= l {
                        return None;
                    }
                    i = attr_res.i;
                    let Some((name, value)) = attr_res.attr else {
                        break;
                    };
                    if attribute_list.contains(&name) {
                        continue;
                    }
                    match name.as_slice() {
                        b"http-equiv" => got_pragma = value == b"content-type",
                        b"content" if charset.is_none() => {
                            charset = extract_character_encoding_from_meta(&value);
                            if charset.is_some() {
                                need_pragma = Some(true);
                            }
                        }
                        b"charset" => {
                            charset = Encoding::for_label(&value);
                            need_pragma = Some(false);
                        }
                        _ => {}
                    }
                    attribute_list.push(name);
                }
                let Some(need_pragma) = need_pragma else {
                    i += 1;
                    continue;
                };
                if need_pragma && !got_pragma {
                    i += 1;
                    continue;
                }
                let Some(mut charset) = charset else {
                    i += 1;
                    continue;
                };
                if charset == UTF_16LE || charset == UTF_16BE {
                    charset = UTF_8;
                }
                if charset == X_USER_DEFINED {
                    charset = WINDOWS_1252;
                }
                return Some(charset);
            } else if c1.is_some_and(|c| c.is_ascii_alphabetic()) {
                // a-z or A-Z: skip the tag name, then its attributes.
                i += 2;
                while i < l {
                    if is_space(Some(b[i])) || b[i] == b'>' {
                        break;
                    }
                    i += 1;
                }
                loop {
                    let attr_res = get_attribute(b, i, l);
                    i = attr_res.i;
                    if attr_res.attr.is_none() {
                        break;
                    }
                }
            } else if matches!(c1, Some(b'!' | b'/' | b'?')) {
                // ! or / or ?: skip to `>`.
                i += 2;
                while i < l {
                    if b[i] == b'>' {
                        break;
                    }
                    i += 1;
                }
            }
        }
        i += 1;
    }
    None
}

/// <https://html.spec.whatwg.org/multipage/parsing.html#concept-get-xml-encoding-when-sniffing>
fn xml_declaration_encoding(b: &[u8]) -> Option<&'static Encoding> {
    // Case-sensitive `<?xml` at the start of the stream.
    if !b.starts_with(b"<?xml") {
        return None;
    }
    let end = 5 + b[5..].iter().position(|&c| c == b'>')?;

    let mut i = 5;
    while i + 7 < end {
        // The first case-sensitive `encoding` substring, even within another name.
        if &b[i..i + 8] == b"encoding" {
            break;
        }
        i += 1;
    }
    if i + 7 >= end {
        return None;
    }
    i += 8;

    // Unlike HTML attribute whitespace, this includes every ASCII control byte.
    while i < end && b[i] <= 0x20 {
        i += 1;
    }
    if i >= end || b[i] != b'=' {
        return None;
    }
    i += 1;
    while i < end && b[i] <= 0x20 {
        i += 1;
    }

    if i >= end || (b[i] != b'"' && b[i] != b'\'') {
        return None;
    }
    let quote = b[i];

    let start = i + 1;
    for (j, &c) in b[start..end].iter().enumerate() {
        if c == quote {
            let encoding = Encoding::for_label(&b[start..start + j])?;
            return Some(if encoding == UTF_16LE || encoding == UTF_16BE {
                UTF_8
            } else {
                encoding
            });
        }
        if c <= 0x20 {
            return None;
        }
    }
    None
}

/// What [`get_attribute`] read: an attribute (lowercased name and value) and where it stopped.
struct AttrRes {
    attr: Option<(Vec<u8>, Vec<u8>)>,
    i: usize,
}

/// <https://html.spec.whatwg.org/multipage/syntax.html#concept-get-attributes-when-sniffing>
fn get_attribute(b: &[u8], mut i: usize, l: usize) -> AttrRes {
    let found = |name: Vec<u8>, value: Vec<u8>, i: usize| AttrRes {
        attr: Some((name, value)),
        i,
    };
    while i < l {
        let c = b[i];
        // space or /
        if is_space(Some(c)) || c == b'/' {
            i += 1;
            continue;
        }
        // ">"
        if c == b'>' {
            break;
        }
        let mut name = Vec::new();
        let mut value = Vec::new();
        'name: while i < l {
            let c = b[i];
            // "="
            if c == b'=' && !name.is_empty() {
                i += 1;
                break;
            }
            // space
            if is_space(Some(c)) {
                i += 1;
                while i < l {
                    let c = b[i];
                    if is_space(Some(c)) {
                        i += 1;
                        continue;
                    }
                    // not "="
                    if c != b'=' {
                        return found(name, value, i);
                    }
                    i += 1;
                    break 'name;
                }
                break;
            }
            // / or >
            if c == b'/' || c == b'>' {
                return found(name, value, i);
            }
            name.push(c.to_ascii_lowercase());
            i += 1;
        }
        let mut c = at(b, i);
        // space
        if is_space(c) {
            i += 1;
            while i < l {
                c = Some(b[i]);
                if !is_space(c) {
                    break;
                }
                i += 1;
            }
        }
        // " or '
        if matches!(c, Some(b'"' | b'\'')) {
            let quote = c;
            i += 1;
            while i < l {
                c = Some(b[i]);
                if c == quote {
                    i += 1;
                    return found(name, value, i);
                }
                value.push(b[i].to_ascii_lowercase());
                i += 1;
            }
        }
        // >
        if c == Some(b'>') {
            return found(name, value, i);
        }
        if let Some(c) = c {
            value.push(c.to_ascii_lowercase());
        }
        i += 1;
        while i < l {
            let c = b[i];
            // space or >
            if is_space(Some(c)) || c == b'>' {
                return found(name, value, i);
            }
            value.push(c.to_ascii_lowercase());
            i += 1;
        }
        // The outer loop's increment.
        i += 1;
    }
    AttrRes { attr: None, i }
}

/// <https://html.spec.whatwg.org/multipage/urls-and-fetching.html#algorithm-for-extracting-a-character-encoding-from-a-meta-element>
fn extract_character_encoding_from_meta(s: &[u8]) -> Option<&'static Encoding> {
    let mut position = 0;
    loop {
        let index_of_charset = find_ci(&s[position..], b"charset")?;
        let mut sub_position = position + index_of_charset + b"charset".len();

        while is_space(at(s, sub_position)) {
            sub_position += 1;
        }

        if at(s, sub_position) != Some(b'=') {
            position = sub_position - 1;
            continue;
        }

        sub_position += 1;

        while is_space(at(s, sub_position)) {
            sub_position += 1;
        }

        position = sub_position;
        break;
    }

    if let Some(quote @ (b'"' | b'\'')) = at(s, position) {
        let next_index = s[position + 1..].iter().position(|&c| c == quote)?;
        // An unmatched quotation mark returns nothing above.
        return Encoding::for_label(&s[position + 1..position + 1 + next_index]);
    }

    if s.len() == position + 1 {
        return None;
    }

    let end = s
        .get(position + 1..)
        .and_then(|rest| rest.iter().position(|&c| is_space(Some(c)) || c == b';'))
        .map_or(s.len(), |idx| position + idx + 1);

    Encoding::for_label(&s[position..end])
}

/// The first ASCII case-insensitive occurrence of `needle` in `hay`.
fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

fn is_space(c: Option<u8>) -> bool {
    matches!(c, Some(0x09 | 0x0a | 0x0c | 0x0d | 0x20))
}

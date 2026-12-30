//! Insertion points of a raw HTTP/1 request (Latin-1 text): `http_insertion_points(msg)` lists
//! them and `http_insert(msg, id, payload[, raw])` writes a payload into one, encoded for its
//! place. Every byte outside the replaced span is kept.
//!
//! Points, in order: identifier path segments (`path:<n>`: numbers, UUIDs, hex, tokens that do
//! not read as words, as [`kage_query::url::id_placeholder`] tells), query pairs (`query:<name>`),
//! a few injectable headers (`header:<Name>`), cookies (`cookie:<name>`), then the body:
//! urlencoded form pairs (`form:<name>`), JSON leaves (`json:<pointer>`), XML element text,
//! CDATA and attribute values (`xml:<path>`, e.g. `xml:/soap:Envelope/soap:Body/m:Get/m:id`,
//! `xml:/r/item[2]/@id`) or multipart fields (`multipart:<name>`, `multipart:<name>.filename`).
//! A repeated name gets `#<k>` from its second occurrence. A value holding JSON or XML, or
//! base64 of either, yields nested points (`query:data>b64>json:/user/id`, `query:x>xml:/a/b`,
//! `query:SAMLRequest>b64>xml:/samlp:AuthnRequest/@ID`), at most two levels deep.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode, percent_encode};
use rhai::{Array, Dynamic, Engine, EvalAltResult, Map};

use kage_wire::bytes::{find, latin1_decode, wire_bytes};

use super::http::set_header;

/// Points listed per message; the rest are dropped.
const MAX_POINTS: usize = 500;
/// Nested levels below a root point.
const MAX_NEST: usize = 2;
/// Shortest value tried as base64 of a JSON or XML document.
const MIN_B64_LEN: usize = 8;
/// Deepest XML element nesting parsed; deeper documents yield no points.
const MAX_XML_DEPTH: usize = 256;
/// Bytes a path segment keeps as-is: RFC 3986 unreserved.
const PATH_KEEP: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
const HEADER_NAMES: [&str; 5] = [
    "user-agent",
    "referer",
    "origin",
    "x-forwarded-for",
    "x-forwarded-host",
];

type Fallible<T> = Result<T, Box<EvalAltResult>>;

/// How a root point's new value is written into the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RootEnc {
    Path,
    /// Query or urlencoded form value.
    Form,
    Header,
    Cookie,
    Json {
        string: bool,
    },
    Xml(XmlForm),
    MultipartValue,
    MultipartFilename,
}

/// How an XML leaf's text is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum XmlForm {
    /// Element text (entities decoded).
    Text,
    /// The content of an element's only CDATA section.
    Cdata,
    /// An attribute value between this quote byte (`"` or `'`).
    Attr(u8),
}

/// One level's leaf kind under a nested point.
#[derive(Clone, Copy, Debug)]
enum Leaf {
    Json {
        string: bool,
    },
    Xml(XmlForm),
    /// A GraphQL argument literal: a quoted string (span includes the quotes) or a bare
    /// number/bool/enum token.
    Graphql {
        quoted: bool,
    },
}

/// One level of nesting under a point's decoded value.
#[derive(Clone, Copy, Debug)]
struct Nest {
    /// `Some(url_safe, padded)`: the parent value is base64 of the document text.
    b64: Option<(bool, bool)>,
    /// Byte span of the leaf token in the document text.
    start: usize,
    end: usize,
    leaf: Leaf,
}

#[derive(Clone, Debug)]
struct Point {
    id: String,
    kind: &'static str,
    name: String,
    /// Decoded current value.
    value: String,
    /// Byte span of the root value in the message's wire bytes.
    start: usize,
    end: usize,
    /// Written before the value (`=` for a query item without one).
    prefix: &'static str,
    enc: RootEnc,
    nest: Vec<Nest>,
    in_body: bool,
}

impl Point {
    /// For JSON leaves (root or nested), whether the original JSON token was a string literal
    /// (`true`) or a non-string scalar such as number/bool/null (`false`); `None` for non-JSON points.
    fn json_string(&self) -> Option<bool> {
        match self.nest.last() {
            Some(n) => match n.leaf {
                Leaf::Json { string } => Some(string),
                Leaf::Xml(_) | Leaf::Graphql { .. } => None,
            },
            None => match self.enc {
                RootEnc::Json { string } => Some(string),
                _ => None,
            },
        }
    }
}

/// A JSON scalar of a document: RFC 6901 pointer and byte span (with the quotes of a string).
#[derive(Clone, Debug, PartialEq, Eq)]
struct JsonLeaf {
    pointer: String,
    start: usize,
    end: usize,
    is_string: bool,
}

/// An XML element text, CDATA content or attribute value: its path (`/a/b[2]`, `/a/@id`) and
/// byte span (inside the quotes or CDATA markers).
#[derive(Clone, Debug, PartialEq, Eq)]
struct XmlLeaf {
    path: String,
    start: usize,
    end: usize,
    form: XmlForm,
}

/// Every insertion point of `msg`.
fn points(msg: &str) -> Vec<Point> {
    let bytes = wire_bytes(msg);
    let mut out = Vec::new();
    let Some((head_len, body_start)) = head_end(&bytes) else {
        return out;
    };
    let head = &bytes[..head_len];
    let line_end = find(head, b"\n").unwrap_or(head.len());
    let line = trim_cr(&bytes[..line_end]);
    // Request target span.
    if let Some(sp1) = line.iter().position(|&b| b == b' ') {
        let t_start = sp1 + 1;
        let t_end = line[t_start..]
            .iter()
            .position(|&b| b == b' ')
            .map_or(line.len(), |i| t_start + i);
        let target = &bytes[t_start..t_end];
        let mut path_start = t_start;
        for scheme in [&b"http://"[..], b"https://"] {
            if target.len() >= scheme.len() && target[..scheme.len()].eq_ignore_ascii_case(scheme) {
                let after = t_start + scheme.len();
                path_start = bytes[after..t_end]
                    .iter()
                    .position(|&b| matches!(b, b'/' | b'?' | b'#'))
                    .map_or(t_end, |i| after + i);
            }
        }
        let path_end = bytes[path_start..t_end]
            .iter()
            .position(|&b| b == b'?' || b == b'#')
            .map_or(t_end, |i| path_start + i);
        path_points(&bytes, path_start, path_end, &mut out);
        if bytes.get(path_end) == Some(&b'?') {
            let q_end = bytes[path_end..t_end]
                .iter()
                .position(|&b| b == b'#')
                .map_or(t_end, |i| path_end + i);
            pair_points(&bytes, path_end + 1, q_end, "query", &mut out);
        }
    }
    // Headers.
    let mut content_type = String::new();
    let mut content_type_raw = String::new();
    let mut seen_headers: Vec<String> = Vec::new();
    let mut cookies = Vec::new();
    let mut cookie_counts: Vec<(String, usize)> = Vec::new();
    let mut pos = (line_end + 1).min(head_len);
    while pos < head_len {
        let end = bytes[pos..head_len]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(head_len, |i| pos + i);
        let text = trim_cr(&bytes[pos..end]);
        if let Some(colon) = text.iter().position(|&b| b == b':') {
            let name = latin1_decode(&text[..colon]).trim().to_owned();
            let (v_start, v_end) = trim_span(&bytes, pos + colon + 1, pos + text.len());
            let lower = name.to_ascii_lowercase();
            if lower == "content-type" && content_type.is_empty() {
                content_type_raw = latin1_decode(&bytes[v_start..v_end]);
                content_type = content_type_raw.to_ascii_lowercase();
            }
            if lower == "cookie" {
                cookie_points(&bytes, v_start, v_end, &mut cookie_counts, &mut cookies);
            } else if (HEADER_NAMES.contains(&lower.as_str()) || lower.starts_with("x-"))
                && !seen_headers.contains(&lower)
            {
                seen_headers.push(lower);
                let value = latin1_decode(&bytes[v_start..v_end]);
                out.push(root_point(
                    format!("header:{name}"),
                    "header",
                    name,
                    value,
                    (v_start, v_end),
                    RootEnc::Header,
                    false,
                ));
            }
        }
        pos = end + 1;
    }
    out.append(&mut cookies);
    // Body.
    let body = &bytes[body_start..];
    if content_type.contains("application/x-www-form-urlencoded") {
        pair_points(&bytes, body_start, bytes.len(), "form", &mut out);
    } else if content_type.starts_with("multipart/form-data") {
        if let Some(boundary) = boundary_of(&content_type_raw) {
            multipart_points(&bytes, body_start, &boundary, &mut out);
        }
    } else if let Ok(text) = std::str::from_utf8(body) {
        let trimmed = text.trim_start();
        if (content_type.contains("json") || trimmed.starts_with(['{', '[']))
            && let Some(leaves) = json_leaves(text)
        {
            for leaf in leaves {
                let token = &text[leaf.start..leaf.end];
                let value = leaf_value(token, leaf.is_string);
                let p = root_point(
                    format!("json:{}", leaf.pointer),
                    "json",
                    leaf.pointer.clone(),
                    value,
                    (body_start + leaf.start, body_start + leaf.end),
                    RootEnc::Json {
                        string: leaf.is_string,
                    },
                    true,
                );
                if leaf.is_string {
                    push_with_children(&mut out, p);
                } else {
                    out.push(p);
                }
            }
        } else if (content_type.contains("xml") || trimmed.starts_with('<'))
            && let Some(leaves) = xml_leaves(text)
        {
            for leaf in leaves {
                let value = leaf_text(Leaf::Xml(leaf.form), &text[leaf.start..leaf.end]);
                push_with_children(
                    &mut out,
                    root_point(
                        format!("xml:{}", leaf.path),
                        "xml",
                        leaf.path,
                        value,
                        (body_start + leaf.start, body_start + leaf.end),
                        RootEnc::Xml(leaf.form),
                        true,
                    ),
                );
            }
        }
    }
    out.truncate(MAX_POINTS);
    out
}

/// `(head length through the last header line ending, body start)`; the earliest of
/// `\r\n\r\n` and `\n\n` ends the head.
fn head_end(b: &[u8]) -> Option<(usize, usize)> {
    match (find(b, b"\r\n\r\n"), find(b, b"\n\n")) {
        (Some(a), Some(n)) if a <= n => Some((a + 2, a + 4)),
        (Some(a), None) => Some((a + 2, a + 4)),
        (_, Some(n)) => Some((n + 1, n + 2)),
        (None, None) => None,
    }
}

fn trim_cr(b: &[u8]) -> &[u8] {
    b.strip_suffix(b"\r").unwrap_or(b)
}

/// `start..end` without surrounding spaces and tabs.
fn trim_span(b: &[u8], mut start: usize, mut end: usize) -> (usize, usize) {
    while start < end && matches!(b[start], b' ' | b'\t') {
        start += 1;
    }
    while end > start && matches!(b[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    (start, end)
}

/// Bytes as text: UTF-8 when valid, else Latin-1.
fn text_of(b: &[u8]) -> String {
    String::from_utf8(b.to_vec()).unwrap_or_else(|_| latin1_decode(b))
}

fn root_point(
    id: String,
    kind: &'static str,
    name: String,
    value: String,
    (start, end): (usize, usize),
    enc: RootEnc,
    in_body: bool,
) -> Point {
    Point {
        id,
        kind,
        name,
        value,
        start,
        end,
        prefix: "",
        enc,
        nest: Vec::new(),
        in_body,
    }
}

/// `id` for the `k`-th occurrence (from 1) of a name.
fn numbered(base: String, k: usize) -> String {
    if k <= 1 { base } else { format!("{base}#{k}") }
}

fn path_points(b: &[u8], start: usize, end: usize, out: &mut Vec<Point>) {
    let mut n = 0;
    let mut seg_start = start;
    for i in start..=end {
        if i < end && b[i] != b'/' {
            continue;
        }
        if i > seg_start {
            n += 1;
            let raw = latin1_decode(&b[seg_start..i]);
            if kage_query::url::id_placeholder(&raw).is_some() {
                let value = text_of(&percent_decode(&b[seg_start..i]).collect::<Vec<u8>>());
                out.push(root_point(
                    format!("path:{n}"),
                    "path",
                    n.to_string(),
                    value,
                    (seg_start, i),
                    RootEnc::Path,
                    false,
                ));
            }
        }
        seg_start = i + 1;
    }
}

/// `application/x-www-form-urlencoded` decoding of one name or value.
fn form_decode(b: &[u8]) -> String {
    let plus: Vec<u8> = b
        .iter()
        .map(|&c| if c == b'+' { b' ' } else { c })
        .collect();
    text_of(&percent_decode(&plus).collect::<Vec<u8>>())
}

/// `&`-separated `name=value` pairs of `b[start..end]` (a query string or form body).
fn pair_points(b: &[u8], start: usize, end: usize, kind: &'static str, out: &mut Vec<Point>) {
    let mut counts: Vec<(String, usize)> = Vec::new();
    let mut item_start = start;
    for i in start..=end {
        if i < end && b[i] != b'&' {
            continue;
        }
        if i > item_start {
            let item = &b[item_start..i];
            let (name_raw, v_start, prefix) = match item.iter().position(|&c| c == b'=') {
                Some(eq) => (&item[..eq], item_start + eq + 1, ""),
                None => (item, i, "="),
            };
            let name = form_decode(name_raw);
            let k = bump(&mut counts, &name);
            let mut p = root_point(
                numbered(format!("{kind}:{name}"), k),
                kind,
                name,
                form_decode(&b[v_start..i]),
                (v_start, i),
                RootEnc::Form,
                kind == "form",
            );
            p.prefix = prefix;
            push_with_children(out, p);
        }
        item_start = i + 1;
    }
}

fn bump(counts: &mut Vec<(String, usize)>, name: &str) -> usize {
    match counts.iter_mut().find(|(n, _)| n == name) {
        Some((_, k)) => {
            *k += 1;
            *k
        }
        None => {
            counts.push((name.to_owned(), 1));
            1
        }
    }
}

fn cookie_points(
    b: &[u8],
    start: usize,
    end: usize,
    counts: &mut Vec<(String, usize)>,
    out: &mut Vec<Point>,
) {
    let mut item_start = start;
    for i in start..=end {
        if i < end && b[i] != b';' {
            continue;
        }
        let (s, e) = trim_span(b, item_start, i);
        if let Some(eq) = b[s..e].iter().position(|&c| c == b'=') {
            let name = latin1_decode(&b[s..s + eq]).trim().to_owned();
            let k = bump(counts, &name);
            let (v_start, v_end) = trim_span(b, s + eq + 1, e);
            push_with_children(
                out,
                root_point(
                    numbered(format!("cookie:{name}"), k),
                    "cookie",
                    name,
                    text_of(&b[v_start..v_end]),
                    (v_start, v_end),
                    RootEnc::Cookie,
                    false,
                ),
            );
        }
        item_start = i + 1;
    }
}

/// The multipart boundary from the Content-Type header value (original case kept).
fn boundary_of(content_type: &str) -> Option<String> {
    let mut rest = content_type.split_once(';')?.1;
    while !rest.is_empty() {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            break;
        }
        if let Some(after) = rest.strip_prefix(';') {
            rest = after;
            continue;
        }
        let mut name_end = rest.len();
        let mut has_eq = false;
        for (i, c) in rest.char_indices() {
            if c == '=' {
                name_end = i;
                has_eq = true;
                break;
            }
            if c == ';' {
                name_end = i;
                break;
            }
        }
        let name = rest[..name_end].trim_end_matches([' ', '\t']);
        if !has_eq {
            rest = rest.get(name_end + 1..).unwrap_or("");
            continue;
        }
        let val_rest = rest[name_end + 1..].trim_start_matches([' ', '\t']);
        let (value, valid) = if let Some(after_quote) = val_rest.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = after_quote.char_indices();
            let mut closed = false;
            let mut after_val = "";
            while let Some((i, c)) = chars.next() {
                if c == '\\' {
                    if let Some((_, escaped)) = chars.next() {
                        out.push(escaped);
                    }
                } else if c == '"' {
                    closed = true;
                    let tail = &after_quote[i + 1..];
                    after_val = tail.split_once(';').map_or("", |(_, r)| r);
                    break;
                } else {
                    out.push(c);
                }
            }
            rest = after_val;
            (out, closed)
        } else {
            let (raw, next) = match val_rest.split_once(';') {
                Some((v, r)) => (v, r),
                None => (val_rest, ""),
            };
            rest = next;
            (raw.trim_end_matches([' ', '\t']).to_owned(), true)
        };
        if valid && name.eq_ignore_ascii_case("boundary") && !value.is_empty() {
            return Some(value);
        }
    }
    None
}

fn multipart_points(b: &[u8], body_start: usize, boundary: &str, out: &mut Vec<Point>) {
    let delim = format!("--{boundary}");
    let delim = delim.as_bytes();
    let mut counts: Vec<(String, usize)> = Vec::new();
    let mut pos = body_start;
    let Some(first) = find(&b[pos..], delim) else {
        return;
    };
    pos += first + delim.len();
    loop {
        if b[pos..].starts_with(b"--") {
            return;
        }
        let Some(nl) = find(&b[pos..], b"\n") else {
            return;
        };
        let part_start = pos + nl + 1;
        let Some(next) = find(&b[part_start..], delim) else {
            return;
        };
        let part_end = part_start + next;
        let Some((h_len, c_off)) = head_end(&b[part_start..part_end]) else {
            return;
        };
        let headers = latin1_decode(&b[part_start..part_start + h_len]);
        let c_start = part_start + c_off;
        // Content ends before the line break preceding the next delimiter.
        let mut c_end = part_end;
        if c_end > c_start && b[c_end - 1] == b'\n' {
            c_end -= 1;
            if c_end > c_start && b[c_end - 1] == b'\r' {
                c_end -= 1;
            }
        }
        if let Some(disp) = headers
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-disposition:"))
        {
            let name = disp_param(disp, "name").map(|(v, _)| v);
            let filename = disp_param(disp, "filename");
            if let Some(name) = name {
                match filename {
                    Some((value, off)) => {
                        // `headers` is Latin-1 text: one char per wire byte, so wire offsets
                        // are char counts, not the text's UTF-8 byte offsets.
                        let text_at = headers.find(disp).unwrap_or_default() + off;
                        let f_start = part_start + headers[..text_at].chars().count();
                        let f_end = f_start + value.chars().count();
                        let field_name = format!("{name}.filename");
                        let k = bump(&mut counts, &field_name);
                        out.push(root_point(
                            numbered(format!("multipart:{field_name}"), k),
                            "multipart",
                            field_name,
                            text_of(&b[f_start..f_end]),
                            (f_start, f_end),
                            RootEnc::MultipartFilename,
                            true,
                        ));
                    }
                    None => {
                        let k = bump(&mut counts, &name);
                        out.push(root_point(
                            numbered(format!("multipart:{name}"), k),
                            "multipart",
                            name,
                            text_of(&b[c_start..c_end]),
                            (c_start, c_end),
                            RootEnc::MultipartValue,
                            true,
                        ));
                    }
                }
            }
        }
        pos = part_end + delim.len();
    }
}

/// Value and byte offset in `line` of a quoted `key="value"` Content-Disposition parameter.
fn disp_param(line: &str, key: &str) -> Option<(String, usize)> {
    let lower = line.to_ascii_lowercase();
    let needle = format!("{key}=\"");
    let mut from = 0;
    while let Some(i) = lower[from..].find(&needle) {
        let at = from + i;
        // `name=` must not match inside `filename=`.
        let ok = at == 0 || matches!(lower.as_bytes()[at - 1], b' ' | b';' | b'\t');
        let v_start = at + needle.len();
        if ok {
            let len = line[v_start..].find('"')?;
            return Some((line[v_start..v_start + len].to_owned(), v_start));
        }
        from = v_start;
    }
    None
}

/// The text of a JSON leaf token: a string's content, else the token.
fn leaf_value(token: &str, is_string: bool) -> String {
    if is_string {
        serde_json::from_str::<String>(token).unwrap_or_else(|_| token.to_owned())
    } else {
        token.to_owned()
    }
}

/// Pushes `p` and the nested points of its value.
fn push_with_children(out: &mut Vec<Point>, p: Point) {
    let children = nested(&p, 0);
    out.push(p);
    out.extend(children);
}

/// Whether `text` looks like a GraphQL document (an operation or a shorthand selection set),
/// not JSON or XML.
fn looks_graphql(text: &str) -> bool {
    let trimmed = text.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('{') {
        // Valid JSON wins; a GraphQL shorthand `{ field(id: "1") { ... } }` is not JSON.
        if serde_json::from_str::<serde::de::IgnoredAny>(trimmed).is_ok() {
            return false;
        }
        return regex::Regex::new(r"^\{\s*[A-Za-z_]").is_ok_and(|re| re.is_match(trimmed));
    }
    let first = trimmed
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    matches!(first, "query" | "mutation" | "subscription")
        && (trimmed.contains('{') || trimmed.contains('('))
}

struct GqlLeaf {
    path: String,
    start: usize,
    end: usize,
    quoted: bool,
}

struct GqlParser<'a> {
    b: &'a [u8],
    text: &'a str,
    pos: usize,
    out: Vec<GqlLeaf>,
    counts: Vec<(String, usize)>,
    /// How many selections, lists and objects are open.
    depth: usize,
}

/// Deeper documents are not read: each level takes a part of the stack. The introspection query has
/// about 15.
const MAX_GQL_DEPTH: usize = 64;

fn graphql_leaves(text: &str) -> Option<Vec<GqlLeaf>> {
    let mut p = GqlParser {
        b: text.as_bytes(),
        text,
        pos: 0,
        out: Vec::new(),
        counts: Vec::new(),
        depth: 0,
    };
    p.document()?;
    if p.out.is_empty() && !text.contains('{') {
        return None;
    }
    Some(p.out)
}

impl GqlParser<'_> {
    fn ws(&mut self) {
        loop {
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos < self.b.len() && self.b[self.pos] == b'#' {
                while self.pos < self.b.len() && self.b[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            break;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.b.get(self.pos).copied()
    }

    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn name(&mut self) -> Option<String> {
        self.ws();
        let start = self.pos;
        if !matches!(self.b.get(self.pos), Some(b) if b.is_ascii_alphabetic() || *b == b'_') {
            return None;
        }
        while matches!(self.b.get(self.pos), Some(b) if b.is_ascii_alphanumeric() || *b == b'_') {
            self.pos += 1;
        }
        Some(self.text[start..self.pos].to_owned())
    }

    fn document(&mut self) -> Option<()> {
        self.ws();
        if self.pos >= self.b.len() {
            return None;
        }
        let mut any = false;
        while self.pos < self.b.len() {
            self.ws();
            if self.pos >= self.b.len() {
                break;
            }
            let save = self.pos;
            match self.peek()? {
                b'{' => {
                    self.selection_set("")?;
                    any = true;
                }
                b'"' => {
                    // A bare SDL description string is not a program; stop.
                    return None;
                }
                _ => {
                    let name = self.name()?;
                    if matches!(name.as_str(), "query" | "mutation" | "subscription") {
                        self.ws();
                        // Optional operation name.
                        if matches!(self.b.get(self.pos), Some(b) if b.is_ascii_alphabetic() || *b == b'_')
                        {
                            let _ = self.name();
                        }
                        self.skip_parens()?;
                        self.skip_directives()?;
                        self.selection_set("")?;
                        any = true;
                    } else if name == "fragment" {
                        let _ = self.name();
                        if self.peek() == Some(b'o') || self.peek().is_some() {
                            let _ = self.name();
                        }
                        if !self.eat(b'o') {
                            self.skip_word("on");
                        }
                        let _ = self.name();
                        self.skip_directives()?;
                        self.selection_set("")?;
                        any = true;
                    } else {
                        self.pos = save;
                        return None;
                    }
                }
            }
        }
        if any { Some(()) } else { None }
    }

    fn skip_word(&mut self, word: &str) -> bool {
        let save = self.pos;
        if self.name().as_deref() == Some(word) {
            true
        } else {
            self.pos = save;
            false
        }
    }

    fn skip_parens(&mut self) -> Option<()> {
        if self.peek() != Some(b'(') {
            return Some(());
        }
        let mut depth = 0usize;
        while self.pos < self.b.len() {
            match self.b[self.pos] {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        self.pos += 1;
                        return Some(());
                    }
                }
                b'"' => {
                    let _ = self.string_token();
                    continue;
                }
                _ => {}
            }
            self.pos += 1;
        }
        None
    }

    fn skip_directives(&mut self) -> Option<()> {
        loop {
            self.ws();
            if self.b.get(self.pos) != Some(&b'@') {
                return Some(());
            }
            self.pos += 1;
            let _ = self.name();
            self.skip_parens()?;
        }
    }

    /// Reads what `inner` does one level deeper; `None` when that is too deep.
    fn nested(&mut self, inner: impl FnOnce(&mut Self) -> Option<()>) -> Option<()> {
        if self.depth == MAX_GQL_DEPTH {
            return None;
        }
        self.depth += 1;
        let read = inner(self);
        self.depth -= 1;
        read
    }

    fn selection_set(&mut self, path: &str) -> Option<()> {
        if !self.eat(b'{') {
            return None;
        }
        loop {
            self.ws();
            match self.peek()? {
                b'}' => {
                    self.pos += 1;
                    return Some(());
                }
                b',' => {
                    self.pos += 1;
                }
                b'.' => {
                    // Fragment spread `...Name` or inline `... on Type { ... }`.
                    while self.pos < self.b.len() && self.b[self.pos] == b'.' {
                        self.pos += 1;
                    }
                    self.ws();
                    if self.skip_word("on") {
                        let _ = self.name();
                        self.skip_directives()?;
                        self.nested(|p| p.selection_set(path))?;
                    } else {
                        let _ = self.name();
                        self.skip_directives()?;
                    }
                }
                b'"' => {
                    // A field cannot start with a string; skip description-like text.
                    let _ = self.string_token()?;
                }
                _ => {
                    let field = self.name()?;
                    self.ws();
                    // Alias `alias: field`.
                    let field_name = if self.eat(b':') {
                        self.name().unwrap_or(field)
                    } else {
                        field
                    };
                    let field_path = join_path(path, &field_name);
                    self.arguments(&field_path)?;
                    self.skip_directives()?;
                    self.ws();
                    if self.peek() == Some(b'{') {
                        self.nested(|p| p.selection_set(&field_path))?;
                    }
                }
            }
        }
    }

    fn arguments(&mut self, field_path: &str) -> Option<()> {
        if self.peek() != Some(b'(') {
            return Some(());
        }
        self.pos += 1;
        loop {
            self.ws();
            if self.eat(b')') {
                return Some(());
            }
            if self.eat(b',') {
                continue;
            }
            let name = self.name()?;
            if !self.eat(b':') {
                return None;
            }
            self.value(&join_path(field_path, &name))?;
        }
    }

    fn value(&mut self, path: &str) -> Option<()> {
        self.ws();
        let c = self.peek()?;
        match c {
            b'"' => {
                let (start, end) = self.string_token()?;
                self.push_leaf(path, start, end, true);
                Some(())
            }
            b'$' => {
                self.pos += 1;
                let _ = self.name();
                Some(())
            }
            b'[' => {
                self.pos += 1;
                let mut i = 0;
                loop {
                    self.ws();
                    if self.eat(b']') {
                        return Some(());
                    }
                    if self.eat(b',') {
                        continue;
                    }
                    self.nested(|p| p.value(&format!("{path}/{i}")))?;
                    i += 1;
                }
            }
            b'{' => {
                self.pos += 1;
                loop {
                    self.ws();
                    if self.eat(b'}') {
                        return Some(());
                    }
                    if self.eat(b',') {
                        continue;
                    }
                    let name = self.name()?;
                    if !self.eat(b':') {
                        return None;
                    }
                    self.nested(|p| p.value(&join_path(path, &name)))?;
                }
            }
            _ => {
                let start = self.pos;
                if c.is_ascii_digit() || c == b'-' {
                    while self.pos < self.b.len()
                        && (self.b[self.pos].is_ascii_digit()
                            || matches!(self.b[self.pos], b'.' | b'e' | b'E' | b'+' | b'-'))
                    {
                        self.pos += 1;
                    }
                    let end = self.pos;
                    self.push_leaf(path, start, end, false);
                    return Some(());
                }
                // Boolean, null or enum literal.
                let name = self.name()?;
                let end = self.pos;
                let _ = name;
                self.push_leaf(path, start, end, false);
                Some(())
            }
        }
    }

    fn string_token(&mut self) -> Option<(usize, usize)> {
        self.ws();
        if self.b.get(self.pos) != Some(&b'"') {
            return None;
        }
        let start = self.pos;
        if self.b[self.pos..].starts_with(b"\"\"\"") {
            self.pos += 3;
            while self.pos + 2 < self.b.len() {
                if self.b[self.pos] == b'\\' {
                    self.pos += 2;
                    continue;
                }
                if self.b[self.pos..].starts_with(b"\"\"\"") {
                    let end = self.pos + 3;
                    self.pos = end;
                    return Some((start, end));
                }
                self.pos += 1;
            }
            return None;
        }
        self.pos += 1;
        while self.pos < self.b.len() {
            match self.b[self.pos] {
                b'\\' => self.pos += 2,
                b'"' => {
                    self.pos += 1;
                    return Some((start, self.pos));
                }
                _ => self.pos += 1,
            }
        }
        None
    }

    fn push_leaf(&mut self, path: &str, start: usize, end: usize, quoted: bool) {
        let k = match self.counts.iter_mut().find(|(p, _)| p == path) {
            Some((_, k)) => {
                *k += 1;
                *k
            }
            None => {
                self.counts.push((path.to_owned(), 1));
                1
            }
        };
        let path = if k <= 1 {
            path.to_owned()
        } else {
            format!("{path}#{k}")
        };
        self.out.push(GqlLeaf {
            path,
            start,
            end,
            quoted,
        });
    }
}

fn join_path(base: &str, part: &str) -> String {
    if base.is_empty() {
        format!("/{part}")
    } else {
        format!("{base}/{part}")
    }
}

/// A leaf of a JSON or XML document held in a value.
struct DocLeaf {
    kind: &'static str,
    /// JSON pointer or XML path.
    name: String,
    start: usize,
    end: usize,
    leaf: Leaf,
}

/// The leaves of `text` when it is a JSON object/array or an XML document with leaves.
fn doc_leaves(text: &str) -> Option<Vec<DocLeaf>> {
    let trimmed = text.trim_start();
    if trimmed.starts_with(['{', '[']) {
        let leaves = json_leaves(text)?;
        return Some(
            leaves
                .into_iter()
                .map(|l| DocLeaf {
                    kind: "json",
                    name: l.pointer,
                    start: l.start,
                    end: l.end,
                    leaf: Leaf::Json {
                        string: l.is_string,
                    },
                })
                .collect(),
        );
    }
    if looks_graphql(text)
        && let Some(leaves) = graphql_leaves(text)
    {
        if leaves.is_empty() {
            return None;
        }
        return Some(
            leaves
                .into_iter()
                .map(|l| DocLeaf {
                    kind: "graphql",
                    name: l.path,
                    start: l.start,
                    end: l.end,
                    leaf: Leaf::Graphql { quoted: l.quoted },
                })
                .collect(),
        );
    }
    if trimmed.starts_with('<') {
        let leaves = xml_leaves(text).filter(|l| !l.is_empty())?;
        return Some(
            leaves
                .into_iter()
                .map(|l| DocLeaf {
                    kind: "xml",
                    name: l.path,
                    start: l.start,
                    end: l.end,
                    leaf: Leaf::Xml(l.form),
                })
                .collect(),
        );
    }
    None
}

/// Points nested in `parent`'s value: the leaves of the JSON or XML document it holds,
/// directly or base64-encoded.
fn nested(parent: &Point, depth: usize) -> Vec<Point> {
    if depth >= MAX_NEST {
        return Vec::new();
    }
    let value = parent.value.as_str();
    let mut found = None;
    if value.len() >= 2 {
        found = doc_leaves(value).map(|l| (None, value.to_owned(), l));
    }
    if found.is_none()
        && value.len() >= MIN_B64_LEN
        && let Some((url, padded, text)) = b64_text(value)
        && let Some(leaves) = doc_leaves(&text)
    {
        found = Some((Some((url, padded)), text, leaves));
    }
    let Some((b64, text, leaves)) = found else {
        return Vec::new();
    };
    let tag = match b64 {
        None => "",
        Some((false, _)) => ">b64",
        Some((true, _)) => ">b64url",
    };
    let mut out = Vec::new();
    for leaf in leaves {
        let mut nest = parent.nest.clone();
        nest.push(Nest {
            b64,
            start: leaf.start,
            end: leaf.end,
            leaf: leaf.leaf,
        });
        let child = Point {
            id: format!("{}{tag}>{}:{}", parent.id, leaf.kind, leaf.name),
            kind: leaf.kind,
            value: leaf_text(leaf.leaf, &text[leaf.start..leaf.end]),
            name: leaf.name,
            nest,
            ..parent.clone()
        };
        // Numbers, booleans and nulls hold no document.
        let grandchildren = if matches!(
            leaf.leaf,
            Leaf::Json { string: false } | Leaf::Graphql { .. }
        ) {
            Vec::new()
        } else {
            nested(&child, depth + 1)
        };
        out.push(child);
        out.extend(grandchildren);
    }
    out
}

fn b64_engine(url: bool, padded: bool) -> GeneralPurpose {
    let alphabet = if url {
        &alphabet::URL_SAFE
    } else {
        &alphabet::STANDARD
    };
    GeneralPurpose::new(
        alphabet,
        GeneralPurposeConfig::new()
            .with_encode_padding(padded)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
}

/// `(url_safe, padded, text)` when `value` is base64 of UTF-8 text.
fn b64_text(value: &str) -> Option<(bool, bool, String)> {
    let url = value.contains(['-', '_']);
    let padded = value.ends_with('=') || (!url && value.len().is_multiple_of(4));
    let raw = b64_engine(url, padded).decode(value).ok()?;
    let text = String::from_utf8(raw).ok()?;
    Some((url, padded, text))
}

/// An element open while scanning an XML document.
struct OpenElem {
    qname: String,
    path: String,
    content_start: usize,
    has_child: bool,
    /// Child element names seen so far, with their counts.
    counts: Vec<(String, usize)>,
}

/// Whether `b` may start an XML name (ASCII letters, `_`, `:` or any non-ASCII byte).
fn xml_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b':' || b >= 0x80
}

/// End of the name starting at `pos`: the first whitespace, `/`, `>` or `=`.
fn xml_name_end(b: &[u8], mut pos: usize) -> usize {
    while pos < b.len() && !matches!(b[pos], b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>' | b'=') {
        pos += 1;
    }
    pos
}

/// Position just past `needle` at or after `from`.
fn past(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    find(b.get(from..)?, needle).map(|i| from + i + needle.len())
}

/// Position just past the `<!DOCTYPE …>` starting at `pos`, internal subset included; quoted
/// strings may hold `[`, `]` and `>`.
fn doctype_end(b: &[u8], mut pos: usize) -> Option<usize> {
    let mut quote = None;
    let mut subset = false;
    while pos < b.len() {
        let c = b[pos];
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                b'"' | b'\'' => quote = Some(c),
                b'[' if !subset => subset = true,
                b']' if subset => subset = false,
                b'>' if !subset => return Some(pos + 1),
                _ => {}
            },
        }
        pos += 1;
    }
    None
}

/// Every element text, CDATA content and attribute value of the XML document `text`, in
/// document order (`xmlns` declarations excluded); `None` when it is not well-formed enough
/// to rewrite safely.
fn xml_leaves(text: &str) -> Option<Vec<XmlLeaf>> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut stack: Vec<OpenElem> = Vec::new();
    let mut root_seen = false;
    let mut pos = 0;
    while pos < b.len() {
        if b[pos] != b'<' {
            // Text outside the root element is not XML.
            if stack.is_empty() && !b[pos].is_ascii_whitespace() {
                return None;
            }
            pos += 1;
            continue;
        }
        let rest = &b[pos..];
        if rest.starts_with(b"<?") {
            pos = past(b, pos + 2, b"?>")?;
        } else if rest.starts_with(b"<!--") {
            pos = past(b, pos + 4, b"-->")?;
        } else if rest.starts_with(b"<![CDATA[") {
            if stack.is_empty() {
                return None;
            }
            pos = past(b, pos + 9, b"]]>")?;
        } else if rest.starts_with(b"<!DOCTYPE") {
            if root_seen || !stack.is_empty() {
                return None;
            }
            pos = doctype_end(b, pos + 9)?;
        } else if rest.starts_with(b"<!") {
            return None;
        } else if rest.starts_with(b"</") {
            let close = past(b, pos + 2, b">")?;
            let name = std::str::from_utf8(&b[pos + 2..close - 1]).ok()?.trim();
            let open = stack.pop()?;
            if name != open.qname {
                return None;
            }
            if !open.has_child {
                let content = &text[open.content_start..pos];
                let lead = content.len() - content.trim_start().len();
                let trimmed = content.trim();
                let inner = trimmed
                    .strip_prefix("<![CDATA[")
                    .and_then(|t| t.strip_suffix("]]>"))
                    .filter(|t| !t.contains("]]>"));
                if let Some(inner) = inner {
                    let start = open.content_start + lead + "<![CDATA[".len();
                    out.push(XmlLeaf {
                        path: open.path,
                        start,
                        end: start + inner.len(),
                        form: XmlForm::Cdata,
                    });
                } else if !content.contains('<') {
                    out.push(XmlLeaf {
                        path: open.path,
                        start: open.content_start,
                        end: pos,
                        form: XmlForm::Text,
                    });
                }
            }
            root_seen |= stack.is_empty();
            pos = close;
        } else {
            // A start tag.
            if (stack.is_empty() && root_seen) || !xml_name_start(*b.get(pos + 1)?) {
                return None;
            }
            let name_end = xml_name_end(b, pos + 1);
            let qname = std::str::from_utf8(&b[pos + 1..name_end]).ok()?.to_owned();
            let path = match stack.last_mut() {
                Some(parent) => {
                    parent.has_child = true;
                    let k = bump(&mut parent.counts, &qname);
                    if k >= 2 {
                        format!("{}/{qname}[{k}]", parent.path)
                    } else {
                        format!("{}/{qname}", parent.path)
                    }
                }
                None => format!("/{qname}"),
            };
            pos = name_end;
            loop {
                pos = skip_ws(b, pos);
                match b.get(pos)? {
                    b'/' => {
                        if b.get(pos + 1) != Some(&b'>') {
                            return None;
                        }
                        root_seen |= stack.is_empty();
                        pos += 2;
                        break;
                    }
                    b'>' => {
                        if stack.len() >= MAX_XML_DEPTH {
                            return None;
                        }
                        stack.push(OpenElem {
                            qname,
                            path,
                            content_start: pos + 1,
                            has_child: false,
                            counts: Vec::new(),
                        });
                        pos += 1;
                        break;
                    }
                    _ => {
                        let a_end = xml_name_end(b, pos);
                        if a_end == pos {
                            return None;
                        }
                        let attr = std::str::from_utf8(&b[pos..a_end]).ok()?;
                        pos = skip_ws(b, a_end);
                        if b.get(pos) != Some(&b'=') {
                            return None;
                        }
                        pos = skip_ws(b, pos + 1);
                        let quote = *b.get(pos)?;
                        if quote != b'"' && quote != b'\'' {
                            return None;
                        }
                        let v_start = pos + 1;
                        let v_end = v_start + b.get(v_start..)?.iter().position(|&c| c == quote)?;
                        if b[v_start..v_end].contains(&b'<') {
                            return None;
                        }
                        if attr != "xmlns" && !attr.starts_with("xmlns:") {
                            out.push(XmlLeaf {
                                path: format!("{path}/@{attr}"),
                                start: v_start,
                                end: v_end,
                                form: XmlForm::Attr(quote),
                            });
                        }
                        pos = v_end + 1;
                    }
                }
            }
        }
    }
    (stack.is_empty() && root_seen).then_some(out)
}

/// `s` with the predefined XML entities and character references decoded (one pass; unknown
/// entities are kept as written).
fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let decoded = rest.find(';').filter(|&e| e <= 12).and_then(|e| {
            let c = match &rest[1..e] {
                "lt" => '<',
                "gt" => '>',
                "amp" => '&',
                "quot" => '"',
                "apos" => '\'',
                r => {
                    let n = match r.strip_prefix("#x").or_else(|| r.strip_prefix("#X")) {
                        Some(h) => u32::from_str_radix(h, 16).ok()?,
                        None => r.strip_prefix('#')?.parse().ok()?,
                    };
                    char::from_u32(n)?
                }
            };
            Some((c, e))
        });
        match decoded {
            Some((c, e)) => {
                out.push(c);
                rest = &rest[e + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// `s` escaped for an XML leaf written as `form`.
fn xml_escape(form: XmlForm, s: &str) -> String {
    if form == XmlForm::Cdata {
        return s.replace("]]>", "]]]]><![CDATA[>");
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match (c, form) {
            ('&', _) => out.push_str("&amp;"),
            ('<', _) => out.push_str("&lt;"),
            ('>', XmlForm::Text) => out.push_str("&gt;"),
            ('"', XmlForm::Attr(b'"')) => out.push_str("&quot;"),
            ('\'', XmlForm::Attr(b'\'')) => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// The text a leaf token stands for.
fn leaf_text(leaf: Leaf, token: &str) -> String {
    match leaf {
        Leaf::Json { string } => leaf_value(token, string),
        Leaf::Xml(XmlForm::Cdata) => token.to_owned(),
        Leaf::Xml(_) => xml_unescape(token),
        Leaf::Graphql { quoted } => {
            if quoted {
                leaf_value(token, true)
            } else {
                token.to_owned()
            }
        }
    }
}

/// The token written for a nested leaf's new text (a nested JSON leaf becomes a string).
fn leaf_token(leaf: Leaf, value: &str) -> String {
    match leaf {
        Leaf::Json { .. } => json_string(value),
        Leaf::Xml(form) => xml_escape(form, value),
        Leaf::Graphql { quoted } => {
            if quoted {
                json_string(value)
            } else {
                value.to_owned()
            }
        }
    }
}

/// Every scalar leaf of the JSON document `text`; `None` when it is not valid JSON.
fn json_leaves(text: &str) -> Option<Vec<JsonLeaf>> {
    serde_json::from_str::<serde::de::IgnoredAny>(text).ok()?;
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut pos = skip_ws(b, 0);
    scan_value(b, &mut pos, String::new(), &mut out)?;
    Some(out)
}

fn skip_ws(b: &[u8], mut pos: usize) -> usize {
    while pos < b.len() && matches!(b[pos], b' ' | b'\t' | b'\n' | b'\r') {
        pos += 1;
    }
    pos
}

/// End of the string token starting at `b[pos] == '"'`.
fn string_end(b: &[u8], mut pos: usize) -> Option<usize> {
    pos += 1;
    while pos < b.len() {
        match b[pos] {
            b'\\' => pos += 2,
            b'"' => return Some(pos + 1),
            _ => pos += 1,
        }
    }
    None
}

fn escape_pointer(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// Scans one value at `*pos` (already past whitespace), appending its leaves.
fn scan_value(b: &[u8], pos: &mut usize, pointer: String, out: &mut Vec<JsonLeaf>) -> Option<()> {
    match *b.get(*pos)? {
        b'{' => {
            *pos = skip_ws(b, *pos + 1);
            if b.get(*pos) == Some(&b'}') {
                *pos += 1;
                return Some(());
            }
            loop {
                let k_end = string_end(b, *pos)?;
                let key: String = serde_json::from_slice(&b[*pos..k_end]).ok()?;
                *pos = skip_ws(b, k_end);
                if b.get(*pos) != Some(&b':') {
                    return None;
                }
                *pos = skip_ws(b, *pos + 1);
                scan_value(b, pos, format!("{pointer}/{}", escape_pointer(&key)), out)?;
                *pos = skip_ws(b, *pos);
                match b.get(*pos)? {
                    b',' => *pos = skip_ws(b, *pos + 1),
                    b'}' => {
                        *pos += 1;
                        return Some(());
                    }
                    _ => return None,
                }
            }
        }
        b'[' => {
            *pos = skip_ws(b, *pos + 1);
            if b.get(*pos) == Some(&b']') {
                *pos += 1;
                return Some(());
            }
            let mut i = 0;
            loop {
                scan_value(b, pos, format!("{pointer}/{i}"), out)?;
                i += 1;
                *pos = skip_ws(b, *pos);
                match b.get(*pos)? {
                    b',' => *pos = skip_ws(b, *pos + 1),
                    b']' => {
                        *pos += 1;
                        return Some(());
                    }
                    _ => return None,
                }
            }
        }
        b'"' => {
            let end = string_end(b, *pos)?;
            out.push(JsonLeaf {
                pointer,
                start: *pos,
                end,
                is_string: true,
            });
            *pos = end;
            Some(())
        }
        _ => {
            let start = *pos;
            while *pos < b.len()
                && !matches!(b[*pos], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
            {
                *pos += 1;
            }
            out.push(JsonLeaf {
                pointer,
                start,
                end: *pos,
                is_string: false,
            });
            Some(())
        }
    }
}

/// JSON string literal of `s`.
fn json_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

/// The new decoded value of `p`'s root after writing `payload` at its deepest nest level.
/// The root value with `payload` written into the point's deepest leaf. `raw` writes `payload`
/// as-is into that leaf; every enclosing level stays encoded.
fn new_root_value(p: &Point, root_value: &str, payload: &str, raw: bool) -> String {
    if p.nest.is_empty() {
        return payload.to_owned();
    }
    // The document text of each level, top down.
    let mut texts = Vec::with_capacity(p.nest.len());
    let mut current = root_value.to_owned();
    for n in &p.nest {
        let text = match n.b64 {
            Some((url, padded)) => b64_engine(url, padded)
                .decode(&current)
                .ok()
                .and_then(|r| String::from_utf8(r).ok())
                .unwrap_or_default(),
            None => current.clone(),
        };
        current = leaf_text(n.leaf, text.get(n.start..n.end).unwrap_or_default());
        texts.push(text);
    }
    // Bottom up: each level's leaf gets the new value of the level below it.
    let mut value = payload.to_owned();
    // Only the first (deepest) iteration writes as-is.
    let mut raw_leaf = raw;
    for (n, text) in p.nest.iter().zip(texts).rev() {
        let token = if std::mem::take(&mut raw_leaf) {
            value
        } else {
            leaf_token(n.leaf, &value)
        };
        let replaced = format!(
            "{}{token}{}",
            text.get(..n.start).unwrap_or_default(),
            text.get(n.end..).unwrap_or_default()
        );
        value = match n.b64 {
            Some((url, padded)) => b64_engine(url, padded).encode(replaced.as_bytes()),
            None => replaced,
        };
    }
    value
}

/// Root value bytes written into the message.
/// Root value bytes written into the message. `utf8`: the text goes out as UTF-8 (a value whose
/// untouched text was UTF-8), else as Latin-1 wire bytes like every script string.
fn encode_root(enc: RootEnc, value: &str, raw: bool, utf8: bool) -> Vec<u8> {
    let bytes = |s: &str| {
        if utf8 {
            s.as_bytes().to_vec()
        } else {
            wire_bytes(s)
        }
    };
    if raw {
        return bytes(value);
    }
    match enc {
        RootEnc::Path => percent_encode(&bytes(value), PATH_KEEP)
            .to_string()
            .into_bytes(),
        RootEnc::Form => form_urlencoded::byte_serialize(&bytes(value))
            .collect::<String>()
            .into_bytes(),
        RootEnc::Header => escape_bytes(&bytes(value), b"\r\n\0"),
        RootEnc::Cookie => escape_bytes(&bytes(value), b";\r\n\0"),
        RootEnc::Json { .. } => bytes(&json_string(value)),
        RootEnc::Xml(form) => bytes(&xml_escape(form, value)),
        RootEnc::MultipartValue => bytes(value),
        RootEnc::MultipartFilename => bytes(&value.replace('"', "%22").replace(['\r', '\n'], "")),
    }
}

/// `bytes` with each byte of `set` percent-encoded.
fn escape_bytes(bytes: &[u8], set: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        if set.contains(&b) {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        } else {
            out.push(b);
        }
    }
    out
}

/// Whether the decoded root value `raw` (its bytes in the message) is UTF-8.
fn decodes_utf8(enc: RootEnc, raw: &[u8]) -> bool {
    let decoded: Vec<u8> = match enc {
        RootEnc::Form => {
            let plus: Vec<u8> = raw
                .iter()
                .map(|&c| if c == b'+' { b' ' } else { c })
                .collect();
            percent_decode(&plus).collect()
        }
        RootEnc::Path => percent_decode(raw).collect(),
        _ => raw.to_vec(),
    };
    std::str::from_utf8(&decoded).is_ok()
}

/// `msg` with `payload` written into point `id`.
fn insert(msg: &str, id: &str, payload: &str, raw: bool) -> Result<String, String> {
    let Some(p) = points(msg).into_iter().find(|p| p.id == id) else {
        return Err(format!("http_insert: unknown insertion point {id}"));
    };
    let bytes = wire_bytes(msg);
    // The root value as stored text (JSON string leaves decoded), for nested points.
    let raw_root = &bytes[p.start..p.end];
    let root_value = match p.enc {
        RootEnc::Json { string } => leaf_value(&String::from_utf8_lossy(raw_root), string),
        RootEnc::Form => form_decode(raw_root),
        RootEnc::Path => text_of(&percent_decode(raw_root).collect::<Vec<u8>>()),
        RootEnc::Xml(XmlForm::Cdata) => text_of(raw_root),
        RootEnc::Xml(_) => xml_unescape(&text_of(raw_root)),
        _ => text_of(raw_root),
    };
    // A JSON or XML body is UTF-8; a nested value keeps the encoding its untouched text had,
    // so a rebuilt UTF-8 value does not turn its other non-ASCII text into Latin-1 bytes.
    let utf8 = matches!(p.enc, RootEnc::Json { .. } | RootEnc::Xml(_))
        || (!p.nest.is_empty() && decodes_utf8(p.enc, raw_root));
    let value = new_root_value(&p, &root_value, payload, raw);
    let mut out = Vec::with_capacity(bytes.len() + value.len() + 8);
    out.extend_from_slice(&bytes[..p.start]);
    out.extend_from_slice(p.prefix.as_bytes());
    // A nested point's root value is a document: it stays encoded for its place.
    out.extend(encode_root(p.enc, &value, raw && p.nest.is_empty(), utf8));
    out.extend_from_slice(&bytes[p.end..]);
    let text = latin1_decode(&out);
    if !p.in_body {
        return Ok(text);
    }
    let Some((head_len, body_start)) = head_end(&out) else {
        return Ok(text);
    };
    let head = latin1_decode(&out[..head_len]);
    let length_name = head.lines().skip(1).find_map(|l| {
        let (n, _) = l.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| n.trim().to_owned())
    });
    match length_name {
        Some(name) => set_header(&text, &name, &(out.len() - body_start).to_string()),
        None => Ok(text),
    }
}

/// One insertion point of a request (see the module docs for ids and kinds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InsertionPoint {
    pub id: String,
    pub kind: &'static str,
    pub name: String,
    /// The decoded current value.
    pub value: String,
    /// For JSON leaves (root or nested), `Some(true)` when the original token was a JSON string
    /// and `Some(false)` for numbers/booleans/null; `None` for non-JSON points.
    pub json_string: Option<bool>,
}

/// The insertion points of a raw HTTP/1 request (Latin-1 text), in order.
pub fn insertion_points(msg: &str) -> Vec<InsertionPoint> {
    points(msg)
        .into_iter()
        .map(|p| {
            let json_string = p.json_string();
            InsertionPoint {
                id: p.id,
                kind: p.kind,
                name: p.name,
                value: p.value,
                json_string,
            }
        })
        .collect()
}

/// `msg` with `payload` written into point `id`, encoded for its place unless `raw`; a body
/// point fixes `Content-Length`. On a nested point `raw` writes the payload as-is into the
/// innermost leaf; the enclosing document, base64 and root value stay encoded.
pub fn insert_payload(msg: &str, id: &str, payload: &str, raw: bool) -> Result<String, String> {
    insert(msg, id, payload, raw)
}

pub(super) fn register(engine: &mut Engine) {
    engine
        .register_fn("http_insertion_points", |msg: &str| -> Array {
            points(msg)
                .into_iter()
                .map(|p| {
                    let json_string = p.json_string();
                    let mut m = Map::new();
                    m.insert("id".into(), p.id.into());
                    m.insert("kind".into(), p.kind.into());
                    m.insert("name".into(), p.name.into());
                    m.insert("value".into(), p.value.into());
                    if let Some(s) = json_string {
                        m.insert("json_string".into(), s.into());
                    }
                    Dynamic::from_map(m)
                })
                .collect()
        })
        .register_fn(
            "http_insert",
            |msg: &str, id: &str, payload: &str| -> Fallible<String> {
                insert(msg, id, payload, false).map_err(Into::into)
            },
        )
        .register_fn(
            "http_insert",
            |msg: &str, id: &str, payload: &str, raw: bool| -> Fallible<String> {
                insert(msg, id, payload, raw).map_err(Into::into)
            },
        );
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &str = r#"{"name":"bob","age":3,"tags":["a"]}"#;

    fn req() -> String {
        format!(
            "POST /api/users/12345678901234567890/x?q=a%20b&q=c HTTP/1.1\r\nHost: t\r\nCookie: sid=1\r\nX-Trace: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{BODY}",
            BODY.len()
        )
    }

    fn ids(msg: &str) -> Vec<String> {
        points(msg).into_iter().map(|p| p.id).collect()
    }

    /// Without a limit the parser ran out of stack, which ends the process.
    #[test]
    fn a_graphql_document_is_read_up_to_a_depth() {
        let lists = |n: usize| format!("query {{ a(x: {}1{}) }}", "[".repeat(n), "]".repeat(n));
        let fields = |n: usize| format!("query {}b(x: 1){}", "{ a ".repeat(n), "}".repeat(n));
        for document in [lists, fields] as [fn(usize) -> String; 2] {
            let leaves = graphql_leaves(&document(20)).expect("read");
            assert_eq!(leaves.len(), 1);
            assert!(graphql_leaves(&document(100_000)).is_none());
        }
    }

    #[test]
    fn lists_points_in_order() {
        assert_eq!(
            ids(&req()),
            [
                "path:3",
                "query:q",
                "query:q#2",
                "header:X-Trace",
                "cookie:sid",
                "json:/name",
                "json:/age",
                "json:/tags/0",
            ]
        );
        let q = points(&req())
            .into_iter()
            .find(|p| p.id == "query:q")
            .expect("query point");
        assert_eq!(q.value, "a b");
    }

    #[test]
    fn path_points_skip_word_segments() {
        let msg = "GET /api/account-verification/12345 HTTP/1.1\r\nHost: t\r\n\r\n";
        let paths: Vec<(String, String)> = points(msg)
            .into_iter()
            .filter(|p| p.id.starts_with("path:"))
            .map(|p| (p.id, p.value))
            .collect();
        assert_eq!(paths, [("path:3".to_owned(), "12345".to_owned())]);
    }

    #[test]
    fn json_leaf_insert_keeps_other_bytes_and_fixes_length() {
        let out = insert(&req(), "json:/name", "a\"b", false).expect("insert");
        let body = r#"{"name":"a\"b","age":3,"tags":["a"]}"#;
        assert!(out.ends_with(&format!("\r\n\r\n{body}")), "{out}");
        assert!(
            out.contains(&format!("Content-Length: {}\r\n", body.len())),
            "{out}"
        );
        assert_eq!(
            out.replace(body, BODY)
                .replace(&body.len().to_string(), &BODY.len().to_string()),
            req()
        );
        let raw = insert(&req(), "json:/age", "[1]", true).expect("raw insert");
        assert!(raw.contains(r#""age":[1],"#), "{raw}");
    }

    #[test]
    fn query_insert_encodes_unless_raw() {
        let out = insert(&req(), "query:q", "x y&z", false).expect("insert");
        assert!(out.contains("?q=x+y%26z&q=c "), "{out}");
        let out = insert(&req(), "query:q", "x y&z", true).expect("raw insert");
        assert!(out.contains("?q=x y&z&q=c "), "{out}");
        let out = insert(&req(), "path:3", "a/b", false).expect("path insert");
        assert!(out.starts_with("POST /api/users/a%2Fb/x?"), "{out}");
        let out = insert(&req(), "cookie:sid", "1;x=2", false).expect("cookie insert");
        assert!(out.contains("Cookie: sid=1%3Bx=2\r\n"), "{out}");
    }

    #[test]
    fn nested_base64_json() {
        let b64 = base64::engine::general_purpose::STANDARD.encode(r#"{"id":1}"#);
        let msg = format!("GET /?data={b64} HTTP/1.1\r\nHost: t\r\n\r\n");
        assert!(ids(&msg).contains(&"query:data>b64>json:/id".to_owned()));
        let out = insert(&msg, "query:data>b64>json:/id", "7", false).expect("insert");
        let value = out
            .split("data=")
            .nth(1)
            .and_then(|s| s.split(' ').next())
            .expect("data value");
        let decoded = form_decode(value.as_bytes());
        let json = base64::engine::general_purpose::STANDARD
            .decode(decoded)
            .expect("base64");
        assert_eq!(json, br#"{"id":"7"}"#);

        let msg = "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"filter\":\"{\\\"where\\\":{\\\"name\\\":\\\"x\\\"}}\"}";
        assert!(ids(msg).contains(&"json:/filter>json:/where/name".to_owned()));
        let out = insert(msg, "json:/filter>json:/where/name", "y", false).expect("nested json");
        assert!(
            out.ends_with(r#"{"filter":"{\"where\":{\"name\":\"y\"}}"}"#),
            "{out}"
        );
    }

    #[test]
    fn multipart_fields() {
        let body = "--XB\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv1\r\n--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\nContent-Type: text/plain\r\n\r\nfile\r\n--XB--\r\n";
        let msg = format!(
            "POST /u HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=XB\r\n\r\n{body}"
        );
        assert_eq!(ids(&msg), ["multipart:a", "multipart:f.filename"]);
        let out = insert(&msg, "multipart:a", "zz", false).expect("insert");
        assert!(out.contains("name=\"a\"\r\n\r\nzz\r\n--XB"), "{out}");
        let out = insert(&msg, "multipart:f.filename", "a\"b", false).expect("insert");
        assert!(out.contains("filename=\"a%22b\""), "{out}");
    }

    #[test]
    fn non_ascii_text_keeps_its_bytes() {
        // A UTF-8 filename: the filename span is in wire bytes, not Latin-1 text offsets.
        let body = "--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"r\u{e9}sum\u{e9}-long-name.pdf\"\r\n\r\nfile\r\n--XB--\r\n";
        let msg = latin1_decode(
            format!(
                "POST /u HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=XB\r\n\r\n{body}"
            )
            .as_bytes(),
        );
        let p = points(&msg).into_iter().next().expect("filename point");
        assert_eq!(p.value, "r\u{e9}sum\u{e9}-long-name.pdf");
        let out = insert(&msg, "multipart:f.filename", "x.pdf", false).expect("insert");
        assert!(out.contains("filename=\"x.pdf\"\r\n"), "{out}");

        // Writing a nested leaf keeps the other non-ASCII text of the value as UTF-8.
        let json = "{\"n\":\"\u{e9}t\u{e9}\",\"id\":1}";
        let q: String = form_urlencoded::byte_serialize(json.as_bytes()).collect();
        let msg = format!("GET /?f={q} HTTP/1.1\r\nHost: t\r\n\r\n");
        let out = insert(&msg, "query:f>json:/id", "2", false).expect("insert");
        let value = out
            .split("f=")
            .nth(1)
            .and_then(|s| s.split(' ').next())
            .expect("value");
        assert_eq!(
            form_decode(value.as_bytes()),
            "{\"n\":\"\u{e9}t\u{e9}\",\"id\":\"2\"}"
        );
    }

    const SOAP: &str = r#"<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><m:GetUser xmlns:m="urn:u" lang="en"><m:id>42</m:id><m:name><![CDATA[a<b]]></m:name><m:tag>x</m:tag><m:tag>y &amp; z</m:tag><m:empty/></m:GetUser></soap:Body></soap:Envelope>"#;
    const USER: &str = "xml:/soap:Envelope/soap:Body/m:GetUser";

    fn soap_req() -> String {
        format!(
            "POST /ws HTTP/1.1\r\nContent-Type: text/xml; charset=utf-8\r\nSOAPAction: \"urn:get\"\r\nContent-Length: {}\r\n\r\n{SOAP}",
            SOAP.len()
        )
    }

    /// The body of `msg`, checking that `Content-Length` matches it.
    fn body_checked(msg: &str) -> &str {
        let (head, body) = msg.split_once("\r\n\r\n").expect("head");
        assert!(
            head.contains(&format!("Content-Length: {}", body.len())),
            "{msg}"
        );
        body
    }

    #[test]
    fn xml_soap_points_and_values() {
        let ps = points(&soap_req());
        let got: Vec<(&str, &str)> = ps
            .iter()
            .map(|p| (p.id.as_str(), p.value.as_str()))
            .collect();
        let want: Vec<(String, &str)> = [
            ("/@lang", "en"),
            ("/m:id", "42"),
            ("/m:name", "a<b"),
            ("/m:tag", "x"),
            ("/m:tag[2]", "y & z"),
        ]
        .into_iter()
        .map(|(s, v)| (format!("{USER}{s}"), v))
        .collect();
        assert_eq!(
            got,
            want.iter()
                .map(|(s, v)| (s.as_str(), *v))
                .collect::<Vec<_>>()
        );
        assert!(
            ps.iter().all(|p| p.kind == "xml"),
            "kinds: {:?}",
            ps.iter().map(|p| p.kind).collect::<Vec<_>>()
        );
    }

    #[test]
    fn xml_insert_escapes_per_form() {
        let id = format!("{USER}/m:id");
        let out = insert(&soap_req(), &id, "1<2&\"", false).expect("insert");
        assert!(
            body_checked(&out).contains("<m:id>1&lt;2&amp;\"</m:id>"),
            "{out}"
        );
        let out = insert(&soap_req(), &id, "1<2&\"", true).expect("raw insert");
        assert!(body_checked(&out).contains("<m:id>1<2&\"</m:id>"), "{out}");
        let out = insert(&soap_req(), &format!("{USER}/@lang"), "a\"b", false).expect("attr");
        assert!(body_checked(&out).contains("lang=\"a&quot;b\""), "{out}");
        let out = insert(&soap_req(), &format!("{USER}/m:name"), "x]]>y", false).expect("cdata");
        assert!(
            body_checked(&out).contains("<m:name><![CDATA[x]]]]><![CDATA[>y]]></m:name>"),
            "{out}"
        );
        // Everything else is kept byte for byte.
        let out = insert(&soap_req(), &format!("{USER}/m:tag[2]"), "q", false).expect("tag");
        assert_eq!(body_checked(&out), SOAP.replace("y &amp; z", "q"));
    }

    #[test]
    fn nested_xml_in_values() {
        let q: String = form_urlencoded::byte_serialize(b"<a><b>1</b></a>").collect();
        let msg = format!("GET /?x={q} HTTP/1.1\r\nHost: t\r\n\r\n");
        assert!(
            ids(&msg).contains(&"query:x>xml:/a/b".to_owned()),
            "{:?}",
            ids(&msg)
        );
        let out = insert(&msg, "query:x>xml:/a/b", "2", false).expect("insert");
        let value = out
            .split("x=")
            .nth(1)
            .and_then(|s| s.split(' ').next())
            .expect("x value");
        assert_eq!(form_decode(value.as_bytes()), "<a><b>2</b></a>");

        let b64 = base64::engine::general_purpose::STANDARD.encode(r#"<r id="7"/>"#);
        let q: String = form_urlencoded::byte_serialize(b64.as_bytes()).collect();
        let msg = format!("GET /?s={q} HTTP/1.1\r\nHost: t\r\n\r\n");
        assert!(
            ids(&msg).contains(&"query:s>b64>xml:/r/@id".to_owned()),
            "{:?}",
            ids(&msg)
        );
        let out = insert(&msg, "query:s>b64>xml:/r/@id", "8", false).expect("insert");
        let value = out
            .split("s=")
            .nth(1)
            .and_then(|s| s.split(' ').next())
            .expect("s value");
        let xml = base64::engine::general_purpose::STANDARD
            .decode(form_decode(value.as_bytes()))
            .expect("base64");
        assert_eq!(xml, br#"<r id="8"/>"#);
    }

    #[test]
    fn nested_raw_writes_only_the_innermost_leaf() {
        let value_of = |out: &str, key: &str| -> String {
            out.split(key)
                .nth(1)
                .and_then(|s| s.split(' ').next())
                .expect("query value")
                .to_owned()
        };
        // XML in a query value: the payload is raw XML, the query value stays form-encoded.
        let q: String = form_urlencoded::byte_serialize(b"<a><b>1</b></a>").collect();
        let msg = format!("GET /?x={q} HTTP/1.1\r\nHost: t\r\n\r\n");
        let out = insert(&msg, "query:x>xml:/a/b", "<t>]]>", true).expect("insert");
        let value = value_of(&out, "x=");
        assert!(!value.contains(['<', '&']), "{value}");
        assert_eq!(form_decode(value.as_bytes()), "<a><b><t>]]></b></a>");

        // JSON in a JSON string: the payload is a raw object, the outer string stays escaped.
        let msg = "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"filter\":\"{\\\"where\\\":{\\\"name\\\":\\\"x\\\"}}\"}";
        let out =
            insert(msg, "json:/filter>json:/where/name", r#"{"$ne":1}"#, true).expect("insert");
        assert!(
            out.ends_with(r#"{"filter":"{\"where\":{\"name\":{\"$ne\":1}}}"}"#),
            "{out}"
        );

        // XML in base64 in a query value: base64 and the query value stay encoded.
        let b64 = base64::engine::general_purpose::STANDARD.encode(r#"<r id="7"/>"#);
        let q: String = form_urlencoded::byte_serialize(b64.as_bytes()).collect();
        let msg = format!("GET /?s={q} HTTP/1.1\r\nHost: t\r\n\r\n");
        let out = insert(&msg, "query:s>b64>xml:/r/@id", "8\"x", true).expect("insert");
        let xml = base64::engine::general_purpose::STANDARD
            .decode(form_decode(value_of(&out, "s=").as_bytes()))
            .expect("base64");
        assert_eq!(xml, br#"<r id="8"x"/>"#);
    }

    #[test]
    fn malformed_xml_has_no_points() {
        for body in ["<a><b></a>", "<a>", "<3 love"] {
            let msg = format!(
                "POST / HTTP/1.1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            assert!(
                ids(&msg).iter().all(|i| !i.starts_with("xml:")),
                "{body}: {:?}",
                ids(&msg)
            );
        }
    }

    #[test]
    fn unknown_point_errors() {
        let err = insert(&req(), "query:nope", "x", false).expect_err("unknown id");
        assert!(err.contains("unknown insertion point"), "{err}");
    }

    #[test]
    fn utf8_cookie_nested_json_preserves_spans() {
        let raw =
            b"GET / HTTP/1.1\r\nHost: t\r\nCookie: data={\"n\":\"\xC3\xA9\",\"id\":1}\r\n\r\n";
        let msg = latin1_decode(raw);
        let ps = insertion_points(&msg);
        let root = ps.iter().find(|p| p.id == "cookie:data").expect("cookie");
        assert_eq!(root.value, "{\"n\":\"\u{e9}\",\"id\":1}");

        let out = insert_payload(&msg, "cookie:data>json:/id", "2", false).expect("insert id");
        assert_eq!(
            wire_bytes(&out),
            b"GET / HTTP/1.1\r\nHost: t\r\nCookie: data={\"n\":\"\xC3\xA9\",\"id\":\"2\"}\r\n\r\n"
        );

        let out = insert_payload(&msg, "cookie:data>json:/n", "x", false).expect("insert n");
        assert_eq!(
            wire_bytes(&out),
            b"GET / HTTP/1.1\r\nHost: t\r\nCookie: data={\"n\":\"x\",\"id\":1}\r\n\r\n"
        );
    }

    #[test]
    fn b64_standard_3n_length_keeps_padding() {
        // `{"id":12}` is 9 bytes -> standard base64 `eyJpZCI6MTJ9` (12 chars, no `=`).
        let orig = base64::engine::general_purpose::STANDARD.encode(r#"{"id":12}"#);
        assert_eq!(orig, "eyJpZCI6MTJ9");
        let msg = format!("GET /?data={orig} HTTP/1.1\r\nHost: t\r\n\r\n");
        let out = insert_payload(&msg, "query:data>b64>json:/id", "12", false).expect("insert");
        let value = out
            .split("data=")
            .nth(1)
            .and_then(|s| s.split(' ').next())
            .expect("data value");
        let decoded_param = form_decode(value.as_bytes());
        // `{"id":"12"}` is 11 bytes -> padded standard base64 must end with `=`.
        assert_eq!(decoded_param, "eyJpZCI6IjEyIn0=");
        let json = base64::engine::general_purpose::STANDARD
            .decode(&decoded_param)
            .expect("strict padded standard base64");
        assert_eq!(json, br#"{"id":"12"}"#);

        // Unpadded standard base64 whose length is not a multiple of 4 stays unpadded.
        let unpadded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(r#"{"id":1}"#);
        assert_eq!(unpadded.len() % 4, 3);
        let msg = format!("GET /?data={unpadded} HTTP/1.1\r\nHost: t\r\n\r\n");
        let out = insert_payload(&msg, "query:data>b64>json:/id", "12", false).expect("insert");
        let val = out
            .split("data=")
            .nth(1)
            .and_then(|s| s.split(' ').next())
            .expect("data value");
        assert!(!form_decode(val.as_bytes()).ends_with('='));

        // Unpadded URL-safe base64 (contains `-` or `_`) of multiple-of-4 length stays unpadded.
        let url_orig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"a":">???"}"#);
        assert!(url_orig.contains(['-', '_']) && url_orig.len().is_multiple_of(4));
        let msg = format!("GET /?data={url_orig} HTTP/1.1\r\nHost: t\r\n\r\n");
        let out = insert_payload(&msg, "query:data>b64url>json:/a", "x", false).expect("insert");
        let val = out
            .split("data=")
            .nth(1)
            .and_then(|s| s.split(' ').next())
            .expect("data value");
        assert!(!form_decode(val.as_bytes()).ends_with('='));
    }

    #[test]
    fn absolute_uri_without_slash_before_query_or_fragment() {
        let msg1 = "GET http://example.com?id=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(ids(msg1), ["query:id"]);
        assert_eq!(insertion_points(msg1)[0].value, "1");

        let msg2 = "GET http://example.com?next=/12345 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(ids(msg2), ["query:next"]);
        assert_eq!(insertion_points(msg2)[0].value, "/12345");

        let msg3 = "GET http://example.com#frag/12345 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(ids(msg3).is_empty(), "{:?}", ids(msg3));
    }

    #[test]
    fn multipart_boundary_quoted_semicolon_escaped_quote_and_prefix_param() {
        // Quoted boundary containing `;`.
        let body = "--a;b\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nval\r\n--a;b--\r\n";
        let msg = format!(
            "POST /u HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=\"a;b\"\r\n\r\n{body}"
        );
        assert_eq!(ids(&msg), ["multipart:k"]);
        assert_eq!(insertion_points(&msg)[0].value, "val");

        // Substring prefix parameter `x-boundary=` must be ignored; real `boundary=` keeps case.
        let body = "--GoodCase\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nok\r\n--GoodCase--\r\n";
        let msg = format!(
            "POST /u HTTP/1.1\r\nContent-Type: multipart/form-data; x-boundary=bad; boundary=GoodCase\r\n\r\n{body}"
        );
        assert_eq!(ids(&msg), ["multipart:k"]);

        // Quoted earlier parameter containing `; boundary=fake`, followed by quoted boundary with `\"`.
        let body =
            "--a\"b;c\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nyes\r\n--a\"b;c--\r\n";
        let msg = format!(
            "POST /u HTTP/1.1\r\nContent-Type: multipart/form-data; foo=\"x; boundary=fake\"; BOUNDARY=\"a\\\"b;c\"\r\n\r\n{body}"
        );
        assert_eq!(ids(&msg), ["multipart:k"]);

        // Vertical whitespace / non-ASCII before `boundary=` does not corrupt offsets.
        let body = "--XB\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\r\n--XB--\r\n";
        let raw = format!(
            "POST /u HTTP/1.1\r\nContent-Type: multipart/form-data; \x0bfoo=1; boundary=XB\r\n\r\n{body}"
        );
        assert_eq!(ids(&raw), ["multipart:k"]);
    }

    #[test]
    fn duplicate_multi_header_cookies_and_multipart_fields_are_numbered() {
        let msg =
            "GET / HTTP/1.1\r\nHost: t\r\nCookie: a=1\r\nCookie: a=2; b=3\r\nCookie: a=4\r\n\r\n";
        assert_eq!(
            ids(msg),
            ["cookie:a", "cookie:a#2", "cookie:b", "cookie:a#3"]
        );
        let out = insert_payload(msg, "cookie:a#2", "99", false).expect("mutate second cookie");
        assert!(
            out.contains("Cookie: a=1\r\nCookie: a=99; b=3\r\nCookie: a=4\r\n"),
            "{out}"
        );

        let body = concat!(
            "--XB\r\nContent-Disposition: form-data; name=\"tag\"\r\n\r\none\r\n",
            "--XB\r\nContent-Disposition: form-data; name=\"tag\"\r\n\r\ntwo\r\n",
            "--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n1\r\n",
            "--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"b.txt\"\r\n\r\n2\r\n",
            "--XB--\r\n",
        );
        let msg = format!(
            "POST /u HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=XB\r\n\r\n{body}"
        );
        assert_eq!(
            ids(&msg),
            [
                "multipart:tag",
                "multipart:tag#2",
                "multipart:f.filename",
                "multipart:f.filename#2",
            ]
        );
        let out = insert_payload(&msg, "multipart:tag#2", "TWO", false).expect("tag#2");
        assert!(
            out.contains("one\r\n--XB") && out.contains("TWO\r\n--XB"),
            "{out}"
        );
        let out = insert_payload(&msg, "multipart:f.filename#2", "c.txt", false).expect("file#2");
        assert!(
            out.contains("filename=\"a.txt\"") && out.contains("filename=\"c.txt\""),
            "{out}"
        );
    }

    #[test]
    fn json_string_metadata_exposed_for_root_and_nested_leaves() {
        let body = r#"{"zip":"01234","age":3,"ok":true,"nil":null,"xml":"<a><b>1</b></a>"}"#;
        let q: String = form_urlencoded::byte_serialize(br#"{"s":"42","n":42}"#).collect();
        let msg = format!(
            "POST /u/123?q={q} HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let ps = insertion_points(&msg);
        let kind_of = |id: &str| ps.iter().find(|p| p.id == id).expect(id).json_string;
        assert_eq!(kind_of("path:2"), None);
        assert_eq!(kind_of("query:q"), None);
        assert_eq!(kind_of("query:q>json:/s"), Some(true));
        assert_eq!(kind_of("query:q>json:/n"), Some(false));
        assert_eq!(kind_of("json:/zip"), Some(true));
        assert_eq!(kind_of("json:/age"), Some(false));
        assert_eq!(kind_of("json:/ok"), Some(false));
        assert_eq!(kind_of("json:/nil"), Some(false));
        assert_eq!(kind_of("json:/xml"), Some(true));
        assert_eq!(kind_of("json:/xml>xml:/a/b"), None);

        // Rhai `http_insertion_points` emits `json_string` only on JSON leaves.
        let mut engine = Engine::new();
        register(&mut engine);
        let arr: Array = engine
            .eval_with_scope(
                &mut rhai::Scope::new(),
                &format!("http_insertion_points({:?})", msg),
            )
            .expect("eval");
        let mut saw_zip = false;
        let mut saw_age = false;
        let mut saw_path = false;
        for item in arr {
            let map = item.cast::<Map>();
            let id = map.get("id").unwrap().clone().into_string().unwrap();
            match id.as_str() {
                "json:/zip" => {
                    assert!(map.get("json_string").unwrap().as_bool().unwrap());
                    saw_zip = true;
                }
                "json:/age" => {
                    assert!(!map.get("json_string").unwrap().as_bool().unwrap());
                    saw_age = true;
                }
                "path:2" => {
                    assert!(!map.contains_key("json_string"));
                    saw_path = true;
                }
                _ => {}
            }
        }
        assert!(saw_zip && saw_age && saw_path);
    }
}

#[cfg(test)]
mod graphql_tests {
    use super::*;

    fn ids(msg: &str) -> Vec<InsertionPoint> {
        insertion_points(msg)
    }

    #[test]
    fn graphql_document_in_json_and_query_has_argument_points() {
        let body = r#"{"query":"query GetUser($id: ID!) { user(id: \"42\", role: ADMIN, input: { name: \"bob\" }) { orders(limit: 3) { id } } }","variables":{"id":"42"}}"#;
        let req = format!(
            "POST /graphql HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let ps = ids(&req);
        let find = |id: &str| {
            ps.iter().find(|p| p.id == id).unwrap_or_else(|| {
                panic!("{id} in {:?}", ps.iter().map(|p| &p.id).collect::<Vec<_>>())
            })
        };
        assert_eq!(find("json:/query>graphql:/user/id").value, "42");
        assert_eq!(find("json:/query>graphql:/user/role").value, "ADMIN");
        assert_eq!(find("json:/query>graphql:/user/input/name").value, "bob");
        assert_eq!(find("json:/query>graphql:/user/orders/limit").value, "3");
        assert_eq!(find("json:/variables/id").value, "42");

        let out = insert_payload(&req, "json:/query>graphql:/user/id", "7", false).expect("insert");
        assert!(out.contains("user(id: \\\"7\\\", role: ADMIN"), "{out}");
        let raw = insert_payload(
            &req,
            "json:/query>graphql:/user/id",
            "\"7' OR '1'='1\"",
            true,
        )
        .expect("raw");
        assert!(
            raw.contains("user(id: \\\"7' OR '1'='1\\\", role: ADMIN"),
            "{raw}"
        );
    }

    #[test]
    fn graphql_document_in_query_form_is_not_confused_with_the_whole_document() {
        let gql = "query { user(id: \"42\") { name } }";
        let q = form_urlencoded::byte_serialize(gql.as_bytes()).collect::<String>();
        let req = format!("GET /graphql?query={q} HTTP/1.1\r\nHost: t\r\n\r\n");
        let ps = ids(&req);
        let p = ps
            .iter()
            .find(|p| p.id == "query:query>graphql:/user/id")
            .unwrap_or_else(|| {
                panic!(
                    "graphql point in {:?}",
                    ps.iter().map(|p| &p.id).collect::<Vec<_>>()
                )
            });
        assert_eq!(p.value, "42");
        let out = insert_payload(&req, &p.id, "9", false).expect("insert");
        assert!(
            out.contains("query=query+%7B+user%28id%3A+%229%22%29"),
            "{out}"
        );
    }
}

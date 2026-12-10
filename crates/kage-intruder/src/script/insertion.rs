//! Insertion points of a raw HTTP/1 request (Latin-1 text): `http_insertion_points(msg)` lists
//! them and `http_insert(msg, id, payload[, raw])` writes a payload into one, encoded for its
//! place. Every byte outside the replaced span is kept.
//!
//! Points, in order: interesting path segments (`path:<n>`), query pairs (`query:<name>`),
//! a few injectable headers (`header:<Name>`), cookies (`cookie:<name>`), then the body:
//! urlencoded form pairs (`form:<name>`), JSON leaves (`json:<pointer>`) or multipart fields
//! (`multipart:<name>`, `multipart:<name>.filename`). A repeated name gets `#<k>` from its
//! second occurrence. A value holding JSON, or base64 of JSON, yields nested points
//! (`query:data>b64>json:/user/id`), at most two levels deep.

use std::sync::LazyLock;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode, percent_encode};
use regex::Regex;
use rhai::{Array, Dynamic, Engine, EvalAltResult, Map};

use kage_wire::bytes::{find, latin1_decode, wire_bytes};

use super::http::set_header;

/// Points listed per message; the rest are dropped.
const MAX_POINTS: usize = 500;
/// Nested levels below a root point.
const MAX_NEST: usize = 2;
/// Shortest value tried as base64 of JSON.
const MIN_B64_LEN: usize = 8;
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

/// Path segments worth fuzzing: numbers, hex or UUID-like ids, long tokens.
static ID_SEGMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\d+|[0-9a-fA-F-]{16,}|[A-Za-z0-9_-]{20,})$").expect("static regex")
});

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
    MultipartValue,
    MultipartFilename,
}

/// One level of nesting under a point's decoded value.
#[derive(Clone, Copy, Debug)]
struct Nest {
    /// `Some(url_safe, padded)`: the parent value is base64 of the JSON text.
    b64: Option<(bool, bool)>,
    /// Byte span of the leaf token in the JSON text.
    start: usize,
    end: usize,
    string: bool,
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

/// A JSON scalar of a document: RFC 6901 pointer and byte span (with the quotes of a string).
#[derive(Clone, Debug, PartialEq, Eq)]
struct JsonLeaf {
    pointer: String,
    start: usize,
    end: usize,
    is_string: bool,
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
                    .position(|&b| b == b'/')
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
    let mut seen_headers: Vec<String> = Vec::new();
    let mut cookies = Vec::new();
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
                content_type = latin1_decode(&bytes[v_start..v_end]).to_ascii_lowercase();
            }
            if lower == "cookie" {
                cookie_points(&bytes, v_start, v_end, &mut cookies);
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
        if let Some(boundary) = boundary_of(&content_type, &bytes, head_len) {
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
            if ID_SEGMENT.is_match(&raw) {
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

fn cookie_points(b: &[u8], start: usize, end: usize, out: &mut Vec<Point>) {
    let mut counts: Vec<(String, usize)> = Vec::new();
    let mut item_start = start;
    for i in start..=end {
        if i < end && b[i] != b';' {
            continue;
        }
        let (s, e) = trim_span(b, item_start, i);
        if let Some(eq) = b[s..e].iter().position(|&c| c == b'=') {
            let name = latin1_decode(&b[s..s + eq]).trim().to_owned();
            let k = bump(&mut counts, &name);
            let (v_start, v_end) = trim_span(b, s + eq + 1, e);
            push_with_children(
                out,
                root_point(
                    numbered(format!("cookie:{name}"), k),
                    "cookie",
                    name,
                    latin1_decode(&b[v_start..v_end]),
                    (v_start, v_end),
                    RootEnc::Cookie,
                    false,
                ),
            );
        }
        item_start = i + 1;
    }
}

/// The multipart boundary from the Content-Type header (original case kept).
fn boundary_of(content_type_lower: &str, b: &[u8], head_len: usize) -> Option<String> {
    let at = content_type_lower.find("boundary=")?;
    // Re-read the header with its case: boundaries are case-sensitive.
    let head = latin1_decode(&b[..head_len]);
    let line = head.lines().find(|l| {
        l.to_ascii_lowercase()
            .trim_start()
            .starts_with("content-type:")
    })?;
    let value = line.split_once(':')?.1.trim();
    let raw = value.get(at + "boundary=".len()..)?;
    let raw = raw.split(';').next()?.trim().trim_matches('"');
    (!raw.is_empty()).then(|| raw.to_owned())
}

fn multipart_points(b: &[u8], body_start: usize, boundary: &str, out: &mut Vec<Point>) {
    let delim = format!("--{boundary}");
    let delim = delim.as_bytes();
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
                        out.push(root_point(
                            format!("multipart:{name}.filename"),
                            "multipart",
                            format!("{name}.filename"),
                            text_of(&b[f_start..f_end]),
                            (f_start, f_end),
                            RootEnc::MultipartFilename,
                            true,
                        ));
                    }
                    None => out.push(root_point(
                        format!("multipart:{name}"),
                        "multipart",
                        name,
                        text_of(&b[c_start..c_end]),
                        (c_start, c_end),
                        RootEnc::MultipartValue,
                        true,
                    )),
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

/// Points nested in `parent`'s value: its JSON leaves, or those of its base64-decoded JSON.
fn nested(parent: &Point, depth: usize) -> Vec<Point> {
    if depth >= MAX_NEST {
        return Vec::new();
    }
    let value = parent.value.as_str();
    let mut found = None;
    if value.len() >= 2 && value.trim_start().starts_with(['{', '[']) {
        found = json_leaves(value).map(|l| (None, value.to_owned(), l));
    }
    if found.is_none()
        && value.len() >= MIN_B64_LEN
        && let Some((url, padded, text)) = b64_json(value)
        && let Some(leaves) = json_leaves(&text)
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
            string: leaf.is_string,
        });
        let child = Point {
            id: format!("{}{tag}>json:{}", parent.id, leaf.pointer),
            kind: "json",
            name: leaf.pointer.clone(),
            value: leaf_value(&text[leaf.start..leaf.end], leaf.is_string),
            nest,
            ..parent.clone()
        };
        let grandchildren = if leaf.is_string {
            nested(&child, depth + 1)
        } else {
            Vec::new()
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

/// `(url_safe, padded, text)` when `value` is base64 of a JSON object or array.
fn b64_json(value: &str) -> Option<(bool, bool, String)> {
    let url = value.contains(['-', '_']);
    let padded = value.ends_with('=');
    let raw = b64_engine(url, padded).decode(value).ok()?;
    let text = String::from_utf8(raw).ok()?;
    let parsed: serde_json::Value = serde_json::from_str(&text).ok()?;
    (parsed.is_object() || parsed.is_array()).then_some((url, padded, text))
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
fn new_root_value(p: &Point, root_value: &str, payload: &str) -> String {
    if p.nest.is_empty() {
        return payload.to_owned();
    }
    // The JSON text of each level, top down.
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
        current = leaf_value(text.get(n.start..n.end).unwrap_or_default(), n.string);
        texts.push(text);
    }
    // Bottom up: each level's leaf gets the new value of the level below it.
    let mut value = payload.to_owned();
    for (n, text) in p.nest.iter().zip(texts).rev() {
        let token = json_string(&value);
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
        _ => text_of(raw_root),
    };
    // A JSON body is UTF-8; a nested value keeps the encoding its untouched text had, so a
    // rebuilt UTF-8 value does not turn its other non-ASCII text into Latin-1 bytes.
    let utf8 = matches!(p.enc, RootEnc::Json { .. })
        || (!p.nest.is_empty() && decodes_utf8(p.enc, raw_root));
    let value = new_root_value(&p, &root_value, payload);
    let mut out = Vec::with_capacity(bytes.len() + value.len() + 8);
    out.extend_from_slice(&bytes[..p.start]);
    out.extend_from_slice(p.prefix.as_bytes());
    out.extend(encode_root(p.enc, &value, raw, utf8));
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
}

/// The insertion points of a raw HTTP/1 request (Latin-1 text), in order.
pub fn insertion_points(msg: &str) -> Vec<InsertionPoint> {
    points(msg)
        .into_iter()
        .map(|p| InsertionPoint {
            id: p.id,
            kind: p.kind,
            name: p.name,
            value: p.value,
        })
        .collect()
}

/// `msg` with `payload` written into point `id`, encoded for its place unless `raw`; a body
/// point fixes `Content-Length`.
pub fn insert_payload(msg: &str, id: &str, payload: &str, raw: bool) -> Result<String, String> {
    insert(msg, id, payload, raw)
}

pub(super) fn register(engine: &mut Engine) {
    engine
        .register_fn("http_insertion_points", |msg: &str| -> Array {
            points(msg)
                .into_iter()
                .map(|p| {
                    let mut m = Map::new();
                    m.insert("id".into(), p.id.into());
                    m.insert("kind".into(), p.kind.into());
                    m.insert("name".into(), p.name.into());
                    m.insert("value".into(), p.value.into());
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

    #[test]
    fn unknown_point_errors() {
        let err = insert(&req(), "query:nope", "x", false).expect_err("unknown id");
        assert!(err.contains("unknown insertion point"), "{err}");
    }
}

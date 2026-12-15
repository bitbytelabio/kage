//! Editable HTTP/1 message text as an operator types it: parsing, the wire form, "Copy as"
//! snippets, Intruder `§` markers, and edits of one query or form parameter, header or cookie
//! that keep every other byte and the CRLF/LF style.

use std::ops::Range;

/// The Intruder marker: `§value§` marks a payload position, `§§` an insertion point.
pub const MARK: char = '§';

/// An edited message split into its parts.
#[derive(Debug, Default, PartialEq)]
pub struct Parsed {
    /// The start line (request or status line).
    pub start: String,
    /// The header lines as trimmed `(name, value)` pairs, in order; blank lines are dropped.
    pub headers: Vec<(String, String)>,
    /// Everything after the blank line ending the head.
    pub body: String,
}

/// The head and the body of `text`, split at the first blank line after the start line,
/// whatever its line ends (`\n\n`, `\r\n\r\n`, `\n\r\n`, `\r\n\n`).
pub fn split(text: &str) -> (&str, &str) {
    let mut at = 0;
    for (i, line) in text.split_inclusive('\n').enumerate() {
        if i > 0 && line.trim_end_matches(['\r', '\n']).is_empty() {
            let head = text[..at].strip_suffix('\n').unwrap_or(&text[..at]);
            let head = head.strip_suffix('\r').unwrap_or(head);
            return (head, &text[at + line.len()..]);
        }
        at += line.len();
    }
    (text, "")
}

fn head_lines(head: &str) -> impl Iterator<Item = &str> {
    head.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l))
}

/// `text` split into its start line, headers and body.
pub fn parse(text: &str) -> Parsed {
    let (head, body) = split(text);
    let mut lines = head_lines(head);
    let start = lines.next().unwrap_or_default().to_owned();
    let headers = lines
        .filter(|l| !l.is_empty())
        .map(|l| match l.split_once(':') {
            Some((k, v)) => (k.trim().to_owned(), v.trim().to_owned()),
            None => (l.trim().to_owned(), String::new()),
        })
        .collect();
    Parsed {
        start,
        headers,
        body: body.to_owned(),
    }
}

fn is_header(line: &str, name: &str) -> bool {
    line.split_once(':')
        .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name))
}

/// Where `src_len` bytes of the text at `src` went in the wire form: `len` bytes at `at`, the
/// same bytes when `copied`, else a rewritten `Content-Length` line.
struct Span {
    src: usize,
    src_len: usize,
    at: usize,
    len: usize,
    copied: bool,
}

/// `text` as an HTTP/1 message with CRLF line ends, and where each head line and the body
/// went. With `update_length`, `Content-Length` matches the body; without, the headers stay
/// as typed. Line ends and blank head lines have no span.
fn wire(text: &str, update_length: bool) -> (String, Vec<Span>) {
    let (head, body) = split(text);
    let mut lines: Vec<(usize, &str)> = Vec::new();
    let mut src = 0;
    for line in head.split('\n') {
        let bare = line.strip_suffix('\r').unwrap_or(line);
        if !bare.is_empty() {
            lines.push((src, bare));
        }
        src += line.len() + 1;
    }
    let has_te = lines
        .iter()
        .skip(1)
        .any(|(_, l)| is_header(l, "transfer-encoding"));
    let length = (update_length && !has_te).then(|| format!("Content-Length: {}", body.len()));
    let rewrite = length.as_ref().and_then(|_| {
        lines
            .iter()
            .skip(1)
            .position(|(_, l)| is_header(l, "content-length"))
            .map(|i| i + 1)
    });
    let mut out = String::with_capacity(text.len() + 32);
    let mut spans = Vec::with_capacity(lines.len() + 1);
    for (i, &(src, line)) in lines.iter().enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        let copied = rewrite != Some(i);
        let emitted = match &length {
            Some(l) if !copied => l.as_str(),
            _ => line,
        };
        spans.push(Span {
            src,
            src_len: line.len(),
            at: out.len(),
            len: emitted.len(),
            copied,
        });
        out.push_str(emitted);
    }
    if let Some(l) = &length
        && rewrite.is_none()
        && !body.is_empty()
    {
        if !lines.is_empty() {
            out.push_str("\r\n");
        }
        out.push_str(l);
    }
    out.push_str("\r\n\r\n");
    spans.push(Span {
        src: text.len() - body.len(),
        src_len: body.len(),
        at: out.len(),
        len: body.len(),
        copied: true,
    });
    out.push_str(body);
    (out, spans)
}

/// Where offset `p` of the text lands in the wire form (see [`wire`]). An offset in a dropped
/// line end goes to the end of the span before it, or with `up` to the start of the span after
/// it; one inside a rewritten span has no place (`None`).
fn wire_offset(spans: &[Span], p: usize, up: bool) -> Option<usize> {
    let mut before = 0;
    for s in spans {
        if p < s.src {
            return Some(if up { s.at } else { before });
        }
        let off = p - s.src;
        if off <= s.src_len {
            return if s.copied {
                Some(s.at + off)
            } else if off == 0 {
                Some(s.at)
            } else if off == s.src_len {
                Some(s.at + s.len)
            } else {
                None
            };
        }
        before = s.at + s.len;
    }
    Some(before)
}

/// Where each line of `text` ends and how it goes on the wire: `␍␊` for the head and the
/// blank line after it (sent as CRLF), the body's own `␊` or `␍␊`. Offsets are of the line
/// end (its `\r` when CRLF).
pub fn line_ends(text: &str) -> Vec<(usize, &'static str)> {
    let body_start = text.len() - split(text).1.len();
    text.match_indices('\n')
        .map(|(i, _)| {
            let cr = text[..i].ends_with('\r');
            let at = if cr { i - 1 } else { i };
            (
                at,
                if cr || i < body_start {
                    "␍␊"
                } else {
                    "␊"
                },
            )
        })
        .collect()
}

/// `text` as an HTTP/1 message with CRLF line ends; `Content-Length` matches the body when
/// `update_length`, else stays as typed.
pub fn to_wire_with(text: &str, update_length: bool) -> String {
    wire(text, update_length).0
}

/// What "Copy as" writes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Snippet {
    /// A `curl` command.
    Curl,
    /// A Python `requests` script.
    Python,
    /// The raw HTTP/1 wire form.
    Raw,
}

impl Snippet {
    /// The menu label.
    pub fn label(self) -> &'static str {
        match self {
            Snippet::Curl => "cURL",
            Snippet::Python => "Python requests",
            Snippet::Raw => "raw HTTP",
        }
    }

    /// The `export.snippet` format.
    pub fn format(self) -> &'static str {
        match self {
            Snippet::Curl => "curl",
            Snippet::Python => "python",
            Snippet::Raw => "http",
        }
    }
}

/// `s` as one shell word: `'…'`, or `$'…'` with escapes when it holds quotes, backslashes or
/// control characters.
fn shell_quote(s: &str) -> String {
    if !s.chars().any(|c| c == '\'' || c == '\\' || c.is_control()) {
        return format!("'{s}'");
    }
    let mut out = String::with_capacity(s.len() + 3);
    out.push_str("$'");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() && (c as u32) < 0x100 => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// The editable request `text`, sent to `url`, as a cURL command, a Python script or the
/// raw wire form.
/// Raw keeps the typed `Content-Length` unless `update_length`.
pub fn snippet(text: &str, url: &str, kind: Snippet, update_length: bool) -> String {
    if kind == Snippet::Raw {
        return to_wire_with(text, update_length);
    }
    let parsed = parse(text);
    let method = parsed.start.split_whitespace().next().unwrap_or("GET");
    // A single Host that names the URL's authority is implied; another one (a virtual host on
    // an IP target, a duplicate) is part of the request and is kept.
    let authority = origin(url).split_once("://").map_or("", |(_, a)| a);
    let mut hosts = parsed
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"));
    let host_redundant = matches!(
        (hosts.next(), hosts.next()),
        (Some((_, v)), None) if v.eq_ignore_ascii_case(authority)
    );
    let headers = parsed.headers.iter().filter(|(k, _)| {
        !k.eq_ignore_ascii_case("content-length")
            && !(host_redundant && k.eq_ignore_ascii_case("host"))
    });
    let json = |s: &str| serde_json::to_string(s).unwrap_or_default();
    match kind {
        Snippet::Curl => {
            let mut out = format!("curl -i -s -k -X {}", shell_quote(method));
            for (k, v) in headers {
                // `Name;` sends an empty header; `Name:` would remove it.
                let h = if v.is_empty() {
                    format!("{k};")
                } else {
                    format!("{k}: {v}")
                };
                out.push_str(&format!(" -H {}", shell_quote(&h)));
            }
            if !parsed.body.is_empty() {
                out.push_str(&format!(" --data-binary {}", shell_quote(&parsed.body)));
            }
            out.push(' ');
            out.push_str(&shell_quote(url));
            out
        }
        _ => {
            // A dict holds one value per name: repeated headers are joined (cookies with `; `).
            // `requests` sends one Host: later ones only show in a comment.
            let mut merged: Vec<(&str, String)> = Vec::new();
            let mut extra_hosts: Vec<&str> = Vec::new();
            for (k, v) in headers {
                if k.eq_ignore_ascii_case("host")
                    && merged.iter().any(|(m, _)| m.eq_ignore_ascii_case("host"))
                {
                    extra_hosts.push(v);
                    continue;
                }
                match merged.iter_mut().find(|(m, _)| m.eq_ignore_ascii_case(k)) {
                    Some((m, all)) => {
                        all.push_str(if m.eq_ignore_ascii_case("cookie") {
                            "; "
                        } else {
                            ", "
                        });
                        all.push_str(v);
                    }
                    None => merged.push((k, v.clone())),
                }
            }
            // The note on extra Hosts goes on line 3: Python reads a PEP 263 `coding:` cookie
            // in a comment on line 1 or 2, so recorded text there could re-encode the script.
            let mut out = String::from("import requests\n\n");
            if !extra_hosts.is_empty() {
                out.push_str(&format!(
                    "# kage: requests sends one Host header; the request also had: {}\n",
                    json(&extra_hosts.join(", "))
                ));
            }
            out.push_str("headers = {\n");
            for (k, v) in merged {
                // requests encodes str values as Latin-1: bytes carry anything wider.
                let value = if v.chars().any(|c| u32::from(c) > 0xff) {
                    format!("{}.encode()", json(&v))
                } else {
                    json(&v)
                };
                out.push_str(&format!("    {}: {value},\n", json(k)));
            }
            out.push_str("}\n");
            let data = if parsed.body.is_empty() {
                String::new()
            } else if parsed.body.is_ascii() {
                out.push_str(&format!("data = {}\n", json(&parsed.body)));
                ", data=data".to_owned()
            } else {
                out.push_str(&format!(
                    "data = {}.encode(\"utf-8\")\n",
                    json(&parsed.body)
                ));
                ", data=data".to_owned()
            };
            out.push_str(&format!(
                "\nresponse = requests.request({}, {}, headers=headers{data}, verify=False)\n\
                 print(response.status_code)\nprint(response.text)\n",
                json(method),
                json(url)
            ));
            out
        }
    }
}

/// `scheme://host[:port]` of an absolute URL.
pub fn origin(url: &str) -> &str {
    let Some(scheme) = url.find("://") else {
        return url;
    };
    let rest = &url[scheme + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    &url[..scheme + 3 + end]
}

/// The URL a request line targets: an absolute target as is, else `origin` + the path; any
/// other target (`*`, `?q`, a relative or malformed token) goes after a `/`, so it can never
/// change the origin's host, port or user info.
pub fn target_url(origin: &str, start_line: &str) -> String {
    let target = start_line.split_whitespace().nth(1).unwrap_or("/");
    if target.starts_with("http://") || target.starts_with("https://") {
        return target.to_owned();
    }
    let origin = origin.trim_end_matches('/');
    match target {
        "*" => format!("{origin}/"),
        t if t.starts_with('/') => format!("{origin}{t}"),
        t => format!("{origin}/{t}"),
    }
}

/// The wire form of a `§`-marked request (that of the text without the `§`s, see
/// [`to_wire_with`]) and the byte range of each marked value in it, in order: `wire[r]` is the
/// value, or the value with CRLF head line ends when it spans head lines. `§§` is an empty
/// range, an insertion point.
///
/// Fails on an odd number of `§`, and on a marker edge inside `Content-Length` when
/// `update_length` rewrites that header.
pub fn wire_positions(
    text: &str,
    update_length: bool,
) -> Result<(String, Vec<Range<usize>>), String> {
    let mut clean = String::with_capacity(text.len());
    let mut marked: Vec<Range<usize>> = Vec::new();
    let mut parts = text.split(MARK);
    clean.push_str(parts.next().unwrap_or_default());
    while let Some(value) = parts.next() {
        let Some(after) = parts.next() else {
            return Err("Unbalanced § markers".into());
        };
        let start = clean.len();
        clean.push_str(value);
        marked.push(start..clean.len());
        clean.push_str(after);
    }
    let (wire, spans) = wire(&clean, update_length);
    let ranges: Vec<Range<usize>> = marked
        .into_iter()
        .enumerate()
        .map(|(n, r)| {
            let (start, end) = if r.is_empty() {
                let at = wire_offset(&spans, r.start, /* up= */ false);
                (at, at)
            } else {
                (
                    wire_offset(&spans, r.start, /* up= */ false),
                    wire_offset(&spans, r.end, /* up= */ true),
                )
            };
            start.zip(end).map(|(s, e)| s..e).ok_or_else(|| {
                format!(
                    "Marker {} is inside Content-Length, which Update Content-Length rewrites: \
                     move the marker or turn that off",
                    n + 1
                )
            })
        })
        .collect::<Result<_, _>>()?;
    Ok((wire, ranges))
}

/// `text` without its `§`s and the byte range of each marked value in it, in order (a
/// WebSocket frame has no wire form). `§§` is an empty range, an insertion point.
///
/// Fails on an odd number of `§`.
pub fn plain_positions(text: &str) -> Result<(String, Vec<Range<usize>>), String> {
    let mut clean = String::with_capacity(text.len());
    let mut marked: Vec<Range<usize>> = Vec::new();
    let mut parts = text.split(MARK);
    clean.push_str(parts.next().unwrap_or_default());
    while let Some(value) = parts.next() {
        let Some(after) = parts.next() else {
            return Err("Unbalanced § markers".into());
        };
        let start = clean.len();
        clean.push_str(value);
        marked.push(start..clean.len());
        clean.push_str(after);
    }
    Ok((clean, marked))
}

/// Marks every non-empty value of `k=v` pairs separated by `sep`.
fn mark_pairs(pairs: &str, sep: char) -> String {
    pairs
        .split(sep)
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) if !v.trim().is_empty() => format!("{k}={MARK}{v}{MARK}"),
            _ => pair.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(&sep.to_string())
}

/// Marks the string (inside the quotes) and number values of a JSON text, not its keys; the
/// text is scanned as written, so malformed JSON is marked as far as it goes.
pub fn mark_json(body: &str) -> String {
    let bytes = body.as_bytes();
    let mut out = String::with_capacity(body.len() + 16);
    let mut copied = 0;
    let mark = |out: &mut String, copied: &mut usize, value: Range<usize>| {
        out.push_str(&body[*copied..value.start]);
        out.push(MARK);
        out.push_str(&body[value.clone()]);
        out.push(MARK);
        *copied = value.end;
    };
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'"' {
                    end += if bytes[end] == b'\\' { 2 } else { 1 };
                }
                if end >= bytes.len() {
                    break;
                }
                let key = body[end + 1..].trim_start().starts_with(':');
                if !key && end > start {
                    mark(&mut out, &mut copied, start..end);
                }
                i = end + 1;
            }
            b'-' | b'0'..=b'9' => {
                let end = bytes[i..]
                    .iter()
                    .position(|b| !matches!(b, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'))
                    .map_or(bytes.len(), |n| i + n);
                mark(&mut out, &mut copied, i..end);
                i = end;
            }
            _ => i += 1,
        }
    }
    out.push_str(&body[copied..]);
    out
}

/// Marks the values of query parameters, url-encoded form fields, JSON bodies (a JSON
/// `Content-Type`, or none and a body starting with `{` or `[`) and cookies; text that already
/// holds markers is returned as is.
pub fn auto_markers(text: &str) -> String {
    if text.contains(MARK) {
        return text.to_owned();
    }
    let (head, body) = split(text);
    let mut content_type: Option<String> = None;
    let mut lines: Vec<String> = Vec::new();
    for (i, line) in head_lines(head).enumerate() {
        if i == 0 {
            let parts: Vec<&str> = line.splitn(3, ' ').collect();
            match parts.get(1).and_then(|t| t.split_once('?')) {
                Some((path, query)) => {
                    let mut out = format!("{} {path}?{}", parts[0], mark_pairs(query, '&'));
                    if let Some(version) = parts.get(2) {
                        out.push(' ');
                        out.push_str(version);
                    }
                    lines.push(out);
                }
                None => lines.push(line.to_owned()),
            }
        } else if is_header(line, "cookie") {
            let (k, v) = line.split_once(':').unwrap_or((line, ""));
            lines.push(format!("{k}:{}", mark_pairs(v, ';')));
        } else {
            if is_header(line, "content-type") {
                content_type = Some(line.to_ascii_lowercase());
            }
            lines.push(line.to_owned());
        }
    }
    let body = match content_type.as_deref() {
        Some(ct) if ct.contains("application/x-www-form-urlencoded") => mark_pairs(body, '&'),
        Some(ct) if ct.contains("json") => mark_json(body),
        None if body.trim_start().starts_with(['{', '[']) => mark_json(body),
        _ => body.to_owned(),
    };
    format!("{}\n\n{body}", lines.join("\n"))
}

/// `range` (byte offsets, either order) clamped to `text` and to char boundaries.
fn clamp(text: &str, range: Range<usize>) -> (usize, usize) {
    let fit = |mut i: usize| {
        i = i.min(text.len());
        while !text.is_char_boundary(i) {
            i -= 1;
        }
        i
    };
    let (start, end) = (fit(range.start), fit(range.end));
    (start.min(end), start.max(end))
}

/// Wraps `range` (byte offsets) in `§`; an empty range inserts one pair at the cursor.
pub fn add_marker(text: &str, range: Range<usize>) -> String {
    let (start, end) = clamp(text, range);
    format!(
        "{}{MARK}{}{MARK}{}",
        &text[..start],
        &text[start..end],
        &text[end..]
    )
}

/// `text` without its `§` markers.
pub fn clear_markers(text: &str) -> String {
    text.replace(MARK, "")
}

/// Replaces `range` (byte offsets) with `%s`, the Turbo Intruder payload slot; an empty range
/// inserts one at the cursor.
pub fn insert_placeholder(text: &str, range: Range<usize>) -> String {
    let (start, end) = clamp(text, range);
    format!("{}%s{}", &text[..start], &text[end..])
}

/// Each `§…§` pair becomes `%s`.
pub fn markers_to_placeholders(text: &str) -> Result<String, String> {
    if text.matches(MARK).count() % 2 == 1 {
        return Err("Unbalanced § markers".into());
    }
    let mut out = String::with_capacity(text.len());
    for (i, part) in text.split(MARK).enumerate() {
        if i % 2 == 0 {
            out.push_str(part);
        } else {
            out.push_str("%s");
        }
    }
    Ok(out)
}

/// A message's head lines (each with its line end), the blank line ending the head and the
/// body, so an edit keeps every other byte and the CRLF/LF style.
struct Lines<'a> {
    lines: Vec<(&'a str, &'a str)>,
    sep: &'a str,
    body: &'a str,
}

fn lines_of(text: &str) -> Lines<'_> {
    let mut lines = Vec::new();
    let mut at = 0;
    for piece in text.split_inclusive('\n') {
        let content = piece.trim_end_matches(['\r', '\n']);
        let eol = &piece[content.len()..];
        if content.is_empty() && !lines.is_empty() {
            return Lines {
                lines,
                sep: piece,
                body: &text[at + piece.len()..],
            };
        }
        lines.push((content, eol));
        at += piece.len();
    }
    Lines {
        lines,
        sep: "",
        body: "",
    }
}

impl Lines<'_> {
    /// The line end new lines take: the first line's, else `\n`.
    fn eol(&self) -> &str {
        self.lines
            .first()
            .map(|(_, e)| *e)
            .filter(|e| !e.is_empty())
            .unwrap_or("\n")
    }

    fn join(&self, lines: &[(String, String)], body: &str) -> String {
        let mut out = String::new();
        for (l, e) in lines {
            out.push_str(l);
            out.push_str(e);
        }
        let sep = if self.sep.is_empty() && !body.is_empty() {
            self.eol()
        } else {
            self.sep
        };
        // The head's last line needs its end before the blank line.
        if let Some((_, e)) = lines.last()
            && e.is_empty()
            && (!sep.is_empty() || !body.is_empty())
        {
            out.push_str(self.eol());
        }
        out.push_str(sep);
        out.push_str(body);
        out
    }

    fn owned(&self) -> Vec<(String, String)> {
        self.lines
            .iter()
            .map(|(l, e)| ((*l).to_owned(), (*e).to_owned()))
            .collect()
    }
}

/// Percent-encoding of a query or form name or value (unreserved characters kept).
const FORM: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn form_pair(name: &str, value: &str) -> String {
    format!(
        "{}={}",
        percent_encoding::utf8_percent_encode(name, FORM),
        percent_encoding::utf8_percent_encode(value, FORM)
    )
}

/// `pairs` (`a=1&b=2`, empty pieces dropped as the Inspector lists them) with `edit` applied.
fn edit_pairs(pairs: &str, edit: impl FnOnce(&mut Vec<String>)) -> String {
    let mut items: Vec<String> = pairs
        .split('&')
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect();
    edit(&mut items);
    items.join("&")
}

/// `text` with its request target's query replaced by `edit` of its parameters.
fn edit_query(text: &str, edit: impl FnOnce(&mut Vec<String>)) -> String {
    let l = lines_of(text);
    let mut lines = l.owned();
    let Some((start, _)) = lines.first_mut() else {
        return text.to_owned();
    };
    let mut parts: Vec<&str> = start.splitn(3, ' ').collect();
    let Some(target) = parts.get(1).copied() else {
        return text.to_owned();
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let query = edit_pairs(query, edit);
    let new_target = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    parts[1] = &new_target;
    *start = parts.join(" ");
    l.join(&lines, l.body)
}

/// Query parameter `index` set to `name=value`.
pub fn set_query_param(text: &str, index: usize, name: &str, value: &str) -> String {
    edit_query(text, |p| {
        if let Some(x) = p.get_mut(index) {
            *x = form_pair(name, value);
        }
    })
}

/// `name=value` appended to the query.
pub fn add_query_param(text: &str, name: &str, value: &str) -> String {
    edit_query(text, |p| p.push(form_pair(name, value)))
}

/// Query parameter `index` dropped (the `?` too when none is left).
pub fn remove_query_param(text: &str, index: usize) -> String {
    edit_query(text, |p| {
        if index < p.len() {
            p.remove(index);
        }
    })
}

/// `text` with its `application/x-www-form-urlencoded` body replaced by `edit` of its
/// parameters.
fn edit_form(text: &str, edit: impl FnOnce(&mut Vec<String>)) -> String {
    let l = lines_of(text);
    let trimmed = l.body.trim_end_matches(['\r', '\n']);
    let tail = &l.body[trimmed.len()..];
    let body = format!("{}{tail}", edit_pairs(trimmed, edit));
    l.join(&l.owned(), &body)
}

/// Form body parameter `index` set to `name=value`.
pub fn set_form_param(text: &str, index: usize, name: &str, value: &str) -> String {
    edit_form(text, |p| {
        if let Some(x) = p.get_mut(index) {
            *x = form_pair(name, value);
        }
    })
}

/// `name=value` appended to the form body.
pub fn add_form_param(text: &str, name: &str, value: &str) -> String {
    edit_form(text, |p| p.push(form_pair(name, value)))
}

/// Form body parameter `index` dropped.
pub fn remove_form_param(text: &str, index: usize) -> String {
    edit_form(text, |p| {
        if index < p.len() {
            p.remove(index);
        }
    })
}

/// Header line `index` (0: the first after the start line) set to `name: value`.
pub fn set_header(text: &str, index: usize, name: &str, value: &str) -> String {
    let l = lines_of(text);
    let mut lines = l.owned();
    if let Some((line, _)) = lines.get_mut(index + 1) {
        *line = format!("{name}: {value}");
    }
    l.join(&lines, l.body)
}

/// A `name: value` header line appended to the head.
pub fn add_header(text: &str, name: &str, value: &str) -> String {
    let l = lines_of(text);
    let mut lines = l.owned();
    let eol = l.eol().to_owned();
    if let Some((_, e)) = lines.last_mut()
        && e.is_empty()
    {
        e.clone_from(&eol);
    }
    lines.push((format!("{name}: {value}"), eol));
    l.join(&lines, l.body)
}

/// Header line `index` (0: the first after the start line) dropped.
pub fn remove_header(text: &str, index: usize) -> String {
    let l = lines_of(text);
    let mut lines = l.owned();
    if index + 1 < lines.len() {
        lines.remove(index + 1);
    }
    l.join(&lines, l.body)
}

/// Start-line part `field` (0, 1 or 2 of `METHOD TARGET PROTOCOL` or `PROTOCOL STATUS
/// REASON`) set to `value`. A request target keeps its query when `value` has none.
pub fn set_start_field(text: &str, field: usize, value: &str) -> String {
    let l = lines_of(text);
    let mut lines = l.owned();
    let Some((start, _)) = lines.first_mut().filter(|_| field < 3) else {
        return text.to_owned();
    };
    let request = !start.starts_with("HTTP/");
    let mut parts: Vec<String> = start.splitn(3, ' ').map(str::to_owned).collect();
    parts.resize(parts.len().max(field + 1), String::new());
    parts[field] = match parts[field].split_once('?') {
        Some((_, query)) if request && field == 1 && !value.contains('?') => {
            format!("{value}?{query}")
        }
        _ => value.to_owned(),
    };
    *start = parts.join(" ").trim_end_matches(' ').to_owned();
    l.join(&lines, l.body)
}

/// Bytes `range` of the body (`split(text).1`) replaced by `with`; out-of-range or
/// mid-character ranges leave `text` as it is.
pub fn replace_body_range(text: &str, range: Range<usize>, with: &str) -> String {
    let at = text.len() - split(text).1.len();
    let (start, end) = (at + range.start, at + range.end);
    if start > end
        || end > text.len()
        || !text.is_char_boundary(start)
        || !text.is_char_boundary(end)
    {
        return text.to_owned();
    }
    format!("{}{with}{}", &text[..start], &text[end..])
}

/// The `index`-th `Set-Cookie` header set to `name=value`, then `; attrs` when given.
pub fn set_set_cookie(text: &str, index: usize, name: &str, value: &str, attrs: &str) -> String {
    let l = lines_of(text);
    let Some(header) = l
        .lines
        .iter()
        .skip(1)
        .enumerate()
        .filter(|(_, (line, _))| is_header(line, "set-cookie"))
        .nth(index)
        .map(|(i, _)| i)
    else {
        return text.to_owned();
    };
    let key = l.lines[header + 1]
        .0
        .split_once(':')
        .map_or("Set-Cookie", |(k, _)| k.trim());
    let mut v = format!("{name}={value}");
    if !attrs.trim().is_empty() {
        v.push_str("; ");
        v.push_str(attrs.trim());
    }
    set_header(text, header, key, &v)
}

/// The request's cookies (of every `Cookie` header, in order) with `edit` applied, in one
/// `Cookie` header at the first one's place (dropped when empty).
fn edit_cookies(text: &str, edit: impl FnOnce(&mut Vec<(String, String)>)) -> String {
    let l = lines_of(text);
    let mut lines = l.owned();
    let all: Vec<usize> = (1..lines.len())
        .filter(|&i| is_header(&lines[i].0, "cookie"))
        .collect();
    let mut cookies: Vec<(String, String)> = all
        .iter()
        .filter_map(|&i| lines[i].0.split_once(':').map(|(_, v)| v))
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(|c| {
            let (k, v) = c.split_once('=').unwrap_or((c, ""));
            (k.to_owned(), v.to_owned())
        })
        .collect();
    edit(&mut cookies);
    for &i in all.iter().skip(1).rev() {
        lines.remove(i);
    }
    let at = all.first().copied();
    let value = cookies
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    match (at, value.is_empty()) {
        (Some(i), true) => {
            lines.remove(i);
        }
        (Some(i), false) => {
            let name = lines[i]
                .0
                .split_once(':')
                .map_or("Cookie", |(k, _)| k)
                .to_owned();
            lines[i].0 = format!("{name}: {value}");
        }
        (None, false) => return add_header(text, "Cookie", &value),
        (None, true) => {}
    }
    l.join(&lines, l.body)
}

/// Cookie `name` set to `value` (added when missing).
pub fn set_cookie(text: &str, name: &str, value: &str) -> String {
    edit_cookies(text, |c| match c.iter_mut().find(|(k, _)| k == name) {
        Some(x) => x.1 = value.to_owned(),
        None => c.push((name.to_owned(), value.to_owned())),
    })
}

/// Cookie `name` renamed to `new` with `value`.
pub fn rename_cookie(text: &str, name: &str, new: &str, value: &str) -> String {
    edit_cookies(text, |c| match c.iter_mut().find(|(k, _)| k == name) {
        Some(x) => *x = (new.to_owned(), value.to_owned()),
        None => c.push((new.to_owned(), value.to_owned())),
    })
}

/// Cookie `name` dropped; the `Cookie` header goes when it empties.
pub fn remove_cookie(text: &str, name: &str) -> String {
    edit_cookies(text, |c| c.retain(|(k, _)| k != name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_url_never_changes_the_origin() {
        let o = "https://a.test";
        for (line, want) in [
            ("OPTIONS * HTTP/1.1", "https://a.test/"),
            ("GET @evil.com HTTP/1.1", "https://a.test/@evil.com"),
            ("GET :8080/x HTTP/1.1", "https://a.test/:8080/x"),
            ("GET .evil.com/ HTTP/1.1", "https://a.test/.evil.com/"),
            ("GET ?q=1 HTTP/1.1", "https://a.test/?q=1"),
            ("GET http://b.test/x HTTP/1.1", "http://b.test/x"),
        ] {
            assert_eq!(target_url(o, line), want, "{line}");
        }
        assert_eq!(
            target_url("https://a.test/", "GET /p HTTP/1.1"),
            "https://a.test/p"
        );
    }

    #[test]
    fn line_ends_mark_head_crlf_and_body_as_typed() {
        let text = "GET / HTTP/1.1\nHost: x\n\na\nb\r\nc";
        let ends: Vec<_> = line_ends(text)
            .into_iter()
            .map(|(at, label)| (&text[..at], label))
            .collect();
        assert_eq!(
            ends,
            [
                ("GET / HTTP/1.1", "␍␊"),
                ("GET / HTTP/1.1\nHost: x", "␍␊"),
                ("GET / HTTP/1.1\nHost: x\n", "␍␊"),
                ("GET / HTTP/1.1\nHost: x\n\na", "␊"),
                ("GET / HTTP/1.1\nHost: x\n\na\nb", "␍␊"),
            ]
        );
    }

    #[test]
    fn parses_and_builds_wire_form() {
        let p = parse("POST /a HTTP/1.1\nHost: x\nX-A:  b c \n\nhello");
        assert_eq!(p.start, "POST /a HTTP/1.1");
        assert_eq!(
            p.headers,
            [("Host".into(), "x".into()), ("X-A".into(), "b c".into())]
        );
        assert_eq!(p.body, "hello");
        assert_eq!(parse("GET / HTTP/1.1\r\nA: 1\r\n\r\nx\n\ny").body, "x\n\ny");
        assert_eq!(
            to_wire_with("POST /a HTTP/1.1\nHost: x\n\nhello", true),
            "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello"
        );
        assert_eq!(
            to_wire_with("POST /a HTTP/1.1\ncontent-length: 99\n\nhello", true),
            "POST /a HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"
        );
        assert_eq!(
            to_wire_with("GET / HTTP/1.1\nHost: x", true),
            "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        );
        assert_eq!(origin("https://a.test:8443/x?y"), "https://a.test:8443");
        assert_eq!(origin("http://a.test"), "http://a.test");
        assert_eq!(
            target_url("http://a.test", "GET /p?q=1 HTTP/1.1"),
            "http://a.test/p?q=1"
        );
        assert_eq!(
            target_url("http://a.test", "GET http://b.test/ HTTP/1.1"),
            "http://b.test/"
        );
    }

    /// The wire text and the text at each range, checking the wire is the unmarked text's.
    fn positions(text: &str, update_length: bool) -> (String, Vec<String>) {
        let (wire, ranges) = wire_positions(text, update_length).unwrap();
        assert_eq!(wire, to_wire_with(&clear_markers(text), update_length));
        let values = ranges.into_iter().map(|r| wire[r].to_owned()).collect();
        (wire, values)
    }

    #[test]
    fn plain_positions_strip_markers() {
        let (text, ranges) = plain_positions(r#"{"q":"§ab§","n":§1§,"e":"§§"}"#).unwrap();
        assert_eq!(text, r#"{"q":"ab","n":1,"e":""}"#);
        assert_eq!(ranges.len(), 3);
        assert_eq!(&text[ranges[0].clone()], "ab");
        assert_eq!(&text[ranges[1].clone()], "1");
        assert!(ranges[2].is_empty());
        assert_eq!(&text[ranges[2].end..], r#""}"#);
        assert_eq!(plain_positions("a§b").unwrap_err(), "Unbalanced § markers");
        assert_eq!(
            plain_positions("plain").unwrap(),
            ("plain".to_owned(), Vec::new())
        );
    }

    #[test]
    fn empty_marker_is_an_insertion_point() {
        let (wire, ranges) = wire_positions("GET /?q=§§ HTTP/1.1\nHost: x\n\n", true).unwrap();
        assert_eq!(wire, "GET /?q= HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(ranges, [Range { start: 8, end: 8 }]);
        let (wire, ranges) = wire_positions("POST / HTTP/1.1\n\n§§", true).unwrap();
        assert_eq!(wire, "POST / HTTP/1.1\r\n\r\n");
        let end = wire.len();
        assert_eq!(ranges, [Range { start: end, end }]);
    }

    #[test]
    fn repeated_values_keep_their_own_position() {
        let (wire, ranges) = wire_positions("GET /1?a=§1§&b=§1§ HTTP/1.1\n\n", true).unwrap();
        assert_eq!(ranges, [9..10, 13..14]);
        assert_eq!(&wire[..14], "GET /1?a=1&b=1");
        assert_eq!(
            wire_positions("a§b", true).unwrap_err(),
            "Unbalanced § markers"
        );
        assert_eq!(
            wire_positions("a§b§c§", true).unwrap_err(),
            "Unbalanced § markers"
        );
    }

    #[test]
    fn positions_follow_line_ends_and_a_rewritten_length() {
        // Content-Length grows from one digit to two before the marked body value.
        let text = "POST / HTTP/1.1\r\nX-A: §h§\nContent-Length: 1\n\nb=§vv§\nline2";
        let (wire, values) = positions(text, true);
        assert!(wire.contains("\r\nContent-Length: 10\r\n\r\n"), "{wire}");
        assert_eq!(values, ["h", "vv"]);
        // The header is appended after the marked last head line.
        let (_, values) = positions("POST / HTTP/1.1\nX-A: §a§\n\n§x§", true);
        assert_eq!(values, ["a", "x"]);
        // A value spanning head lines goes out with CRLF.
        let (_, values) = positions("GET / HTTP/1.1\nA: §1\nB: 2§\n\n", false);
        assert_eq!(values, ["1\r\nB: 2"]);
        // A rewritten Content-Length cannot hold a marker; one typed as is can.
        let marked_length = "POST / HTTP/1.1\nContent-Length: §5§\n\nhello";
        assert!(
            wire_positions(marked_length, true)
                .unwrap_err()
                .starts_with("Marker 1 is inside Content-Length")
        );
        assert_eq!(positions(marked_length, false).1, ["5"]);
    }

    #[test]
    fn auto_marks_json_values() {
        let text = "POST / HTTP/1.1\nContent-Type: application/json\n\n\
                    {\"a\": \"x\", \"n\": -1.5e3, \"l\": [1, \"y\\\"z\"], \"b\": true, \"e\": \"\"}";
        assert!(
            auto_markers(text).ends_with(
                "\n\n{\"a\": \"§x§\", \"n\": §-1.5e3§, \"l\": [§1§, \"§y\\\"z§\"], \"b\": true, \"e\": \"\"}"
            ),
            "{}",
            auto_markers(text)
        );
        assert!(auto_markers("POST / HTTP/1.1\n\n[2]").ends_with("\n\n[§2§]"));
        let plain = "POST / HTTP/1.1\nContent-Type: text/plain\n\n{\"a\": 1}";
        assert!(auto_markers(plain).ends_with("\n\n{\"a\": 1}"));
    }

    #[test]
    fn length_can_stay_as_typed() {
        assert_eq!(
            to_wire_with("POST / HTTP/1.1\ncontent-length: 99\n\nhello", false),
            "POST / HTTP/1.1\r\ncontent-length: 99\r\n\r\nhello"
        );
        assert!(to_wire_with("POST / HTTP/1.1\n\nabc", false) == "POST / HTTP/1.1\r\n\r\nabc");
    }

    #[test]
    fn transfer_encoding_skips_content_length_updates() {
        let chunked =
            "POST / HTTP/1.1\nHost: a.test\nTransfer-Encoding: chunked\n\n5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(
            to_wire_with(chunked, true),
            "POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        );
        // Existing Content-Length alongside case-variant Transfer-Encoding is also left verbatim.
        let both = "POST / HTTP/1.1\ntransfer-encoding: chunked\nContent-Length: 99\n\n0\r\n\r\n";
        assert_eq!(
            to_wire_with(both, true),
            "POST / HTTP/1.1\r\ntransfer-encoding: chunked\r\nContent-Length: 99\r\n\r\n0\r\n\r\n"
        );
    }

    #[test]
    fn snippets() {
        let text = "POST /p?q=1 HTTP/1.1\nHost: a.test\nX-A: it's\nContent-Length: 3\n\na\r\nb";
        assert_eq!(
            snippet(text, "https://a.test/p?q=1", Snippet::Curl, true),
            "curl -i -s -k -X 'POST' -H $'X-A: it\\'s' --data-binary $'a\\r\\nb' \
             'https://a.test/p?q=1'"
        );
        let python = snippet(text, "https://a.test/p?q=1", Snippet::Python, true);
        assert!(
            python.contains("headers = {\n    \"X-A\": \"it's\",\n}\n"),
            "{python}"
        );
        assert!(python.contains("data = \"a\\r\\nb\"\n"), "{python}");
        assert!(
            python.contains(
                "requests.request(\"POST\", \"https://a.test/p?q=1\", headers=headers, data=data"
            ),
            "{python}"
        );
        assert!(
            !python.contains("Host"),
            "Host and Content-Length are left out"
        );
        assert_eq!(
            snippet(
                "GET / HTTP/1.1\nHost: a.test",
                "http://a.test/",
                Snippet::Raw,
                true
            ),
            "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"
        );
        assert_eq!(
            snippet("GET / HTTP/1.1", "http://a.test/", Snippet::Curl, true),
            "curl -i -s -k -X 'GET' 'http://a.test/'"
        );
        assert_eq!(
            snippet(
                "GET / HTTP/1.1\nHost: vhost.test",
                "http://10.0.0.1/",
                Snippet::Curl,
                true
            ),
            "curl -i -s -k -X 'GET' -H 'Host: vhost.test' 'http://10.0.0.1/'",
            "a virtual host differing from the URL is kept"
        );
    }

    #[test]
    fn snippet_host_kept_unless_it_repeats_the_url_authority() {
        let url = "https://target.com/";
        let req = |hosts: &[&str]| {
            let mut t = "GET / HTTP/1.1\n".to_owned();
            for h in hosts {
                t.push_str(&format!("Host: {h}\n"));
            }
            t
        };
        let curl = |hosts: &[&str]| snippet(&req(hosts), url, Snippet::Curl, true);
        let py = |hosts: &[&str]| snippet(&req(hosts), url, Snippet::Python, true);

        let vhost = ["internal.admin.local"];
        let out = curl(&vhost);
        assert!(out.contains("-H 'Host: internal.admin.local'"), "{out}");
        let out = py(&vhost);
        assert!(out.contains(r#""Host": "internal.admin.local""#), "{out}");

        let same = ["target.com"];
        let out = curl(&same);
        assert!(!out.contains("Host"), "{out}");
        let out = py(&same);
        assert!(!out.contains("Host"), "{out}");

        let twice = ["target.com", "target.com"];
        let out = curl(&twice);
        assert_eq!(out.matches("-H 'Host: target.com'").count(), 2, "{out}");
        let out = py(&twice);
        assert!(
            out.starts_with(
                "import requests\n\n# kage: requests sends one Host header; the request also had: \"target.com\"\n"
            ),
            "{out}"
        );
        assert_eq!(out.matches(r#""Host": "target.com""#).count(), 1, "{out}");
    }

    #[test]
    fn mixed_blank_lines_split_head_and_body() {
        for text in [
            "GET / HTTP/1.1\nHost: a\n\r\nbody",
            "GET / HTTP/1.1\r\nHost: a\r\n\nbody",
        ] {
            let p = parse(text);
            assert_eq!(
                p.headers,
                vec![("Host".to_owned(), "a".to_owned())],
                "{text:?}"
            );
            assert_eq!(p.body, "body", "{text:?}");
        }
    }

    #[test]
    fn snippet_options() {
        let text = "POST / HTTP/1.1\nContent-Length: 99\n\nabc";
        assert!(
            snippet(text, "http://a.test/", Snippet::Raw, false).contains("Content-Length: 99\r\n")
        );
        assert!(
            snippet(text, "http://a.test/", Snippet::Raw, true).contains("Content-Length: 3\r\n")
        );
        let curl = snippet(
            "GET / HTTP/1.1\nX-Empty:",
            "http://a.test/",
            Snippet::Curl,
            true,
        );
        assert!(curl.contains(" -H 'X-Empty;' "), "{curl}");
        let python = snippet(
            "GET / HTTP/1.1\nCookie: a=1\nX-Name: Nguyễn\nX-Latin: café\ncookie: b=2",
            "http://a.test/",
            Snippet::Python,
            true,
        );
        assert!(
            python.contains("    \"Cookie\": \"a=1; b=2\",\n"),
            "{python}"
        );
        assert_eq!(python.matches("ookie\"").count(), 1, "{python}");
        assert!(
            python.contains("    \"X-Name\": \"Nguyễn\".encode(),\n"),
            "{python}"
        );
        assert!(python.contains("    \"X-Latin\": \"café\",\n"), "{python}");
        let utf8_body = snippet(
            "POST / HTTP/1.1\nHost: a.test\n\n{\"name\":\"Nguyễn\",\"city\":\"café\"}",
            "http://a.test/",
            Snippet::Python,
            true,
        );
        assert!(
            utf8_body.contains(
                "data = \"{\\\"name\\\":\\\"Nguyễn\\\",\\\"city\\\":\\\"café\\\"}\".encode(\"utf-8\")\n"
            ),
            "{utf8_body}"
        );
        let latin1_body = snippet(
            "POST / HTTP/1.1\nHost: a.test\n\ncafé",
            "http://a.test/",
            Snippet::Python,
            true,
        );
        assert!(
            latin1_body.contains("data = \"café\".encode(\"utf-8\")\n"),
            "{latin1_body}"
        );
    }

    #[test]
    fn auto_marks_query_form_and_cookies() {
        let text = "GET /x?a=1&b=2&c= HTTP/1.1\nCookie: c=3; d=4\n\n";
        assert_eq!(
            auto_markers(text),
            "GET /x?a=§1§&b=§2§&c= HTTP/1.1\nCookie: c=§3§; d=§4§\n\n"
        );
        let form = "POST / HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\nu=me&p=pw";
        assert!(auto_markers(form).ends_with("\n\nu=§me§&p=§pw§"));
        assert_eq!(auto_markers("GET /§x§ HTTP/1.1"), "GET /§x§ HTTP/1.1");
        assert_eq!(add_marker("abcd", 1..3), "a§bc§d");
        assert_eq!(add_marker("abcd", 2..2), "ab§§cd");
        assert_eq!(clear_markers("a§bc§d"), "abcd");
    }

    #[test]
    fn placeholders() {
        assert_eq!(insert_placeholder("a=1", 2..3), "a=%s");
        assert_eq!(insert_placeholder("ab", 1..1), "a%sb");
        assert_eq!(
            markers_to_placeholders("q=§x§&r=§yy§"),
            Ok("q=%s&r=%s".to_owned())
        );
        assert!(markers_to_placeholders("§x").is_err());
    }
}

#[cfg(test)]
mod edit_tests {
    use super::*;

    const CRLF: &str = "POST /a?x=1&y=2 HTTP/1.1\r\nHost: h\r\nCookie: a=1; b=2\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\np=1&q=2";
    const LF: &str = "GET /p HTTP/1.1\nHost: h\nX-A: 1\nX-A: 2\n\n";

    #[test]
    fn query_edits_target_one_parameter_and_keep_crlf() {
        let t = set_query_param(CRLF, 1, "y", "a b&c");
        assert!(
            t.starts_with("POST /a?x=1&y=a%20b%26c HTTP/1.1\r\nHost: h\r\n"),
            "{t}"
        );
        assert!(t.ends_with("\r\n\r\np=1&q=2"), "body kept: {t:?}");
        assert!(remove_query_param(CRLF, 0).starts_with("POST /a?y=2 HTTP/1.1\r\n"));
        let only = remove_query_param(&remove_query_param(CRLF, 0), 0);
        assert!(only.starts_with("POST /a HTTP/1.1\r\n"), "{only}");
        assert!(add_query_param(LF, "n", "v").starts_with("GET /p?n=v HTTP/1.1\n"));
    }

    #[test]
    fn header_edits_target_an_index_among_duplicates() {
        assert_eq!(
            set_header(LF, 2, "X-A", "9"),
            "GET /p HTTP/1.1\nHost: h\nX-A: 1\nX-A: 9\n\n"
        );
        assert_eq!(remove_header(LF, 1), "GET /p HTTP/1.1\nHost: h\nX-A: 2\n\n");
        assert_eq!(
            add_header(LF, "X-B", "3"),
            "GET /p HTTP/1.1\nHost: h\nX-A: 1\nX-A: 2\nX-B: 3\n\n"
        );
        let crlf = add_header(CRLF, "X-B", "3");
        assert!(
            crlf.contains("form-urlencoded\r\nX-B: 3\r\n\r\np=1&q=2"),
            "{crlf:?}"
        );
        // A head without its blank line gains no body.
        assert_eq!(
            add_header("GET / HTTP/1.1", "X", "1"),
            "GET / HTTP/1.1\nX: 1\n"
        );
    }

    #[test]
    fn start_line_fields_keep_the_query_and_line_ends() {
        assert!(set_start_field(CRLF, 0, "PUT").starts_with("PUT /a?x=1&y=2 HTTP/1.1\r\nHost"));
        assert!(set_start_field(CRLF, 1, "/b").starts_with("POST /b?x=1&y=2 HTTP/1.1\r\n"));
        assert!(set_start_field(CRLF, 1, "/b?z=3").starts_with("POST /b?z=3 HTTP/1.1\r\n"));
        assert!(set_start_field(LF, 2, "HTTP/2").starts_with("GET /p HTTP/2\nHost"));
        let resp = "HTTP/1.1 200 OK\nX: 1\n\nbody";
        assert_eq!(
            set_start_field(resp, 1, "404"),
            "HTTP/1.1 404 OK\nX: 1\n\nbody"
        );
        assert_eq!(
            set_start_field(resp, 2, "Not Found"),
            "HTTP/1.1 200 Not Found\nX: 1\n\nbody"
        );
        assert_eq!(set_start_field(resp, 3, "x"), resp, "only three fields");
    }

    #[test]
    fn body_ranges_and_set_cookie_edits() {
        let t = "POST / HTTP/1.1\r\nX: 1\r\n\r\n{\"a\":1}";
        assert_eq!(
            replace_body_range(t, 5..6, "22"),
            "POST / HTTP/1.1\r\nX: 1\r\n\r\n{\"a\":22}"
        );
        assert_eq!(replace_body_range(t, 5..60, "x"), t, "out of range");
        let resp = "HTTP/1.1 200 OK\nSet-Cookie: a=1; Path=/\nX: y\nset-cookie: b=2\n\n";
        assert_eq!(
            set_set_cookie(resp, 1, "b", "9", "HttpOnly"),
            "HTTP/1.1 200 OK\nSet-Cookie: a=1; Path=/\nX: y\nset-cookie: b=9; HttpOnly\n\n"
        );
        assert_eq!(
            set_set_cookie(resp, 0, "z", "0", ""),
            "HTTP/1.1 200 OK\nSet-Cookie: z=0\nX: y\nset-cookie: b=2\n\n"
        );
        assert_eq!(set_set_cookie(resp, 2, "q", "1", ""), resp);
    }

    #[test]
    fn form_and_cookie_edits() {
        assert!(set_form_param(CRLF, 0, "p", "z z").ends_with("\r\n\r\np=z%20z&q=2"));
        assert!(remove_form_param(CRLF, 1).ends_with("\r\n\r\np=1"));
        assert!(add_form_param(CRLF, "r", "3").ends_with("p=1&q=2&r=3"));
        assert!(set_cookie(CRLF, "b", "9").contains("Cookie: a=1; b=9\r\n"));
        assert!(set_cookie(CRLF, "c", "3").contains("Cookie: a=1; b=2; c=3\r\n"));
        assert!(rename_cookie(CRLF, "a", "z", "0").contains("Cookie: z=0; b=2\r\n"));
        assert_eq!(
            set_cookie(
                "GET / HTTP/1.1\nCookie: a=1\nX: y\nCookie: b=2\n\n",
                "b",
                "9"
            ),
            "GET / HTTP/1.1\nCookie: a=1; b=9\nX: y\n\n"
        );
        let none = remove_cookie(&remove_cookie(CRLF, "a"), "b");
        assert!(
            !none.contains("Cookie"),
            "an empty Cookie header goes: {none:?}"
        );
        assert_eq!(
            set_cookie(LF, "s", "1"),
            "GET /p HTTP/1.1\nHost: h\nX-A: 1\nX-A: 2\nCookie: s=1\n\n"
        );
    }
}

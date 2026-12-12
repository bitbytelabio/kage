//! Editable HTTP message text: parsing, wire form, and Intruder `§` markers.

use std::{collections::HashMap, ops::Range};

const MARK: char = '§';

/// An edited message split into its parts.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Parsed {
    pub start: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// The head and the body of `text`, split at the first blank line (`\n\n` or `\r\n\r\n`).
fn split(text: &str) -> (&str, &str) {
    let lf = text.find("\n\n").map(|i| (i, 2));
    let crlf = text.find("\r\n\r\n").map(|i| (i, 4));
    match (lf, crlf) {
        (Some(a), Some(b)) => {
            let (i, n) = if a.0 < b.0 { a } else { b };
            (&text[..i], &text[i + n..])
        }
        (Some((i, n)), None) | (None, Some((i, n))) => (&text[..i], &text[i + n..]),
        (None, None) => (text, ""),
    }
}

fn head_lines(head: &str) -> impl Iterator<Item = &str> {
    head.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l))
}

pub(super) fn parse(text: &str) -> Parsed {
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

/// `text` as an HTTP/1 message with CRLF line ends. With `update_length`, `Content-Length`
/// matches the body (bytes, not counting `§` when `marked`); without, the headers stay as
/// typed.
fn wire(text: &str, marked: bool, update_length: bool) -> String {
    let (head, body) = split(text);
    let mut lines: Vec<String> = head_lines(head)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    if update_length {
        let mut len = body.len();
        if marked {
            len -= body.matches(MARK).count() * MARK.len_utf8();
        }
        let at = lines.iter().position(|l| is_header(l, "content-length"));
        match at {
            Some(i) => lines[i] = format!("Content-Length: {len}"),
            None if !body.is_empty() => lines.push(format!("Content-Length: {len}")),
            None => (),
        }
    }
    let mut out = lines.join("\r\n");
    out.push_str("\r\n\r\n");
    out.push_str(body);
    out
}

/// Where each line of `text` ends and how it goes on the wire: `␍␊` for the head and the
/// blank line after it (sent as CRLF), the body's own `␊` or `␍␊`. Offsets are of the line
/// end (its `\r` when CRLF).
pub(super) fn line_ends(text: &str) -> Vec<(usize, &'static str)> {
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
pub(super) fn to_wire_with(text: &str, update_length: bool) -> String {
    wire(text, false, update_length)
}

/// What "Copy as" writes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Snippet {
    Curl,
    Python,
    Raw,
}

impl Snippet {
    pub(super) fn label(self) -> &'static str {
        match self {
            Snippet::Curl => "cURL",
            Snippet::Python => "Python requests",
            Snippet::Raw => "raw HTTP",
        }
    }

    /// The `export.snippet` format.
    pub(super) fn format(self) -> &'static str {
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
pub(super) fn snippet(text: &str, url: &str, kind: Snippet) -> String {
    if kind == Snippet::Raw {
        return to_wire_with(text, true);
    }
    let parsed = parse(text);
    let method = parsed.start.split_whitespace().next().unwrap_or("GET");
    // A Host that names the URL's authority is implied; another one (a virtual host on an IP
    // target) is kept.
    let authority = origin(url).split_once("://").map_or("", |(_, a)| a);
    let headers = parsed.headers.iter().filter(|(k, v)| {
        !k.eq_ignore_ascii_case("content-length")
            && !(k.eq_ignore_ascii_case("host") && v.eq_ignore_ascii_case(authority))
    });
    let json = |s: &str| serde_json::to_string(s).unwrap_or_default();
    match kind {
        Snippet::Curl => {
            let mut out = format!("curl -i -s -k -X {}", shell_quote(method));
            for (k, v) in headers {
                out.push_str(&format!(" -H {}", shell_quote(&format!("{k}: {v}"))));
            }
            if !parsed.body.is_empty() {
                out.push_str(&format!(" --data-binary {}", shell_quote(&parsed.body)));
            }
            out.push(' ');
            out.push_str(&shell_quote(url));
            out
        }
        _ => {
            let mut out = String::from("import requests\n\nheaders = {\n");
            for (k, v) in headers {
                out.push_str(&format!("    {}: {},\n", json(k), json(v)));
            }
            out.push_str("}\n");
            let data = if parsed.body.is_empty() {
                String::new()
            } else {
                out.push_str(&format!("data = {}\n", json(&parsed.body)));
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
pub(super) fn origin(url: &str) -> &str {
    let Some(scheme) = url.find("://") else {
        return url;
    };
    let rest = &url[scheme + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    &url[..scheme + 3 + end]
}

/// The URL a request line targets: an absolute target as is, else `origin` + the path.
pub(super) fn target_url(origin: &str, start_line: &str) -> String {
    let target = start_line.split_whitespace().nth(1).unwrap_or("/");
    if target.starts_with("http://") || target.starts_with("https://") {
        target.to_owned()
    } else {
        format!("{}{target}", origin.trim_end_matches('/'))
    }
}

/// The text without `§` pairs, and the marked texts in order.
///
/// Each marked text must be the next occurrence of that text in the request (the daemon
/// replaces occurrences in that order), else the error names the marker to fix.
pub(super) fn markers(text: &str) -> Result<(String, Vec<String>), String> {
    let mut clean = String::with_capacity(text.len());
    let mut spans: Vec<(usize, String)> = Vec::new();
    let mut open: Option<usize> = None;
    for ch in text.chars() {
        if ch != MARK {
            clean.push(ch);
            continue;
        }
        match open.take() {
            None => open = Some(clean.len()),
            Some(start) if start == clean.len() => return Err("Empty § marker".into()),
            Some(start) => spans.push((start, clean[start..].to_owned())),
        }
    }
    if open.is_some() {
        return Err("Unbalanced § markers".into());
    }
    let mut next: HashMap<&str, usize> = HashMap::new();
    for (n, (offset, marked)) in spans.iter().enumerate() {
        let from = next.get(marked.as_str()).copied().unwrap_or(0);
        let found = clean[from..].find(marked.as_str()).map(|i| i + from);
        if found != Some(*offset) {
            return Err(format!(
                "Marker {} ({marked:?}) also appears earlier in the request; mark that occurrence or widen the selection",
                n + 1
            ));
        }
        next.insert(marked, offset + marked.len());
    }
    Ok((clean, spans.into_iter().map(|(_, m)| m).collect()))
}

/// The wire form of a `§`-marked request: clean text and marker texts (see [`markers`]).
pub(super) fn intruder_request(
    text: &str,
    update_length: bool,
) -> Result<(String, Vec<String>), String> {
    markers(&wire(text, true, update_length))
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

/// Marks the values of query parameters, url-encoded form fields and cookies; text that
/// already holds markers is returned as is.
pub(super) fn auto_markers(text: &str) -> String {
    if text.contains(MARK) {
        return text.to_owned();
    }
    let (head, body) = split(text);
    let mut form = false;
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
            form |= is_header(line, "content-type")
                && line
                    .to_ascii_lowercase()
                    .contains("application/x-www-form-urlencoded");
            lines.push(line.to_owned());
        }
    }
    let body = if form {
        mark_pairs(body, '&')
    } else {
        body.to_owned()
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
pub(super) fn add_marker(text: &str, range: Range<usize>) -> String {
    let (start, end) = clamp(text, range);
    format!(
        "{}{MARK}{}{MARK}{}",
        &text[..start],
        &text[start..end],
        &text[end..]
    )
}

pub(super) fn clear_markers(text: &str) -> String {
    text.replace(MARK, "")
}

/// Replaces `range` (byte offsets) with `%s`, the Turbo Intruder payload slot; an empty range
/// inserts one at the cursor.
pub(super) fn insert_placeholder(text: &str, range: Range<usize>) -> String {
    let (start, end) = clamp(text, range);
    format!("{}%s{}", &text[..start], &text[end..])
}

/// Each `§…§` pair becomes `%s`.
pub(super) fn markers_to_placeholders(text: &str) -> Result<String, String> {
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

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn markers_follow_daemon_order() {
        let (clean, marks) = markers("GET /?a=§1§&b=§1§ HTTP/1.1").unwrap();
        assert_eq!(clean, "GET /?a=1&b=1 HTTP/1.1");
        assert_eq!(marks, ["1", "1"]);
        let err = markers("GET /1?a=§1§ HTTP/1.1").unwrap_err();
        assert!(err.contains("also appears earlier"), "{err}");
        assert_eq!(markers("a§b").unwrap_err(), "Unbalanced § markers");
        assert_eq!(markers("a§§b").unwrap_err(), "Empty § marker");
        let (wire, marks) = intruder_request("POST / HTTP/1.1\n\nx=§ab§", true).unwrap();
        assert_eq!(wire, "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nx=ab");
        assert_eq!(marks, ["ab"]);
        let (wire, _) = intruder_request("POST / HTTP/1.1\n\nx=§ab§", false).unwrap();
        assert_eq!(wire, "POST / HTTP/1.1\r\n\r\nx=ab");
    }

    #[test]
    fn length_can_stay_as_typed() {
        assert_eq!(
            to_wire_with("POST / HTTP/1.1\ncontent-length: 99\n\nhello", false),
            "POST / HTTP/1.1\r\ncontent-length: 99\r\n\r\nhello"
        );
        assert_eq!(
            to_wire_with("POST / HTTP/1.1\n\nabc", false),
            "POST / HTTP/1.1\r\n\r\nabc"
        );
    }

    #[test]
    fn snippets() {
        let text = "POST /p?q=1 HTTP/1.1\nHost: a.test\nX-A: it's\nContent-Length: 3\n\na\r\nb";
        assert_eq!(
            snippet(text, "https://a.test/p?q=1", Snippet::Curl),
            "curl -i -s -k -X 'POST' -H $'X-A: it\\'s' --data-binary $'a\\r\\nb' \
             'https://a.test/p?q=1'"
        );
        let python = snippet(text, "https://a.test/p?q=1", Snippet::Python);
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
                Snippet::Raw
            ),
            "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"
        );
        assert_eq!(
            snippet("GET / HTTP/1.1", "http://a.test/", Snippet::Curl),
            "curl -i -s -k -X 'GET' 'http://a.test/'"
        );
        assert_eq!(
            snippet(
                "GET / HTTP/1.1\nHost: vhost.test",
                "http://10.0.0.1/",
                Snippet::Curl
            ),
            "curl -i -s -k -X 'GET' -H 'Host: vhost.test' 'http://10.0.0.1/'",
            "a virtual host differing from the URL is kept"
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

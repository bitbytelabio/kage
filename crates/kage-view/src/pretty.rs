//! Pretty-printing of message bodies by content type: JSON (with GraphQL requests), GraphQL,
//! XML and HTML, JavaScript and CSS; the readable text of an HTML page; and what a
//! `Content-Type` says about saving or decoding a body.

use kage_http::msg;
use serde_json::Value;

/// Bodies longer than this show raw.
pub const PRETTY_MAX: usize = 2 * 1024 * 1024;

/// The `Content-Type` value of `headers`, `""` without one.
pub fn content_type_of(headers: &[(String, String)]) -> &str {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map_or("", |(_, v)| v.as_str())
}

/// `body` pretty-printed for `content_type` (or what it looks like), `None` to show it raw.
pub fn pretty_body(content_type: &str, body: &str) -> Option<String> {
    if body.len() > PRETTY_MAX {
        return None;
    }
    let ct = content_type.to_ascii_lowercase();
    let trimmed = body.trim_start();
    if ct.contains("json") || trimmed.starts_with(['{', '[']) {
        if let Ok(value) = serde_json::from_str::<Value>(body) {
            return Some(pretty_json(&value));
        }
        if ct.contains("json") {
            return None;
        }
    }
    if ct.contains("graphql") {
        return Some(format_graphql(body));
    }
    if ct.contains("xml") || ct.contains("html") || ct.contains("svg") || trimmed.starts_with('<') {
        return Some(format_markup(body));
    }
    if ct.contains("javascript") || ct.contains("ecmascript") {
        return format_braces(body, /* js= */ true);
    }
    if ct.contains("css") {
        return format_braces(body, /* js= */ false);
    }
    None
}

/// The head of `text` (an editable message) and its body pretty-printed.
pub fn pretty_message(text: &str) -> String {
    let parsed = msg::parse(text);
    let head = &text[..text.len() - parsed.body.len()];
    match pretty_body(content_type_of(&parsed.headers), &parsed.body) {
        Some(body) => format!("{head}{body}"),
        None => text.to_owned(),
    }
}

/// Whether a body of `content_type` is protobuf (gRPC or bare).
pub fn is_protobuf(content_type: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    let ct = ct.split(';').next().unwrap_or_default().trim();
    ct.starts_with("application/grpc")
        || matches!(
            ct,
            "application/x-protobuf" | "application/protobuf" | "application/vnd.google.protobuf"
        )
}

/// The file extension "Save body…" suggests for `content_type`.
pub fn body_extension(content_type: &str) -> &'static str {
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("json") {
        "json"
    } else if ct.contains("html") {
        "html"
    } else if ct.contains("xml") || ct.contains("svg") {
        "xml"
    } else if ct.contains("javascript") || ct.contains("ecmascript") {
        "js"
    } else if ct.contains("css") {
        "css"
    } else if ct.starts_with("text/") {
        "txt"
    } else {
        "bin"
    }
}

fn json_text(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default()
}

/// A GraphQL request (`{"query": …}`, or a batch of them) as formatted queries with their
/// variables; any other JSON indented.
fn pretty_json(value: &Value) -> String {
    let is_request = |v: &Value| {
        let Some(map) = v.as_object() else {
            return false;
        };
        let keys_ok = map.keys().all(|k| {
            matches!(
                k.as_str(),
                "query" | "variables" | "operationName" | "extensions"
            )
        });
        let query = map.get("query").and_then(Value::as_str).unwrap_or_default();
        let start = query.trim_start();
        keys_ok
            && (start.starts_with('{')
                || ["query", "mutation", "subscription", "fragment"]
                    .iter()
                    .any(|k| start.starts_with(k)))
    };
    match value {
        Value::Object(_) if is_request(value) => graphql_request(value),
        Value::Array(items) if !items.is_empty() && items.iter().all(is_request) => items
            .iter()
            .map(graphql_request)
            .collect::<Vec<_>>()
            .join("\n\n"),
        _ => json_text(value),
    }
}

fn graphql_request(value: &Value) -> String {
    let mut out = format_graphql(value["query"].as_str().unwrap_or_default());
    if let Some(vars) = value.get("variables").filter(|v| !v.is_null()) {
        out.push_str("\n\n# variables\n");
        out.push_str(&json_text(vars));
    }
    if let Some(name) = value.get("operationName").and_then(Value::as_str) {
        out.push_str(&format!("\n# operationName: {name}"));
    }
    // Persisted-query hashes and the like.
    if let Some(ext) = value.get("extensions").filter(|v| !v.is_null()) {
        out.push_str("\n\n# extensions\n");
        out.push_str(&json_text(ext));
    }
    out
}

#[derive(Clone, Copy, PartialEq)]
enum Tok<'a> {
    Name(&'a str),
    /// Strings and numbers.
    Value(&'a str),
    Punct(&'a str),
    Comment(&'a str),
}

fn graphql_tokens(src: &str) -> Vec<Tok<'_>> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        let start = i;
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                out.push(Tok::Comment(src[start..i].trim_end()));
            }
            b'"' if bytes[i..].starts_with(b"\"\"\"") => {
                i += 3;
                while i < bytes.len() && !bytes[i..].starts_with(b"\"\"\"") {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i = (i + 3).min(bytes.len());
                out.push(Tok::Value(&src[start..i]));
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' && bytes[i] != b'\n' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i = (i + 1).min(bytes.len());
                out.push(Tok::Value(&src[start..i]));
            }
            b'.' if bytes[i..].starts_with(b"...") => {
                i += 3;
                out.push(Tok::Punct("..."));
            }
            b'-' | b'0'..=b'9' => {
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'.' | b'+' | b'-'))
                {
                    i += 1;
                }
                out.push(Tok::Value(&src[start..i]));
            }
            c if c == b'_' || c.is_ascii_alphabetic() => {
                while i < bytes.len() && (bytes[i] == b'_' || bytes[i].is_ascii_alphanumeric()) {
                    i += 1;
                }
                out.push(Tok::Name(&src[start..i]));
            }
            _ => {
                let len = src[i..].chars().next().map_or(1, char::len_utf8);
                i += len;
                out.push(Tok::Punct(&src[start..i]));
            }
        }
    }
    out
}

/// Whether a space goes between `prev` and `tok` on one line.
fn graphql_space(prev: Tok<'_>, tok: Tok<'_>, in_args: bool) -> bool {
    match tok {
        Tok::Punct(")" | "]" | ":" | "," | "!" | "(") => return false,
        Tok::Punct("}") if in_args => return false,
        Tok::Punct("{" | "=") => return true,
        _ => (),
    }
    match prev {
        Tok::Punct("(" | "[" | "$" | "@") => false,
        Tok::Punct("{") => !in_args,
        Tok::Punct("...") => matches!(tok, Tok::Name("on") | Tok::Punct("{")),
        _ => true,
    }
}

/// A GraphQL document with one field per line, nested selections indented and arguments
/// kept on their field's line.
pub fn format_graphql(src: &str) -> String {
    let mut out = String::with_capacity(src.len() * 2);
    let mut indent = 0usize;
    let mut parens = 0usize;
    let mut at_start = true;
    let mut prev: Option<Tok> = None;
    let newline = |out: &mut String, at_start: &mut bool| {
        if !*at_start {
            out.truncate(out.trim_end_matches(' ').len());
            out.push('\n');
            *at_start = true;
        }
    };
    let write = |out: &mut String, at_start: &mut bool, indent: usize, space: bool, s: &str| {
        if *at_start {
            out.push_str(&"  ".repeat(indent));
            *at_start = false;
        } else if space {
            out.push(' ');
        }
        out.push_str(s);
    };
    for tok in graphql_tokens(src) {
        let in_args = parens > 0;
        let space = prev.is_some_and(|p| graphql_space(p, tok, in_args));
        match tok {
            Tok::Comment(c) => {
                newline(&mut out, &mut at_start);
                write(&mut out, &mut at_start, indent, false, c);
                newline(&mut out, &mut at_start);
                continue;
            }
            Tok::Punct("(") => parens += 1,
            Tok::Punct(")") => parens = parens.saturating_sub(1),
            Tok::Punct("{") if !in_args => {
                write(&mut out, &mut at_start, indent, true, "{");
                indent += 1;
                newline(&mut out, &mut at_start);
                prev = Some(tok);
                continue;
            }
            Tok::Punct("}") if !in_args => {
                newline(&mut out, &mut at_start);
                indent = indent.saturating_sub(1);
                write(&mut out, &mut at_start, indent, false, "}");
                newline(&mut out, &mut at_start);
                if indent == 0 {
                    out.push('\n');
                }
                prev = Some(tok);
                continue;
            }
            Tok::Punct(",") if !in_args => {
                newline(&mut out, &mut at_start);
                continue;
            }
            Tok::Name(_) | Tok::Punct("...") if !in_args && indent > 0 => {
                let field_ended = match prev {
                    Some(Tok::Name(p)) => p != "on",
                    Some(Tok::Punct(")") | Tok::Value(_)) => true,
                    _ => false,
                };
                if field_ended {
                    newline(&mut out, &mut at_start);
                }
            }
            _ => (),
        }
        write(&mut out, &mut at_start, indent, space, tok_text(tok));
        prev = Some(tok);
    }
    out.trim_end().to_owned()
}

fn tok_text(tok: Tok<'_>) -> &str {
    match tok {
        Tok::Name(s) | Tok::Value(s) | Tok::Punct(s) | Tok::Comment(s) => s,
    }
}

const VOID: [&str; 14] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track",
    "wbr", "!doctype",
];

/// Elements whose content is kept as is.
const RAW: [&str; 4] = ["script", "style", "pre", "textarea"];

/// The end of the tag starting at `i` (past its `>`), skipping quoted attribute values.
fn tag_end(s: &str, i: usize) -> usize {
    let bytes = s.as_bytes();
    let mut j = i + 1;
    let mut quote = None;
    while j < bytes.len() {
        match (quote, bytes[j]) {
            (Some(q), c) if c == q => quote = None,
            (None, b'"' | b'\'') => quote = Some(bytes[j]),
            (None, b'>') => return j + 1,
            _ => (),
        }
        j += 1;
    }
    bytes.len()
}

/// Past the first `end` at or after `i` (the end of `s` without one).
fn skip_past(s: &str, i: usize, end: &str) -> usize {
    s[i..].find(end).map_or(s.len(), |at| i + at + end.len())
}

/// XML or HTML with one tag or text node per line, indented by element depth.
pub fn format_markup(src: &str) -> String {
    let mut out = String::with_capacity(src.len() * 2);
    let mut depth = 0usize;
    let line = |out: &mut String, depth: usize, s: &str| {
        out.push_str(&"  ".repeat(depth));
        out.push_str(s);
        out.push('\n');
    };
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &src[i..];
        let next = bytes.get(i + 1).copied().unwrap_or(0);
        if rest.starts_with("<!--") {
            let end = skip_past(src, i, "-->");
            line(&mut out, depth, &src[i..end]);
            i = end;
        } else if rest.starts_with("<![CDATA[") {
            let end = skip_past(src, i, "]]>");
            line(&mut out, depth, &src[i..end]);
            i = end;
        } else if rest.starts_with("<?") {
            let end = skip_past(src, i, "?>");
            line(&mut out, depth, &src[i..end]);
            i = end;
        } else if rest.starts_with("<!") {
            let end = tag_end(src, i);
            line(&mut out, depth, &src[i..end]);
            i = end;
        } else if rest.starts_with("</") {
            let end = tag_end(src, i);
            depth = depth.saturating_sub(1);
            line(&mut out, depth, src[i..end].trim());
            i = end;
        } else if bytes[i] == b'<' && next.is_ascii_alphabetic() {
            let end = tag_end(src, i);
            let tag = &src[i..end];
            let name: String = tag[1..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '_'))
                .collect::<String>()
                .to_ascii_lowercase();
            if RAW.contains(&name.as_str()) && !tag.ends_with("/>") {
                // `<script>…</script>` stays one verbatim run.
                let close = format!("</{name}");
                let lower = src[end..].to_ascii_lowercase();
                let stop = lower.find(&close).map_or(src.len(), |at| end + at);
                let close_end = if stop < src.len() {
                    tag_end(src, stop)
                } else {
                    stop
                };
                line(&mut out, depth, &src[i..close_end]);
                i = close_end;
                continue;
            }
            line(&mut out, depth, tag);
            if !tag.ends_with("/>") && !VOID.contains(&name.as_str()) {
                depth += 1;
            }
            i = end;
        } else {
            // Text up to the next tag; a `<` that starts none is text.
            let from = if bytes[i] == b'<' { i + 1 } else { i };
            let end = src[from..].find('<').map_or(src.len(), |at| from + at);
            let text = src[i..end].trim();
            if !text.is_empty() {
                line(&mut out, depth, text);
            }
            i = end;
        }
    }
    out.trim_end().to_owned()
}

/// Whether a `/` after `out` starts a JavaScript regex literal rather than a division: after
/// an operator, an opening bracket, a statement end, `return` or `typeof`, or at the start.
fn regex_allowed(out: &str) -> bool {
    let before = out.trim_end();
    match before.chars().last() {
        None => true,
        Some(c) if "(,=:[!&|?{};+-*%<>~^".contains(c) => true,
        Some(_) => ["return", "typeof"].iter().any(|word| {
            before.strip_suffix(word).is_some_and(|rest| {
                !rest.ends_with(|c: char| c == '_' || c == '$' || c.is_alphanumeric())
            })
        }),
    }
}

/// The end of the regex literal whose `/` is at `start`: past its closing `/` (escapes and
/// `[…]` classes honoured) and flags, or the line end when it has none.
fn regex_end(chars: &[char], start: usize) -> usize {
    let mut i = start + 1;
    let mut class = false;
    while i < chars.len() && chars[i] != '\n' {
        match chars[i] {
            '\\' if chars.get(i + 1).is_some_and(|&c| c != '\n') => i += 1,
            '[' => class = true,
            ']' => class = false,
            '/' if !class => {
                i += 1;
                while i < chars.len() && chars[i].is_ascii_alphabetic() {
                    i += 1;
                }
                return i;
            }
            _ => (),
        }
        i += 1;
    }
    i
}

/// JavaScript (`js`) or CSS with a line per statement or declaration and blocks indented;
/// `None` when it already has a line break every 200 bytes on average.
pub fn format_braces(src: &str, js: bool) -> Option<String> {
    let lines = src.matches('\n').count();
    if lines > 0 && src.len() / lines <= 200 {
        return None;
    }
    let mut out = String::with_capacity(src.len() * 2);
    let mut indent = 0usize;
    let mut parens = 0usize;
    let mut at_start = true;
    let newline = |out: &mut String, at_start: &mut bool| {
        if !*at_start {
            out.truncate(out.trim_end_matches(' ').len());
            out.push('\n');
            *at_start = true;
        }
    };
    let begin = |out: &mut String, at_start: &mut bool, indent: usize| {
        if *at_start {
            out.push_str(&"  ".repeat(indent));
            *at_start = false;
        }
    };
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\'' | '"' | '`' => {
                begin(&mut out, &mut at_start, indent);
                out.push(c);
                i += 1;
                while i < chars.len() && chars[i] != c {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        out.push(chars[i]);
                        i += 1;
                    }
                    out.push(chars[i]);
                    i += 1;
                }
                if i < chars.len() {
                    out.push(c);
                }
            }
            '/' if chars.get(i + 1) == Some(&'/') => {
                begin(&mut out, &mut at_start, indent);
                while i < chars.len() && chars[i] != '\n' {
                    out.push(chars[i]);
                    i += 1;
                }
                newline(&mut out, &mut at_start);
            }
            '/' if chars.get(i + 1) == Some(&'*') => {
                begin(&mut out, &mut at_start, indent);
                out.push_str("/*");
                i += 2;
                while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                    out.push(chars[i]);
                    i += 1;
                }
                if i < chars.len() {
                    out.push_str("*/");
                    i += 1;
                }
            }
            // A regex literal stays verbatim: its brackets, `;` and quotes are not code.
            '/' if js && regex_allowed(&out) => {
                begin(&mut out, &mut at_start, indent);
                let end = regex_end(&chars, i);
                out.extend(&chars[i..end]);
                i = end - 1;
            }
            '{' => {
                begin(&mut out, &mut at_start, indent);
                if !out.ends_with(' ') {
                    out.push(' ');
                }
                out.push('{');
                indent += 1;
                newline(&mut out, &mut at_start);
            }
            '}' => {
                newline(&mut out, &mut at_start);
                indent = indent.saturating_sub(1);
                begin(&mut out, &mut at_start, indent);
                out.push('}');
                newline(&mut out, &mut at_start);
            }
            ';' if parens == 0 => {
                begin(&mut out, &mut at_start, indent);
                out.push(';');
                newline(&mut out, &mut at_start);
            }
            c if c.is_whitespace() => {
                if !at_start && !out.ends_with(' ') {
                    out.push(' ');
                }
            }
            c => {
                match c {
                    '(' => parens += 1,
                    ')' => parens = parens.saturating_sub(1),
                    _ => (),
                }
                begin(&mut out, &mut at_start, indent);
                out.push(c);
            }
        }
        i += 1;
    }
    Some(out.trim_end().to_owned())
}

/// The readable text of an HTML page: no `<script>`, `<style>` or `<noscript>` content,
/// block elements on their own lines, entities decoded, blank runs collapsed, then each
/// link's `href` under `Links:`.
pub fn html_text(html: &str) -> String {
    const BLOCKS: &[&str] = &[
        "p",
        "div",
        "br",
        "li",
        "ul",
        "ol",
        "tr",
        "td",
        "th",
        "table",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "section",
        "article",
        "header",
        "footer",
        "nav",
        "form",
        "title",
        "pre",
        "blockquote",
        "hr",
        "option",
        "label",
        "main",
        "aside",
    ];
    let lower = html.to_ascii_lowercase();
    let mut text = String::new();
    let mut links: Vec<String> = Vec::new();
    let mut i = 0;
    while i < html.len() {
        let Some(open) = html[i..].find('<').map(|o| i + o) else {
            text.push_str(&html[i..]);
            break;
        };
        text.push_str(&html[i..open]);
        // The tag text ends at its `>`, or at the end of an unclosed tag (never mid-character).
        let gt = html[open..].find('>').map(|c| open + c);
        let close = gt.map_or(html.len(), |g| g + 1);
        let tag = &lower[open + 1..gt.unwrap_or(html.len())];
        let name: String = tag
            .trim_start_matches('/')
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        if tag.starts_with("!--") {
            i = lower[open..]
                .find("-->")
                .map_or(html.len(), |e| open + e + 3);
            continue;
        }
        if !tag.starts_with('/') && matches!(name.as_str(), "script" | "style" | "noscript") {
            let end = format!("</{name}");
            i = lower[close..]
                .find(&end)
                .and_then(|e| lower[close + e..].find('>').map(|g| close + e + g + 1))
                .unwrap_or(html.len());
            continue;
        }
        if name == "a"
            && !tag.starts_with('/')
            && let Some(href) = attr(&html[open..close], "href")
        {
            links.push(href);
        }
        if BLOCKS.contains(&name.as_str()) {
            text.push('\n');
        }
        i = close;
    }
    let decoded = decode_entities(&text);
    let mut out = String::new();
    let mut blank = true;
    for line in decoded.lines() {
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if line.is_empty() {
            if !blank {
                out.push('\n');
            }
            blank = true;
        } else {
            out.push_str(&line);
            out.push('\n');
            blank = false;
        }
    }
    let mut out = out.trim_end().to_owned();
    if !links.is_empty() {
        out.push_str("\n\nLinks:\n");
        for (n, href) in links.iter().enumerate() {
            out.push_str(&format!("[{}] {}\n", n + 1, decode_entities(href)));
        }
    }
    out
}

/// The value of attribute `name` in a start tag.
fn attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(at) = lower[from..].find(name).map(|a| from + a) {
        let before = lower[..at].chars().last();
        let rest = lower[at + name.len()..].trim_start();
        if before.is_some_and(char::is_whitespace) && rest.starts_with('=') {
            let start = tag.len() - rest.len() + 1;
            let v = tag[start..].trim_start();
            let value = match v.chars().next() {
                Some(q @ ('"' | '\'')) => v[1..].split(q).next().unwrap_or_default(),
                _ => v
                    .split(|c: char| c.is_whitespace() || c == '>')
                    .next()
                    .unwrap_or_default(),
            };
            return Some(value.to_owned());
        }
        from = at + name.len();
    }
    None
}

/// `&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#39;`, `&nbsp;` and numeric references decoded.
fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let Some(semi) = tail.as_bytes()[..tail.len().min(12)]
            .iter()
            .position(|&b| b == b';')
        else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let name = &tail[1..semi];
        let ch = match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" | "#39" => Some('\''),
            "nbsp" => Some(' '),
            n if n.starts_with("#x") || n.starts_with("#X") => u32::from_str_radix(&n[2..], 16)
                .ok()
                .and_then(char::from_u32),
            n if n.starts_with('#') => n[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &tail[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_and_graphql_requests() {
        assert_eq!(
            pretty_body("", r#"{"a":1}"#).as_deref(),
            Some("{\n  \"a\": 1\n}")
        );
        assert_eq!(pretty_body("", "a=1"), None);
        assert_eq!(pretty_body("application/json", "{broken"), None);
        let request = pretty_body(
            "application/json",
            r#"{"query":"{a b}","variables":{"x":1},"operationName":"Q"}"#,
        )
        .expect("a GraphQL request");
        assert_eq!(
            request,
            "{\n  a\n  b\n}\n\n# variables\n{\n  \"x\": 1\n}\n# operationName: Q"
        );
        let persisted = pretty_body(
            "application/json",
            r#"{"query":"{a}","extensions":{"persistedQuery":{"version":1}}}"#,
        )
        .expect("a GraphQL request");
        assert_eq!(
            persisted,
            "{\n  a\n}\n\n# extensions\n{\n  \"persistedQuery\": {\n    \"version\": 1\n  }\n}"
        );
        let search =
            pretty_body("application/json", r#"{"query":"red shoes","page":2}"#).expect("JSON");
        assert!(
            search.contains("\"page\": 2") && search.contains("\"query\": \"red shoes\""),
            "a search query is plain JSON: {search}"
        );
        assert!(
            format_graphql("{ f(s: \"\"\"é\"\"\") }").contains("\"\"\"é\"\"\""),
            "block strings with non-ASCII text"
        );
    }

    #[test]
    fn graphql_fields_one_per_line() {
        let q = "query Q($id: ID!){user(id:$id){id name posts(first:2){title}}}";
        assert_eq!(
            format_graphql(q),
            "query Q($id: ID!) {\n  user(id: $id) {\n    id\n    name\n    posts(first: 2) {\n      title\n    }\n  }\n}"
        );
        assert_eq!(
            format_graphql("{a: b @skip(if: true) ...F ... on T {c}}"),
            "{\n  a: b @skip(if: true)\n  ...F\n  ... on T {\n    c\n  }\n}"
        );
        assert_eq!(
            pretty_body("application/graphql", "{x}").as_deref(),
            Some("{\n  x\n}")
        );
    }

    #[test]
    fn markup_indents_by_depth() {
        assert_eq!(
            format_markup("<a><b>t</b><br></a>"),
            "<a>\n  <b>\n    t\n  </b>\n  <br>\n</a>"
        );
        let html = "<!DOCTYPE html><html><head><script>if(a<b){x()}</script></head></html>";
        let out = pretty_body("text/html", html).expect("HTML");
        assert!(out.contains("    <script>if(a<b){x()}</script>\n"), "{out}");
        assert!(
            out.starts_with("<!DOCTYPE html>\n<html>\n  <head>"),
            "{out}"
        );
        assert_eq!(
            format_markup("<?xml version=\"1.0\"?><r a=\"x>y\"><c/><!-- n --></r>"),
            "<?xml version=\"1.0\"?>\n<r a=\"x>y\">\n  <c/>\n  <!-- n -->\n</r>"
        );
    }

    #[test]
    fn braces_split_blocks() {
        assert_eq!(
            pretty_body("text/css", "a{b:c;d:e}").as_deref(),
            Some("a {\n  b:c;\n  d:e\n}")
        );
        assert_eq!(
            format_braces("f(a;b);s='{;}';", true).as_deref(),
            Some("f(a;b);\ns='{;}';")
        );
        assert_eq!(
            pretty_body("text/css", "a{background:url(/i.png);b:c}").as_deref(),
            Some("a {\n  background:url(/i.png);\n  b:c\n}")
        );
    }

    #[test]
    fn regex_literals_stay_intact() {
        assert_eq!(
            format_braces("a=/[{};]'/g;b()", true).as_deref(),
            Some("a=/[{};]'/g;\nb()")
        );
        assert_eq!(
            format_braces(r"f(/\/{2}/i,x);return /a;b/.test(s)", true).as_deref(),
            Some("f(/\\/{2}/i,x);\nreturn /a;b/.test(s)")
        );
        assert_eq!(
            format_braces("x=a/b;y=c/d", true).as_deref(),
            Some("x=a/b;\ny=c/d"),
            "division"
        );
        assert_eq!(
            pretty_body("application/javascript", "function f() {\n  return 1;\n}\n"),
            None
        );
    }

    #[test]
    fn large_bodies_show_raw() {
        let body = format!("[{}]", "1,".repeat(PRETTY_MAX / 2) + "1");
        assert_eq!(pretty_body("application/json", &body), None);
    }

    #[test]
    fn messages_keep_their_head() {
        assert_eq!(
            pretty_message("HTTP/1.1 200 OK\nContent-Type: text/css\n\na{b:c}"),
            "HTTP/1.1 200 OK\nContent-Type: text/css\n\na {\n  b:c\n}"
        );
        assert_eq!(pretty_message("GET / HTTP/1.1\n\nx"), "GET / HTTP/1.1\n\nx");
    }

    #[test]
    fn body_kinds() {
        assert!(is_protobuf("application/grpc+proto"));
        assert!(is_protobuf("application/x-protobuf; charset=x"));
        assert!(!is_protobuf("application/json"));
        assert_eq!(body_extension("application/json; charset=utf-8"), "json");
        assert_eq!(body_extension("image/png"), "bin");
        assert_eq!(body_extension("text/plain"), "txt");
    }
}

#[cfg(test)]
mod html_text_tests {
    use super::*;

    #[test]
    fn page_text_drops_scripts_and_lists_links() {
        let page = "<html><head><title>Hi &amp; bye</title><style>p{}</style><script>alert(1)</script></head>\n<body><h1>Head</h1><p>One   two<br>three</p>\n\n\n<noscript>no js</noscript><a href=\"/x?a=1&amp;b=2\">x</a> <A HREF='https://e.test'>e</A><!-- hidden --></body></html>";
        for clipped in ["a<é", "a<", "<p>x</p><bé"] {
            html_text(clipped); // an unclosed tag at the end never splits a character
        }
        let text = html_text(page);
        assert_eq!(
            text,
            "Hi & bye\n\nHead\n\nOne two\nthree\n\nx e\n\nLinks:\n[1] /x?a=1&b=2\n[2] https://e.test\n",
            "blocks on their own lines, blank runs collapsed to one"
        );
        assert!(!text.contains("alert") && !text.contains("no js") && !text.contains("hidden"));
        assert_eq!(
            html_text("a &lt;b&gt; &#65;&#x42; &bogus; &"),
            "a <b> AB &bogus; &"
        );
    }

    #[test]
    fn decode_entities_handles_multibyte_utf8_across_window_boundary() {
        // Multi-byte UTF-8 characters straddling byte 12 after '&' must not panic.
        assert_eq!(decode_entities("&1234567890—"), "&1234567890—");
        assert_eq!(decode_entities("&param=café&amp;ok"), "&param=café&ok");
        assert_eq!(decode_entities("&param1=café&amp;ok"), "&param1=café&ok");
        assert_eq!(html_text("<p>&1234567890—</p>"), "&1234567890—");
        assert_eq!(
            html_text(r#"<a href="/?a=1&param=café&amp;ok">x</a>"#),
            "x\n\nLinks:\n[1] /?a=1&param=café&ok\n"
        );
        assert_eq!(
            html_text(r#"<a href="/?a=1&param1=café&amp;ok">x</a>"#),
            "x\n\nLinks:\n[1] /?a=1&param1=café&ok\n"
        );
    }
}

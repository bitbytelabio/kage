//! Syntax highlighting for the editors. HTTP heads, JSON and form bodies, payload markers
//! and Rhai use a hand lexer (no grammar exists for HTTP or Rhai); the Rhai one follows the
//! token rules of `rhai.sublime-syntax` (thirstydevil/rhai-syntax). Other HTTP bodies (HTML
//! with its scripts and styles, XML, JavaScript, CSS, YAML, …) go through syntect when they are
//! at most 32 KiB with no line over 2 KiB; larger or minified ones stay plain under a colored
//! head.

use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash, Hasher},
    ops::Range,
    rc::Rc,
    sync::{Arc, LazyLock, Mutex},
};

use gpui::{
    Context, HighlightStyle, SharedString, Window,
    base::input::{
        EditorState, FoldRange, HighlightStyleResolver, InputEdit, InputHighlighter,
        InputHighlighterFactory, Rope,
    },
};
use syntect::{
    parsing::{ParseState, Scope, ScopeStack, SyntaxSet},
    util::LinesWithEndings,
};

/// A styled byte range and its highlight name.
pub(super) type Span = (Range<usize>, &'static str);

/// Text past this many bytes stays plain.
const MAX_LEX: usize = 512 * 1024;
/// Bodies larger than this skip syntect, a regex engine run on the UI thread at each edit.
const SYNTAX_BODY_MAX: usize = 32 * 1024;
/// A body with a line longer than this (minified script or style) skips syntect too: its cost
/// grows with line length.
const LONG_LINE: usize = 2 * 1024;
/// Bodies kept parsed, so typing in a head or switching messages skips syntect.
const PARSED_CACHE: usize = 8;

const RHAI_KEYWORDS: &[&str] = &[
    "let", "const", "fn", "private", "return", "if", "else", "switch", "throw", "try", "catch",
    "for", "in", "loop", "do", "while", "until", "break", "continue", "import", "export", "as",
];

/// Rhai's built-in functions (`support.function` in the grammar).
const RHAI_BUILTINS: &[&str] = &[
    "print",
    "debug",
    "call",
    "curry",
    "eval",
    "type_of",
    "is_def_var",
    "is_def_fn",
    "is_shared",
    "Fn",
];

/// syntect's bundled grammars, loaded on the first highlighted body.
static SYNTAXES: LazyLock<SyntaxSet> = LazyLock::new(SyntaxSet::load_defaults_newlines);

struct CachedSyntax {
    hash: u64,
    token: &'static str,
    text: Box<str>,
    spans: Arc<[Span]>,
}

/// Recent syntect results by (grammar, text), oldest first. Shared so a background
/// render can warm an entry the UI thread then reads.
static PARSED: Mutex<Vec<CachedSyntax>> = Mutex::new(Vec::new());

#[cfg(test)]
static PARSE_COUNTS: LazyLock<Mutex<HashMap<u64, usize>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Lang {
    Http,
    Rhai,
    Json,
    Graphql,
    Proto,
}

impl Lang {
    pub(super) fn parse(name: &str) -> Option<Lang> {
        match name {
            "http" => Some(Lang::Http),
            "rhai" => Some(Lang::Rhai),
            "json" => Some(Lang::Json),
            "graphql" => Some(Lang::Graphql),
            "proto" => Some(Lang::Proto),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Lang::Http => "http",
            Lang::Rhai => "rhai",
            Lang::Json => "json",
            Lang::Graphql => "graphql",
            Lang::Proto => "proto",
        }
    }
}

/// Sorted, non-overlapping styled spans of `text`.
pub(super) fn lex(lang: Lang, text: &str) -> Vec<Span> {
    let mut end = text.len().min(MAX_LEX);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let text = &text[..end];
    let mut out = Vec::new();
    match lang {
        Lang::Http => http(text, &mut out),
        Lang::Json => json(text, 0, &mut out),
        Lang::Rhai => rhai(text, &mut out),
        Lang::Graphql => schema_lang(text, GRAPHQL_KEYWORDS, true, &mut out),
        Lang::Proto => schema_lang(text, PROTO_KEYWORDS, false, &mut out),
    }
    out
}

const GRAPHQL_KEYWORDS: &[&str] = &[
    "query",
    "mutation",
    "subscription",
    "fragment",
    "on",
    "type",
    "input",
    "enum",
    "interface",
    "union",
    "scalar",
    "schema",
    "extend",
    "directive",
    "implements",
    "true",
    "false",
    "null",
];
const PROTO_KEYWORDS: &[&str] = &[
    "syntax", "package", "import", "option", "message", "enum", "service", "rpc", "returns",
    "stream", "repeated", "optional", "required", "map", "oneof", "reserved", "extend", "to",
    "max", "true", "false",
];

/// GraphQL (`graphql`: `#` comments, `"""` blocks, `$variables`, `@directives`) or Protocol
/// Buffers (`//` and `/* */` comments): keywords, strings, numbers, comments.
fn schema_lang(text: &str, keywords: &[&str], graphql: bool, out: &mut Vec<Span>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let start = i;
        match c {
            b'#' if graphql => {
                i = line_end(text, i);
                push(out, start..i, "comment");
            }
            b'/' if !graphql && b.get(i + 1) == Some(&b'/') => {
                i = line_end(text, i);
                push(out, start..i, "comment");
            }
            b'/' if !graphql && b.get(i + 1) == Some(&b'*') => {
                i = block_comment(b, i);
                push(out, start..i, "comment");
            }
            b'"' if graphql && text[i..].starts_with("\"\"\"") => {
                i = text[i + 3..]
                    .find("\"\"\"")
                    .map_or(b.len(), |e| i + 3 + e + 3);
                push(out, start..i, "string");
            }
            b'"' | b'\'' => {
                i = quoted(b, i, c);
                push(out, start..i, "string");
            }
            b'0'..=b'9' => {
                i = number(b, i);
                push(out, start..i, "number");
            }
            b'$' | b'@' if graphql => {
                i += 1;
                while i < b.len() && ident_byte(b[i]) {
                    i += 1;
                }
                push(
                    out,
                    start..i,
                    if c == b'$' { "variable" } else { "attribute" },
                );
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                while i < b.len() && ident_byte(b[i]) {
                    i += 1;
                }
                if keywords.contains(&&text[start..i]) {
                    push(out, start..i, "keyword");
                }
            }
            _ => i += text[i..].chars().next().map_or(1, char::len_utf8),
        }
    }
}

/// Runs covering `range` in order: the styled spans clipped to it, and `None` gaps.
pub(super) fn runs(
    spans: &[Span],
    range: Range<usize>,
) -> Vec<(Range<usize>, Option<&'static str>)> {
    let mut out = Vec::new();
    let mut at = range.start;
    let first = spans.partition_point(|(r, _)| r.end <= range.start);
    for (r, name) in &spans[first..] {
        if r.start >= range.end {
            break;
        }
        let start = r.start.max(range.start);
        let end = r.end.min(range.end);
        if start > at {
            out.push((at..start, None));
        }
        if end > start {
            out.push((start..end, Some(*name)));
            at = end;
        }
    }
    if at < range.end {
        out.push((at..range.end, None));
    }
    out
}

fn push(out: &mut Vec<Span>, range: Range<usize>, name: &'static str) {
    if range.start < range.end {
        out.push((range, name));
    }
}

/// `a=1&b=2` at `base`: names, values and separators.
fn query(text: &str, base: usize, out: &mut Vec<Span>) {
    let mut at = 0;
    for (i, part) in text.split('&').enumerate() {
        if i > 0 {
            push(out, base + at - 1..base + at, "punctuation");
        }
        match part.find('=') {
            Some(eq) => {
                push(out, base + at..base + at + eq, "attribute");
                push(out, base + at + eq..base + at + eq + 1, "punctuation");
                push(out, base + at + eq + 1..base + at + part.len(), "string");
            }
            None => push(out, base + at..base + at + part.len(), "attribute"),
        }
        at += part.len() + 1;
    }
}

enum Body {
    Json,
    Form,
    /// A syntect grammar, by extension token.
    Syntax(&'static str),
}

/// The body lexer for a lowercase `Content-Type`, else one sniffed from the body.
fn body_kind(content_type: &str, body: &str) -> Option<Body> {
    if content_type.contains("json") {
        return Some(Body::Json);
    }
    if content_type.contains("x-www-form-urlencoded") {
        return Some(Body::Form);
    }
    for (needle, token) in [
        ("html", "html"),
        ("xml", "xml"),
        ("svg", "xml"),
        ("javascript", "js"),
        ("ecmascript", "js"),
        ("css", "css"),
        ("yaml", "yaml"),
        ("markdown", "md"),
        ("x-sh", "sh"),
        ("php", "php"),
    ] {
        if content_type.contains(needle) {
            return Some(Body::Syntax(token));
        }
    }
    let head = body.trim_start();
    match head.as_bytes().first() {
        Some(b'{' | b'[') => Some(Body::Json),
        Some(b'<') if head.starts_with("<?xml") => Some(Body::Syntax("xml")),
        Some(b'<') => Some(Body::Syntax("html")),
        _ => None,
    }
}

fn http(text: &str, out: &mut Vec<Span>) {
    let mut at = 0;
    let mut first = true;
    let mut content_type = String::new();
    let mut body = None;
    while at < text.len() {
        let end = text[at..].find('\n').map_or(text.len(), |i| at + i);
        // With non-printable characters shown, line ends read `␍␊` before the break.
        let line = text[at..end].trim_end_matches(['\r', '␍', '␊']);
        if line.is_empty() && !first {
            body = Some((end + 1).min(text.len()));
            break;
        }
        if first {
            start_line(line, at, out);
            first = false;
        } else if let Some(colon) = line.find(':') {
            let name = &line[..colon];
            push(out, at..at + name.len(), "attribute");
            push(out, at + colon..at + colon + 1, "punctuation");
            let rest = &line[colon + 1..];
            let value = rest.trim_start();
            let vstart = at + colon + 1 + (rest.len() - value.len());
            if name.eq_ignore_ascii_case("cookie") || name.eq_ignore_ascii_case("set-cookie") {
                cookies(value, vstart, out);
            } else {
                push(out, vstart..vstart + value.len(), "string");
            }
            if name.eq_ignore_ascii_case("content-type") {
                content_type = value.to_ascii_lowercase();
            }
        }
        at = end + 1;
    }
    if let Some(start) = body {
        let text_body = &text[start..];
        match body_kind(&content_type, text_body) {
            Some(Body::Json) => json(text_body, start, out),
            Some(Body::Form) => query(text_body.trim_end(), start, out),
            Some(Body::Syntax(token)) => syntax(token, text_body, start, out),
            None => {}
        }
    }
    markers(text, out);
}

fn start_line(line: &str, base: usize, out: &mut Vec<Span>) {
    let words: Vec<(usize, &str)> = line
        .split(' ')
        .scan(0, |at, w| {
            let start = *at;
            *at += w.len() + 1;
            Some((start, w))
        })
        .filter(|(_, w)| !w.is_empty())
        .collect();
    let Some(&(s0, head)) = words.first() else {
        return;
    };
    // `s0`: leading spaces before the first word.
    if head.starts_with("HTTP/") {
        push(out, base + s0..base + s0 + head.len(), "comment");
        if let Some(&(s, code)) = words.get(1)
            && code.bytes().all(|b| b.is_ascii_digit())
        {
            push(out, base + s..base + s + code.len(), "number");
        }
        return;
    }
    if head.bytes().all(|b| b.is_ascii_alphabetic()) {
        push(out, base + s0..base + s0 + head.len(), "keyword");
    }
    if let Some(&(s, target)) = words.get(1)
        && let Some(q) = target.find('?')
    {
        push(out, base + s + q..base + s + q + 1, "punctuation");
        query(&target[q + 1..], base + s + q + 1, out);
    }
    if words.len() > 2
        && let Some(&(s, version)) = words.last()
        && version.starts_with("HTTP/")
    {
        push(out, base + s..base + s + version.len(), "comment");
    }
}

fn cookies(value: &str, base: usize, out: &mut Vec<Span>) {
    let mut at = 0;
    for (i, part) in value.split(';').enumerate() {
        if i > 0 {
            push(out, base + at - 1..base + at, "punctuation");
        }
        let trimmed = part.trim_start();
        let s = at + (part.len() - trimmed.len());
        match trimmed.find('=') {
            Some(eq) => {
                push(out, base + s..base + s + eq, "attribute");
                push(out, base + s + eq..base + s + eq + 1, "punctuation");
                push(out, base + s + eq + 1..base + s + trimmed.len(), "string");
            }
            None => push(out, base + s..base + s + trimmed.len(), "attribute"),
        }
        at += part.len() + 1;
    }
}

/// `§…§` pairs and `%s`: tagged over whatever they cover.
fn markers(text: &str, out: &mut Vec<Span>) {
    let mut marks: Vec<Range<usize>> = Vec::new();
    let mut open = None;
    for (i, _) in text.match_indices('§') {
        match open.take() {
            None => open = Some(i),
            Some(s) => marks.push(s..i + '§'.len_utf8()),
        }
    }
    marks.extend(text.match_indices("%s").map(|(i, _)| i..i + 2));
    if marks.is_empty() {
        return;
    }
    marks.sort_by_key(|r| r.start);
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(marks.len());
    for m in marks {
        match merged.last_mut() {
            Some(last) if m.start <= last.end => last.end = last.end.max(m.end),
            _ => merged.push(m),
        }
    }
    let mut result = Vec::with_capacity(out.len() + merged.len() * 2);
    for (r, name) in out.drain(..) {
        let mut start = r.start;
        for m in &merged {
            if m.end <= start || m.start >= r.end {
                continue;
            }
            push(&mut result, start..m.start.max(start), name);
            start = m.end.min(r.end);
        }
        push(&mut result, start..r.end, name);
    }
    result.extend(merged.into_iter().map(|m| (m, "tag")));
    result.sort_by_key(|(r, _)| r.start);
    *out = result;
}

/// The end of a quoted string opening at `start`, past its closing quote (or the text end).
fn quoted(b: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            c if c == quote => return i + 1,
            _ => i += 1,
        }
    }
    b.len()
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn json(text: &str, base: usize, out: &mut Vec<Span>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => {
                let end = quoted(b, i, b'"');
                let key = b.get(skip_ws(b, end)) == Some(&b':');
                push(
                    out,
                    base + i..base + end,
                    if key { "property" } else { "string" },
                );
                i = end;
            }
            b'-' | b'0'..=b'9' => {
                let s = i;
                i += 1;
                while i < b.len() && matches!(b[i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                {
                    i += 1;
                }
                push(out, base + s..base + i, "number");
            }
            b'a'..=b'z' => {
                let s = i;
                while i < b.len() && b[i].is_ascii_alphabetic() {
                    i += 1;
                }
                match &text[s..i] {
                    "true" | "false" => push(out, base + s..base + i, "boolean"),
                    "null" => push(out, base + s..base + i, "constant"),
                    _ => {}
                }
            }
            b'{' | b'}' | b'[' | b']' | b',' | b':' => {
                push(out, base + i..base + i + 1, "punctuation");
                i += 1;
            }
            _ => i += 1,
        }
    }
}

fn cache_key(token: &str, text: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    (token, text).hash(&mut hasher);
    hasher.finish()
}

fn cache_get(
    cache: &mut Vec<CachedSyntax>,
    hash: u64,
    token: &'static str,
    text: &str,
) -> Option<Arc<[Span]>> {
    let i = cache
        .iter()
        .position(|e| e.hash == hash && e.token == token && &*e.text == text)?;
    let hit = cache.remove(i);
    let spans = Arc::clone(&hit.spans);
    cache.push(hit);
    Some(spans)
}

fn cache_put(
    cache: &mut Vec<CachedSyntax>,
    hash: u64,
    token: &'static str,
    text: &str,
    spans: Arc<[Span]>,
) {
    if cache_get(cache, hash, token, text).is_some() {
        return;
    }
    if cache.len() == PARSED_CACHE {
        cache.remove(0);
    }
    cache.push(CachedSyntax {
        hash,
        token,
        text: Box::from(text),
        spans,
    });
}

fn cached_syntax(token: &'static str, text: &str) -> Arc<[Span]> {
    let key = cache_key(token, text);
    {
        let mut cache = PARSED.lock().expect("highlight cache lock");
        if let Some(spans) = cache_get(&mut cache, key, token, text) {
            return spans;
        }
    }
    // Parse outside the lock so background warming does not block the UI thread.
    #[cfg(test)]
    {
        *PARSE_COUNTS
            .lock()
            .expect("highlight parse count lock")
            .entry(key)
            .or_default() += 1;
    }
    let spans: Arc<[Span]> = Arc::from(parse_syntax(token, text));
    let mut cache = PARSED.lock().expect("highlight cache lock");
    cache_put(&mut cache, key, token, text, Arc::clone(&spans));
    spans
}

/// `text` (a body at `base`) through syntect's grammar for the extension `token`.
fn syntax(token: &'static str, text: &str, base: usize, out: &mut Vec<Span>) {
    if text.len() > SYNTAX_BODY_MAX || text.split('\n').any(|l| l.len() > LONG_LINE) {
        return;
    }
    let spans = cached_syntax(token, text);
    out.extend(
        spans
            .iter()
            .map(|(r, name)| (r.start + base..r.end + base, *name)),
    );
}

fn parse_syntax(token: &str, text: &str) -> Vec<Span> {
    let set = &*SYNTAXES;
    let Some(grammar) = set.find_syntax_by_token(token) else {
        return Vec::new();
    };
    let mut state = ParseState::new(grammar);
    let mut stack = ScopeStack::new();
    let mut names = HashMap::<Scope, Option<&'static str>>::new();
    let mut spans = Vec::new();
    let mut styled = |range: Range<usize>, stack: &ScopeStack, spans: &mut Vec<Span>| {
        if range.is_empty() {
            return;
        }
        // The innermost scope with a name wins; containers (`meta.*`) defer outwards.
        let name = stack.as_slice().iter().rev().find_map(|scope| {
            *names
                .entry(*scope)
                .or_insert_with(|| scope_name(&scope.build_string()))
        });
        if let Some(name) = name {
            match spans.last_mut() {
                Some((last, last_name)) if last.end == range.start && *last_name == name => {
                    last.end = range.end;
                }
                _ => spans.push((range, name)),
            }
        }
    };
    let mut offset = 0;
    for line in LinesWithEndings::from(text) {
        // A line syntect cannot parse keeps its starting scopes; the next one goes on.
        if let Ok(ops) = state.parse_line(line, set) {
            let mut cursor = 0;
            for (index, op) in ops {
                styled(offset + cursor..offset + index, &stack, &mut spans);
                let _ = stack.apply(&op);
                cursor = index;
            }
            styled(offset + cursor..offset + line.len(), &stack, &mut spans);
        }
        offset += line.len();
    }
    spans
}

/// The theme's highlight name for a TextMate scope; `None` lets the enclosing scope decide.
fn scope_name(scope: &str) -> Option<&'static str> {
    let is = |prefix: &str| {
        scope
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    };
    let name = if is("punctuation.definition.string")
        || is("punctuation.definition.comment")
        || is("invalid")
        || is("meta")
        || is("source")
        || is("text")
    {
        return None;
    } else if is("comment.block.documentation") || is("comment.line.documentation") {
        "comment.doc"
    } else if is("comment") {
        "comment"
    } else if is("constant.character.escape") || is("constant.character.entity") {
        "string.escape"
    } else if is("string.regexp") {
        "string.regex"
    } else if is("string") {
        "string"
    } else if is("constant.numeric") {
        "number"
    } else if is("constant.language.boolean") {
        "boolean"
    } else if is("constant") || is("support.constant") {
        "constant"
    } else if is("keyword.operator") {
        "operator"
    } else if is("keyword") || is("storage") {
        "keyword"
    } else if is("entity.name.function") || is("support.function") || is("variable.function") {
        "function"
    } else if is("entity.name.tag") {
        "tag"
    } else if is("entity.other.attribute-name") {
        "attribute"
    } else if is("support.type.property-name")
        || is("variable.other.member")
        || is("variable.other.property")
        || is("support.variable.property")
    {
        "property"
    } else if is("entity.name")
        || is("entity.other.inherited-class")
        || is("support.type")
        || is("support.class")
    {
        "type"
    } else if is("variable.language") {
        "variable.special"
    } else if is("variable.parameter") {
        "variable.parameter"
    } else if is("punctuation") {
        "punctuation"
    } else {
        return None;
    };
    Some(name)
}

fn rhai(text: &str, out: &mut Vec<Span>) {
    let mut at = 0;
    if text.starts_with("#!") {
        at = line_end(text, 0);
        push(out, 0..at, "comment");
    }
    rhai_from(text, &mut at, false, out);
}

fn line_end(text: &str, from: usize) -> usize {
    text[from..].find('\n').map_or(text.len(), |e| from + e)
}

fn ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Whether the next token after `end` is a single `:` (an object-map key before it).
fn map_key(b: &[u8], end: usize) -> bool {
    let i = skip_ws(b, end);
    b.get(i) == Some(&b':') && b.get(i + 1) != Some(&b':')
}

/// Lexes Rhai from `*at`. `nested`: inside a template's `${…}`; returns past its `}`.
fn rhai_from(text: &str, at: &mut usize, nested: bool, out: &mut Vec<Span>) {
    let b = text.as_bytes();
    let mut depth = 0usize;
    // The last token ends an operand, so `|` is "or" rather than a closure's parameters.
    let mut operand = false;
    // The last token is `.` or `?.`: the next identifier is a property or a method.
    let mut dot = false;
    // After `fn`: the next identifier names the function, then `(` opens its parameters.
    let mut fn_name = false;
    let mut fn_params = false;
    // Inside a parameter list, closed by this byte.
    let mut params: Option<u8> = None;
    while *at < b.len() {
        let s = *at;
        let c = b[s];
        let next = b.get(s + 1).copied();
        let rest = &text[s..];
        let was_dot = std::mem::take(&mut dot);
        let mut token = |len: usize, name: &'static str, at: &mut usize| {
            push(out, s..s + len, name);
            *at = s + len;
        };
        match c {
            b'/' if next == Some(b'/') => {
                let end = line_end(text, s);
                let doc = (rest.starts_with("///") && !rest.starts_with("////"))
                    || rest.starts_with("//!");
                token(end - s, if doc { "comment.doc" } else { "comment" }, at);
                dot = was_dot;
            }
            b'/' if next == Some(b'*') => {
                let end = block_comment(b, s);
                let doc = rest.starts_with("/**")
                    && !rest.starts_with("/**/")
                    && !rest.starts_with("/***");
                token(end - s, if doc { "comment.doc" } else { "comment" }, at);
                dot = was_dot;
            }
            _ if c.is_ascii_whitespace() => {
                *at += 1;
                dot = was_dot;
            }
            b'"' | b'\'' => {
                let end = quoted(b, s, c);
                if c == b'"' && map_key(b, end) {
                    push(out, s..end, "property");
                } else {
                    escaped(text, s..end, out);
                }
                *at = end;
                operand = true;
            }
            b'`' => {
                template(text, at, out);
                operand = true;
            }
            b'0'..=b'9' => {
                token(number(b, s) - s, "number", at);
                operand = true;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let mut end = s;
                while end < b.len() && ident_byte(b[end]) {
                    end += 1;
                }
                *at = end;
                let word = &text[s..end];
                let after = skip_ws(b, end);
                let call = b.get(after) == Some(&b'(')
                    || (b.get(end) == Some(&b'!') && b.get(skip_ws(b, end + 1)) == Some(&b'('));
                let path = text[after..].starts_with("::") && !text[after..].starts_with("::<");
                operand = true;
                let name = if params.is_some() {
                    Some("variable.parameter")
                } else if std::mem::take(&mut fn_name) {
                    fn_params = true;
                    Some("function")
                } else if word == "true" || word == "false" {
                    Some("boolean")
                } else if word == "this" || (word == "global" && path) {
                    Some("variable.special")
                } else if !was_dot && RHAI_KEYWORDS.contains(&word) {
                    operand = false;
                    fn_name = word == "fn";
                    Some("keyword")
                } else if call {
                    Some(if !was_dot && RHAI_BUILTINS.contains(&word) {
                        "function.builtin"
                    } else {
                        "function"
                    })
                } else if path {
                    Some("type")
                } else if was_dot || map_key(b, end) {
                    Some("property")
                } else if c.is_ascii_uppercase()
                    && word
                        .bytes()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
                {
                    Some("constant")
                } else {
                    None
                };
                if let Some(name) = name {
                    push(out, s..end, name);
                }
            }
            b'#' if next == Some(b'{') => {
                token(2, "punctuation.bracket", at);
                depth += 1;
                operand = false;
            }
            b'{' | b'[' => {
                token(1, "punctuation.bracket", at);
                depth += usize::from(c == b'{');
                operand = false;
            }
            b'}' if nested && depth == 0 => {
                token(1, "punctuation.special", at);
                return;
            }
            b'}' | b']' => {
                token(1, "punctuation.bracket", at);
                depth = depth.saturating_sub(usize::from(c == b'}'));
                operand = true;
            }
            b'(' => {
                token(1, "punctuation.bracket", at);
                if std::mem::take(&mut fn_params) {
                    params = Some(b')');
                }
                operand = false;
            }
            b')' => {
                token(1, "punctuation.bracket", at);
                if params == Some(b')') {
                    params = None;
                }
                operand = true;
            }
            b'|' if params == Some(b'|') => {
                token(1, "punctuation.bracket", at);
                params = None;
                operand = false;
            }
            b'|' if !operand => {
                // A closure: `|a, b|`, or `||` without parameters.
                if next == Some(b'|') {
                    token(2, "punctuation.bracket", at);
                } else {
                    token(1, "punctuation.bracket", at);
                    params = Some(b'|');
                }
            }
            b'|' => {
                token(
                    if matches!(next, Some(b'|' | b'=')) {
                        2
                    } else {
                        1
                    },
                    "operator",
                    at,
                );
                operand = false;
            }
            b'.' if next == Some(b'.') => {
                token(if rest.starts_with("..=") { 3 } else { 2 }, "operator", at);
                operand = false;
            }
            b'.' => {
                token(1, "punctuation.delimiter", at);
                dot = true;
                operand = false;
            }
            b'?' => {
                token(
                    if matches!(next, Some(b'.' | b'?')) {
                        2
                    } else {
                        1
                    },
                    "operator",
                    at,
                );
                dot = next == Some(b'.');
                operand = false;
            }
            b':' => {
                token(
                    if next == Some(b':') { 2 } else { 1 },
                    "punctuation.delimiter",
                    at,
                );
                operand = false;
            }
            b';' | b',' => {
                token(1, "punctuation.delimiter", at);
                operand = false;
            }
            b'+' | b'-' | b'*' | b'/' | b'%' | b'=' | b'!' | b'<' | b'>' | b'&' | b'^' | b'~' => {
                let mut end = s + 1;
                while end < b.len()
                    && matches!(
                        b[end],
                        b'+' | b'-' | b'*' | b'%' | b'=' | b'!' | b'<' | b'>' | b'&' | b'^'
                    )
                {
                    end += 1;
                }
                token(end - s, "operator", at);
                operand = false;
            }
            _ => *at += rest.chars().next().map_or(1, char::len_utf8),
        }
    }
}

/// The end of a (nesting) block comment opening at `s`.
fn block_comment(b: &[u8], s: usize) -> usize {
    let mut depth = 0usize;
    let mut i = s;
    while i + 1 < b.len() {
        if b[i] == b'/' && b[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if b[i] == b'*' && b[i + 1] == b'/' {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return i;
            }
        } else {
            i += 1;
        }
    }
    b.len()
}

/// A Rhai number at `s`: `0x`/`0o`/`0b` integers, decimals with `_`, fractions, exponents.
fn number(b: &[u8], s: usize) -> usize {
    let mut i = s + 1;
    if b[s] == b'0' && matches!(b.get(i), Some(b'x' | b'X' | b'o' | b'O' | b'b' | b'B')) {
        i += 1;
        while i < b.len() && (b[i].is_ascii_hexdigit() || b[i] == b'_') {
            i += 1;
        }
        return i;
    }
    let digits = |i: &mut usize| {
        while *i < b.len() && (b[*i].is_ascii_digit() || b[*i] == b'_') {
            *i += 1;
        }
    };
    digits(&mut i);
    if b.get(i) == Some(&b'.') && b.get(i + 1).is_some_and(u8::is_ascii_digit) {
        i += 1;
        digits(&mut i);
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        let j = i + 1 + usize::from(matches!(b.get(i + 1), Some(b'+' | b'-')));
        if b.get(j).is_some_and(u8::is_ascii_digit) {
            i = j;
            digits(&mut i);
        }
    }
    i
}

/// A string literal over `range`, its escapes (`\n`, `\x41`, `\u…`, `\U…`) apart.
fn escaped(text: &str, range: Range<usize>, out: &mut Vec<Span>) {
    let b = text.as_bytes();
    let mut run = range.start;
    let mut i = range.start;
    while i < range.end {
        if b[i] == b'\\' && i + 1 < range.end {
            let mut len = match b[i + 1] {
                b'x' => 4,
                b'u' => 6,
                b'U' => 10,
                _ => 2,
            }
            .min(range.end - i);
            while !text.is_char_boundary(i + len) {
                len += 1;
            }
            push(out, run..i, "string");
            push(out, i..i + len, "string.escape");
            i += len;
            run = i;
        } else {
            i += 1;
        }
    }
    push(out, run..range.end, "string");
}

/// A template string opening at `*at`, its `${…}` interpolations lexed as Rhai.
fn template(text: &str, at: &mut usize, out: &mut Vec<Span>) {
    let b = text.as_bytes();
    let mut run = *at;
    let mut i = *at + 1;
    while i < b.len() {
        match b[i] {
            b'`' => {
                escaped(text, run..i + 1, out);
                *at = i + 1;
                return;
            }
            b'$' if b.get(i + 1) == Some(&b'{') => {
                escaped(text, run..i, out);
                push(out, i..i + 2, "punctuation.special");
                *at = i + 2;
                rhai_from(text, at, true, out);
                run = *at;
                i = *at;
            }
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
    escaped(text, run..b.len(), out);
    *at = b.len();
}

struct Lexed {
    lang: Lang,
    spans: Vec<Span>,
}

impl InputHighlighter for Lexed {
    fn language(&self) -> SharedString {
        self.lang.name().into()
    }

    fn update(
        &mut self,
        _: Option<InputEdit>,
        text: &Rope,
        _: bool,
        _: &mut Window,
        _: &mut Context<EditorState>,
    ) {
        let end = text.floor_char_boundary(text.len().min(MAX_LEX));
        self.spans = lex(self.lang, &text.slice(..end).to_string());
    }

    fn update_batch(
        &mut self,
        edits: &[(InputEdit, Rope)],
        folding: bool,
        window: &mut Window,
        cx: &mut Context<EditorState>,
    ) {
        if let Some((_, text)) = edits.last() {
            self.update(None, text, folding, window, cx);
        }
    }

    fn styles(
        &self,
        range: &Range<usize>,
        resolver: &dyn HighlightStyleResolver,
    ) -> Vec<(Range<usize>, HighlightStyle)> {
        runs(&self.spans, range.clone())
            .into_iter()
            .map(|(r, name)| (r, name.and_then(|n| resolver.style(n)).unwrap_or_default()))
            .collect()
    }

    fn fold_ranges(&self, _: &Rope) -> Vec<FoldRange> {
        Vec::new()
    }
}

fn factory() -> InputHighlighterFactory {
    Rc::new(|lang| {
        Lang::parse(lang).map(|lang| {
            Box::new(Lexed {
                lang,
                spans: Vec::new(),
            }) as Box<dyn InputHighlighter>
        })
    })
}

/// Installs the app highlighter on `state` for `lang` ("http", "rhai" or "json"; anything
/// else is plain text).
pub(super) fn install(state: &mut EditorState, lang: &'static str, cx: &mut Context<EditorState>) {
    state.set_highlighter_factory(factory(), cx);
    state.set_highlighter(lang, cx);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    const REQ: &str =
        "GET /a?x=1 HTTP/1.1\nHost: h\nContent-Type: application/json\n\n{\"k\": 2, \"s\": \"v\"}";

    fn named<'a>(text: &'a str, spans: &[Span]) -> Vec<(&'a str, &'static str)> {
        spans.iter().map(|(r, n)| (&text[r.clone()], *n)).collect()
    }

    fn assert_sorted(text: &str, spans: &[Span]) {
        for w in spans.windows(2) {
            assert!(w[0].0.end <= w[1].0.start, "{:?} overlaps {:?}", w[0], w[1]);
        }
        for (r, _) in spans {
            assert!(
                text.is_char_boundary(r.start) && text.is_char_boundary(r.end),
                "{r:?} splits a character of {text:?}"
            );
        }
    }

    #[test]
    fn graphql_and_proto_keywords() {
        let q = "query { a } # x";
        assert_has(
            q,
            &lex(Lang::Graphql, q),
            &[("query", "keyword"), ("# x", "comment")],
        );
        let q = "query($id: ID) @live { b }";
        assert_has(
            q,
            &lex(Lang::Graphql, q),
            &[("$id", "variable"), ("@live", "attribute")],
        );
        let p = "message M {} // c";
        assert_has(
            p,
            &lex(Lang::Proto, p),
            &[("message", "keyword"), ("// c", "comment")],
        );
        let p = "rpc Hello(Req) returns (Rep);";
        assert_has(
            p,
            &lex(Lang::Proto, p),
            &[("rpc", "keyword"), ("returns", "keyword")],
        );
    }

    fn assert_has(text: &str, spans: &[Span], want: &[(&str, &str)]) {
        let named = named(text, spans);
        for w in want {
            assert!(named.contains(w), "{w:?} missing from {named:?}");
        }
    }

    #[test]
    fn http_head_and_json_body() {
        let spans = lex(Lang::Http, REQ);
        assert_sorted(REQ, &spans);
        assert!(spans.contains(&(0..3, "keyword")));
        assert_has(
            REQ,
            &spans,
            &[
                ("x", "attribute"),
                ("1", "string"),
                ("HTTP/1.1", "comment"),
                ("Host", "attribute"),
                ("\"k\"", "property"),
                ("2", "number"),
                ("\"v\"", "string"),
            ],
        );
    }

    #[test]
    fn start_line_keeps_leading_space_offsets() {
        let text = "  GET / HTTP/1.1\nHost: h\n\n";
        let spans = lex(Lang::Http, text);
        assert_sorted(text, &spans);
        assert!(spans.contains(&(2..5, "keyword")), "{spans:?}");
        let text = " HTTP/1.1é 200\n\n";
        let spans = lex(Lang::Http, text);
        assert_sorted(text, &spans);
        assert_has(text, &spans, &[("HTTP/1.1é", "comment"), ("200", "number")]);
    }

    #[test]
    fn invisibles_keep_the_body() {
        // A read-only message with non-printable characters shown (`message::view_text`).
        let text = "HTTP/1.1 200 OK␍␊\nContent-Type: application/json␍␊\n␍␊\n{\"k\": 2}";
        let spans = lex(Lang::Http, text);
        assert_sorted(text, &spans);
        assert_has(
            text,
            &spans,
            &[
                ("Content-Type", "attribute"),
                ("application/json", "string"),
                ("\"k\"", "property"),
                ("2", "number"),
            ],
        );
    }

    #[test]
    fn markers_win() {
        let text =
            "POST / HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\nq=§ab§&r=%s";
        let spans = lex(Lang::Http, text);
        assert_sorted(text, &spans);
        assert_has(text, &spans, &[("§ab§", "tag"), ("%s", "tag")]);
        for (r, n) in &spans {
            let s = &text[r.clone()];
            if *n != "tag" {
                assert!(!s.contains('§') && !s.contains("%s"), "{s:?} {n}");
            }
        }
    }

    #[test]
    fn html_and_script_bodies_use_syntect() {
        let html = "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<div class=\"a\">hi</div>\n<script>var x = 1;</script>\n";
        let spans = lex(Lang::Http, html);
        assert_sorted(html, &spans);
        assert_has(
            html,
            &spans,
            &[
                ("200", "number"),
                ("div", "tag"),
                ("class", "attribute"),
                ("var", "keyword"),
            ],
        );
        let js = "HTTP/1.1 200 OK\nContent-Type: application/javascript\n\nfunction f() { return 42; }\n";
        let spans = lex(Lang::Http, js);
        assert_sorted(js, &spans);
        assert_has(
            js,
            &spans,
            &[("function", "keyword"), ("f", "function"), ("42", "number")],
        );
        // Sniffed without a Content-Type.
        let sniffed = "HTTP/1.1 200 OK\n\n<?xml version=\"1.0\"?><a b=\"c\"/>";
        assert_has(sniffed, &lex(Lang::Http, sniffed), &[("a", "tag")]);
    }

    #[test]
    fn large_or_minified_script_bodies_highlight_head_only() {
        let head = "HTTP/1.1 200 OK\nContent-Type: application/javascript\n\n";
        for body in ["var a = 1;\n".repeat(4000), "var a=1;".repeat(400)] {
            let text = format!("{head}{body}");
            let spans = lex(Lang::Http, &text);
            assert_sorted(&text, &spans);
            assert!(
                spans.iter().all(|(r, _)| r.end <= head.len()),
                "body of {} bytes was highlighted",
                body.len()
            );
            assert_has(&text, &spans, &[("Content-Type", "attribute")]);
        }
    }

    #[test]
    fn rhai_tokens() {
        let text = "fn go(a) { let s = \"x\"; // c\n}";
        let spans = lex(Lang::Rhai, text);
        assert_sorted(text, &spans);
        assert_has(
            text,
            &spans,
            &[
                ("fn", "keyword"),
                ("let", "keyword"),
                ("go", "function"),
                ("a", "variable.parameter"),
                ("\"x\"", "string"),
                ("// c", "comment"),
            ],
        );
    }

    #[test]
    fn rhai_grammar_details() {
        let text = "/// doc\nlet m = #{ a: 1, \"b\": 0x_ff };\nm.a; m.len();\n\
            let f = |x, y| x + y;\nprint(`v=${m.a}\\n`);\nMAX; math::sqrt(1_000.5e3);\n\
            this ?? global::K; /* x /* y */ z */ 1..=2; a || b";
        let spans = lex(Lang::Rhai, text);
        assert_sorted(text, &spans);
        assert_has(
            text,
            &spans,
            &[
                ("/// doc", "comment.doc"),
                ("#{", "punctuation.bracket"),
                ("a", "property"),
                ("\"b\"", "property"),
                ("0x_ff", "number"),
                ("len", "function"),
                ("x", "variable.parameter"),
                ("y", "variable.parameter"),
                ("print", "function.builtin"),
                ("`v=", "string"),
                ("${", "punctuation.special"),
                ("\\n", "string.escape"),
                ("MAX", "constant"),
                ("math", "type"),
                ("sqrt", "function"),
                ("1_000.5e3", "number"),
                ("this", "variable.special"),
                ("??", "operator"),
                ("global", "variable.special"),
                ("/* x /* y */ z */", "comment"),
                ("..=", "operator"),
                ("||", "operator"),
            ],
        );
    }

    #[test]
    fn runs_cover_range() {
        let spans = lex(Lang::Http, REQ);
        let len = REQ.len();
        for (a, b) in [
            (0, len),
            (0, 1),
            (2, 9),
            (5, 40),
            (len - 3, len),
            (17, 17),
            (30, 64),
        ] {
            let runs = runs(&spans, a..b);
            let mut at = a;
            for (r, _) in &runs {
                assert_eq!(r.start, at);
                assert!(r.end > r.start);
                at = r.end;
            }
            assert_eq!(at, b.max(a));
        }
    }

    #[test]
    fn warmed_cache_is_reused_across_threads() {
        let body = "<article id=\"warm-cache-check\"><span>ok</span></article>\n";
        let html = format!("HTTP/1.1 200 OK\nContent-Type: text/html\n\n{body}");
        let warmed = std::thread::spawn({
            let html = html.clone();
            move || lex(Lang::Http, &html)
        })
        .join()
        .expect("worker thread");
        let cached = lex(Lang::Http, &html);
        assert_eq!(cached, warmed);
        assert_has(&html, &cached, &[("article", "tag"), ("id", "attribute")]);
        let count = PARSE_COUNTS
            .lock()
            .expect("highlight parse count lock")
            .get(&cache_key("html", body))
            .copied()
            .unwrap_or(0);
        assert_eq!(count, 1, "warmed entry should be parsed once");
    }

    #[test]
    fn cache_rejects_hash_collision_for_different_token_or_text() {
        let mut cache = Vec::new();
        let html_spans: Arc<[Span]> = Arc::from([(0..3, "tag")]);
        let xml_spans: Arc<[Span]> = Arc::from([(0..5, "attribute")]);
        let other_spans: Arc<[Span]> = Arc::from([(1..2, "string")]);

        cache_put(&mut cache, 7, "html", "<a>", Arc::clone(&html_spans));
        assert!(cache_get(&mut cache, 7, "xml", "<a>").is_none());
        assert!(cache_get(&mut cache, 7, "html", "<b>").is_none());
        assert_eq!(
            cache_get(&mut cache, 7, "html", "<a>").as_deref(),
            Some(html_spans.as_ref())
        );

        cache_put(&mut cache, 7, "xml", "<a>", Arc::clone(&xml_spans));
        cache_put(&mut cache, 7, "html", "<b>", Arc::clone(&other_spans));
        assert_eq!(
            cache_get(&mut cache, 7, "xml", "<a>").as_deref(),
            Some(xml_spans.as_ref())
        );
        assert_eq!(
            cache_get(&mut cache, 7, "html", "<b>").as_deref(),
            Some(other_spans.as_ref())
        );
        assert_eq!(
            cache_get(&mut cache, 7, "html", "<a>").as_deref(),
            Some(html_spans.as_ref())
        );
    }

    #[test]
    fn malformed_input_never_panics() {
        for text in [
            "{\"a",
            "\"",
            "<a b=\"",
            "<!--",
            "/* x",
            "GET",
            "§",
            "HTTP/1.1 2",
            "é§é§",
            "`${",
            "\"\\é\"",
            "fn (",
            "|x",
            "0x",
            "1e",
            "#!/x",
        ] {
            for lang in [Lang::Http, Lang::Json, Lang::Rhai] {
                assert_sorted(text, &lex(lang, text));
            }
        }
    }
}

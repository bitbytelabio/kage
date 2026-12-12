//! Proxy › HTTP history filtering: Burp-style settings (request type, MIME type, status class,
//! file extension) plus a search query with `key:value` terms.

use std::rc::Rc;

use kage_scope::ScopeRules;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use super::super::live::Row;
use super::super::traffic::{self, contains_ci};

/// What kind of content an exchange carries, from its Content-Type or extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::desktop) enum Mime {
    Html,
    Script,
    Json,
    Xml,
    Css,
    Images,
    Fonts,
    OtherText,
    OtherBinary,
    /// No Content-Type and no telling extension; never filtered out.
    Unknown,
}

/// The MIME classes the settings panel lists, in order.
pub(in crate::desktop) const MIMES: [(Mime, &str); 9] = [
    (Mime::Html, "HTML"),
    (Mime::Script, "Script"),
    (Mime::Json, "JSON"),
    (Mime::Xml, "XML"),
    (Mime::Css, "CSS"),
    (Mime::Images, "Images"),
    (Mime::Fonts, "Fonts"),
    (Mime::OtherText, "Other text"),
    (Mime::OtherBinary, "Other binary"),
];

/// The status classes the settings panel lists: label and first code.
pub(in crate::desktop) const STATUSES: [(&str, i32); 4] =
    [("2xx", 200), ("3xx", 300), ("4xx", 400), ("5xx", 500)];

pub(in crate::desktop) fn mime_class(ct: &str, url: &str) -> Mime {
    let ct = ct
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if ct.is_empty() {
        let ext = traffic::extension(traffic::path_query(url).0).to_ascii_lowercase();
        return match ext.as_str() {
            "css" => Mime::Css,
            "png" | "jpg" | "jpeg" | "gif" | "svg" | "ico" | "webp" | "bmp" | "avif" => {
                Mime::Images
            }
            "woff" | "woff2" | "ttf" | "otf" | "eot" => Mime::Fonts,
            "js" | "mjs" => Mime::Script,
            "json" => Mime::Json,
            "html" | "htm" => Mime::Html,
            "xml" => Mime::Xml,
            _ => Mime::Unknown,
        };
    }
    if ct.starts_with("image/") {
        Mime::Images
    } else if ct.starts_with("text/html") || ct.starts_with("application/xhtml") {
        Mime::Html
    } else if ct.contains("javascript") || ct.contains("ecmascript") {
        Mime::Script
    } else if ct.contains("json") {
        Mime::Json
    } else if ct.contains("xml") {
        Mime::Xml
    } else if ct.starts_with("text/css") {
        Mime::Css
    } else if ct.starts_with("font/") || ct.contains("font") {
        Mime::Fonts
    } else if ct.starts_with("text/") {
        Mime::OtherText
    } else {
        Mime::OtherBinary
    }
}

/// The settings panel's state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(in crate::desktop) struct FilterSettings {
    pub in_scope: bool,
    /// Hide exchanges without a response (`s == 0`).
    pub hide_empty: bool,
    /// Only exchanges with a query string, or a POST/PUT/PATCH body.
    pub params_only: bool,
    /// Shown MIME classes, indexed like [`MIMES`].
    pub mime: [bool; 9],
    /// Shown status classes, indexed like [`STATUSES`]; other codes are never status-filtered.
    pub status: [bool; 4],
    pub show_only: bool,
    pub show_only_ext: String,
    pub hide: bool,
    pub hide_ext: String,
    /// The search text is a regex.
    pub regex: bool,
    pub case: bool,
    /// Hide what the search text matches instead.
    pub negative: bool,
    /// The search text is a Rhai filter kaged runs over each exchange.
    pub rhai: bool,
}

impl Default for FilterSettings {
    fn default() -> Self {
        Self {
            in_scope: false,
            hide_empty: false,
            params_only: false,
            mime: MIMES.map(|(m, _)| !matches!(m, Mime::Css | Mime::Images | Mime::Fonts)),
            status: [true; 4],
            show_only: false,
            show_only_ext: "asp,aspx,jsp,php".into(),
            hide: false,
            hide_ext: "js,gif,jpg,png,css".into(),
            regex: false,
            case: false,
            negative: false,
            rhai: false,
        }
    }
}

/// `"js, .PNG css"` → `["js", "png", "css"]`.
fn ext_list(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .collect()
}

impl FilterSettings {
    /// One line describing what the settings hide, for the filter bar.
    pub(in crate::desktop) fn summary(&self) -> String {
        let mut parts = Vec::new();
        if self.in_scope {
            parts.push("In-scope only".to_owned());
        }
        if self.hide_empty {
            parts.push("Hiding items without responses".to_owned());
        }
        if self.params_only {
            parts.push("Parameterized only".to_owned());
        }
        let hidden_mimes: Vec<&str> = MIMES
            .iter()
            .zip(self.mime)
            .filter(|(_, on)| !on)
            .map(|((_, label), _)| *label)
            .collect();
        if !hidden_mimes.is_empty() {
            parts.push(format!("Hiding {}", hidden_mimes.join(", ")));
        }
        let hidden_status: Vec<&str> = STATUSES
            .iter()
            .zip(self.status)
            .filter(|(_, on)| !on)
            .map(|((label, _), _)| *label)
            .collect();
        if !hidden_status.is_empty() {
            parts.push(format!("Hiding {}", hidden_status.join(", ")));
        }
        let show = ext_list(&self.show_only_ext);
        if self.show_only && !show.is_empty() {
            parts.push(format!("Only .{}", show.join(", .")));
        }
        let hide = ext_list(&self.hide_ext);
        if self.hide && !hide.is_empty() {
            parts.push(format!("Hiding .{}", hide.join(", .")));
        }
        if parts.is_empty() {
            "Showing all items".to_owned()
        } else {
            parts.join(" · ")
        }
    }
}

/// A `len:` comparison.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Len {
    Gt(i64),
    Ge(i64),
    Lt(i64),
    Le(i64),
    Range(i64, i64),
    Eq(i64),
}

impl Len {
    fn parse(v: &str) -> Option<Self> {
        let num = |s: &str| s.trim().parse::<i64>().ok();
        if let Some(n) = v.strip_prefix(">=") {
            return num(n).map(Len::Ge);
        }
        if let Some(n) = v.strip_prefix("<=") {
            return num(n).map(Len::Le);
        }
        if let Some(n) = v.strip_prefix('>') {
            return num(n).map(Len::Gt);
        }
        if let Some(n) = v.strip_prefix('<') {
            return num(n).map(Len::Lt);
        }
        if let Some((a, b)) = v.split_once('-') {
            return Some(Len::Range(num(a)?, num(b)?));
        }
        num(v).map(Len::Eq)
    }

    fn matches(self, n: i64) -> bool {
        match self {
            Len::Gt(v) => n > v,
            Len::Ge(v) => n >= v,
            Len::Lt(v) => n < v,
            Len::Le(v) => n <= v,
            Len::Range(a, b) => (a..=b).contains(&n),
            Len::Eq(v) => n == v,
        }
    }
}

/// A `status:` value: `2xx`, `400-499` or `404`.
#[derive(Clone, Copy, Debug, PartialEq)]
struct StatusRange(i32, i32);

impl StatusRange {
    fn parse(v: &str) -> Option<Self> {
        let v = v.to_ascii_lowercase();
        if let Some(d) = v.strip_suffix("xx")
            && d.len() == 1
            && let Ok(d) = d.parse::<i32>()
        {
            return Some(StatusRange(d * 100, d * 100 + 99));
        }
        if let Some((a, b)) = v.split_once('-') {
            return Some(StatusRange(a.parse().ok()?, b.parse().ok()?));
        }
        let n = v.parse().ok()?;
        Some(StatusRange(n, n))
    }
}

/// The value list of one field term (comma-separated values are ORed).
#[derive(Clone, Debug, PartialEq)]
enum Field {
    Host(Vec<String>),
    Method(Vec<String>),
    Status(Vec<StatusRange>),
    Ext(Vec<String>),
    Mime(Vec<String>),
    Tag(Vec<String>),
    Path(Vec<String>),
    Url(Vec<String>),
    Len(Vec<Len>),
}

#[derive(Clone, Debug, PartialEq)]
struct Term {
    negate: bool,
    field: Field,
}

impl Term {
    fn parse(token: &str) -> Option<Self> {
        let (negate, body) = match token.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, token),
        };
        let (key, value) = body.split_once(':')?;
        if value.is_empty() {
            return None;
        }
        let values = || -> Vec<String> {
            value
                .split(',')
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let parsed = |f: fn(&str) -> Option<_>| value.split(',').map(f).collect::<Option<Vec<_>>>();
        let field = match key.to_ascii_lowercase().as_str() {
            "host" => Field::Host(values()),
            "method" => Field::Method(values()),
            "status" => Field::Status(parsed(StatusRange::parse)?),
            "ext" => Field::Ext(
                values()
                    .into_iter()
                    .map(|e| e.trim_start_matches('.').to_owned())
                    .collect(),
            ),
            "mime" => Field::Mime(values()),
            "tag" => Field::Tag(values()),
            "path" => Field::Path(values()),
            "url" => Field::Url(values()),
            "len" => Field::Len(
                value
                    .split(',')
                    .map(Len::parse)
                    .collect::<Option<Vec<_>>>()?,
            ),
            _ => return None,
        };
        Some(Term { negate, field })
    }

    fn matches(&self, row: &Row) -> bool {
        let any = |vals: &[String], hay: &str| vals.iter().any(|v| contains_ci(hay, v));
        let hit = match &self.field {
            Field::Host(v) => any(v, traffic::host_of(&row.url)),
            Field::Method(v) => v.iter().any(|m| m.eq_ignore_ascii_case(&row.m)),
            Field::Status(v) => v.iter().any(|r| (r.0..=r.1).contains(&row.s)),
            Field::Ext(v) => {
                let ext = traffic::extension(traffic::path_query(&row.url).0);
                v.iter().any(|e| e.eq_ignore_ascii_case(ext))
            }
            Field::Mime(v) => any(v, &row.ct),
            Field::Tag(v) => any(v, &row.tag),
            Field::Path(v) => any(v, traffic::path_query(&row.url).0),
            Field::Url(v) => any(v, &row.url),
            Field::Len(v) => v.iter().any(|l| l.matches(row.len)),
        };
        hit != self.negate
    }
}

/// A parsed search query: field terms (ANDed) and the remaining free text.
#[derive(Clone, Debug, Default, PartialEq)]
pub(in crate::desktop) struct Query {
    terms: Vec<Term>,
    text: String,
}

/// Splits on whitespace; `"` toggles quoting and is removed.
fn tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    for c in input.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                any = false;
            }
            c => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub(in crate::desktop) fn parse(input: &str) -> Query {
    let mut q = Query::default();
    let mut text = Vec::new();
    for token in tokens(input) {
        match Term::parse(&token) {
            Some(t) => q.terms.push(t),
            None => text.push(token),
        }
    }
    q.text = text.join(" ");
    q
}

/// A compiled filter over history rows.
pub(in crate::desktop) type Filter = Box<dyn Fn(&Row) -> bool>;

enum Text {
    None,
    Plain { needle: String, case: bool },
    Regex(Regex),
}

impl Text {
    fn matches(&self, row: &Row) -> bool {
        let one = |hay: &str| match self {
            Text::None => true,
            Text::Plain { needle, case: true } => hay.contains(needle.as_str()),
            Text::Plain {
                needle,
                case: false,
            } => contains_ci(hay, needle),
            Text::Regex(re) => re.is_match(hay),
        };
        one(&row.url) || one(&row.ct)
    }
}

/// The last line of a regex error (`unclosed group`): syntax errors print the pattern with a
/// caret above it, which a one-line banner cannot show.
fn regex_reason(e: &regex::Error) -> String {
    let text = e.to_string();
    let last = text.lines().last().unwrap_or_default();
    last.strip_prefix("error: ").unwrap_or(last).to_owned()
}

/// Compiles `settings` and `query` once; the returned closure only matches.
pub(in crate::desktop) fn build(
    settings: &FilterSettings,
    query: &str,
    scope: Option<Rc<ScopeRules>>,
) -> Result<Filter, String> {
    let Query { terms, text } = parse(query);
    let text = if text.is_empty() {
        Text::None
    } else if settings.regex {
        Text::Regex(
            RegexBuilder::new(&text)
                .case_insensitive(!settings.case)
                .size_limit(1 << 20)
                .build()
                .map_err(|e| format!("Invalid regex: {}.", regex_reason(&e)))?,
        )
    } else {
        Text::Plain {
            needle: text,
            case: settings.case,
        }
    };
    let negative = settings.negative && !matches!(text, Text::None);
    let s = settings.clone();
    let show = ext_list(&s.show_only_ext);
    let hide = ext_list(&s.hide_ext);
    Ok(Box::new(move |row: &Row| {
        if s.in_scope
            && !scope
                .as_ref()
                .is_none_or(|r| !r.has_includes() || r.url_in(&row.url))
        {
            return false;
        }
        if s.hide_empty && row.s == 0 {
            return false;
        }
        if s.params_only
            && traffic::path_query(&row.url).1.is_empty()
            && !["POST", "PUT", "PATCH"]
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&row.m))
        {
            return false;
        }
        let mime = mime_class(&row.ct, &row.url);
        if let Some(i) = MIMES.iter().position(|(m, _)| *m == mime)
            && !s.mime[i]
        {
            return false;
        }
        if (200..600).contains(&row.s) && !s.status[(row.s / 100 - 2) as usize] {
            return false;
        }
        let ext = traffic::extension(traffic::path_query(&row.url).0);
        if s.show_only && !show.is_empty() && !show.iter().any(|e| e.eq_ignore_ascii_case(ext)) {
            return false;
        }
        if s.hide && hide.iter().any(|e| e.eq_ignore_ascii_case(ext)) {
            return false;
        }
        if !terms.iter().all(|t| t.matches(row)) {
            return false;
        }
        text.matches(row) != negative
    }))
}

#[cfg(test)]
mod tests {
    use kage_scope::ScopeFile;

    use super::*;

    fn row(m: &str, url: &str, s: i32, ct: &str, len: i64) -> Row {
        Row {
            m: m.into(),
            url: url.into(),
            s,
            ct: ct.into(),
            len,
            ..Row::default()
        }
    }

    fn keeps(settings: &FilterSettings, query: &str, r: &Row) -> bool {
        build(settings, query, None).expect("filter")(r)
    }

    #[test]
    fn mime_classes() {
        assert_eq!(mime_class("text/html; charset=utf-8", ""), Mime::Html);
        assert_eq!(mime_class("application/javascript", ""), Mime::Script);
        assert_eq!(mime_class("", "https://a/x.woff2"), Mime::Fonts);
        assert_eq!(mime_class("image/svg+xml", ""), Mime::Images);
        assert_eq!(
            mime_class("application/octet-stream", ""),
            Mime::OtherBinary
        );
        assert_eq!(mime_class("", "https://a/api"), Mime::Unknown);
    }

    #[test]
    fn defaults_hide_css_and_keep_html() {
        let d = FilterSettings::default();
        assert!(!keeps(
            &d,
            "",
            &row("GET", "https://a/s", 200, "text/css", 1)
        ));
        assert!(keeps(
            &d,
            "",
            &row("GET", "https://a/", 200, "text/html", 1)
        ));
        assert!(
            keeps(&d, "", &row("GET", "https://a/api", 0, "", 0)),
            "Unknown always passes"
        );
        assert_eq!(d.summary(), "Hiding CSS, Images, Fonts");
    }

    #[test]
    fn field_terms() {
        let d = FilterSettings::default();
        let q = "status:4xx -method:GET host:api";
        assert!(keeps(&d, q, &row("POST", "https://api.x/a", 404, "", 0)));
        assert!(!keeps(&d, q, &row("GET", "https://api.x/a", 404, "", 0)));
        assert!(keeps(
            &d,
            "len:>100",
            &row("GET", "https://a/", 200, "", 200)
        ));
        assert!(!keeps(
            &d,
            "len:>100",
            &row("GET", "https://a/", 200, "", 50)
        ));
        assert!(keeps(
            &d,
            "status:200-299,500",
            &row("GET", "https://a/", 500, "", 0)
        ));
        assert_eq!(
            parse("len:big").text,
            "len:big",
            "an unparsable len is free text"
        );
        assert_eq!(parse("http://a.b/c").text, "http://a.b/c");
        assert_eq!(parse("-word").text, "-word");
        let q = parse(r#"path:"/a b" x"#);
        assert_eq!(q.terms[0].field, Field::Path(vec!["/a b".into()]));
        assert_eq!(q.text, "x");
        assert!(keeps(
            &d,
            r#"path:"/a b""#,
            &row("GET", "https://h/a b", 200, "", 0)
        ));
    }

    #[test]
    fn regex_case_negative() {
        let mut s = FilterSettings::default();
        let r = row("GET", "https://a/Login", 200, "text/html", 0);
        assert!(keeps(&s, "login", &r));
        s.case = true;
        assert!(!keeps(&s, "login", &r));
        s.regex = true;
        assert!(keeps(&s, "L.g+in$", &r));
        s.case = false;
        assert!(keeps(&s, "^HTTPS://A/LOGIN$", &r));
        s.negative = true;
        assert!(!keeps(&s, "login", &r));
        assert!(keeps(&s, "", &r), "negative needs text");
        assert_eq!(
            build(&s, "(", None).err().as_deref(),
            Some("Invalid regex: unclosed group.")
        );
    }

    #[test]
    fn in_scope_uses_includes() {
        let s = FilterSettings {
            in_scope: true,
            ..FilterSettings::default()
        };
        let rules = ScopeRules::parse(&ScopeFile {
            include: vec!["example.com".into()],
            ..ScopeFile::default()
        })
        .expect("rules");
        let f = build(&s, "", Some(Rc::new(rules))).expect("filter");
        assert!(f(&row("GET", "https://example.com/", 200, "text/html", 0)));
        assert!(!f(&row("GET", "https://other.org/", 200, "text/html", 0)));
        let open = ScopeRules::parse(&ScopeFile::default()).expect("rules");
        let f = build(&s, "", Some(Rc::new(open))).expect("filter");
        assert!(f(&row("GET", "https://other.org/", 200, "text/html", 0)));
    }

    #[test]
    fn extension_lists() {
        let mut s = FilterSettings {
            show_only: true,
            ..FilterSettings::default()
        };
        assert!(keeps(
            &s,
            "",
            &row("GET", "https://a/x.php", 200, "text/html", 0)
        ));
        assert!(!keeps(
            &s,
            "",
            &row("GET", "https://a/x", 200, "text/html", 0)
        ));
        s.show_only = false;
        s.hide = true;
        s.hide_ext = ".JS, png".into();
        assert!(!keeps(&s, "", &row("GET", "https://a/x.js", 200, "", 0)));
        assert!(keeps(
            &s,
            "",
            &row("GET", "https://a/x.php", 200, "text/html", 0)
        ));
        assert!(s.summary().ends_with("Hiding .js, .png"));
    }
}

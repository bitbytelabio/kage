//! Proxy › HTTP history filtering: Burp-style settings (request type, MIME type, status class,
//! file extension) as terms of the shared query language (`kage_query`), ANDed with what the
//! user types.

use std::rc::Rc;

use kage_query::{Query, TextOpts, Tri};
use kage_scope::ScopeRules;
use serde::{Deserialize, Serialize};

use super::super::{live::Row, widgets::Help};
use kage_query::mime::{MIMES, Mime};

/// The status classes the settings panel lists: label and first code.
pub(in crate::desktop) const STATUSES: [(&str, i32); 4] =
    [("2xx", 200), ("3xx", 300), ("4xx", 400), ("5xx", 500)];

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
    /// Search text also searches request and response heads and bodies (kaged checks those).
    pub deep: bool,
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
            deep: false,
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

    /// The settings as query terms, ANDed before the search text.
    pub(in crate::desktop) fn query(&self) -> String {
        let mut terms: Vec<String> = Vec::new();
        if self.hide_empty {
            terms.push("-status:0".into());
        }
        if self.params_only {
            terms.push("params:yes".into());
        }
        let hidden: Vec<&str> = MIMES
            .iter()
            .zip(self.mime)
            .filter(|(_, on)| !on)
            .map(|((m, _), _)| m.name())
            .collect();
        if !hidden.is_empty() {
            terms.push(format!("-class:{}", hidden.join(",")));
        }
        let hidden: Vec<&str> = STATUSES
            .iter()
            .zip(self.status)
            .filter(|(_, on)| !on)
            .map(|((label, _), _)| *label)
            .collect();
        if !hidden.is_empty() {
            terms.push(format!("-status:{}", hidden.join(",")));
        }
        let show = ext_list(&self.show_only_ext);
        if self.show_only && !show.is_empty() {
            terms.push(format!("ext:{}", show.join(",")));
        }
        let hide = ext_list(&self.hide_ext);
        if self.hide && !hide.is_empty() {
            terms.push(format!("-ext:{}", hide.join(",")));
        }
        terms.join(" ")
    }

    pub(in crate::desktop) fn text_opts(&self) -> TextOpts {
        TextOpts {
            regex: self.regex,
            case: self.case,
            negative: self.negative,
            deep: self.deep,
        }
    }
}

/// The settings' terms (`gates`) ANDed with what the user typed.
pub(in crate::desktop) fn combine(gates: &str, user: &str) -> String {
    let (gates, user) = (gates.trim(), user.trim());
    match (gates.is_empty(), user.is_empty()) {
        (_, true) => gates.to_owned(),
        (true, false) => user.to_owned(),
        (false, false) => format!("{gates} ({user})"),
    }
}

/// The filter bar's help: the query syntax and keys.
pub(in crate::desktop) static QUERY_HELP: Help = Help {
    title: "Filter syntax",
    text: &[
        "Words match URL, method, MIME type, tag, note and tool.",
        "Combine terms with AND (or a space), OR, NOT or -term, and ( ). Commas OR values: method:GET,POST.",
        "A value is plain text or /regex/; quote values with spaces or ( ).",
        "Header and body keys are checked by kaged.",
    ],
    terms: &[
        ("host: path: url: query:", "URL parts"),
        ("method:", "Request method"),
        ("status:4xx,500", "Status codes or classes"),
        ("ext:php", "Path extension"),
        ("mime: class:json", "MIME type, content class"),
        (
            "tag: tool:proxy",
            "Source tag; tool (origin) that recorded it",
        ),
        ("len:>1000", "Response length, with < or >"),
        ("id: parent:", "Row id; parent row id"),
        ("params:yes edited:yes", "Has parameters; was edited"),
        ("proto:2 ip:10.0. tls:yes", "HTTP version, server IP, TLS"),
        ("hl:red|any|none", "Row highlight"),
        ("note:text|any|none", "Row note"),
        (
            "req: resp:",
            "Request (URL, headers, body); response (headers, body)",
        ),
        (
            "body: header:",
            "Either side's bodies; either side's headers",
        ),
        ("reqbody: respbody: reqheader: respheader:", "One side only"),
        ("any:", "Everything"),
    ],
    example: Some("status:5xx path:/api/ -tool:scanner"),
};

/// A view's own row condition (Proxy's in-scope and extension gates, …).
type Gate = Box<dyn Fn(&Row) -> bool>;

/// A compiled filter over history rows: a gate (view-specific), the query, and the query
/// again for kaged when it has header or body terms the rows here cannot answer.
pub(in crate::desktop) struct Filter {
    gate: Option<Gate>,
    query: Option<Rc<Query>>,
    /// `q` and `q_opts` of `history.query`, when the query reads heads or bodies.
    pub(in crate::desktop) remote: Option<(String, TextOpts)>,
}

impl Filter {
    /// Keeps every row.
    pub(in crate::desktop) fn all() -> Self {
        Self {
            gate: None,
            query: None,
            remote: None,
        }
    }

    pub(in crate::desktop) fn gate(f: impl Fn(&Row) -> bool + 'static) -> Self {
        Self {
            gate: Some(Box::new(f)),
            ..Self::all()
        }
    }

    /// Also requires `f`.
    pub(in crate::desktop) fn and_gate(self, f: impl Fn(&Row) -> bool + 'static) -> Self {
        let gate: Gate = match self.gate {
            Some(g) => Box::new(move |r| g(r) && f(r)),
            None => Box::new(f),
        };
        Self {
            gate: Some(gate),
            ..self
        }
    }

    /// The verdict from what the row carries: header and body terms stay unknown.
    pub(in crate::desktop) fn local(&self, r: &Row) -> Tri {
        if self.gate.as_ref().is_some_and(|g| !g(r)) {
            return Tri::No;
        }
        self.query
            .as_ref()
            .map_or(Tri::Yes, |q| q.eval(r, &mut |_| None))
    }

    /// Whether highlights or notes change verdicts.
    pub(in crate::desktop) fn uses_annotations(&self) -> bool {
        self.query.as_ref().is_some_and(|q| q.uses_annotations())
    }
}

/// Compiles `settings` and `user` once; the filter only matches.
pub(in crate::desktop) fn build(
    settings: &FilterSettings,
    user: &str,
    scope: Option<Rc<ScopeRules>>,
) -> Result<Filter, String> {
    let mut filter = build_query(&combine(&settings.query(), user), settings.text_opts())?;
    if settings.in_scope
        && let Some(rules) = scope.filter(|r| r.has_includes())
    {
        filter = filter.and_gate(move |r| rules.url_in(&r.url));
    }
    Ok(filter)
}

/// A filter from typed text alone (Logger): no settings, default matching.
pub(in crate::desktop) fn build_text(user: &str) -> Result<Filter, String> {
    build_query(user.trim(), TextOpts::default())
}

fn build_query(text: &str, opts: TextOpts) -> Result<Filter, String> {
    let query = Query::parse(text, opts)?;
    let remote = (!query.deep().is_empty()).then(|| (text.to_owned(), opts));
    Ok(Filter {
        gate: None,
        query: (!query.is_empty()).then(|| Rc::new(query)),
        remote,
    })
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
        build(settings, query, None).expect("filter").local(r) == Tri::Yes
    }

    #[test]
    fn settings_become_query_terms() {
        let d = FilterSettings::default();
        assert_eq!(d.query(), "-class:css,image,font");
        let exts = FilterSettings {
            show_only: true,
            hide: true,
            ..FilterSettings::default()
        };
        assert_eq!(
            exts.query(),
            "-class:css,image,font ext:asp,aspx,jsp,php -ext:js,gif,jpg,png,css"
        );
        let gates = FilterSettings {
            hide_empty: true,
            params_only: true,
            status: [true, false, true, false],
            ..FilterSettings::default()
        };
        assert_eq!(
            gates.query(),
            "-status:0 params:yes -class:css,image,font -status:3xx,5xx"
        );
        assert_eq!(combine("a b", ""), "a b");
        assert_eq!(combine("", " x "), "x");
        assert_eq!(combine("a", "x OR y"), "a (x OR y)");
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
        assert!(
            keeps(
                &d,
                "host:a OR x",
                &row("GET", "https://a/", 200, "text/html", 1)
            ),
            "the user's OR stays inside its parentheses"
        );
        assert!(!keeps(
            &d,
            "host:a OR x",
            &row("GET", "https://a/s", 200, "text/css", 1)
        ));
        assert_eq!(d.summary(), "Hiding CSS, Images, Fonts");
    }

    #[test]
    fn body_terms_go_to_kaged() {
        let d = FilterSettings::default();
        let f = build(&d, "resp:token", None).expect("filter");
        let (q, _) = f.remote.as_ref().expect("a remote query");
        assert_eq!(q, "-class:css,image,font (resp:token)");
        assert_eq!(f.local(&row("GET", "https://a/", 200, "", 0)), Tri::Unknown);
        assert_eq!(f.local(&row("GET", "https://a/x.css", 200, "", 0)), Tri::No);
        assert!(build(&d, "host:a", None).expect("filter").remote.is_none());
        let deep = FilterSettings {
            deep: true,
            ..FilterSettings::default()
        };
        assert!(build(&deep, "word", None).expect("filter").remote.is_some());
        assert!(build_text("(").is_err());
        assert!(build_text("hl:red").expect("filter").uses_annotations());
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
        assert_eq!(
            f.local(&row("GET", "https://example.com/", 200, "text/html", 0)),
            Tri::Yes
        );
        assert_eq!(
            f.local(&row("GET", "https://other.org/", 200, "text/html", 0)),
            Tri::No
        );
        let open = ScopeRules::parse(&ScopeFile::default()).expect("rules");
        let f = build(&s, "", Some(Rc::new(open))).expect("filter");
        assert_eq!(
            f.local(&row("GET", "https://other.org/", 200, "text/html", 0)),
            Tri::Yes
        );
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

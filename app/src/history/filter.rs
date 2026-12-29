//! Proxy › HTTP history filtering: the settings ([`FilterSettings`], as query terms) ANDed
//! with what the user types, compiled against history rows and the view's own gates.

use std::rc::Rc;

use kage_query::filter::{FilterSettings, combine};
use kage_query::{Query, TextOpts, Tri};
use kage_scope::ScopeRules;

use super::super::{live::Row, widgets::Help};

/// The filter bar's help: the query syntax and keys.
pub(in crate::desktop) static QUERY_HELP: Help = Help {
    title: "Filter syntax",
    text: &[
        "Words match URL, method, MIME type, tag, note and tool.",
        "Combine terms with AND (or a space), OR, NOT or -term, and ( ). Commas OR values: method:GET,POST.",
        "A value is plain text, /regex/ or /regex/ with the flags i, s, m; quote values with spaces.",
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
        ("params:yes", "Has parameters"),
        (
            "edited:yes|req|resp",
            "Edited by Intercept, a rule or a hook; one side only",
        ),
        (
            "dropped:yes|req|resp",
            "The server never got the request, or the client the response",
        ),
        (
            "original:text",
            "An edited request as the client sent it (checked by kaged)",
        ),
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
    fn edited_and_dropped_sides_are_read_from_rows() {
        let row = |json: &str| serde_json::from_str::<Row>(json).expect("a history.ls row");
        let dropped = row(r#"{"id":"1","s":0,"edited":"req","dropped":"req"}"#);
        let answered = row(r#"{"id":"2","edited":"req,resp","original_only":"req"}"#);
        let plain = row(r#"{"id":"3","s":200}"#);
        for (query, kept) in [
            ("edited:req", [true, true, false]),
            ("edited:resp", [false, true, false]),
            ("dropped:yes", [true, false, false]),
            ("edited:no", [false, false, true]),
        ] {
            let f = build_text(query).expect("filter");
            let got = [&dropped, &answered, &plain].map(|r| f.local(r) == Tri::Yes);
            assert_eq!(got, kept, "{query}");
        }
        let f = build_text("original:token").expect("filter");
        assert!(f.remote.is_some(), "kaged reads the original");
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
}

//! Flow filters: a Rhai expression (or `fn filter(f)`) that decides whether a flow matches.
//!
//! The script sees one read-only object map `f`:
//!
//! - `f.phase`: `"request"`, `"response"` or `"ws"`; `f.tag` (traffic source), `f.origin`;
//! - `f.method`, `f.url`, `f.scheme`, `f.host`, `f.port`, `f.path`, `f.query`;
//! - `f.req_headers` / `f.resp_headers`: maps of lower-case name to the values joined by `", "`;
//! - `f.req_body` / `f.resp_body`: lossy UTF-8 text (at most 1 MiB), `""` when absent;
//! - `f.status` (`0` before a response), `f.content_type` (response);
//! - WebSocket messages: `f.ws_from_client`, `f.ws_binary`, `f.ws_text`.
//!
//! A bare expression is wrapped as `fn filter(f) { … }`, so `f.method == "POST" &&
//! f.path.starts_with("/api/")` works as is; a source may define `fn filter(f)` itself to use
//! helper functions. Anything but `true` (including an error or a timeout) is no match. The
//! helpers of tamper hooks (`regex_is_match`, `json_decode`, `jwt_decode`, …) are available.

use std::sync::Arc;
use std::time::Instant;

use rhai::{AST, CallFnOptions, Dynamic, Map, Scope};

use crate::engine::{BudgetGuard, ENGINE, MAX_DATA_BYTES, Tripped};
use crate::{CompileError, MAX_SOURCE_BYTES, RunError};

const ENTRY: &str = "filter";

/// One flow as a filter sees it. Absent parts stay empty.
#[derive(Debug, Clone, Default)]
pub struct FilterInput<'a> {
    pub phase: &'a str,
    pub tag: &'a str,
    pub origin: &'a str,
    pub method: &'a str,
    /// Absolute URL.
    pub url: &'a str,
    /// Header name and value pairs, in any case.
    pub req_headers: &'a [(String, String)],
    pub req_body: &'a [u8],
    pub status: i64,
    pub resp_headers: &'a [(String, String)],
    pub resp_body: &'a [u8],
    /// A WebSocket message: `(from_client, binary, payload)`.
    pub ws: Option<(bool, bool, &'a [u8])>,
}

/// A compiled filter. Cheap to clone; runs on any thread.
#[derive(Clone, Debug)]
pub struct Filter {
    ast: Arc<AST>,
    source: Arc<str>,
}

impl Filter {
    /// Compiles `source`: a script defining `fn filter(f)`, or a bare expression.
    pub fn compile(source: &str) -> Result<Filter, CompileError> {
        let src = source.trim();
        if src.is_empty() || src.len() > MAX_SOURCE_BYTES {
            return Err(CompileError::SourceLength);
        }
        let defines = |ast: &AST| {
            ast.iter_functions()
                .any(|f| f.name == ENTRY && f.params.len() == 1)
        };
        let ast = match ENGINE.compile(src) {
            Ok(ast) if defines(&ast) => ast.clone_functions_only(),
            _ => {
                let wrapped = format!("fn {ENTRY}(f) {{\n{src}\n}}");
                let ast = ENGINE.compile(&wrapped)?.clone_functions_only();
                if !defines(&ast) {
                    return Err(CompileError::MissingEntry {
                        phase: "filter",
                        entry: ENTRY,
                    });
                }
                ast
            }
        };
        Ok(Filter {
            ast: Arc::new(ast),
            source: Arc::from(src),
        })
    }

    /// The source as compiled.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Whether the source reads a body (`req_body`, `resp_body` or `ws_text`); callers may skip
    /// loading bodies otherwise.
    pub fn reads_bodies(&self) -> bool {
        self.source.contains("body") || self.source.contains("ws_text")
    }

    /// Runs the filter on `input` until it returns or `deadline` passes. `Ok(true)` only when
    /// the script returned `true`.
    pub fn matches(
        &self,
        input: &FilterInput<'_>,
        deadline: Option<Instant>,
    ) -> Result<bool, RunError> {
        let f = flow_map(input);
        let budget = BudgetGuard::enter(deadline);
        let out = ENGINE.call_fn_with_options::<Dynamic>(
            CallFnOptions::new().eval_ast(false).rewind_scope(true),
            &mut Scope::new(),
            &self.ast,
            ENTRY,
            (Dynamic::from_map(f),),
        );
        match budget.tripped() {
            Some(Tripped::Timeout) => Err(RunError::Timeout),
            Some(Tripped::StepLimit) => Err(RunError::StepLimit),
            None => Ok(out?.as_bool().unwrap_or(false)),
        }
    }
}

/// A body's first [`MAX_DATA_BYTES`] as text in its charset.
fn text(content_type: &str, b: &[u8]) -> Dynamic {
    let b = &b[..b.len().min(MAX_DATA_BYTES)];
    Dynamic::from(kage_charset::decode(content_type, b).into_owned())
}

/// A WebSocket text payload's first [`MAX_DATA_BYTES`] (UTF-8, RFC 6455).
fn utf8_text(b: &[u8]) -> Dynamic {
    let b = &b[..b.len().min(MAX_DATA_BYTES)];
    Dynamic::from(String::from_utf8_lossy(b).into_owned())
}

fn headers(h: &[(String, String)]) -> Map {
    let mut m = Map::new();
    for (k, v) in h {
        let key = k.to_ascii_lowercase();
        match m.get_mut(key.as_str()) {
            Some(prev) => {
                let joined = format!("{}, {v}", prev.clone().into_string().unwrap_or_default());
                *prev = Dynamic::from(joined);
            }
            None => {
                m.insert(key.into(), Dynamic::from(v.clone()));
            }
        }
    }
    m
}

fn flow_map(i: &FilterInput<'_>) -> Map {
    let mut m = Map::new();
    let mut put = |k: &str, v: Dynamic| {
        m.insert(k.into(), v);
    };
    put("phase", i.phase.into());
    put("tag", i.tag.into());
    put("origin", i.origin.into());
    put("method", i.method.into());
    put("url", i.url.into());
    let parsed = url::Url::parse(i.url).ok();
    let (scheme, host, port, path, query) = match &parsed {
        Some(u) => (
            u.scheme().to_owned(),
            u.host_str().unwrap_or_default().to_ascii_lowercase(),
            i64::from(u.port_or_known_default().unwrap_or(0)),
            u.path().to_owned(),
            u.query().unwrap_or_default().to_owned(),
        ),
        None => Default::default(),
    };
    put("scheme", scheme.into());
    put("host", host.into());
    put("port", port.into());
    put("path", path.into());
    put("query", query.into());
    put("req_headers", Dynamic::from_map(headers(i.req_headers)));
    let req_ct = i
        .req_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map_or("", |(_, v)| v.as_str());
    put("req_body", text(req_ct, i.req_body));
    put("status", i.status.into());
    let ct = i
        .resp_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    put("resp_headers", Dynamic::from_map(headers(i.resp_headers)));
    put("resp_body", text(&ct, i.resp_body));
    put("content_type", ct.into());
    let (from_client, binary, payload) = i.ws.unwrap_or((false, false, &[]));
    put("ws_from_client", from_client.into());
    put("ws_binary", binary.into());
    put("ws_text", utf8_text(payload));
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input<'a>(h: &'a [(String, String)]) -> FilterInput<'a> {
        FilterInput {
            phase: "request",
            tag: "agent-1",
            method: "POST",
            url: "https://API.example.com/api/users?id=7",
            req_headers: h,
            req_body: br#"{"role":"admin"}"#,
            ..FilterInput::default()
        }
    }

    #[test]
    fn expressions_and_functions_match_flows() {
        let h = vec![("Content-Type".to_owned(), "application/json".to_owned())];
        let i = input(&h);
        let yes = [
            r#"f.method == "POST" && f.path.starts_with("/api/")"#,
            r#"f.host == "api.example.com" && f.port == 443 && f.query == "id=7""#,
            r#"f.req_headers["content-type"].contains("json")"#,
            r#"json_decode(f.req_body).role == "admin""#,
            r#"regex_is_match("users", f.url)"#,
            "fn is_api(p) { p.starts_with(\"/api\") }\nfn filter(f) { is_api(f.path) }",
        ];
        for src in yes {
            let flt = Filter::compile(src).unwrap_or_else(|e| panic!("{src}: {e}"));
            assert_eq!(flt.matches(&i, None), Ok(true), "{src}");
        }
        for src in [r#"f.method == "GET""#, "42", r#"f.status >= 400"#] {
            assert_eq!(
                Filter::compile(src).unwrap().matches(&i, None),
                Ok(false),
                "{src}"
            );
        }
        assert!(
            Filter::compile(r#"f.req_body.contains("x")"#)
                .unwrap()
                .reads_bodies()
        );
        assert!(!Filter::compile("f.host == \"a\"").unwrap().reads_bodies());
    }

    #[test]
    fn bad_sources_and_runaway_scripts_fail() {
        assert!(Filter::compile("").is_err());
        assert!(Filter::compile("f.method ==").is_err());
        let h = Vec::new();
        let spin = Filter::compile("let n = 0; loop { n += 1; }").unwrap();
        assert_eq!(spin.matches(&input(&h), None), Err(RunError::StepLimit));
        let unknown = Filter::compile("nope_fn(f)").unwrap();
        assert!(unknown.matches(&input(&h), None).is_err());
    }
}

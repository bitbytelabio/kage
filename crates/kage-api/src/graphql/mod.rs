//! GraphQL request building and the introspection, fingerprint and recovery helpers. Runs over
//! any [`Transport`].

pub mod fingerprint;
pub mod introspection;
pub mod recover;

use std::str::FromStr;

use serde_json::{Map, Value, json};
use url::Url;

use crate::http::{HttpRequest, Transport};

/// How an operation is carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GqlTransport {
    /// `POST` with an `application/json` body.
    PostJson,
    /// `GET` with `query`, `variables`, `operationName` in the query string.
    Get,
    /// `POST` with an `application/x-www-form-urlencoded` body.
    PostForm,
    /// `POST` of a JSON array of operations.
    Batch,
}

impl GqlTransport {
    pub fn name(self) -> &'static str {
        match self {
            Self::PostJson => "post-json",
            Self::Get => "get",
            Self::PostForm => "post-form",
            Self::Batch => "batch",
        }
    }
}

impl FromStr for GqlTransport {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "post-json" => Ok(Self::PostJson),
            "get" => Ok(Self::Get),
            "post-form" => Ok(Self::PostForm),
            "batch" => Ok(Self::Batch),
            other => Err(format!(
                "unknown transport {other} (post-json, get, post-form, batch)"
            )),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Operation {
    pub query: String,
    pub variables: Option<Value>,
    pub operation_name: Option<String>,
}

impl Operation {
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            ..Self::default()
        }
    }

    fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("query".into(), Value::String(self.query.clone()));
        if let Some(v) = &self.variables {
            m.insert("variables".into(), v.clone());
        }
        if let Some(n) = &self.operation_name {
            m.insert("operationName".into(), Value::String(n.clone()));
        }
        Value::Object(m)
    }

    fn params(&self) -> Vec<(&'static str, String)> {
        let mut p = vec![("query", self.query.clone())];
        if let Some(v) = &self.variables {
            p.push(("variables", v.to_string()));
        }
        if let Some(n) = &self.operation_name {
            p.push(("operationName", n.clone()));
        }
        p
    }
}

/// Builds the HTTP request for `ops` (one operation unless `t` is [`GqlTransport::Batch`]);
/// `content-type` and `content-length` of `base_headers` are replaced.
pub fn build_request(
    url: &str,
    base_headers: &[(String, String)],
    t: GqlTransport,
    ops: &[Operation],
) -> Result<HttpRequest, String> {
    let op = ops.first().ok_or("no GraphQL operation")?;
    if ops.len() > 1 && t != GqlTransport::Batch {
        return Err("several operations need transport batch".into());
    }
    let mut headers: Vec<(String, String)> = base_headers
        .iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("content-length")
        })
        .cloned()
        .collect();
    let (method, url, body) = match t {
        GqlTransport::PostJson => {
            headers.push(("content-type".into(), "application/json".into()));
            (
                "POST",
                url.to_owned(),
                op.to_json().to_string().into_bytes(),
            )
        }
        GqlTransport::Batch => {
            headers.push(("content-type".into(), "application/json".into()));
            let arr: Vec<Value> = ops.iter().map(Operation::to_json).collect();
            (
                "POST",
                url.to_owned(),
                Value::Array(arr).to_string().into_bytes(),
            )
        }
        GqlTransport::Get => {
            let mut u = Url::parse(url).map_err(|e| format!("invalid URL {url}: {e}"))?;
            {
                let mut q = u.query_pairs_mut();
                for (k, v) in op.params() {
                    q.append_pair(k, &v);
                }
            }
            ("GET", u.to_string(), Vec::new())
        }
        GqlTransport::PostForm => {
            headers.push((
                "content-type".into(),
                "application/x-www-form-urlencoded".into(),
            ));
            let mut ser = form_urlencoded::Serializer::new(String::new());
            for (k, v) in op.params() {
                ser.append_pair(k, &v);
            }
            ("POST", url.to_owned(), ser.finish().into_bytes())
        }
    };
    Ok(HttpRequest {
        method: method.into(),
        url,
        headers,
        body,
    })
}

/// Whether `doc` defines a `mutation` operation (comments and strings are skipped).
pub fn has_mutation(doc: &str) -> bool {
    let b = doc.as_bytes();
    let mut i = 0;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    // True at top level when the next bare identifier is a name/type/location operand
    // (e.g. after `query`, `fragment`, `on`, `scalar`, `union`, `implements`, `=`, `|`, `&`, `@`).
    let mut expect_name = false;
    while i < b.len() {
        let top_level = brace_depth == 0 && paren_depth == 0 && bracket_depth == 0;
        match b[i] {
            b'#' => {
                while i < b.len() && b[i] != b'\n' && b[i] != b'\r' {
                    i += 1;
                }
            }
            b'"' if b[i..].starts_with(b"\"\"\"") => {
                // GraphQL §2.9.4: inside a block string, only `\"""` is an escape sequence.
                if top_level {
                    expect_name = false;
                }
                i += 3;
                while i < b.len() {
                    if b[i..].starts_with(b"\\\"\"\"") {
                        i += 4;
                    } else if b[i..].starts_with(b"\"\"\"") {
                        i += 3;
                        break;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            b'"' => {
                if top_level {
                    expect_name = false;
                }
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'{' => {
                brace_depth += 1;
                expect_name = false;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 {
                    expect_name = false;
                }
            }
            b'(' => {
                if top_level {
                    expect_name = false;
                }
                paren_depth += 1;
            }
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => {
                if top_level {
                    expect_name = false;
                }
                bracket_depth += 1;
            }
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'@' | b'$' | b'=' | b'|' | b'&' => {
                if top_level {
                    expect_name = true;
                }
            }
            c if c == b'_' || c.is_ascii_alphabetic() => {
                let start = i;
                while i < b.len() && (b[i] == b'_' || b[i].is_ascii_alphanumeric()) {
                    i += 1;
                }
                let word = &b[start..i];
                if top_level {
                    if expect_name {
                        expect_name = false;
                    } else if word == b"mutation" {
                        return true;
                    } else if matches!(
                        word,
                        b"query"
                            | b"subscription"
                            | b"fragment"
                            | b"on"
                            | b"type"
                            | b"input"
                            | b"interface"
                            | b"union"
                            | b"enum"
                            | b"scalar"
                            | b"implements"
                    ) {
                        expect_name = true;
                    }
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Default cap on parsed `errors[].message` entries per reply.
const DEFAULT_MAX_ERRORS: usize = 50;

/// A parsed GraphQL HTTP reply.
#[derive(Debug, Clone, Default)]
pub struct GqlReply {
    pub status: u16,
    pub json: Option<Value>,
    /// `errors[].message` (capped) and Sangria's top-level `syntaxError`.
    pub errors: Vec<String>,
    /// True when the response carried more errors than the configured cap.
    pub errors_truncated: bool,
    /// A non-null `data` is present (in any batch element).
    pub data_present: bool,
    pub body: Vec<u8>,
    pub truncated: bool,
}

impl GqlReply {
    fn from_body(status: u16, body: Vec<u8>, truncated: bool) -> Self {
        Self::from_body_with_cap(status, body, truncated, DEFAULT_MAX_ERRORS)
    }

    fn from_body_with_cap(status: u16, body: Vec<u8>, truncated: bool, max_errors: usize) -> Self {
        let json: Option<Value> = serde_json::from_slice(&body).ok();
        let mut errors = Vec::new();
        let mut errors_truncated = false;
        let mut data_present = false;
        let items: Vec<&Value> = match &json {
            Some(Value::Array(a)) => a.iter().collect(),
            Some(v) => vec![v],
            None => Vec::new(),
        };
        for item in items {
            if item.get("data").is_some_and(|d| !d.is_null()) {
                data_present = true;
            }
            if let Some(Value::Array(errs)) = item.get("errors") {
                for e in errs {
                    if let Some(m) = e.get("message").and_then(Value::as_str) {
                        if errors.len() >= max_errors {
                            errors_truncated = true;
                            break;
                        }
                        errors.push(m.to_owned());
                    }
                }
            }
            if let Some(s) = item.get("syntaxError").and_then(Value::as_str) {
                errors.push(s.to_owned());
            }
        }
        Self {
            status,
            json,
            errors,
            errors_truncated,
            data_present,
            body,
            truncated,
        }
    }
}

/// Sends `req` and parses the reply.
pub async fn send(t: &dyn Transport, req: HttpRequest) -> Result<GqlReply, String> {
    let resp = t.send(req).await?;
    Ok(GqlReply::from_body(resp.status, resp.body, resp.truncated))
}

/// Sends one `POST` JSON operation.
async fn post(
    t: &dyn Transport,
    url: &str,
    headers: &[(String, String)],
    query: &str,
) -> Result<GqlReply, String> {
    post_with_error_cap(t, url, headers, query, DEFAULT_MAX_ERRORS).await
}

/// Sends one `POST` JSON operation with an explicit `errors` retention cap (used by schema recovery).
async fn post_with_error_cap(
    t: &dyn Transport,
    url: &str,
    headers: &[(String, String)],
    query: &str,
    max_errors: usize,
) -> Result<GqlReply, String> {
    let req = build_request(
        url,
        headers,
        GqlTransport::PostJson,
        &[Operation::new(query)],
    )?;
    let resp = t.send(req).await?;
    Ok(GqlReply::from_body_with_cap(
        resp.status,
        resp.body,
        resp.truncated,
        max_errors,
    ))
}

/// `{"query": ""}`-style body for probes that need a non-string or empty query.
fn post_raw(url: &str, headers: &[(String, String)], body: &Value) -> HttpRequest {
    let mut headers: Vec<(String, String)> = headers
        .iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("content-length")
        })
        .cloned()
        .collect();
    headers.push(("content-type".into(), "application/json".into()));
    HttpRequest {
        method: "POST".into(),
        url: url.to_owned(),
        headers,
        body: body.to_string().into_bytes(),
    }
}

fn empty_query_body() -> Value {
    json!({"query": ""})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutation_detection() {
        assert!(has_mutation("query{a} mutation{b}"));
        assert!(has_mutation("# c\nmutation M($x: Int) { a }"));
        assert!(!has_mutation(r#"query{ m(text:"mutation") }"#));
        assert!(!has_mutation("query { mutation }"));
        assert!(!has_mutation("query Q($mutation: Int) { a }"));
        assert!(!has_mutation("\"\"\"mutation\"\"\" query { a } # mutation"));
        assert!(
            has_mutation("# x\rmutation{deleteUser(id:1)}"),
            "a comment ends at CR too"
        );
        assert!(
            !has_mutation("query mutation { a }"),
            "operation named mutation is not a mutation"
        );
        assert!(
            !has_mutation("fragment mutation on Query { a }"),
            "fragment named mutation is not a mutation"
        );
        assert!(
            has_mutation("query { a(s: \"\"\"\\\\\"\"\" ) } \"\"\") } mutation { deleteAll }"),
            "GraphQL §2.9.4 block string only escapes \\\"\"\""
        );
        // Brace-less SDL definitions before a mutation must still detect the mutation.
        assert!(has_mutation(
            "scalar DateTime mutation { deleteUser(id: 1) }"
        ));
        assert!(has_mutation(
            "scalar DateTime @specifiedBy(url: \"https://example.com\") mutation { deleteAll }"
        ));
        assert!(has_mutation("union U = A | B mutation { deleteAll }"));
        assert!(has_mutation("union U = | A | B mutation { deleteAll }"));
        assert!(has_mutation(
            "directive @d(x: Int) repeatable on FIELD | OBJECT mutation { deleteAll }"
        ));
        assert!(has_mutation(
            "extend scalar DateTime @dir mutation { deleteAll }"
        ));
        assert!(has_mutation(
            "extend type Query implements Node & Auditable @dir mutation { deleteAll }"
        ));
        assert!(has_mutation("extend schema @dir mutation { deleteAll }"));
        // Names/operands literally called `mutation` must stay false.
        assert!(!has_mutation("scalar mutation"));
        assert!(!has_mutation("extend scalar mutation @dir"));
        assert!(!has_mutation("union mutation = A | B"));
        assert!(!has_mutation("union U = A | mutation"));
        assert!(!has_mutation("union U = mutation | B"));
        assert!(!has_mutation("type T implements A & mutation { a: Int }"));
        assert!(!has_mutation("directive @mutation on FIELD"));
        assert!(!has_mutation("fragment F on mutation { a }"));
        assert!(!has_mutation("subscription mutation { a }"));
        assert!(!has_mutation("query @mutation { a }"));
    }

    #[test]
    fn transports() {
        let base = vec![
            ("Content-Type".to_owned(), "text/plain".to_owned()),
            ("authorization".to_owned(), "Bearer x".to_owned()),
        ];
        let op = Operation {
            query: "{a}".into(),
            variables: Some(json!({"x": 1})),
            operation_name: Some("Q".into()),
        };
        let r = build_request(
            "https://h/g?k=1",
            &base,
            GqlTransport::PostJson,
            std::slice::from_ref(&op),
        )
        .unwrap();
        assert_eq!(r.method, "POST");
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(
            body,
            json!({"query": "{a}", "variables": {"x": 1}, "operationName": "Q"})
        );
        assert!(
            r.headers
                .contains(&("content-type".into(), "application/json".into()))
        );
        assert!(!r.headers.iter().any(|(k, _)| k == "Content-Type"));

        let r = build_request(
            "https://h/g?k=1",
            &base,
            GqlTransport::Get,
            std::slice::from_ref(&op),
        )
        .unwrap();
        assert_eq!(r.method, "GET");
        assert!(r.body.is_empty());
        assert_eq!(
            r.url,
            "https://h/g?k=1&query=%7Ba%7D&variables=%7B%22x%22%3A1%7D&operationName=Q"
        );

        let r = build_request(
            "https://h/g",
            &base,
            GqlTransport::PostForm,
            std::slice::from_ref(&op),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(r.body).unwrap(),
            "query=%7Ba%7D&variables=%7B%22x%22%3A1%7D&operationName=Q"
        );

        let ops = [Operation::new("{a}"), Operation::new("{b}")];
        let r = build_request("https://h/g", &base, GqlTransport::Batch, &ops).unwrap();
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body, json!([{"query": "{a}"}, {"query": "{b}"}]));
        assert!(build_request("https://h/g", &base, GqlTransport::PostJson, &ops).is_err());
    }

    #[test]
    fn reply_errors() {
        let r = GqlReply::from_body(
            200,
            br#"[{"data":null,"errors":[{"message":"a"}]},{"data":{"x":1}}]"#.to_vec(),
            false,
        );
        assert_eq!(r.errors, ["a"]);
        assert!(r.data_present);
        let r = GqlReply::from_body(
            400,
            br#"{"syntaxError":"Syntax error while parsing GraphQL query"}"#.to_vec(),
            false,
        );
        assert_eq!(r.errors.len(), 1);
        let many: Vec<Value> = (0..70)
            .map(|i| json!({"message": format!("err-{i}")}))
            .collect();
        let body = json!({"errors": many}).to_string().into_bytes();
        let r50 = GqlReply::from_body(200, body.clone(), false);
        assert_eq!(r50.errors.len(), 50);
        assert!(r50.errors_truncated);
        let r128 = GqlReply::from_body_with_cap(200, body, false, 128);
        assert_eq!(r128.errors.len(), 70);
        assert!(!r128.errors_truncated);
    }
}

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
    let mut depth = 0usize;
    while i < b.len() {
        match b[i] {
            b'#' => {
                while i < b.len() && b[i] != b'\n' && b[i] != b'\r' {
                    i += 1;
                }
            }
            b'"' if b[i..].starts_with(b"\"\"\"") => {
                i += 3;
                while i < b.len() && !b[i..].starts_with(b"\"\"\"") {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 3;
                continue;
            }
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            c if c == b'_' || c.is_ascii_alphabetic() => {
                let start = i;
                while i < b.len() && (b[i] == b'_' || b[i].is_ascii_alphanumeric()) {
                    i += 1;
                }
                let is_var = start > 0 && b[start - 1] == b'$';
                if depth == 0 && !is_var && &b[start..i] == b"mutation" {
                    return true;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// A parsed GraphQL HTTP reply.
#[derive(Debug, Clone, Default)]
pub struct GqlReply {
    pub status: u16,
    pub json: Option<Value>,
    /// `errors[].message` (first 50) and Sangria's top-level `syntaxError`.
    pub errors: Vec<String>,
    /// A non-null `data` is present (in any batch element).
    pub data_present: bool,
    pub body: Vec<u8>,
    pub truncated: bool,
}

impl GqlReply {
    fn from_body(status: u16, body: Vec<u8>, truncated: bool) -> Self {
        let json: Option<Value> = serde_json::from_slice(&body).ok();
        let mut errors = Vec::new();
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
                    if errors.len() >= 50 {
                        break;
                    }
                    if let Some(m) = e.get("message").and_then(Value::as_str) {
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
    let req = build_request(
        url,
        headers,
        GqlTransport::PostJson,
        &[Operation::new(query)],
    )?;
    send(t, req).await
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
    }
}

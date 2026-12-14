//! OpenAPI 3, Swagger 2, Postman v2.1, GraphQL (SDL or introspection JSON) and WSDL 1.1
//! import: every operation becomes a request-only
//! exchange (status 0, no response) with origin `import`.

mod graphql;
mod openapi;
mod postman;
mod wsdl;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, SpecError};
use crate::export::har::ParsedHarExchange;
use crate::store::{Traffic, sha256_hex, unix_now, valid_header_name};
use kage_query::url::template_path;

/// Operations imported per document when [`SpecImportOptions::max_operations`] is 0.
pub const DEFAULT_SPEC_MAX_OPERATIONS: usize = 2000;
/// Largest spec document accepted.
pub const MAX_SPEC_BYTES: usize = 16 << 20;
/// Exchange ids reported in [`SpecImportResult::ids`].
const MAX_RESULT_IDS: usize = 200;
/// Operations a document may yield: one past the cap, so the import still reports truncation.
fn op_budget(opts: &SpecImportOptions) -> usize {
    let max = if opts.max_operations == 0 {
        DEFAULT_SPEC_MAX_OPERATIONS
    } else {
        opts.max_operations
    };
    max.saturating_add(1)
}

/// Errors reported in [`SpecImportResult::errors`].
const MAX_SPEC_ERRORS: usize = 50;
/// Boundary of generated `multipart/form-data` bodies.
const MULTIPART_BOUNDARY: &str = "----kagespec";

/// Options of [`Traffic::import_spec`] and [`spec_targets`].
#[derive(Debug, Clone, Default)]
pub struct SpecImportOptions {
    /// Absolute http(s) base URL; overrides the document's `servers` / `host`.
    pub base_url: String,
    /// Postman `{{name}}` and OpenAPI server variables; override the document's values.
    pub variables: BTreeMap<String, String>,
    /// 0 = [`DEFAULT_SPEC_MAX_OPERATIONS`].
    pub max_operations: usize,
    /// `Some`: only operations whose lowercase `host:port` is in the set are imported.
    pub allowed_targets: Option<BTreeSet<String>>,
}

/// Outcome of [`Traffic::import_spec`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecImportResult {
    /// `openapi3`, `swagger2` or `postman`.
    pub format: String,
    pub imported: i32,
    /// Already stored, or past `max_operations`.
    pub skipped: i32,
    pub failed: i32,
    /// The document had more operations than `max_operations`.
    pub truncated: bool,
    /// Ids of the exchanges inserted, at most 200.
    pub ids: Vec<String>,
    /// At most 50.
    pub errors: Vec<SpecImportError>,
}

/// One operation that could not be imported.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecImportError {
    pub operation: String,
    pub reason: String,
}

/// A request built from one operation of a spec document.
#[derive(Debug)]
struct Op {
    label: String,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

type OpResult = std::result::Result<Op, SpecImportError>;

fn op_error(label: impl Into<String>, reason: impl Into<String>) -> SpecImportError {
    SpecImportError {
        operation: label.into(),
        reason: reason.into(),
    }
}

/// Distinct `host:port` of every operation `raw` yields; writes nothing.
pub fn spec_targets(raw: &[u8], opts: &SpecImportOptions) -> Result<Vec<String>> {
    let (_, ops) = build_operations(raw, opts)?;
    let set: BTreeSet<String> = ops
        .iter()
        .filter_map(|op| op.as_ref().ok().and_then(|op| target_of(&op.url)))
        .collect();
    Ok(set.into_iter().collect())
}

impl Traffic {
    /// Parses an OpenAPI 3, Swagger 2 or Postman v2.1 document (JSON or YAML) and inserts one
    /// request-only exchange per operation, idempotently: importing a document again skips the
    /// operations already stored.
    pub fn import_spec(&self, raw: &[u8], opts: SpecImportOptions) -> Result<SpecImportResult> {
        let (format, ops) = build_operations(raw, &opts)?;
        let max = if opts.max_operations == 0 {
            DEFAULT_SPEC_MAX_OPERATIONS
        } else {
            opts.max_operations
        };
        let mut res = SpecImportResult {
            format: format.to_owned(),
            ..SpecImportResult::default()
        };
        let add_err = |res: &mut SpecImportResult, err: SpecImportError| {
            if res.errors.len() < MAX_SPEC_ERRORS {
                res.errors.push(err);
            }
        };
        self.flush();
        let total = ops.len();
        for (i, op) in ops.into_iter().enumerate() {
            if i >= max {
                res.truncated = true;
                res.skipped = res
                    .skipped
                    .saturating_add(i32::try_from(total - i).unwrap_or(i32::MAX));
                break;
            }
            let op = match op {
                Ok(op) => op,
                Err(err) => {
                    res.failed += 1;
                    add_err(&mut res, err);
                    continue;
                }
            };
            if let Some(allowed) = &opts.allowed_targets
                && !target_of(&op.url).is_some_and(|t| allowed.contains(&t))
            {
                res.failed += 1;
                add_err(&mut res, op_error(op.label, "host not allowed"));
                continue;
            }
            let parsed = match to_exchange(&op) {
                Ok(p) => p,
                Err(reason) => {
                    res.failed += 1;
                    add_err(&mut res, op_error(op.label, reason));
                    continue;
                }
            };
            match self.insert_har_exchange(&parsed) {
                Ok(true) => {
                    res.imported += 1;
                    if res.ids.len() < MAX_RESULT_IDS {
                        res.ids.push(parsed.id);
                    }
                }
                Ok(false) => res.skipped += 1,
                Err(err) => {
                    res.failed += 1;
                    add_err(&mut res, op_error(op.label, err.to_string()));
                }
            }
        }
        Ok(res)
    }
}

/// Parses `raw`, detects its format and builds every operation.
fn build_operations(
    raw: &[u8],
    opts: &SpecImportOptions,
) -> std::result::Result<(&'static str, Vec<OpResult>), SpecError> {
    if raw.iter().all(u8::is_ascii_whitespace) {
        return Err(SpecError::Empty);
    }
    if raw.len() > MAX_SPEC_BYTES {
        return Err(SpecError::TooLarge {
            limit: MAX_SPEC_BYTES,
        });
    }
    let text = String::from_utf8_lossy(raw);
    if wsdl::looks_like_wsdl(&text) {
        return Ok(("wsdl", wsdl::operations(&text, opts)?));
    }
    let doc: Value = match serde_json::from_slice(raw) {
        Ok(v) => v,
        Err(_) if graphql::looks_like_sdl(&text) => {
            return Ok(("graphql", graphql::operations_from_sdl(&text, opts)?));
        }
        Err(json_err) => serde_norway::from_slice(raw)
            .map_err(|yaml_err| SpecError::Malformed(format!("{json_err}; as YAML: {yaml_err}")))?,
    };
    if graphql::is_introspection(&doc) {
        return Ok((
            "graphql",
            graphql::operations_from_introspection(&doc, opts)?,
        ));
    }
    if doc
        .get("openapi")
        .and_then(Value::as_str)
        .is_some_and(|v| v.starts_with("3."))
    {
        return Ok(("openapi3", openapi::operations(&doc, false, opts)?));
    }
    if doc.get("swagger").and_then(Value::as_str) == Some("2.0") {
        return Ok(("swagger2", openapi::operations(&doc, true, opts)?));
    }
    let postman_schema = doc
        .pointer("/info/schema")
        .and_then(Value::as_str)
        .is_some_and(|s| s.contains("getpostman.com"));
    if postman_schema || doc.get("item").is_some_and(Value::is_array) {
        return Ok(("postman", postman::operations(&doc, opts)));
    }
    Err(SpecError::UnknownFormat)
}

/// Parses `raw` as an absolute http(s) URL without fragment or userinfo, returning the
/// normalized URL and its `host[:port]` header value when the authority is valid HTTP.
fn parse_http_url(raw: &str) -> Option<(url::Url, String)> {
    let mut u = url::Url::parse(raw.trim()).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    u.set_fragment(None);
    let _ = u.set_username("");
    let _ = u.set_password(None);
    let raw_host = u.host_str()?;
    let host_header = match u.port() {
        Some(port) => format!("{raw_host}:{port}"),
        None => raw_host.to_owned(),
    };
    host_header.parse::<http::uri::Authority>().ok()?;
    Some((u, host_header))
}

/// Lowercase `host:port` of an absolute http(s) URL.
fn target_of(raw: &str) -> Option<String> {
    let (u, _) = parse_http_url(raw)?;
    let host = u.host_str()?.to_ascii_lowercase();
    Some(format!("{host}:{}", u.port_or_known_default()?))
}

/// Whether `raw` is an absolute http(s) URL with a host.
fn is_absolute_http(raw: &str) -> bool {
    parse_http_url(raw).is_some()
}

/// The stored form of `op`; the reason it cannot be stored otherwise.
fn to_exchange(op: &Op) -> Result<ParsedHarExchange, String> {
    const NOT_HTTP: &str = "url is not absolute http(s)";
    let (u, host_header) = parse_http_url(&op.url).ok_or_else(|| NOT_HTTP.to_owned())?;
    let host = u
        .host_str()
        .ok_or_else(|| NOT_HTTP.to_owned())?
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if !valid_header_name(&op.method) {
        return Err(format!("invalid method {:?}", op.method));
    }
    for (name, value) in &op.headers {
        if !valid_header_name(name) {
            return Err(format!("invalid header name {name:?}"));
        }
        if value.contains(['\r', '\n', '\0']) {
            return Err(format!("header {name} contains a line break"));
        }
    }
    let target = match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_owned(),
    };
    let mut req_head = format!("{} {target} HTTP/1.1\nHost: {host_header}\n", op.method);
    for (name, value) in &op.headers {
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        req_head.push_str(name);
        req_head.push_str(": ");
        req_head.push_str(value);
        req_head.push('\n');
    }
    let req_ct = header_value(&op.headers, "content-type").unwrap_or_default();
    let clean_url = u.to_string();
    let id_src = format!("{}\0{}\0{}", op.method, clean_url, sha256_hex(&op.body));
    Ok(ParsedHarExchange {
        id: format!("spec-{}", sha256_hex(id_src.as_bytes())),
        ts: unix_now(),
        host,
        method: op.method.clone(),
        url_template: template_path(u.path()),
        raw_url: clean_url,
        status: 0,
        req_ct,
        resp_ct: String::new(),
        req_head,
        req_body: op.body.clone(),
        resp_head: String::new(),
        resp_body: Vec::new(),
    })
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

/// Adds `name: value` unless a header of that name is already set.
fn ensure_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if header_value(headers, name).is_none() {
        headers.push((name.to_owned(), value.to_owned()));
    }
}

fn urlencode_pairs(pairs: &[(String, String)]) -> Vec<u8> {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish().into_bytes()
}

/// `multipart/form-data` body of text parts, with [`MULTIPART_BOUNDARY`].
fn multipart(parts: &[(String, String)]) -> Vec<u8> {
    let mut out = String::new();
    for (name, value) in parts {
        let name = name.replace('"', "%22");
        out.push_str(&format!(
            "--{MULTIPART_BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        ));
    }
    out.push_str(&format!("--{MULTIPART_BOUNDARY}--\r\n"));
    out.into_bytes()
}

fn multipart_content_type() -> String {
    format!("multipart/form-data; boundary={MULTIPART_BOUNDARY}")
}

/// Text of a sample value used in a URL, header or form field.
fn value_text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Array(items) => items.iter().map(value_text).collect::<Vec<_>>().join(","),
        Value::Object(_) => v.to_string(),
        Value::Bool(_) | Value::Number(_) => v.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_exchange_strips_userinfo_and_fragment_and_encodes_spaces() {
        let op = Op {
            label: "GET items".to_owned(),
            method: "GET".to_owned(),
            url: "https://alice:s3cr3t@API.Test:8443/v1/my items?q=a b#section".to_owned(),
            headers: vec![("Accept".to_owned(), "application/json".to_owned())],
            body: Vec::new(),
        };
        let ex = to_exchange(&op).expect("converts");
        assert_eq!(ex.host, "api.test");
        assert_eq!(ex.raw_url, "https://api.test:8443/v1/my%20items?q=a%20b");
        assert!(
            ex.req_head
                .starts_with("GET /v1/my%20items?q=a%20b HTTP/1.1\nHost: api.test:8443\n"),
            "{}",
            ex.req_head
        );
        assert!(!ex.req_head.contains("s3cr3t"));
        assert!(!ex.raw_url.contains("s3cr3t"));
        assert!(!ex.raw_url.contains("#section"));

        let ipv6 = Op {
            label: "GET v6".to_owned(),
            method: "GET".to_owned(),
            url: "http://[::1]:8080/ping".to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let ex6 = to_exchange(&ipv6).expect("ipv6");
        assert_eq!(ex6.host, "::1");
        assert!(
            ex6.req_head.contains("Host: [::1]:8080\n"),
            "{}",
            ex6.req_head
        );
    }
}

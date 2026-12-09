//! Postman collection v2.1 to requests.

use std::collections::BTreeMap;

use serde_json::Value;

use super::{
    Op, OpResult, SpecImportOptions, ensure_header, is_absolute_http, multipart,
    multipart_content_type, op_error, urlencode_pairs, value_text,
};

/// Folder nesting followed before giving up.
const MAX_FOLDER_DEPTH: usize = 32;

type Vars = BTreeMap<String, String>;

/// One request per item of the collection, folders flattened in order.
pub(super) fn operations(doc: &Value, opts: &SpecImportOptions) -> Vec<OpResult> {
    let mut vars: Vars = doc
        .get("variable")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| {
            let key = v.get("key")?.as_str()?;
            Some((
                key.to_owned(),
                v.get("value").map(value_text).unwrap_or_default(),
            ))
        })
        .collect();
    let base = opts.base_url.trim();
    if !base.is_empty() {
        for key in ["baseUrl", "base_url"] {
            if !opts.variables.contains_key(key) {
                vars.insert(key.to_owned(), base.to_owned());
            }
        }
    }
    vars.extend(opts.variables.iter().map(|(k, v)| (k.clone(), v.clone())));
    let mut out = Vec::new();
    walk(doc.get("item"), &vars, &mut out, 0);
    out
}

fn walk(items: Option<&Value>, vars: &Vars, out: &mut Vec<OpResult>, depth: usize) {
    if depth > MAX_FOLDER_DEPTH {
        return;
    }
    for item in items.and_then(Value::as_array).into_iter().flatten() {
        if let Some(children) = item.get("item") {
            walk(Some(children), vars, out, depth + 1);
        } else if let Some(req) = item.get("request") {
            let label = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            out.push(build_request(label, req, vars));
        }
    }
}

/// Replaces every `{{name}}` with a known variable; unknown ones stay.
fn substitute(text: &str, vars: &Vars) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let Some(len) = rest[start + 2..].find("}}") else {
            break;
        };
        let name = rest[start + 2..start + 2 + len].trim();
        out.push_str(&rest[..start]);
        match vars.get(name) {
            Some(v) => out.push_str(v),
            None => out.push_str(&rest[start..start + 2 + len + 2]),
        }
        rest = &rest[start + 2 + len + 2..];
    }
    out.push_str(rest);
    out
}

fn enabled(entry: &Value) -> bool {
    !entry
        .get("disabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// `key`/`value` pairs of the enabled entries of `list`.
fn pairs(list: Option<&Value>, vars: &Vars) -> Vec<(String, String)> {
    list.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|e| enabled(e))
        .map(|e| {
            (
                substitute(str_field(e, "key"), vars),
                substitute(&e.get("value").map(value_text).unwrap_or_default(), vars),
            )
        })
        .collect()
}

fn build_request(label: String, req: &Value, vars: &Vars) -> OpResult {
    let (method, url_v) = match req {
        Value::String(_) => ("GET".to_owned(), req),
        _ => {
            let m = str_field(req, "method");
            let m = if m.is_empty() { "GET" } else { m };
            (
                m.to_ascii_uppercase(),
                req.get("url").unwrap_or(&Value::Null),
            )
        }
    };
    let url = substitute(&raw_url(url_v), vars);
    let url = fill_path_vars(&url, url_v);
    if let Some(start) = url.find("{{") {
        let end = url[start..].find("}}").map_or(url.len(), |e| start + e + 2);
        return Err(op_error(
            label,
            format!("unresolved variable {}", &url[start..end]),
        ));
    }
    if !is_absolute_http(&url) {
        return Err(op_error(label, "url is not absolute http(s)"));
    }
    let mut headers = pairs(req.get("header"), vars);
    let body = request_body(req.get("body"), vars, &mut headers);
    Ok(Op {
        label,
        method,
        url,
        headers,
        body,
    })
}

/// The URL text of a Postman `url` (a string, or an object with `raw` or its parts).
fn raw_url(url: &Value) -> String {
    match url {
        Value::String(s) => s.clone(),
        Value::Object(_) => {
            let raw = str_field(url, "raw");
            if !raw.is_empty() {
                return raw.to_owned();
            }
            let protocol = str_field(url, "protocol");
            let protocol = if protocol.is_empty() {
                "https"
            } else {
                protocol
            };
            let join = |key: &str, sep: &str| match url.get(key) {
                Some(Value::Array(parts)) => {
                    parts.iter().map(value_text).collect::<Vec<_>>().join(sep)
                }
                Some(v) => value_text(v),
                None => String::new(),
            };
            let host = join("host", ".");
            let path = join("path", "/");
            let mut out = format!("{protocol}://{host}");
            if !path.is_empty() {
                out.push('/');
                out.push_str(path.trim_start_matches('/'));
            }
            let query: Vec<String> = url
                .get("query")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|q| enabled(q))
                .map(|q| {
                    let value = q.get("value").map(value_text).unwrap_or_default();
                    format!("{}={value}", str_field(q, "key"))
                })
                .collect();
            if !query.is_empty() {
                out.push('?');
                out.push_str(&query.join("&"));
            }
            out
        }
        _ => String::new(),
    }
}

/// Replaces `:name` path segments with `url.variable` values (`1` when undeclared).
fn fill_path_vars(url: &str, url_v: &Value) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_owned();
    };
    let after = scheme_end + 3;
    let path_start = url[after..].find('/').map_or(url.len(), |i| after + i);
    let path_end = url[path_start..]
        .find(['?', '#'])
        .map_or(url.len(), |i| path_start + i);
    let declared: BTreeMap<&str, String> = url_v
        .get("variable")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| {
            let key = v.get("key")?.as_str()?;
            Some((key, v.get("value").map(value_text).unwrap_or_default()))
        })
        .collect();
    let path: Vec<String> = url[path_start..path_end]
        .split('/')
        .map(|seg| match seg.strip_prefix(':') {
            Some(name) if !name.is_empty() => declared
                .get(name)
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| "1".to_owned()),
            _ => seg.to_owned(),
        })
        .collect();
    format!(
        "{}{}{}",
        &url[..path_start],
        path.join("/"),
        &url[path_end..]
    )
}

fn request_body(body: Option<&Value>, vars: &Vars, headers: &mut Vec<(String, String)>) -> Vec<u8> {
    let Some(body) = body.filter(|b| b.is_object()) else {
        return Vec::new();
    };
    match str_field(body, "mode") {
        "raw" => {
            if body
                .pointer("/options/raw/language")
                .and_then(Value::as_str)
                == Some("json")
            {
                ensure_header(headers, "Content-Type", "application/json");
            }
            substitute(str_field(body, "raw"), vars).into_bytes()
        }
        "urlencoded" => {
            ensure_header(headers, "Content-Type", "application/x-www-form-urlencoded");
            urlencode_pairs(&pairs(body.get("urlencoded"), vars))
        }
        "formdata" => {
            let parts: Vec<(String, String)> = body
                .get("formdata")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|e| enabled(e))
                .map(|e| {
                    let value = if str_field(e, "type") == "file" {
                        String::new()
                    } else {
                        substitute(&e.get("value").map(value_text).unwrap_or_default(), vars)
                    };
                    (substitute(str_field(e, "key"), vars), value)
                })
                .collect();
            headers.retain(|(n, _)| !n.eq_ignore_ascii_case("content-type"));
            headers.push(("Content-Type".to_owned(), multipart_content_type()));
            multipart(&parts)
        }
        "graphql" => {
            let gql = body.get("graphql").unwrap_or(&Value::Null);
            let query = substitute(str_field(gql, "query"), vars);
            let variables = match gql.get("variables") {
                Some(Value::String(s)) => serde_json::from_str::<Value>(&substitute(s, vars))
                    .ok()
                    .filter(|v| v.is_object())
                    .unwrap_or_else(|| Value::Object(serde_json::Map::new())),
                Some(v @ Value::Object(_)) => v.clone(),
                _ => Value::Object(serde_json::Map::new()),
            };
            ensure_header(headers, "Content-Type", "application/json");
            serde_json::to_vec(&serde_json::json!({ "query": query, "variables": variables }))
                .unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

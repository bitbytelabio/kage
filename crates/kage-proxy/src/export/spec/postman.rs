//! Postman collection v2.1 to requests.

use std::collections::BTreeMap;

use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde_json::Value;

use super::{
    Op, OpResult, SpecImportOptions, ensure_header, is_absolute_http, multipart,
    multipart_content_type, op_error, urlencode_pairs, value_text,
};

/// Bytes percent-encoded in a Postman `:name` path variable segment: controls, non-ASCII,
/// spaces, URI delimiters (`/`, `?`, `#`, `%`, `&`), and unsafe characters.
const PATH_VAR_ENCODE: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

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

fn check_unresolved(text: &str) -> Result<(), String> {
    if let Some(start) = text.find("{{") {
        let end = text[start..]
            .find("}}")
            .map_or(text.len(), |e| start + e + 2);
        return Err(format!("unresolved variable {}", &text[start..end]));
    }
    Ok(())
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
    let url = raw_url(url_v, vars).map_err(|reason| op_error(label.clone(), reason))?;
    let url =
        fill_path_vars(&url, url_v, vars).map_err(|reason| op_error(label.clone(), reason))?;
    if let Err(reason) = check_unresolved(&url) {
        return Err(op_error(label, reason));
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

/// The URL text of a Postman `url` (a string, or an object with `raw` or its parts), with
/// `{{var}}` references substituted and checked before structured query encoding.
fn raw_url(url: &Value, vars: &Vars) -> Result<String, String> {
    match url {
        Value::String(s) => {
            let out = substitute(s, vars);
            check_unresolved(&out)?;
            Ok(out)
        }
        Value::Object(_) => {
            let raw = str_field(url, "raw");
            if !raw.is_empty() {
                let out = substitute(raw, vars);
                check_unresolved(&out)?;
                return Ok(out);
            }
            let raw_protocol = substitute(str_field(url, "protocol"), vars);
            check_unresolved(&raw_protocol)?;
            let raw_protocol = raw_protocol.trim();
            let protocol = if raw_protocol.is_empty() {
                "https"
            } else {
                raw_protocol
            };
            let join = |key: &str, sep: &str| match url.get(key) {
                Some(Value::Array(parts)) => {
                    parts.iter().map(value_text).collect::<Vec<_>>().join(sep)
                }
                Some(v) => value_text(v),
                None => String::new(),
            };
            let host = substitute(&join("host", "."), vars);
            check_unresolved(&host)?;
            let host = host.trim();
            let port = substitute(&url.get("port").map(value_text).unwrap_or_default(), vars);
            check_unresolved(&port)?;
            let port = port.trim();
            let path = substitute(&join("path", "/"), vars);
            check_unresolved(&path)?;
            let mut out = if raw_protocol.is_empty()
                && (host.starts_with("http://") || host.starts_with("https://"))
            {
                host.trim_end_matches('/').to_owned()
            } else if host.matches(':').count() > 1 && !host.starts_with('[') {
                format!("{protocol}://[{host}]")
            } else {
                format!("{protocol}://{host}")
            };
            if !port.is_empty() {
                out.push(':');
                out.push_str(port);
            }
            let path_trimmed = path.trim_start_matches('/');
            if !path_trimmed.is_empty() {
                out.push('/');
                out.push_str(path_trimmed);
            }
            let mut query = Vec::new();
            for q in url
                .get("query")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|q| enabled(q))
            {
                let key = substitute(str_field(q, "key"), vars);
                check_unresolved(&key)?;
                let value = substitute(&q.get("value").map(value_text).unwrap_or_default(), vars);
                check_unresolved(&value)?;
                let k_enc: String = form_urlencoded::byte_serialize(key.as_bytes()).collect();
                let v_enc: String = form_urlencoded::byte_serialize(value.as_bytes()).collect();
                query.push(format!("{k_enc}={v_enc}"));
            }
            if !query.is_empty() {
                out.push('?');
                out.push_str(&query.join("&"));
            }
            Ok(out)
        }
        _ => Ok(String::new()),
    }
}

/// Replaces `:name` path segments with `url.variable` values (`1` when undeclared), substituting
/// `{{var}}` references and checking unresolved variables before percent-encoding each segment.
fn fill_path_vars(url: &str, url_v: &Value, vars: &Vars) -> Result<String, String> {
    let Some(scheme_end) = url.find("://") else {
        return Ok(url.to_owned());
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
    let mut path = Vec::new();
    for seg in url[path_start..path_end].split('/') {
        let replaced = match seg.strip_prefix(':') {
            Some(name) if !name.is_empty() => match declared.get(name) {
                Some(raw_val) => {
                    let sub = substitute(raw_val, vars);
                    check_unresolved(&sub)?;
                    if sub.is_empty() {
                        "1".to_owned()
                    } else {
                        utf8_percent_encode(&sub, PATH_VAR_ENCODE).to_string()
                    }
                }
                None => "1".to_owned(),
            },
            _ => seg.to_owned(),
        };
        path.push(replaced);
    }
    Ok(format!(
        "{}{}{}",
        &url[..path_start],
        path.join("/"),
        &url[path_end..]
    ))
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn structured_url_keeps_port_resolves_vars_and_encodes_query_and_path_vars() {
        let doc = json!({
            "info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "variable": [
                {"key": "userId", "value": "a/b?c#d%e&f g"},
                {"key": "qVal", "value": "1 & 2 #3"}
            ],
            "item": [{
                "name": "get-user",
                "request": {
                    "method": "GET",
                    "url": {
                        "protocol": "http",
                        "host": ["api", "test"],
                        "port": "8080",
                        "path": ["users", ":id", "profile"],
                        "variable": [{"key": "id", "value": "{{userId}}"}],
                        "query": [{"key": "q", "value": "{{qVal}}"}]
                    }
                }
            }]
        });
        let ops = operations(&doc, &SpecImportOptions::default());
        assert_eq!(ops.len(), 1);
        let op = ops[0].as_ref().expect("valid op");
        assert_eq!(
            op.url,
            "http://api.test:8080/users/a%2Fb%3Fc%23d%25e%26f%20g/profile?q=1+%26+2+%233"
        );
    }

    #[test]
    fn unresolved_vars_in_structured_query_and_path_vars_are_rejected_before_encoding() {
        let doc = json!({
            "item": [
                {
                    "name": "bad-query",
                    "request": {
                        "method": "GET",
                        "url": {
                            "protocol": "https",
                            "host": ["api", "test"],
                            "query": [{"key": "k", "value": "{{missingQuery}}"}]
                        }
                    }
                },
                {
                    "name": "bad-path-var",
                    "request": {
                        "method": "GET",
                        "url": {
                            "raw": "https://api.test/items/:id",
                            "variable": [{"key": "id", "value": "{{missingPath}}"}]
                        }
                    }
                }
            ]
        });
        let ops = operations(&doc, &SpecImportOptions::default());
        assert_eq!(ops.len(), 2);
        let e0 = ops[0].as_ref().expect_err("unresolved query var");
        assert!(
            e0.reason.contains("unresolved variable {{missingQuery}}"),
            "{e0:?}"
        );
        let e1 = ops[1].as_ref().expect_err("unresolved path var");
        assert!(
            e1.reason.contains("unresolved variable {{missingPath}}"),
            "{e1:?}"
        );
    }
}

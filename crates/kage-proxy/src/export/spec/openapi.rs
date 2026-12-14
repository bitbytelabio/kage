//! OpenAPI 3 and Swagger 2 documents to sample requests.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Map, Value};

use super::{
    Op, OpResult, SpecImportOptions, is_absolute_http, multipart, multipart_content_type,
    urlencode_pairs, value_text,
};
use crate::error::SpecError;

const METHODS: [&str; 7] = ["get", "post", "put", "patch", "delete", "head", "options"];
/// `$ref` hops followed before giving up.
const MAX_REF_HOPS: usize = 32;
/// Nesting depth of generated sample values.
const MAX_SAMPLE_DEPTH: usize = 8;
/// Values one sample may hold: a recursive `$ref` fans out exponentially within the depth.
const MAX_SAMPLE_NODES: usize = 2_000;
/// Bytes left as-is in a path parameter: RFC 3986 unreserved.
const PATH_PARAM: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

static NULL: Value = Value::Null;

/// One sample request per operation of `doc`.
pub(super) fn operations(
    doc: &Value,
    swagger2: bool,
    opts: &SpecImportOptions,
) -> Result<Vec<OpResult>, SpecError> {
    let base = base_url(doc, swagger2, opts)?;
    let mut out = Vec::new();
    let Some(paths) = doc.get("paths").and_then(Value::as_object) else {
        return Ok(out);
    };
    for (path, item) in paths {
        let item = resolve(doc, item);
        let shared = params_of(doc, item);
        for method in METHODS {
            let Some(op) = item.get(method).filter(|o| o.is_object()) else {
                continue;
            };
            let mut params = shared.clone();
            for p in params_of(doc, op) {
                match params.iter_mut().find(|q| same_param(q, p)) {
                    Some(slot) => *slot = p,
                    None => params.push(p),
                }
            }
            out.push(Ok(build_op(
                doc, swagger2, &base, path, method, op, &params,
            )));
        }
    }
    Ok(out)
}

fn same_param(a: &Value, b: &Value) -> bool {
    a.get("in") == b.get("in") && a.get("name") == b.get("name")
}

/// The base URL without a trailing `/`.
fn base_url(doc: &Value, swagger2: bool, opts: &SpecImportOptions) -> Result<String, SpecError> {
    let raw = if !opts.base_url.trim().is_empty() {
        opts.base_url.trim().to_owned()
    } else if swagger2 {
        let host = doc.get("host").and_then(Value::as_str).unwrap_or_default();
        if host.is_empty() {
            return Err(SpecError::NoBaseUrl);
        }
        let scheme = doc
            .pointer("/schemes/0")
            .and_then(Value::as_str)
            .unwrap_or("https");
        let base_path = doc
            .get("basePath")
            .and_then(Value::as_str)
            .unwrap_or_default();
        format!("{scheme}://{host}{base_path}")
    } else {
        let server = doc.pointer("/servers/0").unwrap_or(&NULL);
        let template = server
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default();
        // Server variables: `{name}` from the caller's variables, else the declared default.
        // One left-to-right pass: substituted text is never scanned again.
        let mut url = String::with_capacity(template.len());
        let mut rest = template;
        while let Some(start) = rest.find('{') {
            let Some(len) = rest[start..].find('}') else {
                break;
            };
            let name = &rest[start + 1..start + len];
            let value = opts.variables.get(name).cloned().or_else(|| {
                server
                    .pointer(&format!("/variables/{name}/default"))
                    .map(value_text)
            });
            url.push_str(&rest[..start]);
            match value {
                Some(v) => url.push_str(&v),
                None => url.push_str(&rest[start..=start + len]),
            }
            rest = &rest[start + len + 1..];
        }
        url.push_str(rest);
        url
    };
    if !is_absolute_http(&raw) {
        return Err(SpecError::NoBaseUrl);
    }
    Ok(raw.trim_end_matches('/').to_owned())
}

/// Follows internal `$ref`s; an external or broken ref reads as an empty schema.
fn resolve<'a>(doc: &'a Value, mut v: &'a Value) -> &'a Value {
    for _ in 0..MAX_REF_HOPS {
        let Some(r) = v.get("$ref").and_then(Value::as_str) else {
            return v;
        };
        let Some(pointer) = r.strip_prefix('#') else {
            return &NULL;
        };
        match doc.pointer(pointer) {
            Some(next) => v = next,
            None => return &NULL,
        }
    }
    &NULL
}

fn params_of<'a>(doc: &'a Value, item: &'a Value) -> Vec<&'a Value> {
    item.get("parameters")
        .and_then(Value::as_array)
        .map(|ps| ps.iter().map(|p| resolve(doc, p)).collect())
        .unwrap_or_default()
}

fn build_op(
    doc: &Value,
    swagger2: bool,
    base: &str,
    path: &str,
    method: &str,
    op: &Value,
    params: &[&Value],
) -> Op {
    let method_upper = method.to_ascii_uppercase();
    let label = format!("{method_upper} {path}");
    let mut url_path = path.to_owned();
    let mut query = Vec::new();
    let mut headers = Vec::new();
    let mut cookies = Vec::new();
    let mut form = Vec::new();
    let mut body_param = None;
    for p in params {
        let name = p.get("name").and_then(Value::as_str).unwrap_or_default();
        match p.get("in").and_then(Value::as_str).unwrap_or_default() {
            "path" => {
                let value = value_text(&param_value(doc, p, swagger2));
                let encoded = utf8_percent_encode(&value, PATH_PARAM).to_string();
                url_path = url_path.replace(&format!("{{{name}}}"), &encoded);
            }
            "query" => query.push((name.to_owned(), value_text(&param_value(doc, p, swagger2)))),
            "header" => {
                if !["accept", "content-type", "authorization"]
                    .iter()
                    .any(|h| name.eq_ignore_ascii_case(h))
                {
                    headers.push((name.to_owned(), value_text(&param_value(doc, p, swagger2))));
                }
            }
            "cookie" => cookies.push(format!(
                "{name}={}",
                value_text(&param_value(doc, p, swagger2))
            )),
            "formData" => {
                let value = if p.get("type").and_then(Value::as_str) == Some("file") {
                    String::new()
                } else {
                    value_text(&param_value(doc, p, swagger2))
                };
                form.push((name.to_owned(), value));
            }
            "body" => body_param = Some(*p),
            _ => {}
        }
    }
    url_path = fill_undeclared(&url_path);
    if !cookies.is_empty() {
        headers.push(("Cookie".to_owned(), cookies.join("; ")));
    }
    let mut url = format!("{base}{url_path}");
    if !query.is_empty() {
        url.push('?');
        url.push_str(&String::from_utf8_lossy(&urlencode_pairs(&query)));
    }
    let (body, content_type) = if swagger2 {
        swagger_body(doc, op, body_param, &form)
    } else {
        openapi_body(doc, op)
    };
    if !content_type.is_empty() {
        headers.push(("Content-Type".to_owned(), content_type));
    }
    Op {
        label,
        method: method_upper,
        url,
        headers,
        body,
    }
}

/// Replaces every `{name}` left in a path template with `1`.
fn fill_undeclared(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    while let Some(start) = rest.find('{') {
        let Some(len) = rest[start..].find('}') else {
            break;
        };
        out.push_str(&rest[..start]);
        out.push('1');
        rest = &rest[start + len + 1..];
    }
    out.push_str(rest);
    out
}

/// Sample value of a parameter: its example, else one derived from its schema.
fn param_value(doc: &Value, p: &Value, swagger2: bool) -> Value {
    if let Some(v) = p.get("example") {
        return v.clone();
    }
    if let Some(v) = first_example(doc, p) {
        return v;
    }
    // Swagger 2 keeps the type on the parameter itself.
    let schema = if swagger2 {
        p
    } else {
        resolve(doc, p.get("schema").unwrap_or(&NULL))
    };
    for key in ["example", "default"] {
        if let Some(v) = schema.get(key) {
            return v.clone();
        }
    }
    if let Some(v) = schema.pointer("/enum/0") {
        return v.clone();
    }
    let mut budget = MAX_SAMPLE_NODES;
    typed_value(doc, schema, "test", 0, &mut budget)
}

/// `examples.<first>.value`.
fn first_example(doc: &Value, holder: &Value) -> Option<Value> {
    let examples = holder.get("examples")?.as_object()?;
    let (_, first) = examples.iter().next()?;
    resolve(doc, first).get("value").cloned()
}

fn schema_type(schema: &Value) -> Option<&str> {
    match schema.get("type")? {
        Value::String(t) => Some(t),
        Value::Array(ts) => ts.iter().filter_map(Value::as_str).find(|t| *t != "null"),
        _ => None,
    }
}

/// Value of the schema's type; `plain_string` for a string without a known format.
fn typed_value(
    doc: &Value,
    schema: &Value,
    plain_string: &str,
    depth: usize,
    budget: &mut usize,
) -> Value {
    match schema_type(schema) {
        Some("integer" | "number") | None => Value::from(1),
        Some("boolean") => Value::Bool(true),
        Some("array") => {
            let items = schema.get("items").unwrap_or(&NULL);
            Value::Array(vec![sample(doc, items, depth + 1, budget)])
        }
        Some("object") => sample(doc, schema, depth, budget),
        Some(_) => Value::from(string_sample(schema, plain_string)),
    }
}

fn string_sample(schema: &Value, plain: &str) -> String {
    match schema
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or_default()
    {
        "uuid" => "00000000-0000-4000-8000-000000000001",
        "date" => "2024-01-01",
        "date-time" => "2024-01-01T00:00:00Z",
        "email" => "user@example.com",
        _ => plain,
    }
    .to_owned()
}

/// Example value generated from a schema.
fn sample(doc: &Value, schema: &Value, depth: usize, budget: &mut usize) -> Value {
    if depth > MAX_SAMPLE_DEPTH || *budget == 0 {
        return Value::Null;
    }
    *budget -= 1;
    let schema = resolve(doc, schema);
    for key in ["example", "default", "const"] {
        if let Some(v) = schema.get(key) {
            return v.clone();
        }
    }
    if let Some(v) = schema.pointer("/enum/0") {
        return v.clone();
    }
    if let Some(all) = schema.get("allOf").and_then(Value::as_array) {
        let mut merged = Map::new();
        let mut saw_object = false;
        let mut non_object = None;
        for part in all {
            match sample(doc, part, depth + 1, budget) {
                Value::Object(m) => {
                    saw_object = true;
                    merged.extend(m);
                }
                other => {
                    if matches!(non_object, None | Some(Value::Null)) {
                        non_object = Some(other);
                    }
                }
            }
        }
        if let Some(props) = schema.get("properties").and_then(Value::as_object) {
            saw_object = true;
            for (name, prop) in props {
                merged.insert(name.clone(), sample(doc, prop, depth + 1, budget));
            }
        }
        if !saw_object && let Some(val) = non_object {
            return val;
        }
        return Value::Object(merged);
    }
    for key in ["oneOf", "anyOf"] {
        if let Some(first) = schema.get(key).and_then(|v| v.get(0)) {
            return sample(doc, first, depth + 1, budget);
        }
    }
    let props = schema.get("properties").and_then(Value::as_object);
    match schema_type(schema) {
        Some("object") => object_sample(doc, props, depth, budget),
        Some("array") => {
            let items = schema.get("items").unwrap_or(&NULL);
            Value::Array(vec![sample(doc, items, depth + 1, budget)])
        }
        Some("integer" | "number") => Value::from(1),
        Some("boolean") => Value::Bool(true),
        Some(_) => Value::from(string_sample(schema, "string")),
        None if props.is_some() => object_sample(doc, props, depth, budget),
        None => Value::from("string"),
    }
}

fn object_sample(
    doc: &Value,
    props: Option<&Map<String, Value>>,
    depth: usize,
    budget: &mut usize,
) -> Value {
    let mut out = Map::new();
    for (name, prop) in props.into_iter().flatten() {
        out.insert(name.clone(), sample(doc, prop, depth + 1, budget));
    }
    Value::Object(out)
}

/// Body and content type of an OpenAPI 3 `requestBody`.
fn openapi_body(doc: &Value, op: &Value) -> (Vec<u8>, String) {
    let rb = resolve(doc, op.get("requestBody").unwrap_or(&NULL));
    let Some(content) = rb.get("content").and_then(Value::as_object) else {
        return (Vec::new(), String::new());
    };
    let keys: Vec<&String> = content.keys().collect();
    let pick = keys
        .iter()
        .find(|k| k.as_str() == "application/json")
        .or_else(|| keys.iter().find(|k| k.contains("json")))
        .or_else(|| {
            keys.iter()
                .find(|k| k.as_str() == "application/x-www-form-urlencoded")
        })
        .or_else(|| keys.iter().find(|k| k.as_str() == "multipart/form-data"))
        .or_else(|| keys.first());
    let Some(mt) = pick.map(|k| k.as_str()) else {
        return (Vec::new(), String::new());
    };
    let media = &content[mt];
    let value = media
        .get("example")
        .cloned()
        .or_else(|| first_example(doc, media))
        .unwrap_or_else(|| {
            let mut budget = MAX_SAMPLE_NODES;
            sample(doc, media.get("schema").unwrap_or(&NULL), 0, &mut budget)
        });
    encode_body(mt, &value)
}

fn encode_body(mt: &str, value: &Value) -> (Vec<u8>, String) {
    let fields = || -> Vec<(String, String)> {
        value
            .as_object()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), value_text(v))).collect())
            .unwrap_or_default()
    };
    if mt.contains("json") {
        (serde_json::to_vec(value).unwrap_or_default(), mt.to_owned())
    } else if mt.starts_with("application/x-www-form-urlencoded") {
        (urlencode_pairs(&fields()), mt.to_owned())
    } else if mt.starts_with("multipart/form-data") {
        (multipart(&fields()), multipart_content_type())
    } else {
        let body = value
            .as_str()
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_default();
        (body, mt.to_owned())
    }
}

/// Body and content type of a Swagger 2 operation (`in: body` or `in: formData`).
fn swagger_body(
    doc: &Value,
    op: &Value,
    body_param: Option<&Value>,
    form: &[(String, String)],
) -> (Vec<u8>, String) {
    let consumes: Vec<&str> = op
        .get("consumes")
        .or_else(|| doc.get("consumes"))
        .and_then(Value::as_array)
        .map(|c| c.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if let Some(p) = body_param {
        let mut budget = MAX_SAMPLE_NODES;
        let value = sample(doc, p.get("schema").unwrap_or(&NULL), 0, &mut budget);
        let ct = consumes.first().copied().unwrap_or("application/json");
        return (
            serde_json::to_vec(&value).unwrap_or_default(),
            ct.to_owned(),
        );
    }
    if form.is_empty() {
        return (Vec::new(), String::new());
    }
    if consumes
        .iter()
        .any(|c| c.starts_with("multipart/form-data"))
    {
        (multipart(form), multipart_content_type())
    } else {
        (
            urlencode_pairs(form),
            "application/x-www-form-urlencoded".to_owned(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn all_of_preserves_non_object_samples_and_merges_sibling_properties() {
        let doc = json!({
            "openapi": "3.0.3",
            "components": {
                "schemas": {
                    "RoleEnum": {"type": "string", "enum": ["admin", "user"]},
                    "Tags": {"type": "array", "items": {"type": "string"}},
                    "Base": {
                        "type": "object",
                        "properties": {"id": {"type": "integer"}}
                    }
                }
            }
        });
        let enum_wrap = json!({
            "allOf": [{"$ref": "#/components/schemas/RoleEnum"}],
            "description": "wrapped enum"
        });
        let mut budget = MAX_SAMPLE_NODES;
        assert_eq!(sample(&doc, &enum_wrap, 0, &mut budget), json!("admin"));

        let arr_wrap = json!({
            "allOf": [{"$ref": "#/components/schemas/Tags"}]
        });
        let mut budget = MAX_SAMPLE_NODES;
        assert_eq!(sample(&doc, &arr_wrap, 0, &mut budget), json!(["string"]));

        let inherited = json!({
            "allOf": [{"$ref": "#/components/schemas/Base"}],
            "properties": {
                "active": {"type": "boolean"}
            }
        });
        let mut budget = MAX_SAMPLE_NODES;
        assert_eq!(
            sample(&doc, &inherited, 0, &mut budget),
            json!({"id": 1, "active": true})
        );
    }
}

//! What the Inspector rail lists for an HTTP message: start-line attributes, query, body
//! and cookie parameters, headers.

use kage_http::msg;
use percent_encoding::percent_decode_str;
use serde_json::Value;

use crate::pretty::content_type_of;

/// Body bytes parsed for parameters.
const BODY_MAX: usize = 1024 * 1024;
/// JSON leaves listed, and the depth they are flattened to.
const JSON_ENTRIES: usize = 200;
const JSON_DEPTH: usize = 4;
/// Characters of a multipart field value shown.
const PART_PREVIEW: usize = 200;

/// The parts of one message the Inspector lists.
#[derive(Debug, Default, PartialEq)]
pub struct Facts {
    /// A request (its start line does not begin with `HTTP/`).
    pub request: bool,
    /// A WebSocket frame: attributes and body only.
    pub frame: bool,
    /// Start-line attributes (method, path and protocol; or protocol, status and reason), or a
    /// frame's type, size and JSON validity.
    pub attrs: Vec<(&'static str, String)>,
    /// Decoded query parameters.
    pub query: Vec<(String, String)>,
    /// `Form`, `JSON` or `Multipart`; `""` without body parameters.
    pub body_kind: &'static str,
    /// Body parameters; JSON leaves under their flattened path.
    pub body: Vec<(String, String)>,
    /// Request cookies, or the name and value of each response `Set-Cookie`.
    pub cookies: Vec<(String, String)>,
    /// The header lines, in order.
    pub headers: Vec<(String, String)>,
}

/// `+` as a space, then percent-decoded (form and query encoding).
fn form_decode(s: &str) -> String {
    percent_decode_str(&s.replace('+', " "))
        .decode_utf8_lossy()
        .into_owned()
}

fn pairs(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (form_decode(k), form_decode(v))
        })
        .collect()
}

fn flatten(path: String, value: &Value, depth: usize, out: &mut Vec<(String, String)>) {
    if out.len() >= JSON_ENTRIES {
        return;
    }
    let nested = |key: String| {
        if path.is_empty() {
            key
        } else {
            format!("{path}.{key}")
        }
    };
    match value {
        Value::Object(map) if depth < JSON_DEPTH && !map.is_empty() => {
            for (k, v) in map {
                flatten(nested(k.clone()), v, depth + 1, out);
            }
        }
        Value::Array(items) if depth < JSON_DEPTH && !items.is_empty() => {
            for (i, v) in items.iter().enumerate() {
                flatten(format!("{path}[{i}]"), v, depth + 1, out);
            }
        }
        _ => out.push((path, value.to_string())),
    }
}

/// The value of parameter `name` in a header value like `form-data; name="a"`.
fn header_param<'a>(value: &'a str, name: &str) -> Option<&'a str> {
    value.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().trim_matches('"'))
    })
}

fn multipart(content_type: &str, body: &str) -> Vec<(String, String)> {
    let Some(boundary) = header_param(content_type, "boundary") else {
        return Vec::new();
    };
    let delimiter = format!("--{boundary}");
    body.split(delimiter.as_str())
        .skip(1)
        .filter(|part| !part.starts_with("--"))
        .filter_map(|part| {
            let part = part.strip_prefix("\r\n").or(part.strip_prefix('\n'))?;
            let parsed = msg::parse(part);
            // `parse` takes the first line as a start line; a part has headers only.
            let first = parsed
                .start
                .split_once(':')
                .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
                .unwrap_or_default();
            let disposition = std::iter::once(first)
                .chain(parsed.headers.iter().cloned())
                .find(|(k, _)| k.eq_ignore_ascii_case("content-disposition"))?
                .1;
            let name = header_param(&disposition, "name")?.to_owned();
            let content = parsed
                .body
                .strip_suffix("\r\n")
                .or(parsed.body.strip_suffix('\n'))
                .unwrap_or(&parsed.body);
            let value = match header_param(&disposition, "filename") {
                Some(file) => format!("[file {file}, {} bytes]", content.len()),
                None => content.chars().take(PART_PREVIEW).collect(),
            };
            Some((name, value))
        })
        .collect()
}

/// The facts of an HTTP message `text` (request or response).
pub fn facts(text: &str) -> Facts {
    let parsed = msg::parse(text);
    let request = !parsed.start.starts_with("HTTP/");
    let mut parts = parsed.start.splitn(3, ' ');
    let (first, second, third) = (
        parts.next().unwrap_or_default().to_owned(),
        parts.next().unwrap_or_default().to_owned(),
        parts.next().unwrap_or_default().to_owned(),
    );
    let mut facts = Facts {
        request,
        headers: parsed.headers.clone(),
        ..Facts::default()
    };
    if request {
        facts.query = second
            .split_once('?')
            .map(|(_, q)| pairs(q))
            .unwrap_or_default();
        let path = second.split('?').next().unwrap_or_default().to_owned();
        facts.attrs = vec![("Method", first), ("Path", path), ("Protocol", third)];
    } else {
        facts.attrs = vec![("Protocol", first), ("Status", second), ("Reason", third)];
    }
    for (k, v) in &parsed.headers {
        if request && k.eq_ignore_ascii_case("cookie") {
            facts.cookies.extend(v.split(';').filter_map(|c| {
                let c = c.trim();
                (!c.is_empty()).then(|| {
                    let (name, value) = c.split_once('=').unwrap_or((c, ""));
                    (name.to_owned(), value.to_owned())
                })
            }));
        } else if !request && k.eq_ignore_ascii_case("set-cookie") {
            let (name, value) = v.split_once('=').unwrap_or((v, ""));
            facts
                .cookies
                .push((name.trim().to_owned(), value.to_owned()));
        }
    }
    let body = &parsed.body[..parsed.body.floor_char_boundary(BODY_MAX)];
    let ct = content_type_of(&parsed.headers).to_ascii_lowercase();
    if ct.contains("x-www-form-urlencoded") {
        facts.body_kind = "Form";
        facts.body = pairs(body.trim());
    } else if ct.contains("json") || body.trim_start().starts_with(['{', '[']) {
        if let Ok(value @ (Value::Object(_) | Value::Array(_))) =
            serde_json::from_str::<Value>(body)
        {
            facts.body_kind = "JSON";
            flatten(String::new(), &value, 0, &mut facts.body);
        }
    } else if ct.contains("multipart/form-data") {
        facts.body_kind = "Multipart";
        facts.body = multipart(content_type_of(&parsed.headers), body);
    }
    facts
}

/// The facts of a WebSocket frame: its type, size and JSON validity, and a JSON body's
/// fields. `bytes` are a binary frame's bytes (`text` is then their base64 or text form).
pub fn frame_facts(text: &str, bytes: Option<&[u8]>) -> Facts {
    let size = bytes.map_or(text.len(), <[u8]>::len);
    let json = serde_json::from_str::<Value>(text.trim()).ok();
    let mut facts = Facts {
        frame: true,
        attrs: vec![
            (
                "Type",
                if bytes.is_some() { "Binary" } else { "Text" }.to_owned(),
            ),
            ("Size", format!("{size} bytes")),
            (
                "JSON",
                if json.is_some() { "valid" } else { "—" }.to_owned(),
            ),
        ],
        ..Facts::default()
    };
    if let Some(value @ (Value::Object(_) | Value::Array(_))) = json {
        facts.body_kind = "JSON";
        flatten(String::new(), &value, 0, &mut facts.body);
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn request_facts() {
        let f = facts(
            "POST /a/b?x=1&y=a%20b+c HTTP/1.1\nHost: t\nCookie: s=1; t=2\n\
             Content-Type: application/x-www-form-urlencoded\n\nu=me&p=%26",
        );
        assert!(f.request);
        assert_eq!(f.attrs[0], ("Method", "POST".to_owned()));
        assert_eq!(f.attrs[1], ("Path", "/a/b".to_owned()));
        assert_eq!(f.query, kv(&[("x", "1"), ("y", "a b c")]));
        assert_eq!(f.cookies, kv(&[("s", "1"), ("t", "2")]));
        assert_eq!(f.body_kind, "Form");
        assert_eq!(f.body, kv(&[("u", "me"), ("p", "&")]));
        assert_eq!(f.headers.len(), 3);
    }

    #[test]
    fn response_facts() {
        let f = facts(
            "HTTP/1.1 200 OK\nSet-Cookie: id=7; Path=/; HttpOnly\nContent-Type: application/json\n\n\
             {\"a\":{\"b\":[1,{\"c\":true}]},\"d\":\"x\"}",
        );
        assert!(!f.request);
        assert_eq!(f.attrs[1], ("Status", "200".to_owned()));
        assert_eq!(f.attrs[2], ("Reason", "OK".to_owned()));
        assert_eq!(f.cookies, kv(&[("id", "7; Path=/; HttpOnly")]));
        assert_eq!(f.body_kind, "JSON");
        assert_eq!(
            f.body,
            kv(&[("a.b[0]", "1"), ("a.b[1].c", "true"), ("d", "\"x\"")])
        );
    }

    #[test]
    fn frame_facts_flatten_json() {
        let f = frame_facts(r#"{"args":[1,2],"op":"sub"}"#, None);
        assert!(f.frame && !f.request);
        assert_eq!(f.attrs[0], ("Type", "Text".to_owned()));
        assert_eq!(f.attrs[1], ("Size", "25 bytes".to_owned()));
        assert_eq!(f.attrs[2], ("JSON", "valid".to_owned()));
        assert_eq!(f.body_kind, "JSON");
        assert_eq!(
            f.body,
            kv(&[("args[0]", "1"), ("args[1]", "2"), ("op", "\"sub\"")])
        );
        assert!(f.headers.is_empty() && f.query.is_empty() && f.cookies.is_empty());
        let bin = frame_facts("AAE=", Some(&[0, 1]));
        assert_eq!(bin.attrs[0], ("Type", "Binary".to_owned()));
        assert_eq!(bin.attrs[1], ("Size", "2 bytes".to_owned()));
        assert_eq!(bin.attrs[2], ("JSON", "—".to_owned()));
        assert!(bin.body.is_empty());
    }

    #[test]
    fn multipart_fields() {
        let f = facts(
            "POST / HTTP/1.1\nContent-Type: multipart/form-data; boundary=XX\n\n\
             --XX\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n\
             --XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.png\"\r\n\
             Content-Type: image/png\r\n\r\n1234\r\n--XX--\r\n",
        );
        assert_eq!(f.body_kind, "Multipart");
        assert_eq!(
            f.body,
            kv(&[("a", "hello"), ("f", "[file x.png, 4 bytes]")])
        );
    }
}

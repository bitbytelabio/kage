//! What the Inspector rail lists for an HTTP message: start-line attributes, query, body
//! and cookie parameters, headers, JWTs; and where each JSON, multipart and XML body field
//! sits, so it can be edited in place.

use std::ops::Range;

use kage_http::msg;
use percent_encoding::percent_decode_str;
use serde_json::Value;

use crate::json_spans::{self, JSON_ENTRIES};
use crate::jwt::{self, Jwt};
use crate::pretty::content_type_of;

/// Body bytes parsed for parameters.
const BODY_MAX: usize = 1024 * 1024;
/// Characters of a multipart field value shown.
const PART_PREVIEW: usize = 200;

/// Where a body field sits, in bytes of the body (`msg::split(text).1` of a message, the
/// whole text of a frame).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Field {
    /// The value: a JSON token (a string with its quotes), a multipart part's content (a
    /// file part's filename), an XML text node or attribute value.
    pub value: Range<usize>,
    /// What removing the field removes: a JSON member from its key, an array item, a whole
    /// multipart part from its delimiter line.
    pub member: Range<usize>,
    /// The name: a JSON key with its quotes, a multipart part's `name` parameter.
    pub name: Option<Range<usize>>,
    /// A JSON string value.
    pub string: bool,
}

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
    /// `Form`, `JSON`, `Multipart` or `XML`; `""` without body parameters.
    pub body_kind: &'static str,
    /// Body parameters; JSON leaves under their flattened path, XML text under its element
    /// path and attributes as `path@name`.
    pub body: Vec<(String, String)>,
    /// Where each body parameter sits (JSON, multipart, XML; one per `body` entry); empty
    /// for a form or a body past the parse limit.
    pub fields: Vec<Field>,
    /// Where a new JSON member goes: the root object's closing `}`.
    pub json_insert: Option<usize>,
    /// Where a new multipart part goes (the closing delimiter line), and the boundary.
    pub multipart_insert: Option<(usize, String)>,
    /// Request cookies, or the name and value of each response `Set-Cookie`.
    pub cookies: Vec<(String, String)>,
    /// Each response `Set-Cookie`'s attributes (`Path=/; HttpOnly`), beside `cookies`.
    pub set_cookie_attrs: Vec<String>,
    /// The header lines, in order.
    pub headers: Vec<(String, String)>,
    /// The JWTs in the message.
    pub jwts: Vec<Jwt>,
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

/// The value of parameter `name` in a header value like `form-data; name="a"`.
fn header_param<'a>(value: &'a str, name: &str) -> Option<&'a str> {
    value.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().trim_matches('"'))
    })
}

/// The byte offset of `sub`, a slice of `whole`, in `whole`.
fn offset_in(whole: &str, sub: &str) -> usize {
    sub.as_ptr() as usize - whole.as_ptr() as usize
}

/// A multipart body's fields: `(name, shown value, where)`; a file part shows as
/// `[file NAME, N bytes]` and its value range is the filename. Also where a new part goes.
type Parts = (Vec<(String, String, Field)>, Option<(usize, String)>);

fn multipart(content_type: &str, body: &str) -> Parts {
    let Some(boundary) = header_param(content_type, "boundary") else {
        return (Vec::new(), None);
    };
    let delimiter = format!("--{boundary}");
    let starts: Vec<usize> = body
        .match_indices(delimiter.as_str())
        .map(|(i, _)| i)
        .collect();
    let mut out = Vec::new();
    let mut insert = None;
    for (n, &at) in starts.iter().enumerate() {
        let rest = &body[at + delimiter.len()..];
        if rest.starts_with("--") {
            insert = Some((at, boundary.to_owned()));
            break;
        }
        let end = starts.get(n + 1).copied().unwrap_or(body.len());
        let part = &body[at + delimiter.len()..end];
        let Some(part) = part.strip_prefix("\r\n").or(part.strip_prefix('\n')) else {
            continue;
        };
        let (head, content) = msg::split(part);
        let disposition = head.split('\n').find_map(|line| {
            let line = line.strip_suffix('\r').unwrap_or(line);
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-disposition")
                .then_some(v)
        });
        let Some(disposition) = disposition else {
            continue;
        };
        let Some(name) = header_param(disposition, "name") else {
            continue;
        };
        let content = content
            .strip_suffix("\r\n")
            .or(content.strip_suffix('\n'))
            .unwrap_or(content);
        let (shown, value) = match header_param(disposition, "filename") {
            Some(file) => (format!("[file {file}, {} bytes]", content.len()), file),
            None => (content.chars().take(PART_PREVIEW).collect(), content),
        };
        let value_at = offset_in(body, value);
        let name_at = offset_in(body, name);
        out.push((
            name.to_owned(),
            shown,
            Field {
                value: value_at..value_at + value.len(),
                member: at..end,
                name: Some(name_at..name_at + name.len()),
                string: false,
            },
        ));
    }
    (out, insert)
}

/// Whether a body with content type `ct` (lowercase) is XML.
fn is_xml(ct: &str, body: &str) -> bool {
    (ct.contains("xml") && !ct.contains("html")) || body.trim_start().starts_with("<?xml")
}

/// An XML body's fields: each element holding only text (`root/item[2]/name`, `[n]` only
/// among same-named siblings) and each attribute (`path@name`).
fn xml_fields(body: &str) -> Vec<(String, String, Field)> {
    let Ok(doc) = roxmltree::Document::parse(body) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut stack = vec![(
        doc.root_element(),
        doc.root_element().tag_name().name().to_owned(),
    )];
    while let Some((node, path)) = stack.pop() {
        if out.len() >= JSON_ENTRIES {
            break;
        }
        for a in node.attributes() {
            let value = a.range_value();
            out.push((
                format!("{path}@{}", a.name()),
                a.value().to_owned(),
                Field {
                    value: value.clone(),
                    member: value,
                    name: None,
                    string: false,
                },
            ));
        }
        let children: Vec<roxmltree::Node> = node.children().collect();
        if !children.is_empty() && children.iter().all(|c| c.is_text()) {
            if let [text] = children.as_slice() {
                let range = text.range();
                out.push((
                    path.clone(),
                    text.text().unwrap_or_default().to_owned(),
                    Field {
                        value: range.clone(),
                        member: range,
                        name: None,
                        string: false,
                    },
                ));
            }
            continue;
        }
        let elements: Vec<roxmltree::Node> =
            children.into_iter().filter(|c| c.is_element()).collect();
        let mut named: Vec<(roxmltree::Node, String)> = Vec::with_capacity(elements.len());
        for (i, el) in elements.iter().enumerate() {
            let name = el.tag_name().name();
            let same = elements
                .iter()
                .filter(|e| e.tag_name().name() == name)
                .count();
            let child = if same > 1 {
                let n = elements[..=i]
                    .iter()
                    .filter(|e| e.tag_name().name() == name)
                    .count();
                format!("{path}/{name}[{n}]")
            } else {
                format!("{path}/{name}")
            };
            named.push((*el, child));
        }
        // Depth-first in document order: the first child is popped next.
        stack.extend(named.into_iter().rev());
    }
    out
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
    facts.jwts = jwt::find(text, true);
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
            let (pair, attrs) = v.split_once(';').unwrap_or((v, ""));
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            facts
                .cookies
                .push((name.trim().to_owned(), value.trim().to_owned()));
            facts.set_cookie_attrs.push(attrs.trim().to_owned());
        }
    }
    // The body exactly as the message holds it, so field ranges index it.
    let whole = msg::split(text).1;
    let cut = whole.len() > BODY_MAX;
    let body = &whole[..whole.floor_char_boundary(BODY_MAX)];
    let ct = content_type_of(&parsed.headers).to_ascii_lowercase();
    if ct.contains("x-www-form-urlencoded") {
        facts.body_kind = "Form";
        facts.body = pairs(body.trim());
    } else if ct.contains("json") || body.trim_start().starts_with(['{', '[']) {
        if let Ok(Value::Object(_) | Value::Array(_)) = serde_json::from_str::<Value>(body) {
            facts.body_kind = "JSON";
            let (leaves, insert) = json_spans::leaves(body);
            facts.set_fields(leaves, !cut);
            facts.json_insert = insert.filter(|_| !cut);
        }
    } else if ct.contains("multipart/form-data") {
        facts.body_kind = "Multipart";
        let (parts, insert) = multipart(content_type_of(&parsed.headers), body);
        facts.set_fields(parts, !cut);
        facts.multipart_insert = insert.filter(|_| !cut);
    } else if is_xml(&ct, body) {
        let fields = xml_fields(body);
        if !fields.is_empty() {
            facts.body_kind = "XML";
            facts.set_fields(fields, !cut);
        }
    }
    facts
}

impl Facts {
    /// The body parameters from `(name, shown, where)`; where they sit when `spans`.
    fn set_fields(&mut self, fields: Vec<(String, String, Field)>, spans: bool) {
        for (name, shown, field) in fields {
            self.body.push((name, shown));
            if spans {
                self.fields.push(field);
            }
        }
    }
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
    if let Some(Value::Object(_) | Value::Array(_)) = json {
        facts.body_kind = "JSON";
        let (leaves, insert) = json_spans::leaves(text);
        facts.set_fields(leaves, true);
        facts.json_insert = insert;
    }
    if bytes.is_none() {
        facts.jwts = jwt::find(text, false);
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
        assert_eq!(f.cookies, kv(&[("id", "7")]));
        assert_eq!(f.set_cookie_attrs, ["Path=/; HttpOnly"]);
        assert_eq!(f.body_kind, "JSON");
        assert_eq!(
            f.body,
            kv(&[("a.b[0]", "1"), ("a.b[1].c", "true"), ("d", "x")])
        );
        assert_eq!(f.fields.len(), 3);
        let body = msg::split("HTTP/1.1 200 OK\nSet-Cookie: id=7; Path=/; HttpOnly\nContent-Type: application/json\n\n\
             {\"a\":{\"b\":[1,{\"c\":true}]},\"d\":\"x\"}").1;
        assert_eq!(&body[f.fields[2].value.clone()], "\"x\"");
        assert_eq!(f.json_insert, Some(body.len() - 1));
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
            kv(&[("args[0]", "1"), ("args[1]", "2"), ("op", "sub")])
        );
        assert_eq!(f.fields[2].value, 19..24);
        assert!(f.headers.is_empty() && f.query.is_empty() && f.cookies.is_empty());
        let bin = frame_facts("AAE=", Some(&[0, 1]));
        assert_eq!(bin.attrs[0], ("Type", "Binary".to_owned()));
        assert_eq!(bin.attrs[1], ("Size", "2 bytes".to_owned()));
        assert_eq!(bin.attrs[2], ("JSON", "—".to_owned()));
        assert!(bin.body.is_empty());
    }

    #[test]
    fn multipart_fields() {
        let text = "POST / HTTP/1.1\nContent-Type: multipart/form-data; boundary=XX\n\n\
             --XX\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n\
             --XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.png\"\r\n\
             Content-Type: image/png\r\n\r\n1234\r\n--XX--\r\n";
        let f = facts(text);
        assert_eq!(f.body_kind, "Multipart");
        assert_eq!(
            f.body,
            kv(&[("a", "hello"), ("f", "[file x.png, 4 bytes]")])
        );
        let body = msg::split(text).1;
        assert_eq!(&body[f.fields[0].value.clone()], "hello");
        assert_eq!(&body[f.fields[0].name.clone().unwrap()], "a");
        assert!(body[f.fields[0].member.clone()].starts_with("--XX\r\n"));
        assert!(body[f.fields[1].member.clone()].ends_with("1234\r\n"));
        assert_eq!(
            &body[f.fields[1].value.clone()],
            "x.png",
            "a file part's filename"
        );
        let (at, boundary) = f.multipart_insert.clone().expect("closing delimiter");
        assert!(body[at..].starts_with("--XX--"));
        assert_eq!(boundary, "XX");
    }

    #[test]
    fn xml_text_and_attribute_spans() {
        let text = "POST / HTTP/1.1\nContent-Type: application/xml\n\n\
             <a id=\"7\"><b>x &amp; y</b><c>1</c><c>2</c><d/></a>";
        let f = facts(text);
        assert_eq!(f.body_kind, "XML");
        assert_eq!(
            f.body,
            kv(&[
                ("a@id", "7"),
                ("a/b", "x & y"),
                ("a/c[1]", "1"),
                ("a/c[2]", "2")
            ])
        );
        let body = msg::split(text).1;
        assert_eq!(&body[f.fields[0].value.clone()], "7");
        assert_eq!(&body[f.fields[1].value.clone()], "x &amp; y");
        assert!(f.fields.iter().all(|x| x.name.is_none()));
        assert!(
            facts("POST / HTTP/1.1\nContent-Type: text/html\n\n<a>x</a>")
                .fields
                .is_empty()
        );
    }

    #[test]
    fn jwts_are_found() {
        let token = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.";
        let f = facts(&format!(
            "GET / HTTP/1.1\nAuthorization: Bearer {token}\n\n"
        ));
        assert_eq!(f.jwts.len(), 1);
        assert_eq!(f.jwts[0].alg, "none");
        assert_eq!(f.jwts[0].place, "Authorization");
    }
}

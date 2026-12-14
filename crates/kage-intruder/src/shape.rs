//! How an active-scan probe changes a recorded request: its body replaced, a payload written
//! into one insertion point, the request line rewritten and headers removed or set.
//!
//! Requests are wire text (one char per byte up to U+00FF, see [`kage_wire::bytes`]) unless
//! [`Shape::utf8`] says the caller sends them as UTF-8.

use std::borrow::Cow;

use crate::{insert_payload, remove_header, set_header, set_request_line};

/// Replaces the body of a raw request, fixing `Content-Length` (and `Content-Type` when
/// given). `Content-Length` counts the bytes [`kage_wire::bytes::wire_bytes`] sends, or the
/// UTF-8 bytes when `utf8` is set.
pub fn with_body(raw: &str, body: &str, content_type: Option<&str>, utf8: bool) -> String {
    let (head, _) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
    let mut out = String::with_capacity(head.len() + body.len() + 64);
    for (i, line) in head.split("\r\n").enumerate() {
        let name = line
            .split_once(':')
            .map(|(n, _)| n.trim().to_ascii_lowercase());
        let drop = i > 0
            && (matches!(
                name.as_deref(),
                Some("content-length" | "transfer-encoding")
            ) || (content_type.is_some() && name.as_deref() == Some("content-type")));
        if !drop {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    if let Some(ct) = content_type {
        out.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    let len = if utf8 {
        body.len()
    } else {
        kage_wire::bytes::wire_bytes(body).len()
    };
    out.push_str(&format!("Content-Length: {len}\r\n\r\n"));
    out.push_str(body);
    out
}

/// How a probe changes the recorded request.
#[derive(Debug, Clone, Default)]
pub struct Shape {
    /// The new body (`Some("")` empties it); `None` keeps the recorded one.
    pub body: Option<String>,
    /// The `Content-Type` sent with a replaced body.
    pub content_type: Option<String>,
    /// The insertion point id the payload is written into (empty: none).
    pub point: String,
    /// The payload written into `point`.
    pub payload: String,
    /// Writes the payload as-is, not encoded for its place.
    pub raw: bool,
    /// The new request method.
    pub method: Option<String>,
    /// The new request target; starts with `/`.
    pub path: Option<String>,
    /// Headers removed.
    pub del_headers: Vec<String>,
    /// Headers set (replaced or added), in order.
    pub set_headers: Vec<(String, String)>,
    /// The caller sends the shaped request as UTF-8 (`String::into_bytes`), not as wire
    /// text, so `Content-Length` counts UTF-8 bytes.
    pub utf8: bool,
}

impl Shape {
    /// Expands placeholders (`{{…}}`) in every string the shape writes with `ex`, so
    /// `Content-Length` counts the sent bytes.
    pub fn expand_with<E>(
        &mut self,
        mut ex: impl FnMut(&str) -> Result<String, E>,
    ) -> Result<(), E> {
        if self.payload.contains("{{") {
            self.payload = ex(&self.payload)?;
        }
        if let Some(b) = self.body.as_mut().filter(|b| b.contains("{{")) {
            *b = ex(b)?;
        }
        if let Some(p) = self.path.as_mut().filter(|p| p.contains("{{")) {
            *p = ex(p)?;
        }
        for (_, v) in &mut self.set_headers {
            if v.contains("{{") {
                *v = ex(v)?;
            }
        }
        Ok(())
    }

    /// Whether the probe writes into the credentials a persona sends (a cookie,
    /// `Authorization`, an API-key header): its 401 is the probe's answer, not a sign the
    /// persona logged out.
    pub fn tampers_credentials(&self) -> bool {
        let cred = |name: &str| kage_view::is_credential_header(name);
        self.point.starts_with("cookie:")
            || self
                .point
                .strip_prefix("header:")
                .is_some_and(|h| cred(h.split(['>', '#']).next().unwrap_or(h)))
            || self.set_headers.iter().any(|(n, _)| cred(n))
            || self.del_headers.iter().any(|n| cred(n))
    }
}

/// Whether `name` can be a cookie name (an RFC 6265 token) written as is.
fn cookie_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
                    b,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                        | b'{'
                        | b'}'
                        | b'#'
                )
        })
}

/// Methods whose empty body needs no `Content-Length`.
const BODYLESS: [&str; 5] = ["GET", "HEAD", "OPTIONS", "TRACE", "TRACK"];

/// `raw` changed by `s`, in order: body replaced, payload written into `point` of the result,
/// request line method/target replaced (the other part kept), headers removed, headers set
/// (replace or add; `Host` included). An emptied body under a bodyless method (`GET`,
/// `TRACE`…) also drops `Content-Length`.
pub fn shape(raw: &str, s: &Shape) -> Result<String, String> {
    shape_inner(raw, s, false)
}

/// Like [`shape`], used after persona application: if `s.point` targets `cookie:<name>` that
/// the persona replaced or dropped, appends that cookie rather than failing with
/// `unknown insertion point cookie:<name>`.
pub fn shape_after_persona(raw: &str, s: &Shape) -> Result<String, String> {
    shape_inner(raw, s, true)
}

/// Applies only `method`/`path` from `s` onto `raw`, so a persona's path-scoped cookies are
/// chosen for the shaped request path.
pub fn shape_request_line(raw: &str, s: &Shape) -> Result<String, String> {
    if s.method.is_none() && s.path.is_none() {
        return Ok(raw.to_owned());
    }
    if s.path.as_deref().is_some_and(|p| !p.starts_with('/')) {
        return Err("path must start with /".to_owned());
    }
    let mut current = raw.lines().next().unwrap_or_default().split(' ');
    let method = s
        .method
        .as_deref()
        .unwrap_or(current.next().unwrap_or_default())
        .to_owned();
    let target = s
        .path
        .as_deref()
        .unwrap_or(current.next().unwrap_or("/"))
        .to_owned();
    set_request_line(raw, &method, &target)
}

/// Encodes a cookie value for fallback injection unless `raw_mode` is set.
fn encode_cookie_val(payload: &str, raw_mode: bool) -> String {
    if raw_mode {
        return payload.to_owned();
    }
    let mut out = String::with_capacity(payload.len());
    for b in payload.bytes() {
        match b {
            b';' | b',' | b' ' | b'\r' | b'\n' | b'"' | b'\\' | b'%' => {
                out.push_str(&format!("%{b:02X}"));
            }
            0x21..=0x7E => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Appends `name=val` to all existing `Cookie:` headers of `raw` (joined with `; `),
/// or adds one if absent.
fn upsert_cookie(raw: &str, name: &str, val: &str) -> Result<String, String> {
    let pair = format!("{name}={val}");
    let head = raw.split_once("\r\n\r\n").map_or(raw, |(h, _)| h);
    let mut parts: Vec<&str> = head
        .split("\r\n")
        .skip(1)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            if !k.trim().eq_ignore_ascii_case("cookie") {
                return None;
            }
            let v = v.trim();
            (!v.is_empty()).then_some(v)
        })
        .collect();
    parts.push(&pair);
    let combined = parts.join("; ");
    set_header(raw, "Cookie", &combined)
}

fn shape_inner(raw: &str, s: &Shape, cookie_fallback: bool) -> Result<String, String> {
    let mut out = match &s.body {
        Some(b) => with_body(raw, b, s.content_type.as_deref(), s.utf8),
        None => raw.to_owned(),
    };
    if !s.point.is_empty() {
        out = match insert_payload(&out, &s.point, &s.payload, s.raw) {
            Ok(v) => v,
            Err(e) if cookie_fallback && s.point.starts_with("cookie:") => {
                // Only a plain cookie the persona dropped is added back; a nested
                // (`cookie:a>b64>json:/id`) or numbered (`cookie:a#2`) point is not a name.
                let name = &s.point["cookie:".len()..];
                if !cookie_name_ok(name) {
                    return Err(e);
                }
                upsert_cookie(&out, name, &encode_cookie_val(&s.payload, s.raw))?
            }
            Err(e) => return Err(e),
        };
    }
    if s.method.is_some() || s.path.is_some() {
        out = shape_request_line(&out, s)?;
    }
    if s.body.as_deref() == Some("") {
        let method = out
            .lines()
            .next()
            .and_then(|l| l.split(' ').next())
            .unwrap_or_default();
        if BODYLESS.iter().any(|m| m.eq_ignore_ascii_case(method)) {
            out = remove_header(&out, "Content-Length")?;
        }
    }
    for name in &s.del_headers {
        out = remove_header(&out, name)?;
    }
    for (name, value) in &s.set_headers {
        out = set_header(&out, name, value)?;
    }
    Ok(out)
}

/// The `Name: value` header pairs of a raw HTTP/1 head, credentials redacted when `redact`.
pub fn raw_head_headers(raw: &str, redact: bool) -> Vec<[String; 2]> {
    let head = raw.split_once("\r\n\r\n").map_or(raw, |(h, _)| h);
    let head = if redact {
        Cow::Owned(kage_view::redact_head(head))
    } else {
        Cow::Borrowed(head)
    };
    head.lines()
        .skip(1)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            let k = k.trim();
            (!k.is_empty()).then(|| [k.to_owned(), v.trim().to_owned()])
        })
        .collect()
}

/// `scheme://authority` of `url`, as written.
pub fn origin_of(url: &str) -> &str {
    let after = url.find("://").map_or(0, |i| i + 3);
    let end = url[after..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| after + i);
    &url[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expanded_body_sets_content_length() {
        let mut s = Shape {
            body: Some("<a>{{oast:xxe-oob}}</a>".into()),
            ..Shape::default()
        };
        s.expand_with(|t| {
            Ok::<_, String>(t.replace("{{oast:xxe-oob}}", "abcdefghij.oast.example"))
        })
        .expect("expand");
        let out = shape("POST / HTTP/1.1\r\nHost: h\r\n\r\n", &s).expect("shape");
        assert!(
            out.ends_with("Content-Length: 30\r\n\r\n<a>abcdefghij.oast.example</a>"),
            "{out}"
        );
    }

    #[test]
    fn body_replacement_fixes_length_and_type() {
        let raw = "POST /a HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let out = with_body(raw, "<x/>", Some("application/xml"), false);
        assert_eq!(
            out,
            "POST /a HTTP/1.1\r\nHost: h\r\nContent-Type: application/xml\r\nContent-Length: 4\r\n\r\n<x/>"
        );
        let keep = with_body("GET / HTTP/1.1\r\nHost: h\r\n\r\n", "ab", None, false);
        assert!(keep.ends_with("Content-Length: 2\r\n\r\nab"), "{keep}");
        // Wire text: `é` (U+00E9) goes out as one byte.
        let latin1 = with_body("POST / HTTP/1.1\r\nHost: h\r\n\r\n", "é", None, false);
        assert!(latin1.ends_with("Content-Length: 1\r\n\r\né"), "{latin1}");
        // UTF-8 text: the same `é` is two bytes.
        let utf8 = with_body("POST / HTTP/1.1\r\nHost: h\r\n\r\n", "é", None, true);
        assert!(utf8.ends_with("Content-Length: 2\r\n\r\né"), "{utf8}");
    }

    const POST: &str = "POST /a?x=1 HTTP/1.1\r\nHost: h\r\nCookie: a=1\r\nX-T: 1\r\nCookie: b=2\r\nContent-Type: application/xml\r\nContent-Length: 16\r\n\r\n<r><a>1</a></r>!";

    #[test]
    fn empty_body_drops_the_post_body_on_get() {
        let s = Shape {
            body: Some(String::new()),
            method: Some("GET".into()),
            path: Some("/x".into()),
            del_headers: vec!["Content-Type".into()],
            ..Shape::default()
        };
        assert_eq!(
            shape(POST, &s).expect("shape"),
            "GET /x HTTP/1.1\r\nHost: h\r\nCookie: a=1\r\nX-T: 1\r\nCookie: b=2\r\n\r\n"
        );
    }

    #[test]
    fn shape_replaces_request_line_and_headers() {
        let s = Shape {
            method: Some("GET".into()),
            path: Some("/admin/.".into()),
            body: Some(String::new()),
            del_headers: vec!["Content-Type".into(), "cookie".into()],
            set_headers: vec![("Host".into(), "x.example".into())],
            ..Shape::default()
        };
        assert_eq!(
            shape(POST, &s).expect("shape"),
            "GET /admin/. HTTP/1.1\r\nHost: x.example\r\nX-T: 1\r\n\r\n"
        );
        let s = Shape {
            method: Some("TRACE".into()),
            ..Shape::default()
        };
        let out = shape(POST, &s).expect("method only");
        assert!(
            out.starts_with("TRACE /a?x=1 HTTP/1.1\r\nHost: h\r\n"),
            "{out}"
        );
        assert!(
            out.ends_with("Content-Length: 16\r\n\r\n<r><a>1</a></r>!"),
            "{out}"
        );
        let err = shape(
            POST,
            &Shape {
                path: Some("admin".into()),
                ..Shape::default()
            },
        )
        .expect_err("relative path");
        assert_eq!(err, "path must start with /");
    }

    #[test]
    fn shape_writes_the_point_after_the_body() {
        let body = "<!DOCTYPE r [<!ENTITY kgx SYSTEM \"file:///etc/passwd\">]><r><a>1</a></r>";
        let s = Shape {
            body: Some(body.into()),
            point: "xml:/r/a".into(),
            payload: "&kgx;".into(),
            raw: true,
            ..Shape::default()
        };
        let out = shape(POST, &s).expect("shape");
        let want = body.replace(">1<", ">&kgx;<");
        assert!(
            out.ends_with(&format!("Content-Length: {}\r\n\r\n{want}", want.len())),
            "{out}"
        );
    }

    #[test]
    fn origin_keeps_scheme_and_authority() {
        assert_eq!(origin_of("https://h:8443/a/b?c"), "https://h:8443");
        assert_eq!(origin_of("http://h?q"), "http://h");
        assert_eq!(origin_of("http://h"), "http://h");
    }

    #[test]
    fn shape_after_persona_handles_replaced_cookies_and_path_preapply() {
        let s = Shape {
            point: "cookie:old_sid".into(),
            payload: "' OR 1=1".into(),
            path: Some("/admin/panel".into()),
            ..Shape::default()
        };
        let pre = shape_request_line(POST, &s).expect("preapply path");
        assert!(pre.starts_with("POST /admin/panel HTTP/1.1\r\n"), "{pre}");
        let with_persona = "POST /admin/panel HTTP/1.1\r\nHost: h\r\nCookie: auth=tok\r\n\r\n";
        let out = shape_after_persona(with_persona, &s).expect("cookie fallback");
        assert!(
            out.contains("Cookie: auth=tok; old_sid='%20OR%201=1\r\n"),
            "{out}"
        );
    }

    #[test]
    fn credential_shapes_skip_the_persona_refresh() {
        let probe = |point: &str, set: &[&str], del: &[&str]| Shape {
            point: point.into(),
            set_headers: set
                .iter()
                .map(|n| ((*n).to_owned(), "v".to_owned()))
                .collect(),
            del_headers: del.iter().map(|n| (*n).to_owned()).collect(),
            ..Shape::default()
        };
        assert!(probe("cookie:sid", &[], &[]).tampers_credentials());
        assert!(probe("header:Authorization>b64", &[], &[]).tampers_credentials());
        assert!(probe("", &["X-Api-Key"], &[]).tampers_credentials());
        assert!(probe("", &[], &["authorization"]).tampers_credentials());
        assert!(!probe("query:id", &["Host"], &["Origin"]).tampers_credentials());
    }

    #[test]
    fn head_headers_parse_and_redact() {
        let raw =
            "GET / HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer abcdefghijklmnop\r\n\r\nbody: x";
        let plain = raw_head_headers(raw, false);
        assert_eq!(
            plain,
            [
                ["Host".to_owned(), "h".to_owned()],
                [
                    "Authorization".to_owned(),
                    "Bearer abcdefghijklmnop".to_owned()
                ]
            ]
        );
        let redacted = raw_head_headers(raw, true);
        assert_eq!(redacted.len(), 2);
        assert_ne!(redacted[1][1], "Bearer abcdefghijklmnop");
    }

    #[test]
    fn empty_body_on_bodyless_method_without_override_strips_content_length() {
        let s = Shape {
            body: Some(String::new()),
            ..Shape::default()
        };
        for m in BODYLESS {
            let raw = format!("{m} /a HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello");
            let out = shape(&raw, &s).expect("shape");
            assert_eq!(out, format!("{m} /a HTTP/1.1\r\nHost: h\r\n\r\n"), "{m}");
        }
        // POST with empty body retains Content-Length: 0.
        let post_out = shape(POST, &s).expect("post");
        assert!(
            post_out.ends_with("Content-Length: 0\r\n\r\n"),
            "{post_out}"
        );
        // GET with non-empty body keeps its Content-Length.
        let get_non_empty = shape(
            "GET /a HTTP/1.1\r\nHost: h\r\n\r\n",
            &Shape {
                body: Some("abc".into()),
                ..Shape::default()
            },
        )
        .expect("get non-empty");
        assert!(
            get_non_empty.ends_with("Content-Length: 3\r\n\r\nabc"),
            "{get_non_empty}"
        );
    }

    #[test]
    fn upsert_cookie_joins_all_existing_cookie_headers() {
        let multi =
            "GET / HTTP/1.1\r\nHost: h\r\nCookie: a=1\r\nX-T: 1\r\nCookie: b=2; c=3\r\n\r\n";
        let out = upsert_cookie(multi, "sid", "tok").expect("upsert");
        assert_eq!(
            out,
            "GET / HTTP/1.1\r\nHost: h\r\nCookie: a=1; b=2; c=3; sid=tok\r\nX-T: 1\r\n\r\n"
        );
        let with_blank = "GET / HTTP/1.1\r\nHost: h\r\nCookie:   \r\nCookie: a=1\r\n\r\n";
        let out = upsert_cookie(with_blank, "sid", "tok").expect("upsert blank");
        assert_eq!(
            out,
            "GET / HTTP/1.1\r\nHost: h\r\nCookie: a=1; sid=tok\r\n\r\n"
        );
        let absent = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
        let out = upsert_cookie(absent, "sid", "tok").expect("upsert absent");
        assert_eq!(out, "GET / HTTP/1.1\r\nHost: h\r\nCookie: sid=tok\r\n\r\n");
    }
}

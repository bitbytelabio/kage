//! `http_*` helpers: read and edit raw HTTP/1 messages held as Latin-1 text (`target.req`,
//! `req.response`). Header names match case-insensitively and values are trimmed; writers keep
//! every other byte, the line endings and the header order.

use rhai::{Array, Dynamic, Engine, EvalAltResult, Map};

use kage_wire::bytes::wire_bytes;

type Fallible<T> = Result<T, Box<EvalAltResult>>;

/// The head of a message: `len` bytes of start line and header lines (each with its line
/// ending), then the blank line `eol`, then the body.
#[derive(Clone, Copy)]
struct Head {
    len: usize,
    eol: &'static str,
}

impl Head {
    /// The earliest of `\r\n\r\n` and `\n\n` ends the head.
    fn find(msg: &str) -> Option<Head> {
        match (msg.find("\r\n\r\n"), msg.find("\n\n")) {
            (Some(a), Some(b)) if a <= b => Some(Head {
                len: a + 2,
                eol: "\r\n",
            }),
            (Some(a), None) => Some(Head {
                len: a + 2,
                eol: "\r\n",
            }),
            (_, Some(b)) => Some(Head {
                len: b + 1,
                eol: "\n",
            }),
            (None, None) => None,
        }
    }

    fn body_start(self) -> usize {
        self.len + self.eol.len()
    }
}

/// A head line split into its text and its line ending.
fn split_eol(line: &str) -> (&str, &str) {
    let text = line.strip_suffix('\n').unwrap_or(line);
    let text = text.strip_suffix('\r').unwrap_or(text);
    (text, &line[text.len()..])
}

/// `(name, value)` of a header line, both trimmed.
fn field(text: &str) -> Option<(&str, &str)> {
    let (n, v) = text.split_once(':')?;
    Some((n.trim(), v.trim()))
}

/// `msg` past every leading interim `HTTP/1.x 1xx` head except `101`.
fn final_message(mut msg: &str) -> &str {
    while msg.starts_with("HTTP/1.") {
        let status = msg
            .split(' ')
            .nth(1)
            .and_then(|s| s.get(..3))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if !(100..200).contains(&status) || status == 101 {
            break;
        }
        match Head::find(msg) {
            Some(head) => msg = &msg[head.body_start()..],
            None => break,
        }
    }
    msg
}

/// Values of every `name` header of the final head; none without a head end.
fn values<'a>(msg: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    let msg = final_message(msg);
    let head = Head::find(msg).map_or("", |h| &msg[..h.len]);
    head.split_inclusive('\n').skip(1).filter_map(move |line| {
        let (n, v) = field(split_eol(line).0)?;
        n.eq_ignore_ascii_case(name).then_some(v)
    })
}

pub(super) fn header(msg: &str, name: &str) -> Option<String> {
    values(msg, name).next().map(str::to_owned)
}

pub(super) fn headers(msg: &str, name: &str) -> Vec<String> {
    values(msg, name).map(str::to_owned).collect()
}

pub(super) fn body(msg: &str) -> String {
    let msg = final_message(msg);
    Head::find(msg).map_or_else(String::new, |h| msg[h.body_start()..].to_owned())
}

/// `name → value` of every `Set-Cookie`, attributes dropped; a later cookie wins.
pub(super) fn response_cookies(msg: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for v in values(msg, "set-cookie") {
        let pair = v.split(';').next().unwrap_or_default();
        let Some((n, val)) = pair.split_once('=') else {
            continue;
        };
        let (n, val) = (n.trim(), val.trim());
        match out.iter_mut().find(|(k, _)| k == n) {
            Some(slot) => val.clone_into(&mut slot.1),
            None => out.push((n.to_owned(), val.to_owned())),
        }
    }
    out
}

/// The head of a message a writer edits; throws without a head end.
fn head_of(msg: &str, what: &str) -> Result<Head, String> {
    Head::find(msg).ok_or_else(|| format!("{what}: no blank line ends the head"))
}

/// Rebuilds `msg` with each header line passed through `edit` (`None` drops it), then `add`
/// before the blank line when given.
fn rewrite_headers(
    msg: &str,
    head: Head,
    mut edit: impl FnMut(&str) -> Option<String>,
    add: Option<String>,
) -> String {
    let mut out = String::with_capacity(msg.len() + 64);
    let mut lines = msg[..head.len].split_inclusive('\n');
    out.push_str(lines.next().unwrap_or_default());
    for line in lines {
        let (text, eol) = split_eol(line);
        if let Some(text) = edit(text) {
            out.push_str(&text);
            out.push_str(eol);
        }
    }
    if let Some(line) = add {
        out.push_str(&line);
        out.push_str(head.eol);
    }
    out.push_str(&msg[head.len..]);
    out
}

fn is_named(text: &str, name: &str) -> bool {
    field(text).is_some_and(|(n, _)| n.eq_ignore_ascii_case(name))
}

/// `msg` with header `name` set to `value`: its first line replaced (later ones dropped), else
/// added after the last header.
pub fn set_header(msg: &str, name: &str, value: &str) -> Result<String, String> {
    let head = head_of(msg, "http_set_header")?;
    let mut seen = false;
    let out = rewrite_headers(
        msg,
        head,
        |text| {
            if !is_named(text, name) {
                return Some(text.to_owned());
            }
            if seen {
                return None;
            }
            seen = true;
            Some(format!("{name}: {value}"))
        },
        None,
    );
    if seen {
        return Ok(out);
    }
    Ok(rewrite_headers(
        msg,
        head,
        |text| Some(text.to_owned()),
        Some(format!("{name}: {value}")),
    ))
}

/// `msg` without any `name` header line.
pub fn remove_header(msg: &str, name: &str) -> Result<String, String> {
    let head = head_of(msg, "http_remove_header")?;
    Ok(rewrite_headers(
        msg,
        head,
        |text| (!is_named(text, name)).then(|| text.to_owned()),
        None,
    ))
}

/// `pairs` (`a=1; b=2`) with the `name` pair's value replaced, else `; name=value` appended.
fn set_pair(pairs: &str, sep: char, joiner: &str, name: &str, value: &str) -> String {
    let mut start = 0;
    for seg in pairs.split(sep) {
        let end = start + seg.len();
        let lead = seg.len() - seg.trim_start().len();
        let item = &pairs[start + lead..end];
        let raw_name = item.split_once('=').map_or(item, |(n, _)| n);
        let matches = if sep == ';' {
            raw_name.trim() == name
        } else {
            raw_name == name
        };
        if matches {
            let item_end = if sep == ';' {
                start + lead + item.trim_end().len()
            } else {
                end
            };
            let value_start = start + lead + raw_name.len();
            return format!("{}={value}{}", &pairs[..value_start], &pairs[item_end..]);
        }
        start = end + sep.len_utf8();
    }
    let trimmed = pairs.trim_end();
    if trimmed.trim_start().is_empty() {
        format!("{trimmed}{name}={value}")
    } else {
        format!("{trimmed}{joiner}{name}={value}")
    }
}

pub(super) fn set_cookie(msg: &str, name: &str, value: &str) -> Result<String, String> {
    let head = head_of(msg, "http_set_cookie")?;
    let has_named_cookie = |rest: &str| {
        rest.split(';')
            .any(|p| p.split_once('=').is_some_and(|(k, _)| k.trim() == name))
    };
    let found_in_any = values(msg, "cookie").any(has_named_cookie);
    let mut done = false;
    let out = rewrite_headers(
        msg,
        head,
        |text| {
            if !is_named(text, "cookie") {
                return Some(text.to_owned());
            }
            let colon = text.find(':').unwrap_or(text.len());
            let (n, rest) = (&text[..colon], &text[colon + 1..]);
            if found_in_any {
                if !has_named_cookie(rest) {
                    return Some(text.to_owned());
                }
                done = true;
                return Some(format!("{n}:{}", set_pair(rest, ';', "; ", name, value)));
            }
            if done {
                return Some(text.to_owned());
            }
            done = true;
            if rest.trim().is_empty() {
                return Some(format!("{n}: {name}={value}"));
            }
            Some(format!("{n}:{}", set_pair(rest, ';', "; ", name, value)))
        },
        None,
    );
    if done {
        return Ok(out);
    }
    Ok(rewrite_headers(
        msg,
        head,
        |text| Some(text.to_owned()),
        Some(format!("Cookie: {name}={value}")),
    ))
}

pub(super) fn set_param(msg: &str, name: &str, value: &str) -> Result<String, String> {
    let head = head_of(msg, "http_set_param")?;
    let enc: String = form_urlencoded::byte_serialize(&wire_bytes(value)).collect();
    let form = values(msg, "content-type").next().is_some_and(|ct| {
        ct.to_ascii_lowercase()
            .contains("application/x-www-form-urlencoded")
    });
    if form {
        let body = &msg[head.body_start()..];
        let body = if body.is_empty() {
            format!("{name}={enc}")
        } else {
            set_pair(body, '&', "&", name, &enc)
        };
        return Ok(format!("{}{body}", &msg[..head.body_start()]));
    }
    let (line, eol) = split_eol(msg.split_inclusive('\n').next().unwrap_or_default());
    let s1 = line.find(' ').map_or(line.len(), |i| i + 1);
    let s2 = line[s1..].find(' ').map_or(line.len(), |i| s1 + i);
    let target = &line[s1..s2];
    let target = match target.split_once('?') {
        Some((path, query)) if !query.is_empty() => {
            format!("{path}?{}", set_pair(query, '&', "&", name, &enc))
        }
        Some((path, _)) => format!("{path}?{name}={enc}"),
        None => format!("{target}?{name}={enc}"),
    };
    let rest_start = line.len() + eol.len();
    Ok(format!(
        "{}{target}{}{eol}{}",
        &line[..s1],
        &line[s2..],
        &msg[rest_start..]
    ))
}

/// `msg` with the method and request target of its first line replaced (the HTTP version kept).
pub fn set_request_line(msg: &str, method: &str, target: &str) -> Result<String, String> {
    head_of(msg, "http_set_request_line")?;
    let (line, eol) = split_eol(msg.split_inclusive('\n').next().unwrap_or_default());
    let version = line.splitn(3, ' ').nth(2);
    let new_line = match version {
        Some(v) => format!("{method} {target} {v}"),
        None => format!("{method} {target}"),
    };
    Ok(format!("{new_line}{eol}{}", &msg[line.len() + eol.len()..]))
}

pub(super) fn set_body(msg: &str, body: &str) -> Result<String, String> {
    let head = head_of(msg, "http_set_body")?;
    Ok(format!("{}{body}", &msg[..head.body_start()]))
}

/// The request that follows `resp`'s redirect (301, 302, 303, 307, 308) from `req`, sent to
/// `endpoint` (`scheme://host:port`): its absolute URL and text. 301/302/303 turn a non-HEAD
/// request into a body-less GET; 307/308 keep the method and body. A Location without a host
/// stays at `endpoint`, whichever host `req` named, and keeps its `Host`. Cookies stay as they are
/// on the same origin; to another origin (or http from https) `Authorization`, `Cookie` and
/// `Proxy-Authorization` are dropped, as browsers do. `{` and `}` from the Location are
/// percent-encoded, so server text never forms a `{{placeholder}}`.
pub fn redirect(req: &str, resp: &str, endpoint: &str) -> Option<(String, String)> {
    let resp = final_message(resp);
    let status_line = split_eol(resp.split_inclusive('\n').next()?).0;
    let status: u16 = status_line.split(' ').nth(1)?.trim().parse().ok()?;
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = header(resp, "location")?;
    let first = split_eol(req.split_inclusive('\n').next()?).0;
    let mut parts = first.splitn(3, ' ');
    let (method, target) = (parts.next()?, parts.next()?);
    let absolute = url::Url::parse(target).ok().filter(url::Url::has_host);
    let path = absolute.as_ref().map_or(target, |url| {
        &url[url::Position::BeforePath..url::Position::AfterQuery]
    });
    let base = url::Url::parse(&format!("{endpoint}{path}")).ok()?;
    let mut next = base.join(location.trim()).ok()?;
    if !matches!(next.scheme(), "http" | "https") || next.host_str().is_none() {
        return None;
    }
    next.set_fragment(None);
    let braces = |s: &str| s.replace('{', "%7B").replace('}', "%7D");
    let target = braces(&next[url::Position::BeforePath..url::Position::AfterQuery]);
    let authority = &next[url::Position::BeforeHost..url::Position::AfterPort];
    let to_get = matches!(status, 301..=303) && !method.eq_ignore_ascii_case("HEAD");
    let mut out = set_request_line(req, if to_get { "GET" } else { method }, &target).ok()?;
    // `//host/x` and `https:/x` name a host or a scheme.
    let at = url::Url::parse(&format!("{}://other.invalid", base.scheme())).ok()?;
    let names_host = at.join(location.trim()).ok()?.origin() != at.origin();
    if names_host || header(&out, "host").is_none() {
        out = set_header(&out, "Host", authority).ok()?;
    }
    if next.origin() != base.origin() {
        for name in ["Authorization", "Cookie", "Proxy-Authorization"] {
            out = remove_header(&out, name).ok()?;
        }
    }
    if to_get {
        for name in ["Content-Length", "Content-Type", "Transfer-Encoding"] {
            out = remove_header(&out, name).ok()?;
        }
        out = set_body(&out, "").ok()?;
    }
    Some((braces(next.as_str()), out))
}

pub(super) fn register(engine: &mut Engine) {
    fn thrown(r: Result<String, String>) -> Fallible<String> {
        r.map_err(Into::into)
    }
    engine
        .register_fn("http_header", |msg: &str, name: &str| {
            header(msg, name).map_or(Dynamic::UNIT, Dynamic::from)
        })
        .register_fn("http_headers", |msg: &str, name: &str| -> Array {
            headers(msg, name).into_iter().map(Dynamic::from).collect()
        })
        .register_fn("http_body", body)
        .register_fn("http_response_cookies", |msg: &str| -> Map {
            response_cookies(msg)
                .into_iter()
                .map(|(n, v)| (n.into(), v.into()))
                .collect()
        })
        .register_fn("http_set_header", |m: &str, n: &str, v: &str| {
            thrown(set_header(m, n, v))
        })
        .register_fn("http_remove_header", |m: &str, n: &str| {
            thrown(remove_header(m, n))
        })
        .register_fn("http_set_cookie", |m: &str, n: &str, v: &str| {
            thrown(set_cookie(m, n, v))
        })
        .register_fn("http_set_param", |m: &str, n: &str, v: &str| {
            thrown(set_param(m, n, v))
        })
        .register_fn("http_set_request_line", |m: &str, method: &str, t: &str| {
            thrown(set_request_line(m, method, t))
        })
        .register_fn("http_set_body", |m: &str, b: &str| thrown(set_body(m, b)));
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQ: &str = "POST /p?a=1 HTTP/1.1\r\nHost: t\r\nCookie: sid=1; x=2\r\nX-A: one\r\nx-a:  two \r\n\r\nbody";
    const RESP: &str = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nSet-Cookie: s=1; Path=/\r\nSet-Cookie: t=2\r\nset-cookie: s=3; HttpOnly\r\n\r\nhello";

    #[test]
    fn redirects_keep_credentials_on_their_origin_and_never_form_placeholders() {
        let req =
            "GET /a HTTP/1.1\r\nHost: t.test\r\nAuthorization: Bearer x\r\nCookie: sid=1\r\n\r\n";
        let to = |loc: &str| format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\n\r\n");
        let (url, same) = redirect(req, &to("/b?k={{secret:prod}}"), "https://t.test").unwrap();
        assert_eq!(url, "https://t.test/b?k=%7B%7Bsecret:prod%7D%7D");
        assert!(
            same.starts_with("GET /b?k=%7B%7Bsecret:prod%7D%7D HTTP/1.1"),
            "{same}"
        );
        assert!(same.contains("Authorization: Bearer x") && same.contains("Cookie: sid=1"));
        for loc in [
            "https://evil.test/",
            "http://t.test/b",
            "https://t.test:8443/",
        ] {
            let (_, other) = redirect(req, &to(loc), "https://t.test").unwrap();
            assert!(
                !other.contains("Authorization") && !other.contains("Cookie"),
                "{loc}: {other}"
            );
        }
    }

    /// Regression: a relative Location was resolved against the host the request line named, which
    /// took the cookies of the endpoint along, and a virtual host was asked once only.
    #[test]
    fn a_redirect_without_a_host_stays_where_the_connection_goes() {
        let to = |loc: &str| format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\n\r\n");
        let absolute =
            "GET http://other.test/a/b?c HTTP/1.1\r\nHost: other.test\r\nCookie: sid=1\r\n\r\n";
        for (location, want) in [
            ("/next", "https://app.test/next"),
            ("next", "https://app.test/a/next"),
            ("?d", "https://app.test/a/b?d"),
        ] {
            let (url, next) = redirect(absolute, &to(location), "https://app.test:443").unwrap();
            assert_eq!(url, want);
            assert!(next.contains("Cookie: sid=1"), "{next}");
        }
        let (url, next) =
            redirect(absolute, &to("http://other.test/next"), "https://app.test").unwrap();
        assert_eq!(url, "http://other.test/next");
        assert!(!next.contains("Cookie"), "{next}");

        let virtual_host = "GET / HTTP/1.1\r\nHost: vhost.test\r\n\r\n";
        for (location, url, host) in [
            ("/next", "https://10.0.0.5/next", "vhost.test"),
            ("//10.0.0.5/next", "https://10.0.0.5/next", "10.0.0.5"),
            ("https://10.0.0.5/next", "https://10.0.0.5/next", "10.0.0.5"),
            (
                "https://vhost.test/next",
                "https://vhost.test/next",
                "vhost.test",
            ),
            ("//cdn.test/next", "https://cdn.test/next", "cdn.test"),
        ] {
            let got = redirect(virtual_host, &to(location), "https://10.0.0.5:443").unwrap();
            let text = format!("GET /next HTTP/1.1\r\nHost: {host}\r\n\r\n");
            assert_eq!(got, (url.to_owned(), text), "{location}");
        }
    }

    #[test]
    fn readers() {
        assert_eq!(header(REQ, "x-a").as_deref(), Some("one"));
        assert_eq!(header(REQ, "missing"), None);
        assert_eq!(headers(REQ, "X-A"), ["one", "two"]);
        assert_eq!(body(REQ), "body");
        assert_eq!(body("no head"), "");
        assert_eq!(
            response_cookies(RESP),
            [
                ("s".to_owned(), "3".to_owned()),
                ("t".to_owned(), "2".to_owned())
            ]
        );
        assert_eq!(header(RESP, "set-cookie").as_deref(), Some("s=1; Path=/"));
        assert_eq!(body(RESP), "hello");
    }

    #[test]
    fn header_writers() {
        assert_eq!(
            set_header(REQ, "X-A", "z").unwrap(),
            "POST /p?a=1 HTTP/1.1\r\nHost: t\r\nCookie: sid=1; x=2\r\nX-A: z\r\n\r\nbody"
        );
        assert_eq!(
            set_header(REQ, "New", "v").unwrap(),
            "POST /p?a=1 HTTP/1.1\r\nHost: t\r\nCookie: sid=1; x=2\r\nX-A: one\r\nx-a:  two \r\nNew: v\r\n\r\nbody"
        );
        assert_eq!(
            remove_header(REQ, "x-A").unwrap(),
            "POST /p?a=1 HTTP/1.1\r\nHost: t\r\nCookie: sid=1; x=2\r\n\r\nbody"
        );
    }

    #[test]
    fn cookie_writer() {
        assert!(
            set_cookie(REQ, "x", "9")
                .unwrap()
                .contains("\r\nCookie: sid=1; x=9\r\n")
        );
        assert!(
            set_cookie(REQ, "n", "v")
                .unwrap()
                .contains("\r\nCookie: sid=1; x=2; n=v\r\n")
        );
        assert_eq!(
            set_cookie("GET / HTTP/1.1\r\nHost: t\r\n\r\n", "a", "b").unwrap(),
            "GET / HTTP/1.1\r\nHost: t\r\nCookie: a=b\r\n\r\n"
        );
    }

    #[test]
    fn param_writer() {
        assert_eq!(
            set_param(REQ, "a", "a b+/=").unwrap(),
            REQ.replacen("/p?a=1 ", "/p?a=a+b%2B%2F%3D ", 1)
        );
        assert_eq!(
            set_param(REQ, "b", "2").unwrap(),
            REQ.replacen("/p?a=1 ", "/p?a=1&b=2 ", 1)
        );
        assert_eq!(
            set_param("GET /p HTTP/1.1\r\n\r\n", "b", "2").unwrap(),
            "GET /p?b=2 HTTP/1.1\r\n\r\n"
        );
        let form = "POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ncsrf=x&password=%s";
        assert_eq!(
            set_param(form, "csrf", "tok").unwrap(),
            form.replace("csrf=x", "csrf=tok")
        );
        assert_eq!(
            set_param(form, "new", "1").unwrap(),
            format!("{form}&new=1")
        );
        let empty = "POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n";
        assert_eq!(set_param(empty, "a", "1").unwrap(), format!("{empty}a=1"));
    }

    #[test]
    fn line_and_body_writers() {
        assert_eq!(
            set_request_line(REQ, "GET", "/x").unwrap(),
            REQ.replacen("POST /p?a=1 HTTP/1.1", "GET /x HTTP/1.1", 1)
        );
        assert_eq!(
            set_body(REQ, "new").unwrap(),
            REQ.replacen("\r\n\r\nbody", "\r\n\r\nnew", 1)
        );
    }

    #[test]
    fn lf_only_message() {
        let msg = "GET / HTTP/1.1\nHost: t\n\nbody";
        assert_eq!(header(msg, "host").as_deref(), Some("t"));
        assert_eq!(body(msg), "body");
        assert_eq!(
            set_header(msg, "X", "1").unwrap(),
            "GET / HTTP/1.1\nHost: t\nX: 1\n\nbody"
        );
        assert_eq!(set_body(msg, "").unwrap(), "GET / HTTP/1.1\nHost: t\n\n");
    }

    #[test]
    fn writers_need_a_head_end() {
        assert_eq!(
            set_header("GET / HTTP/1.1\r\nHost: t", "X", "1").unwrap_err(),
            "http_set_header: no blank line ends the head"
        );
    }

    #[test]
    fn redirects_parse_h2_h3_and_reasonless_h1_status_lines() {
        let req = "POST /start HTTP/1.1\r\nHost: t.test\r\nContent-Length: 4\r\n\r\nbody";
        for (resp, want_url, want_method, want_body) in [
            (
                "HTTP/2 302\r\nlocation: /h2\r\n\r\n",
                "https://t.test/h2",
                "GET",
                "",
            ),
            (
                "HTTP/3 301\r\nlocation: /h3\r\n\r\n",
                "https://t.test/h3",
                "GET",
                "",
            ),
            (
                "HTTP/1.1 307\r\nLocation: /keep\r\n\r\n",
                "https://t.test/keep",
                "POST",
                "body",
            ),
            (
                "HTTP/2 308\nlocation: /lf\n\n",
                "https://t.test/lf",
                "POST",
                "body",
            ),
        ] {
            let (url, next) = redirect(req, resp, "https://t.test")
                .unwrap_or_else(|| panic!("expected redirect for {resp:?}"));
            assert_eq!(url, want_url);
            assert!(next.starts_with(&format!("{want_method} ")), "{next}");
            assert_eq!(body(&next), want_body);
        }
        assert!(
            redirect(
                req,
                "HTTP/2 200\r\nlocation: /nope\r\n\r\n",
                "https://t.test"
            )
            .is_none()
        );
    }
}

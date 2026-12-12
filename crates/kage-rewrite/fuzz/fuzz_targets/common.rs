//! Input generators and invariant checks shared by the fuzz targets. Each target builds an
//! input from the fuzzer's bytes, runs the crate's public API on it, and panics (a libFuzzer
//! crash) when a documented property of the result does not hold.

#![allow(dead_code, reason = "each target uses a subset")]

use arbitrary::{Result, Unstructured};
use kage_http::canonical_key;
use kage_rewrite::{
    Action, Header, HeaderMatcher, Matchers, Request, Response, RewriteRule,
};

pub const METHODS: &[&str] = &[
    "GET", "POST", "put", "HEAD", "PATCH", "get", "X-CUSTOM", "CONNECT", "G T", "",
];
pub const HOSTS: &[&str] = &[
    "h.example",
    "api.example.com",
    "API.Example.com",
    "example.com",
    "a.b.example.com",
    "[::1]",
    "127.0.0.1",
    "b\u{fc}cher.example",
    "K\u{212a}.example",
    "%c3%a9.example",
    "x.example:8443",
    "[::1]:80",
];
pub const PATHS: &[&str] = &[
    "/",
    "/a",
    "/a/b?x=1",
    "/v1/users?id=7&x=%20",
    "/%41b",
    "/a%2Fb",
    "/caf\u{e9}",
    "/a?b=c&d",
    "/?",
    "/x/../y",
    "/token?token=abc&q=1",
    "/a;b?c",
    "//evil/x",
    "/%zz",
    "/a b",
    "*",
    "",
    "rel",
    "/a?%zz",
    "/\u{130}",
];
pub const HNAMES: &[&str] = &[
    "X-A",
    "x-a",
    "X-B",
    "Cookie",
    "Set-Cookie",
    "Content-Type",
    "Content-Encoding",
    "Content-Length",
    "Etag",
    "Connection",
    "Upgrade",
    "Authorization",
    "X-Hop",
    "Server",
    "content-md5",
    "Host",
    "Proxy-X",
    "TE",
    "X A",
    "",
];
pub const VALS: &[&str] = &[
    "",
    "1",
    "v",
    "a=1; Secure",
    "keep-alive, x-hop",
    "x-a, X-B",
    "gzip",
    "identity",
    " IDENTITY\t",
    "text/plain",
    "application/zip",
    "\u{e9}t\u{e9}",
    "aa",
    "ab ab",
    "Bearer x",
    "\u{a0}x-a",
    "a\rb",
    "a\nb",
    "a\0b",
];
pub const BODIES: &[&str] = &[
    "",
    "a",
    "aaa",
    "hello world",
    "{\"name\":\"bob\"}",
    "x\0y",
    "caf\u{e9} \u{e9}",
    "denied",
    "\u{130}\u{131}\u{3a3}",
    "Kelvin \u{212a}",
    "\u{2028}<&>",
    "line1\nline2\r\n",
];
pub const REGEX_PARTS: &[&str] = &[
    "a",
    "^",
    "$",
    "(a)",
    "(b)?",
    r"\w+",
    r"\d",
    "(?i)",
    "(?s)",
    "(?m)",
    "(?U)",
    ".",
    ".*",
    r"\b",
    r"\B",
    "[^a]",
    "x*",
    "(?P<n>a)",
    "\u{e9}",
    r"\s",
    "|",
    "(",
    ")",
    "{2}",
    "[[:alpha:]]",
    r"\pL",
    r"\p{Greek}",
    "+?",
    "[a-",
    "]",
    r"\x{41}",
    r"\z",
    r"\A",
    "(?:",
    "k",
    "\u{212a}",
    "\u{3c3}",
    "[^\\n]",
    r"\1",
];
pub const TEMPLATES: &[&str] = &[
    "", "b", "$0$0", "${1}x", "$1x", "$$", "$n", "${n}", "[$0]", "\u{e9}", "$2", "$", "${", "${1",
    "$0\n", "/b?$1",
];
pub const STATUSES: &[&str] = &[
    "200", "404", "4xx", "5XX", "2xx", "301", "1xx", " 2xx ", "abc", "600", "0xx", "99",
];
pub const PHASES: &[&str] = &["request", "response"];
pub const ACTIONS: &[&str] = &[
    "set_method",
    "set_path_query",
    "replace_url",
    "delete_header",
    "set_header",
    "add_header",
    "replace_header",
    "replace_first_line",
    "set_body",
    "replace_body",
    "set_status",
    "replace_status_line",
    "nope",
];
pub const KEYS: &[&str] = &["0123456789abcdef0123456789abcdef", "k"];

/// A vocabulary entry most of the time, otherwise a fuzzer-chosen string.
pub fn pick(u: &mut Unstructured<'_>, vocab: &[&str]) -> Result<String> {
    if u.ratio(1, 6)? {
        u.arbitrary()
    } else {
        Ok((*u.choose(vocab)?).to_owned())
    }
}

pub fn regex(u: &mut Unstructured<'_>) -> Result<String> {
    if u.ratio(1, 8)? {
        return u.arbitrary();
    }
    let mut s = String::new();
    for _ in 0..u.int_in_range(1..=4)? {
        s.push_str(u.choose(REGEX_PARTS)?);
    }
    Ok(s)
}

fn opt_str(
    u: &mut Unstructured<'_>,
    p: u8,
    f: impl FnOnce(&mut Unstructured<'_>) -> Result<String>,
) -> Result<String> {
    if u.ratio(1, p)? {
        f(u)
    } else {
        Ok(String::new())
    }
}

pub fn header_matchers(u: &mut Unstructured<'_>) -> Result<Vec<HeaderMatcher>> {
    let n = if u.ratio(1, 4)? {
        u.int_in_range(1..=2)?
    } else {
        0
    };
    (0..n)
        .map(|_| {
            Ok(HeaderMatcher {
                name: pick(u, HNAMES)?,
                value_regex: opt_str(u, 2, regex)?,
            })
        })
        .collect()
}

pub fn matchers(u: &mut Unstructured<'_>, phase: &str) -> Result<Matchers> {
    let resp = phase == "response" || u.ratio(1, 20)?;
    let methods = if u.ratio(1, 4)? {
        (0..u.int_in_range(1..=3)?)
            .map(|_| pick(u, METHODS))
            .collect::<Result<_>>()?
    } else {
        Vec::new()
    };
    Ok(Matchers {
        methods,
        host: opt_str(u, 4, |u| {
            let h = pick(u, HOSTS)?;
            Ok(if u.ratio(1, 2)? { format!("*.{h}") } else { h })
        })?,
        url_regex: opt_str(u, 4, regex)?,
        headers: header_matchers(u)?,
        body_regex: opt_str(u, 5, regex)?,
        status: if resp && u.ratio(1, 3)? {
            (0..u.int_in_range(1..=2)?)
                .map(|_| pick(u, STATUSES))
                .collect::<Result<_>>()?
        } else {
            Vec::new()
        },
        resp_headers: if resp {
            header_matchers(u)?
        } else {
            Vec::new()
        },
        resp_body_regex: if resp {
            opt_str(u, 5, regex)?
        } else {
            String::new()
        },
        // Validated by the rule, not by `compile_matchers`: the matchers target compares both.
        scope: String::new(),
        direction: String::new(),
    })
}

pub fn action(u: &mut Unstructured<'_>) -> Result<Action> {
    let typ = pick(u, ACTIONS)?;
    let value = match typ.as_str() {
        "set_method" => pick(u, METHODS)?,
        "set_path_query" => pick(u, PATHS)?,
        "replace_url"
        | "replace_body"
        | "replace_header"
        | "replace_first_line"
        | "replace_status_line" => {
            if u.ratio(1, 3)? {
                pick(u, PATHS)?
            } else {
                pick(u, TEMPLATES)?
            }
        }
        "set_header" => pick(u, VALS)?,
        "set_body" => pick(u, BODIES)?,
        "set_status" => pick(
            u,
            &[
                "200", "201", "500", "204", "304", "+200", "0404", "599", "600", "x",
            ],
        )?,
        _ => pick(u, VALS)?,
    };
    Ok(Action {
        name: if typ.contains("header") {
            pick(u, HNAMES)?
        } else {
            opt_str(u, 10, |u| pick(u, HNAMES))?
        },
        regex: if typ.starts_with("replace") {
            regex(u)?
        } else {
            opt_str(u, 10, regex)?
        },
        value,
        literal: u.ratio(1, 4)?,
        sensitive: u.ratio(1, 6)?,
        typ,
    })
}

pub fn rule(u: &mut Unstructured<'_>) -> Result<RewriteRule> {
    let phase = phase(u)?;
    Ok(RewriteRule {
        id: u.int_in_range(1..=6)?,
        name: if u.ratio(1, 30)? {
            pick(u, &["", " \t"])?
        } else {
            "r".to_owned()
        },
        enabled: !u.ratio(1, 10)?,
        priority: u.int_in_range(-2..=2)?,
        matchers: matchers(u, &phase)?,
        // None encodes as `"actions":null`.
        actions: if u.ratio(1, 20)? {
            None
        } else {
            Some(
                (0..u.int_in_range(0..=4)?)
                    .map(|_| action(u))
                    .collect::<Result<_>>()?,
            )
        },
        note: String::new(),
        phase,
    })
}

pub fn bytes(u: &mut Unstructured<'_>, vocab: &[&str]) -> Result<Vec<u8>> {
    Ok(if u.ratio(1, 6)? {
        let n = u.int_in_range(0..=64)?.min(u.len());
        u.bytes(n)?.to_vec()
    } else {
        pick(u, vocab)?.into_bytes()
    })
}

/// A header map keyed by canonical names, as the proxy builds it.
pub fn header(u: &mut Unstructured<'_>) -> Result<Header> {
    let mut h = Header::new();
    for _ in 0..u.int_in_range(0..=4)? {
        let name = canonical_key(&pick(u, HNAMES)?);
        let values = h.entry(name).or_default();
        for _ in 0..u.int_in_range(1..=2)? {
            values.push(bytes(u, VALS)?);
        }
    }
    Ok(h)
}

pub fn request(u: &mut Unstructured<'_>) -> Result<Request> {
    let url = if u.ratio(1, 20)? {
        String::new()
    } else {
        format!(
            "{}{}{}",
            pick(u, &["http://", "https://user:pw@", ""])?,
            pick(u, HOSTS)?,
            pick(u, PATHS)?
        )
    };
    Ok(Request {
        method: pick(u, METHODS)?,
        url: url.parse().unwrap_or_default(),
        header: header(u)?,
        body: bytes(u, BODIES)?,
    })
}

pub fn response(u: &mut Unstructured<'_>) -> Result<Response> {
    Ok(Response {
        status: i64::from(*u.choose(&[200u16, 404, 500, 204, 304, 101, 199, 302, 0, 600])?),
        header: header(u)?,
        body: bytes(u, BODIES)?,
    })
}

/// A phase name, now and then an invalid one.
pub fn phase(u: &mut Unstructured<'_>) -> Result<String> {
    if u.ratio(1, 30)? {
        pick(u, &["both", ""])
    } else {
        pick(u, PHASES)
    }
}

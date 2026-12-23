//! Renders a recorded request as a curl command, a Python `requests` call, or raw HTTP/1.1.

use std::fmt::Write as _;
use std::str::FromStr;

use http::Uri;
use serde::{Deserialize, Serialize};

use crate::error::{Result, SnippetError};
use crate::store::{BodySide, ExchangeMeta, Traffic, Version};

/// Largest request body a snippet embeds.
pub const MAX_SNIPPET_BODY: usize = 1 << 20;

/// Output of [`Traffic::export_snippet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnippetFormat {
    /// A `curl` command line for a POSIX shell.
    Curl,
    /// A Python script calling `requests.request`.
    Python,
    /// Raw HTTP/1.1 request bytes as Latin-1 text, CRLF line endings.
    Http,
}

impl FromStr for SnippetFormat {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "curl" => Ok(Self::Curl),
            "python" => Ok(Self::Python),
            "http" => Ok(Self::Http),
            other => Err(format!(
                "unknown snippet format {other:?} (curl, python, http)"
            )),
        }
    }
}

/// Headers the HTTP client recomputes, left out of curl and Python snippets. `Host` is left out
/// only when it repeats the URL authority ([`host_redundant`]).
const CLIENT_SET_HEADERS: [&str; 5] = [
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-connection",
    "accept-encoding",
];

struct Parsed {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

impl Traffic {
    /// Renders the request of exchange `id` as `format`; `None` when `id` is unknown.
    pub fn export_snippet(&self, id: &str, format: SnippetFormat) -> Result<Option<String>> {
        self.export_snippet_at(id, Version::Wire, format)
    }

    /// [`Traffic::export_snippet`] of the request in `version`; one a sensitive rule wrote to as
    /// the client sent it ([`Traffic::request_version`]).
    pub fn export_snippet_at(
        &self,
        id: &str,
        version: Version,
        format: SnippetFormat,
    ) -> Result<Option<String>> {
        if !self.exchange_exists(id)? {
            return Ok(None);
        }
        let version = self.request_version(id, version)?;
        let parts = self.exchange_parts_at(id, version)?;
        let body = self
            .read_body_at(
                id,
                BodySide::Req,
                version,
                false,
                0,
                MAX_SNIPPET_BODY as u64 + 1,
            )?
            .data;
        if body.len() > MAX_SNIPPET_BODY {
            return Err(SnippetError::BodyTooLarge {
                limit: MAX_SNIPPET_BODY,
            }
            .into());
        }
        let uri: Uri = parts.meta.url.parse().map_err(|_| SnippetError::NotHttp)?;
        if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.authority().is_none() {
            return Err(SnippetError::NotHttp.into());
        }
        let parsed = parse_head(&parts.req_head, &parts.meta.method, &uri);
        let authority = uri.authority().map_or("", |a| a.as_str());
        Ok(Some(match format {
            SnippetFormat::Http => render_http(&parsed, &uri, &body),
            SnippetFormat::Curl => render_curl(&parsed, &parts.meta.url, authority, &body),
            SnippetFormat::Python => render_python(&parsed, &parts.meta.url, authority, &body),
        }))
    }
}

/// A stored request head and its body as raw HTTP/1.1 text (Latin-1: one char per byte).
pub(crate) fn raw_h1(head: &str, meta: &ExchangeMeta, body: &[u8]) -> Result<String> {
    let uri: Uri = meta.url.parse().map_err(|_| SnippetError::NotHttp)?;
    if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.authority().is_none() {
        return Err(SnippetError::NotHttp.into());
    }
    Ok(render_http(
        &parse_head(head, &meta.method, &uri),
        &uri,
        body,
    ))
}

/// Splits a stored request head (`METHOD target PROTO\nName: value\n…`).
fn parse_head(head: &str, method: &str, uri: &Uri) -> Parsed {
    let mut lines = head.lines();
    let mut first = lines.next().unwrap_or_default().split_whitespace();
    let method = first
        .next()
        .map_or_else(|| method.to_owned(), str::to_owned);
    let target = first.next().map_or_else(
        || {
            uri.path_and_query()
                .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned())
        },
        str::to_owned,
    );
    let headers = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            let name = name.trim();
            // h2 pseudo-headers are not request headers.
            if name.is_empty() || name.starts_with(':') {
                return None;
            }
            Some((name.to_owned(), value.trim().to_owned()))
        })
        .collect();
    Parsed {
        method,
        target,
        headers,
    }
}

fn client_set(name: &str) -> bool {
    CLIENT_SET_HEADERS
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
}

/// Whether the client would send the same `Host` itself: exactly one `Host` line whose value is
/// the URL `authority` (ASCII case-insensitive). Any other `Host` (a virtual host, a duplicate)
/// is part of the request under test and stays in the snippet.
fn host_redundant(headers: &[(String, String)], authority: &str) -> bool {
    let mut hosts = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("host"));
    matches!(
        (hosts.next(), hosts.next()),
        (Some((_, v)), None) if v.eq_ignore_ascii_case(authority)
    )
}

fn render_http(p: &Parsed, uri: &Uri, body: &[u8]) -> String {
    let mut out = format!("{} {} HTTP/1.1\r\n", p.method, p.target);
    if !p
        .headers
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("host"))
    {
        let authority = uri.authority().map_or("", |a| a.as_str());
        let _ = write!(out, "Host: {authority}\r\n");
    }
    let mut had_length = false;
    for (name, value) in &p.headers {
        if name.eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            had_length = true;
            continue;
        }
        let _ = write!(out, "{name}: {value}\r\n");
    }
    if had_length || !body.is_empty() {
        let _ = write!(out, "Content-Length: {}\r\n", body.len());
    }
    out.push_str("\r\n");
    out.push_str(&kage_wire::bytes::latin1_decode(body));
    out
}

/// Single-quotes `s` for a POSIX shell.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Quotes arbitrary bytes as a bash `$'…'` string.
fn sh_ansi_quote(b: &[u8]) -> String {
    let mut out = String::from("$'");
    for &c in b {
        match c {
            b'\\' => out.push_str(r"\\"),
            b'\'' => out.push_str(r"\'"),
            0x20..=0x7e => out.push(char::from(c)),
            _ => {
                let _ = write!(out, "\\x{c:02x}");
            }
        }
    }
    out.push('\'');
    out
}

fn render_curl(p: &Parsed, url: &str, authority: &str, body: &[u8]) -> String {
    // A stored method is an HTTP token, which may still hold shell metacharacters.
    let method = if p
        .method
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        p.method.clone()
    } else {
        sh_quote(&p.method)
    };
    // -g: `[]` and `{}` in the URL are literal, not curl globs.
    let mut out = format!("curl -g -i -s -k -X {method} {}", sh_quote(url));
    let skip_host = host_redundant(&p.headers, authority);
    for (name, value) in &p.headers {
        if client_set(name) || (skip_host && name.eq_ignore_ascii_case("host")) {
            continue;
        }
        let _ = write!(out, " \\\n  -H {}", sh_quote(&format!("{name}: {value}")));
    }
    if body.contains(&0) {
        // A shell argument cannot hold NUL: printf writes the bytes to curl's stdin.
        // `--` stops a `-`-prefixed body from being parsed as a printf option.
        let _ = write!(out, " \\\n  --data-binary @-");
        return format!("printf -- '{}' | {out}", printf_quote(body));
    }
    if !body.is_empty() {
        let quoted = match std::str::from_utf8(body) {
            Ok(text) => sh_quote(text),
            Err(_) => sh_ansi_quote(body),
        };
        // --data-raw: a body starting with `@` is data, not a file name to read.
        let _ = write!(out, " \\\n  --data-raw {quoted}");
    }
    out
}

/// `b` as a `printf` format inside single quotes: printable ASCII as is (`%`, `\\` and `'`
/// escaped), every other byte as `\ooo`.
fn printf_quote(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    for &c in b {
        match c {
            b'%' => out.push_str("%%"),
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("'\\''"),
            0x20..=0x7e => out.push(char::from(c)),
            _ => {
                let _ = write!(out, "\\{c:03o}");
            }
        }
    }
    out
}

/// JSON string literal, which is also a valid Python string literal.
fn py_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

fn py_bytes(b: &[u8]) -> String {
    let mut out = String::from("b\"");
    for &c in b {
        match c {
            b'\\' => out.push_str(r"\\"),
            b'"' => out.push_str("\\\""),
            0x20..=0x7e => out.push(char::from(c)),
            _ => {
                let _ = write!(out, "\\x{c:02x}");
            }
        }
    }
    out.push('"');
    out
}

fn render_python(p: &Parsed, url: &str, authority: &str, body: &[u8]) -> String {
    // Repeated names merge into one entry, in first-seen order; `requests` sends one `Host`,
    // so later ones only show in a comment.
    let skip_host = host_redundant(&p.headers, authority);
    let mut merged: Vec<(String, String)> = Vec::new();
    let mut extra_hosts: Vec<&str> = Vec::new();
    for (name, value) in &p.headers {
        if client_set(name) {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            if skip_host {
                continue;
            }
            if merged.iter().any(|(n, _)| n.eq_ignore_ascii_case("host")) {
                extra_hosts.push(value);
                continue;
            }
        }
        match merged
            .iter_mut()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            Some((_, v)) => {
                v.push_str(if name.eq_ignore_ascii_case("cookie") {
                    "; "
                } else {
                    ", "
                });
                v.push_str(value);
            }
            None => merged.push((name.clone(), value.clone())),
        }
    }
    // The note on extra Hosts goes on line 3: Python reads a PEP 263 `coding:` cookie in a
    // comment on line 1 or 2, so recorded text there could re-encode the whole script.
    let mut out = String::from("import requests\n\n");
    if !extra_hosts.is_empty() {
        let _ = writeln!(
            out,
            "# kage: requests sends one Host header; the request also had: {}",
            py_str(&extra_hosts.join(", "))
        );
    }
    out.push_str("resp = requests.request(\n");
    let _ = writeln!(out, "    {},", py_str(&p.method));
    let _ = writeln!(out, "    {},", py_str(url));
    if merged.is_empty() {
        out.push_str("    headers={},\n");
    } else {
        out.push_str("    headers={\n");
        for (name, value) in &merged {
            let _ = writeln!(out, "        {}: {},", py_str(name), py_str(value));
        }
        out.push_str("    },\n");
    }
    if !body.is_empty() {
        let _ = writeln!(out, "    data={},", py_bytes(body));
    }
    out.push_str("    verify=False,\n    allow_redirects=False,\n)\n");
    out.push_str("print(resp.status_code)\nprint(resp.text[:2000])\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_nul_body_pipes_printf() {
        let p = Parsed {
            method: "POST".to_owned(),
            target: String::new(),
            headers: Vec::new(),
        };
        let out = render_curl(&p, "http://h/[a]", "h", b"a\0b%'\\");
        assert!(
            out.starts_with("printf -- 'a\\000b%%'\\''\\\\' | curl -g "),
            "{out}"
        );
        assert!(out.contains("--data-binary @-"), "{out}");
        let dash = render_curl(&p, "http://h/", "h", b"-n\0x");
        assert!(
            dash.starts_with("printf -- '-n\\000x' | curl -g "),
            "{dash}"
        );
        assert!(render_curl(&p, "http://h/", "h", b"x").starts_with("curl -g -i -s -k"));
    }

    #[test]
    fn host_kept_unless_it_repeats_the_url_authority() {
        let with_hosts = |hosts: &[&str]| Parsed {
            method: "GET".to_owned(),
            target: "/".to_owned(),
            headers: hosts
                .iter()
                .map(|h| ("Host".to_owned(), (*h).to_owned()))
                .collect(),
        };
        let url = "https://target.com/";
        let curl = |hosts: &[&str]| render_curl(&with_hosts(hosts), url, "target.com", b"");
        let py = |hosts: &[&str]| render_python(&with_hosts(hosts), url, "target.com", b"");

        let vhost = ["internal.admin.local"];
        assert!(
            curl(&vhost).contains("-H 'Host: internal.admin.local'"),
            "{}",
            curl(&vhost)
        );
        assert!(
            py(&vhost).contains(r#""Host": "internal.admin.local""#),
            "{}",
            py(&vhost)
        );

        let same = ["target.com"];
        assert!(!curl(&same).contains("Host"), "{}", curl(&same));
        assert!(!py(&same).contains("Host"), "{}", py(&same));

        let twice = ["target.com", "target.com"];
        assert_eq!(
            curl(&twice).matches("-H 'Host: target.com'").count(),
            2,
            "{}",
            curl(&twice)
        );
        let out = py(&twice);
        assert!(
            out.starts_with(
                "import requests\n\n# kage: requests sends one Host header; the request also had: \"target.com\"\n"
            ),
            "{out}"
        );
        assert_eq!(out.matches(r#""Host": "target.com""#).count(), 1, "{out}");
    }
}

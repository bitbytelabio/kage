//! Passive scanner: fixed rules run over one recorded exchange, without sending anything.
//! Each [`Issue`] is an unverified lead: the caller deduplicates by `(rule_id, host, dedup_key)`.
//!
//! Rules: leaked secrets (AWS, GCP, private keys, high-entropy assignments, JWTs), reflected or
//! `null` CORS origins with credentials, session cookies without `Secure`/`HttpOnly`, HTML
//! without a CSP, source maps, stack traces and GraphQL introspection.

#![forbid(unsafe_code)]

use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

/// Longest evidence string.
const MAX_EVIDENCE: usize = 200;
/// Characters of a secret shown in evidence.
const SECRET_SHOWN: usize = 6;
/// Lowest Shannon entropy (bits per char) of a `secret.assignment` value.
const MIN_ENTROPY: f64 = 3.5;

/// One recorded exchange; bodies are already content-decoded.
#[derive(Debug, Clone, Copy)]
pub struct ScanInput<'a> {
    pub url: &'a str,
    /// The exchange's URL template (`/users/{id}`).
    pub url_template: &'a str,
    pub method: &'a str,
    pub status: i32,
    /// Request line and header lines (`Name: value`), one per line.
    pub req_head: &'a str,
    pub req_body: &'a [u8],
    /// Status line and header lines, one per line.
    pub resp_head: &'a str,
    pub resp_body: &'a [u8],
    pub content_type: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

/// A rule hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Issue {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub title: String,
    /// What matched, at most 200 chars; secrets show only their first 6 chars.
    pub evidence: String,
    /// Identifies the same finding across exchanges of one host (with `rule_id`).
    pub dedup_key: String,
}

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid literal regex")
}

static AWS_KEY: LazyLock<Regex> = LazyLock::new(|| re(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"));
static PRIVATE_KEY: LazyLock<Regex> =
    LazyLock::new(|| re(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"));
static GCP_KEY: LazyLock<Regex> = LazyLock::new(|| re(r"\bAIza[0-9A-Za-z_-]{35}\b"));
static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)["']?(api[_-]?key|secret|client[_-]?secret|access[_-]?token|passw(?:or)?d)["']?\s*[:=]\s*["']([A-Za-z0-9/+_\-.]{16,})["']"#,
    )
});
static JWT: LazyLock<Regex> =
    LazyLock::new(|| re(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"));
static SESSION_COOKIE: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)sess|sid|auth|token|jwt"));
static SOURCE_MAP: LazyLock<Regex> = LazyLock::new(|| re(r"//[#@] sourceMappingURL=\S+"));
static STACK_TRACES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"Traceback \(most recent call last\)",
        r"at [\w.$]+\(\w+\.java:\d+\)",
        r"(?:Fatal error|Warning):.* on line \d+",
        r"System\.[\w.]+Exception",
        r"node_modules/.+:\d+:\d+",
    ]
    .into_iter()
    .map(re)
    .collect()
});

/// Runs every rule over `i`.
#[must_use]
pub fn passive_scan(i: &ScanInput<'_>) -> Vec<Issue> {
    let body = String::from_utf8_lossy(i.resp_body);
    let mut out = Vec::new();
    secrets(i, &body, &mut out);
    cors(i, &mut out);
    cookies(i, &mut out);
    headers(i, &mut out);
    disclosure(i, &body, &mut out);
    graphql(i, &body, &mut out);
    out
}

fn issue(
    rule_id: &'static str,
    severity: Severity,
    title: impl Into<String>,
    evidence: &str,
    dedup_key: impl Into<String>,
) -> Issue {
    Issue {
        rule_id,
        severity,
        title: title.into(),
        evidence: clip(evidence, MAX_EVIDENCE),
        dedup_key: dedup_key.into(),
    }
}

fn clip(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((at, _)) => format!("{}…", &s[..at]),
        None => s.to_owned(),
    }
}

/// The first chars of a secret, never the whole value.
fn masked(secret: &str) -> String {
    let shown: String = secret.chars().take(SECRET_SHOWN).collect();
    format!("{shown}…")
}

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut n = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    counts
        .values()
        .map(|&k| {
            let p = k as f64 / n as f64;
            -p * p.log2()
        })
        .sum()
}

/// Values of header `name` (case-insensitive) in a stored head (first line skipped).
fn header_values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.lines()
        .skip(1)
        .filter_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
        .collect()
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    header_values(head, name).into_iter().next()
}

/// `scheme://host[:port]` parts of a URL: (scheme, host without port), lowercased.
fn scheme_host(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    };
    Some((scheme.to_ascii_lowercase(), host.to_ascii_lowercase()))
}

fn secrets(i: &ScanInput<'_>, body: &str, out: &mut Vec<Issue>) {
    let response = format!("{}\n{body}", i.resp_head);
    for m in AWS_KEY.find_iter(&response) {
        out.push(issue(
            "secret.aws_key",
            Severity::High,
            "AWS access key id in a response",
            &masked(m.as_str()),
            m.as_str(),
        ));
    }
    if let Some(m) = PRIVATE_KEY.find(&response) {
        out.push(issue(
            "secret.private_key",
            Severity::High,
            "Private key in a response",
            m.as_str(),
            i.url_template,
        ));
    }
    for m in GCP_KEY.find_iter(&response) {
        out.push(issue(
            "secret.gcp_key",
            Severity::Medium,
            "Google API key in a response",
            &masked(m.as_str()),
            m.as_str(),
        ));
    }
    for c in ASSIGNMENT.captures_iter(&response) {
        let (Some(name), Some(value)) = (c.get(1), c.get(2)) else {
            continue;
        };
        if shannon_entropy(value.as_str()) < MIN_ENTROPY {
            continue;
        }
        out.push(issue(
            "secret.assignment",
            Severity::Medium,
            format!("Hard-coded {} in a response", name.as_str()),
            &format!("{}={}", name.as_str(), masked(value.as_str())),
            value.as_str(),
        ));
    }
    if let Some(m) = JWT.find(body) {
        out.push(issue(
            "secret.jwt",
            Severity::Low,
            "JWT in a response body",
            &masked(m.as_str()),
            i.url_template,
        ));
    }
}

fn cors(i: &ScanInput<'_>, out: &mut Vec<Issue>) {
    let Some(acao) = header(i.resp_head, "Access-Control-Allow-Origin") else {
        return;
    };
    let credentials = header(i.resp_head, "Access-Control-Allow-Credentials")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if acao == "null" && credentials {
        out.push(issue(
            "cors.null_origin",
            Severity::Medium,
            "CORS allows the null origin with credentials",
            "Access-Control-Allow-Origin: null; Access-Control-Allow-Credentials: true",
            i.url_template,
        ));
        return;
    }
    let Some(origin) = header(i.req_head, "Origin") else {
        return;
    };
    if origin != acao || origin == "null" {
        return;
    }
    let foreign = match (scheme_host(origin), scheme_host(i.url)) {
        (Some((_, o)), Some((_, u))) => o != u,
        _ => false,
    };
    if !foreign {
        return;
    }
    let (severity, title) = if credentials {
        (
            Severity::High,
            "CORS reflects a foreign origin with credentials",
        )
    } else {
        (Severity::Low, "CORS reflects a foreign origin")
    };
    out.push(issue(
        "cors.reflected_origin",
        severity,
        title,
        &format!("Origin: {origin} -> Access-Control-Allow-Origin: {acao}"),
        i.url_template,
    ));
}

fn cookies(i: &ScanInput<'_>, out: &mut Vec<Issue>) {
    if !scheme_host(i.url).is_some_and(|(scheme, _)| scheme == "https") {
        return;
    }
    for cookie in header_values(i.resp_head, "Set-Cookie") {
        let mut parts = cookie.split(';');
        let Some((name, _)) = parts.next().and_then(|p| p.split_once('=')) else {
            continue;
        };
        let name = name.trim();
        if !SESSION_COOKIE.is_match(name) {
            continue;
        }
        let attrs: Vec<String> = parts.map(|a| a.trim().to_ascii_lowercase()).collect();
        let has = |flag: &str| attrs.iter().any(|a| a == flag);
        let missing: Vec<&str> = [("secure", "Secure"), ("httponly", "HttpOnly")]
            .into_iter()
            .filter(|(flag, _)| !has(flag))
            .map(|(_, shown)| shown)
            .collect();
        if missing.is_empty() {
            continue;
        }
        out.push(issue(
            "cookie.weak_flags",
            Severity::Low,
            format!("Session cookie {name} without {}", missing.join(" and ")),
            &format!("Set-Cookie: {name}=…; missing {}", missing.join(", ")),
            name,
        ));
    }
}

fn headers(i: &ScanInput<'_>, out: &mut Vec<Issue>) {
    if i.status == 200
        && i.content_type.to_ascii_lowercase().contains("text/html")
        && header(i.resp_head, "Content-Security-Policy").is_none()
    {
        out.push(issue(
            "headers.no_csp",
            Severity::Info,
            "HTML served without a Content-Security-Policy",
            i.url,
            "",
        ));
    }
}

fn is_javascript(i: &ScanInput<'_>) -> bool {
    let ct = i.content_type.to_ascii_lowercase();
    let path = i.url.split(['?', '#']).next().unwrap_or_default();
    ct.contains("javascript") || ct.contains("ecmascript") || path.ends_with(".js")
}

fn disclosure(i: &ScanInput<'_>, body: &str, out: &mut Vec<Issue>) {
    if is_javascript(i) {
        let found = SOURCE_MAP
            .find(body)
            .map(|m| m.as_str().to_owned())
            .or_else(|| {
                header(i.resp_head, "SourceMap")
                    .or_else(|| header(i.resp_head, "X-SourceMap"))
                    .map(|v| format!("SourceMap: {v}"))
            });
        if let Some(evidence) = found {
            out.push(issue(
                "disclosure.sourcemap",
                Severity::Info,
                "JavaScript source map exposed",
                &evidence,
                i.url_template,
            ));
        }
    }
    if let Some(m) = STACK_TRACES.iter().find_map(|r| r.find(body)) {
        out.push(issue(
            "disclosure.stack_trace",
            Severity::Medium,
            "Stack trace in a response",
            m.as_str(),
            i.url_template,
        ));
    }
}

fn graphql(i: &ScanInput<'_>, body: &str, out: &mut Vec<Issue>) {
    let asked = i.req_body.windows(8).any(|w| w == b"__schema");
    if asked && body.contains("\"__schema\"") {
        out.push(issue(
            "graphql.introspection",
            Severity::Medium,
            "GraphQL introspection is enabled",
            &format!("{} {}", i.method, i.url),
            i.url_template,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input<'a>(resp_head: &'a str, resp_body: &'a [u8]) -> ScanInput<'a> {
        ScanInput {
            url: "https://app.test/api/x",
            url_template: "/api/x",
            method: "GET",
            status: 200,
            req_head: "GET /api/x HTTP/1.1\nHost: app.test\n",
            req_body: b"",
            resp_head,
            resp_body,
            content_type: "application/json",
        }
    }

    fn rules(i: &ScanInput<'_>) -> Vec<&'static str> {
        passive_scan(i).into_iter().map(|x| x.rule_id).collect()
    }

    const HEAD: &str = "HTTP 200\nContent-Type: application/json\n";

    #[test]
    fn aws_key() {
        let hits = passive_scan(&input(HEAD, br#"{"k":"AKIAABCDEFGHIJKLMNOP"}"#));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "secret.aws_key");
        assert_eq!(hits[0].severity, Severity::High);
        assert_eq!(hits[0].evidence, "AKIAAB…");
        assert_eq!(hits[0].dedup_key, "AKIAABCDEFGHIJKLMNOP");
        assert!(rules(&input(HEAD, br#"{"k":"AKIAabcdefghijklmnop"}"#)).is_empty());
    }

    #[test]
    fn private_key() {
        let body = b"-----BEGIN RSA PRIVATE KEY-----\nMIIE...";
        assert_eq!(rules(&input(HEAD, body)), ["secret.private_key"]);
        assert!(rules(&input(HEAD, b"-----BEGIN PUBLIC KEY-----")).is_empty());
    }

    #[test]
    fn gcp_key() {
        let body = b"key=AIzaSyA-1234567890abcdefghijklmnopqrstu";
        assert_eq!(rules(&input(HEAD, body)), ["secret.gcp_key"]);
        assert!(rules(&input(HEAD, b"key=AIzaShort")).is_empty());
    }

    #[test]
    fn assignment_needs_entropy() {
        let hit = br#"{"api_key": "x7Gq2LmP9vRt4KwZ8sNb"}"#;
        assert_eq!(rules(&input(HEAD, hit)), ["secret.assignment"]);
        let low = br#"{"api_key": "aaaaaaaaaaaaaaaaaaaa"}"#;
        assert!(rules(&input(HEAD, low)).is_empty());
    }

    #[test]
    fn jwt() {
        let body = b"token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop";
        assert_eq!(rules(&input(HEAD, body)), ["secret.jwt"]);
        assert!(rules(&input(HEAD, b"eyJhbGciOiJ")).is_empty());
    }

    #[test]
    fn cors_reflected_and_null() {
        let mut i = input(
            "HTTP 200\nAccess-Control-Allow-Origin: https://evil.test\nAccess-Control-Allow-Credentials: true\n",
            b"",
        );
        i.req_head = "GET /api/x HTTP/1.1\nOrigin: https://evil.test\n";
        let hits = passive_scan(&i);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            (hits[0].rule_id, hits[0].severity),
            ("cors.reflected_origin", Severity::High)
        );
        // Same-host origin is not a finding.
        i.req_head = "GET /api/x HTTP/1.1\nOrigin: https://app.test\n";
        i.resp_head = "HTTP 200\nAccess-Control-Allow-Origin: https://app.test\n";
        assert!(rules(&i).is_empty());
        i.resp_head =
            "HTTP 200\nAccess-Control-Allow-Origin: null\nAccess-Control-Allow-Credentials: true\n";
        assert_eq!(rules(&i), ["cors.null_origin"]);
        i.resp_head = "HTTP 200\nAccess-Control-Allow-Origin: null\n";
        assert!(rules(&i).is_empty());
    }

    #[test]
    fn weak_session_cookie() {
        let i = input(
            "HTTP 200\nSet-Cookie: SESSIONID=abc; Path=/; HttpOnly\n",
            b"",
        );
        let hits = passive_scan(&i);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "cookie.weak_flags");
        assert_eq!(hits[0].dedup_key, "SESSIONID");
        let ok = input("HTTP 200\nSet-Cookie: sid=abc; Secure; HttpOnly\n", b"");
        assert!(rules(&ok).is_empty());
        let mut http = input("HTTP 200\nSet-Cookie: sid=abc\n", b"");
        http.url = "http://app.test/";
        assert!(rules(&http).is_empty());
    }

    #[test]
    fn html_without_csp() {
        let mut i = input("HTTP 200\nContent-Type: text/html\n", b"<html></html>");
        i.content_type = "text/html; charset=utf-8";
        assert_eq!(rules(&i), ["headers.no_csp"]);
        i.resp_head = "HTTP 200\nContent-Security-Policy: default-src 'self'\n";
        assert!(rules(&i).is_empty());
    }

    #[test]
    fn sourcemap() {
        let mut i = input(
            "HTTP 200\n",
            b"console.log(1)\n//# sourceMappingURL=app.js.map",
        );
        i.content_type = "application/javascript";
        assert_eq!(rules(&i), ["disclosure.sourcemap"]);
        i.resp_body = b"console.log(1)";
        assert!(rules(&i).is_empty());
    }

    #[test]
    fn stack_trace() {
        let body = b"Traceback (most recent call last):\n  File \"x.py\"";
        assert_eq!(rules(&input(HEAD, body)), ["disclosure.stack_trace"]);
        let java = b"\tat com.acme.Svc.run(Svc.java:42)";
        assert_eq!(rules(&input(HEAD, java)), ["disclosure.stack_trace"]);
        assert!(rules(&input(HEAD, b"all good")).is_empty());
    }

    #[test]
    fn graphql_introspection() {
        let mut i = input(HEAD, br#"{"data":{"__schema":{"types":[]}}}"#);
        i.req_body = br#"{"query":"{ __schema { types { name } } }"}"#;
        assert_eq!(rules(&i), ["graphql.introspection"]);
        i.req_body = br#"{"query":"{ me { id } }"}"#;
        assert!(rules(&i).is_empty());
    }
}

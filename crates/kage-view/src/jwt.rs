//! JSON Web Tokens in a message: where each sits and its decoded header and payload.

use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use regex::Regex;
use serde_json::Value;

/// Tokens listed per message.
const MAX_TOKENS: usize = 5;

static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*").expect("a valid pattern")
});

/// A decoded JWT.
#[derive(Clone, Debug, PartialEq)]
pub struct Jwt {
    /// The token as it appears in the message.
    pub token: String,
    /// Where: a header's name (`Cookie session` for a cookie), `Query` on the start line,
    /// else `Body`.
    pub place: String,
    pub header: Value,
    pub payload: Value,
    /// The header's `alg`, `""` when missing.
    pub alg: String,
}

fn decode(part: &str) -> Option<Value> {
    let bytes = URL_SAFE_NO_PAD.decode(part.trim_end_matches('=')).ok()?;
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(Value::is_object)
}

fn parse(token: &str, place: String) -> Option<Jwt> {
    let mut parts = token.split('.');
    let header = decode(parts.next()?)?;
    let payload = decode(parts.next()?)?;
    let alg = header["alg"].as_str().unwrap_or_default().to_owned();
    Some(Jwt {
        token: token.to_owned(),
        place,
        header,
        payload,
        alg,
    })
}

/// The cookie of a `Cookie` header value `value` holding the byte at `at`.
fn cookie_at(value: &str, at: usize) -> &str {
    let mut start = 0;
    for pair in value.split(';') {
        if at < start + pair.len() {
            return pair.split_once('=').map_or(pair, |(k, _)| k).trim();
        }
        start += pair.len() + 1;
    }
    ""
}

/// The JWTs in `text` (an HTTP message when `http`, else a WebSocket frame, all body),
/// deduplicated, at most [`MAX_TOKENS`]; tokens that do not decode are skipped.
pub fn find(text: &str, http: bool) -> Vec<Jwt> {
    let mut out: Vec<Jwt> = Vec::new();
    let mut in_body = !http;
    for (ix, line) in text.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if http && ix > 0 && line.is_empty() {
            in_body = true;
            continue;
        }
        for m in TOKEN.find_iter(line) {
            if out.len() >= MAX_TOKENS {
                return out;
            }
            if out.iter().any(|j| j.token == m.as_str()) {
                continue;
            }
            let place = if in_body {
                "Body".to_owned()
            } else if ix == 0 {
                "Query".to_owned()
            } else {
                let (name, value) = line.split_once(':').unwrap_or((line, ""));
                let name = name.trim();
                if name.eq_ignore_ascii_case("cookie") {
                    let at = m.start().saturating_sub(line.len() - value.len());
                    format!("Cookie {}", cookie_at(value, at))
                } else {
                    name.to_owned()
                }
            };
            if let Some(jwt) = parse(m.as_str(), place) {
                out.push(jwt);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN_A: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    #[test]
    fn tokens_in_headers_cookies_and_body() {
        let text = format!(
            "GET /?t={TOKEN_A} HTTP/1.1\nAuthorization: Bearer {TOKEN_A}\n\
             Cookie: a=1; session={TOKEN_A}x\n\n{{\"jwt\":\"eyJbad.x.y\"}}"
        );
        let found = find(&text, true);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].place, "Query");
        assert_eq!(found[0].alg, "HS256");
        assert_eq!(found[0].payload["name"], "John Doe");
        assert_eq!(found[1].place, "Cookie session");
        assert!(found[1].token.ends_with('x'));
    }

    #[test]
    fn bearer_header_and_frames() {
        let found = find(
            &format!("GET / HTTP/1.1\nAuthorization: Bearer {TOKEN_A}\n\n"),
            true,
        );
        assert_eq!(found[0].place, "Authorization");
        let frame = find(&format!("{{\"token\":\"{TOKEN_A}\"}}"), false);
        assert_eq!(frame[0].place, "Body");
        assert!(find("no token here", true).is_empty());
    }
}

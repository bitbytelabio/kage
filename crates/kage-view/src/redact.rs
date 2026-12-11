//! Credential redaction in views and the masked form of vault secrets.

use sha2::{Digest, Sha256};

/// Leading characters of a redacted value that stay visible (as kage-scan's `SECRET_SHOWN`).
pub const SECRET_SHOWN: usize = 6;

/// Header names whose values are redacted.
pub fn is_credential_header(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    matches!(
        n.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "api-key"
            | "x-auth-token"
            | "x-access-token"
            | "x-csrf-token"
            | "x-xsrf-token"
            | "x-amz-security-token"
    ) || n.ends_with("-api-key")
        || n.ends_with("-token")
}

/// At most [`SECRET_SHOWN`] characters of `v`, never more than half of it, followed by `…`.
pub fn redact_value(v: &str) -> String {
    // Never more than half: a short value shows nothing.
    let n = v.chars().count();
    let shown = SECRET_SHOWN.min(n.saturating_sub(SECRET_SHOWN));
    let end = v.char_indices().nth(shown).map_or(v.len(), |(i, _)| i);
    format!("{}…", &v[..end])
}

/// Redacts credential header values in an HTTP head (`Name: value` lines); other lines pass.
pub fn redact_head(head: &str) -> String {
    let mut out = String::with_capacity(head.len());
    for (i, line) in head.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        match line.split_once(':') {
            Some((name, value)) if i > 0 && is_credential_header(name) => {
                out.push_str(name);
                out.push_str(": ");
                out.push_str(&redact_value(value.trim()));
            }
            _ => out.push_str(line),
        }
    }
    out
}

/// `‹kind len=N sha256:xxxxxx›`: a secret's length and digest prefix, never its value.
pub fn mask_secret(kind: &str, value: &[u8]) -> String {
    // A value derived from a secret (a script's transform of it) shows neither length nor
    // digest: the length of a compression of secret + guess spells the secret out.
    if kind == "derived" {
        return "‹derived›".to_owned();
    }
    let d = Sha256::digest(value);
    format!(
        "‹{kind} len={} sha256:{}›",
        value.len(),
        &hex::encode(d)[..6]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_credential_headers_only() {
        let head = "GET / HTTP/1.1\nHost: a.t\nCookie: sid=AbC123secret\nX-Trace: 1\nAuthorization: Bearer eyJhbGciOi";
        let r = redact_head(head);
        assert!(r.contains("Cookie: sid=Ab…"));
        assert!(r.contains("Authorization: Bearer…"));
        assert!(r.contains("X-Trace: 1"));
        assert!(!r.contains("secret"));
    }

    #[test]
    fn short_values_show_nothing() {
        assert_eq!(
            redact_head("GET / HTTP/1.1\nCookie: abc123"),
            "GET / HTTP/1.1\nCookie: …"
        );
        assert_eq!(redact_value("abcdefgh"), "ab…");
    }

    #[test]
    fn mask_hides_value() {
        let m = mask_secret("password", b"hunter2");
        assert!(m.starts_with("‹password len=7 sha256:"));
        assert!(!m.contains("hunter2"));
    }
}

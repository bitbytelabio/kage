//! HTTP helpers shared by kage crates: HTTP/1 header-name canonicalization, body and chunk
//! lengths ([`framing`]), the data of padded HTTP/2 frames ([`h2`]), a stateless HPACK encoder
//! ([`hpack`]) and editable HTTP/1 message text ([`msg`]: parsing, wire form, "Copy as" snippets,
//! Intruder `§` markers and parameter, header and cookie edits).
//!
//! Persisted and wire header maps key their entries by the Title-Case form of the header
//! name (`content-type` becomes `Content-Type`), so lookups and stored data agree on one
//! spelling.

#![forbid(unsafe_code)]

pub mod coding;
pub mod framing;
pub mod h2;
pub mod hpack;
pub mod msg;

/// Headers that describe the exact bytes of a message body: Content-Length, Content-Encoding and
/// ETag (RFC 9110), Content-MD5 (RFC 1864), Digest (RFC 3230), Content-Digest and Repr-Digest
/// (RFC 9530). They are stale once a tool replaces the body. Title-Case, as header maps key them.
pub const BODY_DEPENDENT_HEADERS: [&str; 7] = [
    "Content-Length",
    "Content-Encoding",
    "Etag",
    "Content-Md5",
    "Digest",
    "Content-Digest",
    "Repr-Digest",
];

/// The field names a `Connection` header nominates as hop-by-hop (RFC 9110 §7.6.1), lowercase:
/// every comma-separated token of every value (trimmed, empty skipped), except `close` and
/// `keep-alive`.
pub fn connection_nominated<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> Vec<String> {
    let mut out = Vec::new();
    for value in values {
        let tokens = value.split(|&b| b == b',').map(<[u8]>::trim_ascii);
        for tok in tokens {
            if tok.is_empty()
                || tok.eq_ignore_ascii_case(b"close")
                || tok.eq_ignore_ascii_case(b"keep-alive")
            {
                continue;
            }
            out.push(String::from_utf8_lossy(tok).to_ascii_lowercase());
        }
    }
    out
}

/// Returns the Title-Case form of the header name `name`: the first letter and every letter
/// after a `-` are upper-cased, all other letters lower-cased.
///
/// A name holding any byte that is not an RFC 9110 token character (a space included) is
/// returned unchanged.
pub fn canonical_key(name: &str) -> String {
    if !name.bytes().all(is_token_byte) {
        return name.to_owned();
    }
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for c in name.chars() {
        out.push(if upper {
            c.to_ascii_uppercase()
        } else {
            c.to_ascii_lowercase()
        });
        upper = c == '-';
    }
    out
}

/// Reports whether `b` is an RFC 9110 `tchar`.
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[cfg(test)]
mod tests {
    use super::{canonical_key, connection_nominated};

    #[test]
    fn connection_nominates_tokens_but_not_close() {
        assert_eq!(
            connection_nominated([b"Upgrade, X-Foo".as_slice(), b"close"]),
            ["upgrade", "x-foo"]
        );
    }

    #[test]
    fn lower_case_name_is_title_cased() {
        assert_eq!(canonical_key("content-type"), "Content-Type");
    }

    #[test]
    fn mixed_case_words_are_normalized() {
        assert_eq!(canonical_key("X-FOO-bar"), "X-Foo-Bar");
    }

    #[test]
    fn name_with_non_token_byte_is_unchanged() {
        assert_eq!(canonical_key("bad key"), "bad key");
        assert_eq!(canonical_key("ünicode"), "ünicode");
    }
}

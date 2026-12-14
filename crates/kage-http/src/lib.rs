//! HTTP helpers shared by kage crates: HTTP/1 header-name canonicalization, a stateless HPACK
//! encoder ([`hpack`]) and editable HTTP/1 message text ([`msg`]: parsing, wire form, "Copy
//! as" snippets, Intruder `§` markers and parameter, header and cookie edits).
//!
//! Persisted and wire header maps key their entries by the Title-Case form of the header
//! name (`content-type` becomes `Content-Type`), so lookups and stored data agree on one
//! spelling.

#![forbid(unsafe_code)]

pub mod hpack;
pub mod msg;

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
    use super::canonical_key;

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

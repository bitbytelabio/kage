//! `Content-Encoding` and `Content-Range` parsing shared by kage's body decoders (kage-proxy,
//! kage-wire).

/// A content coding kage decodes (RFC 9110 §8.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coding {
    /// `gzip` or `x-gzip`.
    Gzip,
    /// `deflate`: zlib (RFC 1950), or the raw stream some servers send.
    Deflate,
    /// `br` (RFC 7932).
    Br,
    /// `zstd` (RFC 8878).
    Zstd,
}

impl Coding {
    /// The registered name: `gzip`, `deflate`, `br` or `zstd`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Br => "br",
            Self::Zstd => "zstd",
        }
    }
}

/// Most stacked codings a decoder undoes.
pub const MAX_LAYERS: usize = 4;

/// Up to [`MAX_LAYERS`] codings in application order (outermost last).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Codings {
    layers: [Coding; MAX_LAYERS],
    len: usize,
}

impl Codings {
    /// The codings in application order: undo them from last to first.
    pub fn as_slice(&self) -> &[Coding] {
        &self.layers[..self.len]
    }

    /// Whether no coding applies (absent, empty or `identity` only).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The number of codings.
    pub fn len(&self) -> usize {
        self.len
    }
}

/// Why [`codings`] refused a `Content-Encoding`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodingError {
    /// A coding other than `identity`, `gzip`, `x-gzip`, `deflate`, `br` or `zstd`; the
    /// lowercase token.
    Unsupported(String),
    /// More than [`MAX_LAYERS`] codings.
    TooMany,
}

/// The codings `values` declare: every line, every comma-separated token, case-insensitive, OWS
/// trimmed; `""` and `identity` skipped; `x-gzip` is [`Coding::Gzip`].
pub fn codings<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> Result<Codings, CodingError> {
    let mut out = Codings {
        layers: [Coding::Gzip; MAX_LAYERS],
        len: 0,
    };
    for value in values {
        let tokens = value.split(|&b| b == b',').map(<[u8]>::trim_ascii);
        for tok in tokens {
            let coding = if tok.is_empty() || tok.eq_ignore_ascii_case(b"identity") {
                continue;
            } else if tok.eq_ignore_ascii_case(b"gzip") || tok.eq_ignore_ascii_case(b"x-gzip") {
                Coding::Gzip
            } else if tok.eq_ignore_ascii_case(b"deflate") {
                Coding::Deflate
            } else if tok.eq_ignore_ascii_case(b"br") {
                Coding::Br
            } else if tok.eq_ignore_ascii_case(b"zstd") {
                Coding::Zstd
            } else {
                return Err(CodingError::Unsupported(
                    String::from_utf8_lossy(tok).to_ascii_lowercase(),
                ));
            };
            let Some(slot) = out.layers.get_mut(out.len) else {
                return Err(CodingError::TooMany);
            };
            *slot = coding;
            out.len += 1;
        }
    }
    Ok(out)
}

/// Whether a response with `status` and these `Content-Range` values carries a byte range of
/// the encoded representation that does not start at byte 0 (RFC 9110 §14.4): such a slice
/// cannot be decoded.
///
/// Only a 206 carries a range (RFC 9110 §15.3.7): any other status (a request passes 0) is
/// `false` whatever the header says, so a `Content-Range` on a 200 cannot hide its body.
/// On a 206, `false` when there is no value or the value is `bytes 0-L/len`; `true` when the
/// value is `bytes F-L/len` with F > 0, uses a unit other than `bytes`, does not parse, or
/// appears on more than one line.
pub fn mid_range<'a>(status: u16, content_range: impl IntoIterator<Item = &'a [u8]>) -> bool {
    if status != 206 {
        return false;
    }
    let mut values = content_range.into_iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return true;
    }
    !starts_at_zero(value.trim_ascii())
}

/// Whether one `Content-Range` value is `bytes 0-L/len` (len may be `*`) or `bytes */len`.
fn starts_at_zero(value: &[u8]) -> bool {
    let Some(sp) = value.iter().position(|&b| b == b' ') else {
        return false;
    };
    let (unit, rest) = value.split_at(sp);
    if !unit.eq_ignore_ascii_case(b"bytes") {
        return false;
    }
    let Some((range, complete)) = split_once(rest.trim_ascii(), b'/') else {
        return false;
    };
    let digits = |s: &[u8]| !s.is_empty() && s.iter().all(u8::is_ascii_digit);
    if range == b"*" {
        return digits(complete);
    }
    let Some((first, last)) = split_once(range, b'-') else {
        return false;
    };
    digits(first)
        && digits(last)
        && (digits(complete) || complete == b"*")
        && first.iter().all(|&b| b == b'0')
}

/// `s` split around its first `sep`.
fn split_once(s: &[u8], sep: u8) -> Option<(&[u8], &[u8])> {
    let i = s.iter().position(|&b| b == sep)?;
    Some((&s[..i], &s[i + 1..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(values: &[&str]) -> Result<Vec<Coding>, CodingError> {
        codings(values.iter().map(|v| v.as_bytes())).map(|c| c.as_slice().to_vec())
    }

    fn mid(values: &[&str]) -> bool {
        mid_range(206, values.iter().map(|v| v.as_bytes()))
    }

    #[test]
    fn codings_parse_lines_tokens_and_aliases() {
        assert_eq!(parse(&["identity, gzip"]), Ok(vec![Coding::Gzip]));
        assert_eq!(parse(&["gzip", "br"]), Ok(vec![Coding::Gzip, Coding::Br]));
        assert_eq!(parse(&["X-GZIP"]), Ok(vec![Coding::Gzip]));
        assert_eq!(
            parse(&["compress"]),
            Err(CodingError::Unsupported("compress".into()))
        );
        assert_eq!(
            parse(&["gzip,gzip,gzip,gzip,gzip"]),
            Err(CodingError::TooMany)
        );
        assert_eq!(parse(&[]), Ok(vec![]));
        assert!(codings([]).expect("empty").is_empty());
    }

    #[test]
    fn mid_range_verdicts() {
        assert!(!mid(&["bytes 0-99/1000"]));
        assert!(mid(&["bytes 100-199/1000"]));
        assert!(!mid(&["bytes */1000"]));
        assert!(!mid(&[]));
        assert!(mid(&["items 0-1/2"]));
        assert!(mid(&["garbage"]));
        assert!(mid(&["bytes 0-1/2", "bytes 0-1/2"]));
        // Only a 206 carries a range: a 200 or 416 ignores the header.
        for status in [200, 416, 0] {
            assert!(
                !mid_range(status, [b"bytes 100-199/1000".as_slice()]),
                "{status}"
            );
        }
    }
}

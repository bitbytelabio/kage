//! Turning a request template and payloads into wire bytes.

use std::borrow::Cow;

use kage_wire::bytes::{find, push_wire};

/// Upstream `Utils.normalizeLineEndings`: a request without any `\r\n` gets every `\n`
/// replaced by `\r\n`. Returns whether anything changed.
pub(crate) fn normalize_line_endings(raw: &[u8]) -> (Vec<u8>, bool) {
    if find(raw, b"\r\n").is_some() || !raw.contains(&b'\n') {
        return (raw.to_vec(), false);
    }
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 16);
    for &b in raw {
        if b == b'\n' {
            out.push(b'\r');
        }
        out.push(b);
    }
    (out, true)
}

const RANDOM_MARKER: &str = "$randomplz";

/// Replaces every case-insensitive `$randomplz` with one fresh 10-char `[a-z0-9]` value
/// (the same value for every occurrence in `text`).
pub(crate) fn substitute_random(text: &str) -> Cow<'_, str> {
    let Some(first) = find_marker(text, 0) else {
        return Cow::Borrowed(text);
    };
    let value = random_string(10, true);
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut at = Some(first);
    // The marker is ASCII, so every match starts and ends on a char boundary.
    while let Some(i) = at {
        out.push_str(&text[last..i]);
        out.push_str(&value);
        last = i + RANDOM_MARKER.len();
        at = find_marker(text, last);
    }
    out.push_str(&text[last..]);
    Cow::Owned(out)
}

/// Byte offset of the first case-insensitive [`RANDOM_MARKER`] in `text` at or after `from`.
fn find_marker(text: &str, from: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let marker = RANDOM_MARKER.as_bytes();
    (from..bytes.len().saturating_sub(marker.len() - 1))
        .find(|&i| bytes[i] == b'$' && bytes[i..i + marker.len()].eq_ignore_ascii_case(marker))
}

/// `len` random chars from `[a-z]`, plus `[0-9]` when `digits` is set.
pub(crate) fn random_string(len: usize, digits: bool) -> String {
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let alphabet = if digits { ALPHA } else { &ALPHA[..26] };
    let mut raw = vec![0u8; len];
    getrandom::fill(&mut raw).expect("OS random source");
    raw.iter()
        .map(|&b| char::from(alphabet[usize::from(b) % alphabet.len()]))
        .collect()
}

/// Interleaves `words` into the `%s` markers of `template`, encodes it with [`wire_bytes`] and,
/// when `fix_content_length` is set, rewrites an existing `Content-Length` to the body length.
pub(crate) fn expand(
    template: &str,
    words: &[String],
    fix_content_length: bool,
) -> Result<Vec<u8>, String> {
    let markers = template.matches("%s").count();
    if markers != words.len() {
        return Err(match (markers, words.len()) {
            (0, _) => "The request has payloads specified, but no %s injection markers".to_owned(),
            (_, 0) => "The request has a %s injection point, but no payloads specified".to_owned(),
            (m, n) => format!("the request has {m} %s markers but {n} payloads"),
        });
    }
    let mut bytes =
        Vec::with_capacity(template.len() + words.iter().map(String::len).sum::<usize>());
    for (i, part) in template.split("%s").enumerate() {
        push_wire(&mut bytes, part);
        if let Some(word) = words.get(i) {
            push_wire(&mut bytes, word);
        }
    }
    if fix_content_length {
        fix_length(&mut bytes);
    }
    Ok(bytes)
}

/// `template` as wire bytes with no marker substitution, so a payload already written into it
/// may hold `%s`.
pub(crate) fn literal(template: &str, fix_content_length: bool) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(template.len());
    push_wire(&mut bytes, template);
    if fix_content_length {
        fix_length(&mut bytes);
    }
    bytes
}

fn fix_length(bytes: &mut Vec<u8>) {
    const NAME: &[u8] = b"Content-Length: ";
    let (head_end, sep_len) = match (find(bytes, b"\r\n\r\n"), find(bytes, b"\n\n")) {
        (Some(a), Some(b)) if a <= b => (a, 4),
        (Some(a), None) => (a, 4),
        (_, Some(b)) => (b, 2),
        (None, None) => return,
    };
    let body_len = bytes.len() - (head_end + sep_len);
    let Some(first_nl) = bytes[..head_end].iter().position(|&b| b == b'\n') else {
        return;
    };
    let mut line_start = first_nl + 1;
    while line_start <= head_end {
        let nl = bytes[line_start..head_end]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(head_end, |i| line_start + i);
        let line_end = if nl > line_start && bytes[nl - 1] == b'\r' {
            nl - 1
        } else {
            nl
        };
        let line = &bytes[line_start..line_end];
        let name_at = usize::from(line.first() == Some(&b' '));
        if line[name_at..].starts_with(NAME) {
            let value_at = line_start + name_at + NAME.len();
            bytes.splice(value_at..line_end, body_len.to_string().into_bytes());
            return;
        }
        if nl == head_end {
            break;
        }
        line_start = nl + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(words: &[&str]) -> Vec<String> {
        words.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn literal_keeps_markers() {
        assert_eq!(
            literal("GET /?q=%s HTTP/1.1\r\n\r\n", true),
            b"GET /?q=%s HTTP/1.1\r\n\r\n"
        );
        assert_eq!(
            literal("POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n%s", true),
            b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n%s"
        );
    }

    #[test]
    fn substitutes_one_marker() {
        let out = expand("GET /?q=%s HTTP/1.1\r\nHost: a\r\n\r\n", &w(&["x"]), true).unwrap();
        assert_eq!(out, b"GET /?q=x HTTP/1.1\r\nHost: a\r\n\r\n");
    }

    #[test]
    fn payload_marker_stays_literal() {
        let out = expand("a=%s&b", &w(&["%s"]), true).unwrap();
        assert_eq!(out, b"a=%s&b");
    }

    #[test]
    fn fixes_content_length() {
        let out = expand(
            "POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\nab%s",
            &w(&["cde"]),
            true,
        )
        .unwrap();
        assert_eq!(out, b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcde");
    }

    #[test]
    fn leaves_lowercase_or_disabled_length() {
        let t = "POST / HTTP/1.1\r\ncontent-length: 1\r\n\r\nab%s";
        assert_eq!(
            expand(t, &w(&["cde"]), true).unwrap(),
            b"POST / HTTP/1.1\r\ncontent-length: 1\r\n\r\nabcde"
        );
        let t = "POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\nab%s";
        assert_eq!(
            expand(t, &w(&["cde"]), false).unwrap(),
            b"POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\nabcde"
        );
    }

    #[test]
    fn random_marker_uses_one_value_per_string() {
        let out = substitute_random("$RandomPlz-$randomplz");
        let (a, b) = out.split_once('-').unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 10);
        assert!(
            a.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
            "{a}"
        );
        assert_eq!(substitute_random("plain"), "plain");
    }

    #[test]
    fn count_mismatches() {
        assert_eq!(
            expand("GET /", &w(&["x"]), true).unwrap_err(),
            "The request has payloads specified, but no %s injection markers"
        );
        assert_eq!(
            expand("GET /%s", &[], true).unwrap_err(),
            "The request has a %s injection point, but no payloads specified"
        );
        assert_eq!(
            expand("GET /%s%s", &w(&["x"]), true).unwrap_err(),
            "the request has 2 %s markers but 1 payloads"
        );
    }

    #[test]
    fn normalizes_bare_newlines() {
        assert_eq!(
            normalize_line_endings(b"a\nb\n\n"),
            (b"a\r\nb\r\n\r\n".to_vec(), true)
        );
        assert_eq!(
            normalize_line_endings(b"a\r\nb\n"),
            (b"a\r\nb\n".to_vec(), false)
        );
    }

    #[test]
    fn fixes_content_length_with_lf_only_and_earliest_separator() {
        let out = expand(
            "POST / HTTP/1.1\nHost: t\nContent-Length: 0\n\n%s",
            &w(&["hello"]),
            true,
        )
        .unwrap();
        assert_eq!(out, b"POST / HTTP/1.1\nHost: t\nContent-Length: 5\n\nhello");

        // LF-only head whose body contains \r\n\r\n must stop at the earlier \n\n.
        let out = expand(
            "POST / HTTP/1.1\nContent-Length: 0\n\n%s",
            &w(&["a\r\n\r\nb"]),
            true,
        )
        .unwrap();
        assert_eq!(out, b"POST / HTTP/1.1\nContent-Length: 6\n\na\r\n\r\nb");

        // CRLF head whose body contains \n\n must stop at the earlier \r\n\r\n.
        let out = expand(
            "POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n%s",
            &w(&["a\n\nb"]),
            true,
        )
        .unwrap();
        assert_eq!(out, b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\na\n\nb");
    }
}

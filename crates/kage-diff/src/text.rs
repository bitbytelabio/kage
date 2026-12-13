//! Unified text diff of two bodies, by line or by word, and of byte strings as hex lines;
//! the normalizations a comparer may apply first, and one-line previews and summaries.

use std::borrow::Cow;
use std::fmt::Write as _;

use serde::Serialize;
use similar::{ChangeTag, DiffOp};

/// The unit a [`text_diff`] compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    Line,
    /// Words, rendered inline as `[-old-]{+new+}`.
    Word,
}

/// The result of [`text_diff`].
#[derive(Debug, Clone, Serialize)]
pub struct TextDiff {
    pub equal: bool,
    /// Similarity in `0.0..=1.0`.
    pub ratio: f64,
    /// Line mode: unified hunks (`@@ … @@` header, then ` `/`-`/`+` lines). Word mode: one
    /// entry per group of changed lines, with `[-removed-]` and `{+added+}` inline.
    pub hunks: Vec<String>,
    /// More than `max_hunks` hunks existed.
    pub truncated: bool,
}

/// Diffs `a` against `b` with `context` unchanged lines around each change, keeping at most
/// `max_hunks` hunks.
pub fn text_diff(a: &str, b: &str, unit: Unit, context: usize, max_hunks: usize) -> TextDiff {
    let diff = match unit {
        Unit::Line => similar::TextDiff::from_lines(a, b),
        Unit::Word => similar::TextDiff::from_words(a, b),
    };
    let groups = diff.grouped_ops(context);
    let truncated = groups.len() > max_hunks;
    let hunks = match unit {
        Unit::Line => diff
            .unified_diff()
            .context_radius(context)
            .iter_hunks()
            .take(max_hunks)
            .map(|h| h.to_string())
            .collect(),
        Unit::Word => groups
            .iter()
            .take(max_hunks)
            .map(|ops| word_hunk(&diff, ops))
            .collect(),
    };
    TextDiff {
        equal: a == b,
        ratio: f64::from(diff.ratio()),
        hunks,
        truncated,
    }
}

/// One word-mode hunk: the ops' tokens, changes wrapped in `[-…-]` and `{+…+}`.
fn word_hunk<'a>(diff: &similar::TextDiff<'a, 'a, 'a, str>, ops: &[DiffOp]) -> String {
    let mut out = String::new();
    for op in ops {
        for change in diff.iter_changes(op) {
            let v = change.value();
            match change.tag() {
                ChangeTag::Equal => out.push_str(v),
                ChangeTag::Delete => {
                    out.push_str("[-");
                    out.push_str(v);
                    out.push_str("-]");
                }
                ChangeTag::Insert => {
                    out.push_str("{+");
                    out.push_str(v);
                    out.push_str("+}");
                }
            }
        }
    }
    out
}

/// One line per 16 bytes: the offset, then the bytes as lowercase hex.
#[must_use]
pub fn hex_lines(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3 + bytes.len() / 16 * 11);
    for (n, chunk) in bytes.chunks(16).enumerate() {
        if n > 0 {
            out.push('\n');
        }
        let _ = write!(out, "{:08x} ", n * 16);
        for b in chunk {
            let _ = write!(out, " {b:02x}");
        }
    }
    out
}

/// Diffs byte strings `a` and `b`: a line diff of their [`hex_lines`], as [`text_diff`].
#[must_use]
pub fn bytes_diff(a: &[u8], b: &[u8], context: usize, max_hunks: usize) -> TextDiff {
    text_diff(&hex_lines(a), &hex_lines(b), Unit::Line, context, max_hunks)
}

/// What a comparer leaves out of both sides before a [`text_diff`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Ignore {
    /// Runs of spaces and tabs (collapsed to one space; line ends trimmed).
    pub ws: bool,
    /// Case (both sides lowercased).
    pub case: bool,
    /// The head: everything up to the first blank line (CRLF or LF).
    pub headers: bool,
}

impl Ignore {
    /// Whether anything is ignored.
    #[must_use]
    pub fn any(self) -> bool {
        self.ws || self.case || self.headers
    }

    /// `text` without what is ignored; borrowed back unchanged when nothing is.
    #[must_use]
    pub fn apply(self, text: Cow<'_, str>) -> Cow<'_, str> {
        if !self.any() {
            return text;
        }
        let mut t: &str = &text;
        if self.headers {
            let crlf = t.find("\r\n\r\n").map(|i| i + 4);
            let lf = t.find("\n\n").map(|i| i + 2);
            t = match (crlf, lf) {
                (Some(a), Some(b)) => &t[a.min(b)..],
                (Some(a), None) | (None, Some(a)) => &t[a..],
                (None, None) => "",
            };
        }
        let mut out = if self.case {
            t.to_lowercase()
        } else {
            t.to_owned()
        };
        if self.ws {
            out = out
                .split('\n')
                .map(|line| {
                    let mut l = String::with_capacity(line.len());
                    let mut blank = false;
                    for c in line.trim_end().chars() {
                        if c == ' ' || c == '\t' {
                            if !blank {
                                l.push(' ');
                            }
                            blank = true;
                        } else {
                            l.push(c);
                            blank = false;
                        }
                    }
                    l
                })
                .collect::<Vec<_>>()
                .join("\n");
        }
        Cow::Owned(out)
    }
}

/// The first 120 characters of `data` (lossy UTF-8), on one line: `\n` shown as `⏎`, `\r` as
/// a space.
#[must_use]
pub fn preview(data: &[u8]) -> String {
    String::from_utf8_lossy(data)
        .chars()
        .take(120)
        .map(|c| match c {
            '\n' => '⏎',
            '\r' => ' ',
            c => c,
        })
        .collect()
}

/// A diff in one line: `Identical · N bytes`, else `R% similar · A vs B bytes`, noting when
/// only the first 200 hunks were kept.
#[must_use]
pub fn diff_summary(equal: bool, ratio: f64, a_len: u64, b_len: u64, truncated: bool) -> String {
    if equal {
        return format!("Identical · {a_len} bytes");
    }
    format!(
        "{:.0}% similar · {a_len} vs {b_len} bytes{}",
        ratio * 100.,
        if truncated { " · first 200 hunks" } else { "" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_hex_lines_wrap_every_16_bytes() {
        assert_eq!(hex_lines(b"ABC"), "00000000  41 42 43");
        assert_eq!(hex_lines(b""), "");
        let two = hex_lines(&[0xffu8; 17]);
        let lines: Vec<&str> = two.lines().collect();
        assert_eq!(lines.len(), 2, "{two}");
        assert_eq!(lines[1], "00000010  ff");
    }

    #[test]
    fn bytes_diff_compares_hex_lines() {
        let d = bytes_diff(b"\x00\x01", b"\x00\x02", 3, 50);
        assert!(!d.equal);
        assert_eq!(d.hunks.len(), 1);
        assert!(d.hunks[0].contains("-00000000  00 01"), "{}", d.hunks[0]);
        assert!(d.hunks[0].contains("+00000000  00 02"), "{}", d.hunks[0]);
        assert!(bytes_diff(b"same", b"same", 3, 50).equal);
    }

    fn equal(a: &str, b: &str, ignore: Ignore) -> bool {
        let (a, b) = (ignore.apply(a.into()), ignore.apply(b.into()));
        text_diff(&a, &b, Unit::Line, 3, 200).equal
    }

    #[test]
    fn ignore_options_normalize_both_sides() {
        let ws = Ignore {
            ws: true,
            ..Ignore::default()
        };
        assert!(!equal("a b", "a  b", Ignore::default()));
        assert!(equal("a b", "a  b", ws));
        assert!(equal("a\tb  \nc", "a b\nc", ws));
        let case = Ignore {
            case: true,
            ..Ignore::default()
        };
        assert!(!equal("A", "a", Ignore::default()));
        assert!(equal("A", "a", case));
        let headers = Ignore {
            headers: true,
            ..Ignore::default()
        };
        let (x, y) = (
            "HTTP/1.1 200 OK\r\nDate: 1\r\n\r\nbody",
            "HTTP/1.1 200 OK\r\nDate: 2\r\n\r\nbody",
        );
        assert!(!equal(x, y, Ignore::default()));
        assert!(equal(x, y, headers));
        assert!(equal("h: 1\n\nx", "h: 2\n\nx", headers), "LF heads too");
    }

    #[test]
    fn previews_and_summaries() {
        assert_eq!(preview(b"a\r\nb"), "a ⏎b");
        assert_eq!(preview(&[b'x'; 200]).chars().count(), 120);
        assert_eq!(
            diff_summary(false, 0.666, 5, 5, false),
            "67% similar · 5 vs 5 bytes"
        );
        assert_eq!(
            diff_summary(false, 0.5, 4, 9, true),
            "50% similar · 4 vs 9 bytes · first 200 hunks"
        );
        assert_eq!(diff_summary(true, 1.0, 3, 3, false), "Identical · 3 bytes");
    }

    #[test]
    fn line_hunk_marks_removed_and_added() {
        let d = text_diff("a\nb\n", "a\nc\n", Unit::Line, 3, 50);
        assert!(!d.equal);
        assert_eq!(d.hunks.len(), 1);
        assert!(d.hunks[0].contains("-b"), "{}", d.hunks[0]);
        assert!(d.hunks[0].contains("+c"), "{}", d.hunks[0]);
    }

    #[test]
    fn word_hunk_is_inline() {
        let d = text_diff("the red fox", "the blue fox", Unit::Word, 1, 50);
        assert_eq!(d.hunks.len(), 1);
        assert!(d.hunks[0].contains("[-red-]{+blue+}"), "{}", d.hunks[0]);
    }

    #[test]
    fn equal_texts_have_no_hunks() {
        let d = text_diff("same\n", "same\n", Unit::Line, 3, 50);
        assert!(d.equal);
        assert!(d.hunks.is_empty());
        assert!((d.ratio - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn hunks_are_capped() {
        let a: String = (0..100).map(|i| format!("{i}\n")).collect();
        let b: String = (0..100)
            .map(|i| {
                if i % 10 == 0 {
                    "x\n".to_owned()
                } else {
                    format!("{i}\n")
                }
            })
            .collect();
        let d = text_diff(&a, &b, Unit::Line, 0, 3);
        assert_eq!(d.hunks.len(), 3);
        assert!(d.truncated);
    }
}

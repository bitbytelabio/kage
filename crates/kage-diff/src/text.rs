//! Unified text diff of two bodies, by line or by word.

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

#[cfg(test)]
mod tests {
    use super::*;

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

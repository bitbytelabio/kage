//! The leaves of a JSON document with where each sits in the text, so the Inspector can edit
//! one in place and keep the rest (key order, spacing, number spelling) as it was.

use std::ops::Range;

use crate::inspector::Field;

/// JSON leaves listed, and the depth they are flattened to.
pub(crate) const JSON_ENTRIES: usize = 200;
const JSON_DEPTH: usize = 4;

/// A leaf: its flattened path (`a.b[0]`), the value shown (a string's decoded content, the
/// token otherwise) and where it sits.
pub type Leaf = (String, String, Field);

struct Scan<'a> {
    src: &'a str,
    b: &'a [u8],
    i: usize,
    out: Vec<Leaf>,
}

impl Scan<'_> {
    fn ws(&mut self) {
        while self.b.get(self.i).is_some_and(u8::is_ascii_whitespace) {
            self.i += 1;
        }
    }

    /// Skips the string starting at `i` (its opening quote).
    fn string(&mut self) {
        self.i += 1;
        while let Some(&c) = self.b.get(self.i) {
            self.i += if c == b'\\' { 2 } else { 1 };
            if c == b'"' {
                return;
            }
        }
    }

    /// Skips the value starting at `i`.
    fn skip(&mut self) {
        match self.b.get(self.i) {
            Some(b'"') => self.string(),
            Some(b'{' | b'[') => {
                let mut depth = 0usize;
                while let Some(&c) = self.b.get(self.i) {
                    match c {
                        b'"' => {
                            self.string();
                            continue;
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth -= 1;
                            if depth == 0 {
                                self.i += 1;
                                return;
                            }
                        }
                        _ => {}
                    }
                    self.i += 1;
                }
            }
            _ => {
                while self
                    .b
                    .get(self.i)
                    .is_some_and(|c| !matches!(c, b',' | b'}' | b']') && !c.is_ascii_whitespace())
                {
                    self.i += 1;
                }
            }
        }
    }

    /// The value at `i`, listed under `path`; `member` starts at its key (an object member),
    /// `name` is that key's span with its quotes.
    fn value(
        &mut self,
        path: String,
        depth: usize,
        member: Option<usize>,
        name: Option<Range<usize>>,
    ) {
        let start = self.i;
        let open = self.b.get(self.i).copied();
        let nonempty = |s: &Self| {
            let mut j = s.i + 1;
            while s.b.get(j).is_some_and(u8::is_ascii_whitespace) {
                j += 1;
            }
            !matches!(s.b.get(j), Some(b'}' | b']') | None)
        };
        let nested = |key: &str| {
            if path.is_empty() {
                key.to_owned()
            } else {
                format!("{path}.{key}")
            }
        };
        match open {
            Some(b'{') if depth < JSON_DEPTH && nonempty(self) => {
                self.i += 1;
                loop {
                    self.ws();
                    let key_start = self.i;
                    self.string();
                    let key_span = key_start..self.i;
                    let key: String =
                        serde_json::from_str(&self.src[key_span.clone()]).unwrap_or_default();
                    self.ws();
                    self.i += 1; // ':'
                    self.ws();
                    self.value(nested(&key), depth + 1, Some(key_start), Some(key_span));
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        _ => {
                            self.i += 1; // '}'
                            return;
                        }
                    }
                }
            }
            Some(b'[') if depth < JSON_DEPTH && nonempty(self) => {
                self.i += 1;
                let mut ix = 0;
                loop {
                    self.ws();
                    self.value(format!("{path}[{ix}]"), depth + 1, None, None);
                    ix += 1;
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        _ => {
                            self.i += 1; // ']'
                            return;
                        }
                    }
                }
            }
            _ => {
                self.skip();
                if self.out.len() >= JSON_ENTRIES {
                    return;
                }
                let token = &self.src[start..self.i];
                let string = open == Some(b'"');
                let shown = if string {
                    serde_json::from_str::<String>(token).unwrap_or_else(|_| token.to_owned())
                } else {
                    token.to_owned()
                };
                self.out.push((
                    path,
                    shown,
                    Field {
                        value: start..self.i,
                        member: member.unwrap_or(start)..self.i,
                        name,
                        string,
                    },
                ));
            }
        }
    }
}

/// The leaves of the valid JSON document `body` in document order (at most
/// [`JSON_ENTRIES`], flattened [`JSON_DEPTH`] deep: a deeper subtree is one leaf), and the
/// offset of the root object's closing `}` (where a new member goes).
pub fn leaves(body: &str) -> (Vec<Leaf>, Option<usize>) {
    let mut scan = Scan {
        src: body,
        b: body.as_bytes(),
        i: 0,
        out: Vec::new(),
    };
    scan.ws();
    let object = scan.b.get(scan.i) == Some(&b'{');
    scan.value(String::new(), 0, None, None);
    let insert = object
        .then(|| body.trim_end().len().checked_sub(1))
        .flatten()
        .filter(|&at| body.as_bytes()[at] == b'}');
    (scan.out, insert)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_cover_nested_values_and_escaped_strings() {
        let body = r#" {"a": {"b": [1, {"c": true}]}, "d" : "x\"y", "e": [], "f": 2.50}"#;
        let (leaves, insert) = leaves(body);
        let paths: Vec<&str> = leaves.iter().map(|(p, _, _)| p.as_str()).collect();
        assert_eq!(paths, ["a.b[0]", "a.b[1].c", "d", "e", "f"]);
        let d = &leaves[2];
        assert_eq!(d.1, "x\"y", "strings show decoded");
        assert!(d.2.string);
        assert_eq!(&body[d.2.value.clone()], r#""x\"y""#);
        assert_eq!(&body[d.2.member.clone()], r#""d" : "x\"y""#);
        assert_eq!(&body[d.2.name.clone().unwrap()], r#""d""#);
        let one = &leaves[0];
        assert_eq!(&body[one.2.member.clone()], "1", "array items have no key");
        assert!(one.2.name.is_none());
        assert_eq!(leaves[3].1, "[]", "an empty array is one leaf");
        assert_eq!(leaves[4].1, "2.50", "numbers keep their spelling");
        assert_eq!(insert, Some(body.len() - 1));
    }

    #[test]
    fn deep_subtrees_stay_whole_and_arrays_have_no_insert() {
        let body = r#"[{"a":{"b":{"c":{"d":1}}}}]"#;
        let (leaves, insert) = leaves(body);
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0].0, "[0].a.b.c");
        assert_eq!(leaves[0].1, r#"{"d":1}"#);
        assert_eq!(insert, None);
    }
}

//! Response similarity: how alike two HTTP responses are once volatile values (ids, tokens,
//! timestamps) are masked. Used to compare a replay with its original and to judge
//! authorization probes.
//!
//! JSON bodies compare as sets of masked paths and `path=value` leaves, HTML and text as
//! token 3-shingles, binary bodies byte for byte. Every similarity is a Jaccard index in
//! `0.0..=1.0`.

#![forbid(unsafe_code)]

pub mod chart;
pub mod text;
pub mod token;

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Changed `path=value` entries kept in a [`DiffReport`].
const MAX_CHANGED: usize = 50;
const MASK: &str = "<v>";

/// One side of a comparison.
#[derive(Debug, Clone, Copy)]
pub struct Resp<'a> {
    pub status: u16,
    pub content_type: &'a str,
    /// The decoded (content-encoding removed) body.
    pub body: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyKind {
    Json,
    Html,
    Text,
    Binary,
    Empty,
}

/// How alike two responses are.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffReport {
    /// Jaccard similarity of the masked bodies; 0 when their kinds differ.
    pub similarity: f64,
    /// Body kind of the second response.
    pub kind: BodyKind,
    pub status_equal: bool,
    /// For JSON, `path=value` entries present on one side only (at most 50, sorted).
    pub changed: Vec<String>,
}

/// Compares `a` with `b`.
#[must_use]
pub fn compare(a: &Resp<'_>, b: &Resp<'_>) -> DiffReport {
    let ka = kind_of(a);
    let kb = kind_of(b);
    let status_equal = a.status == b.status;
    let mut changed = Vec::new();
    let similarity = if ka != kb {
        0.0
    } else {
        match kb {
            BodyKind::Empty => 1.0,
            BodyKind::Binary => {
                if a.body == b.body {
                    1.0
                } else {
                    0.0
                }
            }
            BodyKind::Json => {
                let (pa, va) = json_sets(a.body);
                let (pb, vb) = json_sets(b.body);
                changed = va
                    .symmetric_difference(&vb)
                    .take(MAX_CHANGED)
                    .cloned()
                    .collect();
                changed.sort();
                0.5 * jaccard(&pa, &pb) + 0.5 * jaccard(&va, &vb)
            }
            BodyKind::Html => jaccard(
                &shingles(&html_tokens(a.content_type, a.body)),
                &shingles(&html_tokens(b.content_type, b.body)),
            ),
            BodyKind::Text => jaccard(
                &shingles(&text_tokens(a.content_type, a.body)),
                &shingles(&text_tokens(b.content_type, b.body)),
            ),
        }
    };
    DiffReport {
        similarity,
        kind: kb,
        status_equal,
        changed,
    }
}

/// The body kind of `r` by content type and content.
pub fn kind_of(r: &Resp<'_>) -> BodyKind {
    let ct = r.content_type.to_ascii_lowercase();
    let trimmed = r.body.trim_ascii();
    if trimmed.is_empty() {
        return BodyKind::Empty;
    }
    let looks_json = ct.contains("json") || matches!(trimmed[0], b'{' | b'[');
    if looks_json && serde_json::from_slice::<Value>(trimmed).is_ok() {
        return BodyKind::Json;
    }
    if kage_mime::is_binary(r.content_type, r.body) {
        return BodyKind::Binary;
    }
    if ct.contains("html") || trimmed[0] == b'<' {
        return BodyKind::Html;
    }
    BodyKind::Text
}

fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    let union = a.union(b).count();
    if union == 0 {
        return 1.0;
    }
    a.intersection(b).count() as f64 / union as f64
}

static VOLATILE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(id|uuid|guid|nonce|csrf.*|xsrf.*|token|etag|.*_at|.*time.*|timestamp|request_?id|trace_?id)$",
    )
    .expect("valid literal regex")
});

static VOLATILE_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:z|[+-]\d{2}:?\d{2})?|\d{10,13}|[0-9a-f]{16,})$",
    )
    .expect("valid literal regex")
});

/// Masked paths (containers and leaves) and masked `path=value` leaves of a JSON body.
fn json_sets(body: &[u8]) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut paths = BTreeSet::new();
    let mut values = BTreeSet::new();
    if let Ok(v) = serde_json::from_slice::<Value>(body.trim_ascii()) {
        walk("$".to_owned(), &v, false, &mut paths, &mut values);
    }
    (paths, values)
}

fn walk(
    path: String,
    v: &Value,
    volatile_key: bool,
    paths: &mut BTreeSet<String>,
    values: &mut BTreeSet<String>,
) {
    match v {
        Value::Object(map) => {
            for (k, child) in map {
                walk(
                    format!("{path}.{k}"),
                    child,
                    VOLATILE_KEY.is_match(k),
                    paths,
                    values,
                );
            }
            paths.insert(path);
        }
        Value::Array(items) => {
            let child_path = format!("{path}[]");
            for child in items {
                walk(child_path.clone(), child, volatile_key, paths, values);
            }
            paths.insert(path);
        }
        scalar => {
            let shown = if volatile_key || is_volatile_scalar(scalar) {
                MASK.to_owned()
            } else {
                scalar.to_string()
            };
            values.insert(format!("{path}={shown}"));
            paths.insert(path);
        }
    }
}

fn is_volatile_scalar(v: &Value) -> bool {
    match v {
        Value::String(s) => VOLATILE_VALUE.is_match(s),
        Value::Number(n) => VOLATILE_VALUE.is_match(&n.to_string()),
        _ => false,
    }
}

static HTML_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<\s*(/?)\s*([A-Za-z][A-Za-z0-9-]*)[^>]*>|([^<\s]+)").expect("valid literal regex")
});

static WORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\p{L}\p{N}_]+").expect("valid literal regex"));

/// Tag names (`<div>`, `</div>`) and the words of the text between tags, the body read in its
/// charset.
fn html_tokens(content_type: &str, body: &[u8]) -> Vec<String> {
    let text = kage_charset::decode(content_type, body);
    let mut out = Vec::new();
    for c in HTML_TOKEN.captures_iter(&text) {
        if let Some(tag) = c.get(2) {
            let slash = if c.get(1).is_some_and(|m| !m.as_str().is_empty()) {
                "/"
            } else {
                ""
            };
            out.push(format!("<{slash}{}>", tag.as_str().to_ascii_lowercase()));
        } else if let Some(t) = c.get(3) {
            out.extend(word_tokens(t.as_str()));
        }
    }
    out
}

/// The words of a body read in its charset ([`word_tokens`]).
fn text_tokens(content_type: &str, body: &[u8]) -> Vec<String> {
    word_tokens(&kage_charset::decode(content_type, body))
}

/// Words, numbers masked to `0`.
fn word_tokens(text: &str) -> Vec<String> {
    WORD.find_iter(text)
        .map(|m| {
            let w = m.as_str();
            if w.chars().all(|c| c.is_ascii_digit()) {
                "0".to_owned()
            } else {
                w.to_lowercase()
            }
        })
        .collect()
}

/// Token 3-shingles; fewer than three tokens make one shingle.
fn shingles(tokens: &[String]) -> BTreeSet<String> {
    if tokens.len() < 3 {
        if tokens.is_empty() {
            return BTreeSet::new();
        }
        return BTreeSet::from([tokens.join(" ")]);
    }
    tokens.windows(3).map(|w| w.join(" ")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(body: &str) -> Resp<'_> {
        Resp {
            status: 200,
            content_type: "application/json",
            body: body.as_bytes(),
        }
    }

    #[test]
    fn volatile_json_values_are_masked() {
        let a = json(
            r#"{"user":"alice","updated_at":"2026-01-01T10:00:00Z","req":"0b9a8c1e-7d1f-4f0e-9a51-3e2f1c0d9b7a","items":[{"n":1}]}"#,
        );
        let b = json(
            r#"{"user":"alice","updated_at":"2026-02-03T11:12:13Z","req":"5c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f","items":[{"n":1}]}"#,
        );
        let d = compare(&a, &b);
        assert_eq!(d.similarity, 1.0, "changed: {:?}", d.changed);
        assert_eq!(d.kind, BodyKind::Json);
        assert!(d.changed.is_empty());
    }

    #[test]
    fn different_records_are_dissimilar() {
        let a = json(r#"{"id":1,"name":"alice","email":"a@x.test","role":"user"}"#);
        let b = json(r#"{"id":2,"name":"bob","email":"b@x.test","role":"user"}"#);
        let d = compare(&a, &b);
        assert!(d.similarity < 0.85, "similarity {}", d.similarity);
        assert!(d.changed.contains(&r#"$.name="bob""#.to_owned()));
    }

    #[test]
    fn html_and_text_and_binary() {
        let page = |name: &str| {
            format!(
                "<html><body><h1>Welcome {name}</h1><p>You have 3 new messages in your inbox today</p></body></html>"
            )
        };
        let (pa, pb) = (page("alice"), page("bob"));
        let h = |b: &'static str| Resp {
            status: 200,
            content_type: "text/html",
            body: b.as_bytes(),
        };
        let a = Resp {
            status: 200,
            content_type: "text/html",
            body: pa.as_bytes(),
        };
        let b = Resp {
            status: 200,
            content_type: "text/html",
            body: pb.as_bytes(),
        };
        let d = compare(&a, &b);
        assert!(d.similarity > 0.5 && d.similarity < 1.0, "{}", d.similarity);
        let login = h("<html><body><form><input name=user></form></body></html>");
        assert!(compare(&a, &login).similarity < 0.3);

        let bin = |b: &'static [u8]| Resp {
            status: 200,
            content_type: "application/octet-stream",
            body: b,
        };
        assert_eq!(compare(&bin(b"\0ab"), &bin(b"\0ab")).similarity, 1.0);
        assert_eq!(compare(&bin(b"\0ab"), &bin(b"\0ac")).similarity, 0.0);
        let empty = bin(b"");
        assert_eq!(compare(&empty, &empty).similarity, 1.0);
        assert_eq!(compare(&json("{}"), &a).similarity, 0.0);
    }
}

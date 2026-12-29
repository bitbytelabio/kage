//! Counts over the exchanges a history query matches: grouped by what they have in common, or
//! by the distinct values a regex extracts from them.
//!
//! Everything is computed from what the caller's [`SearchView`] shows, scans the store as
//! [`Traffic::query_page`] does and keeps a bounded number of keys of bounded length.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::Hash;
use std::ops::ControlFlow;
use std::sync::LazyLock;

use kage_query::mime::{Mime, mime_class};
use kage_query::url::{id_placeholder, path_query, template_path};
use kage_query::{Fields, Query};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use crate::query::{Annotations, Indexed, Leaves, Narrowed, QueryError, mask_text};
use crate::store::{BodySide, ExchangeMeta, PageQuery, SearchView, Traffic};

/// Distinct groups or values counted; exchanges past them only add to `uncounted`.
const MAX_KEYS: usize = 10_000;
/// Bytes of a group key part or an extracted value; a longer one is cut and ends in `…`.
const MAX_KEY: usize = 256;
/// Matches read from one exchange.
const MAX_MATCHES: usize = 10_000;
/// Text one call extracts from; it then stops with a cursor.
const MAX_EXTRACT_TEXT: usize = 256 << 20;
/// Body bytes the response shape is read from.
const SHAPE_BODY: u64 = 1 << 20;
/// Levels of JSON nesting a shape spells out, and names per object.
const SHAPE_DEPTH: usize = 3;
const SHAPE_NAMES: usize = 20;

/// What exchanges are grouped by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    Host,
    Method,
    /// The path with numeric, UUID, hash and token segments collapsed (`/users/{id}`).
    Path,
    Status,
    /// The response's media type, without parameters.
    Mime,
    /// What the response body looks like: the names and types of a JSON body, the title of an
    /// HTML page, else its kind.
    Shape,
}

impl GroupBy {
    /// The names [`GroupBy::parse`] takes.
    pub const NAMES: &'static [&'static str] =
        &["host", "method", "path", "status", "mime", "shape"];

    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "host" => Self::Host,
            "method" => Self::Method,
            "path" => Self::Path,
            "status" => Self::Status,
            "mime" => Self::Mime,
            "shape" => Self::Shape,
            _ => return None,
        })
    }
}

/// The exchanges to count: the rows of `base` that `query` matches, newest first, from
/// `cursor`.
#[derive(Debug, Clone)]
pub struct Selection<'q> {
    pub base: &'q PageQuery,
    pub query: &'q Query,
    /// `next` of the previous call.
    pub cursor: Option<String>,
    pub view: SearchView<'q>,
}

/// How much of the result to return.
#[derive(Debug, Clone, Copy)]
pub struct Top {
    /// Groups or values, the most frequent first.
    pub limit: usize,
    /// Exchange ids per group or value, the newest first.
    pub samples: usize,
}

/// Exchanges with the same key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Group {
    /// One part per [`GroupBy`] asked for, in that order.
    pub key: Vec<String>,
    pub count: usize,
    pub samples: Vec<String>,
}

/// The result of [`Traffic::group`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct Grouped {
    pub groups: Vec<Group>,
    /// Groups found, listed or not.
    pub distinct: usize,
    /// Exchanges in none of them: their group came after the most this counts.
    pub uncounted: usize,
    /// Exchanges the query matched.
    pub matched: usize,
    /// Exchanges examined.
    pub scanned: usize,
    /// The cursor to go on from; `None` at the end of history.
    pub next: Option<String>,
}

/// One distinct value a regex extracted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExtractedValue {
    pub value: String,
    /// Matches with this value.
    pub count: usize,
    /// Exchanges with such a match.
    pub exchanges: usize,
    pub samples: Vec<String>,
}

/// The result of [`Traffic::extract`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct Extracted {
    pub values: Vec<ExtractedValue>,
    /// Values found, listed or not.
    pub distinct: usize,
    /// Matches with none of them: their value came after the most this counts.
    pub uncounted: usize,
    /// Exchanges with more matches than are read from one.
    pub cut: usize,
    /// Exchanges the query matched.
    pub matched: usize,
    /// Exchanges examined.
    pub scanned: usize,
    /// The cursor to go on from; `None` at the end of history.
    pub next: Option<String>,
}

impl Traffic {
    /// Counts the exchanges of `sel` by `by`. Examines at most
    /// [`MAX_QUERY_SCAN`](crate::MAX_QUERY_SCAN) rows, [`MAX_DEEP_SCAN`](crate::MAX_DEEP_SCAN)
    /// when the query or [`GroupBy::Shape`] reads heads or bodies.
    pub fn group<A: Annotations>(
        &self,
        ann: &A,
        sel: &Selection<'_>,
        by: &[GroupBy],
        top: Top,
    ) -> Result<Grouped, QueryError<A::Error>> {
        let mut leaves = Reading {
            leaves: Indexed::new(self, sel.query, sel.view),
            reads: by.contains(&GroupBy::Shape),
            extract: None,
        };
        let mut tally: Tally<Vec<String>> = Tally::new(top.samples);
        let mut matched = 0;
        let end = self.scan(
            ann,
            sel.base,
            sel.query,
            None,
            sel.cursor.clone(),
            &mut leaves,
            &mut |m, _, _| {
                matched += 1;
                let key = by.iter().map(|&g| clip(self.key_part(&m, g, sel.view)));
                tally.add(key.collect(), &m.id);
                ControlFlow::Continue(())
            },
        )?;
        let distinct = tally.entries.len();
        Ok(Grouped {
            uncounted: tally.uncounted,
            groups: tally
                .top(top.limit)
                .into_iter()
                .map(|(key, e)| Group {
                    key,
                    count: e.count,
                    samples: e.samples,
                })
                .collect(),
            distinct,
            matched,
            scanned: end.scanned,
            next: end.next,
        })
    }

    /// Counts the distinct values `re` matches in the `fields` of the exchanges of `sel`: its
    /// first capture group, or the whole match when it has none. Every match of an exchange
    /// counts. Examines at most [`MAX_DEEP_SCAN`](crate::MAX_DEEP_SCAN) rows.
    pub fn extract<A: Annotations>(
        &self,
        ann: &A,
        sel: &Selection<'_>,
        re: &Regex,
        fields: Fields,
        top: Top,
    ) -> Result<Extracted, QueryError<A::Error>> {
        let narrowed = RefCell::new(Narrowed::new(self, re, fields, sel.view));
        let mut leaves = Reading {
            leaves: Indexed::new(self, sel.query, sel.view),
            reads: true,
            extract: Some((self, &narrowed)),
        };
        let mut tally: Tally<String> = Tally::new(top.samples);
        let (mut matched, mut cut, mut read) = (0, 0, 0);
        let end = self.scan(
            ann,
            sel.base,
            sel.query,
            None,
            sel.cursor.clone(),
            &mut leaves,
            &mut |m, _, _| {
                matched += 1;
                if !narrowed.borrow().may_match(&m) {
                    return ControlFlow::Continue(());
                }
                let mut left = MAX_MATCHES;
                let whole = self.each_text(&m, fields, sel.view, &mut |text| {
                    read += text.len();
                    for value in values(re, text) {
                        if left == 0 {
                            return ControlFlow::Break(());
                        }
                        left -= 1;
                        tally.add(clip(Cow::Borrowed(value)), &m.id);
                    }
                    ControlFlow::Continue(())
                });
                cut += usize::from(whole.is_break());
                if read >= MAX_EXTRACT_TEXT {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        )?;
        let distinct = tally.entries.len();
        Ok(Extracted {
            uncounted: tally.uncounted,
            values: tally
                .top(top.limit)
                .into_iter()
                .map(|(value, e)| ExtractedValue {
                    value,
                    count: e.count,
                    exchanges: e.exchanges,
                    samples: e.samples,
                })
                .collect(),
            distinct,
            cut,
            matched,
            scanned: end.scanned,
            next: end.next,
        })
    }

    fn key_part<'m>(&self, m: &'m ExchangeMeta, by: GroupBy, view: SearchView<'_>) -> Cow<'m, str> {
        match by {
            GroupBy::Host => mask_text(&m.host, view.mask),
            GroupBy::Method => Cow::Borrowed(&m.method),
            GroupBy::Path => match mask_text(&m.url, view.mask) {
                Cow::Borrowed(_) if m.url_template.is_empty() => Cow::Borrowed("/"),
                Cow::Borrowed(_) => Cow::Borrowed(&m.url_template),
                // The template may have split a masked value: made again from what is shown.
                Cow::Owned(url) => Cow::Owned(template_path(path_query(&url).0)),
            },
            GroupBy::Status => Cow::Owned(m.status.to_string()),
            GroupBy::Mime => {
                let essence = m.content_type.split(';').next().unwrap_or_default().trim();
                if essence.is_empty() {
                    Cow::Borrowed("none")
                } else {
                    Cow::Owned(essence.to_ascii_lowercase())
                }
            }
            GroupBy::Shape => Cow::Owned(self.shape(m, view)),
        }
    }

    /// See [`GroupBy::Shape`].
    fn shape(&self, m: &ExchangeMeta, view: SearchView<'_>) -> String {
        let Ok(body) = self.read_body(&m.id, BodySide::Resp, true, 0, SHAPE_BODY) else {
            return "unreadable".to_owned();
        };
        if body.data.is_empty() {
            return "empty".to_owned();
        }
        if body.binary {
            return "binary".to_owned();
        }
        let text = body.text();
        let text = mask_text(&text, view.mask);
        let kind = mime_class(&body.content_type, &m.url);
        if (kind == Mime::Json || text.trim_start().starts_with(['{', '[']))
            && let Ok(v) = serde_json::from_str(&text)
        {
            let mut out = String::new();
            json_shape(&v, SHAPE_DEPTH, &mut out);
            return out;
        }
        if kind == Mime::Html
            && let Some(title) = TITLE_RE.captures(&text)
        {
            let words: Vec<&str> = title[1].split_whitespace().collect();
            return format!("html: {}", words.join(" "));
        }
        kind.name().to_owned()
    }
}

static TITLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("valid literal regex"));

/// The leaves of a query, plus whether the caller reads the bodies of the rows it matches and
/// the regex it reads them with.
struct Reading<'a> {
    leaves: Indexed<'a>,
    reads: bool,
    extract: Option<(&'a Traffic, &'a RefCell<Narrowed>)>,
}

impl Leaves for Reading<'_> {
    fn deep(&self) -> bool {
        self.reads || self.leaves.deep()
    }

    fn start_batch(&mut self, rows: &[ExchangeMeta]) {
        self.leaves.start_batch(rows);
        if let Some((t, narrowed)) = self.extract {
            narrowed.borrow_mut().start_batch(t, rows);
        }
    }

    fn hit(&mut self, m: &ExchangeMeta, leaf: usize) -> bool {
        self.leaves.hit(m, leaf)
    }
}

/// The non-empty values `re` extracts from `text`, in order.
fn values<'t>(re: &Regex, text: &'t str) -> impl Iterator<Item = &'t str> {
    let group = usize::from(re.captures_len() > 1);
    re.captures_iter(text)
        .filter_map(move |c| c.get(group))
        .map(|m| m.as_str())
        .filter(|v| !v.is_empty())
}

/// Counts per key, for at most [`MAX_KEYS`] keys.
struct Tally<K> {
    entries: HashMap<K, Entry>,
    uncounted: usize,
    samples: usize,
}

#[derive(Default)]
struct Entry {
    count: usize,
    exchanges: usize,
    samples: Vec<String>,
    /// The exchange counted last.
    last: String,
}

impl<K: Eq + Hash + Ord> Tally<K> {
    fn new(samples: usize) -> Self {
        Self {
            entries: HashMap::new(),
            uncounted: 0,
            samples,
        }
    }

    /// Counts `key` once more, for exchange `id`; the calls for one exchange come together.
    fn add(&mut self, key: K, id: &str) {
        if self.entries.len() >= MAX_KEYS && !self.entries.contains_key(&key) {
            self.uncounted += 1;
            return;
        }
        let e = self.entries.entry(key).or_default();
        e.count += 1;
        if e.last != id {
            id.clone_into(&mut e.last);
            e.exchanges += 1;
            if e.samples.len() < self.samples {
                e.samples.push(id.to_owned());
            }
        }
    }

    /// The `limit` most frequent keys, equally frequent ones in key order.
    fn top(self, limit: usize) -> Vec<(K, Entry)> {
        let mut all: Vec<(K, Entry)> = self.entries.into_iter().collect();
        all.sort_unstable_by(|(ka, a), (kb, b)| b.count.cmp(&a.count).then_with(|| ka.cmp(kb)));
        all.truncate(limit);
        all
    }
}

/// `s` cut to [`MAX_KEY`] bytes.
fn clip(s: Cow<'_, str>) -> String {
    if s.len() <= MAX_KEY {
        return s.into_owned();
    }
    let end = s.floor_char_boundary(MAX_KEY - '…'.len_utf8());
    format!("{}…", &s[..end])
}

/// Appends the names and types of `v`: `{id:num,tags:[str]}`. An array has the shape of its
/// first element; names that are identifiers read as their placeholder, once.
fn json_shape(v: &Value, depth: usize, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(_) => out.push_str("bool"),
        Value::Number(_) => out.push_str("num"),
        Value::String(_) => out.push_str("str"),
        Value::Array(a) if a.is_empty() => out.push_str("[]"),
        Value::Object(o) if o.is_empty() => out.push_str("{}"),
        Value::Array(_) if depth == 0 => out.push_str("[…]"),
        Value::Object(_) if depth == 0 => out.push_str("{…}"),
        Value::Array(a) => {
            out.push('[');
            json_shape(&a[0], depth - 1, out);
            out.push(']');
        }
        Value::Object(o) => {
            let mut names: Vec<(&str, &Value)> = o
                .iter()
                .map(|(k, v)| (id_placeholder(k).unwrap_or(k), v))
                .collect();
            names.sort_by_key(|(k, _)| *k);
            names.dedup_by_key(|(k, _)| *k);
            out.push('{');
            for (i, (name, v)) in names.iter().take(SHAPE_NAMES).enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(name);
                out.push(':');
                json_shape(v, depth - 1, out);
            }
            if names.len() > SHAPE_NAMES {
                out.push_str(",…");
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use kage_query::TextOpts;

    use super::*;
    use crate::{NoAnnotations, RawExchange, TrafficOptions};

    const TOP: Top = Top {
        limit: 50,
        samples: 2,
    };

    struct Fixture {
        dir: PathBuf,
        tr: Arc<Traffic>,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("kage-aggregate-{name}-{}", uuid::Uuid::new_v4()));
            let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open traffic");
            Self { dir, tr }
        }

        fn record(&self, method: &str, url: &str, status: i32, ct: &str, body: &str) -> String {
            self.tr
                .record_raw(RawExchange {
                    method: method.into(),
                    url: url.into(),
                    status,
                    request_headers: vec![("Authorization".into(), "Bearer topsecretvalue".into())],
                    response_headers: vec![("Content-Type".into(), ct.into())],
                    response_body: body.as_bytes().to_vec(),
                    ..RawExchange::default()
                })
                .expect("record")
        }

        fn group(&self, q: &str, by: &[GroupBy], top: Top, view: SearchView<'_>) -> Grouped {
            let query = Query::parse(q, TextOpts::default()).expect("query");
            let sel = Selection {
                base: &PageQuery::default(),
                query: &query,
                cursor: None,
                view,
            };
            self.tr.group(&NoAnnotations, &sel, by, top).expect("group")
        }

        fn extract(&self, q: &str, re: &str, field: &str, view: SearchView<'_>) -> Extracted {
            let query = Query::parse(q, TextOpts::default()).expect("query");
            let sel = Selection {
                base: &PageQuery::default(),
                query: &query,
                cursor: None,
                view,
            };
            let re = Regex::new(re).expect("regex");
            let fields = Fields::from_key(field).expect("field");
            self.tr
                .extract(&NoAnnotations, &sel, &re, fields, TOP)
                .expect("extract")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.tr.close();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const REDACTED: SearchView<'static> = SearchView {
        redact: true,
        mask: None,
    };

    fn counts(g: &Grouped) -> Vec<(String, usize)> {
        g.groups
            .iter()
            .map(|g| (g.key.join(" "), g.count))
            .collect()
    }

    #[test]
    fn groups_count_what_the_query_matches() {
        let fx = Fixture::new("groups");
        let json = "application/json; charset=utf-8";
        let a = fx.record(
            "GET",
            "https://a.test/u/1",
            200,
            json,
            r#"{"id":1,"tags":["x"]}"#,
        );
        let b = fx.record(
            "GET",
            "https://a.test/u/2?x=1",
            200,
            json,
            r#"{"tags":["y"],"id":2}"#,
        );
        fx.record("GET", "https://a.test/u/3", 404, json, r#"{"error":null}"#);
        fx.record(
            "POST",
            "https://a.test/u",
            200,
            "text/html",
            "<title> Log\n in </title>",
        );
        fx.record("GET", "https://b.test/", 204, "", "");

        let g = fx.group("", &[GroupBy::Path], TOP, REDACTED);
        let want = [("/u/{id}", 3), ("/", 1), ("/u", 1)].map(|(k, n)| (k.to_owned(), n));
        assert_eq!(counts(&g), want);
        assert_eq!(
            (g.distinct, g.matched, g.scanned, g.uncounted),
            (3, 5, 5, 0)
        );
        assert!(g.next.is_none(), "the end of history");

        let g = fx.group(
            "status:200",
            &[GroupBy::Method, GroupBy::Host],
            TOP,
            REDACTED,
        );
        assert_eq!(g.groups[0].key, ["GET", "a.test"]);
        assert_eq!(g.groups[0].samples, [b, a], "newest first");

        let shape = |q: &str| counts(&fx.group(q, &[GroupBy::Shape], TOP, REDACTED));
        assert_eq!(
            shape("path:/u/ status:200"),
            [("{id:num,tags:[str]}".to_owned(), 2)]
        );
        assert_eq!(shape("status:404"), [("{error:null}".to_owned(), 1)]);
        assert_eq!(shape("method:POST"), [("html: Log in".to_owned(), 1)]);
        assert_eq!(shape("status:204"), [("empty".to_owned(), 1)]);
        let mime = counts(&fx.group("", &[GroupBy::Mime, GroupBy::Status], TOP, REDACTED));
        assert_eq!(mime[0], ("application/json 200".to_owned(), 2));
        assert!(mime.contains(&("none 204".to_owned(), 1)), "{mime:?}");

        let one = Top {
            limit: 1,
            samples: 0,
        };
        let g = fx.group("", &[GroupBy::Path], one, REDACTED);
        assert_eq!(
            (g.groups.len(), g.distinct),
            (1, 3),
            "the rest is only counted"
        );
        assert!(g.groups[0].samples.is_empty(), "no samples asked for");
    }

    #[test]
    fn extract_counts_every_match() {
        let fx = Fixture::new("extract");
        let text = "text/plain";
        let a = fx.record(
            "GET",
            "https://a.test/1",
            200,
            text,
            "role=admin role=user role=user",
        );
        let b = fx.record("GET", "https://a.test/2", 200, text, "role=user");
        fx.record("GET", "https://a.test/3", 200, text, "no roles");
        fx.record("GET", "https://b.test/4", 200, text, "role=guest");

        let x = fx.extract("host:a.test", r"role=(\w+)", "respbody", REDACTED);
        let value = |value: &str, count, exchanges, samples: &[&String]| ExtractedValue {
            value: value.to_owned(),
            count,
            exchanges,
            samples: samples.iter().map(|s| (*s).clone()).collect(),
        };
        assert_eq!(
            x.values,
            [value("user", 3, 2, &[&b, &a]), value("admin", 1, 1, &[&a])]
        );
        assert_eq!(
            (x.matched, x.scanned, x.distinct, x.cut),
            (3, 3, 2, 0),
            "rows of the other host are not examined"
        );
        assert!(
            fx.extract("", r"role=\w+", "req", REDACTED)
                .values
                .is_empty(),
            "only the fields asked for"
        );
        let whole = fx.extract("host:b.test", r"role=\w+", "any", REDACTED);
        assert_eq!(
            whole.values[0].value, "role=guest",
            "no group: the whole match"
        );
    }

    #[test]
    fn results_show_only_what_the_view_does() {
        let fx = Fixture::new("view");
        fx.record(
            "GET",
            "https://a.test/reset/tok-99/x",
            200,
            "application/json",
            r#"{"k":"tok-99"}"#,
        );
        let mask = [("tok-99".to_owned(), "‹token›".to_owned())];
        let masked = SearchView {
            redact: true,
            mask: Some(&mask),
        };
        let bearer = |view| {
            let x = fx.extract("", r"Bearer (\S+)", "reqheader", view);
            x.values.into_iter().map(|v| v.value).collect::<Vec<_>>()
        };
        assert!(
            bearer(REDACTED).is_empty(),
            "redacted before the regex reads it"
        );
        assert_eq!(bearer(SearchView::default()), ["topsecretvalue"]);
        let x = fx.extract("", r"tok-\d+|‹\w+›", "any", masked);
        assert_eq!((x.values[0].value.as_str(), x.distinct), ("‹token›", 1));
        let g = fx.group("", &[GroupBy::Path], TOP, masked);
        assert_eq!(g.groups[0].key, ["/reset/‹token›/x"]);
    }

    #[test]
    fn keys_and_their_length_are_bounded() {
        let mut t: Tally<String> = Tally::new(1);
        for i in 0..MAX_KEYS + 5 {
            t.add(i.to_string(), "1-1");
        }
        t.add("7".to_owned(), "1-2");
        assert_eq!((t.entries.len(), t.uncounted), (MAX_KEYS, 5));
        let top = t.top(1);
        assert_eq!((top[0].0.as_str(), top[0].1.count), ("7", 2));
        assert_eq!(top[0].1.samples, ["1-1"]);

        let long = clip(Cow::Owned("é".repeat(MAX_KEY)));
        assert!(long.len() <= MAX_KEY && long.ends_with('…'), "{long}");

        let fx = Fixture::new("bounds");
        let body = "ab ".repeat(MAX_MATCHES + 1);
        fx.record("GET", "https://a.test/", 200, "text/plain", &body);
        let x = fx.extract("", "ab", "respbody", REDACTED);
        assert_eq!((x.values[0].count, x.cut), (MAX_MATCHES, 1));
    }
}

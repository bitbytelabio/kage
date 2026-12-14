//! The history query executor: evaluates a [`kage_query::Query`] over recorded exchanges,
//! answering its header and body leaves from the store ([`Traffic::deep_hit`]) and its `hl:` and
//! `note:` terms from the embedder's [`Annotations`].

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;

use kage_query::{Deep, Fields, Query, Tri};

use crate::error::Error;
use crate::store::{BodySide, ExchangeMeta, PageQuery, Traffic};

/// Rows one [`Traffic::query_scan`] page examines at most when the query reads only metadata.
pub const MAX_QUERY_SCAN: usize = 50_000;
/// Rows one page examines at most when the query reads heads or bodies.
pub const MAX_DEEP_SCAN: usize = 5_000;
/// Annotated ids an `hl:`/`note:` query narrows its scan to; past this it scans every row.
pub const ANNOTATED_IDS: usize = 10_000;

/// Body bytes a header/body leaf searches.
const DEEP_BODY: u64 = 4 << 20;
/// Rows read from the store at a time.
const SCAN_BATCH: usize = 200;

/// The operator's annotations (highlight colour, note) on recorded exchanges, which the embedder
/// keeps; the `hl:` and `note:` query terms read them.
pub trait Annotations {
    /// Why a lookup failed.
    type Error;

    /// The `(hl, note)` of each annotated id among `ids`; unannotated ids are absent.
    fn of(&self, ids: &[&str]) -> Result<HashMap<String, (String, String)>, Self::Error>;

    /// Ids carrying highlight `hl` (a colour, or `any` for every colour; `None`: any or none)
    /// and, with `note_any`, a non-empty note. At most `cap + 1`, so a caller can tell when
    /// there are too many to list.
    fn marked(
        &self,
        hl: Option<&str>,
        note_any: bool,
        cap: usize,
    ) -> Result<Vec<String>, Self::Error>;
}

/// No exchange carries a highlight or a note.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoAnnotations;

impl Annotations for NoAnnotations {
    type Error = Infallible;

    fn of(&self, _ids: &[&str]) -> Result<HashMap<String, (String, String)>, Infallible> {
        Ok(HashMap::new())
    }

    fn marked(
        &self,
        _hl: Option<&str>,
        _note_any: bool,
        _cap: usize,
    ) -> Result<Vec<String>, Infallible> {
        Ok(Vec::new())
    }
}

/// An exchange row as the query language reads it: its metadata and annotations.
#[derive(Debug, Clone, Copy)]
pub struct QueryRow<'a> {
    /// The recorded exchange.
    pub meta: &'a ExchangeMeta,
    /// Highlight colour; `""` when none.
    pub hl: &'a str,
    /// Note; `""` when none.
    pub note: &'a str,
}

impl kage_query::Exchange for QueryRow<'_> {
    fn id(&self) -> &str {
        &self.meta.id
    }
    fn url(&self) -> &str {
        &self.meta.url
    }
    fn method(&self) -> &str {
        &self.meta.method
    }
    fn status(&self) -> i32 {
        self.meta.status
    }
    fn content_type(&self) -> &str {
        &self.meta.content_type
    }
    fn resp_len(&self) -> i64 {
        i64::from(self.meta.resp_len)
    }
    fn origin(&self) -> &str {
        &self.meta.origin
    }
    fn tag(&self) -> &str {
        &self.meta.tag
    }
    fn parent(&self) -> &str {
        &self.meta.parent_id
    }
    fn hl(&self) -> &str {
        self.hl
    }
    fn note(&self) -> &str {
        self.note
    }
    fn edited(&self) -> bool {
        self.meta.rewritten
    }
    fn proto(&self) -> &str {
        &self.meta.proto
    }
    fn ip(&self) -> &str {
        &self.meta.ip
    }
}

/// One page of [`Traffic::query_scan`].
#[derive(Debug, Clone, Default)]
pub struct ScanPage {
    /// The matching rows, newest first, as `(meta, hl, note)`; an annotation is `""` when unset.
    pub rows: Vec<(ExchangeMeta, String, String)>,
    /// The cursor after the last row examined; `None` at the end of history.
    pub next: Option<String>,
    /// Rows examined.
    pub scanned: usize,
}

/// A condition beyond the query that every row a [`Traffic::query_scan`] returns must also
/// meet (an embedder's own note pattern or script, say). Checked only on rows the query matches.
pub struct RowFilter<'a> {
    /// Only rows carrying a non-empty note pass: the scan narrows to the noted ids
    /// [`Annotations::marked`] lists, as for `note:any`.
    pub needs_note: bool,
    /// Reads heads or bodies: the scan stops at [`MAX_DEEP_SCAN`] rows.
    pub deep: bool,
    /// Whether a row the query matches passes.
    pub keep: &'a mut dyn FnMut(&QueryRow<'_>) -> bool,
}

/// Why a query scan failed.
#[derive(Debug, thiserror::Error)]
pub enum QueryError<E> {
    /// The traffic store failed.
    #[error(transparent)]
    Store(#[from] Error),
    /// The embedder's [`Annotations`] failed.
    #[error(transparent)]
    Annotations(E),
}

impl Traffic {
    /// Whether the header/body leaf `d` matches exchange `m`: the URL, heads (credential headers
    /// redacted when `redact`) and decoded text bodies (their first 4 MiB) it names, masked by
    /// `mask` (see [`mask_text`]). Only the parts the leaf names are read; one that cannot be
    /// read does not match.
    pub fn deep_hit(
        &self,
        m: &ExchangeMeta,
        d: &Deep,
        redact: bool,
        mask: Option<&[(String, String)]>,
    ) -> bool {
        let f = d.fields;
        if f.has(Fields::URL) && d.regex.is_match(&mask_text(&m.url, mask)) {
            return true;
        }
        if (f.has(Fields::REQ_HEAD) || f.has(Fields::RESP_HEAD))
            && let Ok(parts) = self.exchange_parts(&m.id)
        {
            for (field, head) in [
                (Fields::REQ_HEAD, parts.req_head),
                (Fields::RESP_HEAD, parts.resp_head),
            ] {
                if !f.has(field) {
                    continue;
                }
                let head = if redact {
                    kage_view::redact_head(&head)
                } else {
                    head
                };
                if d.regex.is_match(&mask_text(&head, mask)) {
                    return true;
                }
            }
        }
        for (field, side) in [
            (Fields::REQ_BODY, BodySide::Req),
            (Fields::RESP_BODY, BodySide::Resp),
        ] {
            if !f.has(field) {
                continue;
            }
            let Ok(body) = self.read_body(&m.id, side, true, 0, DEEP_BODY) else {
                continue;
            };
            if body.binary {
                continue;
            }
            if d.regex
                .is_match(&mask_text(&String::from_utf8_lossy(&body.data), mask))
            {
                return true;
            }
        }
        false
    }

    /// Whether `q` matches exchange `m`, without annotations and with credential headers
    /// redacted.
    pub fn query_matches(&self, q: &Query, m: &ExchangeMeta) -> bool {
        let x = QueryRow {
            meta: m,
            hl: "",
            note: "",
        };
        q.eval(&x, &mut |i| {
            Some(self.deep_hit(m, &q.deep()[i], true, None))
        }) == Tri::Yes
    }

    /// Rows of `base` that `q` (and `filter`, when given) matches, newest first, from `cursor`:
    /// stops after `limit` matches or [`MAX_QUERY_SCAN`] ([`MAX_DEEP_SCAN`] when the query or
    /// the filter reads heads or bodies) rows. `deep` answers header and body leaves (typically
    /// through [`Traffic::deep_hit`]); `ann` answers `hl:` and `note:` terms.
    ///
    /// The query's positive top-level terms narrow the scan: `method:`, `status:` and `origin:`
    /// where `base` leaves them open, `id:` (replacing `base.ids`), and the ids `ann` lists for
    /// `hl:`/`note:any` or a filter that needs a note (at most [`ANNOTATED_IDS`]; past that
    /// every row is scanned).
    #[allow(clippy::too_many_arguments)]
    pub fn query_scan<A: Annotations>(
        &self,
        ann: &A,
        base: &PageQuery,
        q: &Query,
        mut filter: Option<RowFilter<'_>>,
        mut cursor: Option<String>,
        limit: usize,
        deep: &mut dyn FnMut(&ExchangeMeta, &Deep) -> bool,
    ) -> Result<ScanPage, QueryError<A::Error>> {
        let cap = if q.deep().is_empty() && !filter.as_ref().is_some_and(|f| f.deep) {
            MAX_QUERY_SCAN
        } else {
            MAX_DEEP_SCAN
        };
        let mut page = ScanPage::default();
        let needs_note = filter.as_ref().is_some_and(|f| f.needs_note);
        let Some(base) = narrowed(ann, base, q, needs_note)? else {
            return Ok(page);
        };
        loop {
            let (rows, next) = self.list_rows(&base, cursor.as_deref(), SCAN_BATCH)?;
            let mut notes = {
                let ids: Vec<&str> = rows.iter().map(|m| m.id.as_str()).collect();
                ann.of(&ids).map_err(QueryError::Annotations)?
            };
            let n = rows.len();
            for (i, m) in rows.into_iter().enumerate() {
                page.scanned += 1;
                let (hl, note) = notes.remove(&m.id).unwrap_or_default();
                let x = QueryRow {
                    meta: &m,
                    hl: &hl,
                    note: &note,
                };
                let hit = q.eval(&x, &mut |d| Some(deep(&m, &q.deep()[d]))) == Tri::Yes
                    && filter.as_mut().is_none_or(|f| (f.keep)(&x));
                let stop = page.rows.len() + usize::from(hit) >= limit || page.scanned >= cap;
                let last = i + 1 == n && next.is_none();
                if stop && !last {
                    page.next = Some(format!("{}:{}", m.ts, m.id));
                }
                if hit {
                    page.rows.push((m, hl, note));
                }
                if stop {
                    return Ok(page);
                }
            }
            match next {
                Some(c) => cursor = Some(c),
                None => return Ok(page),
            }
        }
    }

    /// Which of `ids` `q` matches, in order, and how many were not found. `deep` and `ann` are
    /// as for [`Traffic::query_scan`].
    pub fn query_ids<A: Annotations>(
        &self,
        ann: &A,
        ids: &[String],
        q: &Query,
        deep: &mut dyn FnMut(&ExchangeMeta, &Deep) -> bool,
    ) -> Result<(Vec<String>, usize), QueryError<A::Error>> {
        let notes = {
            let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
            ann.of(&refs).map_err(QueryError::Annotations)?
        };
        let (mut items, mut missing) = (Vec::new(), 0usize);
        for id in ids {
            let Ok(m) = self.meta(id) else {
                missing += 1;
                continue;
            };
            let (hl, note) = notes
                .get(id)
                .map_or(("", ""), |(h, n)| (h.as_str(), n.as_str()));
            let x = QueryRow { meta: &m, hl, note };
            if q.eval(&x, &mut |d| Some(deep(&m, &q.deep()[d]))) == Tri::Yes {
                items.push(id.clone());
            }
        }
        Ok((items, missing))
    }
}

/// `base` narrowed by the positive top-level terms of `q` and, with `needs_note`, to noted ids
/// (see [`Traffic::query_scan`]); `None` when no row can match.
fn narrowed<A: Annotations>(
    ann: &A,
    base: &PageQuery,
    q: &Query,
    needs_note: bool,
) -> Result<Option<PageQuery>, QueryError<A::Error>> {
    let hints = q.hints();
    let mut base = base.clone();
    if base.method.is_empty()
        && let Some(m) = hints.method
    {
        base.method = m;
    }
    if base.status.is_empty()
        && let Some(s) = hints.status
    {
        base.status = s;
    }
    if base.origin.is_empty()
        && let Some(o) = hints.origin
    {
        base.origin = o;
    }
    base.ids = hints.ids;
    let note_any = hints.note_any || needs_note;
    if hints.hl.is_some() || note_any {
        let marked = ann
            .marked(hints.hl.as_deref(), note_any, ANNOTATED_IDS)
            .map_err(QueryError::Annotations)?;
        if marked.is_empty() {
            return Ok(None);
        }
        if marked.len() <= ANNOTATED_IDS {
            base.ids = if base.ids.is_empty() {
                marked
            } else {
                let marked: HashSet<String> = marked.into_iter().collect();
                base.ids
                    .into_iter()
                    .filter(|i| marked.contains(i))
                    .collect()
            };
            if base.ids.is_empty() {
                return Ok(None);
            }
        }
    }
    Ok(Some(base))
}

/// `text` with the plaintext of every `(plaintext, mask)` pair of `pairs` replaced by its mask,
/// in its JSON-escaped form (for text that embeds JSON) when it differs, then its plain form:
/// escaped first, so a value ending in `\` leaves no stray escape behind. Borrowed when nothing
/// is replaced.
pub fn mask_text<'a>(text: &'a str, pairs: Option<&[(String, String)]>) -> Cow<'a, str> {
    let mut out = Cow::Borrowed(text);
    for (plain, masked) in pairs.unwrap_or_default() {
        if let Some(escaped) = json_escaped(plain)
            && out.contains(escaped.as_str())
        {
            out = Cow::Owned(out.replace(escaped.as_str(), masked));
        }
        if out.contains(plain.as_str()) {
            out = Cow::Owned(out.replace(plain.as_str(), masked));
        }
    }
    out
}

/// `plain` as it appears inside a JSON string, when escaping changes it.
fn json_escaped(plain: &str) -> Option<String> {
    let escaped = serde_json::to_string(plain).ok()?;
    let escaped = escaped.strip_prefix('"')?.strip_suffix('"')?;
    (!escaped.is_empty() && escaped != plain).then(|| escaped.to_owned())
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::path::PathBuf;
    use std::sync::Arc;

    use kage_query::TextOpts;

    use super::*;
    use crate::{RawExchange, TrafficOptions};

    /// Annotations held in memory.
    #[derive(Default)]
    struct Marks(HashMap<String, (String, String)>);

    impl Annotations for Marks {
        type Error = Infallible;

        fn of(&self, ids: &[&str]) -> Result<HashMap<String, (String, String)>, Infallible> {
            Ok(ids
                .iter()
                .filter_map(|id| self.0.get(*id).map(|a| ((*id).to_owned(), a.clone())))
                .collect())
        }

        fn marked(
            &self,
            hl: Option<&str>,
            note_any: bool,
            cap: usize,
        ) -> Result<Vec<String>, Infallible> {
            Ok(self
                .0
                .iter()
                .filter(|(_, (h, n))| {
                    let hl_ok = match hl {
                        None => true,
                        Some("any") => !h.is_empty(),
                        Some(c) => h == c,
                    };
                    hl_ok && (!note_any || !n.is_empty())
                })
                .map(|(id, _)| id.clone())
                .take(cap + 1)
                .collect())
        }
    }

    /// Three exchanges: a GET with a needle in its response and a credential in its request,
    /// a POST and a 404.
    struct Fixture {
        dir: PathBuf,
        tr: Arc<Traffic>,
        ids: [String; 3],
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("kage-query-{name}-{}", uuid::Uuid::new_v4()));
            let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open traffic");
            let rec = |method: &str, url: &str, status: i32, auth: &str, body: &[u8]| {
                tr.record_raw(RawExchange {
                    method: method.into(),
                    url: url.into(),
                    status,
                    request_headers: vec![("Authorization".into(), auth.into())],
                    response_headers: vec![("Content-Type".into(), "text/plain".into())],
                    response_body: body.to_vec(),
                    ..RawExchange::default()
                })
                .expect("record")
            };
            let a = rec(
                "GET",
                "https://a.test/1",
                200,
                "Bearer topsecretvalue",
                b"the needle is here",
            );
            let b = rec("POST", "https://b.test/2", 200, "Bearer x", b"nothing");
            let c = rec("GET", "https://c.test/3", 404, "Bearer x", b"missing");
            Self {
                dir,
                tr,
                ids: [a, b, c],
            }
        }

        fn scan_ids(&self, ann: &Marks, q: &str) -> Vec<String> {
            let query = Query::parse(q, TextOpts::default()).expect("query");
            let tr = &self.tr;
            let page = tr
                .query_scan(
                    ann,
                    &PageQuery::default(),
                    &query,
                    None,
                    None,
                    50,
                    &mut |m, d| tr.deep_hit(m, d, true, None),
                )
                .expect("scan");
            assert!(page.next.is_none(), "the scan reaches the end");
            let mut ids: Vec<String> = page.rows.into_iter().map(|(m, _, _)| m.id).collect();
            ids.sort();
            ids
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.tr.close();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn sorted(mut v: Vec<String>) -> Vec<String> {
        v.sort();
        v
    }

    #[test]
    fn query_scan_filters_metadata_annotations_and_bodies() {
        let fx = Fixture::new("scan");
        let [a, b, c] = fx.ids.clone();
        let mut marks = Marks::default();
        marks
            .0
            .insert(a.clone(), ("red".to_owned(), "look".to_owned()));
        assert_eq!(fx.scan_ids(&marks, "hl:red"), std::slice::from_ref(&a));
        assert_eq!(fx.scan_ids(&marks, "note:any"), std::slice::from_ref(&a));
        assert_eq!(
            fx.scan_ids(&marks, "hl:none"),
            sorted(vec![b.clone(), c.clone()])
        );
        assert!(fx.scan_ids(&marks, "hl:blue").is_empty());
        assert!(
            fx.scan_ids(&Marks::default(), "hl:red").is_empty(),
            "no marked ids, nothing to scan"
        );
        assert_eq!(fx.scan_ids(&marks, "resp:needle"), std::slice::from_ref(&a));
        assert_eq!(
            fx.scan_ids(&marks, "-resp:needle method:GET"),
            std::slice::from_ref(&c)
        );
        assert_eq!(
            fx.scan_ids(&marks, "method:POST OR status:404"),
            sorted(vec![b.clone(), c.clone()])
        );
        assert_eq!(
            fx.scan_ids(&marks, ""),
            sorted(vec![a.clone(), b.clone(), c.clone()])
        );
        assert_eq!(
            fx.scan_ids(&marks, &format!("id:{a}")),
            std::slice::from_ref(&a)
        );

        let query = Query::parse("", TextOpts::default()).expect("query");
        let page = fx
            .tr
            .query_scan(
                &marks,
                &PageQuery::default(),
                &query,
                None,
                None,
                1,
                &mut |_, _| false,
            )
            .expect("scan");
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.scanned, 1);
        let (newest, hl, note) = &page.rows[0];
        assert_eq!(newest.id, c, "newest first");
        assert_eq!((hl.as_str(), note.as_str()), ("", ""), "c is not annotated");
        let cursor = page.next.expect("a full page leaves a cursor");
        let rest = fx
            .tr
            .query_scan(
                &marks,
                &PageQuery::default(),
                &query,
                None,
                Some(cursor),
                10,
                &mut |_, _| false,
            )
            .expect("scan");
        let rest: Vec<(&str, &str, &str)> = rest
            .rows
            .iter()
            .map(|(m, hl, note)| (m.id.as_str(), hl.as_str(), note.as_str()))
            .collect();
        assert_eq!(rest, [(b.as_str(), "", ""), (a.as_str(), "red", "look")]);

        marks
            .0
            .insert(b.clone(), (String::new(), "skip".to_owned()));
        let mut seen = Vec::new();
        let mut keep = |r: &QueryRow<'_>| {
            seen.push(r.meta.id.clone());
            r.note == "look"
        };
        let filter = RowFilter {
            needs_note: true,
            deep: false,
            keep: &mut keep,
        };
        let page = fx
            .tr
            .query_scan(
                &marks,
                &PageQuery::default(),
                &query,
                Some(filter),
                None,
                10,
                &mut |_, _| false,
            )
            .expect("scan");
        let ids: Vec<&str> = page.rows.iter().map(|(m, _, _)| m.id.as_str()).collect();
        assert_eq!(ids, [a.as_str()]);
        assert_eq!(page.scanned, 2, "a note filter scans only the noted rows");
        assert_eq!(sorted(seen), sorted(vec![a, b]));
    }

    #[test]
    fn query_ids_returns_matching_ids_and_counts_missing() {
        let fx = Fixture::new("ids");
        let [a, b, c] = fx.ids.clone();
        let query = Query::parse("resp:needle OR status:404", TextOpts::default()).expect("query");
        let ids = [a.clone(), b.clone(), c.clone(), "1-404".to_owned()];
        let tr = &fx.tr;
        let (items, missing) = tr
            .query_ids(&NoAnnotations, &ids, &query, &mut |m, d| {
                tr.deep_hit(m, d, true, None)
            })
            .expect("query");
        assert_eq!(items, [a.clone(), c]);
        assert_eq!(missing, 1);

        let mut marks = Marks::default();
        marks
            .0
            .insert(b.clone(), ("green".to_owned(), String::new()));
        let query = Query::parse("hl:green", TextOpts::default()).expect("query");
        let (items, missing) = tr
            .query_ids(&marks, &ids, &query, &mut |_, _| false)
            .expect("query");
        assert_eq!((items, missing), (vec![b], 1));
    }

    #[test]
    fn deep_hits_redact_and_mask() {
        let fx = Fixture::new("deep");
        let tr = &fx.tr;
        let m = tr.meta(&fx.ids[0]).expect("meta");
        let query = |q: &str| Query::parse(q, TextOpts::default()).expect("query");
        let deep = |q: &str| query(q).deep()[0].clone();
        let secret = deep("reqheader:topsecretvalue");
        assert!(tr.deep_hit(&m, &secret, false, None));
        assert!(
            !tr.deep_hit(&m, &secret, true, None),
            "credential headers are redacted"
        );
        let needle = deep("resp:needle");
        assert!(tr.deep_hit(&m, &needle, true, None));
        let mask = [("needle".to_owned(), "‹masked›".to_owned())];
        assert!(!tr.deep_hit(&m, &needle, true, Some(&mask[..])));
        let host = deep(r#"req:"a.test""#);
        assert!(tr.deep_hit(&m, &host, true, None));
        let mask = [("a.test".to_owned(), "‹host›".to_owned())];
        assert!(
            !tr.deep_hit(&m, &host, true, Some(&mask[..])),
            "the URL and the head are masked"
        );
        assert!(tr.query_matches(&query("resp:needle"), &m));
        assert!(!tr.query_matches(&query("reqheader:topsecretvalue"), &m));
    }

    #[test]
    fn mask_text_replaces_plain_and_json_escaped_forms() {
        let pairs = [("p\"w".to_owned(), "‹pw›".to_owned())];
        assert_eq!(
            mask_text(r#"a p"w {"k":"p\"w"}"#, Some(&pairs[..])),
            r#"a ‹pw› {"k":"‹pw›"}"#
        );
        assert_matches!(
            mask_text("nothing here", Some(&pairs[..])),
            Cow::Borrowed("nothing here")
        );
        assert_matches!(mask_text("p\"w", None), Cow::Borrowed(_));
        assert_matches!(mask_text("p\"w", Some(&[][..])), Cow::Borrowed(_));
    }
}

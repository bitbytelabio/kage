//! What the full-text index holds of an exchange, and how a scan of heads and bodies uses it to
//! skip rows a regex cannot match.
//!
//! `ex_fts` holds the URL and heads of an exchange as a search without `reveal` reads them, with
//! their credential headers redacted; the decoded bodies are in an index of their own, each once
//! (`body_index`). The credential lines as recorded are in `ex_fts_cred`, so a search that
//! redacts them never queries an index that knows them: neither its results nor its duration
//! depend on what they hide.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read};

use kage_view::redact_head;
use regex::Regex;
use rusqlite::{Connection, ToSql, params};
use tracing::{info, warn};

use super::Traffic;
use super::agent::{coded_reader, head_header, head_headers_joined, range_slice};
use super::body_index::{self, IndexedBody};
use super::fts_queue::{FtsEntry, FtsJob};
use super::query::fts_quote;
use super::schema::{MAX_INDEX_BODY, MIN_TRIGRAM};
use super::sqlite_pool::{DbError, TextBytes, TxGuard, exec_drain, row_string};
use super::views::{ExchangeMeta, clip_bytes};

/// `exchanges.fts_rev` of a row whose index text is all a search reads of it. Raise it when
/// [`BodyText`], [`IndexText`] or [`redact_head`] give a different text for the same exchange:
/// rows indexed before are then read instead of being looked up.
///
/// `-FTS_REV` marks a row that is indexed but has to be read all the same, and 0 one without an
/// entry of this format: a row from an older version, which leaves the column out.
const FTS_REV: i64 = 2;
/// The revision before bodies had an index of their own: the same text, all of it in `ex_fts`.
const BODIES_WITHIN_REV: i64 = 1;

/// Merges the segments of the full-text indexes, which drops what deleted entries left in them.
pub(super) const OPTIMIZE_SQL: &str = "INSERT INTO ex_fts(ex_fts) VALUES('optimize'); INSERT INTO ex_fts_cred(ex_fts_cred) VALUES('optimize'); INSERT INTO ex_fts_body(ex_fts_body) VALUES('optimize');";

/// Literal groups of a regex looked up; the best ones narrow about as well as all of them.
const MAX_GROUPS: usize = 3;
/// Masked values looked up; with more, every row is read.
const MAX_HIDDEN: usize = 128;
/// Index entries one lookup goes through at most for every row it is about (some 2 µs each; a row
/// takes at least 10 µs to read), and at least.
const ENTRIES_PER_ROW: usize = 20;
const MIN_ENTRIES: usize = if cfg!(test) { 0 } else { 1000 };
/// Characters of a masked value looked up.
const HIDDEN_PREFIX: usize = 32;
/// Ranges of body entries one lookup goes through at most, and how far apart two bodies are for
/// a range each: a page can have new bodies and some first seen long ago, with the entries of
/// other pages between them.
const MAX_SPANS: usize = 16;
const SPAN_GAP: i64 = 64;

/// The text a search reads of one body: its first `MAX_INDEX_BODY` decoded bytes in its
/// charset, empty when they are binary.
#[derive(Debug, Clone, Default)]
pub(crate) struct BodyText {
    text: String,
    /// `text` is what every later read of the stored body gives. Not so after a decoding
    /// error, where how much was decoded depends on how the body is read.
    exact: bool,
}

impl BodyText {
    /// The text of `body`, stored under `head`.
    pub(crate) fn of(head: &str, body: &[u8]) -> Self {
        let content_type = head_header(head, "Content-Type");
        if body.is_empty() || kage_mime::is_binary(&content_type, &[]) {
            return Self::none();
        }
        let (mut reader, decoded) = coded_reader(head, Box::new(body));
        if !decoded {
            let text = body_text(&content_type, clip_bytes(body, MAX_INDEX_BODY));
            return Self { text, exact: true };
        }
        let mut data = Vec::new();
        let exact = read_text_bytes(&mut reader, &mut data).is_ok();
        // Nothing decoded: the body was stored without the coding its head names.
        let bytes = if data.is_empty() && !exact {
            clip_bytes(body, MAX_INDEX_BODY)
        } else {
            &data
        };
        Self {
            text: body_text(&content_type, bytes),
            exact,
        }
    }

    /// [`BodyText::of`] a body read from what `open` returns.
    pub(crate) fn read<E: From<io::Error>>(
        head: &str,
        open: impl Fn() -> Result<Box<dyn Read + Send>, E>,
    ) -> Result<Self, E> {
        let content_type = head_header(head, "Content-Type");
        if kage_mime::is_binary(&content_type, &[]) {
            return Ok(Self::none());
        }
        let (mut reader, decoded) = coded_reader(head, open()?);
        let mut data = Vec::new();
        let read = read_text_bytes(&mut reader, &mut data);
        let exact = read.is_ok();
        if !decoded {
            read?;
        } else if data.is_empty() && !exact {
            read_text_bytes(&mut open()?, &mut data)?;
        }
        Ok(Self {
            text: body_text(&content_type, &data),
            exact,
        })
    }

    /// The text of a body without any.
    pub(crate) fn none() -> Self {
        Self {
            text: String::new(),
            exact: true,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.text.len()
    }

    /// This text for a body whose stored copy may read differently.
    pub(crate) fn inexact(&self) -> Self {
        Self {
            text: self.text.clone(),
            exact: false,
        }
    }
}

/// Whether [`BodyText`] reads a body the same under either head.
pub(crate) fn reads_alike(a: &str, b: &str) -> bool {
    head_header(a, "Content-Type") == head_header(b, "Content-Type")
        && head_headers_joined(a, "Content-Encoding") == head_headers_joined(b, "Content-Encoding")
        && range_slice(a) == range_slice(b)
}

fn read_text_bytes(reader: &mut dyn Read, data: &mut Vec<u8>) -> io::Result<usize> {
    reader.take(MAX_INDEX_BODY as u64).read_to_end(data)
}

fn body_text(content_type: &str, data: &[u8]) -> String {
    if kage_mime::is_binary(content_type, data) {
        return String::new();
    }
    kage_charset::decode(content_type, data).into_owned()
}

/// The index entry of one exchange.
#[derive(Debug, Clone)]
pub(crate) struct IndexText<'t> {
    /// `ex_fts`: URL and heads as redacted.
    shown: String,
    /// `ex_fts_cred`: the credential header lines as recorded.
    credentials: String,
    /// `ex_fts_body`: the texts of the request and response bodies.
    bodies: [Option<IndexedBody<'t>>; 2],
    /// `exchanges.fts_rev`: [`FTS_REV`], or its negative when the row has to be read all the
    /// same.
    pub rev: i64,
}

impl<'t> IndexText<'t> {
    pub(crate) fn new(
        url: &str,
        req_head: &str,
        req: Cow<'t, BodyText>,
        resp_head: &str,
        resp: Cow<'t, BodyText>,
    ) -> Self {
        let mut credentials = String::new();
        let [req_shown, resp_shown] = [req_head, resp_head].map(|head| {
            let shown = redact_head(head);
            for (recorded, shown) in head.split('\n').zip(shown.split('\n')) {
                if recorded != shown {
                    credentials.push_str(recorded);
                    credentials.push('\n');
                }
            }
            shown
        });
        let shown = [url, &req_shown, &resp_shown].join("\n");
        let exact = req.exact && resp.exact;
        let bodies = [(req_head, req), (resp_head, resp)].map(|(head, body)| {
            let text = match body {
                Cow::Borrowed(b) => Cow::Borrowed(b.text.as_str()),
                Cow::Owned(b) => Cow::Owned(b.text),
            };
            IndexedBody::new(head, text)
        });
        let whole = exact
            && ![shown.as_str(), &credentials]
                .into_iter()
                .chain(bodies.iter().flatten().map(IndexedBody::text))
                .any(|t| !t.is_ascii() && t.chars().any(misfolded));
        Self {
            shown,
            credentials,
            bodies,
            rev: if whole { FTS_REV } else { -FTS_REV },
        }
    }

    /// Indexes the exchange with row id `rowid` now.
    pub(crate) fn insert(&self, tx: &TxGuard, rowid: i64) -> Result<(), DbError> {
        for body in self.bodies.iter().flatten() {
            let (body, _) = body.refer(tx.conn_ref(), rowid)?;
            // Also one another exchange left for the index writer.
            body_index::index_body(tx.conn_ref(), body)?;
        }
        tx.exec(
            "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
            params![rowid, TextBytes(self.shown.as_bytes())],
        )?;
        if !self.credentials.is_empty() {
            tx.exec(
                "INSERT INTO ex_fts_cred(rowid,content) VALUES(?,?)",
                params![rowid, TextBytes(self.credentials.as_bytes())],
            )?;
        }
        Ok(())
    }

    /// Leaves the exchange `id` for the index writer (`FtsQueue`), which gets the job once `tx`
    /// is committed.
    pub(crate) fn queue(&self, tx: &TxGuard, rowid: i64, id: &str) -> Result<FtsJob, DbError> {
        let mut len = self.shown.len() + self.credentials.len();
        for body in self.bodies.iter().flatten() {
            let (_, new_text) = body.refer(tx.conn_ref(), rowid)?;
            len += new_text;
        }
        tx.exec(
            "INSERT OR REPLACE INTO ex_fts_pending(rowid,id,content,credentials) VALUES(?,?,?,?)",
            params![
                rowid,
                id,
                TextBytes(self.shown.as_bytes()),
                TextBytes(self.credentials.as_bytes())
            ],
        )?;
        Ok(FtsJob {
            entry: FtsEntry::Exchange {
                rowid,
                id: id.to_owned(),
            },
            len,
        })
    }
}

/// Removes the index entries of the exchanges `where_clause` selects, and the bodies only they
/// have.
pub(crate) fn delete_entries(
    tx: &TxGuard,
    where_clause: &str,
    args: &[&dyn ToSql],
) -> Result<(), DbError> {
    let exchanges = format!("SELECT rowid FROM exchanges WHERE {where_clause}");
    for table in ["ex_fts", "ex_fts_cred", "ex_fts_pending"] {
        exec_drain(
            tx.conn_ref(),
            &format!("DELETE FROM {table} WHERE rowid IN ({exchanges})"),
            args,
        )?;
    }
    body_index::release(tx.conn_ref(), &exchanges, args)
}

/// Removes what older versions left in the tables they do not know.
pub(super) fn drop_stale_entries(c: &Connection) -> Result<(), DbError> {
    drop_stale_credentials(c)?;
    body_index::release_stale(c, FTS_REV)
}

/// Removes the credential lines of exchanges that are gone or have no entry of this format: a
/// version from before `ex_fts_cred` deletes exchanges without them, and SQLite gives their row
/// ids to other exchanges.
fn drop_stale_credentials(c: &Connection) -> Result<(), DbError> {
    let stale: Vec<i64> = c
        .prepare(
            "SELECT c.rowid FROM ex_fts_cred c LEFT JOIN exchanges e ON e.rowid=c.rowid WHERE e.fts_rev IS NULL OR e.fts_rev=0",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    if stale.is_empty() {
        return Ok(());
    }
    let tx = c.unchecked_transaction()?;
    {
        let mut delete = tx.prepare("DELETE FROM ex_fts_cred WHERE rowid=?")?;
        for rowid in &stale {
            delete.execute([rowid])?;
        }
    }
    tx.commit()?;
    info!(
        count = stale.len(),
        "[traffic] removed credential lines an older version left in the full-text index"
    );
    Ok(())
}

/// What a search may see of recorded exchanges.
#[derive(Debug, Clone, Copy, Default)]
pub struct SearchView<'v> {
    /// Credential header values are redacted ([`kage_view::redact_head`]).
    pub redact: bool,
    /// `(plaintext, mask)` pairs replaced in every text ([`mask_text`](crate::mask_text)).
    pub mask: Option<&'v [(String, String)]>,
}

/// The index queries that tell which rows a regex may match ([`Traffic::narrowing`]).
#[derive(Debug, Clone)]
pub struct Narrowing {
    /// A matching row satisfies every one.
    groups: Vec<String>,
    /// Rows holding a masked value: always read, whatever the regex, so that neither the
    /// result nor the time taken tells whether the regex matches the value.
    hidden: Option<String>,
    /// The regex reads credential headers as recorded.
    credentials: bool,
}

impl Traffic {
    /// How the full-text index narrows a scan for `re` over URLs, heads and bodies seen through
    /// `view`; `None` when every row has to be read: `re` requires no literal of
    /// `MIN_TRIGRAM` characters, or a masked value cannot be looked up.
    pub fn narrowing(&self, re: &Regex, view: SearchView<'_>) -> Option<Narrowing> {
        if !self.fts {
            return None;
        }
        let mut groups = kage_query::literal::required(re.as_str(), MIN_TRIGRAM, folds_alike);
        if groups.is_empty() {
            return None;
        }
        groups.sort_by_key(|g| Reverse(g.iter().map(String::len).min()));
        groups.truncate(MAX_GROUPS);
        Some(Narrowing {
            groups: groups.iter().map(|g| any_of(g)).collect(),
            hidden: match view.mask.filter(|pairs| !pairs.is_empty()) {
                Some(pairs) => Some(any_of(&hidden_prefixes(pairs)?)),
                None => None,
            },
            credentials: !view.redact,
        })
    }

    /// The ids of `rows` that a scan has to read: rows `n` does not rule out, rows not indexed
    /// (yet) and rows gone since.
    pub fn candidates(&self, n: &Narrowing, rows: &[ExchangeMeta]) -> HashSet<String> {
        let mut left: HashSet<String> = rows.iter().map(|m| m.id.clone()).collect();
        match self.ruled_out(n, rows) {
            Ok(out) => {
                for id in out {
                    left.remove(&id);
                }
            }
            Err(err) => warn!(err = %err, "[traffic] full-text lookup failed; reading every row"),
        }
        left
    }

    /// The ids of the indexed `rows` whose text `n` rules out.
    fn ruled_out(&self, n: &Narrowing, rows: &[ExchangeMeta]) -> Result<Vec<String>, DbError> {
        let ids: Vec<&str> = rows.iter().map(|m| m.id.as_str()).collect();
        let ids = serde_json::Value::from(ids).to_string();
        // One transaction: the rows and their index entries as of the same commit.
        let tx = self.db.begin_read()?;
        let c = tx.conn_ref();
        let mut indexed: HashMap<i64, String> = {
            let mut stmt = c.prepare_cached(
                "SELECT e.rowid,e.id FROM json_each(?) j JOIN exchanges e ON e.id=j.value\nWHERE e.fts_rev IN (?,?) AND NOT EXISTS(SELECT 1 FROM ex_fts_pending p WHERE p.rowid=e.rowid)\nAND NOT EXISTS(SELECT 1 FROM ex_fts_body_refs r CROSS JOIN ex_fts_body_pending p ON p.body=r.body WHERE r.exchange=e.rowid)",
            )?;
            stmt.query_map(params![ids, FTS_REV, BODIES_WITHIN_REV], |r| {
                Ok((r.get(0)?, row_string(r, 1)?))
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        let (Some(&lo), Some(&hi)) = (indexed.keys().min(), indexed.keys().max()) else {
            return Ok(Vec::new());
        };
        // Row id and body, for each body of a row.
        let bodies: Vec<(i64, i64)> = {
            let rowids = serde_json::Value::from_iter(indexed.keys().copied()).to_string();
            let mut stmt = c.prepare_cached(
                "SELECT r.exchange,r.body FROM json_each(?) j CROSS JOIN ex_fts_body_refs r ON r.exchange=j.value",
            )?;
            stmt.query_map([rowids], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        let spans = spans(bodies.iter().map(|&(_, body)| body).collect());
        // The rows of one host can lie anywhere in the history: to go through all entries of a
        // common word between the first and the last takes far longer than to read those rows.
        // `MIN_ENTRIES` is 0 under `cfg(test)`.
        #[allow(clippy::unnecessary_min_or_max)]
        let most = (indexed.len() * ENTRIES_PER_ROW).max(MIN_ENTRIES);
        // `None`: too many, so any row may match.
        let matching = |expr: &str| -> Result<Option<HashSet<i64>>, DbError> {
            let mut found = HashSet::new();
            let mut whole = lookup(
                c,
                "SELECT rowid FROM ex_fts WHERE ex_fts MATCH ? AND rowid BETWEEN ? AND ?",
                (expr, lo, hi),
                most,
                &mut found,
            )?;
            if n.credentials && whole {
                whole = lookup(
                    c,
                    "SELECT rowid FROM ex_fts_cred WHERE ex_fts_cred MATCH ? AND rowid BETWEEN ? AND ?",
                    (expr, lo, hi),
                    most,
                    &mut found,
                )?;
            }
            // A body counts once here, however many exchanges have it.
            let mut found_bodies = HashSet::new();
            for &(lo, hi) in &spans {
                whole = whole
                    && lookup(
                        c,
                        "SELECT rowid FROM ex_fts_body WHERE ex_fts_body MATCH ? AND rowid BETWEEN ? AND ?",
                        (expr, lo, hi),
                        most,
                        &mut found_bodies,
                    )?;
            }
            let with_body = bodies
                .iter()
                .filter(|(_, body)| found_bodies.contains(body));
            found.extend(with_body.map(|&(rowid, _)| rowid));
            Ok(whole.then_some(found))
        };
        let hidden = match &n.hidden {
            Some(expr) => matching(expr)?,
            None => Some(HashSet::new()),
        };
        let Some(hidden) = hidden else {
            return Ok(Vec::new());
        };
        let mut groups = Vec::with_capacity(n.groups.len());
        for g in &n.groups {
            groups.extend(matching(g)?);
        }
        indexed.retain(|rowid, _| {
            !hidden.contains(rowid) && !groups.iter().all(|g| g.contains(rowid))
        });
        Ok(indexed.into_values().collect())
    }
}

/// Ranges that together hold all of `ids`: apart where the widest gaps are, [`MAX_SPANS`] at
/// most.
fn spans(mut ids: Vec<i64>) -> Vec<(i64, i64)> {
    ids.sort_unstable();
    ids.dedup();
    let gap = |i: usize| ids[i] - ids[i - 1];
    let mut starts: Vec<usize> = (1..ids.len()).filter(|&i| gap(i) > SPAN_GAP).collect();
    if starts.len() >= MAX_SPANS {
        starts.sort_unstable_by_key(|&i| Reverse(gap(i)));
        starts.truncate(MAX_SPANS - 1);
        starts.sort_unstable();
    }
    let mut out = Vec::with_capacity(starts.len() + 1);
    let mut rest = ids.as_slice();
    let mut taken = 0;
    for start in starts.into_iter().chain([ids.len()]) {
        let (span, after) = rest.split_at(start - taken);
        if let (Some(&lo), Some(&hi)) = (span.first(), span.last()) {
            out.push((lo, hi));
        }
        rest = after;
        taken = start;
    }
    out
}

/// Adds the rows `sql` gives to `found`; whether that is all of them, and not more than `most`
/// are in it.
fn lookup(
    c: &Connection,
    sql: &str,
    args: (&str, i64, i64),
    most: usize,
    found: &mut HashSet<i64>,
) -> Result<bool, DbError> {
    let mut stmt = c.prepare_cached(sql)?;
    let mut rows = stmt.query(args)?;
    while let Some(r) = rows.next()? {
        if found.len() >= most {
            return Ok(false);
        }
        found.insert(r.get(0)?);
    }
    Ok(true)
}

/// The FTS5 expression matching text that contains one of `literals`.
fn any_of<S: AsRef<str>>(literals: &[S]) -> String {
    let quoted: Vec<String> = literals.iter().map(|l| fts_quote(l.as_ref())).collect();
    quoted.join(" OR ")
}

/// The start of every form in which [`mask_text`](crate::mask_text) replaces a plaintext of
/// `pairs`; `None` when one is too short for the index or there are too many.
fn hidden_prefixes(pairs: &[(String, String)]) -> Option<Vec<String>> {
    if pairs.len() > MAX_HIDDEN {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for (plain, _) in pairs {
        let escaped = crate::query::json_escaped(plain).map(Cow::Owned);
        for form in std::iter::once(Cow::Borrowed(plain.as_str())).chain(escaped) {
            // The index skips NULs.
            let shown = form.chars().filter(|&c| c != '\0');
            let prefix: String = shown.take(HIDDEN_PREFIX).collect();
            if prefix.chars().count() < MIN_TRIGRAM {
                return None;
            }
            if !out.contains(&prefix) {
                out.push(prefix);
            }
        }
    }
    Some(out)
}

/// Whether a literal holding `c` finds, in a row without [`misfolded`] characters, everything a
/// regex matches with it. U+FFFD stands for bytes that did not decode, which a cut body can end
/// in.
fn folds_alike(c: char) -> bool {
    !c.is_control() && c != char::REPLACEMENT_CHARACTER && !misfolded(c)
}

/// Whether `c` may be a case variant to the regex crate but not to SQLite, whose case folding is
/// that of an older Unicode: Cherokee, Georgian capitals, historic and African letters, and
/// letters equal to another only through a longer form (U+1FD3 and U+0390). One character of
/// each such pair is enough; the ranges are rounded up.
fn misfolded(c: char) -> bool {
    matches!(c,
        '\u{3f3}'
        | '\u{528}'..='\u{52f}'
        | '\u{13f8}'..='\u{13fd}'
        | '\u{1c80}'..='\u{1cbf}'
        | '\u{1fd3}'
        | '\u{1fe3}'
        | '\u{2c5f}'
        | '\u{a640}'..='\u{a7ff}'
        | '\u{ab30}'..='\u{abbf}'
        | '\u{fb05}'
        | '\u{104b0}'..='\u{10d8f}'
        | '\u{118a0}'..='\u{118df}'
        | '\u{16e40}'..='\u{16e9f}'
        | '\u{1e900}'..='\u{1e943}')
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::sync::Arc;

    use kage_query::{Query, TextOpts};
    use regex::RegexBuilder;

    use super::*;
    use crate::{NoAnnotations, PageQuery, RawExchange, ScanPage, TrafficOptions};

    fn index() -> Connection {
        let c = Connection::open_in_memory().expect("open");
        c.execute_batch(super::super::schema::FTS_SCHEMA)
            .expect("schema");
        c
    }

    fn found(c: &Connection, expr: &str) -> Vec<i64> {
        c.prepare_cached("SELECT rowid FROM ex_fts WHERE ex_fts MATCH ? ORDER BY rowid")
            .expect("prepare")
            .query_map([expr], |r| r.get(0))
            .expect("query")
            .collect::<rusqlite::Result<_>>()
            .expect("rows")
    }

    /// The characters with case variants, each with all of them (itself included), as the regex
    /// engine folds them.
    fn case_variants() -> BTreeMap<char, Vec<char>> {
        let all: String = ('\0'..=char::MAX).collect();
        let cased = Regex::new(r"(?i)[\p{Cased}\p{CWCF}\p{CWCM}]").expect("regex");
        let cased: String = cased.find_iter(&all).map(|m| m.as_str()).collect();
        let mut variants = BTreeMap::new();
        for c in cased.chars() {
            if variants.contains_key(&c) {
                continue;
            }
            let same = Regex::new(&format!(r"(?i)\x{{{:x}}}", u32::from(c))).expect("regex");
            let group: Vec<char> = same
                .find_iter(&cased)
                .flat_map(|m| m.as_str().chars())
                .collect();
            if group.len() > 1 {
                variants.extend(group.iter().map(|&v| (v, group.clone())));
            }
        }
        variants
    }

    /// A literal finds every text a case-insensitive regex matches it in: checked for all
    /// characters with case variants, apart from those `misfolded` keeps out of literals and
    /// indexed rows.
    #[test]
    fn literals_find_every_case_variant() {
        let variants = case_variants();
        for (a, b) in [('k', '\u{212a}'), ('\u{390}', '\u{1fd3}')] {
            assert!(variants[&a].contains(&b), "{a:?} folds to {b:?}");
        }
        let c = index();
        for &ch in variants.keys() {
            c.execute(
                "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
                params![u32::from(ch), format!("<{ch}>")],
            )
            .expect("insert");
        }
        let mut missed = Vec::new();
        for (&ch, group) in &variants {
            if !folds_alike(ch) {
                continue;
            }
            let hits = found(&c, &any_of(&[format!("<{ch}>")]));
            for &v in group {
                if !misfolded(v) && !hits.contains(&i64::from(u32::from(v))) {
                    missed.push((ch, v));
                }
            }
        }
        assert!(
            missed.is_empty(),
            "add to `misfolded` one of each: {missed:?}"
        );
    }

    /// Text around a NUL (a body can hold one past what tells binary bodies) is indexed, and
    /// one query takes the prefixes of [`MAX_HIDDEN`] values in both forms.
    #[test]
    fn index_reads_past_nul_and_takes_wide_queries() {
        let c = index();
        c.execute(
            "INSERT INTO ex_fts(rowid,content) VALUES(1,?)",
            params![TextBytes(b"before\0after needle")],
        )
        .expect("insert");
        assert_eq!(found(&c, &any_of(&["needle"])), [1]);
        assert_eq!(found(&c, &any_of(&["before"])), [1]);
        let mut many: Vec<String> = (0..2 * MAX_HIDDEN).map(|i| format!("word{i}")).collect();
        assert!(found(&c, &any_of(&many)).is_empty());
        many.push("after".to_owned());
        assert_eq!(found(&c, &any_of(&many)), [1]);
    }

    const COOKIE: &str = "sid=s3cr3tcookievalue42";
    const TOKEN: &str = "vault-Tok3n/zebra";

    /// One exchange of every kind a search reads differently, each filler row apart.
    struct Fixture {
        dir: PathBuf,
        tr: Arc<Traffic>,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("kage-index-{name}-{}", uuid::Uuid::new_v4()));
            let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open traffic");
            let fx = Self { dir, tr };
            let gzip = |text: &str| {
                let mut e =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(text.as_bytes()).expect("gzip");
                e.finish().expect("gzip")
            };
            let text = "text/plain; charset=utf-8";
            let mut cut = gzip(&"cut needle ".repeat(5000));
            cut.truncate(cut.len() / 2);
            let mut spilled = "x".repeat(300 << 10);
            spilled.push_str(" spilled needle");
            let mut late_nul = "y".repeat(8 << 10);
            late_nul.push_str("\0 nul needle");
            let vault = format!("{{\"token\":\"{}\"}}", TOKEN.replace('/', "\\/"));
            for (ct, coding, body) in [
                (text, "", b"plain needle here".to_vec()),
                (text, "gzip", gzip("packed needle here")),
                (text, "gzip", cut),
                (text, "gzip", b"needle not packed at all".to_vec()),
                (text, "", spilled.into_bytes()),
                (text, "", late_nul.into_bytes()),
                (text, "", "ИГОЛКА в стоге, KIM tiêm".into()),
                (text, "", "Georgian ᲛᲐᲜᲥᲐᲜᲐ and мᲀ".into()),
                (text, "", "folds a\u{1fd3}b c\u{3b0}d e\u{fb05}f".into()),
                (
                    "text/plain; charset=iso-8859-1",
                    "",
                    b"caf\xe9 needle".to_vec(),
                ),
                (
                    "application/octet-stream",
                    "",
                    b"\0\x01binary needle".to_vec(),
                ),
                (text, "", format!("holds {TOKEN} inside").into_bytes()),
                ("application/json", "", vault.into_bytes()),
                ("application/json", "", br#"{"token":"nothing"}"#.to_vec()),
                (text, "", Vec::new()),
            ] {
                fx.record("https://a.test/item", ct, coding, body);
                fx.record(
                    "https://b.test/filler",
                    text,
                    "",
                    b"nothing of note".to_vec(),
                );
            }
            fx.record(
                &format!("https://a.test/q?t={TOKEN}&needle=1"),
                text,
                "",
                b"in the url".to_vec(),
            );
            fx
        }

        fn record(&self, url: &str, ct: &str, coding: &str, body: Vec<u8>) -> String {
            let mut response_headers = vec![
                ("Content-Type".to_owned(), ct.to_owned()),
                ("Set-Cookie".to_owned(), format!("{COOKIE}; Path=/")),
                ("X-Header".to_owned(), "header needle".to_owned()),
            ];
            if !coding.is_empty() {
                response_headers.push(("Content-Encoding".to_owned(), coding.to_owned()));
            }
            if !body.windows(6).any(|w| w == b"needle") {
                response_headers.remove(2);
            }
            self.tr
                .record_raw(RawExchange {
                    method: "GET".into(),
                    url: url.into(),
                    status: 200,
                    request_headers: vec![
                        ("Cookie".into(), COOKIE.into()),
                        ("Accept".into(), "*/*".into()),
                    ],
                    response_headers,
                    response_body: body,
                    ..RawExchange::default()
                })
                .expect("record")
        }

        /// Waits for the index, then leaves the newest rows as a crash (still pending) and an
        /// older version (indexed as recorded) do.
        fn settle(&self) {
            self.tr.ftsq.as_ref().expect("index").wait();
            let db = self.tr.db();
            let rows: Vec<i64> = db
                .with_conn(|c| {
                    let mut stmt =
                        c.prepare("SELECT rowid FROM exchanges ORDER BY rowid DESC LIMIT 4")?;
                    Ok(stmt
                        .query_map([], |r| r.get(0))?
                        .collect::<Result<_, _>>()?)
                })
                .expect("rows");
            for (i, rowid) in rows.iter().enumerate() {
                db.exec("DELETE FROM ex_fts WHERE rowid=?", [rowid])
                    .expect("unindex");
                if i % 2 == 0 {
                    db.exec(
                        "INSERT INTO ex_fts_pending(rowid,id,content) SELECT rowid,id,'pending' FROM exchanges WHERE rowid=?",
                        [rowid],
                    )
                    .expect("pending");
                } else {
                    db.exec(
                        "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
                        params![rowid, format!("Cookie: {COOKIE}")],
                    )
                    .expect("old entry");
                    db.exec("UPDATE exchanges SET fts_rev=0 WHERE rowid=?", [rowid])
                        .expect("old row");
                }
            }
        }

        fn page(&self, q: &Query, view: SearchView<'_>, cursor: Option<String>) -> ScanPage {
            self.tr
                .query_page(
                    &NoAnnotations,
                    &PageQuery::default(),
                    q,
                    None,
                    cursor,
                    3,
                    view,
                )
                .expect("page")
        }

        fn scan(&self, q: &Query, view: SearchView<'_>, cursor: Option<String>) -> ScanPage {
            self.tr
                .query_scan(
                    &NoAnnotations,
                    &PageQuery::default(),
                    q,
                    None,
                    cursor,
                    3,
                    &mut |m, d| self.tr.deep_hit(m, d, view.redact, view.mask),
                )
                .expect("scan")
        }

        /// How many rows a search for the regex `pattern` reads.
        fn read(&self, pattern: &str, view: SearchView<'_>) -> usize {
            let (rows, _) = self
                .tr
                .list_rows(&PageQuery::default(), None, 500)
                .expect("rows");
            let re = RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
                .expect("regex");
            match self.tr.narrowing(&re, view) {
                Some(n) => self.tr.candidates(&n, &rows).len(),
                None => rows.len(),
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.tr.close();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn query(q: &str) -> Query {
        Query::parse(q, TextOpts::default()).expect("query")
    }

    fn vault() -> [(String, String); 1] {
        [(TOKEN.to_owned(), "‹secret len=17›".to_owned())]
    }

    #[test]
    fn narrowed_pages_equal_scanned_ones() {
        let fx = Fixture::new("equal");
        fx.settle();
        let mask = vault();
        let mut hits = 0;
        for redact in [true, false] {
            for mask in [None, Some(&mask[..])] {
                let view = SearchView { redact, mask };
                for q in [
                    "any:needle",
                    "resp:NEEDLE",
                    "body:\"/needle (here|not)/\"",
                    "body:/packed|spilled|cut/",
                    "respbody:/nul.{1,3}dle/",
                    "body:иголка",
                    "body:kim",
                    "body:/tiêm$/",
                    "body:მანქანა",
                    "body:a\u{390}b",
                    "body:c\u{1fe3}d",
                    "body:e\u{fb06}f",
                    "body:мв",
                    "body:café",
                    "body:binary",
                    "reqheader:\"/cookie: sid/\"",
                    "header:s3cr3tcookievalue",
                    "header:\"/set-cookie: .*path/\"",
                    "header:\"/cookie: .+…/\"",
                    "any:zebra",
                    "any:\"/secret len=/\"",
                    "any:/token=?.{0,3}vault/",
                    "req:/t=.*needle/",
                    "-any:needle",
                    "-body:needle host:a.test",
                    "body:nothing OR header:needle",
                    "body:/[0-9]{9}/",
                    "body:/^.$/",
                    "body:absent",
                ] {
                    let q = query(q);
                    let mut cursor = None;
                    loop {
                        let (got, want) = (
                            fx.page(&q, view, cursor.clone()),
                            fx.scan(&q, view, cursor.clone()),
                        );
                        let ids = |p: &ScanPage| -> Vec<String> {
                            p.rows.iter().map(|(m, _, _)| m.id.clone()).collect()
                        };
                        assert_eq!(ids(&got), ids(&want), "{q:?} {view:?}");
                        assert_eq!(got.next, want.next, "{q:?} {view:?}");
                        assert_eq!(got.scanned, want.scanned, "{q:?} {view:?}");
                        hits += got.rows.len();
                        cursor = got.next;
                        if cursor.is_none() {
                            break;
                        }
                    }
                }
            }
        }
        assert!(hits > 200, "the queries match: {hits}");
        let view = SearchView {
            redact: true,
            mask: None,
        };
        let all = fx.read(".", view);
        assert!(
            fx.read("packed needle", view) < all / 2,
            "the index rules out most rows"
        );
    }

    #[test]
    fn spans_split_at_the_widest_gaps() {
        assert!(spans(Vec::new()).is_empty());
        assert_eq!(spans(vec![7]), [(7, 7)]);
        assert_eq!(
            spans(vec![900, 1, 3, 3, 902, 1000]),
            [(1, 3), (900, 902), (1000, 1000)]
        );
        // One wide gap among more than there can be ranges.
        let mut ids: Vec<i64> = (0..100).map(|i| i * 100).collect();
        ids.push(1_000_000);
        let ranges = spans(ids.clone());
        assert_eq!(ranges.len(), MAX_SPANS);
        assert_eq!(ranges.last(), Some(&(1_000_000, 1_000_000)));
        for id in ids {
            let holding = ranges.iter().filter(|(lo, hi)| (*lo..=*hi).contains(&id));
            assert_eq!(holding.count(), 1, "{id}");
        }
    }

    /// Two rows with a hundred others between them: a word the heads of most of those hold rules
    /// nothing out, a rare one does, and so does one of their bodies, which are looked up apart.
    #[test]
    fn a_common_word_is_not_looked_up_for_scattered_rows() {
        let fx = Fixture::new("scattered");
        let record = |url: &str, body: &str| {
            let url = format!("https://{url}");
            fx.record(&url, "text/plain", "", body.as_bytes().to_vec())
        };
        let first = record("rare.test/common", "frequent and special");
        for i in 0..100 {
            record("busy.test/common", &format!("frequent {i}"));
        }
        let last = record("rare.test/", "neither");
        fx.tr.ftsq.as_ref().expect("index").wait();
        let rows: Vec<ExchangeMeta> = [&first, &last]
            .into_iter()
            .map(|id| fx.tr.meta(id).expect("meta"))
            .collect();
        let read = |word: &str| {
            let re = Regex::new(word).expect("regex");
            let narrowing = fx.tr.narrowing(&re, SearchView::default());
            fx.tr.candidates(&narrowing.expect("a literal"), &rows)
        };
        assert_eq!(read("special"), HashSet::from([first.clone()]));
        assert_eq!(read("frequent"), HashSet::from([first.clone()]));
        assert_eq!(read("common"), HashSet::from([first, last]));
    }

    /// Guessing a hidden value reads the same rows and returns the same page as any other
    /// guess, also when the guess runs into the value from the text beside it.
    #[test]
    fn hidden_values_leave_no_trace() {
        let fx = Fixture::new("hidden");
        fx.settle();
        let mask = vault();
        let view = SearchView {
            redact: true,
            mask: Some(&mask),
        };
        for (right, wrong) in [
            ("s3cr3tcookievalue42", "s3cr3tcookievalue43"),
            ("cr3tcoo", "cr3tcox"),
            (r"cookie: sid=s3cr3t", r"cookie: sid=s3cr4t"),
            ("vault-tok3n/zebra", "vault-tok3n/zebrb"),
            ("holds v", "holds w"),
            ("zebra inside", "zebrb inside"),
            ("t=vault", "t=vaulu"),
        ] {
            assert_eq!(fx.read(right, view), fx.read(wrong, view), "{right}");
            let page = |guess: &str| {
                let page = fx.page(&query(&format!("any:\"/{guess}/\"")), view, None);
                (page.rows, page.next, page.scanned)
            };
            let got = page(right);
            assert!(got.0.is_empty(), "{right} is hidden");
            assert_eq!(got, page(wrong), "{right}");
        }
        let revealed = SearchView::default();
        assert!(
            !fx.page(&query("any:s3cr3tcookievalue42"), revealed, None)
                .rows
                .is_empty(),
            "what is not hidden is found"
        );
    }

    #[test]
    fn credential_lines_stay_searchable_with_reveal_and_go_with_the_row() {
        let fx = Fixture::new("reveal");
        let tr = &fx.tr;
        let id = fx.record("https://c.test/only", "text/plain", "", b"body".to_vec());
        let find = |text: &str| {
            let q = PageQuery {
                query: text.to_owned(),
                host_exact: "c.test".to_owned(),
                ..PageQuery::default()
            };
            tr.list(&q, None, 10).expect("list").total
        };
        assert_eq!(find("s3cr3tcookievalue42"), 1);
        assert_eq!(find("s3cr3tcookievalue43"), 0);
        let entries = || -> i64 {
            tr.db()
                .query_row(
                    "SELECT COUNT(*) FROM ex_fts_cred WHERE ex_fts_cred MATCH '\"s3cr3tcookie\"'",
                    [],
                    |r| r.get(0),
                )
                .expect("count")
        };
        let before = entries();
        tr.delete_ids(&[id]).expect("delete");
        assert_eq!(entries(), before - 1);
    }

    /// A binary from before `ex_fts_cred` deletes exchanges without their credential lines and
    /// records others under the row ids it frees.
    #[test]
    fn credential_lines_an_older_version_left_behind_go_on_open() {
        let mut fx = Fixture::new("downgrade");
        // Indexed, but read by every search all the same (`misfolded`).
        fx.record("https://kept.test/", "text/plain", "", "Ა".into());
        fx.record("https://gone.test/", "text/plain", "", b"body".to_vec());
        fx.record("https://last.test/", "text/plain", "", b"body".to_vec());
        fx.tr.ftsq.as_ref().expect("index").wait();
        fx.tr.close().expect("close");
        {
            let c = Connection::open(fx.dir.join("_index/index.sqlite")).expect("open index");
            let gone = "SELECT rowid FROM exchanges WHERE host IN ('gone.test','last.test')";
            let freed: i64 = c
                .query_row(&format!("SELECT MIN(rowid) FROM ({gone})"), [], |r| {
                    r.get(0)
                })
                .expect("row id");
            c.execute_batch(&format!(
                "DELETE FROM ex_fts WHERE rowid IN ({gone});
                 DELETE FROM ex_fts_pending WHERE rowid IN ({gone});
                 DELETE FROM exchanges WHERE rowid IN ({gone});
                 INSERT INTO exchanges(id,ts,host,url,status,resp_len) VALUES('1-1',1,'new.test','https://new.test/',200,0);
                 INSERT INTO exchange_bodies(id,req_head) VALUES('1-1','GET / HTTP/1.1');"
            ))
            .expect("older version");
            let new: i64 = c
                .query_row("SELECT rowid FROM exchanges WHERE id='1-1'", [], |r| {
                    r.get(0)
                })
                .expect("row id");
            assert_eq!(new, freed, "the row id is used again");
        }
        fx.tr = Traffic::open(&fx.dir, TrafficOptions::new("")).expect("reopen");
        let find = |host: &str| {
            let q = PageQuery {
                query: "s3cr3tcookievalue42".to_owned(),
                host_exact: host.to_owned(),
                ..PageQuery::default()
            };
            fx.tr.list(&q, None, 10).expect("list").total
        };
        assert_eq!(find("new.test"), 0, "another exchange's credentials");
        assert_eq!(find("kept.test"), 1, "its own credentials stay");
        let orphans: i64 = fx
            .tr
            .db()
            .query_row(
                "SELECT COUNT(*) FROM ex_fts_cred WHERE rowid NOT IN (SELECT rowid FROM exchanges)",
                [],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(orphans, 0);
    }
}

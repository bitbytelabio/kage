//! Body texts in the full-text index, each once however many exchanges have it.
//!
//! `ex_fts_body` has one entry per distinct body, found by its key in `ex_fts_body_keys`.
//! `ex_fts_body_refs` tells which exchanges have it (by row id, as in `ex_fts`), and
//! `ex_fts_body_pending` holds its text until the index writer (`FtsQueue`) takes it. An entry
//! goes with the last exchange that has it. Each change is made in the transaction that records,
//! indexes or deletes the exchange, so a crash leaves all of it or nothing.
//!
//! Exchanges an older version indexed have their bodies in their own `ex_fts` entry instead and
//! none here.

use std::borrow::Cow;
use std::collections::HashSet;

use rusqlite::{Connection, ToSql, params};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tracing::info;

use super::agent::{head_header, head_headers_joined, range_slice};
use super::sqlite_pool::{DbError, TextBytes, column_text, exec_drain};

pub(super) const BODY_SCHEMA: &str = "
CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts_body USING fts5(
  content, tokenize='trigram', content='', contentless_delete=1
);
CREATE TABLE IF NOT EXISTS ex_fts_body_keys (
  body INTEGER PRIMARY KEY,                 -- rowid in ex_fts_body
  key  BLOB NOT NULL UNIQUE                 -- IndexedBody::key
);
CREATE TABLE IF NOT EXISTS ex_fts_body_refs (
  exchange INTEGER NOT NULL,                -- rowid in exchanges
  body     INTEGER NOT NULL,
  PRIMARY KEY (exchange, body)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_ex_fts_body_refs ON ex_fts_body_refs(body);
CREATE TABLE IF NOT EXISTS ex_fts_body_pending (
  body    INTEGER PRIMARY KEY,
  content TEXT NOT NULL
);";

/// The text of one body and what tells it from others.
#[derive(Debug, Clone)]
pub(crate) struct IndexedBody<'t> {
    /// SHA-256 of the text and of the head fields it was read by. Bodies that differ in one of
    /// those stay apart even when their texts are equal.
    key: [u8; 32],
    text: Cow<'t, str>,
}

impl<'t> IndexedBody<'t> {
    /// `text` of a body recorded under `head`; `None` when there is nothing to index.
    pub(super) fn new(head: &str, text: Cow<'t, str>) -> Option<Self> {
        if text.is_empty() {
            return None;
        }
        let mut hash = Sha256::new();
        for field in [
            head_header(head, "Content-Type"),
            head_headers_joined(head, "Content-Encoding"),
            head_headers_joined(head, "Content-Range"),
        ] {
            // With its length, so that no two lists of fields hash the same bytes.
            hash.update((field.len() as u64).to_le_bytes());
            hash.update(field);
        }
        hash.update([u8::from(range_slice(head))]);
        hash.update(text.as_bytes());
        Some(Self {
            key: hash.finalize().into(),
            text,
        })
    }

    pub(super) fn text(&self) -> &str {
        &self.text
    }

    /// Notes that the exchange with row id `exchange` has this body, and returns the entry. The
    /// text of a body no exchange had so far is left for [`index_body`]; the second number is
    /// how many bytes that are.
    pub(super) fn refer(&self, c: &Connection, exchange: i64) -> Result<(i64, usize), DbError> {
        let new = exec_drain(
            c,
            "INSERT INTO ex_fts_body_keys(key) VALUES(?) ON CONFLICT(key) DO NOTHING",
            [&self.key[..]],
        )? > 0;
        let body = if new {
            let body = c.last_insert_rowid();
            exec_drain(
                c,
                "INSERT INTO ex_fts_body_pending(body,content) VALUES(?,?)",
                params![body, TextBytes(self.text.as_bytes())],
            )?;
            body
        } else {
            c.prepare_cached("SELECT body FROM ex_fts_body_keys WHERE key=?")?
                .query_row([&self.key[..]], |r| r.get(0))?
        };
        // The request and the response can have the same body.
        exec_drain(
            c,
            "INSERT OR IGNORE INTO ex_fts_body_refs(exchange,body) VALUES(?,?)",
            [exchange, body],
        )?;
        Ok((body, if new { self.text.len() } else { 0 }))
    }
}

/// Indexes the entry `body` if its text still waits; the bytes of text indexed.
pub(super) fn index_body(c: &Connection, body: i64) -> Result<usize, DbError> {
    let mut stmt = c.prepare_cached("SELECT content FROM ex_fts_body_pending WHERE body=?")?;
    let mut rows = stmt.query([body])?;
    let Some(r) = rows.next()? else {
        return Ok(0);
    };
    // Not by `INSERT … SELECT`, for the reason told at `fts_queue::insert_pending`.
    let text = column_text(r, 0)?;
    let len = text.len();
    exec_drain(
        c,
        "INSERT INTO ex_fts_body(rowid,content) VALUES(?,?)",
        params![body, TextBytes(text)],
    )?;
    drop(rows);
    exec_drain(c, "DELETE FROM ex_fts_body_pending WHERE body=?", [body])?;
    Ok(len)
}

/// [`index_body`] for each body of the exchange `id`, if `rowid` is still its row id.
pub(super) fn index_bodies_of(c: &Connection, rowid: i64, id: &str) -> Result<usize, DbError> {
    let bodies: Vec<i64> = c
        .prepare_cached(
            "SELECT r.body FROM exchanges e CROSS JOIN ex_fts_body_refs r ON r.exchange=e.rowid WHERE e.rowid=? AND e.id=?",
        )?
        .query_map(params![rowid, id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut len = 0;
    for body in bodies {
        len += index_body(c, body)?;
    }
    Ok(len)
}

/// Takes the exchanges whose row ids the query `exchanges` gives off their bodies, and removes
/// the bodies no exchange has any more.
pub(super) fn release(c: &Connection, exchanges: &str, args: &[&dyn ToSql]) -> Result<(), DbError> {
    let left: HashSet<i64> = c
        .prepare_cached(&format!(
            "DELETE FROM ex_fts_body_refs WHERE exchange IN ({exchanges}) RETURNING body"
        ))?
        .query_map(args, |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    if left.is_empty() {
        return Ok(());
    }
    let left = Value::from_iter(left).to_string();
    let unused: Vec<i64> = c
        .prepare_cached(
            "DELETE FROM ex_fts_body_keys WHERE body IN (SELECT value FROM json_each(?)) AND NOT EXISTS(SELECT 1 FROM ex_fts_body_refs r WHERE r.body=ex_fts_body_keys.body) RETURNING body",
        )?
        .query_map([left], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    if unused.is_empty() {
        return Ok(());
    }
    let unused = Value::from(unused).to_string();
    for table in ["ex_fts_body", "ex_fts_body_pending"] {
        exec_drain(
            c,
            &format!("DELETE FROM {table} WHERE rowid IN (SELECT value FROM json_each(?))"),
            [&unused],
        )?;
    }
    Ok(())
}

/// Takes exchanges that are gone, or whose entry is not of revision `rev`, off their bodies: an
/// older version deletes and replaces exchanges without that, and SQLite gives their row ids to
/// other exchanges.
pub(super) fn release_stale(c: &Connection, rev: i64) -> Result<(), DbError> {
    let stale: Vec<i64> = c
        .prepare(
            "SELECT DISTINCT r.exchange FROM ex_fts_body_refs r LEFT JOIN exchanges e ON e.rowid=r.exchange WHERE e.fts_rev IS NULL OR abs(e.fts_rev)<>?",
        )?
        .query_map([rev], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    if stale.is_empty() {
        return Ok(());
    }
    let count = stale.len();
    let stale = Value::from(stale).to_string();
    let tx = c.unchecked_transaction()?;
    release(&tx, "SELECT value FROM json_each(?)", &[&stale])?;
    tx.commit()?;
    info!(
        count,
        "[traffic] took exchanges an older version removed off the full-text index of bodies"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::thread;

    use kage_query::{Query, TextOpts};

    use super::*;
    use crate::rewrite::mask::MASK;
    use crate::store::fts_queue::{FtsEntry, FtsJob, FtsQueue};
    use crate::store::text_index::{BodyText, IndexText};
    use crate::store::versions::Marks;
    use crate::store::{NewExchange, RecordMeta, StoredBody, WriteLockErr, sha256_hex, unix_now};
    use crate::{NoAnnotations, PageQuery, RawExchange, SearchView, Traffic, TrafficOptions};

    const NEEDLE: &str = "needle deep inside";

    /// What the index of bodies holds.
    #[derive(Debug, PartialEq, Eq)]
    struct Bodies {
        entries: i64,
        indexed: i64,
        pending: i64,
        refs: i64,
    }

    struct Store {
        dir: PathBuf,
        tr: Arc<Traffic>,
    }

    impl Store {
        fn new(name: &str) -> Self {
            Self::at(
                std::env::temp_dir().join(format!("kage-bodies-{name}-{}", uuid::Uuid::new_v4())),
            )
        }

        fn at(dir: PathBuf) -> Self {
            let tr = open(&dir);
            Self { dir, tr }
        }

        /// As a crash leaves the store: nothing recorded from here on is indexed.
        fn stop_indexing(&self) {
            self.tr.ftsq.as_ref().expect("index").close();
        }

        fn reopen(&mut self) {
            self.tr.close().expect("close");
            self.tr = open(&self.dir);
        }

        fn sqlite(&self) -> PathBuf {
            self.dir.join("_index/index.sqlite")
        }

        fn record(&self, url: &str, body: &str) -> String {
            self.record_as(url, 200, &[("Content-Type", "text/html")], body)
        }

        fn record_as(
            &self,
            url: &str,
            status: i32,
            headers: &[(&str, &str)],
            body: &str,
        ) -> String {
            self.tr
                .record_raw(RawExchange {
                    method: "GET".into(),
                    url: url.into(),
                    status,
                    response_headers: headers.iter().map(|&(k, v)| (k.into(), v.into())).collect(),
                    response_body: body.as_bytes().to_vec(),
                    ..RawExchange::default()
                })
                .expect("record")
        }

        fn wait(&self) {
            self.tr.flush();
            self.tr.ftsq.as_ref().expect("index").wait();
        }

        fn number(&self, sql: &str) -> i64 {
            self.tr
                .db()
                .query_row(sql, [], |r| r.get(0))
                .expect("number")
        }

        /// The counts of the tables, which have to agree with each other and with `exchanges`.
        fn bodies(&self) -> Bodies {
            let bodies = Bodies {
                entries: self.number("SELECT COUNT(*) FROM ex_fts_body_keys"),
                indexed: self.number("SELECT COUNT(*) FROM ex_fts_body_docsize"),
                pending: self.number("SELECT COUNT(*) FROM ex_fts_body_pending"),
                refs: self.number("SELECT COUNT(*) FROM ex_fts_body_refs"),
            };
            assert_eq!(bodies.entries, bodies.indexed + bodies.pending);
            for orphans in [
                "SELECT COUNT(*) FROM ex_fts_body_keys WHERE body NOT IN (SELECT body FROM ex_fts_body_refs)",
                "SELECT COUNT(*) FROM ex_fts_body_refs WHERE body NOT IN (SELECT body FROM ex_fts_body_keys)",
                "SELECT COUNT(*) FROM ex_fts_body_refs WHERE exchange NOT IN (SELECT rowid FROM exchanges)",
                "SELECT COUNT(*) FROM ex_fts_body_docsize WHERE id NOT IN (SELECT body FROM ex_fts_body_keys)",
            ] {
                assert_eq!(self.number(orphans), 0, "{orphans}");
            }
            bodies
        }

        /// Entries of `table` that match `text`.
        fn matches(&self, table: &str, text: &str) -> i64 {
            self.number(&format!(
                "SELECT COUNT(*) FROM {table} WHERE {table} MATCH '\"{text}\"'"
            ))
        }

        fn page(&self, q: PageQuery) -> Vec<String> {
            let mut ids = Vec::new();
            for page in 0.. {
                let (rows, total) = self.tr.page(&q, page, 500).expect("page");
                ids.extend(rows.into_iter().map(|m| m.id));
                if ids.len() >= usize::try_from(total).expect("total") {
                    break;
                }
            }
            sorted(ids)
        }

        /// The exchanges the index finds `text` in.
        fn term(&self, text: &str) -> Vec<String> {
            self.page(PageQuery {
                body: text.into(),
                ..PageQuery::default()
            })
        }

        /// The exchanges `q` matches, by the index and by reading every row.
        fn query(&self, q: &str) -> Vec<String> {
            let ids = self.query_by_index(q);
            let q = Query::parse(q, TextOpts::default()).expect("query");
            let mut scanned = Vec::new();
            let mut cursor = None;
            loop {
                let page = self
                    .tr
                    .query_scan(
                        &NoAnnotations,
                        &PageQuery::default(),
                        &q,
                        None,
                        cursor,
                        500,
                        &mut |m, d| self.tr.deep_hit(m, d, true, None),
                    )
                    .expect("scan");
                scanned.extend(page.rows.into_iter().map(|(m, _, _)| m.id));
                cursor = page.next;
                if cursor.is_none() {
                    break;
                }
            }
            assert_eq!(ids, sorted(scanned), "{q:?}");
            ids
        }

        fn query_by_index(&self, q: &str) -> Vec<String> {
            let q = Query::parse(q, TextOpts::default()).expect("query");
            let view = SearchView {
                redact: true,
                mask: None,
            };
            let mut ids = Vec::new();
            let mut cursor = None;
            loop {
                let page = self
                    .tr
                    .query_page(
                        &NoAnnotations,
                        &PageQuery::default(),
                        &q,
                        None,
                        cursor,
                        500,
                        view,
                    )
                    .expect("page");
                ids.extend(page.rows.into_iter().map(|(m, _, _)| m.id));
                cursor = page.next;
                if cursor.is_none() {
                    return sorted(ids);
                }
            }
        }

        /// How many rows a search for the regex `pattern` reads.
        fn candidates(&self, pattern: &str) -> usize {
            let (rows, _) = self
                .tr
                .list_rows(&PageQuery::default(), None, 500)
                .expect("rows");
            let re = regex::Regex::new(pattern).expect("regex");
            let view = SearchView {
                redact: true,
                mask: None,
            };
            let narrowing = self.tr.narrowing(&re, view).expect("a literal");
            self.tr.candidates(&narrowing, &rows).len()
        }

        /// Bytes of the index database with everything in its main file.
        fn size(&self) -> u64 {
            self.wait();
            self.tr
                .db()
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                .expect("checkpoint");
            fs::metadata(self.sqlite()).expect("index").len()
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            let _ = self.tr.close();
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn open(dir: &Path) -> Arc<Traffic> {
        Traffic::open(dir, TrafficOptions::new("")).expect("open")
    }

    fn sorted(mut ids: Vec<String>) -> Vec<String> {
        ids.sort_unstable();
        ids
    }

    /// Text of `len` bytes that does not compress to a few index entries.
    fn text(len: usize) -> String {
        let mut out = String::with_capacity(len + 16);
        let mut x = 1u64;
        while out.len() < len {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            out.push_str(&format!("{:x} ", x >> 20));
        }
        out
    }

    #[test]
    fn a_thousand_exchanges_with_one_large_body_index_it_once() {
        const COUNT: usize = 1000;
        const MIB: u64 = 1 << 20;
        let store = Store::new("thousand");
        let mut body = text(2 << 20);
        body.push_str(NEEDLE);
        let empty = store.size();
        let mut ids = vec![store.record("https://app.test/page/0", &body)];
        let one = store.size();
        ids.extend((1..COUNT).map(|i| store.record(&format!("https://app.test/page/{i}"), &body)));
        let all = store.size();
        println!("index.sqlite: empty {empty}, 1 exchange {one}, {COUNT} exchanges {all} bytes");
        let ids = sorted(ids);

        let shared = Bodies {
            entries: 1,
            indexed: 1,
            pending: 0,
            refs: COUNT as i64,
        };
        assert_eq!(store.bodies(), shared);
        assert_eq!(store.matches("ex_fts_body", NEEDLE), 1);
        assert_eq!(store.matches("ex_fts", NEEDLE), 0);
        assert_eq!(
            store.number("SELECT COUNT(*) FROM ex_fts_docsize"),
            COUNT as i64
        );
        assert!(one - empty > 2 * MIB, "the first body is indexed");
        // Rows, 8 KiB of preview each, heads: less than a hundredth of a body.
        assert!(all - one < 20 * MIB, "{} bytes", all - one);

        assert_eq!(store.term(NEEDLE), ids);
        assert_eq!(store.term("needle nowhere inside"), Vec::<String>::new());
        assert_eq!(store.term("app.test/page/77"), {
            let mut of_77 = vec![ids[77].clone()];
            of_77.extend_from_slice(&ids[770..780]);
            of_77
        });
        assert_eq!(store.query_by_index("body:/needle d[e]+p in.ide/"), ids);
        assert_eq!(
            store.query_by_index("body:/needle nowhere [a-z]+/"),
            Vec::<String>::new()
        );

        let (last, others) = ids.split_last().expect("ids");
        assert_eq!(store.tr.delete_ids(others).expect("delete"), 999);
        assert_eq!(store.bodies(), Bodies { refs: 1, ..shared });
        assert_eq!(store.term(NEEDLE), [last.as_str()]);
        assert_eq!(store.query("body:/needle d[e]+p in.ide/"), [last.as_str()]);

        store
            .tr
            .delete_ids(std::slice::from_ref(last))
            .expect("delete");
        let none = Bodies {
            entries: 0,
            indexed: 0,
            pending: 0,
            refs: 0,
        };
        assert_eq!(store.bodies(), none);
        assert_eq!(store.matches("ex_fts_body", NEEDLE), 0);
        assert!(store.term(NEEDLE).is_empty());
    }

    #[test]
    fn bodies_read_under_other_fields_stay_apart() {
        let store = Store::new("fields");
        let html = ("Content-Type", "text/html");
        let body = format!("plain {NEEDLE} text");
        let variants: [(i32, &[(&str, &str)]); 6] = [
            (200, &[html]),
            (200, &[("Content-Type", "text/plain")]),
            // Stored without the coding its head names, so the bytes and the text are the same.
            (200, &[html, ("Content-Encoding", "gzip")]),
            (206, &[html, ("Content-Range", "bytes 0-28/90")]),
            (206, &[html, ("Content-Range", "bytes 30-58/90")]),
            (200, &[html, ("Content-Range", "bytes 30-58/90")]),
        ];
        let mut ids: Vec<Vec<String>> = Vec::new();
        for (v, (status, headers)) in variants.into_iter().enumerate() {
            let twice = (0..2).map(|i| {
                let url = format!("https://app.test/{v}/{i}");
                store.record_as(&url, status, headers, &body)
            });
            ids.push(twice.collect());
        }
        store.wait();
        assert_eq!(
            store.bodies(),
            Bodies {
                entries: 6,
                indexed: 6,
                pending: 0,
                refs: 12
            }
        );
        // Reading a row does not show a body that its coding fails on; the index does.
        let mut read = ids.clone();
        read.remove(2);
        assert_eq!(store.query("body:/deep in.ide/"), sorted(read.concat()));
        while let Some(gone) = ids.pop() {
            assert_eq!(store.term(NEEDLE).len(), 2 * ids.len() + 2);
            store.tr.delete_ids(&gone).expect("delete");
            assert_eq!(store.term(NEEDLE), sorted(ids.concat()));
            assert_eq!(store.bodies().entries, ids.len() as i64);
        }
    }

    #[test]
    fn bodies_with_the_same_start_stay_apart() {
        let store = Store::new("prefix");
        let start = text(300 << 10);
        let one = store.record("https://app.test/1", &format!("{start} ends with alpha"));
        let two = store.record("https://app.test/2", &format!("{start} ends with gamma"));
        store.wait();
        assert_eq!(store.bodies().entries, 2);
        assert_eq!(store.term("ends with alpha"), [one.as_str()]);
        assert_eq!(store.query("body:/with gam+a/"), [two.as_str()]);
        assert_eq!(store.query("body:\"ends with\""), sorted(vec![one, two]));
    }

    /// The request and the response of an exchange can have one body, too.
    #[test]
    fn a_body_echoed_by_the_server_is_one_entry() {
        let store = Store::new("echo");
        let headers = vec![("Content-Type".to_owned(), "text/plain".to_owned())];
        let id = store
            .tr
            .record_raw(RawExchange {
                method: "POST".into(),
                url: "https://app.test/echo".into(),
                status: 200,
                request_headers: headers.clone(),
                request_body: NEEDLE.into(),
                response_headers: headers,
                response_body: NEEDLE.into(),
                ..RawExchange::default()
            })
            .expect("record");
        assert_eq!(store.term(NEEDLE), [id.as_str()]);
        assert_eq!((store.bodies().entries, store.bodies().refs), (1, 1));
        store.tr.delete_ids(&[id]).expect("delete");
        assert_eq!(store.bodies().entries, 0);
    }

    #[test]
    fn urls_heads_and_credentials_stay_with_their_exchange() {
        let store = Store::new("heads");
        let body = format!("<p>{NEEDLE}</p>");
        let mut all = Vec::new();
        let (mut alpha, mut token, mut head) = (Vec::new(), Vec::new(), Vec::new());
        for i in 0..50 {
            let path = if i % 5 == 0 { "alphapath" } else { "betapath" };
            let mut headers = vec![("Content-Type", "text/html")];
            if i % 7 == 0 {
                headers.push(("Set-Cookie", "sid=s3cr3tcookievalue"));
            }
            if i % 3 == 0 {
                headers.push(("X-Served-By", "edgenode"));
            }
            let id = store.record_as(
                &format!("https://app.test/{path}/{i}"),
                200,
                &headers,
                &body,
            );
            if i % 5 == 0 {
                alpha.push(id.clone());
            }
            if i % 7 == 0 {
                token.push(id.clone());
            }
            if i % 3 == 0 {
                head.push(id.clone());
            }
            all.push(id);
        }
        store.wait();
        assert_eq!(store.bodies().entries, 1);
        assert_eq!(store.term(NEEDLE), all);
        assert_eq!(store.term("alphapath"), alpha);
        assert_eq!(store.term("edgenode"), head);
        assert_eq!(store.term("s3cr3tcookievalue"), token);
        assert_eq!(store.matches("ex_fts_cred", "s3cr3tcookievalue"), 8);
        for table in ["ex_fts", "ex_fts_body"] {
            assert_eq!(store.matches(table, "s3cr3tcookievalue"), 0, "{table}");
        }

        let both = |a: &[String], b: &[String]| -> Vec<String> {
            a.iter().filter(|id| b.contains(id)).cloned().collect()
        };
        let query_and_body = PageQuery {
            query: "alphapath".into(),
            body: NEEDLE.into(),
            ..PageQuery::default()
        };
        assert_eq!(store.page(query_and_body), alpha);
        assert_eq!(store.query("body:/deep in.ide/"), all);
        assert_eq!(store.query("body:needle req:alphapath"), alpha);
        assert_eq!(
            store.query("body:needle req:alphapath header:edgenode"),
            both(&alpha, &head)
        );
        assert_eq!(store.query("-body:needle"), Vec::<String>::new());
        assert_eq!(store.query("body:absent OR header:edgenode"), head);
        assert_eq!(
            store.query("body:needle -header:edgenode").len(),
            all.len() - head.len()
        );
        // Redacted, the credential is found nowhere.
        assert_eq!(
            store.query("header:s3cr3tcookievalue"),
            Vec::<String>::new()
        );

        store.tr.delete_ids(&token).expect("delete");
        assert_eq!(store.matches("ex_fts_cred", "s3cr3tcookievalue"), 0);
        assert_eq!(store.term(NEEDLE).len(), 42);
        assert_eq!(store.bodies().refs, 42);
    }

    #[test]
    fn a_body_waits_once_and_is_indexed_after_a_crash() {
        const COUNT: i64 = 1000;
        let mut store = Store::new("crash");
        store.stop_indexing();
        let mut body = text(2 << 20);
        body.push_str(NEEDLE);
        let mut ids: Vec<String> = (0..COUNT)
            .map(|i| store.record(&format!("https://app.test/{i}"), &body))
            .collect();
        let waiting = Bodies {
            entries: 1,
            indexed: 0,
            pending: 1,
            refs: COUNT,
        };
        assert_eq!(store.bodies(), waiting);
        assert_eq!(store.number("SELECT COUNT(*) FROM ex_fts_pending"), COUNT);
        let heads = store.number(
            "SELECT SUM(octet_length(content)+octet_length(credentials)) FROM ex_fts_pending",
        );
        assert!(heads < COUNT * 500, "{heads} bytes wait beside the body");
        assert_eq!(
            store.number("SELECT SUM(octet_length(content)) FROM ex_fts_body_pending"),
            body.len() as i64
        );
        // The exchange that brought the body goes before it is indexed.
        store.tr.delete_ids(&ids[..1]).expect("delete");
        ids.remove(0);

        for round in 0..3 {
            store.reopen();
            store.wait();
            let indexed = Bodies {
                entries: 1,
                indexed: 1,
                pending: 0,
                refs: COUNT - 1,
            };
            assert_eq!(store.bodies(), indexed, "{round}");
            assert_eq!(store.number("SELECT COUNT(*) FROM ex_fts_pending"), 0);
            assert_eq!(
                store.number("SELECT COUNT(*) FROM ex_fts_docsize"),
                COUNT - 1
            );
            assert_eq!(store.matches("ex_fts_body", NEEDLE), 1);
            assert_eq!(store.term(NEEDLE), sorted(ids.clone()), "{round}");
            // Jobs done before change nothing.
            let rowid = store.number("SELECT MAX(rowid) FROM exchanges");
            let id = ids.last().expect("the newest").clone();
            let queue = store.tr.ftsq.as_ref().expect("index");
            queue.resume();
            for entry in [
                FtsEntry::Body(store.number("SELECT body FROM ex_fts_body_keys")),
                FtsEntry::Exchange { rowid, id },
            ] {
                queue.add(FtsJob { entry, len: 0 });
            }
            store.wait();
            assert_eq!(store.bodies(), indexed, "{round}");
            assert_eq!(
                store.number("SELECT COUNT(*) FROM ex_fts_docsize"),
                COUNT - 1
            );
            assert_eq!(store.term(NEEDLE).len(), ids.len(), "{round}");
        }
    }

    /// The key has every field a body is read by, and no other.
    #[test]
    fn the_key_of_a_body_has_the_fields_it_is_read_by() {
        let key = |status: &str, fields: &[&str]| {
            let head = format!("HTTP {status}\n{}\n", fields.join("\n"));
            IndexedBody::new(&head, Cow::Borrowed(NEEDLE))
                .expect("text")
                .key
        };
        const HTML: &str = "Content-Type: text/html";
        let apart = [
            key("200", &[]),
            key("200", &[HTML]),
            key("200", &["Content-Type: text/html; charset=utf-8"]),
            key("200", &["Content-Type: text/html; charset=iso-8859-1"]),
            key("200", &[HTML, "Content-Encoding: gzip"]),
            key("200", &[HTML, "Content-Encoding: br"]),
            key(
                "200",
                &[HTML, "Content-Encoding: gzip", "Content-Encoding: br"],
            ),
            key(
                "200",
                &[HTML, "Content-Encoding: br", "Content-Encoding: gzip"],
            ),
            key("200", &[HTML, "Content-Range: gzip"]),
            key("200", &[HTML, "Content-Range: bytes */90"]),
            key("200", &[HTML, "Content-Range: bytes 30-58/90"]),
            key("206", &[HTML, "Content-Range: bytes 30-58/90"]),
        ];
        for (i, a) in apart.iter().enumerate() {
            for (j, b) in apart.iter().enumerate().skip(i + 1) {
                assert_ne!(a, b, "{i} and {j}");
            }
        }
        for same in [
            key("404", &[HTML]),
            key("200", &["Date: now", "content-type:text/html", "ETag: 1"]),
        ] {
            assert_eq!(same, apart[1]);
        }
        assert_eq!(
            key("200", &[HTML, "Content-Encoding: gzip, br"]),
            apart[6],
            "a list in one line or in two is the same"
        );
        let other = IndexedBody::new(&format!("HTTP 200\n{HTML}\n"), Cow::Borrowed("needle"));
        assert_ne!(other.expect("text").key, apart[1]);
        assert!(IndexedBody::new("HTTP 200\n", Cow::Borrowed("")).is_none());
    }

    #[test]
    fn a_replaced_exchange_changes_its_own_body_only() {
        let store = Store::new("replace");
        let other = store.record("https://app.test/other", NEEDLE);
        let meta = RecordMeta::default();
        let head = "HTTP 200\nContent-Type: text/html\n";
        let put = |body: &str| {
            let text = Cow::Owned(BodyText::of(head, body.as_bytes()));
            let none = Cow::Owned(BodyText::none());
            let index = IndexText::new("https://app.test/put", "GET /put\n", none, head, text);
            let _lock = store.tr.wmu.lock().unwrap_or_else(WriteLockErr::into_inner);
            let mut tx = store.tr.db().begin().expect("begin");
            let job = store
                .tr
                .insert_exchange(
                    &mut tx,
                    &NewExchange {
                        id: "1-put",
                        ts: 1,
                        host: "app.test",
                        method: "GET",
                        url_template: "/put",
                        url: "https://app.test/put",
                        status: 200,
                        content_type: "text/html",
                        req_len: 0,
                        resp_len: body.len() as i64,
                        req_head: "GET /put\n",
                        req_body: &StoredBody::default(),
                        resp_head: head,
                        resp_body: &StoredBody {
                            inline: Some(body.as_bytes().into()),
                            hash: String::new(),
                        },
                        proto: "",
                        meta: &meta,
                        index: Some(&index),
                        marks: Marks::default(),
                    },
                )
                .expect("insert");
            tx.commit().expect("commit");
            store.tr.index_later(job);
        };
        let both = sorted(vec!["1-put".to_owned(), other.clone()]);
        for (body, with_needle, entries) in [
            (NEEDLE, &both[..], 1),
            (NEEDLE, &both, 1),
            ("something else", std::slice::from_ref(&other), 2),
            (NEEDLE, &both, 1),
        ] {
            put(body);
            assert_eq!(store.term(NEEDLE), with_needle);
            assert_eq!(
                store.bodies(),
                Bodies {
                    entries,
                    indexed: entries,
                    pending: 0,
                    refs: 2
                }
            );
        }
        assert!(store.term("something else").is_empty());
    }

    /// Exchanges an older version edited are indexed again when they are converted, and when
    /// values of sensitive rules are masked.
    #[test]
    fn a_converted_or_masked_exchange_leaves_the_bodies_of_others() {
        const SENT: &str = "the request all of them sent";
        const REWRITTEN: &str = "what a rule made of it";
        let mut store = Store::new("convert");
        let headers = vec![("Content-Type".to_owned(), "text/plain".to_owned())];
        let ids: Vec<String> = (0..3)
            .map(|i| {
                store
                    .tr
                    .record_raw(RawExchange {
                        method: "POST".into(),
                        url: format!("https://app.test/{i}"),
                        status: 200,
                        request_headers: headers.clone(),
                        request_body: SENT.into(),
                        response_headers: headers.clone(),
                        response_body: NEEDLE.into(),
                        ..RawExchange::default()
                    })
                    .expect("record")
            })
            .collect();
        store.wait();
        assert_eq!((store.bodies().entries, store.bodies().refs), (2, 6));
        let body_line = |id: &str, after: Option<&str>| {
            store
                .tr
                .db()
                .exec(
                    "INSERT INTO exchange_rewrites(exchange_id,seq,phase,action,field,outcome,after_hash,after_inline) VALUES(?,0,'request','set_body','body','applied',?,?)",
                    params![id, sha256_hex(REWRITTEN.as_bytes()), after.map(str::as_bytes)],
                )
                .expect("trace");
        };

        body_line(&ids[0], Some(REWRITTEN));
        store
            .tr
            .db()
            .exec("UPDATE exchanges SET edited=NULL WHERE id=?", [&ids[0]])
            .expect("as an older version");
        store.tr.upgrade_hosts("1=1", &[]).expect("convert");
        assert_eq!(store.term(REWRITTEN), ids[..1]);
        assert_eq!(store.term(SENT), ids[1..]);
        assert_eq!(store.term(NEEDLE), ids);
        assert_eq!((store.bodies().entries, store.bodies().refs), (3, 6));

        // A line without its value: the rule was sensitive, and what it wrote is masked.
        body_line(&ids[1], None);
        store
            .tr
            .db()
            .exec("UPDATE exchanges SET edited=1 WHERE id=?", [&ids[1]])
            .expect("edited");
        store
            .tr
            .db()
            .exec("PRAGMA user_version=2", [])
            .expect("a development version");
        store.reopen();
        assert_eq!(store.term(SENT), ids[2..]);
        assert_eq!(store.term(MASK), ids[1..2]);
        assert_eq!(store.term(NEEDLE), ids);
        assert_eq!(store.query("body:/deep in.ide/"), ids);
        assert_eq!((store.bodies().entries, store.bodies().refs), (4, 6));

        store.tr.delete_ids(&ids[2..]).expect("delete");
        assert!(store.term(SENT).is_empty());
        assert_eq!((store.bodies().entries, store.bodies().refs), (3, 4));
    }

    #[test]
    fn deleting_archived_hosts_keeps_the_bodies_others_have() {
        let store = Store::new("archive");
        for i in 0..4 {
            store.record(&format!("https://old.test/{i}"), NEEDLE);
        }
        store.record("https://old.test/own", "a body of the archived host");
        let kept = store.record("https://kept.test/", NEEDLE);
        store.wait();
        for (host, deleted, left) in [("old.test", 5, &[kept][..]), ("kept.test", 1, &[])] {
            let hosts = [host.to_owned()];
            let pack = store.dir.join(format!("pack-{host}"));
            let (_, mark) = store
                .tr
                .export_hosts_to_delete(&hosts, &pack)
                .expect("export");
            let deletion = store
                .tr
                .prepare_archive_host_delete(&hosts, 7, 9, mark)
                .expect("prepare");
            assert_eq!(deletion.finish(&store.tr).expect("finish"), deleted);
            assert_eq!(store.term(NEEDLE), left);
            let entries = left.len() as i64;
            assert_eq!(
                store.bodies(),
                Bodies {
                    entries,
                    indexed: entries,
                    pending: 0,
                    refs: entries
                }
            );
        }
    }

    /// Until its body is indexed an exchange is read, not ruled out; an exchange indexed at once
    /// takes a waiting body along.
    #[test]
    fn a_waiting_body_is_read_and_goes_with_the_first_that_indexes_it() {
        let store = Store::new("waiting");
        store.stop_indexing();
        let id = store.record("https://app.test/1", NEEDLE);
        assert_eq!(store.bodies().pending, 1);
        assert_eq!(store.query("body:/deep in.ide/"), [id.as_str()]);

        let copy = Store::new("waiting-copy");
        let pack = store.dir.join("pack");
        store.tr.export_all(&pack).expect("export");
        copy.stop_indexing();
        let own = copy.record("https://app.test/2", NEEDLE);
        assert_eq!(copy.tr.import_archive(&pack).expect("import"), 1);
        assert_eq!((copy.bodies().indexed, copy.bodies().refs), (1, 2));
        assert_eq!(copy.query("body:/deep in.ide/"), sorted(vec![id, own]));
    }

    /// An older version indexed the exchanges and left their body. The oldest one is deleted
    /// after the queue read what is left and before it gets to write.
    #[test]
    fn a_body_left_waiting_is_indexed_without_the_exchange_it_was_first_in() {
        for all_go in [false, true] {
            let store = Store::new("left-waiting");
            store.stop_indexing();
            let ids: Vec<String> = (0..3)
                .map(|i| store.record(&format!("https://app.test/{i}"), NEEDLE))
                .collect();
            store
                .tr
                .db()
                .conn()
                .expect("connection")
                .exec_batch(
                    "INSERT INTO ex_fts(rowid,content) SELECT rowid,content FROM ex_fts_pending;
                     DELETE FROM ex_fts_pending;",
                )
                .expect("older version");

            let queue = FtsQueue::new(store.tr.db().clone(), Arc::clone(&store.tr.wmu));
            let gone = if all_go { &ids[..] } else { &ids[..1] };
            {
                let lock = store.tr.wmu.lock().unwrap_or_else(WriteLockErr::into_inner);
                queue.resume();
                let mut tx = store.tr.db().begin().expect("begin");
                let list = Value::from(gone).to_string();
                store
                    .tr
                    .delete_where(&mut tx, "id IN (SELECT value FROM json_each(?))", &[&list])
                    .expect("delete");
                tx.commit().expect("commit");
                drop(lock);
            }
            queue.wait();
            queue.close();

            let left = &ids[gone.len()..];
            let entries = i64::from(!all_go);
            assert_eq!(
                store.bodies(),
                Bodies {
                    entries,
                    indexed: entries,
                    pending: 0,
                    refs: left.len() as i64
                }
            );
            assert_eq!(store.term(NEEDLE), left);
            assert_eq!(store.query("body:/deep in.ide/"), left);
            assert_eq!(store.query("body:/deep out.ide/"), Vec::<String>::new());
            // The index knows the rows that are left: it rules them out.
            assert_eq!(store.candidates("deep outside"), 0);
            assert_eq!(store.candidates("deep inside"), left.len());
            store.tr.delete_ids(left).expect("delete");
            assert_eq!(store.bodies().entries, 0);
            assert!(store.term(NEEDLE).is_empty());
        }
    }

    #[test]
    fn a_transaction_that_fails_leaves_nothing() {
        let store = Store::new("rollback");
        let kept = store.record("https://app.test/kept", NEEDLE);
        store.wait();
        let before = store.bodies();
        {
            let tx = store.tr.db().begin().expect("begin");
            release(tx.conn_ref(), "SELECT rowid FROM exchanges", &[]).expect("release");
            for text in [NEEDLE, "another body"] {
                let head = "HTTP 200\nContent-Type: text/html\n";
                let body = IndexedBody::new(head, Cow::Borrowed(text)).expect("text");
                let (body, new) = body.refer(tx.conn_ref(), 77).expect("refer");
                assert_eq!(index_body(tx.conn_ref(), body).expect("index"), new);
            }
        }
        assert_eq!(store.bodies(), before);
        assert_eq!(store.term(NEEDLE), [kept.as_str()]);
        assert_eq!(store.matches("ex_fts_body", "another body"), 0);
    }

    #[test]
    fn bulk_deletions_keep_a_body_while_an_exchange_has_it() {
        let store = Store::new("bulk");
        let fill = || {
            let ids: Vec<String> = (0..1200)
                .map(|i| store.record(&format!("https://h{}.test/{i}", i % 3), NEEDLE))
                .collect();
            store.record("https://other.test/", "its own body");
            store.wait();
            assert_eq!(store.bodies().entries, 2);
            ids
        };
        let left = |entries: i64, ids: &[String]| {
            assert_eq!(store.bodies().entries, entries);
            assert_eq!(store.term(NEEDLE), sorted(ids.to_vec()));
            assert_eq!(
                store.matches("ex_fts_body", NEEDLE),
                i64::from(!ids.is_empty())
            );
        };
        let of_host = |ids: &[String], host: usize| -> Vec<String> {
            ids.iter().skip(host).step_by(3).cloned().collect()
        };

        // By age, in several batches.
        let ids = fill();
        let later = unix_now() + 60;
        let keep = [ids[3].clone(), ids[1100].clone()];
        assert_eq!(
            store.tr.delete_older_than(later, &keep, &[]).expect("age"),
            1199
        );
        left(1, &keep);
        store.tr.delete_older_than(later, &[], &[]).expect("age");
        left(0, &[]);

        // By host: part of the name, exact, and an exact one taken back.
        let ids = fill();
        store.tr.delete_host("h0.").expect("host");
        let mut rest = [of_host(&ids, 1), of_host(&ids, 2)].concat();
        left(2, &rest);
        let mut stage = store
            .tr
            .stage_delete_hosts_exact(&["h1.test".into(), "h2.test".into()])
            .expect("stage");
        stage.rollback().expect("rollback");
        left(2, &rest);
        store
            .tr
            .delete_hosts_exact(&["h1.test".into()])
            .expect("exact");
        rest = of_host(&ids, 2);
        left(2, &rest);
        store
            .tr
            .delete_hosts_exact(&["h2.test".into()])
            .expect("exact");
        left(1, &[]);

        fill();
        store.tr.delete_all().expect("all");
        left(0, &[]);
    }

    #[test]
    fn recording_and_deleting_at_once_keeps_the_index_whole() {
        let store = Store::new("race");
        let kept: Vec<String> = thread::scope(|s| {
            let workers: Vec<_> = (0..4)
                .map(|w| {
                    let store = &store;
                    s.spawn(move || {
                        let mut kept = Vec::new();
                        for i in 0..100 {
                            let body = format!("{NEEDLE} {}", i % 4);
                            let id = store.record(&format!("https://app.test/{w}/{i}"), &body);
                            if i % 10 == 0 {
                                kept.push(id);
                            } else {
                                store.tr.delete_ids(&[id]).expect("delete");
                            }
                        }
                        kept
                    })
                })
                .collect();
            workers
                .into_iter()
                .flat_map(|w| w.join().expect("worker"))
                .collect()
        });
        store.wait();
        // The kept ones have the bodies 0 and 2.
        assert_eq!(
            store.bodies(),
            Bodies {
                entries: 2,
                indexed: 2,
                pending: 0,
                refs: 40
            }
        );
        assert_eq!(store.term(NEEDLE), sorted(kept));
    }

    /// `fts_v1.sqlite` was written by the version before bodies had an index of their own: three
    /// exchanges with one body, one with another, and one more with the first that still waits.
    #[test]
    fn a_store_of_the_previous_version_is_searched_as_it_is() {
        const V1: &[u8] = include_bytes!("../../tests/fixtures/fts_v1.sqlite.zst");
        const OLD: &str = "legacy page needle";
        let dir = std::env::temp_dir().join(format!("kage-bodies-v1-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join("_index")).expect("index dir");
        fs::write(
            dir.join("_index/index.sqlite"),
            zstd::decode_all(V1).expect("zstd"),
        )
        .expect("write store");
        let mut store = Store::at(dir);

        let old = store.term(OLD);
        assert_eq!(old.len(), 4, "with the one that waited");
        assert_eq!(store.bodies().refs, 0, "nothing is indexed again");
        assert_eq!(store.number("SELECT COUNT(*) FROM ex_fts_docsize"), 5);
        assert_eq!(store.matches("ex_fts", OLD), 4);
        assert_eq!(store.term("app.test/apart").len(), 1);
        assert_eq!(store.term("legacycookievalue").len(), 5);
        assert_eq!(store.query("body:/page n[e]+dle/"), old);
        // The index still rules rows out.
        assert_eq!(store.candidates("another legacy"), 1);

        let new: Vec<String> = (0..3)
            .map(|i| {
                store.record_as(
                    &format!("https://app.test/new/{i}"),
                    404,
                    &[("Content-Type", "text/html")],
                    "<html>shared legacy page needle</html>",
                )
            })
            .collect();
        let all = sorted([old.clone(), new.clone()].concat());
        for _ in 0..2 {
            assert_eq!(store.term(OLD), all);
            assert_eq!(store.query("body:/page n[e]+dle/"), all);
            let bodies = store.bodies();
            assert_eq!((bodies.entries, bodies.refs), (1, 3));
            store.reopen();
        }
        store.tr.delete_ids(&old).expect("delete");
        assert_eq!(store.term(OLD), sorted(new.clone()));
        store.tr.delete_ids(&new).expect("delete");
        assert!(store.term(OLD).is_empty());
        assert_eq!(store.bodies().entries, 0);
        assert_eq!(store.term("another legacy").len(), 1);
    }

    /// The version before this index deletes exchanges, records others under their row ids and
    /// indexes the heads that wait, all without the tables here.
    #[test]
    fn what_an_older_version_leaves_is_put_right_on_open() {
        let mut store = Store::new("downgrade");
        let kept = store.record("https://kept.test/", NEEDLE);
        store.record("https://gone.test/", NEEDLE);
        store.record("https://gone.test/", "only the deleted one has this");
        store.wait();
        store.stop_indexing();
        let waiting = store.record("https://kept.test/2", "a body that waits");
        store.tr.close().expect("close");
        {
            let c = Connection::open(store.sqlite()).expect("open index");
            let gone = "SELECT rowid FROM exchanges WHERE host='gone.test'";
            c.execute_batch(&format!(
                "INSERT INTO ex_fts(rowid,content) SELECT rowid,content FROM ex_fts_pending;
                 DELETE FROM ex_fts_pending;
                 CREATE TEMP TABLE freed AS {gone};
                 DELETE FROM ex_fts WHERE rowid IN ({gone});
                 DELETE FROM exchanges WHERE host='gone.test';
                 INSERT INTO exchanges(rowid,id,ts,host,url,status,resp_len,fts_rev,edited) SELECT MIN(rowid),'1-1',1,'new.test','https://new.test/',200,0,1,0 FROM freed;
                 INSERT INTO exchange_bodies(id,req_head) VALUES('1-1','GET / HTTP/1.1');"
            ))
            .expect("older version");
        }
        store.tr = open(&store.dir);
        store.wait();
        assert_eq!(
            store.bodies(),
            Bodies {
                entries: 2,
                indexed: 2,
                pending: 0,
                refs: 2
            }
        );
        assert_eq!(store.term(NEEDLE), [kept.as_str()]);
        assert_eq!(store.query("body:/deep in.ide/"), [kept.as_str()]);
        assert_eq!(store.query("body:\"that waits\""), [waiting.as_str()]);
        assert_eq!(store.matches("ex_fts_body", "only the deleted"), 0);
    }
}

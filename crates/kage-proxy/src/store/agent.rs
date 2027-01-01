//! Agent-facing store additions: the scope view tables, keyset pages with hidden counts,
//! exchange part and body-window reads, and the persisted event log.
//!
//! The scope view never gates traffic: it only decides what list views show. Host verdicts
//! are materialised in `scope_hosts`; exchanges of hosts that port, scheme or path rules
//! touch get a per-exchange verdict in `scope_ex`. Both are filled lazily from a `rowid`
//! watermark ([`Traffic::scope_sync`]), so every insert path (proxy, replay, import) is
//! covered without hooks.

use std::collections::{HashMap, HashSet};
use std::io::{self, Cursor, Read};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use kage_scope::{HostVerdict, ScopeRules};
use rusqlite::{ToSql, params};
use serde::Serialize;

use super::versions::{META_COLS, Version};
use super::views::{ExchangeMeta, PageQuery, ScopeFilter, scan_exchange_meta};
use super::{Traffic, unix_now};
use crate::encoding::decoding_reader;
use crate::error::{Error, Result};
use crate::store::sqlite_pool::{DbError, TxGuard, row_bytes, row_opt_string, row_string};

pub(crate) const AGENT_SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS scope_hosts (
  host    TEXT PRIMARY KEY,
  verdict INTEGER NOT NULL            -- 1 in, 0 out, 2 mixed (see scope_ex)
);
CREATE TABLE IF NOT EXISTS scope_ex (
  id      TEXT PRIMARY KEY,
  verdict INTEGER NOT NULL            -- 1 in, 0 out
);
-- Hosts ever seen, so a first sight is announced once across restarts.
CREATE TABLE IF NOT EXISTS hosts_seen (
  host     TEXT PRIMARY KEY,
  first_ts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  seq     INTEGER PRIMARY KEY AUTOINCREMENT,
  ts      INTEGER NOT NULL,
  kind    TEXT NOT NULL,
  session TEXT NOT NULL DEFAULT '',
  line    TEXT NOT NULL,
  json    TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS scope_audit (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  ts      INTEGER NOT NULL,
  session TEXT NOT NULL DEFAULT '',
  action  TEXT NOT NULL,
  rule    TEXT NOT NULL DEFAULT '',
  epoch   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ex_tag_ts ON exchanges(tag, ts);
-- Findings: passive (kage-scan), active (Rhai checks), authz matrix, or filed by an agent.
CREATE TABLE IF NOT EXISTS issues (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  ts         INTEGER NOT NULL,
  updated    INTEGER NOT NULL,
  source     TEXT NOT NULL,              -- passive, active, authz, agent, import
  rule       TEXT NOT NULL DEFAULT '',
  severity   TEXT NOT NULL,              -- info, low, medium, high, critical
  confidence TEXT NOT NULL DEFAULT 'tentative',
  title      TEXT NOT NULL,
  host       TEXT NOT NULL DEFAULT '',
  url        TEXT NOT NULL DEFAULT '',
  exchange   TEXT NOT NULL DEFAULT '',
  evidence   TEXT NOT NULL DEFAULT '',
  detail     TEXT NOT NULL DEFAULT '',
  state      TEXT NOT NULL DEFAULT 'new', -- new, confirmed, false_positive, fixed, reported
  note       TEXT NOT NULL DEFAULT '',
  session    TEXT NOT NULL DEFAULT '',
  dedup      TEXT NOT NULL UNIQUE,
  cwe        TEXT NOT NULL DEFAULT '',     -- comma-separated CWE ids
  remediation TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_issues_host ON issues(host, severity);
";

/// SQL predicate: the exchange row is in the scope view.
pub(crate) const IN_SCOPE_SQL: &str = "(host IN (SELECT host FROM scope_hosts WHERE verdict=1) OR id IN (SELECT id FROM scope_ex WHERE verdict=1))";

/// Exchange rows the scope catch-up processes per step.
const SYNC_BATCH: i64 = 5000;
/// Hosts named in a page's `hidden_hosts`.
const HIDDEN_HOSTS: i64 = 5;
/// Most decoded bytes one read returns, and the furthest offset a read starts at.
pub const MAX_DECODED_TOTAL: u64 = 512 << 20;

/// `(offset, len)` clamped to [`MAX_DECODED_TOTAL`]; `len == 0` means to the cap.
#[must_use]
pub fn clamp_range(offset: u64, len: u64) -> (u64, u64) {
    let offset = offset.min(MAX_DECODED_TOTAL);
    let room = MAX_DECODED_TOTAL - offset;
    (offset, if len == 0 { room } else { len.min(room) })
}
/// Decoded bytes past a read drained to measure the body; past this the total is a lower bound.
const MAX_DECODED_MEASURE: u64 = 16 << 20;

/// A scope edit: `(ts, session, action, rule, epoch)`.
pub type ScopeAuditRow = (i64, String, String, String, i64);

/// The installed scope view.
pub(crate) struct ScopeState {
    pub rules: ScopeRules,
    pub epoch: i64,
    synced_rowid: AtomicI64,
    /// Whether first sights are announced (false during the initial rebuild).
    announce: std::sync::atomic::AtomicBool,
    verdicts: Mutex<HashMap<String, HostVerdict>>,
    sync_lock: Mutex<()>,
}

/// A host recorded for the first time (see [`Traffic::scope_sync`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NewHost {
    pub host: String,
    pub in_scope: bool,
}

/// One page of [`Traffic::list`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct ListPage {
    pub rows: Vec<ExchangeMeta>,
    /// Rows matching the query (including the scope filter).
    pub total: i64,
    /// Rows the scope filter hid (matching every other filter).
    pub hidden: i64,
    /// The hosts with the most hidden rows (at most 5).
    pub hidden_hosts: Vec<String>,
    /// Cursor of the next page; `None` on the last page.
    pub next: Option<String>,
    /// `unset` (no include rules: nothing hidden), `in`, `out` or `all`.
    pub scope: &'static str,
}

/// Which side of an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BodySide {
    Req,
    Resp,
}

impl BodySide {
    /// `req` or `resp`, as [`BodySide::parse`] reads it.
    pub fn key(self) -> &'static str {
        match self {
            Self::Req => "req",
            Self::Resp => "resp",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "req" | "request" => Some(Self::Req),
            "resp" | "response" => Some(Self::Resp),
            _ => None,
        }
    }
}

/// Heads and body locations of one exchange.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ExchangeParts {
    pub meta: ExchangeMeta,
    pub req_head: String,
    pub resp_head: String,
    pub req_len: i64,
    pub resp_len: i64,
    /// SHA-256 of the spilled request body; `None` when stored inline.
    pub req_blob: Option<String>,
    pub resp_blob: Option<String>,
}

/// A window of one body.
#[derive(Debug, Clone, Default, Serialize)]
pub struct BodyRead {
    #[serde(skip)]
    pub data: Vec<u8>,
    pub offset: u64,
    /// Size of the whole body (decoded size when `decoded`; a lower bound unless
    /// `total_exact`).
    pub total: u64,
    /// `total` is the exact size: always for stored bodies, and for decoded ones that ended
    /// within the measuring cap.
    pub total_exact: bool,
    /// The `Content-Encoding` was undone.
    pub decoded: bool,
    pub content_type: String,
    pub content_encoding: String,
    pub binary: bool,
}

impl BodyRead {
    /// `data` as text in its charset ([`kage_charset::decode`] for a read from byte 0,
    /// [`kage_charset::decode_part`] for a window further in).
    pub fn text(&self) -> std::borrow::Cow<'_, str> {
        if self.offset == 0 {
            kage_charset::decode(&self.content_type, &self.data)
        } else {
            kage_charset::decode_part(&self.content_type, &self.data)
        }
    }
}

/// Where a spilled body lives on disk (the same-host `BlobRef` fast path).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlobLocation {
    pub path: PathBuf,
    /// `zstd` or `none`.
    pub compression: &'static str,
    pub hash: String,
    pub content_encoding: String,
    pub plaintext_size: u64,
}

/// A persisted event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoredEvent {
    pub seq: i64,
    pub ts: i64,
    pub kind: String,
    pub session: String,
    pub line: String,
    pub json: String,
}

/// Header value from an HTTP head (`Name: value` lines after the start line).
pub(crate) fn head_header(head: &str, name: &str) -> String {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .find(|(n, _)| n.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_owned())
        .unwrap_or_default()
}

/// Every value of `name` in an HTTP head joined by `", "` (e.g. duplicate `Content-Encoding` lines).
pub(crate) fn head_headers_joined(head: &str, name: &str) -> String {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter(|(n, _)| n.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The status of a stored response head (`HTTP 206` or `HTTP/1.1 206 …`); 0 for a request
/// head or one that does not parse.
pub(crate) fn head_status(head: &str) -> u16 {
    let mut start = head.lines().next().unwrap_or_default().split_whitespace();
    match (start.next(), start.next()) {
        (Some(proto), Some(code)) if proto.starts_with("HTTP") => code.parse().unwrap_or(0),
        _ => 0,
    }
}

/// Whether a stored head is a 206 whose `Content-Range` lines mark a slice of the encoded
/// representation that does not start at byte 0 ([`kage_http::coding::mid_range`]): its coding
/// cannot be undone.
pub(crate) fn range_slice(head: &str) -> bool {
    let values = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter(|(n, _)| n.trim().eq_ignore_ascii_case("Content-Range"))
        .map(|(_, v)| v.trim().as_bytes());
    kage_http::coding::mid_range(head_status(head), values)
}

/// `src`, the body stored under `head`, with its `Content-Encoding` undone, and whether it was:
/// a body without one, in a coding that is not supported or cut out of a longer one reads as
/// stored.
pub(crate) fn coded_reader<'b>(
    head: &str,
    src: Box<dyn Read + Send + 'b>,
) -> (Box<dyn Read + Send + 'b>, bool) {
    let coding = head_headers_joined(head, "Content-Encoding");
    if coding.is_empty() || coding.eq_ignore_ascii_case("identity") || range_slice(head) {
        return (src, false);
    }
    match decoding_reader(&coding, src) {
        Ok(r) => (r, true),
        Err(src) => (src, false),
    }
}

pub(crate) fn parse_cursor(c: &str) -> Result<(i64, String)> {
    let bad = || Error::InvalidCursor {
        cursor: c.to_owned(),
    };
    let (ts, id) = c.split_once(':').ok_or_else(bad)?;
    Ok((ts.parse().map_err(|_| bad())?, id.to_owned()))
}

impl Traffic {
    /// Installs (or clears) the scope view and rebuilds its tables. Returns the new epoch.
    pub fn set_scope(&self, rules: Option<ScopeRules>) -> Result<i64> {
        // Epoch, table reset and the new state change together: a sync of the old state that
        // is mid-batch cannot write its verdicts after the reset (it re-checks under `wmu`).
        let (epoch, st) = {
            let _w = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = self
                .scope
                .load()
                .as_ref()
                .map_or(0, |s| s.epoch)
                .saturating_add(1);
            self.db
                .conn()?
                .exec_batch("DELETE FROM scope_hosts; DELETE FROM scope_ex;")?;
            let st = rules.map(|rules| {
                std::sync::Arc::new(ScopeState {
                    rules,
                    epoch,
                    synced_rowid: AtomicI64::new(0),
                    announce: std::sync::atomic::AtomicBool::new(false),
                    verdicts: Mutex::new(HashMap::new()),
                    sync_lock: Mutex::new(()),
                })
            });
            self.scope.store(st.clone());
            (epoch, st)
        };
        if let Some(st) = st {
            self.scope_sync()?;
            st.announce.store(true, Ordering::Relaxed);
        }
        Ok(epoch)
    }

    /// Rewinds the scope watermark after a committed exchange deletion (the caller holds
    /// `wmu`): SQLite hands out rowids above the new `MAX(rowid)` again, and exchanges recorded
    /// under them must still be indexed.
    pub(crate) fn scope_rows_deleted(&self) {
        let Some(st) = self.scope.load_full() else {
            return;
        };
        // 0 (a full rescan) is always correct if the read fails.
        let max: i64 = self
            .db
            .query_row("SELECT COALESCE(MAX(rowid),0) FROM exchanges", [], |r| {
                r.get(0)
            })
            .unwrap_or(0);
        st.synced_rowid.fetch_min(max, Ordering::Relaxed);
    }

    /// Judges exchange `id` again, whose target became `url`, unless [`Traffic::scope_sync`]
    /// has yet to come to it. The caller holds `wmu`; `tx` is its transaction.
    pub(crate) fn scope_row_changed(
        &self,
        tx: &TxGuard,
        (rowid, id): (i64, &str),
        host: &str,
        url: &str,
    ) -> Result<(), DbError> {
        tx.exec("DELETE FROM scope_ex WHERE id=?", params![id])?;
        let Some(st) = self.scope.load_full() else {
            return Ok(());
        };
        if rowid > st.synced_rowid.load(Ordering::Relaxed) {
            return Ok(());
        }
        let verdicts = st.verdicts.lock().unwrap_or_else(|e| e.into_inner());
        let verdict = match verdicts.get(host) {
            Some(v) => *v,
            None => {
                let v = st.rules.host_verdict(host);
                tx.exec(
                    "INSERT OR REPLACE INTO scope_hosts(host,verdict) VALUES(?,?)",
                    params![host, v.code()],
                )?;
                tx.exec(
                    "INSERT OR IGNORE INTO hosts_seen(host,first_ts) VALUES(?,?)",
                    params![host, unix_now()],
                )?;
                v
            }
        };
        if verdict == HostVerdict::Mixed {
            tx.exec(
                "INSERT INTO scope_ex(id,verdict) VALUES(?,?)",
                params![id, i64::from(st.rules.url_in(url))],
            )?;
        }
        Ok(())
    }

    /// The installed scope rules and epoch.
    pub fn scope(&self) -> Option<(ScopeRules, i64)> {
        self.scope
            .load()
            .as_ref()
            .map(|s| (s.rules.clone(), s.epoch))
    }

    /// The scope view filters (rules with at least one include).
    pub(crate) fn scope_active(&self) -> bool {
        self.scope
            .load()
            .as_ref()
            .is_some_and(|s| s.rules.has_includes())
    }

    /// Brings `scope_hosts`/`scope_ex` up to date with every exchange recorded since the last
    /// call and returns the hosts seen for the first time (empty during a rebuild).
    pub fn scope_sync(&self) -> Result<Vec<NewHost>> {
        let Some(st) = self.scope.load_full() else {
            return Ok(Vec::new());
        };
        let _one = st.sync_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut new_hosts = Vec::new();
        loop {
            let from = st.synced_rowid.load(Ordering::Relaxed);
            let more: bool = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM exchanges WHERE rowid>?)",
                [from],
                |r| r.get(0),
            )?;
            if !more {
                break;
            }
            // Read and judged under one hold of the lock: no row changes or goes in between.
            let _w = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
            // `set_scope` replaced this state: its verdicts must not land in the new tables.
            if !self
                .scope
                .load()
                .as_ref()
                .is_some_and(|cur| std::sync::Arc::ptr_eq(cur, &st))
            {
                return Ok(new_hosts);
            }
            let from = st.synced_rowid.load(Ordering::Relaxed);
            let rows: Vec<(i64, String, String, String)> = self.db.with_conn(|c| {
                let mut stmt = c.prepare(
                    "SELECT rowid,id,host,url FROM exchanges WHERE rowid>? ORDER BY rowid LIMIT ?",
                )?;
                let mut rs = stmt.query(params![from, SYNC_BATCH])?;
                let mut out = Vec::new();
                while let Some(r) = rs.next()? {
                    out.push((
                        r.get(0)?,
                        row_string(r, 1)?,
                        row_string(r, 2)?,
                        row_string(r, 3)?,
                    ));
                }
                Ok(out)
            })?;
            let Some(last) = rows.last().map(|r| r.0) else {
                break;
            };
            let mut tx = self.db.begin()?;
            let now = unix_now();
            let announce = st.announce.load(Ordering::Relaxed);
            let mut verdicts = st.verdicts.lock().unwrap_or_else(|e| e.into_inner());
            let mut batch_verdicts: HashMap<String, HostVerdict> = HashMap::new();
            let mut batch_new_hosts: Vec<NewHost> = Vec::new();
            let mut promoted_prev: Vec<String> = Vec::new();
            for (_, id, host, url) in &rows {
                let v = match verdicts.get(host).or_else(|| batch_verdicts.get(host)) {
                    Some(v) => *v,
                    None => {
                        let v = st.rules.host_verdict(host);
                        tx.exec(
                            "INSERT OR REPLACE INTO scope_hosts(host,verdict) VALUES(?,?)",
                            params![host, v.code()],
                        )?;
                        let fresh = tx.exec(
                            "INSERT OR IGNORE INTO hosts_seen(host,first_ts) VALUES(?,?)",
                            params![host, now],
                        )? > 0;
                        if fresh && announce {
                            batch_new_hosts.push(NewHost {
                                host: host.clone(),
                                in_scope: v == HostVerdict::In,
                            });
                        }
                        batch_verdicts.insert(host.clone(), v);
                        v
                    }
                };
                if v == HostVerdict::Mixed {
                    let inside = st.rules.url_in(url);
                    if inside && announce {
                        if let Some(nh) = batch_new_hosts.iter_mut().find(|n| &n.host == host) {
                            nh.in_scope = true;
                        } else if new_hosts.iter().any(|n| &n.host == host && !n.in_scope) {
                            promoted_prev.push(host.clone());
                        }
                    }
                    tx.exec(
                        "INSERT OR REPLACE INTO scope_ex(id,verdict) VALUES(?,?)",
                        params![id, i64::from(inside)],
                    )?;
                }
            }
            tx.commit()?;
            verdicts.extend(batch_verdicts);
            drop(verdicts);
            for host in promoted_prev {
                if let Some(nh) = new_hosts.iter_mut().find(|n| n.host == host) {
                    nh.in_scope = true;
                }
            }
            new_hosts.extend(batch_new_hosts);
            st.synced_rowid.store(last, Ordering::Relaxed);
            if (rows.len() as i64) < SYNC_BATCH {
                break;
            }
        }
        Ok(new_hosts)
    }

    /// One keyset page of exchange metadata, newest first, plus totals and the scope view's
    /// hidden count. `cursor` is a previous page's `next`; new traffic never shifts later pages.
    pub fn list(&self, q: &PageQuery, cursor: Option<&str>, limit: usize) -> Result<ListPage> {
        self.flush();
        self.scope_sync()?;
        let limit = limit.clamp(1, 500);
        let active = self.scope_active();
        let (where_clause, args) = self.page_where(q)?;
        let refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        let mut page = ListPage {
            scope: if active { q.scope.as_str() } else { "unset" },
            ..ListPage::default()
        };
        if active && q.scope == ScopeFilter::In {
            let all = PageQuery {
                scope: ScopeFilter::All,
                ..q.clone()
            };
            let (all_where, all_args) = self.page_where(&all)?;
            if all_where.is_empty() {
                (page.total, page.hidden, page.hidden_hosts) = self.scoped_totals()?;
            } else {
                page.total = self.db.query_row(
                    &format!("SELECT COUNT(*) FROM exchanges{where_clause}"),
                    refs.as_slice(),
                    |r| r.get(0),
                )?;
                let hidden_where = format!("{all_where} AND NOT {IN_SCOPE_SQL}");
                let arefs: Vec<&dyn ToSql> = all_args.iter().map(Box::as_ref).collect();
                (page.hidden, page.hidden_hosts) =
                    self.hidden_totals(&hidden_where, arefs.as_slice())?;
            }
        } else if active && q.scope == ScopeFilter::Out {
            let all = PageQuery {
                scope: ScopeFilter::All,
                ..q.clone()
            };
            let (all_where, _) = self.page_where(&all)?;
            if all_where.is_empty() {
                let (_, hidden, _) = self.scoped_totals()?;
                page.total = hidden;
            } else {
                page.total = self.db.query_row(
                    &format!("SELECT COUNT(*) FROM exchanges{where_clause}"),
                    refs.as_slice(),
                    |r| r.get(0),
                )?;
            }
        } else {
            page.total = self.db.query_row(
                &format!("SELECT COUNT(*) FROM exchanges{where_clause}"),
                refs.as_slice(),
                |r| r.get(0),
            )?;
        }

        (page.rows, page.next) = self.page_rows(&where_clause, refs.as_slice(), cursor, limit)?;
        Ok(page)
    }

    /// Computes `(in_scope_total, hidden_total, top_hidden_hosts)` from host counts and scope
    /// tables when no filter other than scope applies.
    fn scoped_totals(&self) -> Result<(i64, i64, Vec<String>)> {
        self.scoped_totals_with(|| {}).map_err(Into::into)
    }

    fn scoped_totals_with(
        &self,
        mut between_reads: impl FnMut(),
    ) -> std::result::Result<(i64, i64, Vec<String>), DbError> {
        // One read transaction pins the WAL snapshot across all three SELECTs.
        let tx = self.db.begin_read()?;
        let c = tx.conn_ref();
        let mut in_hosts = HashSet::new();
        {
            let mut stmt = c.prepare("SELECT host FROM scope_hosts WHERE verdict=1")?;
            let mut rs = stmt.query([])?;
            while let Some(r) = rs.next()? {
                in_hosts.insert(row_string(r, 0)?);
            }
        }
        between_reads();
        let mut mixed_in: HashMap<String, i64> = HashMap::new();
        {
            let mut stmt = c.prepare(
                "SELECT e.host, COUNT(*) FROM scope_ex s CROSS JOIN exchanges e ON e.id=s.id WHERE s.verdict=1 GROUP BY e.host",
            )?;
            let mut rs = stmt.query([])?;
            while let Some(r) = rs.next()? {
                mixed_in.insert(row_string(r, 0)?, r.get(1)?);
            }
        }
        between_reads();
        let mut stmt = c.prepare("SELECT host, COUNT(*) FROM exchanges GROUP BY host")?;
        let mut rs = stmt.query([])?;
        let mut in_total = 0i64;
        let mut hidden_total = 0i64;
        let mut hidden_hosts: Vec<(String, i64)> = Vec::new();
        while let Some(r) = rs.next()? {
            let host = row_string(r, 0)?;
            let n: i64 = r.get(1)?;
            let inside = if in_hosts.contains(&host) {
                n
            } else {
                mixed_in.get(&host).copied().unwrap_or(0)
            };
            let outside = n - inside;
            in_total += inside;
            if outside > 0 {
                hidden_total += outside;
                hidden_hosts.push((host, outside));
            }
        }
        hidden_hosts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        hidden_hosts.truncate(HIDDEN_HOSTS as usize);
        Ok((
            in_total,
            hidden_total,
            hidden_hosts.into_iter().map(|(h, _)| h).collect(),
        ))
    }

    /// Computes `(hidden_total, top_hidden_hosts)` from a single `GROUP BY host` scan.
    fn hidden_totals(&self, hidden_where: &str, args: &[&dyn ToSql]) -> Result<(i64, Vec<String>)> {
        self.db
            .with_conn(|c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT host, COUNT(*) AS n FROM exchanges{hidden_where} GROUP BY host ORDER BY n DESC, host"
                ))?;
                let mut rs = stmt.query(args)?;
                let mut total = 0i64;
                let mut top = Vec::with_capacity(HIDDEN_HOSTS as usize);
                while let Some(r) = rs.next()? {
                    let n: i64 = r.get(1)?;
                    total += n;
                    if top.len() < HIDDEN_HOSTS as usize {
                        top.push(row_string(r, 0)?);
                    }
                }
                Ok((total, top))
            })
            .map_err(Into::into)
    }

    /// One keyset page of rows without totals: [`Self::list`] minus its COUNT queries.
    pub fn list_rows(
        &self,
        q: &PageQuery,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<ExchangeMeta>, Option<String>)> {
        self.flush();
        self.scope_sync()?;
        let (w, args) = self.page_where(q)?;
        let refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        self.page_rows(&w, refs.as_slice(), cursor, limit.clamp(1, 500))
    }

    /// The rows of one keyset page under `where_clause` and the next page's cursor.
    pub(crate) fn page_rows(
        &self,
        where_clause: &str,
        args: &[&dyn ToSql],
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<ExchangeMeta>, Option<String>)> {
        let mut sql = format!("SELECT {META_COLS} FROM exchanges{where_clause}");
        let mut qargs: Vec<&dyn ToSql> = Vec::with_capacity(args.len() + 5);
        qargs.extend_from_slice(args);
        let cursor_parts = cursor
            .filter(|c| !c.is_empty())
            .map(parse_cursor)
            .transpose()?;
        let limit_arg = limit as i64 + 1;
        if let Some((ts, id)) = &cursor_parts {
            sql.push_str(if where_clause.is_empty() {
                " WHERE "
            } else {
                " AND "
            });
            // The bound alone gives SQLite an index range: from the alternatives, whose
            // parameters it cannot know to be equal, it would read the history from its start.
            sql.push_str("ts<=? AND (ts<? OR (ts=? AND id<?))");
            qargs.push(ts);
            qargs.push(ts);
            qargs.push(ts);
            qargs.push(id);
        }
        sql.push_str(" ORDER BY ts DESC, id DESC LIMIT ?");
        qargs.push(&limit_arg);
        let mut rows = self.db.with_conn(|c| {
            let mut stmt = c.prepare(&sql)?;
            let mut rs = stmt.query(qargs.as_slice())?;
            let mut out = Vec::new();
            while let Some(r) = rs.next()? {
                out.push(scan_exchange_meta(r)?);
            }
            Ok(out)
        })?;
        let mut next = None;
        if rows.len() > limit {
            rows.truncate(limit);
            next = rows.last().map(|m| format!("{}:{}", m.ts, m.id));
        }
        Ok((rows, next))
    }

    /// Whether exchange `id` is in the scope view (`None` while the scope is unset).
    pub fn exchange_in_scope(&self, id: &str) -> Result<Option<bool>> {
        if !self.scope_active() {
            return Ok(None);
        }
        // Queued writes first: the exchange (and its host) may not be in the table yet.
        self.flush();
        self.scope_sync()?;
        let n: i64 = self.db.query_row(
            &format!("SELECT COUNT(*) FROM exchanges WHERE id=? AND {IN_SCOPE_SQL}"),
            params![id],
            |r| r.get(0),
        )?;
        Ok(Some(n > 0))
    }

    /// Heads and body locations of exchange `id`: the request the server got and the response
    /// it gave ([`Traffic::exchange_parts_at`] reads the other versions).
    pub fn exchange_parts(&self, id: &str) -> Result<ExchangeParts> {
        let meta = self.meta(id)?;
        let res = self.db.query_row(
            "SELECT b.req_head,b.req_blob,b.resp_head,b.resp_blob,e.req_len,e.resp_len FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE b.id=?",
            params![id],
            |r| {
                Ok((
                    row_string(r, 0)?,
                    row_opt_string(r, 1)?,
                    row_string(r, 2)?,
                    row_opt_string(r, 3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            },
        );
        match res {
            Ok((req_head, req_blob, resp_head, resp_blob, req_len, resp_len)) => {
                Ok(ExchangeParts {
                    meta,
                    req_head,
                    resp_head,
                    req_len,
                    resp_len,
                    req_blob: req_blob.filter(|h| !h.is_empty()),
                    resp_blob: resp_blob.filter(|h| !h.is_empty()),
                })
            }
            Err(DbError::NoRows) => Err(Error::NoBodyRecord { id: id.to_owned() }),
            Err(e) => Err(e.into()),
        }
    }

    fn body_source(
        &self,
        id: &str,
        side: BodySide,
        version: Version,
    ) -> Result<(String, Box<dyn Read + Send>, u64)> {
        if let Some(o) = self.version_apart(id, side, version)? {
            if o.same_body {
                let (_, r, n) = self.body_source(id, side, Version::Wire)?;
                return Ok((o.head, r, n));
            }
            return self.open_body(o.head, o.body, o.blob);
        }
        let (hcol, bcol, blcol) = match side {
            BodySide::Req => ("req_head", "req_body", "req_blob"),
            BodySide::Resp => ("resp_head", "resp_body", "resp_blob"),
        };
        let (head, inline, blob) = self
            .db
            .query_row(
                &format!("SELECT {hcol},{bcol},{blcol} FROM exchange_bodies WHERE id=?"),
                params![id],
                |r| Ok((row_string(r, 0)?, row_bytes(r, 1)?, row_opt_string(r, 2)?)),
            )
            .map_err(|e| match e {
                DbError::NoRows => Error::NoBodyRecord { id: id.to_owned() },
                e => e.into(),
            })?;
        self.open_body(head, inline, blob.filter(|h| !h.is_empty()))
    }

    fn open_body(
        &self,
        head: String,
        inline: Vec<u8>,
        blob: Option<String>,
    ) -> Result<(String, Box<dyn Read + Send>, u64)> {
        match blob {
            Some(hash) => {
                let (r, size) = self.open_blob(&hash)?;
                Ok((head, r, u64::try_from(size).unwrap_or(0)))
            }
            None => {
                let n = inline.len() as u64;
                Ok((head, Box::new(Cursor::new(inline)), n))
            }
        }
    }

    /// A streaming reader over one whole body, content-decoded when `decode` is set and the
    /// coding is supported. The returned [`BodyRead`] has no data; its `total` is the stored
    /// plaintext size (the decoded size is unknown until read).
    pub fn body_reader(
        &self,
        id: &str,
        side: BodySide,
        decode: bool,
    ) -> Result<(Box<dyn Read + Send>, BodyRead)> {
        self.body_reader_at(id, side, Version::Wire, decode)
    }

    /// [`Traffic::body_reader`] of the body in `version`.
    pub fn body_reader_at(
        &self,
        id: &str,
        side: BodySide,
        version: Version,
        decode: bool,
    ) -> Result<(Box<dyn Read + Send>, BodyRead)> {
        self.flush();
        let (head, src, stored) = self.body_source(id, side, version)?;
        let content_type = head_header(&head, "Content-Type");
        let content_encoding = head_headers_joined(&head, "Content-Encoding");
        let (reader, decoded) = if decode {
            coded_reader(&head, src)
        } else {
            (src, false)
        };
        Ok((
            reader,
            BodyRead {
                data: Vec::new(),
                offset: 0,
                total: stored,
                total_exact: true,
                decoded,
                content_type,
                content_encoding,
                binary: false,
            },
        ))
    }

    /// Reads `len` bytes (`0` = to the end) of one body from plaintext offset `offset`,
    /// undoing a single supported `Content-Encoding` when `decode` is set.
    pub fn read_body(
        &self,
        id: &str,
        side: BodySide,
        decode: bool,
        offset: u64,
        len: u64,
    ) -> Result<BodyRead> {
        self.read_body_at(id, side, Version::Wire, decode, offset, len)
    }

    /// [`Traffic::read_body`] of the body in `version`.
    pub fn read_body_at(
        &self,
        id: &str,
        side: BodySide,
        version: Version,
        decode: bool,
        offset: u64,
        len: u64,
    ) -> Result<BodyRead> {
        let (offset, want) = clamp_range(offset, len);
        let (mut reader, meta) = self.body_reader_at(id, side, version, decode)?;
        let BodyRead {
            decoded,
            total: stored,
            content_type,
            content_encoding,
            ..
        } = meta;
        if want == 0 {
            return Ok(BodyRead {
                data: Vec::new(),
                offset,
                total: if decoded { 0 } else { stored },
                total_exact: !decoded,
                decoded,
                content_type,
                content_encoding,
                binary: false,
            });
        }
        let mut skip_sink = CountingSink(0);
        let skip_err = match io::copy(&mut reader.by_ref().take(offset), &mut skip_sink) {
            Ok(_) => false,
            Err(_) if decoded => true,
            Err(e) => return Err(e.into()),
        };
        let skipped = skip_sink.0;

        let mut data = Vec::new();
        let read_err = if skip_err || skipped < offset {
            false
        } else {
            match reader.by_ref().take(want).read_to_end(&mut data) {
                Ok(_) => false,
                Err(_) if decoded => true,
                Err(e) => return Err(e.into()),
            }
        };

        let (total, total_exact) = if !decoded {
            (stored, true)
        } else if skip_err || read_err {
            (skipped + data.len() as u64, false)
        } else if skipped < offset || (data.len() as u64) < want {
            // The skip or read reached clean EOF.
            (skipped + data.len() as u64, true)
        } else {
            // Measure the rest, bounded: a decompression bomb costs at most the cap.
            let mut rest_sink = CountingSink(0);
            let rest_err = io::copy(&mut reader.take(MAX_DECODED_MEASURE), &mut rest_sink).is_err();
            let rest = rest_sink.0;
            (
                skipped + data.len() as u64 + rest,
                !rest_err && rest < MAX_DECODED_MEASURE,
            )
        };
        let binary = kage_mime::is_binary(&content_type, &data);
        Ok(BodyRead {
            data,
            offset,
            total,
            total_exact,
            decoded,
            content_type,
            content_encoding,
            binary,
        })
    }

    /// Where the spilled body of `id`'s `side` lives, `None` when it is stored inline.
    pub fn blob_location(&self, id: &str, side: BodySide) -> Result<Option<BlobLocation>> {
        let parts = self.exchange_parts(id)?;
        let (hash, head) = match side {
            BodySide::Req => (parts.req_blob, parts.req_head),
            BodySide::Resp => (parts.resp_blob, parts.resp_head),
        };
        let Some(hash) = hash else { return Ok(None) };
        let hash = hash.trim().to_lowercase();
        if !super::is_valid_blob_hash(&hash) {
            return Err(Error::InvalidBlobHash);
        }
        let bucket = self.dir.join("_blobs").join("sha256").join(&hash[..2]);
        let zst = bucket.join(format!("{hash}.zst"));
        let (path, compression) = if zst.is_file() {
            (zst, "zstd")
        } else {
            let bin = bucket.join(format!("{hash}.bin"));
            if bin.is_file() {
                (bin, "none")
            } else {
                (bucket.join(&hash[2..4]).join(format!("{hash}.bin")), "none")
            }
        };
        let (_, size) = self.open_blob(&hash)?;
        Ok(Some(BlobLocation {
            path,
            compression,
            // A mid-representation slice is served as stored: the CLI must not decode it.
            content_encoding: if range_slice(&head) {
                String::new()
            } else {
                head_headers_joined(&head, "Content-Encoding")
            },
            hash,
            plaintext_size: u64::try_from(size).unwrap_or(0),
        }))
    }

    /// Appends an event and returns its sequence number.
    pub fn append_event(&self, kind: &str, session: &str, line: &str, json: &str) -> Result<i64> {
        let _w = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let conn = self.db.conn()?;
        conn.exec(
            "INSERT INTO events(ts,kind,session,line,json) VALUES(?,?,?,?,?)",
            params![unix_now(), kind, session, line, json],
        )?;
        Ok(conn.conn_ref().last_insert_rowid())
    }

    /// Events with `seq > after`, oldest first.
    pub fn events_after(&self, after: i64, limit: usize) -> Result<Vec<StoredEvent>> {
        self.db
            .with_conn(|c| {
                let mut stmt = c.prepare(
                    "SELECT seq,ts,kind,session,line,json FROM events WHERE seq>? ORDER BY seq LIMIT ?",
                )?;
                let mut rs = stmt.query(params![after, limit as i64])?;
                let mut out = Vec::new();
                while let Some(r) = rs.next()? {
                    out.push(StoredEvent {
                        seq: r.get(0)?,
                        ts: r.get(1)?,
                        kind: row_string(r, 2)?,
                        session: row_string(r, 3)?,
                        line: row_string(r, 4)?,
                        json: row_string(r, 5)?,
                    });
                }
                Ok(out)
            })
            .map_err(Error::from)
    }

    /// The newest event sequence number (`0` when none).
    pub fn last_event_seq(&self) -> Result<i64> {
        Ok(self
            .db
            .query_row("SELECT COALESCE(MAX(seq),0) FROM events", [], |r| r.get(0))?)
    }

    /// Records a scope edit.
    pub fn append_scope_audit(
        &self,
        session: &str,
        action: &str,
        rule: &str,
        epoch: i64,
    ) -> Result<()> {
        let _w = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        self.db.exec(
            "INSERT INTO scope_audit(ts,session,action,rule,epoch) VALUES(?,?,?,?,?)",
            params![unix_now(), session, action, rule, epoch],
        )?;
        Ok(())
    }

    /// The newest scope edits, newest first: `(ts, session, action, rule, epoch)`.
    pub fn scope_audit(&self, limit: usize) -> Result<Vec<ScopeAuditRow>> {
        self.db
            .with_conn(|c| {
                let mut stmt = c.prepare(
                    "SELECT ts,session,action,rule,epoch FROM scope_audit ORDER BY id DESC LIMIT ?",
                )?;
                let mut rs = stmt.query(params![limit as i64])?;
                let mut out = Vec::new();
                while let Some(r) = rs.next()? {
                    out.push((
                        r.get(0)?,
                        row_string(r, 1)?,
                        row_string(r, 2)?,
                        row_string(r, 3)?,
                        r.get(4)?,
                    ));
                }
                Ok(out)
            })
            .map_err(Error::from)
    }
}

/// A finding to file (see [`Traffic::issue_add`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct NewIssue {
    pub source: String,
    pub rule: String,
    pub severity: String,
    pub confidence: String,
    pub title: String,
    pub host: String,
    pub url: String,
    pub exchange: String,
    pub evidence: String,
    pub detail: String,
    pub session: String,
    /// Same key = same finding (re-filing updates nothing). Empty: rule + host + title.
    pub dedup: String,
    /// CWE ids, comma-separated (`79`, `89,20`).
    #[serde(default)]
    pub cwe: String,
    #[serde(default)]
    pub remediation: String,
}

/// A stored finding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IssueRow {
    pub id: i64,
    pub ts: i64,
    pub updated: i64,
    pub source: String,
    pub rule: String,
    pub severity: String,
    pub confidence: String,
    pub title: String,
    pub host: String,
    pub url: String,
    pub exchange: String,
    pub evidence: String,
    pub detail: String,
    pub state: String,
    pub note: String,
    pub session: String,
    /// CWE ids, comma-separated.
    pub cwe: String,
    pub remediation: String,
    #[serde(default)]
    pub dedup: String,
}

/// Filters of [`Traffic::issues`].
#[derive(Debug, Clone, Default)]
pub struct IssueQuery {
    pub host: Option<String>,
    /// At least this severity.
    pub min_severity: Option<String>,
    pub state: Option<String>,
    pub source: Option<String>,
    /// Only hosts in the scope view.
    pub in_scope: bool,
    /// Issues with `id > after`.
    pub after: i64,
    pub limit: usize,
}

/// Severity rank (unknown = info).
pub fn severity_rank(s: &str) -> i64 {
    match s.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

const ISSUE_COLS: &str = "id,ts,updated,source,rule,severity,confidence,title,host,url,exchange,evidence,detail,state,note,session,cwe,remediation,dedup";
const SEVERITY_RANK_SQL: &str = "(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)";

fn issue_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<IssueRow> {
    Ok(IssueRow {
        id: r.get(0)?,
        ts: r.get(1)?,
        updated: r.get(2)?,
        source: r.get(3)?,
        rule: r.get(4)?,
        severity: r.get(5)?,
        confidence: r.get(6)?,
        title: r.get(7)?,
        host: r.get(8)?,
        url: r.get(9)?,
        exchange: r.get(10)?,
        evidence: r.get(11)?,
        detail: r.get(12)?,
        state: r.get(13)?,
        note: r.get(14)?,
        session: r.get(15)?,
        cwe: r.get(16)?,
        remediation: r.get(17)?,
        dedup: r.get(18)?,
    })
}

impl Traffic {
    /// Files a finding; `None` when its dedup key is already filed.
    pub fn issue_add(&self, i: &NewIssue) -> Result<Option<i64>> {
        let dedup = if i.dedup.is_empty() {
            format!("{}|{}|{}", i.rule, i.host, i.title)
        } else {
            i.dedup.clone()
        };
        let now = unix_now();
        let _w = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let conn = self.db.conn()?;
        let n = conn.exec(
            "INSERT OR IGNORE INTO issues(ts,updated,source,rule,severity,confidence,title,host,url,exchange,evidence,detail,session,dedup,cwe,remediation) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                now,
                now,
                i.source,
                i.rule,
                if i.severity.is_empty() { "info" } else { &i.severity },
                if i.confidence.is_empty() { "tentative" } else { &i.confidence },
                i.title,
                i.host,
                i.url,
                i.exchange,
                i.evidence,
                i.detail,
                i.session,
                dedup,
                i.cwe,
                i.remediation
            ],
        )?;
        Ok((n > 0).then(|| conn.conn_ref().last_insert_rowid()))
    }

    /// Findings, highest severity first, then newest.
    pub fn issues(&self, q: &IssueQuery) -> Result<Vec<IssueRow>> {
        let limit = if q.limit == 0 { 50 } else { q.limit };
        let scope_rules = if q.in_scope {
            self.scope
                .load_full()
                .filter(|s| s.rules.has_includes())
                .map(|s| s.rules.clone())
        } else {
            None
        };
        let mut sql = format!("SELECT {ISSUE_COLS} FROM issues WHERE id>?");
        let mut args: Vec<Box<dyn ToSql>> = vec![Box::new(q.after)];
        if let Some(host) = &q.host {
            sql.push_str(" AND host=?");
            args.push(Box::new(host.clone()));
        }
        if let Some(min_sev) = &q.min_severity {
            sql.push_str(&format!(" AND {SEVERITY_RANK_SQL}>=?"));
            args.push(Box::new(severity_rank(min_sev)));
        }
        match q.state.as_deref() {
            // Filter-only value: everything not closed.
            Some("open") => sql.push_str(" AND state NOT IN ('false_positive','fixed')"),
            Some(st) => {
                sql.push_str(" AND state=?");
                args.push(Box::new(st.to_owned()));
            }
            None => {}
        }
        if let Some(src) = &q.source {
            sql.push_str(" AND source=?");
            args.push(Box::new(src.clone()));
        }
        sql.push_str(&format!(" ORDER BY {SEVERITY_RANK_SQL} DESC, id DESC"));
        if scope_rules.is_none() {
            sql.push_str(" LIMIT ?");
            args.push(Box::new(limit as i64));
        }
        let refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        self.db
            .with_conn(|c| {
                let mut stmt = c.prepare(&sql)?;
                let mut out = Vec::new();
                let mut rs = stmt.query(refs.as_slice())?;
                while let Some(r) = rs.next()? {
                    let row = issue_row(r)?;
                    if scope_rules
                        .as_ref()
                        .is_none_or(|rules| issue_in_scope(rules, &row))
                    {
                        out.push(row);
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
                Ok(out)
            })
            .map_err(Into::into)
    }

    /// One finding.
    pub fn issue(&self, id: i64) -> Result<Option<IssueRow>> {
        self.db
            .with_conn(|c| {
                let mut stmt = c.prepare(&format!("SELECT {ISSUE_COLS} FROM issues WHERE id=?"))?;
                let mut rs = stmt.query(params![id])?;
                Ok(match rs.next()? {
                    Some(r) => Some(issue_row(r)?),
                    None => None,
                })
            })
            .map_err(Into::into)
    }

    /// Triage: sets state, severity, confidence and/or note; returns whether the finding
    /// exists.
    pub fn issue_set(
        &self,
        id: i64,
        state: Option<&str>,
        severity: Option<&str>,
        confidence: Option<&str>,
        note: Option<&str>,
    ) -> Result<bool> {
        let _w = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let n = self.db.exec(
            "UPDATE issues SET state=COALESCE(?2,state), severity=COALESCE(?3,severity), confidence=COALESCE(?4,confidence), note=COALESCE(?5,note), updated=?6 WHERE id=?1",
            params![id, state, severity, confidence, note, unix_now()],
        )?;
        Ok(n > 0)
    }
}

/// Sink that discards bytes while tracking exact count written even if a reader errors midway.
struct CountingSink(u64);

impl io::Write for CountingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn issue_in_scope(rules: &ScopeRules, row: &IssueRow) -> bool {
    if !row.url.trim().is_empty() {
        rules.url_in(&row.url)
    } else if row.host.trim().is_empty() {
        true
    } else {
        rules.host_verdict(&row.host) != HostVerdict::Out
    }
}

/// Adds the issue columns that shipped after the table did.
pub(crate) fn ensure_issue_columns(
    conn: &crate::store::sqlite_pool::PooledConn,
) -> std::result::Result<(), crate::store::sqlite_pool::DbError> {
    let mut existing = std::collections::HashSet::new();
    {
        let mut stmt = conn.conn_ref().prepare("PRAGMA table_info(issues)")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            existing.insert(r.get::<_, String>(1)?);
        }
    }
    for (name, ddl) in [
        (
            "cwe",
            "ALTER TABLE issues ADD COLUMN cwe TEXT NOT NULL DEFAULT ''",
        ),
        (
            "remediation",
            "ALTER TABLE issues ADD COLUMN remediation TEXT NOT NULL DEFAULT ''",
        ),
    ] {
        if !existing.contains(name) {
            conn.exec_batch(ddl)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{MAX_DECODED_TOTAL, clamp_range};

    #[test]
    fn clamp_range_caps_offset_and_len() {
        assert_eq!(clamp_range(0, 0), (0, MAX_DECODED_TOTAL));
        assert_eq!(clamp_range(u64::MAX, 5), (MAX_DECODED_TOTAL, 0));
        assert_eq!(clamp_range(10, u64::MAX), (10, MAX_DECODED_TOTAL - 10));
        assert_eq!(clamp_range(3, 4), (3, 4));
    }

    #[test]
    fn issue_set_changes_only_given_fields() {
        let dir = std::env::temp_dir().join(format!("kage-issue-set-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = crate::Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let id = tr
            .issue_add(&crate::NewIssue {
                title: "t".into(),
                severity: "low".into(),
                confidence: "tentative".into(),
                rule: "r".into(),
                dedup: "d".into(),
                ..crate::NewIssue::default()
            })
            .expect("add")
            .expect("new");
        assert!(
            tr.issue_set(id, None, None, Some("firm"), None)
                .expect("set")
        );
        let i = tr.issue(id).expect("read").expect("exists");
        assert_eq!(
            (i.confidence.as_str(), i.severity.as_str(), i.state.as_str()),
            ("firm", "low", "new")
        );
        assert!(
            tr.issue_set(id, Some("confirmed"), None, None, None)
                .expect("set")
        );
        let i = tr.issue(id).expect("read").expect("exists");
        assert_eq!(
            (i.confidence.as_str(), i.state.as_str()),
            ("firm", "confirmed")
        );
        assert!(
            !tr.issue_set(id + 99, None, None, Some("firm"), None)
                .expect("set"),
            "unknown issue"
        );
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn test_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kage-agent-{name}-{}-{}",
            std::process::id(),
            super::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn scope_sync_mixed_host_announcement_and_rollback_safety() {
        use kage_scope::{ScopeFile, ScopeRules};

        let dir = test_dir("scope-mixed-rollback");
        let tr = crate::Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let rules = ScopeRules::parse(&ScopeFile {
            include: vec![
                "https://mixed-in.test/api/".into(),
                "https://mixed-out.test/api/".into(),
                "https://mixed-both.test/api/".into(),
                "https://fail.test/api/".into(),
            ],
            exclude: Vec::new(),
            locked: false,
            enforce: false,
        })
        .expect("rules");
        tr.set_scope(Some(rules)).expect("set_scope");

        let rec = |url: &str| {
            tr.record_raw(crate::RawExchange {
                method: "GET".into(),
                url: url.into(),
                status: 200,
                ..crate::RawExchange::default()
            })
            .expect("record_raw")
        };

        // 03_proxy_core-02: Mixed host whose first sight is in-scope must report in_scope: true.
        rec("https://mixed-in.test/api/v1");
        rec("https://mixed-out.test/other");
        rec("https://mixed-both.test/other");
        rec("https://mixed-both.test/api/ok");
        let hosts = tr.scope_sync().expect("scope_sync");
        let by_host = |h: &str| hosts.iter().find(|n| n.host == h).map(|n| n.in_scope);
        assert_eq!(by_host("mixed-in.test"), Some(true));
        assert_eq!(by_host("mixed-out.test"), Some(false));
        assert_eq!(by_host("mixed-both.test"), Some(true));

        // 03_proxy_core-03: A rolled-back batch must NOT poison st.verdicts.
        tr.db()
            .conn()
            .expect("conn")
            .exec_batch(
                "CREATE TEMP TRIGGER fail_scope_ex BEFORE INSERT ON scope_ex \
                 BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
            )
            .expect("trigger");
        let id = rec("https://fail.test/api/v1");
        // Failing batch must error and leave st.verdicts untouched.
        assert!(tr.scope_sync().is_err());
        tr.db()
            .conn()
            .expect("conn")
            .exec_batch("DROP TRIGGER temp.fail_scope_ex;")
            .expect("drop trigger");
        // Subsequent sync must still insert fail.test into scope_hosts & scope_ex!
        let hosts2 = tr.scope_sync().expect("retry scope_sync");
        assert!(
            hosts2.iter().any(|n| n.host == "fail.test" && n.in_scope),
            "expected fail.test in new_hosts after recovery, got {hosts2:?}"
        );
        assert_eq!(tr.exchange_in_scope(&id).expect("in_scope"), Some(true));

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_body_past_eof_corrupt_gzip_and_want_zero() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write as _;

        let dir = test_dir("read-body");
        let tr = crate::Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"0123456789").expect("gzip write");
        let gz = enc.finish().expect("gzip finish");

        let valid_id = tr
            .record_raw(crate::RawExchange {
                method: "GET".into(),
                url: "https://a.test/gz".into(),
                status: 200,
                response_headers: vec![
                    ("Content-Type".into(), "text/plain".into()),
                    ("Content-Encoding".into(), "gzip".into()),
                ],
                response_body: gz.clone(),
                ..crate::RawExchange::default()
            })
            .expect("record valid");

        // Offset past EOF must report actual decoded size (10), never bogus offset (500).
        let past = tr
            .read_body(&valid_id, crate::BodySide::Resp, true, 500, 100)
            .expect("past eof");
        assert!(past.data.is_empty());
        assert!(past.decoded);
        assert_eq!(past.total, 10);
        assert!(past.total_exact);

        // want == 0 (offset == MAX_DECODED_TOTAL) must not fabricate offset as total.
        let zero_dec = tr
            .read_body(
                &valid_id,
                crate::BodySide::Resp,
                true,
                MAX_DECODED_TOTAL,
                10,
            )
            .expect("want 0 decoded");
        assert_eq!(zero_dec.total, 0);
        assert!(!zero_dec.total_exact);
        let zero_raw = tr
            .read_body(
                &valid_id,
                crate::BodySide::Resp,
                false,
                MAX_DECODED_TOTAL,
                10,
            )
            .expect("want 0 raw");
        assert_eq!(zero_raw.total, gz.len() as u64);
        assert!(zero_raw.total_exact);

        // Corrupt gzip stream at offset == 0 AND offset > 0 must return Ok with total_exact: false.
        let corrupt_id = tr
            .record_raw(crate::RawExchange {
                method: "GET".into(),
                url: "https://a.test/bad-gz".into(),
                status: 200,
                response_headers: vec![
                    ("Content-Type".into(), "text/plain".into()),
                    ("Content-Encoding".into(), "gzip".into()),
                ],
                response_body: b"not-valid-gzip-data".to_vec(),
                ..crate::RawExchange::default()
            })
            .expect("record corrupt");

        let c0 = tr
            .read_body(&corrupt_id, crate::BodySide::Resp, true, 0, 100)
            .expect("corrupt offset 0");
        assert!(c0.decoded);
        assert!(!c0.total_exact);

        let c5 = tr
            .read_body(&corrupt_id, crate::BodySide::Resp, true, 5, 100)
            .expect("corrupt offset > 0 must not error");
        assert!(c5.decoded);
        assert!(!c5.total_exact);
        assert!(c5.data.is_empty());

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn issues_scope_filter_handles_no_exchange_hosts_and_mixed_urls() {
        use kage_scope::{ScopeFile, ScopeRules};

        let dir = test_dir("issues-scope");
        let tr = crate::Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let rules = ScopeRules::parse(&ScopeFile {
            include: vec!["https://mixed.test/api/".into(), "https://noex.test".into()],
            exclude: vec!["https://mixed.test/api/logout".into()],
            locked: false,
            enforce: false,
        })
        .expect("rules");
        tr.set_scope(Some(rules)).expect("set_scope");

        let file = |dedup: &str, sev: &str, host: &str, url: &str| {
            tr.issue_add(&crate::NewIssue {
                title: dedup.into(),
                severity: sev.into(),
                host: host.into(),
                url: url.into(),
                dedup: dedup.into(),
                ..crate::NewIssue::default()
            })
            .expect("issue_add");
        };

        // Out-of-scope critical issues that would saturate a naive SQL LIMIT.
        file("out-crit-1", "critical", "evil.test", "https://evil.test/a");
        file(
            "mixed-out",
            "critical",
            "mixed.test",
            "https://mixed.test/api/logout",
        );
        file(
            "mixed-other",
            "critical",
            "mixed.test",
            "https://mixed.test/admin",
        );
        file("out-host-only", "critical", "evil.test", "");

        // In-scope issues (none of these hosts have any row in `exchanges` / `scope_hosts`).
        file("noex-in", "high", "noex.test", "https://noex.test/x");
        file(
            "mixed-in",
            "medium",
            "mixed.test",
            "https://mixed.test/api/users",
        );
        file("hostless", "low", "", "");
        file("mixed-host-only", "info", "mixed.test", "");

        let all_in = tr
            .issues(&crate::IssueQuery {
                in_scope: true,
                limit: 10,
                ..crate::IssueQuery::default()
            })
            .expect("issues in scope");
        let titles: Vec<&str> = all_in.iter().map(|i| i.title.as_str()).collect();
        assert_eq!(
            titles,
            vec!["noex-in", "mixed-in", "hostless", "mixed-host-only"]
        );

        // Streaming fills `limit` even when higher-severity rows ahead are filtered out.
        let top2 = tr
            .issues(&crate::IssueQuery {
                in_scope: true,
                limit: 2,
                ..crate::IssueQuery::default()
            })
            .expect("issues top 2");
        let top2_titles: Vec<&str> = top2.iter().map(|i| i.title.as_str()).collect();
        assert_eq!(top2_titles, vec!["noex-in", "mixed-in"]);

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blob_location_validates_and_normalizes_hash_before_slicing() {
        let dir = test_dir("blob-loc");
        let tr = crate::Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        // >256 KiB triggers spilling to a real blob.
        let big = vec![b'x'; 300 * 1024];
        let id = tr
            .record_raw(crate::RawExchange {
                method: "GET".into(),
                url: "https://a.test/big".into(),
                status: 200,
                response_headers: vec![("Content-Type".into(), "text/plain".into())],
                response_body: big,
                ..crate::RawExchange::default()
            })
            .expect("record big");
        let real_hash = tr
            .exchange_parts(&id)
            .expect("parts")
            .resp_blob
            .expect("spilled");

        // Uppercase hash in DB is normalized to lowercase before building path.
        tr.db()
            .exec(
                "UPDATE exchange_bodies SET resp_blob=? WHERE id=?",
                rusqlite::params![real_hash.to_uppercase(), id],
            )
            .expect("upper");
        let loc = tr
            .blob_location(&id, crate::BodySide::Resp)
            .expect("upper valid")
            .expect("some");
        assert_eq!(loc.hash, real_hash);
        assert!(loc.path.is_file());

        // Short (<4 bytes) and non-ASCII values must return InvalidBlobHash without panicking.
        for bad in ["ab", "éé", "not-a-valid-hash"] {
            tr.db()
                .exec(
                    "UPDATE exchange_bodies SET resp_blob=? WHERE id=?",
                    rusqlite::params![bad, id],
                )
                .expect("corrupt");
            let err = tr
                .blob_location(&id, crate::BodySide::Resp)
                .expect_err("must reject invalid hash");
            assert!(
                matches!(err, crate::Error::InvalidBlobHash),
                "{bad:?} -> {err:?}"
            );
        }

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scoped_totals_reads_one_snapshot() {
        use kage_scope::{ScopeFile, ScopeRules};

        let dir = test_dir("scoped-totals-snapshot");
        let tr = crate::Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let rules = ScopeRules::parse(&ScopeFile {
            include: vec!["*.target.test".into()],
            exclude: vec!["https://mixed.target.test/admin".into()],
            locked: false,
            enforce: false,
        })
        .expect("rules");
        tr.set_scope(Some(rules)).expect("set_scope");

        for url in [
            "https://in.target.test/1",
            "https://mixed.target.test/a",
            "https://mixed.target.test/b",
            "https://mixed.target.test/c",
            "https://mixed.target.test/admin",
        ] {
            tr.record_raw(crate::RawExchange {
                method: "GET".into(),
                url: url.into(),
                status: 200,
                ..crate::RawExchange::default()
            })
            .expect("record");
        }
        tr.flush();
        tr.scope_sync().expect("scope_sync");

        let mut step = 0usize;
        let snapshot = tr
            .scoped_totals_with(|| {
                step += 1;
                match step {
                    1 => {
                        tr.db
                            .exec(
                                "UPDATE scope_hosts SET verdict = 0 WHERE host = 'in.target.test'",
                                [],
                            )
                            .expect("flip scope_hosts");
                        tr.db
                            .exec(
                                "DELETE FROM exchanges WHERE url = 'https://mixed.target.test/a'",
                                [],
                            )
                            .expect("delete /a");
                    }
                    2 => {
                        tr.db
                            .exec(
                                "DELETE FROM exchanges WHERE url IN ('https://mixed.target.test/b', 'https://mixed.target.test/c')",
                                [],
                            )
                            .expect("delete /b and /c");
                    }
                    _ => {}
                }
            })
            .expect("scoped_totals_with");

        assert_eq!(step, 2);
        assert_eq!(snapshot, (4, 1, vec!["mixed.target.test".to_owned()]));

        // After the read transaction ends, a new call sees the committed updates.
        assert_eq!(
            tr.scoped_totals().expect("fresh scoped_totals"),
            (
                0,
                2,
                vec!["in.target.test".to_owned(), "mixed.target.test".to_owned()]
            )
        );

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! SQLite index schema, storage limits and index initialization.

use std::time::Duration;

use kage_query::url::{path_query, template_path};
use rusqlite::params;
use tracing::{info, warn};

use crate::store::body_index::BODY_SCHEMA;
use crate::store::fts_queue::FTS_PENDING_SCHEMA;
use crate::store::sqlite_pool::{DbError, PooledConn, SqlitePool, row_opt_string, row_string};
use crate::store::text_index::drop_stale_entries;

pub(super) const INDEX_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS exchanges (
  id           TEXT PRIMARY KEY,
  ts           INTEGER,
  host         TEXT,
  method       TEXT,
  url_template TEXT,
  url          TEXT,
  status       INTEGER,
  content_type TEXT,
  req_len      INTEGER,
  resp_len     INTEGER,
  path         TEXT
);
-- Replaces idx_ex_host(host): host lists skip the ts sort and Hosts() reads only the index.
CREATE INDEX IF NOT EXISTS idx_ex_host_ts ON exchanges(host, ts);
DROP INDEX IF EXISTS idx_ex_host;
-- All a site map shows but the parameter names, so that it reads no table row. Replaces
-- idx_ex_tmpl(host, url_template). Created after the columns of ensure_exchanges_meta_columns.
DROP INDEX IF EXISTS idx_ex_tmpl;
CREATE INDEX IF NOT EXISTS idx_ex_ts   ON exchanges(ts);
CREATE INDEX IF NOT EXISTS idx_ex_status ON exchanges(status);
CREATE INDEX IF NOT EXISTS idx_ex_resp   ON exchanges(resp_len);

CREATE TABLE IF NOT EXISTS exchange_bodies (
  id        TEXT PRIMARY KEY,
  req_head  TEXT NOT NULL DEFAULT '',
  req_body  BLOB,
  req_blob  TEXT,
  resp_head TEXT NOT NULL DEFAULT '',
  resp_body BLOB,
  resp_blob TEXT
);

CREATE TABLE IF NOT EXISTS blob_refs (
  hash        TEXT NOT NULL,
  exchange_id TEXT NOT NULL,
  PRIMARY KEY (hash, exchange_id)
);
CREATE INDEX IF NOT EXISTS idx_blob_refs_ex ON blob_refs(exchange_id);

-- WebSocket messages and SSE events of a stream exchange, in arrival order.
CREATE TABLE IF NOT EXISTS stream_messages (
  exchange_id  TEXT NOT NULL,
  seq          INTEGER NOT NULL,
  ts           INTEGER NOT NULL,            -- unix seconds, like exchanges.ts
  direction    TEXT NOT NULL,               -- 'c2s' | 's2c' | 'meta'
  kind         INTEGER NOT NULL,            -- WebSocket opcode (1 text, 2 binary), 0 for SSE and meta
  event        TEXT NOT NULL DEFAULT '',
  event_id     TEXT NOT NULL DEFAULT '',
  retry        INTEGER NOT NULL DEFAULT 0,
  size         INTEGER NOT NULL,            -- original payload size
  payload      BLOB,                        -- inline payload, or a preview when spilled
  payload_blob TEXT,                        -- sha256 of the spilled payload
  truncated    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (exchange_id, seq)
);
-- Older versions kept the primary key a second time.
DROP INDEX IF EXISTS idx_stream_messages_ex;

-- Streams whose end was not recorded: live ones, and those a stop of the proxy cut off.
CREATE TABLE IF NOT EXISTS open_streams (exchange_id TEXT PRIMARY KEY) WITHOUT ROWID;

-- The other version of an edited side: exchanges and exchange_bodies hold the request the
-- server got and the response it gave, this the request as the client sent it ('req') or
-- the response as the client got it ('resp').
CREATE TABLE IF NOT EXISTS exchange_versions (
  exchange_id TEXT NOT NULL,
  side        TEXT NOT NULL,                -- 'req' | 'resp'
  method      TEXT NOT NULL DEFAULT '',
  url         TEXT NOT NULL DEFAULT '',
  status      INTEGER NOT NULL DEFAULT 0,
  head        TEXT NOT NULL,
  same_body   INTEGER NOT NULL,             -- 1: the body is the one in exchange_bodies
  len         INTEGER NOT NULL DEFAULT 0,
  body        BLOB,
  blob        TEXT,
  PRIMARY KEY (exchange_id, side)
);

-- WebSocket messages that were edited or dropped: stream_messages holds the version the
-- server got or sent, this the other one (NULL payload: dropped, there is none).
CREATE TABLE IF NOT EXISTS stream_message_edits (
  exchange_id  TEXT NOT NULL,
  seq          INTEGER NOT NULL,
  dropped      INTEGER NOT NULL DEFAULT 0,
  edited_by    TEXT NOT NULL DEFAULT '[]',  -- JSON [{kind,id,name}]
  size         INTEGER NOT NULL DEFAULT 0,
  payload      BLOB,
  payload_blob TEXT,
  PRIMARY KEY (exchange_id, seq)
);

-- Trace of the rules, hooks and hand edits applied to an exchange, in order.
CREATE TABLE IF NOT EXISTS exchange_rewrites (
  exchange_id   TEXT NOT NULL,
  seq           INTEGER NOT NULL,
  phase         TEXT NOT NULL,              -- 'request' | 'response'
  source_kind   TEXT NOT NULL DEFAULT 'rule', -- 'rule' | 'hook' | 'intercept'
  rule_id       INTEGER,                    -- NULL on a global or hook line
  hook_id       INTEGER,                    -- NULL on a rule or global line
  hook_version  INTEGER,                    -- NULL on a rule or global line
  rule_snapshot TEXT,                       -- JSON, no sensitive action value
  action        TEXT,
  field         TEXT,                       -- 'method' | 'url' | 'header:<Name>' | 'body' | 'status'
  outcome       TEXT NOT NULL,              -- 'applied' | 'skipped' | 'error'
  reason        TEXT NOT NULL DEFAULT '',
  before_hash   TEXT,
  after_hash    TEXT,
  after_inline  BLOB,
  after_blob    TEXT,
  PRIMARY KEY (exchange_id, seq)
);

-- The exchanges in each export of Traffic::export_hosts_to_delete, with the host each had in
-- it: a pending deletion takes these and no others, whatever is recorded, moved to another
-- host or restored since.
CREATE TABLE IF NOT EXISTS archive_exports (
  mark INTEGER NOT NULL,
  id   TEXT NOT NULL,
  host TEXT NOT NULL,
  PRIMARY KEY (mark, id)
) WITHOUT ROWID;

-- Raw TCP streams relayed through the opt-in SOCKS5 CONNECT listener (P4.1a).
CREATE TABLE IF NOT EXISTS raw_tcp_streams (
  id          TEXT PRIMARY KEY,
  protocol    TEXT NOT NULL DEFAULT 'tcp',
  host        TEXT NOT NULL,
  port        INTEGER NOT NULL,
  started_at  INTEGER NOT NULL,             -- unix milliseconds
  ended_at    INTEGER NOT NULL,             -- unix milliseconds
  duration_ms INTEGER NOT NULL,
  c2s_bytes   INTEGER NOT NULL DEFAULT 0,
  s2c_bytes   INTEGER NOT NULL DEFAULT 0,
  truncated   INTEGER NOT NULL DEFAULT 0,
  c2s_preview BLOB,
  c2s_blob    TEXT,
  s2c_preview BLOB,
  s2c_blob    TEXT
);
CREATE INDEX IF NOT EXISTS idx_raw_tcp_host    ON raw_tcp_streams(host);
CREATE INDEX IF NOT EXISTS idx_raw_tcp_started ON raw_tcp_streams(started_at DESC, id DESC);

-- Raw UDP datagrams relayed through opt-in SOCKS5 UDP ASSOCIATE (P4.1c).
CREATE TABLE IF NOT EXISTS raw_udp_datagrams (
  id             TEXT PRIMARY KEY,
  association_id TEXT NOT NULL,
  protocol       TEXT NOT NULL DEFAULT 'udp',
  host           TEXT NOT NULL,
  port           INTEGER NOT NULL,
  direction      TEXT NOT NULL,              -- 'c2s' | 's2c'
  ts             INTEGER NOT NULL,           -- unix milliseconds
  size           INTEGER NOT NULL DEFAULT 0, -- datagram payload bytes
  preview        BLOB,
  blob           TEXT
);
CREATE INDEX IF NOT EXISTS idx_raw_udp_assoc ON raw_udp_datagrams(association_id, ts);
CREATE INDEX IF NOT EXISTS idx_raw_udp_host  ON raw_udp_datagrams(host);
CREATE INDEX IF NOT EXISTS idx_raw_udp_ts    ON raw_udp_datagrams(ts DESC, id DESC);
"#;

/// The full-text index of exchanges: what each table holds is told in `text_index`. That of
/// bodies is [`BODY_SCHEMA`].
pub(super) const FTS_SCHEMA: &str = "CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts USING fts5(\n  content, tokenize='trigram', content='', contentless_delete=1\n);\nCREATE VIRTUAL TABLE IF NOT EXISTS ex_fts_cred USING fts5(\n  content, tokenize='trigram', content='', contentless_delete=1\n);";

pub(super) const MAX_INLINE_BODY: usize = 256 * 1024;

pub(crate) const MAX_STREAM_PAYLOAD: usize = 1024 * 1024;
pub(crate) const MAX_STREAM_MESSAGES: usize = 100_000;
pub(crate) const MAX_STREAM_BYTES: i64 = 256 * 1024 * 1024;
pub(crate) const BLOB_PREVIEW: usize = 8 * 1024;
pub(crate) const MAX_INDEX_BODY: usize = 4 * 1024 * 1024;

pub(crate) const MIN_TRIGRAM: usize = 3;

pub const MAX_BLOB_READ: i64 = 8 * 1024;
pub(crate) const AUTO_VACUUM_INCREMENTAL: i32 = 2;
pub(crate) const RECLAIM_CHUNK_PAGES: i32 = 8192;
pub(crate) const RECLAIM_MERGE_PAGES: i32 = 256;
pub(crate) const RECLAIM_MERGE_STEPS: i32 = 16;
pub(crate) const RECLAIM_MAX_STEPS: usize = 512;
pub(crate) const RECLAIM_BUDGET: Duration = Duration::from_secs(5 * 60);

pub(super) fn init_index(db: &SqlitePool) -> Result<(bool, bool), DbError> {
    let conn = db.conn()?;
    for p in ["PRAGMA journal_mode=WAL;", "PRAGMA busy_timeout=5000;"] {
        conn.exec_batch(p)?;
    }
    let tables: i32 = conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type='table'",
        [],
        |r| r.get(0),
    )?;
    if tables == 0 {
        conn.exec_batch("PRAGMA auto_vacuum=incremental;")?;
        conn.exec_batch("VACUUM;")?;
    }
    let mode: i32 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
    let inc_vac = mode == AUTO_VACUUM_INCREMENTAL;
    if !inc_vac {
        warn!(
            auto_vacuum = mode,
            "[traffic] index database does not have incremental vacuum enabled: deleting traffic will not shrink index.sqlite; run one storage compaction to convert it"
        );
    }
    conn.exec_batch(INDEX_SCHEMA)?;
    ensure_exchange_rewrites_hook_columns(&conn)?;
    ensure_exchanges_meta_columns(&conn)?;
    ensure_raw_tag_columns(&conn)?;
    backfill_url_templates(&conn)?;
    let fts = match init_fts(&conn) {
        Ok(()) => true,
        Err(err) => {
            warn!(err = %err, "[traffic] full-text index unavailable; body search will be disabled");
            false
        }
    };
    conn.exec_batch(super::agent::AGENT_SCHEMA)?;
    super::agent::ensure_issue_columns(&conn)?;
    Ok((fts, inc_vac))
}

/// Creates what the full-text index lacks and removes what older versions left in it.
fn init_fts(conn: &PooledConn) -> Result<(), DbError> {
    for schema in [FTS_SCHEMA, FTS_PENDING_SCHEMA, BODY_SCHEMA] {
        conn.exec_batch(schema)?;
    }
    ensure_pending_credentials_column(conn)?;
    drop_stale_entries(conn.conn_ref())
}

/// Recomputes `exchanges.url_template` with the current [`template_path`] once per index
/// (`PRAGMA user_version` 0 → 1): older versions folded word routes such as
/// `/api/v1/organization-memberships` into `{token}`.
fn backfill_url_templates(conn: &PooledConn) -> Result<(), DbError> {
    const BATCH: i64 = 5000;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version >= 1 {
        return Ok(());
    }
    let tx = conn.conn_ref().unchecked_transaction()?;
    let mut changed = 0usize;
    let mut last = 0i64;
    loop {
        let rows: Vec<(i64, String, Option<String>)> = {
            let mut stmt = tx.prepare(
                "SELECT rowid,url,url_template FROM exchanges WHERE rowid>? ORDER BY rowid LIMIT ?",
            )?;
            stmt.query_map(params![last, BATCH], |r| {
                Ok((r.get(0)?, row_string(r, 1)?, row_opt_string(r, 2)?))
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        let Some(&(tail, _, _)) = rows.last() else {
            break;
        };
        last = tail;
        let mut update = tx.prepare("UPDATE exchanges SET url_template=? WHERE rowid=?")?;
        for (rowid, url, old) in &rows {
            // A row without a URL (no request target) keeps its empty template.
            if url.is_empty() {
                continue;
            }
            let tmpl = template_path(path_query(url).0);
            if old.as_deref() != Some(tmpl.as_str()) {
                update.execute(params![tmpl, rowid])?;
                changed += 1;
            }
        }
    }
    tx.execute_batch("PRAGMA user_version=1")?;
    tx.commit()?;
    info!("url_template backfill: {changed} exchanges");
    Ok(())
}

/// Adds the credential lines to an `ex_fts_pending` table created before `ex_fts_cred`: the
/// `content` of its rows still holds the heads as recorded.
fn ensure_pending_credentials_column(conn: &PooledConn) -> Result<(), DbError> {
    let present: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('ex_fts_pending') WHERE name='credentials')",
        [],
        |r| r.get(0),
    )?;
    if !present {
        conn.exec_batch(
            "ALTER TABLE ex_fts_pending ADD COLUMN credentials TEXT NOT NULL DEFAULT ''",
        )?;
    }
    Ok(())
}

fn ensure_exchange_rewrites_hook_columns(conn: &PooledConn) -> Result<(), DbError> {
    let mut existing = std::collections::HashSet::new();
    {
        let mut stmt = conn
            .conn_ref()
            .prepare("PRAGMA table_info(exchange_rewrites)")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            existing.insert(row_string(r, 1)?);
        }
    }
    for (name, ddl) in [
        (
            "source_kind",
            "ALTER TABLE exchange_rewrites ADD COLUMN source_kind TEXT NOT NULL DEFAULT 'rule'",
        ),
        (
            "hook_id",
            "ALTER TABLE exchange_rewrites ADD COLUMN hook_id INTEGER",
        ),
        (
            "hook_version",
            "ALTER TABLE exchange_rewrites ADD COLUMN hook_version INTEGER",
        ),
    ] {
        if !existing.contains(name) {
            conn.exec_batch(ddl)?;
        }
    }
    Ok(())
}

/// Adds the provenance columns of `exchanges` (origin, source tag, lineage, client fingerprint)
/// to an index created before them, plus their indexes and the fingerprint table.
fn ensure_exchanges_meta_columns(conn: &PooledConn) -> Result<(), DbError> {
    let mut existing = std::collections::HashSet::new();
    {
        let mut stmt = conn.conn_ref().prepare("PRAGMA table_info(exchanges)")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            existing.insert(row_string(r, 1)?);
        }
    }
    for (name, ddl) in [
        (
            "origin",
            "ALTER TABLE exchanges ADD COLUMN origin TEXT NOT NULL DEFAULT 'proxy'",
        ),
        (
            "tag",
            "ALTER TABLE exchanges ADD COLUMN tag TEXT NOT NULL DEFAULT ''",
        ),
        (
            "parent_id",
            "ALTER TABLE exchanges ADD COLUMN parent_id TEXT NOT NULL DEFAULT ''",
        ),
        (
            "fp_id",
            "ALTER TABLE exchanges ADD COLUMN fp_id TEXT NOT NULL DEFAULT ''",
        ),
        (
            "proto",
            "ALTER TABLE exchanges ADD COLUMN proto TEXT NOT NULL DEFAULT ''",
        ),
        (
            "ip",
            "ALTER TABLE exchanges ADD COLUMN ip TEXT NOT NULL DEFAULT ''",
        ),
        (
            "started_ms",
            "ALTER TABLE exchanges ADD COLUMN started_ms INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "blocked_us",
            "ALTER TABLE exchanges ADD COLUMN blocked_us INTEGER NOT NULL DEFAULT -1",
        ),
        (
            "wait_us",
            "ALTER TABLE exchanges ADD COLUMN wait_us INTEGER NOT NULL DEFAULT -1",
        ),
        (
            "receive_us",
            "ALTER TABLE exchanges ADD COLUMN receive_us INTEGER NOT NULL DEFAULT -1",
        ),
        // Revision of the row's full-text entry (`text_index`); 0: none of the current format.
        (
            "fts_rev",
            "ALTER TABLE exchanges ADD COLUMN fts_rev INTEGER NOT NULL DEFAULT 0",
        ),
        // Edited and dropped sides (`versions::Marks`); NULL on rows of a version without it.
        ("edited", "ALTER TABLE exchanges ADD COLUMN edited INTEGER"),
        // Place in a gated release (`evidence::Release`); empty on every other exchange.
        (
            "run_id",
            "ALTER TABLE exchanges ADD COLUMN run_id TEXT NOT NULL DEFAULT ''",
        ),
        (
            "gate",
            "ALTER TABLE exchanges ADD COLUMN gate TEXT NOT NULL DEFAULT ''",
        ),
        (
            "gate_copies",
            "ALTER TABLE exchanges ADD COLUMN gate_copies INTEGER NOT NULL DEFAULT 0",
        ),
    ] {
        if !existing.contains(name) {
            conn.exec_batch(ddl)?;
        }
    }
    conn.exec_batch(
        "CREATE INDEX IF NOT EXISTS idx_ex_parent ON exchanges(parent_id) WHERE parent_id<>'';\n\
         CREATE INDEX IF NOT EXISTS idx_ex_origin ON exchanges(origin);\n\
         CREATE INDEX IF NOT EXISTS idx_ex_map ON exchanges(host, url_template, ts, method, status, tag, origin);\n\
         CREATE INDEX IF NOT EXISTS idx_ex_unconverted ON exchanges(id) WHERE edited IS NULL;\n\
         -- Client TLS/HTTP-2 fingerprints, one row per client configuration; rows no exchange references are pruned when the store opens.\n\
         CREATE TABLE IF NOT EXISTS client_fingerprints (\n\
           id        TEXT PRIMARY KEY,\n\
           ja4       TEXT NOT NULL,\n\
           akamai    TEXT NOT NULL DEFAULT '',\n\
           raw_hello BLOB NOT NULL,\n\
           h2_spec   TEXT NOT NULL DEFAULT '',\n\
           first_ts  INTEGER NOT NULL\n\
         );\n\
         DELETE FROM client_fingerprints WHERE id NOT IN (SELECT fp_id FROM exchanges WHERE fp_id<>'');",
    )?;
    ensure_fingerprint_quic_columns(conn)
}

/// Adds the source tag of raw captures to tables created before they had one, and its indexes.
fn ensure_raw_tag_columns(conn: &PooledConn) -> Result<(), DbError> {
    for (table, time) in [
        ("raw_tcp_streams", "started_at"),
        ("raw_udp_datagrams", "ts"),
    ] {
        let has_tag: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name='tag')",
            params![table],
            |r| r.get(0),
        )?;
        if !has_tag {
            conn.exec_batch(&format!(
                "ALTER TABLE {table} ADD COLUMN tag TEXT NOT NULL DEFAULT ''"
            ))?;
        }
        conn.exec_batch(&format!(
            "CREATE INDEX IF NOT EXISTS idx_{table}_tag ON {table}(tag, {time})"
        ))?;
    }
    Ok(())
}

/// Adds the QUIC columns (hello, JA4, spec JSON) to a `client_fingerprints` table created
/// before HTTP/3 support.
fn ensure_fingerprint_quic_columns(conn: &PooledConn) -> Result<(), DbError> {
    let mut existing = std::collections::HashSet::new();
    {
        let mut stmt = conn
            .conn_ref()
            .prepare("PRAGMA table_info(client_fingerprints)")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            existing.insert(row_string(r, 1)?);
        }
    }
    for (name, ddl) in [
        (
            "quic_hello",
            "ALTER TABLE client_fingerprints ADD COLUMN quic_hello BLOB NOT NULL DEFAULT x''",
        ),
        (
            "quic_ja4",
            "ALTER TABLE client_fingerprints ADD COLUMN quic_ja4 TEXT NOT NULL DEFAULT ''",
        ),
        (
            "quic_spec",
            "ALTER TABLE client_fingerprints ADD COLUMN quic_spec TEXT NOT NULL DEFAULT ''",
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
    use std::fs;

    use rusqlite::Connection;

    use crate::{PageQuery, RawExchange, Traffic, TrafficOptions};

    /// Recording and reading go on without the index when a part of it cannot be created.
    #[test]
    fn a_store_opens_without_search_when_the_index_of_bodies_cannot_be_made() {
        let dir = std::env::temp_dir().join(format!("kage-no-bodies-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join("_index")).expect("index dir");
        Connection::open(dir.join("_index/index.sqlite"))
            .expect("open index")
            .execute_batch("CREATE TABLE ex_fts_body_refs(other)")
            .expect("a table in the way");
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        assert!(!tr.fts);
        let id = tr
            .record_raw(RawExchange {
                method: "GET".into(),
                url: "https://app.test/kept".into(),
                status: 200,
                response_body: b"text".to_vec(),
                ..RawExchange::default()
            })
            .expect("record");
        let by_url = PageQuery {
            query: "app.test/kept".into(),
            ..PageQuery::default()
        };
        assert_eq!(tr.page(&by_url, 0, 10).expect("page").1, 1);
        assert_eq!(tr.delete_ids(&[id]).expect("delete"), 1);
        tr.close().expect("close");
        let _ = fs::remove_dir_all(&dir);
    }

    /// An index from before [`super::INDEX_SCHEMA`] dropped the second index of messages.
    #[test]
    fn an_index_with_messages_indexed_twice_opens_and_keeps_them() {
        let dir = std::env::temp_dir().join(format!("kage-twice-{}", uuid::Uuid::new_v4()));
        let index = dir.join("_index/index.sqlite");
        let open = || Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        open().close().expect("close");
        Connection::open(&index)
            .expect("open index")
            .execute_batch(
                "CREATE INDEX idx_stream_messages_ex ON stream_messages(exchange_id, seq);
                 INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload)
                 VALUES('old',2,0,'s2c',1,1,'b'),('old',1,0,'c2s',1,1,'a');",
            )
            .expect("an old index");
        let tr = open();
        let (messages, _) = tr.stream_messages("old", 0, 10).expect("messages");
        let payloads: Vec<&str> = messages.iter().map(|m| m.payload.as_str()).collect();
        assert_eq!(payloads, ["a", "b"]);
        let left: i64 = tr
            .db()
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name='idx_stream_messages_ex'",
                [],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(left, 0);
        tr.close().expect("close");
        let _ = fs::remove_dir_all(&dir);
    }
}

//! `<data>/_kaged/state.sqlite`: daemon-owned records that are not traffic: OAST probes and
//! hits, mailboxes and messages, browser profiles, captcha usage and small key/value state.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use kage_script::CallError;
use rusqlite::{Connection, OptionalExtension, params};

const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS oast_probes (
  nonce   TEXT PRIMARY KEY,
  domain  TEXT NOT NULL,
  label   TEXT NOT NULL DEFAULT '',
  session TEXT NOT NULL DEFAULT '',
  purpose TEXT NOT NULL DEFAULT 'probe',   -- probe | mail
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oast_hits (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  nonce       TEXT NOT NULL,
  protocol    TEXT NOT NULL,
  remote      TEXT NOT NULL DEFAULT '',
  q_type      TEXT NOT NULL DEFAULT '',
  full_id     TEXT NOT NULL DEFAULT '',
  raw_request TEXT NOT NULL DEFAULT '',
  smtp_from   TEXT NOT NULL DEFAULT '',
  ts          INTEGER NOT NULL,
  exchange    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_oast_hits_nonce ON oast_hits(nonce, id);
CREATE TABLE IF NOT EXISTS mail_boxes (
  id       TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  address  TEXT NOT NULL,
  label    TEXT NOT NULL DEFAULT '',
  account  TEXT NOT NULL DEFAULT '',
  session  TEXT NOT NULL DEFAULT '',
  nonce    TEXT NOT NULL DEFAULT '',
  created  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mail_messages (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  box      TEXT NOT NULL,
  ext_id   TEXT NOT NULL,
  from_addr TEXT NOT NULL DEFAULT '',
  to_addr  TEXT NOT NULL DEFAULT '',
  subject  TEXT NOT NULL DEFAULT '',
  text     TEXT NOT NULL DEFAULT '',
  codes    TEXT NOT NULL DEFAULT '[]',
  links    TEXT NOT NULL DEFAULT '[]',
  raw      TEXT NOT NULL DEFAULT '',
  flow     TEXT NOT NULL DEFAULT '',
  ts       INTEGER NOT NULL,
  UNIQUE (box, ext_id)
);
CREATE TABLE IF NOT EXISTS profiles (
  name       TEXT PRIMARY KEY,
  shardx_id  TEXT NOT NULL,
  account    TEXT NOT NULL DEFAULT '',
  tag        TEXT NOT NULL,
  headless   INTEGER NOT NULL DEFAULT 1,
  template   TEXT NOT NULL DEFAULT '',
  created    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  kind     TEXT NOT NULL,                  -- intruder, scan, script, authz
  session  TEXT NOT NULL DEFAULT '',
  label    TEXT NOT NULL DEFAULT '',
  state    TEXT NOT NULL,                  -- running, done, failed, cancelled, interrupted
  planned  INTEGER NOT NULL DEFAULT 0,
  done     INTEGER NOT NULL DEFAULT 0,
  created  INTEGER NOT NULL,
  finished INTEGER NOT NULL DEFAULT 0,
  error    TEXT NOT NULL DEFAULT '',
  spec     TEXT NOT NULL DEFAULT '{}',
  result   TEXT NOT NULL DEFAULT 'null'
);
CREATE TABLE IF NOT EXISTS job_rows (
  job      INTEGER NOT NULL,
  n        INTEGER NOT NULL,
  words    TEXT NOT NULL DEFAULT '',
  label    TEXT NOT NULL DEFAULT '',
  status   INTEGER NOT NULL DEFAULT 0,
  length   INTEGER NOT NULL DEFAULT 0,
  wc       INTEGER NOT NULL DEFAULT 0,
  lc       INTEGER NOT NULL DEFAULT 0,
  ttfb_us  INTEGER NOT NULL DEFAULT 0,
  error    TEXT NOT NULL DEFAULT '',
  exchange TEXT NOT NULL DEFAULT '',
  extra    TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (job, n)
);
CREATE TABLE IF NOT EXISTS rewrite_rules (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  rule    TEXT NOT NULL,                 -- kage_rewrite::RewriteRule JSON
  session TEXT NOT NULL DEFAULT '',
  updated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tamper_hooks (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  name     TEXT NOT NULL,
  enabled  INTEGER NOT NULL DEFAULT 1,
  phase    TEXT NOT NULL,                -- request, response, ws_message
  priority INTEGER NOT NULL DEFAULT 0,
  matchers TEXT NOT NULL DEFAULT '{}',
  source   TEXT NOT NULL,
  version  INTEGER NOT NULL DEFAULT 1,
  note     TEXT NOT NULL DEFAULT '',
  session  TEXT NOT NULL DEFAULT '',
  updated  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS captcha_log (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  ts      INTEGER NOT NULL,
  session TEXT NOT NULL DEFAULT '',
  kind    TEXT NOT NULL,
  ok      INTEGER NOT NULL,
  task_id TEXT NOT NULL DEFAULT '',
  cost    TEXT NOT NULL DEFAULT '',
  error   TEXT NOT NULL DEFAULT ''
);
";

pub(crate) struct StateDb {
    conn: Mutex<Connection>,
}

pub(crate) fn db_err(e: rusqlite::Error) -> CallError {
    CallError::runtime(format!("state db: {e}"))
}

impl StateDb {
    pub(crate) fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;",
        )?;
        conn.execute_batch(SCHEMA)?;
        // Columns added after a table first shipped.
        let has_cost: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('captcha_log') WHERE name='cost'")?
            .exists([])?;
        if !has_cost {
            conn.execute_batch("ALTER TABLE captcha_log ADD COLUMN cost TEXT NOT NULL DEFAULT ''")?;
        }
        conn.execute("UPDATE jobs SET state='interrupted', finished=strftime('%s','now') WHERE state='running'", [])?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub(crate) fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A `SELECT COUNT(*)` result (0 on error).
    pub(crate) fn count(&self, sql: &str) -> i64 {
        self.conn().query_row(sql, [], |r| r.get(0)).unwrap_or(0)
    }

    pub(crate) fn kv_get(&self, k: &str) -> Option<String> {
        self.conn()
            .query_row("SELECT v FROM kv WHERE k=?", params![k], |r| r.get(0))
            .optional()
            .ok()
            .flatten()
    }

    pub(crate) fn kv_set(&self, k: &str, v: &str) -> Result<(), CallError> {
        self.conn()
            .execute("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)", params![k, v])
            .map_err(db_err)?;
        Ok(())
    }
}

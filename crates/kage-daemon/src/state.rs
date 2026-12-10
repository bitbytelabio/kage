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
CREATE TABLE IF NOT EXISTS idempotency (
  session TEXT NOT NULL,
  key     TEXT NOT NULL,
  fn      TEXT NOT NULL,
  args    TEXT NOT NULL,               -- sha256 of the argument JSON
  result  TEXT NOT NULL,
  ts      INTEGER NOT NULL,
  PRIMARY KEY (session, key, fn)
);
CREATE TABLE IF NOT EXISTS budget_spent (
  session TEXT PRIMARY KEY,
  sent    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS call_audit (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  ts      INTEGER NOT NULL,
  session TEXT NOT NULL,
  fn      TEXT NOT NULL,
  effect  TEXT NOT NULL,
  exec    INTEGER NOT NULL,            -- 1: called from a script
  args    TEXT NOT NULL,               -- sha256 of the argument JSON, 16 hex
  ok      INTEGER NOT NULL,
  code    TEXT NOT NULL DEFAULT '',
  ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS call_audit_session ON call_audit(session, id);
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
        let has_args: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('jobs') WHERE name='args'")?
            .exists([])?;
        if !has_args {
            conn.execute_batch("ALTER TABLE jobs ADD COLUMN args TEXT NOT NULL DEFAULT ''")?;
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

impl StateDb {
    /// Requests counted against `session`'s budget (its own and its descendants').
    pub(crate) fn budget_sent(&self, session: &str) -> i64 {
        self.conn()
            .query_row(
                "SELECT sent FROM budget_spent WHERE session=?",
                params![session],
                |r| r.get(0),
            )
            .unwrap_or(0)
    }

    /// Spends `n` requests for every session in `chain` (the caller, then its ancestors), all
    /// or none: refused with `(session, sent, cap)` when a capped one would go past its cap.
    pub(crate) fn budget_spend(
        &self,
        chain: &[(String, Option<i64>)],
        n: i64,
    ) -> Result<(), (String, i64, i64)> {
        let mut c = self.conn();
        let Ok(tx) = c.transaction() else {
            return Ok(());
        };
        for (id, cap) in chain {
            if let Some(cap) = cap {
                let sent: i64 = tx
                    .query_row(
                        "SELECT sent FROM budget_spent WHERE session=?",
                        params![id],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                if sent + n > *cap {
                    return Err((id.clone(), sent, *cap));
                }
            }
        }
        for (id, _) in chain {
            let _ = tx.execute(
                "INSERT INTO budget_spent(session,sent) VALUES(?1,?2) ON CONFLICT(session) DO UPDATE SET sent=sent+?2",
                params![id, n],
            );
        }
        let _ = tx.commit();
        Ok(())
    }
}

/// How long an idempotency key holds its result.
pub(crate) const IDEMPOTENCY_TTL: i64 = 24 * 3600;

impl StateDb {
    /// The stored `(args hash, result JSON)` of an idempotent call, if still fresh.
    pub(crate) fn idem_get(
        &self,
        session: &str,
        key: &str,
        func: &str,
    ) -> Option<(String, String)> {
        self.conn()
            .query_row(
                "SELECT args,result FROM idempotency WHERE session=? AND key=? AND fn=? AND ts>?",
                params![session, key, func, crate::util::now() - IDEMPOTENCY_TTL],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub(crate) fn idem_put(&self, session: &str, key: &str, func: &str, args: &str, result: &str) {
        let c = self.conn();
        let now = crate::util::now();
        let _ = c.execute(
            "INSERT OR REPLACE INTO idempotency(session,key,fn,args,result,ts) VALUES(?,?,?,?,?,?)",
            params![session, key, func, args, result, now],
        );
        let _ = c.execute(
            "DELETE FROM idempotency WHERE ts<=?",
            params![now - IDEMPOTENCY_TTL],
        );
    }
}

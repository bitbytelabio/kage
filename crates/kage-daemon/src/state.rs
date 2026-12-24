//! `<data>/_kaged/state.sqlite`: daemon-owned records that are not traffic: OAST probes and
//! hits, mailboxes and messages, browser profiles, captcha usage, exchange annotations and small
//! key/value state.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use kage_script::CallError;
use rusqlite::{Connection, OptionalExtension, params};

const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS oast_probes (
  nonce     TEXT PRIMARY KEY,
  domain    TEXT NOT NULL,
  label     TEXT NOT NULL DEFAULT '',
  session   TEXT NOT NULL DEFAULT '',
  purpose   TEXT NOT NULL DEFAULT 'probe',   -- probe | mail
  created   INTEGER NOT NULL,
  threshold TEXT NOT NULL DEFAULT '',
  short     INTEGER NOT NULL DEFAULT 0,
  url       TEXT NOT NULL DEFAULT '',
  file      TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS oast_hits (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  nonce       TEXT NOT NULL,
  protocol    TEXT NOT NULL,
  remote      TEXT NOT NULL DEFAULT '',
  q_type      TEXT NOT NULL DEFAULT '',
  full_id     TEXT NOT NULL DEFAULT '',
  raw_request TEXT NOT NULL DEFAULT '',
  raw_response TEXT NOT NULL DEFAULT '',
  smtp_from   TEXT NOT NULL DEFAULT '',
  ts          INTEGER NOT NULL,
  exchange    TEXT NOT NULL DEFAULT '',
  source      TEXT NOT NULL DEFAULT 'session'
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
  kind     TEXT NOT NULL,                  -- intruder, scan, crawl, script, authz, sequencer
  session  TEXT NOT NULL DEFAULT '',
  label    TEXT NOT NULL DEFAULT '',
  state    TEXT NOT NULL,                  -- running, paused, done, partial, failed, cancelled, interrupted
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
-- The requests a scan job row's check run sent (job.sent), apart from job_rows: every
-- job.show / job.rows reads all of a job's rows.
CREATE TABLE IF NOT EXISTS job_sent (
  job      INTEGER NOT NULL,
  n        INTEGER NOT NULL,
  items    TEXT NOT NULL DEFAULT '[]',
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
-- The session tree as budgets saw it, so a closed parent's cap still limits its children.
CREATE TABLE IF NOT EXISTS budget_chain (
  session TEXT PRIMARY KEY,
  parent  TEXT NOT NULL,
  cap     INTEGER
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
CREATE TABLE IF NOT EXISTS organizer_collections (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  name    TEXT NOT NULL UNIQUE,
  created INTEGER NOT NULL
);
-- environment.*: variables {{env:NAME}} fills in; the active environment is kv env.active.
CREATE TABLE IF NOT EXISTS env_vars (
  env     TEXT NOT NULL,
  name    TEXT NOT NULL,
  value   TEXT NOT NULL DEFAULT '',
  updated INTEGER NOT NULL,
  PRIMARY KEY(env, name)
);
-- snippet.*: named Rhai sources (exec, job, check, hook).
CREATE TABLE IF NOT EXISTS snippets (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  name    TEXT NOT NULL UNIQUE,
  kind    TEXT NOT NULL,
  source  TEXT NOT NULL,
  note    TEXT NOT NULL DEFAULT '',
  updated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS organizer_items (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  collection INTEGER NOT NULL DEFAULT 0,   -- 0 = Inbox
  exchange   TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'new',  -- new | in_progress | postponed | done | ignored
  note       TEXT NOT NULL DEFAULT '',
  session    TEXT NOT NULL DEFAULT '',
  created    INTEGER NOT NULL,
  updated    INTEGER NOT NULL,
  color      TEXT NOT NULL DEFAULT '',     -- a history highlight name, '' for none
  tags       TEXT NOT NULL DEFAULT '[]'    -- JSON array of strings
);
CREATE INDEX IF NOT EXISTS idx_organizer_items_collection ON organizer_items(collection, id);
-- history.annotate: an exchange's highlight colour and note; a row never has both empty.
CREATE TABLE IF NOT EXISTS annotations (
  id      TEXT PRIMARY KEY,               -- exchange id
  hl      TEXT NOT NULL DEFAULT '',
  note    TEXT NOT NULL DEFAULT '',
  updated INTEGER NOT NULL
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
        let has_cursor: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('jobs') WHERE name='cursor'")?
            .exists([])?;
        if !has_cursor {
            conn.execute_batch("ALTER TABLE jobs ADD COLUMN cursor TEXT NOT NULL DEFAULT ''")?;
        }
        let has_raw_response: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('oast_hits') WHERE name='raw_response'")?
            .exists([])?;
        if !has_raw_response {
            conn.execute_batch(
                "ALTER TABLE oast_hits ADD COLUMN raw_response TEXT NOT NULL DEFAULT ''",
            )?;
        }
        let has_probe_threshold: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('oast_probes') WHERE name='threshold'")?
            .exists([])?;
        if !has_probe_threshold {
            conn.execute_batch(
                "ALTER TABLE oast_probes ADD COLUMN threshold TEXT NOT NULL DEFAULT ''",
            )?;
        }
        let has_probe_short: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('oast_probes') WHERE name='short'")?
            .exists([])?;
        if !has_probe_short {
            conn.execute_batch(
                "ALTER TABLE oast_probes ADD COLUMN short INTEGER NOT NULL DEFAULT 0",
            )?;
        }
        let has_probe_url: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('oast_probes') WHERE name='url'")?
            .exists([])?;
        if !has_probe_url {
            conn.execute_batch("ALTER TABLE oast_probes ADD COLUMN url TEXT NOT NULL DEFAULT ''")?;
        }
        let has_probe_file: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('oast_probes') WHERE name='file'")?
            .exists([])?;
        if !has_probe_file {
            conn.execute_batch("ALTER TABLE oast_probes ADD COLUMN file TEXT NOT NULL DEFAULT ''")?;
        }
        let has_hit_source: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('oast_hits') WHERE name='source'")?
            .exists([])?;
        if !has_hit_source {
            conn.execute_batch(
                "ALTER TABLE oast_hits ADD COLUMN source TEXT NOT NULL DEFAULT 'session'",
            )?;
        }
        for (col, ddl) in [
            (
                "color",
                "ALTER TABLE organizer_items ADD COLUMN color TEXT NOT NULL DEFAULT ''",
            ),
            (
                "tags",
                "ALTER TABLE organizer_items ADD COLUMN tags TEXT NOT NULL DEFAULT '[]'",
            ),
        ] {
            let has: bool = conn
                .prepare("SELECT 1 FROM pragma_table_info('organizer_items') WHERE name=?")?
                .exists([col])?;
            if !has {
                conn.execute_batch(ddl)?;
            }
        }
        // Running jobs died with the last daemon; paused ones stay paused (job.resume).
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

    pub(crate) fn kv_del(&self, k: &str) -> Result<(), CallError> {
        self.conn()
            .execute("DELETE FROM kv WHERE k=?", params![k])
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

    /// Records sessions' budget links `(id, parent, cap)` (at open/startup): the parent is fixed
    /// by the first record, and an existing cap is never cleared or relaxed by a reopened handle.
    pub(crate) fn budget_link(
        &self,
        links: &[(String, String, Option<i64>)],
    ) -> Result<(), CallError> {
        let mut c = self.conn();
        let tx = c.transaction().map_err(db_err)?;
        for (id, parent, cap) in links {
            tx.execute(LINK, params![id, parent, cap]).map_err(db_err)?;
        }
        tx.commit().map_err(db_err)
    }

    /// Updates a live session's own recorded budget cap (explicit `session.set budget.requests=...`);
    /// ancestor links still preserve their recorded caps.
    pub(crate) fn budget_set_cap(
        &self,
        links: &[(String, String, Option<i64>)],
    ) -> Result<(), CallError> {
        let mut c = self.conn();
        let tx = c.transaction().map_err(db_err)?;
        if let Some((first, rest)) = links.split_first() {
            tx.execute(LINK_SET_CAP, params![&first.0, &first.1, &first.2])
                .map_err(db_err)?;
            for (id, parent, cap) in rest {
                tx.execute(LINK, params![id, parent, cap]).map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)
    }

    /// Spends `n` requests for the caller and every ancestor, all or none. `live` is the chain
    /// of live sessions as `(id, parent, cap)`, caller first; it is recorded, so the walk
    /// continues through ancestors that have since closed or expired, along the parents first
    /// recorded. Fails closed: a database error, an ancestor with no recorded budget, or a
    /// cyclic or over-deep ([`MAX_CHAIN`]) chain refuses the send.
    pub(crate) fn budget_spend(
        &self,
        live: &[(String, String, Option<i64>)],
        n: i64,
    ) -> Result<(), BudgetErr> {
        let db = |e: rusqlite::Error| BudgetErr::Db(e.to_string());
        let mut c = self.conn();
        let tx = c.transaction().map_err(db)?;
        let mut chain: Vec<(String, Option<i64>)> = Vec::with_capacity(live.len());
        for (id, parent, cap) in live {
            tx.execute(LINK, params![id, parent, cap]).map_err(db)?;
            let eff_cap: Option<i64> = tx
                .query_row(
                    "SELECT cap FROM budget_chain WHERE session=?",
                    params![id],
                    |r| r.get(0),
                )
                .map_err(db)?;
            chain.push((id.clone(), eff_cap));
        }
        let mut next = match live.last() {
            Some((id, _, _)) => tx
                .query_row(
                    "SELECT parent FROM budget_chain WHERE session=?",
                    params![id],
                    |r| r.get::<_, String>(0),
                )
                .map_err(db)?,
            None => String::new(),
        };
        while !next.is_empty() {
            if chain.len() >= MAX_CHAIN || chain.iter().any(|(id, _)| *id == next) {
                return Err(BudgetErr::Db(format!(
                    "the session chain above {next} is cyclic or deeper than {MAX_CHAIN}"
                )));
            }
            let Some((parent, cap)) = tx
                .query_row(
                    "SELECT parent,cap FROM budget_chain WHERE session=?",
                    params![next],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?)),
                )
                .optional()
                .map_err(db)?
            else {
                return Err(BudgetErr::Db(format!(
                    "ancestor session {next} has no recorded budget"
                )));
            };
            chain.push((std::mem::replace(&mut next, parent), cap));
        }
        for (id, cap) in &chain {
            if let Some(cap) = cap {
                let sent: i64 = tx
                    .query_row(
                        "SELECT sent FROM budget_spent WHERE session=?",
                        params![id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(db)?
                    .unwrap_or(0);
                if sent.checked_add(n).is_none_or(|t| t > *cap) {
                    return Err(BudgetErr::Exhausted {
                        session: id.clone(),
                        sent,
                        cap: *cap,
                    });
                }
            }
        }
        for (id, _) in &chain {
            tx.execute(
                "INSERT INTO budget_spent(session,sent) VALUES(?1,?2) ON CONFLICT(session) DO UPDATE SET sent=sent+?2",
                params![id, n],
            )
            .map_err(db)?;
        }
        tx.commit().map_err(db)
    }
}

/// Why [`StateDb::budget_spend`] refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BudgetErr {
    /// `session`'s cap would be passed.
    Exhausted {
        session: String,
        sent: i64,
        cap: i64,
    },
    Db(String),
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

/// Most sessions in one budget chain.
pub(crate) const MAX_CHAIN: usize = 256;

/// Records a budget link: the parent is fixed by the first record, and an existing cap is never
/// wiped to `NULL` or weakened by reopening a closed/expired session handle.
const LINK: &str = "INSERT INTO budget_chain(session,parent,cap) VALUES(?1,?2,?3) ON CONFLICT(session) DO UPDATE SET cap = CASE WHEN budget_chain.cap IS NULL THEN excluded.cap WHEN excluded.cap IS NULL THEN budget_chain.cap ELSE MIN(budget_chain.cap, excluded.cap) END";

/// Explicit cap update from `session.set budget.requests=...` on a live session.
const LINK_SET_CAP: &str = "INSERT INTO budget_chain(session,parent,cap) VALUES(?1,?2,?3) ON CONFLICT(session) DO UPDATE SET cap=excluded.cap";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_parent_closed_before_any_send_still_caps_its_child() {
        let s = db("closedfirst");
        s.budget_link(&[link("c", "p", None), link("p", "", Some(1))])
            .expect("link");
        s.budget_spend(&[link("c", "p", None)], 1).expect("first");
        assert_eq!(
            s.budget_spend(&[link("c", "p", None)], 1),
            Err(BudgetErr::Exhausted {
                session: "p".to_owned(),
                sent: 1,
                cap: 1
            })
        );
    }

    #[test]
    fn a_deep_chain_is_capped_by_its_root() {
        let s = db("deep");
        let mut links = vec![link("s0", "", Some(1))];
        for i in 1..40 {
            links.push(link(&format!("s{i}"), &format!("s{}", i - 1), None));
        }
        s.budget_link(&links).expect("link");
        s.budget_spend(&[link("s39", "s38", None)], 1)
            .expect("first");
        match s.budget_spend(&[link("s39", "s38", None)], 1) {
            Err(BudgetErr::Exhausted { session, .. }) => assert_eq!(session, "s0"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_reopened_session_keeps_its_recorded_parent() {
        let s = db("reopen");
        s.budget_spend(&[link("c", "p", None), link("p", "", Some(1))], 1)
            .expect("first");
        assert!(matches!(
            s.budget_spend(&[link("c", "", None)], 1),
            Err(BudgetErr::Exhausted { ref session, .. }) if session == "p"
        ));
    }

    #[test]
    fn a_cyclic_deep_or_broken_chain_refuses() {
        let s = db("broken");
        s.budget_link(&[link("a", "b", None), link("b", "a", None)])
            .expect("link");
        assert!(matches!(
            s.budget_spend(&[link("a", "b", None)], 1),
            Err(BudgetErr::Db(_))
        ));
        let mut links = Vec::new();
        for i in 0..=MAX_CHAIN {
            links.push(link(&format!("l{i}"), &format!("l{}", i + 1), None));
        }
        links.push(link(&format!("l{}", MAX_CHAIN + 1), "", None));
        s.budget_link(&links).expect("link");
        assert!(matches!(
            s.budget_spend(&[link("l0", "l1", None)], 1),
            Err(BudgetErr::Db(_))
        ));
        assert!(matches!(
            s.budget_spend(&[link("x", "gone", None)], 1),
            Err(BudgetErr::Db(_))
        ));
        assert_eq!(s.budget_sent("a"), 0);
    }

    fn db(name: &str) -> StateDb {
        let dir = std::env::temp_dir().join(format!("kage-state-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        StateDb::open(&dir.join("state.sqlite")).expect("open")
    }

    fn link(id: &str, parent: &str, cap: Option<i64>) -> (String, String, Option<i64>) {
        (id.to_owned(), parent.to_owned(), cap)
    }

    #[test]
    fn a_saturated_cap_still_runs_out() {
        let s = db("max");
        s.conn()
            .execute(
                "INSERT INTO budget_spent(session,sent) VALUES('a',?)",
                params![i64::MAX],
            )
            .expect("seed");
        assert!(matches!(
            s.budget_spend(&[link("a", "", Some(i64::MAX))], 1),
            Err(BudgetErr::Exhausted { .. })
        ));
    }

    #[test]
    fn a_closed_parent_still_caps_its_child() {
        let s = db("chain");
        s.budget_spend(&[link("c", "p", None), link("p", "", Some(1))], 1)
            .expect("first send");
        // The parent is gone from the live sessions; its recorded cap still applies.
        let err = s
            .budget_spend(&[link("c", "p", None)], 1)
            .expect_err("capped");
        assert_eq!(
            err,
            BudgetErr::Exhausted {
                session: "p".to_owned(),
                sent: 1,
                cap: 1
            }
        );
        assert_eq!(s.budget_sent("c"), 1, "all or nothing");
    }

    #[test]
    fn reopening_closed_parent_never_wipes_its_cap() {
        let s = db("reopen_cap");
        s.budget_set_cap(&[link("p", "", Some(1))])
            .expect("set cap");
        s.budget_link(&[link("c", "p", None)]).expect("link child");
        // Simulates reopening closed parent handle with empty settings (cap = None).
        s.budget_link(&[link("p", "", None)])
            .expect("reopen parent");
        s.budget_spend(&[link("c", "p", None), link("p", "", None)], 1)
            .expect("first send");
        let err = s
            .budget_spend(&[link("c", "p", None), link("p", "", None)], 1)
            .expect_err("cap must remain enforced");
        assert_eq!(
            err,
            BudgetErr::Exhausted {
                session: "p".to_owned(),
                sent: 1,
                cap: 1
            }
        );
    }
}

//! Background jobs: rows in `state.sqlite` (`jobs`, `job_rows`), live handles for cancel and
//! wait, and the anomaly ranking of result rows.

use std::collections::HashMap;
use std::sync::Mutex;

use kage_intruder::CancellationToken;
use kage_script::CallError;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::state::{StateDb, db_err};
use crate::util::now;

/// A running job's controls.
#[derive(Clone)]
pub(crate) struct Live {
    pub cancel: CancellationToken,
    pub done: watch::Receiver<bool>,
}

/// One result row.
#[derive(Debug, Clone, Default)]
pub(crate) struct Row {
    pub words: String,
    pub label: String,
    pub status: i64,
    pub length: i64,
    pub wc: i64,
    pub lc: i64,
    pub ttfb_us: i64,
    pub error: String,
    pub exchange: String,
    pub extra: String,
}

#[derive(Default)]
pub(crate) struct Jobs {
    live: Mutex<HashMap<i64, (Live, watch::Sender<bool>)>>,
}

impl Jobs {
    /// Registers a job row and its live handle.
    pub(crate) fn create(
        &self,
        db: &StateDb,
        kind: &str,
        session: &str,
        label: &str,
        planned: i64,
        spec: &Value,
    ) -> Result<(i64, Live), CallError> {
        let c = db.conn();
        c.execute(
            "INSERT INTO jobs(kind,session,label,state,planned,created,spec) VALUES(?,?,?,'running',?,?,?)",
            params![kind, session, label, planned, now(), spec.to_string()],
        )
        .map_err(db_err)?;
        let id = c.last_insert_rowid();
        drop(c);
        let (tx, rx) = watch::channel(false);
        let live = Live {
            cancel: CancellationToken::new(),
            done: rx,
        };
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, (live.clone(), tx));
        Ok((id, live))
    }

    pub(crate) fn live(&self, id: i64) -> Option<Live> {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .map(|(l, _)| l.clone())
    }

    /// Running jobs (for `active_work` and idle exit).
    pub(crate) fn running(&self) -> Vec<i64> {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect()
    }

    /// Cancels every running job (daemon shutdown).
    pub(crate) fn cancel_all(&self) {
        for (l, _) in self.live.lock().unwrap_or_else(|e| e.into_inner()).values() {
            l.cancel.cancel();
        }
    }

    /// Ends a job: final state, error and result, then wakes waiters.
    pub(crate) fn finish(&self, db: &StateDb, id: i64, state: &str, error: &str, result: &Value) {
        let _ = db.conn().execute(
            "UPDATE jobs SET state=?2, error=?3, result=?4, finished=?5 WHERE id=?1",
            params![id, state, error, result.to_string(), now()],
        );
        if let Some((_, tx)) = self
            .live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id)
        {
            let _ = tx.send(true);
        }
    }
}

pub(crate) fn add_row(db: &StateDb, job: i64, r: &Row) {
    let c = db.conn();
    let n: i64 = c
        .query_row("SELECT done FROM jobs WHERE id=?", params![job], |x| {
            x.get(0)
        })
        .unwrap_or(0)
        + 1;
    let _ = c.execute(
        "INSERT OR REPLACE INTO job_rows(job,n,words,label,status,length,wc,lc,ttfb_us,error,exchange,extra) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        params![job, n, r.words, r.label, r.status, r.length, r.wc, r.lc, r.ttfb_us, r.error, r.exchange, r.extra],
    );
    let _ = c.execute("UPDATE jobs SET done=?2 WHERE id=?1", params![job, n]);
}

/// The job summary row.
pub(crate) fn get(db: &StateDb, id: i64) -> Result<Option<Value>, CallError> {
    db.conn()
        .query_row(
            "SELECT id,kind,session,label,state,planned,done,created,finished,error,result FROM jobs WHERE id=?",
            params![id],
            job_json,
        )
        .optional()
        .map_err(db_err)
}

fn job_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let id: i64 = r.get(0)?;
    let result: String = r.get(10)?;
    Ok(json!({
        "job": format!("kage://job/{id}"),
        "id": id,
        "kind": r.get::<_, String>(1)?,
        "session": r.get::<_, String>(2)?,
        "label": r.get::<_, String>(3)?,
        "state": r.get::<_, String>(4)?,
        "planned": r.get::<_, i64>(5)?,
        "done": r.get::<_, i64>(6)?,
        "created": r.get::<_, i64>(7)?,
        "finished": r.get::<_, i64>(8)?,
        "error": r.get::<_, String>(9)?,
        "result": serde_json::from_str::<Value>(&result).unwrap_or(Value::Null),
    }))
}

pub(crate) fn list(db: &StateDb, limit: usize) -> Result<Vec<Value>, CallError> {
    let c = db.conn();
    let mut stmt = c
        .prepare("SELECT id,kind,session,label,state,planned,done,created,finished,error,'null' FROM jobs ORDER BY id DESC LIMIT ?")
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![limit as i64], job_json)
        .map_err(db_err)?;
    rows.collect::<rusqlite::Result<_>>().map_err(db_err)
}

/// A ranked row.
#[derive(Debug, Clone)]
pub(crate) struct Ranked {
    pub n: i64,
    pub row: Row,
    pub anomaly: f64,
}

fn median(mut v: Vec<i64>) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_unstable();
    v[v.len() / 2] as f64
}

/// Most rows [`ranked`] loads (and scores) of one job.
pub(crate) const MAX_RANKED: usize = 200_000;

/// All rows of a job with anomaly scores: a status other than the most common one weighs 2,
/// an error 1, plus relative deviations of length and word count from their medians.
pub(crate) fn ranked(db: &StateDb, job: i64) -> Result<Vec<Ranked>, CallError> {
    let c = db.conn();
    let mut stmt = c
        .prepare("SELECT n,words,label,status,length,wc,lc,ttfb_us,error,exchange,extra FROM job_rows WHERE job=? ORDER BY n LIMIT ?2")
        .map_err(db_err)?;
    let rows: Vec<(i64, Row)> = stmt
        .query_map(params![job, MAX_RANKED as i64], |r| {
            Ok((
                r.get(0)?,
                Row {
                    words: r.get(1)?,
                    label: r.get(2)?,
                    status: r.get(3)?,
                    length: r.get(4)?,
                    wc: r.get(5)?,
                    lc: r.get(6)?,
                    ttfb_us: r.get(7)?,
                    error: r.get(8)?,
                    exchange: r.get(9)?,
                    extra: r.get(10)?,
                },
            ))
        })
        .map_err(db_err)?
        .collect::<rusqlite::Result<_>>()
        .map_err(db_err)?;
    drop(stmt);
    drop(c);
    let mut counts: HashMap<i64, usize> = HashMap::new();
    for (_, r) in &rows {
        *counts.entry(r.status).or_default() += 1;
    }
    let mode = counts
        .into_iter()
        .max_by_key(|(s, n)| (*n, -*s))
        .map_or(0, |(s, _)| s);
    let ml = median(rows.iter().map(|(_, r)| r.length).collect());
    let mw = median(rows.iter().map(|(_, r)| r.wc).collect());
    Ok(rows
        .into_iter()
        .map(|(n, row)| {
            let mut a = 0.0;
            if row.status != mode {
                a += 2.0;
            }
            if !row.error.is_empty() {
                a += 1.0;
            }
            a += ((row.length as f64 - ml).abs() / ml.max(1.0)).min(5.0);
            a += ((row.wc as f64 - mw).abs() / mw.max(1.0)).min(5.0);
            Ranked {
                n,
                row,
                anomaly: (a * 1000.0).round() / 1000.0,
            }
        })
        .collect())
}

/// Rows scoring at least this are counted as anomalies in summaries.
pub(crate) const ANOMALY_AT: f64 = 1.0;

pub(crate) fn ranked_json(r: &Ranked) -> Value {
    let mut v = json!({"n": r.n, "words": r.row.words, "status": r.row.status, "len": r.row.length, "wc": r.row.wc, "ms": r.row.ttfb_us / 1000, "anomaly": r.anomaly});
    if !r.row.label.is_empty() {
        v["label"] = json!(r.row.label);
    }
    if !r.row.error.is_empty() {
        v["error"] = json!(r.row.error);
    }
    if !r.row.exchange.is_empty() {
        v["x"] = json!(r.row.exchange);
    }
    if !r.row.extra.is_empty() {
        v["extra"] = serde_json::from_str(&r.row.extra).unwrap_or(json!(r.row.extra));
    }
    v
}

/// Records the `job.start` arguments of a job (for `job.restart`).
pub(crate) fn set_args(db: &StateDb, id: i64, args: &Value) {
    let _ = db.conn().execute(
        "UPDATE jobs SET args=? WHERE id=?",
        params![args.to_string(), id],
    );
}

/// The `job.start` arguments of a job; `None` when it has none recorded.
pub(crate) fn args(db: &StateDb, id: i64) -> Result<Option<Value>, CallError> {
    let raw: Option<String> = db
        .conn()
        .query_row("SELECT args FROM jobs WHERE id=?", params![id], |r| {
            r.get(0)
        })
        .optional()
        .map_err(db_err)?;
    match raw {
        None => Err(CallError::not_found(format!("no job {id}"))),
        Some(s) if s.is_empty() => Ok(None),
        Some(s) => Ok(serde_json::from_str(&s).ok()),
    }
}

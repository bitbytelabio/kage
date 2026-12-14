//! Background jobs: rows in `state.sqlite` (`jobs`, `job_rows`), live handles for cancel and
//! wait, and the anomaly ranking of result rows.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kage_intruder::CancellationToken;
use kage_script::CallError;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::state::{StateDb, db_err};
use crate::util::now;

/// Pause and cancel controls of a running job, shared with every request it sends.
pub(crate) struct JobCtl {
    pub id: i64,
    pub cancel: CancellationToken,
    /// The resource pool its requests go through.
    pub pool: String,
    paused: watch::Sender<bool>,
    /// Time spent paused so far, and since when it is paused now.
    clock: Mutex<(Duration, Option<std::time::Instant>)>,
}

impl JobCtl {
    fn new(id: i64, cancel: CancellationToken, pool: &str) -> Self {
        Self {
            id,
            cancel,
            pool: pool.to_owned(),
            paused: watch::Sender::new(false),
            clock: Mutex::new((Duration::ZERO, None)),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(id: i64) -> Self {
        Self::new(id, CancellationToken::new(), "default")
    }

    pub(crate) fn is_paused(&self) -> bool {
        *self.paused.borrow()
    }

    pub(crate) fn set_paused(&self, p: bool) {
        {
            let mut c = self.clock.lock().unwrap_or_else(|e| e.into_inner());
            if p && c.1.is_none() {
                c.1 = Some(std::time::Instant::now());
            } else if !p && let Some(since) = c.1.take() {
                c.0 += since.elapsed();
            }
        }
        self.paused.send_replace(p);
    }

    /// Time the job spent paused (so far); wall-clock deadlines move by it.
    pub(crate) fn paused_for(&self) -> Duration {
        let c = self.clock.lock().unwrap_or_else(|e| e.into_inner());
        c.0 + c.1.map_or(Duration::ZERO, |s| s.elapsed())
    }

    /// Watches the paused flag (an intruder run stops taking requests while it is `true`).
    pub(crate) fn subscribe(&self) -> watch::Receiver<bool> {
        self.paused.subscribe()
    }

    /// Waits while the job is paused; a cancelled job is an error, also when the cancel
    /// lifted the pause (`job.cancel` unpauses).
    pub(crate) async fn gate(&self) -> Result<(), CallError> {
        let cancelled = || {
            CallError::new(
                "cancelled",
                format!("job {} cancelled", self.id),
                kage_rpc::exit::CANCELLED,
            )
        };
        let mut rx = self.paused.subscribe();
        loop {
            if self.cancel.is_cancelled() {
                return Err(cancelled());
            }
            if !*rx.borrow_and_update() {
                return Ok(());
            }
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Err(cancelled()),
                // The sender lives as long as `self`.
                _ = rx.changed() => {}
            }
        }
    }

    /// [`Self::gate`] for blocking threads (polls every 100 ms).
    pub(crate) fn gate_blocking(&self) -> Result<(), String> {
        loop {
            if self.cancel.is_cancelled() {
                return Err("cancelled".to_owned());
            }
            if !self.is_paused() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// A running job's controls.
#[derive(Clone)]
pub(crate) struct Live {
    pub cancel: CancellationToken,
    pub done: watch::Receiver<bool>,
    pub ctl: Arc<JobCtl>,
}

/// What a resumed job continues from: its id and new live handle, the rows it already has
/// (their `words` or `label` keys, by kind), their count, and its saved cursor.
pub(crate) struct Resume {
    pub id: i64,
    pub live: Live,
    pub done: HashSet<String>,
    pub done_count: i64,
    pub cursor: Option<Value>,
}

impl Resume {
    /// The job a starter runs as: the resumed one, else a new one from `create` (nothing
    /// done yet).
    pub(crate) fn or_new(
        resume: Option<Self>,
        create: impl FnOnce() -> Result<(i64, Live), CallError>,
    ) -> Result<Self, CallError> {
        if let Some(r) = resume {
            return Ok(r);
        }
        let (id, live) = create()?;
        Ok(Self {
            id,
            live,
            done: HashSet::new(),
            done_count: 0,
            cursor: None,
        })
    }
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
    /// Set by [`Self::cancel_all`]: jobs cancelled now stay resumable.
    shutting_down: AtomicBool,
}

impl Jobs {
    /// Registers a job row and its live handle.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create(
        &self,
        db: &StateDb,
        kind: &str,
        session: &str,
        label: &str,
        planned: i64,
        spec: &Value,
        pool: &str,
    ) -> Result<(i64, Live), CallError> {
        let c = db.conn();
        c.execute(
            "INSERT INTO jobs(kind,session,label,state,planned,created,spec) VALUES(?,?,?,'running',?,?,?)",
            params![kind, session, label, planned, now(), spec.to_string()],
        )
        .map_err(db_err)?;
        let id = c.last_insert_rowid();
        drop(c);
        Ok((id, self.register(id, pool)))
    }

    fn register(&self, id: i64, pool: &str) -> Live {
        let mut map = self.live.lock().unwrap_or_else(|e| e.into_inner());
        Self::register_locked(&mut map, id, pool)
    }

    fn register_locked(
        map: &mut HashMap<i64, (Live, watch::Sender<bool>)>,
        id: i64,
        pool: &str,
    ) -> Live {
        let (tx, rx) = watch::channel(false);
        let cancel = CancellationToken::new();
        let live = Live {
            ctl: Arc::new(JobCtl::new(id, cancel.clone(), pool)),
            cancel,
            done: rx,
        };
        map.insert(id, (live.clone(), tx));
        live
    }

    /// Pauses a running job: its requests wait at their gate until resumed.
    pub(crate) fn pause(&self, db: &StateDb, id: i64) -> Result<(), CallError> {
        let map = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let Some((live, _)) = map.get(&id) else {
            return Err(CallError::usage(format!("job {id} is not running")));
        };
        // Pausing again changes nothing.
        if live.ctl.is_paused() {
            return Ok(());
        }
        // Uniform lock order (`self.live` -> `db.conn()`): serialize DB state and `JobCtl`.
        let c = db.conn();
        let changed = c
            .execute(
                "UPDATE jobs SET state='paused' WHERE id=? AND state='running'",
                params![id],
            )
            .map_err(db_err)?;
        if changed == 1 {
            live.ctl.set_paused(true);
            return Ok(());
        }
        let already_paused = c
            .query_row("SELECT state FROM jobs WHERE id=?", params![id], |r| {
                r.get::<_, String>(0)
            })
            .optional()
            .map_err(db_err)?
            .is_some_and(|s| s == "paused");
        if already_paused {
            live.ctl.set_paused(true);
            return Ok(());
        }
        Err(CallError::usage(format!("job {id} is not running")))
    }

    /// Unpauses a live job; `false` when the job is not live.
    pub(crate) fn resume_live(&self, db: &StateDb, id: i64) -> bool {
        let map = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let Some((live, _)) = map.get(&id) else {
            return false;
        };
        let _ = db.conn().execute(
            "UPDATE jobs SET state='running' WHERE id=? AND state='paused'",
            params![id],
        );
        live.ctl.set_paused(false);
        true
    }

    /// Takes a paused or interrupted job row back to running, with a new live handle.
    pub(crate) fn adopt(&self, db: &StateDb, id: i64, pool: &str) -> Result<Live, CallError> {
        let mut map = self.live.lock().unwrap_or_else(|e| e.into_inner());
        if map.contains_key(&id) {
            return Err(CallError::usage(format!(
                "job {id} is not paused or interrupted"
            )));
        }
        let n = db
            .conn()
            .execute(
                "UPDATE jobs SET state='running', finished=0, error='' WHERE id=? AND state IN ('paused','interrupted')",
                params![id],
            )
            .map_err(db_err)?;
        if n == 0 {
            return Err(CallError::usage(format!(
                "job {id} is not paused or interrupted"
            )));
        }
        Ok(Self::register_locked(&mut map, id, pool))
    }

    /// Undoes [`Self::adopt`] when the job could not start: back to `state`, no live handle.
    pub(crate) fn abandon(&self, db: &StateDb, id: i64, state: &str) {
        let removed = {
            let mut map = self.live.lock().unwrap_or_else(|e| e.into_inner());
            let _ = db.conn().execute(
                "UPDATE jobs SET state=?2, finished=?3 WHERE id=?1",
                params![id, state, now()],
            );
            map.remove(&id)
        };
        if let Some((_, tx)) = removed {
            let _ = tx.send(true);
        }
    }

    pub(crate) fn live(&self, id: i64) -> Option<Live> {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .map(|(l, _)| l.clone())
    }

    /// Live jobs, paused ones included (for idle exit and progress).
    pub(crate) fn running(&self) -> Vec<i64> {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect()
    }

    /// Live jobs that are not paused: a paused job resumes after a restart, so it does not
    /// hold a shutdown back.
    pub(crate) fn active(&self) -> Vec<i64> {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, (l, _))| !l.ctl.is_paused())
            .map(|(id, _)| *id)
            .collect()
    }

    /// Pools that live jobs send through.
    pub(crate) fn pools_in_use(&self) -> HashSet<String> {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|(l, _)| l.ctl.pool.clone())
            .collect()
    }

    /// Cancels every running job (daemon shutdown); they end `paused` or `interrupted`.
    /// Returns each live job's `done` receiver so shutdown can await finalization.
    pub(crate) fn cancel_all(&self) -> Vec<watch::Receiver<bool>> {
        self.shutting_down.store(true, Ordering::Relaxed);
        let map = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let mut dones = Vec::with_capacity(map.len());
        for (l, _) in map.values() {
            dones.push(l.done.clone());
            l.cancel.cancel();
        }
        dones
    }

    /// Ends a job in `state.sqlite` and returns the effective final state together with a
    /// drop guard that wakes `done` waiters once post-finish work (ranking, `job-done` event)
    /// completes. A job cancelled by shutdown ends `paused` or `interrupted`, both resumable.
    pub(crate) fn finish(
        &self,
        db: &StateDb,
        id: i64,
        state: &str,
        error: &str,
        result: &Value,
    ) -> (String, FinishNotify) {
        let (final_state, removed) = {
            let mut map = self.live.lock().unwrap_or_else(|e| e.into_inner());
            let state = if state == "cancelled" && self.shutting_down.load(Ordering::Relaxed) {
                let paused = map.get(&id).is_some_and(|(l, _)| l.ctl.is_paused());
                if paused { "paused" } else { "interrupted" }
            } else {
                state
            };
            let _ = db.conn().execute(
                "UPDATE jobs SET state=?2, error=?3, result=?4, finished=?5 WHERE id=?1",
                params![id, state, error, result.to_string(), now()],
            );
            (state.to_owned(), map.remove(&id))
        };
        (
            final_state,
            FinishNotify {
                tx: removed.map(|(_, tx)| tx),
            },
        )
    }
}

/// Signals a finished job's `done` watch channel on drop so shutdown awaits `job-done` event
/// persistence without risking a permanent hang on unwind.
pub(crate) struct FinishNotify {
    tx: Option<watch::Sender<bool>>,
}

impl Drop for FinishNotify {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(true);
        }
    }
}

/// Appends a row to a job; returns its `n`.
pub(crate) fn add_row(db: &StateDb, job: i64, r: &Row) -> i64 {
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
    n
}

/// Records the requests row `n` of a scan job sent.
pub(crate) fn add_sent(db: &StateDb, job: i64, n: i64, items: &[Value]) {
    let _ = db.conn().execute(
        "INSERT OR REPLACE INTO job_sent(job,n,items) VALUES(?,?,?)",
        params![job, n, Value::from(items).to_string()],
    );
}

/// The requests row `n` of a scan job sent (empty when none were recorded).
pub(crate) fn sent(db: &StateDb, job: i64, n: i64) -> Result<Value, CallError> {
    let items: Option<String> = db
        .conn()
        .query_row(
            "SELECT items FROM job_sent WHERE job=? AND n=?",
            params![job, n],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?;
    Ok(items
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!([])))
}

/// The `words` or `label` values of a job's rows: the work a resumed job skips.
pub(crate) fn done_keys(db: &StateDb, job: i64, col: &'static str) -> HashSet<String> {
    debug_assert!(
        matches!(col, "words" | "label"),
        "the column is spliced into SQL"
    );
    let c = db.conn();
    let Ok(mut stmt) = c.prepare(&format!("SELECT {col} FROM job_rows WHERE job=?")) else {
        return HashSet::new();
    };
    stmt.query_map(params![job], |r| r.get::<_, String>(0))
        .map(|rows| rows.filter_map(Result::ok).collect())
        .unwrap_or_default()
}

/// The `label` of a job's row whose `words` is `words`.
pub(crate) fn row_label(db: &StateDb, job: i64, words: &str) -> Option<String> {
    db.conn()
        .query_row(
            "SELECT label FROM job_rows WHERE job=? AND words=? LIMIT 1",
            params![job, words],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
}

/// The number of rows a job has.
pub(crate) fn done_count(db: &StateDb, job: i64) -> i64 {
    db.conn()
        .query_row("SELECT done FROM jobs WHERE id=?", params![job], |r| {
            r.get(0)
        })
        .unwrap_or(0)
}

/// Saves where a job is (a crawl's frontier), for resume.
pub(crate) fn set_cursor(db: &StateDb, id: i64, cursor: &Value) {
    let _ = db.conn().execute(
        "UPDATE jobs SET cursor=? WHERE id=?",
        params![cursor.to_string(), id],
    );
}

/// The cursor [`set_cursor`] saved; `None` when there is none.
pub(crate) fn cursor(db: &StateDb, id: i64) -> Option<Value> {
    let raw: String = db
        .conn()
        .query_row("SELECT cursor FROM jobs WHERE id=?", params![id], |r| {
            r.get(0)
        })
        .ok()?;
    serde_json::from_str(&raw).ok()
}

/// The spec a job was started with.
pub(crate) fn spec(db: &StateDb, id: i64) -> Option<Value> {
    let raw: String = db
        .conn()
        .query_row("SELECT spec FROM jobs WHERE id=?", params![id], |r| {
            r.get(0)
        })
        .ok()?;
    serde_json::from_str(&raw).ok()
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
    let mut v = json!({"n": r.n, "words": r.row.words, "status": r.row.status, "len": r.row.length, "wc": r.row.wc, "lc": r.row.lc, "ms": r.row.ttfb_us / 1000, "anomaly": r.anomaly});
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

#[cfg(test)]
mod tests {
    use super::*;

    fn db(name: &str) -> StateDb {
        let dir = std::env::temp_dir().join(format!("kage-jobs-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        StateDb::open(&dir.join("state.sqlite")).expect("open")
    }

    fn state(db: &StateDb, id: i64) -> String {
        get(db, id).expect("get").expect("row")["state"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    #[test]
    fn the_pause_clock_counts_only_paused_time() {
        let c = JobCtl::for_test(1);
        c.set_paused(true);
        std::thread::sleep(Duration::from_millis(30));
        c.set_paused(false);
        let a = c.paused_for();
        assert!(a >= Duration::from_millis(30), "{a:?}");
        std::thread::sleep(Duration::from_millis(10));
        assert_eq!(c.paused_for(), a);
        c.set_paused(true);
        c.set_paused(true);
        std::thread::sleep(Duration::from_millis(10));
        c.set_paused(false);
        assert!(c.paused_for() >= a + Duration::from_millis(10));
    }

    #[test]
    fn pausing_twice_stays_paused() {
        let db = db("pause2");
        let jobs = Jobs::default();
        let (id, live) = jobs
            .create(&db, "intruder", "s", "", 10, &json!({}), "default")
            .expect("create");
        jobs.pause(&db, id).expect("pause");
        jobs.pause(&db, id).expect("pause again");
        assert!(live.ctl.is_paused());
        assert_eq!(state(&db, id), "paused");
    }

    #[test]
    fn shutdown_keeps_paused_and_running_jobs_resumable() {
        let db = db("shutdown");
        let jobs = Jobs::default();
        let (paused, _) = jobs
            .create(&db, "intruder", "s", "", 10, &json!({}), "default")
            .expect("create");
        let (running, _) = jobs
            .create(&db, "intruder", "s", "", 10, &json!({}), "default")
            .expect("create");
        jobs.pause(&db, paused).expect("pause");
        assert_eq!(state(&db, paused), "paused");
        assert_eq!(
            jobs.active(),
            vec![running],
            "a paused job does not hold shutdown"
        );
        let dones = jobs.cancel_all();
        assert_eq!(dones.len(), 2);
        assert!(dones.iter().all(|rx| !*rx.borrow()));
        jobs.finish(&db, paused, "cancelled", "", &Value::Null);
        jobs.finish(&db, running, "cancelled", "", &Value::Null);
        assert!(dones.iter().all(|rx| *rx.borrow()));
        assert_eq!(state(&db, paused), "paused");
        assert_eq!(state(&db, running), "interrupted");
        let live = jobs.adopt(&db, paused, "default").expect("adopt");
        assert!(!live.ctl.is_paused());
        assert_eq!(state(&db, paused), "running");
        assert!(
            jobs.adopt(&db, paused, "default").is_err(),
            "a running job is not adopted twice"
        );
    }

    #[test]
    fn concurrent_pause_and_resume_keep_db_and_ctl_in_sync() {
        let db = db("pause-race");
        let jobs = Jobs::default();
        let (id, live) = jobs
            .create(&db, "intruder", "s", "", 10, &json!({}), "default")
            .expect("create");
        // Many concurrent pause calls must all succeed and leave both live.ctl and DB paused.
        std::thread::scope(|s| {
            for _ in 0..16 {
                s.spawn(|| jobs.pause(&db, id).expect("concurrent pause"));
            }
        });
        assert!(live.ctl.is_paused());
        assert_eq!(state(&db, id), "paused");

        // Interleaving pause and resume_live must never split-brain live.ctl vs DB state.
        std::thread::scope(|s| {
            let (jobs, db) = (&jobs, &db);
            for t in 0..8 {
                s.spawn(move || {
                    for i in 0..25 {
                        if (t + i) % 2 == 0 {
                            let _ = jobs.pause(db, id);
                        } else {
                            assert!(jobs.resume_live(db, id));
                        }
                    }
                });
            }
        });
        assert_eq!(live.ctl.is_paused(), state(&db, id) == "paused");
    }

    #[test]
    fn pause_reconciles_if_db_already_paused_and_never_unpauses() {
        let db = db("pause-db-paused");
        let jobs = Jobs::default();
        let (id, live) = jobs
            .create(&db, "intruder", "s", "", 10, &json!({}), "default")
            .expect("create");
        // Simulate DB already marked paused while live.ctl is still false.
        db.conn()
            .execute("UPDATE jobs SET state='paused' WHERE id=?", params![id])
            .expect("update");
        jobs.pause(&db, id).expect("idempotent pause");
        assert!(
            live.ctl.is_paused(),
            "must mark live.ctl paused, never false"
        );
        assert_eq!(state(&db, id), "paused");
    }

    #[tokio::test]
    async fn the_gate_waits_while_paused_and_fails_on_cancel() {
        let ctl = Arc::new(JobCtl::for_test(7));
        ctl.gate().await.expect("open gate");
        ctl.set_paused(true);
        let waiting = tokio::spawn({
            let ctl = Arc::clone(&ctl);
            async move { ctl.gate().await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished(), "a paused gate holds");
        ctl.set_paused(false);
        waiting.await.expect("join").expect("resumed gate opens");
        ctl.set_paused(true);
        ctl.cancel.cancel();
        assert_eq!(ctl.gate().await.expect_err("cancelled").code, "cancelled");
        assert_eq!(ctl.gate_blocking(), Err("cancelled".to_owned()));
    }

    #[test]
    fn finish_holds_done_signal_until_notify_drops_and_reports_shutdown_state() {
        let db = db("finish-notify");
        let jobs = Jobs::default();
        let (id, _live) = jobs
            .create(&db, "scan", "s", "", 5, &json!({}), "default")
            .expect("create");
        let dones = jobs.cancel_all();
        assert_eq!(dones.len(), 1);
        assert!(!*dones[0].borrow());

        let (final_state, notify) = jobs.finish(&db, id, "cancelled", "", &json!({}));
        assert_eq!(final_state, "interrupted");
        assert_eq!(state(&db, id), "interrupted");
        assert!(
            !*dones[0].borrow(),
            "done signal must wait until job-done event emits"
        );

        drop(notify);
        assert!(
            *dones[0].borrow(),
            "dropping FinishNotify must wake shutdown waiter"
        );
    }
}

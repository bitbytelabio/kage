//! Background full-text index writer (`ex_fts_pending` -> `ex_fts`).

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rusqlite::params;
use tracing::{error, info, warn};

use crate::store::sqlite_pool::{SqlitePool, row_string};

/// Pending FTS queue table (crash-safe: unindexed entries are resumed on next `Open`).
pub(crate) const FTS_PENDING_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS ex_fts_pending (\n  rowid   INTEGER PRIMARY KEY,\n  id      TEXT NOT NULL,\n  content TEXT NOT NULL\n);";
const FTS_WAIT_LIMIT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub(crate) struct FtsJob {
    pub rowid: i64,
    pub id: String,
}

struct QueueState {
    jobs: VecDeque<FtsJob>,
    queued: i64,
    done: i64,
    closed: bool,
}

use crate::store::WriteLock;

pub(crate) struct FtsQueue {
    db: SqlitePool,
    wmu: Arc<WriteLock>,
    state: Arc<(Mutex<QueueState>, Condvar)>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl FtsQueue {
    pub(crate) fn new(db: SqlitePool, wmu: Arc<WriteLock>) -> Arc<Self> {
        let state = Arc::new((
            Mutex::new(QueueState {
                jobs: VecDeque::new(),
                queued: 0,
                done: 0,
                closed: false,
            }),
            Condvar::new(),
        ));
        let q = Arc::new(Self {
            db,
            wmu,
            state,
            worker: Mutex::new(None),
        });
        let q_bg = Arc::clone(&q);
        let handle = thread::Builder::new()
            .name("kage-capture-fts".to_owned())
            .spawn(move || q_bg.run())
            .ok();
        *q.worker.lock().unwrap_or_else(|e| e.into_inner()) = handle;
        q
    }

    /// Re-queues any rows committed to `ex_fts_pending` before a previous shutdown/crash.
    pub(crate) fn resume(&self) {
        let jobs = self.db.with_conn(|c| {
            let mut stmt = c.prepare("SELECT rowid, id FROM ex_fts_pending ORDER BY rowid")?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let rowid: i64 = r.get(0)?;
                let id = row_string(r, 1)?;
                out.push(FtsJob { rowid, id });
            }
            Ok(out)
        });
        match jobs {
            Ok(list) => {
                if !list.is_empty() {
                    info!(
                        count = list.len(),
                        "[traffic] indexing exchanges left unindexed by the last run"
                    );
                }
                for j in list {
                    self.add(j);
                }
            }
            Err(err) => {
                error!(err = %err, "[traffic] failed to read pending full-text entries");
            }
        }
    }

    pub(crate) fn add(&self, job: FtsJob) {
        let (lock, cvar) = &*self.state;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        if g.closed {
            return;
        }
        g.jobs.push_back(job);
        g.queued += 1;
        cvar.notify_all();
    }

    /// Waits until all jobs queued before this call are indexed, closed, or `FTS_WAIT_LIMIT` elapses.
    pub(crate) fn wait(&self) {
        let (lock, cvar) = &*self.state;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        let target = g.queued;
        if g.done >= target {
            return;
        }
        let deadline = Instant::now() + FTS_WAIT_LIMIT;
        while g.done < target && !g.closed {
            let now = Instant::now();
            if now >= deadline {
                warn!(
                    pending = target - g.done,
                    "[traffic] search ran before the full-text index caught up"
                );
                return;
            }
            let (next_g, timeout_res) = cvar
                .wait_timeout(g, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            g = next_g;
            if timeout_res.timed_out() && g.done < target && !g.closed {
                warn!(
                    pending = target - g.done,
                    "[traffic] search ran before the full-text index caught up"
                );
                return;
            }
        }
    }

    /// Stops the worker after the entry it is writing.
    pub(crate) fn close(&self) {
        {
            let (lock, cvar) = &*self.state;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            g.closed = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }

    fn run(&self) {
        let (lock, cvar) = &*self.state;
        loop {
            let job = {
                let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                while g.jobs.is_empty() && !g.closed {
                    g = cvar.wait(g).unwrap_or_else(|e| e.into_inner());
                }
                if g.closed {
                    return;
                }
                match g.jobs.pop_front() {
                    Some(j) => j,
                    None => continue,
                }
            };

            self.index(&job);

            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            g.done += 1;
            cvar.notify_all();
        }
    }

    fn index(&self, job: &FtsJob) {
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let mut tx = match self.db.begin() {
            Ok(tx) => tx,
            Err(err) => {
                error!(exchange = %job.id, err = %err, "[traffic] failed to write full-text index");
                return;
            }
        };
        if let Err(err) = tx.exec(
            "INSERT INTO ex_fts(rowid,content)\nSELECT p.rowid, p.content FROM ex_fts_pending p JOIN exchanges e ON e.rowid=p.rowid AND e.id=p.id\nWHERE p.rowid=? AND p.id=?",
            params![job.rowid, job.id],
        ) {
            error!(exchange = %job.id, err = %err, "[traffic] failed to write full-text index");
            return;
        }
        if let Err(err) = tx.exec(
            "DELETE FROM ex_fts_pending WHERE rowid=? AND id=?",
            params![job.rowid, job.id],
        ) {
            error!(exchange = %job.id, err = %err, "[traffic] failed to clear pending full-text entry");
            return;
        }
        if let Err(err) = tx.commit() {
            error!(exchange = %job.id, err = %err, "[traffic] failed to write full-text index");
        }
    }
}

//! Background full-text index writer (`ex_fts_pending` -> `ex_fts`).

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rusqlite::params;
use tracing::{error, info, warn};

use crate::store::sqlite_pool::{DbError, SqlitePool, row_string};

/// Pending FTS queue table (crash-safe: unindexed entries are resumed on next `Open`).
pub(crate) const FTS_PENDING_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS ex_fts_pending (\n  rowid   INTEGER PRIMARY KEY,\n  id      TEXT NOT NULL,\n  content TEXT NOT NULL,\n  credentials TEXT NOT NULL DEFAULT ''\n);";
const FTS_WAIT_LIMIT: Duration = Duration::from_secs(30);
/// Entries indexed in one transaction.
const MAX_BATCH: usize = 64;
/// Text indexed in one transaction (one entry can be larger). With [`MAX_BATCH`] it bounds how
/// long recording waits for the write lock, some 50 ms; twice as much would index 10% faster.
const MAX_BATCH_BYTES: usize = 512 << 10;
/// How long the worker lets a batch fill while nobody waits for the index: one transaction of
/// many entries costs a fraction of one for each.
const LINGER: Duration = Duration::from_millis(100);

#[derive(Debug, Clone)]
pub(crate) struct FtsJob {
    pub rowid: i64,
    pub id: String,
    /// Bytes of text to index.
    pub len: usize,
}

struct QueueState {
    jobs: VecDeque<FtsJob>,
    /// Text bytes of `jobs`.
    bytes: usize,
    /// Callers of [`FtsQueue::wait`].
    waiting: usize,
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
                bytes: 0,
                waiting: 0,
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
            .name("kage-proxy-fts".to_owned())
            .spawn(move || q_bg.run())
            .ok();
        *q.worker.lock().unwrap_or_else(|e| e.into_inner()) = handle;
        q
    }

    /// Re-queues any rows committed to `ex_fts_pending` before a previous shutdown/crash.
    pub(crate) fn resume(&self) {
        let jobs = self.db.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT rowid, id, octet_length(content) FROM ex_fts_pending ORDER BY rowid",
            )?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let rowid: i64 = r.get(0)?;
                let id = row_string(r, 1)?;
                let len = usize::try_from(r.get::<_, i64>(2)?).unwrap_or(0);
                out.push(FtsJob { rowid, id, len });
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
        g.bytes += job.len;
        g.jobs.push_back(job);
        g.queued += 1;
        // A lingering worker looks again on its own or when the batch is full.
        if g.jobs.len() == 1 || g.batch_full() {
            cvar.notify_all();
        }
    }

    /// Waits until all jobs queued before this call are indexed, closed, or `FTS_WAIT_LIMIT` elapses.
    pub(crate) fn wait(&self) {
        let (lock, cvar) = &*self.state;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        let target = g.queued;
        if g.done >= target {
            return;
        }
        g.waiting += 1;
        cvar.notify_all();
        let caught_up = |g: &mut QueueState| g.done >= target || g.closed;
        let (mut g, _) = cvar
            .wait_timeout_while(g, FTS_WAIT_LIMIT, |g| !caught_up(g))
            .unwrap_or_else(|e| e.into_inner());
        g.waiting -= 1;
        if !caught_up(&mut g) {
            warn!(
                pending = target - g.done,
                "[traffic] search ran before the full-text index caught up"
            );
        }
    }

    /// Stops the worker after the batch it is writing.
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
            let batch = {
                let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                while g.jobs.is_empty() && !g.closed {
                    g = cvar.wait(g).unwrap_or_else(|e| e.into_inner());
                }
                let fill = |g: &mut QueueState| !g.closed && g.waiting == 0 && !g.batch_full();
                (g, _) = cvar
                    .wait_timeout_while(g, LINGER, fill)
                    .unwrap_or_else(|e| e.into_inner());
                if g.closed {
                    return;
                }
                g.next_batch()
            };

            // One entry that cannot be indexed must not hold back the others.
            if self.index(&batch).is_err() {
                for job in &batch {
                    if let Err(err) = self.index(std::slice::from_ref(job)) {
                        error!(exchange = %job.id, err = %err, "[traffic] failed to write full-text index");
                    }
                }
            }

            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            g.done += batch.len() as i64;
            cvar.notify_all();
        }
    }

    /// Moves the pending text of `jobs` into the index in one transaction.
    fn index(&self, jobs: &[FtsJob]) -> Result<(), DbError> {
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let mut tx = self.db.begin()?;
        for job in jobs {
            let entry = params![job.rowid, job.id];
            tx.exec(
                "INSERT INTO ex_fts(rowid,content)\nSELECT p.rowid, p.content FROM ex_fts_pending p JOIN exchanges e ON e.rowid=p.rowid AND e.id=p.id\nWHERE p.rowid=? AND p.id=?",
                entry,
            )?;
            tx.exec(
                "INSERT INTO ex_fts_cred(rowid,content)\nSELECT p.rowid, p.credentials FROM ex_fts_pending p JOIN exchanges e ON e.rowid=p.rowid AND e.id=p.id\nWHERE p.rowid=? AND p.id=? AND p.credentials<>''",
                entry,
            )?;
            tx.exec("DELETE FROM ex_fts_pending WHERE rowid=? AND id=?", entry)?;
        }
        tx.commit()
    }
}

impl QueueState {
    fn batch_full(&self) -> bool {
        self.jobs.len() >= MAX_BATCH || self.bytes >= MAX_BATCH_BYTES
    }

    /// Takes the next entries to index together: at least one, at most [`MAX_BATCH`], and no
    /// more once they reach [`MAX_BATCH_BYTES`].
    fn next_batch(&mut self) -> Vec<FtsJob> {
        let mut batch = Vec::new();
        let mut bytes = 0;
        while batch.len() < MAX_BATCH && bytes < MAX_BATCH_BYTES {
            let Some(job) = self.jobs.pop_front() else {
                break;
            };
            bytes += job.len;
            batch.push(job);
        }
        self.bytes -= bytes;
        batch
    }
}

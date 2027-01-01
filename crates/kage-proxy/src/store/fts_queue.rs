//! Background full-text index writer (`ex_fts_pending` -> `ex_fts`, and `ex_fts_body_pending` ->
//! `ex_fts_body` with the first exchange that has the body, or on its own after a restart).

use std::collections::VecDeque;
use std::slice;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rusqlite::{Connection, Row, params};
use tracing::{error, info, warn};

use crate::store::body_index::{index_bodies_of, index_body};
use crate::store::sqlite_pool::{
    DbError, SqlitePool, TextBytes, column_text, exec_drain, row_string,
};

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

/// What a job moves into the index.
#[derive(Debug, Clone)]
pub(crate) enum FtsEntry {
    /// The entry of an exchange, and those of its bodies that still wait.
    Exchange { rowid: i64, id: String },
    /// The entry of a body that was left waiting, whichever exchanges have it by now.
    Body(i64),
}

#[derive(Debug, Clone)]
pub(crate) struct FtsJob {
    pub entry: FtsEntry,
    /// Bytes of text to index, as far as known when the job is made: a body counts for the
    /// exchange that brought it, and another one indexes it if that is gone.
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

    /// Re-queues what a previous shutdown/crash left in `ex_fts_pending` and
    /// `ex_fts_body_pending`.
    pub(crate) fn resume(&self) {
        let jobs = self.db.with_conn(|c| {
            // The bodies on their own: an older version indexes the exchanges and leaves them.
            let mut stmt = c.prepare(
                "SELECT body, octet_length(content) FROM ex_fts_body_pending ORDER BY body",
            )?;
            let mut out: Vec<FtsJob> = stmt
                .query_map([], |r| {
                    Ok(FtsJob {
                        entry: FtsEntry::Body(r.get(0)?),
                        len: text_len(r, 1)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            let mut stmt = c.prepare(
                "SELECT rowid, id, octet_length(content) FROM ex_fts_pending ORDER BY rowid",
            )?;
            let exchanges = stmt.query_map([], |r| {
                Ok(FtsJob {
                    entry: FtsEntry::Exchange {
                        rowid: r.get(0)?,
                        id: row_string(r, 1)?,
                    },
                    len: text_len(r, 2)?,
                })
            })?;
            for job in exchanges {
                out.push(job?);
            }
            Ok(out)
        });
        match jobs {
            Ok(list) => {
                if !list.is_empty() {
                    info!(
                        count = list.len(),
                        "[traffic] indexing exchanges and bodies left unindexed by the last run"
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

    /// Stops the worker after the transaction it is writing.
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

            let mut left = batch.as_slice();
            while !left.is_empty() {
                let taken = self.index(left).unwrap_or_else(|_| {
                    // One entry that cannot be indexed must not hold back the others.
                    for job in left {
                        if let Err(err) = self.index(slice::from_ref(job)) {
                            error!(entry = ?job.entry, err = %err, "[traffic] failed to write full-text index");
                        }
                    }
                    left.len()
                });
                left = &left[taken..];
                let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                g.done += taken as i64;
                cvar.notify_all();
                if g.closed {
                    return;
                }
            }
        }
    }

    /// Moves the pending text of the first of `jobs` into the index in one transaction, up to
    /// [`MAX_BATCH_BYTES`] by what it turns out to be; how many jobs those were.
    fn index(&self, jobs: &[FtsJob]) -> Result<usize, DbError> {
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let mut tx = self.db.begin()?;
        let mut taken = 0;
        let mut bytes = 0;
        for job in jobs {
            if bytes >= MAX_BATCH_BYTES {
                break;
            }
            taken += 1;
            let (rowid, id) = match &job.entry {
                FtsEntry::Exchange { rowid, id } => (*rowid, id.as_str()),
                FtsEntry::Body(body) => {
                    bytes += index_body(tx.conn_ref(), *body)?;
                    continue;
                }
            };
            let entry = params![rowid, id];
            insert_pending(tx.conn_ref(), rowid, id)?;
            tx.exec("DELETE FROM ex_fts_pending WHERE rowid=? AND id=?", entry)?;
            bytes += job.len.max(index_bodies_of(tx.conn_ref(), rowid, id)?);
        }
        tx.commit()?;
        Ok(taken)
    }
}

/// Moves the text of the exchange `id`, if `rowid` is still its row id, into the index.
///
/// Not by `INSERT … SELECT`: SQLite opens a savepoint for that, and at each savepoint FTS5 writes
/// out what its tables gathered, so every entry became segments of its own to merge.
fn insert_pending(c: &Connection, rowid: i64, id: &str) -> Result<(), DbError> {
    let mut stmt = c.prepare_cached(
        "SELECT p.content, p.credentials FROM ex_fts_pending p JOIN exchanges e ON e.rowid=p.rowid AND e.id=p.id\nWHERE p.rowid=? AND p.id=?",
    )?;
    let mut rows = stmt.query(params![rowid, id])?;
    let Some(r) = rows.next()? else {
        return Ok(());
    };
    exec_drain(
        c,
        "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
        params![rowid, TextBytes(column_text(r, 0)?)],
    )?;
    let credentials = column_text(r, 1)?;
    if !credentials.is_empty() {
        exec_drain(
            c,
            "INSERT INTO ex_fts_cred(rowid,content) VALUES(?,?)",
            params![rowid, TextBytes(credentials)],
        )?;
    }
    Ok(())
}

fn text_len(r: &Row<'_>, column: usize) -> rusqlite::Result<usize> {
    Ok(usize::try_from(r.get::<_, i64>(column)?).unwrap_or(0))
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::{RawExchange, Traffic, TrafficOptions};

    /// A store that indexes only what a test tells `queue` to.
    struct Fixture {
        dir: PathBuf,
        tr: Arc<Traffic>,
        queue: Arc<FtsQueue>,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("kage-queue-{name}-{}", uuid::Uuid::new_v4()));
            let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
            tr.ftsq.as_ref().expect("index").close();
            let queue = FtsQueue::new(tr.db().clone(), Arc::clone(&tr.wmu));
            queue.close();
            Self { dir, tr, queue }
        }

        /// Records an exchange with `body`; its id and the job it leaves without new text.
        fn record(&self, body: &str) -> (String, FtsJob) {
            let id = self
                .tr
                .record_raw(RawExchange {
                    method: "GET".into(),
                    url: "https://app.test/".into(),
                    status: 200,
                    response_headers: vec![("Content-Type".into(), "text/plain".into())],
                    response_body: body.as_bytes().to_vec(),
                    ..RawExchange::default()
                })
                .expect("record");
            let (rowid, len) = self
                .tr
                .db()
                .query_row(
                    "SELECT rowid, octet_length(content) FROM ex_fts_pending WHERE id=?",
                    [&id],
                    |r| Ok((r.get(0)?, text_len(r, 1)?)),
                )
                .expect("pending");
            let entry = FtsEntry::Exchange {
                rowid,
                id: id.clone(),
            };
            (id, FtsJob { entry, len })
        }

        fn count(&self, table: &str) -> i64 {
            self.tr
                .db()
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .expect("count")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.tr.close();
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    /// The jobs of exchanges that share their bodies tell of little text. With the exchanges
    /// that brought the bodies gone they index them all the same, no more than fit at once.
    #[test]
    fn a_transaction_is_bounded_by_the_bodies_it_indexes() {
        let fx = Fixture::new("bytes");
        let (mut brought, mut jobs) = (Vec::new(), Vec::new());
        for i in 0..5 {
            let body = format!("body {i} ").repeat(MAX_BATCH_BYTES / 2 / 7 + 1);
            assert!((MAX_BATCH_BYTES / 2..MAX_BATCH_BYTES).contains(&body.len()));
            brought.push(fx.record(&body).0);
            jobs.push(fx.record(&body).1);
        }
        assert!(jobs.iter().map(|j| j.len).sum::<usize>() < MAX_BATCH_BYTES / 10);
        fx.tr.delete_ids(&brought).expect("delete");
        for (from, taken) in [(0, 2), (2, 2), (4, 1)] {
            assert_eq!(fx.queue.index(&jobs[from..]).expect("index"), taken);
            let done = (from + taken) as i64;
            assert_eq!(fx.count("ex_fts_body_docsize"), done);
            assert_eq!(fx.count("ex_fts_body_pending"), 5 - done);
            assert_eq!(fx.count("ex_fts_pending"), 5 - done);
        }
    }

    /// With a segment for each entry, recording waits while the index writer merges them.
    #[test]
    fn a_transaction_leaves_one_segment_in_an_index() {
        let fx = Fixture::new("segments");
        let jobs: Vec<FtsJob> = (0..10)
            .map(|i| fx.record(&format!("body number {i}")).1)
            .collect();
        assert_eq!(fx.queue.index(&jobs).expect("index"), jobs.len());
        for table in ["ex_fts", "ex_fts_body"] {
            assert_eq!(fx.count(&format!("{table}_docsize")), 10, "{table}");
            let segments = fx.count(&format!("(SELECT DISTINCT segid FROM {table}_idx)"));
            assert_eq!(segments, 1, "{table}");
        }
    }

    #[test]
    fn a_job_leaves_the_exchange_that_took_over_its_row_id() {
        let fx = Fixture::new("reuse");
        let (gone, old) = fx.record("first body");
        fx.tr.delete_ids(&[gone]).expect("delete");
        let (_, new) = fx.record("second body");
        let rowid = |job: &FtsJob| match job.entry {
            FtsEntry::Exchange { rowid, .. } => rowid,
            FtsEntry::Body(_) => panic!("the job of an exchange"),
        };
        assert_eq!(rowid(&old), rowid(&new), "the row id is used again");
        for (job, indexed) in [(old, 0), (new, 1)] {
            assert_eq!(fx.queue.index(&[job]).expect("index"), 1);
            for table in ["ex_fts_docsize", "ex_fts_body_docsize"] {
                assert_eq!(fx.count(table), indexed, "{table}");
            }
            for table in ["ex_fts_pending", "ex_fts_body_pending"] {
                assert_eq!(fx.count(table), 1 - indexed, "{table}");
            }
        }
    }
}

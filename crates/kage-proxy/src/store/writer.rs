//! Write-behind queue of proxied exchanges: the proxy hook thread enqueues and returns, one
//! writer thread commits batches under the write lock.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Condvar, Mutex, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tracing::warn;

use super::Traffic;
use super::text_index::BodyText;
use super::versions::Changes;
use super::views::{RequestView, ResponseView};
use super::write::{RecordMeta, SpooledBody};

/// Queued exchanges before `record_views` blocks the hook thread (backpressure).
const QUEUE_CAPACITY: usize = 4096;
/// Exchanges committed in one transaction.
pub(crate) const MAX_BATCH: usize = 128;
/// Longest [`WriteQueue::flush`] wait; only reached when the writer cannot take the write lock
/// (a caller flushing while it holds it), so a read returns stale rows instead of hanging.
const FLUSH_MAX: Duration = Duration::from_secs(10);

/// One proxied exchange waiting to be written; `id` and `ts` are allocated at enqueue time.
pub(crate) struct WriteJob {
    pub id: String,
    pub ts: i64,
    pub rq: RequestView,
    pub rs: ResponseView,
    pub changes: Changes,
    pub meta: RecordMeta,
    /// Decoded request body text for the full-text index, when it was encoded.
    pub req_text: Option<BodyText>,
    /// Decoded response body text for the full-text index, when it was encoded.
    pub resp_text: Option<BodyText>,
    /// The request body teed to disk while it streamed (`rq.body` is then empty).
    pub req_spool: Option<SpooledBody>,
    /// The response body teed to disk while it streamed (`rs.body` is then empty).
    pub resp_spool: Option<SpooledBody>,
}

pub(crate) struct WriteQueue {
    tx: Mutex<Option<SyncSender<WriteJob>>>,
    enqueued: AtomicU64,
    done: Mutex<u64>,
    cv: Condvar,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl WriteQueue {
    pub(crate) fn new() -> (Self, Receiver<WriteJob>) {
        let (tx, rx) = sync_channel(QUEUE_CAPACITY);
        (
            Self {
                tx: Mutex::new(Some(tx)),
                enqueued: AtomicU64::new(0),
                done: Mutex::new(0),
                cv: Condvar::new(),
                handle: Mutex::new(None),
            },
            rx,
        )
    }

    /// Starts the writer thread; it ends once [`Self::close`] dropped the sender and the queue
    /// is drained.
    pub(crate) fn start(&self, t: Weak<Traffic>, rx: Receiver<WriteJob>) {
        let handle = std::thread::Builder::new()
            .name("kage-proxy-writer".to_owned())
            .spawn(move || {
                while let Ok(first) = rx.recv() {
                    let mut batch = Vec::with_capacity(MAX_BATCH);
                    batch.push(first);
                    while batch.len() < MAX_BATCH {
                        match rx.try_recv() {
                            Ok(job) => batch.push(job),
                            Err(_) => break,
                        }
                    }
                    let Some(t) = t.upgrade() else {
                        continue;
                    };
                    let n = batch.len() as u64;
                    t.write_batch(batch);
                    t.writer.mark_done(n);
                }
            });
        match handle {
            Ok(h) => *self.handle.lock().unwrap_or_else(|e| e.into_inner()) = Some(h),
            Err(err) => {
                warn!(err = %err, "[traffic] writer thread unavailable; recording synchronously");
                self.tx.lock().unwrap_or_else(|e| e.into_inner()).take();
            }
        }
    }

    /// Queues `job`, blocking while the queue is full; gives it back when the queue is closed.
    pub(crate) fn enqueue(&self, job: WriteJob) -> Option<WriteJob> {
        let Some(tx) = self.tx.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return Some(job);
        };
        // Increment `enqueued` BEFORE publishing the job to the channel so a concurrent `flush()`
        // cannot observe the job's existence or miss it while `write_batch` finishes ahead of us.
        self.enqueued.fetch_add(1, Ordering::AcqRel);
        let rejected = match tx.try_send(job) {
            Ok(()) => None,
            Err(TrySendError::Full(job)) => tx.send(job).err().map(|e| e.0),
            Err(TrySendError::Disconnected(job)) => Some(job),
        };
        if rejected.is_some() {
            // Writer stopped before accepting this slot; advance `done` so `flush()` never hangs.
            self.mark_done(1);
        }
        rejected
    }

    fn mark_done(&self, n: u64) {
        let mut d = self.done.lock().unwrap_or_else(|e| e.into_inner());
        *d += n;
        self.cv.notify_all();
    }

    /// Waits until every exchange enqueued before this call is written (or failed).
    pub(crate) fn flush(&self) {
        let target = self.enqueued.load(Ordering::Acquire);
        let mut d = self.done.lock().unwrap_or_else(|e| e.into_inner());
        if *d >= target {
            return;
        }
        let deadline = Instant::now() + FLUSH_MAX;
        while *d < target {
            let now = Instant::now();
            if now >= deadline {
                warn!(
                    pending = target - *d,
                    "[traffic] flush timed out waiting for the writer; reading without them"
                );
                return;
            }
            d = self
                .cv
                .wait_timeout(d, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Stops accepting jobs, drains the queue and joins the writer thread.
    pub(crate) fn close(&self) {
        self.tx.lock().unwrap_or_else(|e| e.into_inner()).take();
        let handle = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(h) = handle
            && h.thread().id() != std::thread::current().id()
        {
            let _ = h.join();
        }
    }
}

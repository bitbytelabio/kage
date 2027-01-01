//! Write-behind queue of proxied exchanges and stream messages: the proxy hook thread enqueues
//! and returns, one writer thread commits batches under the write lock, in the order queued.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Condvar, Mutex, MutexGuard, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tracing::{error, warn};

use super::Traffic;
use super::schema::MAX_INLINE_BODY;
use super::text_index::BodyText;
use super::versions::Changes;
use super::views::{RequestView, ResponseView};
use super::write::{RecordMeta, SpooledBody};
use crate::capture::stream::{StreamBatch, StreamEnd};

/// Queued jobs before [`WriteQueue::enqueue`] waits for room (backpressure).
const QUEUE_CAPACITY: u64 = 4096;
/// Bytes of the queued messages before it waits, so that a slow database does not
/// fill the memory. A larger job gets in once the queue is empty.
const QUEUE_BYTES: usize = 256 << 20;
/// Jobs committed in one transaction.
pub(crate) const MAX_BATCH: usize = 128;
/// Longest [`WriteQueue::flush`] wait; only reached when the writer cannot take the write lock
/// (a caller flushing while it holds it), so a read returns stale rows instead of hanging.
const FLUSH_MAX: Duration = Duration::from_secs(10);

/// What waits to be written.
pub(crate) enum WriteJob {
    Exchange(Box<ExchangeJob>),
    /// Messages of a stream whose exchange is recorded.
    Messages(StreamBatch),
    /// The end of a stream, queued behind its messages.
    StreamEnd(StreamEnd),
}

impl WriteJob {
    /// The messages and traces it keeps in memory, with the decoded text of compressed bodies,
    /// which is many times their size.
    fn bytes(&self) -> usize {
        match self {
            Self::Exchange(e) => {
                let others = e.changes.others().map(|(_, o)| {
                    o.head.capacity() + o.url.capacity() + o.body.as_ref().map_or(0, Vec::capacity)
                });
                let trace = e
                    .changes
                    .lines
                    .iter()
                    .map(|line| line.after.capacity() + line.rule_snapshot.capacity());
                let texts = [&e.req_text, &e.resp_text].into_iter().flatten();
                let spools = [&e.req_spool, &e.resp_spool].into_iter().flatten();
                e.rq.head.capacity()
                    + e.rs.head.capacity()
                    + e.rq.body.capacity()
                    + e.rs.body.capacity()
                    + others.sum::<usize>()
                    + trace.sum::<usize>()
                    + texts.map(BodyText::len).sum::<usize>()
                    + spools.map(SpooledBody::in_memory).sum::<usize>()
            }
            Self::Messages(b) => b.bytes(),
            Self::StreamEnd(_) => 0,
        }
    }

    /// Tells whether one of its bodies is too large for the database and goes to a blob file.
    pub(crate) fn has_blobs(&self) -> bool {
        match self {
            Self::Exchange(e) => e.rq.body.len().max(e.rs.body.len()) > MAX_INLINE_BODY,
            Self::Messages(_) | Self::StreamEnd(_) => false,
        }
    }
}

/// One exchange waiting to be written; `id` and `ts` are allocated at enqueue time.
pub(crate) struct ExchangeJob {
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

/// Why a job was not queued; it comes back.
pub(crate) enum Refused {
    /// The queue is closed.
    Closed(WriteJob),
    /// No room was made in the time the caller waits.
    Full(WriteJob),
}

/// What the writer was given and what it has finished.
#[derive(Default)]
struct Progress {
    enqueued: u64,
    done: u64,
    /// [`WriteJob::bytes`] of the jobs not done.
    bytes: usize,
}

pub(crate) struct WriteQueue {
    tx: Mutex<Option<Sender<WriteJob>>>,
    progress: Mutex<Progress>,
    /// Signalled when `progress.done` advances.
    cv: Condvar,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl WriteQueue {
    pub(crate) fn new() -> (Self, Receiver<WriteJob>) {
        let (tx, rx) = channel();
        (
            Self {
                tx: Mutex::new(Some(tx)),
                progress: Mutex::new(Progress::default()),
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
                    batch.extend(rx.try_iter().take(MAX_BATCH - 1));
                    let Some(t) = t.upgrade() else {
                        continue;
                    };
                    let (n, bytes) = (batch.len(), batch.iter().map(WriteJob::bytes).sum());
                    // Callers wait for the jobs to be done: a panic loses this batch, no more.
                    if catch_unwind(AssertUnwindSafe(|| t.write_batch(batch))).is_err() {
                        error!(
                            jobs = n,
                            "[traffic] the writer panicked: a batch is not recorded"
                        );
                    }
                    t.writer.mark_done(n as u64, bytes);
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

    fn progress(&self) -> MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queues `job`. While the queue is full it waits for room, `patience` long (`None`: as long
    /// as it takes).
    pub(crate) fn enqueue(&self, job: WriteJob, patience: Option<Duration>) -> Result<(), Refused> {
        let Some(tx) = self.tx.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return Err(Refused::Closed(job));
        };
        let bytes = job.bytes();
        let deadline = patience.map(|p| Instant::now() + p);
        let mut p = self.progress();
        while p.enqueued - p.done >= QUEUE_CAPACITY
            || (p.bytes > 0 && p.bytes + bytes > QUEUE_BYTES)
        {
            p = match deadline {
                None => self.cv.wait(p).unwrap_or_else(|e| e.into_inner()),
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(Refused::Full(job));
                    }
                    let woken = self.cv.wait_timeout(p, left);
                    woken.unwrap_or_else(|e| e.into_inner()).0
                }
            };
        }
        // Sent under the lock `mark_done` takes, so no job is done before it counts as queued.
        tx.send(job).map_err(|e| Refused::Closed(e.0))?;
        p.enqueued += 1;
        p.bytes += bytes;
        Ok(())
    }

    fn mark_done(&self, n: u64, bytes: usize) {
        let mut p = self.progress();
        p.done += n;
        p.bytes -= bytes;
        self.cv.notify_all();
    }

    /// Waits until every job enqueued before this call is written (or failed).
    pub(crate) fn flush(&self) {
        let mut p = self.progress();
        let target = p.enqueued;
        if p.done >= target {
            return;
        }
        let deadline = Instant::now() + FLUSH_MAX;
        while p.done < target {
            let now = Instant::now();
            if now >= deadline {
                warn!(
                    pending = target - p.done,
                    "[traffic] flush timed out waiting for the writer; reading without them"
                );
                return;
            }
            p = self
                .cv
                .wait_timeout(p, deadline - now)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The writer may be far behind: what it holds of a compressed body is mostly its text.
    #[test]
    fn a_queued_exchange_counts_with_its_decoded_text() {
        let text = BodyText::of("HTTP/1.1 200 OK\nContent-Type: text/plain\n", &[b'a'; 5000]);
        let spool = SpooledBody {
            text: text.clone(),
            ..SpooledBody::lost(1 << 40)
        };
        let job = WriteJob::Exchange(Box::new(ExchangeJob {
            id: String::new(),
            ts: 0,
            rq: RequestView::default(),
            rs: ResponseView {
                head: "h".repeat(1024),
                body: vec![0; 30],
                ..ResponseView::default()
            },
            changes: Changes::default(),
            meta: RecordMeta::default(),
            req_text: None,
            resp_text: Some(text),
            req_spool: Some(spool),
            resp_spool: None,
        }));
        assert_eq!(job.bytes(), 1024 + 30 + 5000 + 5000);
    }
}

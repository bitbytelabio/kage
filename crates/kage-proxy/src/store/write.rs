//! Recording path: the write lock, exchange inserts and body spilling into the blob store.

use std::borrow::Cow;
use std::fs::File;
use std::io::{self, Read};
use std::panic::resume_unwind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::thread;
use std::time::Duration;

use kage_engine::{Flow, uri_hostname};
use kage_query::url::template_path;
use kage_rewrite::TraceLine;
use rusqlite::params;
use sha2::{Digest, Sha256};
use tracing::error;

use super::agent::{BodySide, head_header, head_headers_joined};
use super::perms::{create_dir_0700, enforce_mode_0600, enforce_mode_0700};
use super::schema::{BLOB_PREVIEW, MAX_INDEX_BODY, MAX_INLINE_BODY};
use super::text_index::{BodyText, IndexText, delete_entries, reads_alike};
use super::versions::{Changes, Marks, write_other};
use super::views::{
    RequestView, ResponseView, binary_tag, binary_tag_sized, clip_bytes, opt_nonempty,
};
use super::{Traffic, unix_now};
use crate::capture::stream::{ReadyMessage, StreamBatch, StreamEnd};
use crate::error::{RecordError, RecordStep, Result};
use crate::rewrite::flow::{applied_rules, write_trace};
use crate::store::evidence::Release;
use crate::store::fts_queue::FtsJob;
use crate::store::sqlite_pool::{TextBytes, TxGuard};
use crate::store::views::ExchangeEvent;
use crate::store::writer::{ExchangeJob, Refused, WriteJob};

/// Provenance of a recorded exchange: where it came from, which source tag sent it, the
/// exchange it was derived from and the client fingerprint of a proxied connection.
#[derive(Debug)]
pub(crate) struct RecordMeta {
    pub origin: String,
    pub tag: String,
    pub parent_id: String,
    pub fp: Option<StoredFp>,
    /// Resolves to the committed exchange id of a proxy-mode replay once written.
    pub replay_tx: Option<tokio::sync::oneshot::Sender<String>>,
    /// Highlight and note set while Intercept held the flow.
    pub annotation: crate::intercept::Annotation,
    /// HTTP version of the request (`HTTP/1.1`, `HTTP/2.0`); empty: taken from the request.
    pub proto: String,
    /// Address of the upstream server the request went to; empty when unknown.
    pub ip: String,
    /// Start and phase durations of a proxied exchange (HAR `timings`).
    pub timing: RecordTiming,
    pub release: Option<Release>,
}

impl Default for RecordMeta {
    fn default() -> Self {
        Self {
            origin: crate::origin::PROXY.to_owned(),
            tag: String::new(),
            parent_id: String::new(),
            fp: None,
            replay_tx: None,
            annotation: Default::default(),
            proto: String::new(),
            ip: String::new(),
            timing: RecordTiming::default(),
            release: None,
        }
    }
}

/// When an exchange started (ms since the Unix epoch, 0: unknown) and how long the proxy spent
/// before sending upstream, waiting for the response head and receiving its body (µs, -1:
/// unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordTiming {
    pub started_ms: i64,
    pub blocked_us: i64,
    pub wait_us: i64,
    pub receive_us: i64,
}

impl Default for RecordTiming {
    fn default() -> Self {
        Self {
            started_ms: 0,
            blocked_us: -1,
            wait_us: -1,
            receive_us: -1,
        }
    }
}

impl RecordTiming {
    /// The timings the engine measured for `flow` (`receive_us` -1 while a body streams).
    pub(crate) fn from_flow(flow: &Flow) -> Self {
        let t = &flow.timings;
        let span = |a: Option<std::time::Instant>, b: Option<std::time::Instant>| match (a, b) {
            (Some(a), Some(b)) => micros(b.saturating_duration_since(a)),
            _ => -1,
        };
        Self {
            started_ms: flow
                .start_time
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
            blocked_us: span(Some(t.start), t.upstream_start),
            wait_us: span(t.upstream_start, t.response_headers),
            receive_us: span(t.response_headers, t.response_done),
        }
    }
}

/// `d` in whole microseconds, saturating.
pub(crate) fn micros(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_micros()).unwrap_or(i64::MAX)
}

/// A client fingerprint row of `client_fingerprints`.
#[derive(Debug, Clone)]
pub(crate) struct StoredFp {
    pub id: String,
    pub ja4: String,
    pub akamai: String,
    pub raw_hello: Vec<u8>,
    pub h2_spec: String,
    /// QUIC ClientHello handshake message; empty for TCP clients.
    pub quic_hello: Vec<u8>,
    pub quic_ja4: String,
    /// JSON `{"spec": QuicSpec, "h3": ClientSpec | null}`; empty for TCP clients.
    pub quic_spec: String,
}

#[cfg(feature = "browser-fingerprint")]
impl From<kage_engine::ClientFingerprint> for StoredFp {
    fn from(fp: kage_engine::ClientFingerprint) -> Self {
        let (quic_hello, quic_ja4, quic_spec) = match fp.quic {
            Some(q) => (q.raw_hello, q.ja4, q.spec),
            None => Default::default(),
        };
        Self {
            id: fp.id,
            ja4: fp.ja4,
            akamai: fp.akamai,
            raw_hello: fp.raw_hello,
            h2_spec: fp.h2_spec.unwrap_or_default(),
            quic_hello,
            quic_ja4,
            quic_spec,
        }
    }
}

/// What `exchange_bodies` holds of a body.
#[derive(Debug, Clone, Default)]
pub(crate) struct StoredBody<'b> {
    /// The whole body, or the preview of one in the blob store.
    pub inline: Option<Cow<'b, [u8]>>,
    /// SHA-256 of the blob; empty when the body is inline.
    pub hash: String,
}

/// A body hashed and compressed without the write lock ([`Traffic::prepare_body`]), for
/// [`Traffic::adopt_body`] to store under it.
#[derive(Debug, Default)]
pub(crate) struct PreparedBody<'b> {
    stored: StoredBody<'b>,
    /// The new blob; `None` when the body is inline or the store already holds it.
    blob: Option<SpoolTmp>,
    body: &'b [u8],
}

/// A temp file that is removed on drop unless it was renamed away first.
#[derive(Debug)]
pub(crate) struct SpoolTmp(pub PathBuf);

impl Drop for SpoolTmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A body teed to disk while it streamed (`capture::spool`).
#[derive(Debug)]
pub(crate) struct SpooledBody {
    /// Whole body inline (len <= `MAX_INLINE_BODY`) or the preview; `hash` set when `blob`
    /// holds the body.
    pub stored: StoredBody<'static>,
    /// The body's text for the full-text index.
    pub text: BodyText,
    /// The head the text was read under, to check against the recorded one.
    pub text_head: String,
    /// zstd blob of the whole body under `_blobs/spool`, moved into the blob store when
    /// recorded.
    pub blob: Option<SpoolTmp>,
    /// Bytes seen on the wire.
    pub len: i64,
}

impl SpooledBody {
    /// A body of `len` bytes of which nothing was kept.
    pub(crate) fn lost(len: u64) -> Self {
        Self {
            stored: StoredBody::default(),
            text: BodyText::none(),
            text_head: String::new(),
            blob: None,
            len: i64::try_from(len).unwrap_or(i64::MAX),
        }
    }

    /// Bytes of it that are not on disk.
    pub(crate) fn in_memory(&self) -> usize {
        self.text_head.capacity()
            + self.text.len()
            + self.stored.inline.as_ref().map_or(0, |b| b.len())
    }
}

/// Send-safe write lock (`Send` guard so `HostDeleteStage` can be held across `.await` points
/// while preserving sync locking across SQLite write sites). Taken in the order it was asked for,
/// so the index writer, which takes it again as soon as it lets go, does not starve recording.
#[derive(Clone, Default)]
pub(crate) struct WriteLock {
    inner: Arc<(Mutex<Turns>, Condvar)>,
}

#[derive(Default)]
struct Turns {
    /// The turn the next caller gets.
    next: u64,
    /// The turn that holds, or may take, the lock.
    current: u64,
}

pub(crate) struct WriteLockGuard {
    inner: Arc<(Mutex<Turns>, Condvar)>,
}

pub(crate) struct WriteLockErr(WriteLockGuard);

impl WriteLockErr {
    pub(crate) fn into_inner(self) -> WriteLockGuard {
        self.0
    }
}

impl WriteLock {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn lock(&self) -> Result<WriteLockGuard, WriteLockErr> {
        let (mu, cv) = &*self.inner;
        let mut turns = mu.lock().unwrap_or_else(|e| e.into_inner());
        let mine = turns.next;
        turns.next += 1;
        while turns.current != mine {
            turns = cv.wait(turns).unwrap_or_else(|e| e.into_inner());
        }
        Ok(WriteLockGuard {
            inner: Arc::clone(&self.inner),
        })
    }
}

impl Drop for WriteLockGuard {
    fn drop(&mut self) {
        let (mu, cv) = &*self.inner;
        let mut turns = mu.lock().unwrap_or_else(|e| e.into_inner());
        turns.current += 1;
        cv.notify_all();
    }
}

/// Threads that prepare a batch with large bodies: half the cores, the others forward traffic.
static PREPARERS: LazyLock<usize> = LazyLock::new(|| {
    let cores = thread::available_parallelism().map_or(1, usize::from);
    (cores / 2).clamp(1, 8)
});

impl Traffic {
    pub(crate) fn new_exchange_id(&self, now_unix: i64) -> String {
        let n = (self.seq.fetch_add(1, Ordering::Relaxed) + 1) as u64;
        format!("{now_unix}-{n:08x}")
    }

    /// Queues a proxied exchange for the writer thread (write-behind); readers see it after
    /// [`Traffic::flush`]. `rq` is the request the server got, `rs` the response it gave. A
    /// side that streamed was teed to disk (`capture::spool`) and has an empty body here.
    pub(crate) fn record(
        &self,
        rq: RequestView,
        rs: ResponseView,
        changes: Changes,
        meta: RecordMeta,
        req_spool: Option<SpooledBody>,
        resp_spool: Option<SpooledBody>,
    ) {
        // Dropping the spools removes their temp files.
        if meta.origin == crate::origin::PROXY && !self.capture_on() {
            return;
        }
        self.queue_exchange(rq, rs, changes, meta, req_spool, resp_spool);
    }

    /// Queues an exchange for the writer thread and returns the id it will have.
    pub(crate) fn queue_exchange(
        &self,
        rq: RequestView,
        rs: ResponseView,
        changes: Changes,
        meta: RecordMeta,
        req_spool: Option<SpooledBody>,
        resp_spool: Option<SpooledBody>,
    ) -> String {
        // Decoded on the caller's thread so the single writer does not decompress.
        let decoded = |head: &str, body: &[u8]| {
            (!body.is_empty() && !head_headers_joined(head, "Content-Encoding").is_empty())
                .then(|| BodyText::of(head, body))
        };
        let req_text = decoded(&rq.head, &rq.body);
        let resp_text = decoded(&rs.head, &rs.body);
        let ts = unix_now();
        let id = self.new_exchange_id(ts);
        self.queue(WriteJob::Exchange(Box::new(ExchangeJob {
            id: id.clone(),
            ts,
            rq,
            rs,
            changes,
            meta,
            req_text,
            resp_text,
            req_spool,
            resp_spool,
        })));
        id
    }

    /// Queues messages of a stream for the writer thread. They come back when the queue stays
    /// full for `patience`.
    pub(crate) fn queue_messages(
        &self,
        batch: StreamBatch,
        patience: Duration,
    ) -> Result<(), StreamBatch> {
        match self
            .writer
            .enqueue(WriteJob::Messages(batch), Some(patience))
        {
            Ok(()) => {}
            Err(Refused::Full(WriteJob::Messages(batch))) => return Err(batch),
            Err(Refused::Full(job) | Refused::Closed(job)) => self.write_here(job),
        }
        Ok(())
    }

    /// Queues the end of a stream behind its messages.
    pub(crate) fn queue_stream_end(&self, end: StreamEnd) {
        self.queue(WriteJob::StreamEnd(end));
    }

    /// Hands `job` to the writer thread, waiting while its queue is full.
    fn queue(&self, job: WriteJob) {
        if let Err(Refused::Closed(job) | Refused::Full(job)) = self.writer.enqueue(job, None) {
            self.write_here(job);
        }
    }

    /// Writes `job`, which the closed queue refused, after all it still holds.
    fn write_here(&self, job: WriteJob) {
        self.flush();
        self.write_batch(vec![job]);
    }

    /// Waits until every proxied exchange, stream message and stream end queued before the call
    /// is committed (or failed).
    pub fn flush(&self) {
        self.writer.flush();
    }

    /// Commits `jobs` in one transaction under the write lock, one savepoint per job so a
    /// failing one is logged and skipped; then queues full-text jobs, fires events, and
    /// resolves any proxy-mode replay waiters.
    pub(crate) fn write_batch(&self, mut jobs: Vec<WriteJob>) {
        let replays: Vec<_> = jobs
            .iter_mut()
            .map(|j| match j {
                WriteJob::Exchange(e) => e.meta.replay_tx.take(),
                WriteJob::Messages(_) | WriteJob::StreamEnd(_) => None,
            })
            .collect();
        // Hashing, compression and index text need no lock.
        let ready = self.prepare_all(&jobs);
        let guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let mut tx = match self.db.begin_parts() {
            Ok(tx) => tx,
            Err(source) => {
                let err = RecordError {
                    step: RecordStep::BeginTx,
                    source,
                };
                for job in &jobs {
                    log_record_failure(job, &err);
                }
                return;
            }
        };
        let mut written = Vec::with_capacity(jobs.len());
        for ((job, ready), replay_tx) in jobs.iter().zip(ready).zip(replays) {
            if let Err(source) = tx.exec("SAVEPOINT j", []) {
                log_record_failure(
                    job,
                    &RecordError {
                        step: RecordStep::BeginTx,
                        source,
                    },
                );
                continue;
            }
            match self.write(&mut tx, ready) {
                Ok(done) => {
                    let _ = tx.exec("RELEASE j", []);
                    written.push((done, replay_tx));
                }
                Err(err) => {
                    log_record_failure(job, &err);
                    let undone = tx
                        .exec("ROLLBACK TO j", [])
                        .and_then(|_| tx.exec("RELEASE j", []));
                    if let Err(source) = undone {
                        // The transaction is unusable: drop it (rolls back) and lose the batch.
                        let err = RecordError {
                            step: RecordStep::Commit,
                            source,
                        };
                        for job in &jobs {
                            log_record_failure(job, &err);
                        }
                        return;
                    }
                }
            }
        }
        if let Err(source) = tx.commit() {
            let err = RecordError {
                step: RecordStep::Commit,
                source,
            };
            for job in &jobs {
                log_record_failure(job, &err);
            }
            return;
        }
        drop(guard);
        for (done, replay_tx) in written {
            match done {
                Written::Exchange(fts, ev) => {
                    self.index_later(fts);
                    let id = ev.id.clone();
                    self.emit(*ev);
                    if let Some(tx) = replay_tx {
                        let _ = tx.send(id);
                    }
                }
                Written::Messages => {}
                Written::StreamEnd(id) => self.announce_stream_end(id),
            }
        }
    }

    /// Prepares `jobs` for [`Self::write`], in their order. Large bodies come in faster than one
    /// thread hashes and compresses them, so several threads share a batch that has some.
    fn prepare_all<'j>(&self, jobs: &'j [WriteJob]) -> Vec<Ready<'j>> {
        let large = jobs.iter().filter(|j| j.has_blobs()).count();
        let threads = if large < 2 { 1 } else { large.min(*PREPARERS) };
        let next = AtomicUsize::new(0);
        let work = || {
            let mut done = Vec::with_capacity(jobs.len() / threads + 1);
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(job) = jobs.get(i) else {
                    return done;
                };
                done.push((i, self.prepare(job)));
            }
        };
        let mut ready = thread::scope(|s| {
            // Without a helper the others do its part.
            let helpers: Vec<_> = (1..threads)
                .filter_map(|_| {
                    let named = thread::Builder::new().name("kage-proxy-prepare".to_owned());
                    named.spawn_scoped(s, work).ok()
                })
                .collect();
            let mut ready = work();
            for helper in helpers {
                ready.extend(helper.join().unwrap_or_else(|e| resume_unwind(e)));
            }
            ready
        });
        ready.sort_unstable_by_key(|(i, _)| *i);
        ready.into_iter().map(|(_, r)| r).collect()
    }

    /// Everything of `job` that can be worked out without the write lock.
    fn prepare<'j>(&self, job: &'j WriteJob) -> Ready<'j> {
        match job {
            WriteJob::Exchange(e) => Ready::Exchange(e, Box::new(self.prepare_job(e))),
            WriteJob::Messages(b) => Ready::Messages(b, self.prepare_messages(b)),
            WriteJob::StreamEnd(e) => Ready::StreamEnd(e),
        }
    }

    /// Writes the rows of one job inside the open transaction.
    fn write<'j>(&self, tx: &mut TxGuard, ready: Ready<'j>) -> Result<Written<'j>, RecordError> {
        match ready {
            Ready::Exchange(job, ready) => {
                let (fts, ev) = self.write_one(tx, job, *ready)?;
                Ok(Written::Exchange(fts, Box::new(ev)))
            }
            Ready::Messages(batch, ready) => {
                self.write_messages(tx, batch, ready)?;
                Ok(Written::Messages)
            }
            Ready::StreamEnd(end) => {
                self.write_stream_end(tx, end)?;
                Ok(Written::StreamEnd(&end.id))
            }
        }
    }

    /// The part of [`Self::prepare`] of an exchange.
    fn prepare_job<'j>(&self, job: &'j ExchangeJob) -> ReadyJob<'j> {
        let (rq, rs) = (&job.rq, &job.rs);
        let url = rq.url.as_ref().map(ToString::to_string).unwrap_or_default();
        let index = self.fts.then(|| {
            let req_text = side_text(
                &rq.head,
                &rq.body,
                job.req_text.as_ref(),
                job.req_spool.as_ref(),
            );
            let resp_text = side_text(
                &rs.head,
                &rs.body,
                job.resp_text.as_ref(),
                job.resp_spool.as_ref(),
            );
            IndexText::new(&url, &rq.head, req_text, &rs.head, resp_text)
        });
        ReadyJob {
            url,
            req: self.prepare_body(&rq.body, &head_header(&rq.head, "Content-Type")),
            resp: self.prepare_body(&rs.body, &head_header(&rs.head, "Content-Type")),
            trace: self.prepare_trace(&job.changes.lines),
            others: self.prepare_others(&job.changes, &rq.body, &rs.body),
            index,
        }
    }

    /// Stores the bodies of one exchange and writes its rows inside the open transaction.
    fn write_one(
        &self,
        tx: &mut TxGuard,
        job: &ExchangeJob,
        ready: ReadyJob<'_>,
    ) -> Result<(Option<FtsJob>, ExchangeEvent), RecordError> {
        let (rq, rs, meta) = (&job.rq, &job.rs, &job.meta);
        let (host, tmpl) = match &rq.url {
            Some(u) => (
                uri_hostname(u).to_ascii_lowercase(),
                template_path(u.path()),
            ),
            None => (String::new(), String::new()),
        };
        let ct = head_header(&rs.head, "Content-Type");
        let (req_b, req_len) = match &job.req_spool {
            Some(s) => (self.adopt_spool(s), s.len),
            None => (self.adopt_body(ready.req), rq.body.len() as i64),
        };
        let (resp_b, resp_len) = match &job.resp_spool {
            Some(s) => (self.adopt_spool(s), s.len),
            None => (self.adopt_body(ready.resp), rs.body.len() as i64),
        };
        let trace: Vec<StoredBody<'_>> = ready
            .trace
            .into_iter()
            .map(|b| self.adopt_body(b))
            .collect();
        let proto = if meta.proto.is_empty() {
            rq.proto.as_str()
        } else {
            meta.proto.as_str()
        };
        let marks = job.changes.marks();
        let fts = self.insert_exchange(
            tx,
            &NewExchange {
                id: &job.id,
                ts: job.ts,
                host: &host,
                method: &rq.method,
                url_template: &tmpl,
                url: &ready.url,
                status: rs.status,
                content_type: &ct,
                req_len,
                resp_len,
                req_head: &rq.head,
                req_body: &req_b,
                resp_head: &rs.head,
                resp_body: &resp_b,
                proto,
                meta,
                index: ready.index.as_ref(),
                marks,
            },
        )?;
        write_trace(tx, &job.id, &job.changes.lines, &trace)?;
        self.write_others(tx, &job.id, &job.changes, ready.others)?;
        let ev = ExchangeEvent {
            id: job.id.clone(),
            ts: job.ts,
            tag: meta.tag.clone(),
            origin: meta.origin.clone(),
            parent_id: meta.parent_id.clone(),
            proto: proto.to_owned(),
            ip: meta.ip.clone(),
            host,
            method: rq.method.clone(),
            url: ready.url,
            url_template: tmpl,
            status: rs.status,
            content_type: ct,
            resp_len,
            rewritten: !marks.edited.is_empty(),
            edited: marks.edited,
            dropped: marks.dropped,
            hl: meta.annotation.hl.clone(),
            note: meta.annotation.note.clone(),
        };
        Ok((fts, ev))
    }

    /// Writes the rows of one exchange, replacing one with its id, and returns the full-text
    /// job to hand to [`Traffic::index_later`] once committed.
    pub(crate) fn insert_exchange(
        &self,
        tx: &mut TxGuard,
        e: &NewExchange<'_>,
    ) -> Result<Option<FtsJob>, RecordError> {
        clear_replaced_exchange(tx, e.id, self.fts)?;
        write_fingerprint(tx, e.meta, e.ts)?;
        let (run_id, gate, copies) = Release::columns(e.meta.release.as_ref());
        tx.exec(
            INSERT_EXCHANGE_SQL,
            params![
                e.id,
                e.ts,
                e.host,
                e.method,
                e.url_template,
                e.url,
                e.status,
                e.content_type,
                e.req_len,
                e.resp_len,
                e.meta.origin,
                e.meta.tag,
                e.meta.parent_id,
                e.meta.fp.as_ref().map_or("", |f| f.id.as_str()),
                e.proto,
                e.meta.ip,
                e.meta.timing.started_ms,
                e.meta.timing.blocked_us,
                e.meta.timing.wait_us,
                e.meta.timing.receive_us,
                e.index.map_or(0, |i| i.rev),
                e.marks.bits(),
                run_id,
                gate,
                copies
            ],
        )
        .map_err(RecordError::at(RecordStep::WriteIndex))?;
        let rowid = tx.last_insert_rowid();

        tx.exec(
            "INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)\nVALUES(?,?,?,?,?,?,?)",
            params![
                e.id,
                TextBytes(e.req_head.as_bytes()),
                e.req_body.inline.as_deref(),
                opt_nonempty(&e.req_body.hash),
                TextBytes(e.resp_head.as_bytes()),
                e.resp_body.inline.as_deref(),
                opt_nonempty(&e.resp_body.hash)
            ],
        )
        .map_err(RecordError::at(RecordStep::WriteBody))?;

        for h in [&e.req_body.hash, &e.resp_body.hash] {
            if h.is_empty() {
                continue;
            }
            tx.exec(
                "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                params![h, e.id],
            )
            .map_err(RecordError::at(RecordStep::RegisterBlobRef))?;
        }

        let Some(index) = e.index else {
            return Ok(None);
        };
        index
            .queue(tx, rowid, e.id)
            .map(Some)
            .map_err(RecordError::at(RecordStep::QueueFullText))
    }

    /// Hands a committed exchange to the index writer.
    pub(crate) fn index_later(&self, job: Option<FtsJob>) {
        if let (Some(job), Some(q)) = (job, &self.ftsq) {
            q.add(job);
        }
    }

    /// Hashes and compresses `body` without the write lock; [`Traffic::adopt_body`] stores it.
    pub(crate) fn prepare_body<'b>(&self, body: &'b [u8], content_type: &str) -> PreparedBody<'b> {
        self.prepare_body_at(body, content_type, MAX_INLINE_BODY)
    }

    /// [`Traffic::prepare_body`]; a body over `max_inline` bytes becomes a blob.
    pub(crate) fn prepare_body_at<'b>(
        &self,
        body: &'b [u8],
        content_type: &str,
        max_inline: usize,
    ) -> PreparedBody<'b> {
        if body.is_empty() {
            return PreparedBody::default();
        }
        if body.len() <= max_inline {
            return PreparedBody {
                stored: StoredBody {
                    inline: Some(Cow::Borrowed(body)),
                    hash: String::new(),
                },
                blob: None,
                body,
            };
        }
        // The preview keeps the body's bytes: readers decode them in the body's charset.
        let inline = if kage_mime::is_binary(content_type, body) {
            Cow::Owned(binary_tag(content_type, body).into_bytes())
        } else {
            Cow::Borrowed(clip_bytes(body, BLOB_PREVIEW))
        };
        let hash = sha256_hex(body);
        let blob = if crate::listener::raw_tcp::blob_stored(&self.blob_dir(&hash), &hash) {
            None
        } else {
            match self.compress_body(body) {
                Ok(tmp) => Some(tmp),
                Err(err) => {
                    error!(hash = %hash, err = %err, "[traffic] failed to write blob");
                    return unstored_body(body);
                }
            }
        };
        PreparedBody {
            stored: StoredBody {
                inline: Some(inline),
                hash,
            },
            blob,
            body,
        }
    }

    fn compress_body(&self, body: &[u8]) -> io::Result<SpoolTmp> {
        let dir = self.dir.join("_blobs").join("spool");
        create_dir_0700(&dir)?;
        let tmp = SpoolTmp(dir.join(format!("{}.zst.tmp", uuid::Uuid::new_v4())));
        crate::listener::raw_tcp::encode_blob_bytes(body, &tmp.0)?;
        Ok(tmp)
    }

    /// Moves a prepared body into the blob store (under the write lock, so blob GC never sees
    /// it unreferenced); its preview alone when that fails.
    pub(crate) fn adopt_body<'b>(&self, p: PreparedBody<'b>) -> StoredBody<'b> {
        if p.stored.hash.is_empty() {
            return p.stored;
        }
        let tmp = p.blob.as_ref().map(|t| t.0.as_path());
        match self.store_blob(&p.stored.hash, tmp, p.body) {
            Ok(()) => p.stored,
            Err(err) => {
                error!(hash = %p.stored.hash, err = %err, "[traffic] failed to write blob");
                unstored_body(p.body).stored
            }
        }
    }

    fn blob_dir(&self, hash: &str) -> PathBuf {
        self.dir.join("_blobs").join("sha256").join(&hash[..2])
    }

    /// Puts the blob `hash` in the store unless it is there: `tmp`, or `body` compressed now
    /// (GC took the blob after `body` was prepared).
    fn store_blob(&self, hash: &str, tmp: Option<&Path>, body: &[u8]) -> io::Result<()> {
        let blob_dir = self.blob_dir(hash);
        create_dir_0700(&blob_dir)?;
        let _ = enforce_mode_0700(&blob_dir);
        let blob_path = crate::listener::raw_tcp::blob_file(&blob_dir, hash);
        if !crate::listener::raw_tcp::blob_stored(&blob_dir, hash) {
            match tmp {
                Some(tmp) => std::fs::rename(tmp, &blob_path)?,
                None => {
                    crate::listener::raw_tcp::write_blob_atomic(&blob_dir, &blob_path, hash, body)?
                }
            }
        }
        if blob_path.exists()
            && let Err(err) = enforce_mode_0600(&blob_path)
        {
            error!(hash = %hash, err = %err, "[traffic] failed to restrict blob");
        }
        Ok(())
    }

    /// The rewritten values of `lines`, as bodies.
    pub(crate) fn prepare_trace<'l>(&self, lines: &'l [TraceLine]) -> Vec<PreparedBody<'l>> {
        lines
            .iter()
            .map(|l| self.prepare_body(&l.after, ""))
            .collect()
    }

    /// The bodies of the versions of `changes` stored apart, beside the main `req` and `resp`.
    pub(crate) fn prepare_others<'c>(
        &self,
        changes: &'c Changes,
        req: &[u8],
        resp: &[u8],
    ) -> Vec<Option<PreparedBody<'c>>> {
        changes
            .others()
            .map(|(side, o)| {
                let main = if side == BodySide::Req { req } else { resp };
                let body = o.body.as_deref().filter(|b| *b != main)?;
                Some(self.prepare_body(body, &head_header(&o.head, "Content-Type")))
            })
            .collect()
    }

    /// Writes the versions of `changes` stored apart; `bodies` are from
    /// [`Traffic::prepare_others`].
    pub(crate) fn write_others(
        &self,
        tx: &TxGuard,
        id: &str,
        changes: &Changes,
        bodies: Vec<Option<PreparedBody<'_>>>,
    ) -> Result<(), RecordError> {
        for ((side, o), body) in changes.others().zip(bodies) {
            let len = o.body.as_ref().map_or(0, Vec::len) as i64;
            let body = body.map(|b| self.adopt_body(b));
            write_other(tx, id, side, o, body.as_ref().map(|b| (b, len)))?;
        }
        Ok(())
    }

    /// Turns the raw spool file `raw` (`len` bytes hashing to `hash`) into what
    /// [`Traffic::record_spooled`] stores: the body inline when small, else its preview and a
    /// zstd blob beside `raw`. Blocking, without the write lock.
    pub(crate) fn prepare_spool(
        &self,
        raw: &Path,
        len: u64,
        hash: String,
        head: &str,
    ) -> io::Result<SpooledBody> {
        if len == 0 {
            return Ok(SpooledBody::lost(0));
        }
        let mut prefix = Vec::new();
        File::open(raw)?
            .take(len.min(MAX_INDEX_BODY as u64))
            .read_to_end(&mut prefix)?;
        let ct = head_header(head, "Content-Type");
        let is_text = !kage_mime::is_binary(&ct, &prefix);
        let text_head = head.to_owned();
        let text = BodyText::read(head, || -> io::Result<Box<dyn Read + Send>> {
            Ok(Box::new(File::open(raw)?))
        })?;
        let wire_len = i64::try_from(len).unwrap_or(i64::MAX);
        if len <= MAX_INLINE_BODY as u64 {
            return Ok(SpooledBody {
                stored: StoredBody {
                    inline: Some(Cow::Owned(prefix)),
                    hash: String::new(),
                },
                text,
                text_head,
                blob: None,
                len: wire_len,
            });
        }
        let tmp = SpoolTmp(raw.with_extension("zst.tmp"));
        crate::listener::raw_tcp::encode_blob(&mut File::open(raw)?, len, &tmp.0)?;
        let preview = if is_text {
            clip_bytes(&prefix, BLOB_PREVIEW).to_vec()
        } else {
            binary_tag_sized(&ct, &prefix, len).into_bytes()
        };
        Ok(SpooledBody {
            stored: StoredBody {
                inline: Some(Cow::Owned(preview)),
                hash,
            },
            text,
            text_head,
            blob: Some(tmp),
            len: wire_len,
        })
    }

    /// [`Traffic::adopt_body`] for a body teed to disk.
    fn adopt_spool<'s>(&self, s: &'s SpooledBody) -> StoredBody<'s> {
        let mut hash = s.stored.hash.clone();
        if let Some(tmp) = s.blob.as_ref().filter(|_| !hash.is_empty())
            && let Err(err) = self.store_blob(&hash, Some(&tmp.0), &[])
        {
            error!(hash = %hash, err = %err, "[traffic] failed to store spooled blob");
            hash.clear();
        }
        StoredBody {
            inline: s.stored.inline.as_deref().map(Cow::Borrowed),
            hash,
        }
    }
}

/// The rows of one exchange to insert.
pub(crate) struct NewExchange<'e> {
    pub id: &'e str,
    pub ts: i64,
    pub host: &'e str,
    pub method: &'e str,
    pub url_template: &'e str,
    pub url: &'e str,
    pub status: i32,
    pub content_type: &'e str,
    pub req_len: i64,
    pub resp_len: i64,
    pub req_head: &'e str,
    pub req_body: &'e StoredBody<'e>,
    pub resp_head: &'e str,
    pub resp_body: &'e StoredBody<'e>,
    pub proto: &'e str,
    pub meta: &'e RecordMeta,
    /// `None` when the index is unavailable.
    pub index: Option<&'e IndexText<'e>>,
    pub marks: Marks,
}

/// A [`WriteJob`] with what was prepared of it without the write lock.
enum Ready<'j> {
    Exchange(&'j ExchangeJob, Box<ReadyJob<'j>>),
    Messages(&'j StreamBatch, Vec<ReadyMessage<'j>>),
    StreamEnd(&'j StreamEnd),
}

/// What is left to do for a written job once it is committed.
enum Written<'j> {
    /// Its index entry to make and the event to send.
    Exchange(Option<FtsJob>, Box<ExchangeEvent>),
    Messages,
    /// The stream whose end to announce.
    StreamEnd(&'j str),
}

/// An [`ExchangeJob`] prepared without the write lock. A spooled side has an empty body here.
struct ReadyJob<'j> {
    url: String,
    req: PreparedBody<'j>,
    resp: PreparedBody<'j>,
    trace: Vec<PreparedBody<'j>>,
    /// The bodies of `Changes::others`; `None` when it is the main version's.
    others: Vec<Option<PreparedBody<'j>>>,
    index: Option<IndexText<'j>>,
}

/// The index text of one side of a job recorded under `head`: read when it was queued, teed to
/// disk, or read now.
fn side_text<'j>(
    head: &str,
    body: &[u8],
    queued: Option<&'j BodyText>,
    spool: Option<&'j SpooledBody>,
) -> Cow<'j, BodyText> {
    match (spool, queued) {
        (Some(s), _) if reads_alike(&s.text_head, head) => Cow::Borrowed(&s.text),
        (Some(s), _) => Cow::Owned(s.text.inexact()),
        (None, Some(text)) => Cow::Borrowed(text),
        (None, None) => Cow::Owned(BodyText::of(head, body)),
    }
}

/// What is kept of a body whose blob could not be written.
fn unstored_body(body: &[u8]) -> PreparedBody<'_> {
    PreparedBody {
        stored: StoredBody {
            inline: Some(Cow::Borrowed(clip_bytes(body, BLOB_PREVIEW))),
            hash: String::new(),
        },
        blob: None,
        body,
    }
}

/// The protocol token (`HTTP/1.1`, `HTTP/2`, `HTTP/3`) of a request head's first line
/// (requires at least 3 space-separated tokens so a 2-token start line never treats its target
/// as a protocol), else `""`.
pub(crate) fn head_proto(head: &str) -> &str {
    let Some(line) = head.lines().next() else {
        return "";
    };
    let mut parts = line.split(' ').filter(|s| !s.is_empty());
    let _method = parts.next();
    let _target = parts.next();
    parts
        .next_back()
        .filter(|p| p.starts_with("HTTP/"))
        .unwrap_or("")
}

/// Inserts (or replaces) one `exchanges` row with its provenance columns.
pub(crate) const INSERT_EXCHANGE_SQL: &str = "INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,origin,tag,parent_id,fp_id,proto,ip,started_ms,blocked_us,wait_us,receive_us,fts_rev,edited,run_id,gate,gate_copies)\nVALUES(?,?,?,?,?,?,?,?,?,?,'',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";

/// Cleans dependent rows if an `id` already exists in `exchanges` before `INSERT OR REPLACE`.
pub(crate) fn clear_replaced_exchange(
    tx: &mut TxGuard,
    id: &str,
    fts: bool,
) -> Result<(), RecordError> {
    let replaces: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM exchanges WHERE id=?)",
            params![id],
            |r| r.get(0),
        )
        .map_err(RecordError::at(RecordStep::WriteIndex))?;
    if !replaces {
        return Ok(());
    }
    if fts {
        delete_entries(tx, "id=?", &[&id]).map_err(RecordError::at(RecordStep::WriteFullText))?;
    }
    tx.exec("DELETE FROM blob_refs WHERE exchange_id=?", params![id])
        .map_err(RecordError::at(RecordStep::RegisterBlobRef))?;
    tx.exec(
        "DELETE FROM stream_messages WHERE exchange_id=?",
        params![id],
    )
    .map_err(RecordError::at(RecordStep::ClearRewriteTrace))?;
    tx.exec(
        "DELETE FROM exchange_rewrites WHERE exchange_id=?",
        params![id],
    )
    .map_err(RecordError::at(RecordStep::ClearRewriteTrace))?;
    for table in ["exchange_versions", "stream_message_edits", "open_streams"] {
        tx.exec(
            &format!("DELETE FROM {table} WHERE exchange_id=?"),
            params![id],
        )
        .map_err(RecordError::at(RecordStep::WriteVersion))?;
    }
    Ok(())
}

/// Stores the client fingerprint of `meta` once (rows are keyed by content hash).
fn write_fingerprint(tx: &mut TxGuard, meta: &RecordMeta, ts: i64) -> Result<(), RecordError> {
    let Some(fp) = &meta.fp else {
        return Ok(());
    };
    tx.exec(
        "INSERT OR IGNORE INTO client_fingerprints(id,ja4,akamai,raw_hello,h2_spec,quic_hello,quic_ja4,quic_spec,first_ts) VALUES(?,?,?,?,?,?,?,?,?)",
        params![
            fp.id,
            fp.ja4,
            fp.akamai,
            fp.raw_hello,
            fp.h2_spec,
            fp.quic_hello,
            fp.quic_ja4,
            fp.quic_spec,
            ts
        ],
    )
    .map_err(RecordError::at(RecordStep::WriteIndex))?;
    Ok(())
}

fn log_record_failure(job: &WriteJob, err: &RecordError) {
    let job = match job {
        WriteJob::Exchange(e) => e,
        WriteJob::Messages(b) => {
            error!(
                exchange_id = %b.id,
                messages = b.rows.len(),
                step = %err.step.as_str(),
                err = %err.source,
                "[traffic] failed to record stream messages"
            );
            return;
        }
        WriteJob::StreamEnd(e) => {
            error!(
                exchange_id = %e.id,
                step = %err.step.as_str(),
                err = %err.source,
                "[traffic] failed to record the end of a stream"
            );
            return;
        }
    };
    let (rewritten, rule_ids) = applied_rules(&job.changes.lines);
    let url = job
        .rq
        .url
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    if rewritten {
        let host = job.rq.url.as_ref().map(uri_hostname).unwrap_or_default();
        error!(
            host = %host,
            step = %err.step.as_str(),
            rules = ?rule_ids,
            "[traffic] failed to record rewritten exchange"
        );
    } else {
        error!(
            url = %url,
            step = %err.step.as_str(),
            err = %err.source,
            "[traffic] failed to record exchange"
        );
    }
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_proto_requires_three_tokens() {
        assert_eq!(head_proto("GET / HTTP/1.1\nHost: a.test"), "HTTP/1.1");
        assert_eq!(head_proto("GET /path HTTP/2\nHost: a.test"), "HTTP/2");
        assert_eq!(head_proto("GET /path HTTP/3\nHost: a.test"), "HTTP/3");
        assert_eq!(head_proto("\t / HTTP/1.1\nHost: a.test"), "HTTP/1.1");
        assert_eq!(
            head_proto("GET /search?q=1 OR 1=1 HTTP/1.1\nHost: a.test"),
            "HTTP/1.1"
        );
        // 2-token start lines must never mistake target for proto.
        assert_eq!(head_proto("GET HTTP/1.1\nHost: a.test"), "");
        assert_eq!(head_proto("GET  HTTP/1.1\nHost: a.test"), "");
        assert_eq!(head_proto("GET /path\nHost: a.test"), "");
        assert_eq!(head_proto("GET /path BADVER\nHost: a.test"), "");
        assert_eq!(head_proto(""), "");
    }

    /// Several threads prepare the large bodies of a batch, in any order.
    #[test]
    fn each_large_body_of_a_batch_stays_with_its_exchange() {
        let dir = std::env::temp_dir().join(format!("kage-batch-{}", uuid::Uuid::new_v4()));
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let body = |i: usize| -> Vec<u8> {
            let len = if i.is_multiple_of(3) {
                100
            } else {
                MAX_INLINE_BODY + i
            };
            format!("{i:04} ")
                .into_bytes()
                .into_iter()
                .cycle()
                .take(len)
                .collect()
        };
        let ids: Vec<String> = (0..40).map(|_| tr.new_exchange_id(unix_now())).collect();
        let job = |(i, id): (usize, &String)| {
            WriteJob::Exchange(Box::new(ExchangeJob {
                id: id.clone(),
                ts: unix_now(),
                rq: RequestView::default(),
                rs: ResponseView {
                    status: 200,
                    head: "HTTP 200\nContent-Type: text/plain\n".to_owned(),
                    body: body(i),
                },
                changes: Changes::default(),
                meta: RecordMeta::default(),
                req_text: None,
                resp_text: None,
                req_spool: None,
                resp_spool: None,
            }))
        };
        tr.write_batch(ids.iter().enumerate().map(job).collect());
        for (i, id) in ids.iter().enumerate() {
            let view = tr.scan_view(id, 1 << 20).expect("read").expect("exchange");
            assert!(view.resp_body == body(i), "the body of exchange {i}");
        }
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn replay_tx_resolves_only_after_commit_and_emit() {
        let dir = std::env::temp_dir().join(format!(
            "kage-replay-tx-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let mut events = tr.subscribe();
        let (tx, rx) = tokio::sync::oneshot::channel();

        let url = "https://a.test/hi".parse().expect("uri");
        let headers = http::HeaderMap::new();
        tr.record(
            RequestView::on_the_wire("GET", url, "HTTP/2", None, &headers),
            ResponseView {
                body: b"ok".to_vec(),
                ..ResponseView::of(200, &headers)
            },
            Changes::default(),
            RecordMeta {
                origin: crate::origin::REPEATER.into(),
                replay_tx: Some(tx),
                proto: "HTTP/2".into(),
                ..RecordMeta::default()
            },
            None,
            None,
        );

        let id = tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .expect("oneshot timeout")
            .expect("oneshot resolved");
        assert!(!id.is_empty());
        // Committed row must be visible immediately without needing an extra flush.
        let meta = tr.meta(&id).expect("committed exchange readable");
        assert_eq!(meta.proto, "HTTP/2");
        assert_eq!(meta.origin, crate::origin::REPEATER);
        // Event was already emitted before the oneshot resolved.
        let ev = events.try_recv().expect("event already queued");
        assert_eq!(ev.id, id);
        assert_eq!(ev.proto, "HTTP/2");

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn released(copies: u32) -> Release {
        Release {
            run_id: "r1".to_owned(),
            gate: "race1".to_owned(),
            copies,
        }
    }

    fn record_released(tr: &Traffic, release: Option<Release>) -> String {
        tr.record_raw(crate::RawExchange {
            method: "POST".to_owned(),
            url: "https://shop.test/redeem".to_owned(),
            status: 200,
            release,
            ..crate::RawExchange::default()
        })
        .expect("record")
    }

    #[test]
    fn an_index_written_before_releases_takes_them() {
        let dir = std::env::temp_dir().join(format!("kage-release-{}", uuid::Uuid::new_v4()));
        let release_of = |tr: &Traffic, id: &str| {
            let view = tr.scan_view(id, 1024).expect("read").expect("exchange");
            view.release
        };
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let old = record_released(&tr, None);
        tr.close().expect("close");
        rusqlite::Connection::open(dir.join("_index/index.sqlite"))
            .expect("open index")
            .execute_batch(
                "ALTER TABLE exchanges DROP COLUMN run_id;
                 ALTER TABLE exchanges DROP COLUMN gate;
                 ALTER TABLE exchanges DROP COLUMN gate_copies;",
            )
            .expect("older version");

        for _ in 0..2 {
            let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("reopen");
            assert_eq!(release_of(&tr, &old), None);
            for release in [released(20), released(0)] {
                let id = record_released(&tr, Some(release.clone()));
                assert_eq!(release_of(&tr, &id), Some(release));
            }
            tr.close().expect("close");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_release_survives_an_archive() {
        let base = std::env::temp_dir().join(format!("kage-release-{}", uuid::Uuid::new_v4()));
        let tr = Traffic::open(base.join("src"), crate::TrafficOptions::new("")).expect("open");
        let id = record_released(&tr, Some(released(2)));
        tr.export_all(&base.join("pack")).expect("export");
        let to = Traffic::open(base.join("dst"), crate::TrafficOptions::new("")).expect("open");
        assert_eq!(to.import_archive(&base.join("pack")).expect("import"), 1);
        let view = to.scan_view(&id, 1024).expect("read").expect("exchange");
        assert_eq!(view.release, Some(released(2)));
        tr.close().expect("close");
        to.close().expect("close");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The store held the blob when the body was prepared, and GC took it before it was stored.
    #[test]
    fn a_blob_collected_before_it_is_adopted_is_written_again() {
        let dir = std::env::temp_dir().join(format!("kage-adopt-{}", uuid::Uuid::new_v4()));
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let body = vec![b'z'; MAX_INLINE_BODY + 1];
        let first = tr.adopt_body(tr.prepare_body(&body, "text/plain"));
        let again = tr.prepare_body(&body, "text/plain");
        assert!(
            again.blob.is_none(),
            "stored bodies are not compressed twice"
        );
        tr.gc_blobs().expect("gc");
        assert!(tr.read_blob(&first.hash).is_err(), "nothing referred to it");
        let stored = tr.adopt_body(again);
        assert_eq!(stored.hash, first.hash);
        assert_eq!(tr.read_blob(&stored.hash).expect("blob"), body);
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

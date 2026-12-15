//! Recording path: the write lock, exchange inserts and body spilling into the blob store.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};

use kage_engine::{Flow, Headers, uri_hostname};
use kage_query::url::template_path;
use kage_rewrite::{self as rewrite, TraceLine};
use rusqlite::params;
use sha2::{Digest, Sha256};
use tracing::error;

use super::perms::{create_dir_0700, enforce_mode_0600, enforce_mode_0700};
use super::schema::{BLOB_PREVIEW, MAX_INDEX_BODY, MAX_INLINE_BODY};
use super::views::{
    RequestView, ResponseView, binary_tag, binary_tag_sized, clip_bytes, header_lines,
    opt_nonempty, request_head,
};
use super::{Traffic, unix_now};
use crate::encoding::{index_body, range_slice};
use crate::error::{RecordError, RecordStep, Result};
use crate::rewrite::flow::{applied_rules, write_trace};
use crate::store::fts_queue::FtsJob;
use crate::store::sqlite_pool::{TextBytes, TxGuard};
use crate::store::views::ExchangeEvent;
use crate::store::writer::WriteJob;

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

#[derive(Debug, Clone, Default)]
pub(crate) struct StoredBody {
    pub inline: Option<Vec<u8>>,
    pub hash: String,
    pub index: String,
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
    pub stored: StoredBody,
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
            blob: None,
            len: i64::try_from(len).unwrap_or(i64::MAX),
        }
    }
}

/// Send-safe write lock (`Send` guard so `HostDeleteStage` can be held across `.await` points
/// while preserving sync locking across SQLite write sites).
#[derive(Clone, Default)]
pub(crate) struct WriteLock {
    inner: Arc<(Mutex<bool>, Condvar)>,
}

pub(crate) struct WriteLockGuard {
    inner: Arc<(Mutex<bool>, Condvar)>,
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
        let mut locked = mu.lock().unwrap_or_else(|e| e.into_inner());
        while *locked {
            locked = cv.wait(locked).unwrap_or_else(|e| e.into_inner());
        }
        *locked = true;
        Ok(WriteLockGuard {
            inner: Arc::clone(&self.inner),
        })
    }
}

impl Drop for WriteLockGuard {
    fn drop(&mut self) {
        let (mu, cv) = &*self.inner;
        let mut locked = mu.lock().unwrap_or_else(|e| e.into_inner());
        *locked = false;
        cv.notify_one();
    }
}

impl Traffic {
    pub(crate) fn new_exchange_id(&self, now_unix: i64) -> String {
        let n = (self.seq.fetch_add(1, Ordering::Relaxed) + 1) as u64;
        format!("{now_unix}-{n:08x}")
    }

    /// Queues a proxied exchange for the writer thread (write-behind); readers see it after
    /// [`Traffic::flush`].
    pub(crate) fn record_views(
        &self,
        rq: RequestView,
        rs: ResponseView,
        lines: &[TraceLine],
        meta: RecordMeta,
    ) {
        self.enqueue_record(rq, rs, lines, meta, None, None);
    }

    /// [`Traffic::record_views`] of an exchange with a streamed side: that side's body was
    /// teed to disk (`capture::spool`) and `rq.body` / `rs.body` stay empty.
    pub(crate) fn record_spooled(
        &self,
        rq: RequestView,
        rs: ResponseView,
        lines: &[TraceLine],
        meta: RecordMeta,
        req: Option<SpooledBody>,
        resp: Option<SpooledBody>,
    ) {
        self.enqueue_record(rq, rs, lines, meta, req, resp);
    }

    fn enqueue_record(
        &self,
        rq: RequestView,
        rs: ResponseView,
        lines: &[TraceLine],
        meta: RecordMeta,
        req_spool: Option<SpooledBody>,
        resp_spool: Option<SpooledBody>,
    ) {
        // Dropping the spools removes their temp files.
        if meta.origin == crate::origin::PROXY && !self.capture_on() {
            return;
        }
        // Decoded on the hook thread so the single writer does not decompress.
        let req_index = if req_spool.is_none() {
            index_body(&rq.header, &rq.body)
        } else {
            None
        };
        // A 206 slice that does not start the representation cannot be decoded: the stored
        // bytes are indexed as they are.
        let resp_index = if resp_spool.is_none()
            && !range_slice(u16::try_from(rs.status).unwrap_or(0), &rs.header)
        {
            index_body(&rs.header, &rs.body)
        } else {
            None
        };
        let ts = unix_now();
        let id = self.new_exchange_id(ts);
        let job = WriteJob {
            id,
            ts,
            rq,
            rs,
            lines: lines.to_vec(),
            meta,
            req_index,
            resp_index,
            req_spool,
            resp_spool,
        };
        if let Some(job) = self.writer.enqueue(job) {
            self.write_batch(vec![job]);
        }
    }

    /// Waits until every proxied exchange queued before the call is committed (or failed).
    pub fn flush(&self) {
        self.writer.flush();
    }

    /// Commits `jobs` in one transaction under the write lock, one savepoint per job so a
    /// failing exchange is logged and skipped; then queues full-text jobs, fires events, and
    /// resolves any proxy-mode replay waiters.
    pub(crate) fn write_batch(&self, mut jobs: Vec<WriteJob>) {
        let guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let mut tx = match self.db.begin() {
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
        for job in &mut jobs {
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
            match self.write_one(&mut tx, job) {
                Ok((fts, ev)) => {
                    let _ = tx.exec("RELEASE j", []);
                    written.push((fts, ev, job.meta.replay_tx.take()));
                }
                Err(err) => {
                    log_record_failure(job, &err);
                    if tx.exec("ROLLBACK TO j", []).is_err() || tx.exec("RELEASE j", []).is_err() {
                        // The transaction is unusable: drop it (rolls back) and lose the batch.
                        for (_, ev, _) in &written {
                            error!(url = %ev.url, "[traffic] failed to record exchange: batch rolled back");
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
        for (fts, ev, replay_tx) in written {
            if let (Some(job), Some(q)) = (fts, &self.ftsq) {
                q.add(job);
            }
            let id = ev.id.clone();
            self.emit(ev);
            if let Some(tx) = replay_tx {
                let _ = tx.send(id);
            }
        }
    }

    /// Spills the bodies of one exchange and writes its rows inside the open transaction.
    fn write_one(
        &self,
        tx: &mut TxGuard,
        job: &WriteJob,
    ) -> Result<(Option<FtsJob>, ExchangeEvent), RecordError> {
        let (rq, rs, meta, id, now) = (&job.rq, &job.rs, &job.meta, &job.id, job.ts);
        let (host, tmpl, raw_url, uri) = match &rq.url {
            Some(u) => (
                uri_hostname(u).to_ascii_lowercase(),
                template_path(u.path()),
                u.to_string(),
                rewrite::request_uri(u).to_owned(),
            ),
            None => (String::new(), String::new(), String::new(), String::new()),
        };
        let ct = rs.header.get("Content-Type");
        let req_head = request_head(rq, &uri);
        let resp_head = format!("HTTP {}\n{}", rs.status, header_lines(&rs.header));

        let (mut req_b, req_len) = match &job.req_spool {
            Some(s) => (self.adopt_spool(s), s.len),
            None => (
                self.spill(&rq.body, &rq.header.get("Content-Type")),
                rq.body.len() as i64,
            ),
        };
        let (mut resp_b, resp_len) = match &job.resp_spool {
            Some(s) => (self.adopt_spool(s), s.len),
            None => (self.spill(&rs.body, &ct), rs.body.len() as i64),
        };
        if let Some(idx) = &job.req_index {
            req_b.index.clone_from(idx);
        }
        if let Some(idx) = &job.resp_index {
            resp_b.index.clone_from(idx);
        }
        let trace = self.spill_trace(&job.lines);

        clear_replaced_exchange(tx, id, self.fts)?;
        write_fingerprint(tx, meta, now)?;
        let proto = if meta.proto.is_empty() {
            rq.proto.as_str()
        } else {
            meta.proto.as_str()
        };
        tx.exec(
            INSERT_EXCHANGE_SQL,
            params![
                id,
                now,
                host,
                rq.method,
                tmpl,
                raw_url,
                rs.status,
                ct,
                req_len,
                resp_len,
                meta.origin,
                meta.tag,
                meta.parent_id,
                meta.fp.as_ref().map_or("", |f| f.id.as_str()),
                proto,
                meta.ip,
                meta.timing.started_ms,
                meta.timing.blocked_us,
                meta.timing.wait_us,
                meta.timing.receive_us
            ],
        )
        .map_err(RecordError::at(RecordStep::WriteIndex))?;
        let rowid = tx.last_insert_rowid();

        tx.exec(
            "INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)\nVALUES(?,?,?,?,?,?,?)",
            params![
                id,
                TextBytes(req_head.as_bytes()),
                req_b.inline.as_deref(),
                opt_nonempty(&req_b.hash),
                TextBytes(resp_head.as_bytes()),
                resp_b.inline.as_deref(),
                opt_nonempty(&resp_b.hash)
            ],
        )
        .map_err(RecordError::at(RecordStep::WriteBody))?;

        for h in [&req_b.hash, &resp_b.hash] {
            if h.is_empty() {
                continue;
            }
            tx.exec(
                "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                params![h, id],
            )
            .map_err(RecordError::at(RecordStep::RegisterBlobRef))?;
        }

        write_trace(tx, id, &job.lines, &trace)?;

        let mut fts = None;
        if self.fts {
            let idx = [
                raw_url.as_str(),
                req_head.as_str(),
                req_b.index.as_str(),
                resp_head.as_str(),
                resp_b.index.as_str(),
            ]
            .join("\n");
            if self.ftsq.is_some() {
                tx.exec(
                    "INSERT OR REPLACE INTO ex_fts_pending(rowid,id,content) VALUES(?,?,?)",
                    params![rowid, id, TextBytes(idx.as_bytes())],
                )
                .map_err(RecordError::at(RecordStep::QueueFullText))?;
                fts = Some(FtsJob {
                    rowid,
                    id: id.clone(),
                });
            } else {
                tx.exec(
                    "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
                    params![rowid, TextBytes(idx.as_bytes())],
                )
                .map_err(RecordError::at(RecordStep::WriteFullText))?;
            }
        }
        let ev = ExchangeEvent {
            id: id.clone(),
            ts: now,
            tag: meta.tag.clone(),
            origin: meta.origin.clone(),
            parent_id: meta.parent_id.clone(),
            proto: proto.to_owned(),
            ip: meta.ip.clone(),
            host,
            method: rq.method.clone(),
            url: raw_url,
            url_template: tmpl,
            status: rs.status,
            content_type: ct,
            resp_len,
            rewritten: job
                .lines
                .iter()
                .any(|l| l.outcome == kage_rewrite::OUTCOME_APPLIED),
            hl: meta.annotation.hl.clone(),
            note: meta.annotation.note.clone(),
        };
        Ok((fts, ev))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_exchange(
        &self,
        id: &str,
        ts: i64,
        host: &str,
        method: &str,
        url_template: &str,
        raw_url: &str,
        status: i32,
        content_type: &str,
        req_len: usize,
        resp_len: usize,
        req_head: &str,
        req_b: &StoredBody,
        resp_head: &str,
        resp_b: &StoredBody,
        meta: &RecordMeta,
    ) -> Result<(), RecordError> {
        let mut tx = self
            .db
            .begin()
            .map_err(RecordError::at(RecordStep::BeginTx))?;

        clear_replaced_exchange(&mut tx, id, self.fts)?;

        write_fingerprint(&mut tx, meta, ts)?;
        let proto = if meta.proto.is_empty() {
            head_proto(req_head)
        } else {
            meta.proto.as_str()
        };
        tx.exec(
            INSERT_EXCHANGE_SQL,
            params![
                id,
                ts,
                host,
                method,
                url_template,
                raw_url,
                status,
                content_type,
                req_len as i64,
                resp_len as i64,
                meta.origin,
                meta.tag,
                meta.parent_id,
                meta.fp.as_ref().map_or("", |f| f.id.as_str()),
                proto,
                meta.ip,
                meta.timing.started_ms,
                meta.timing.blocked_us,
                meta.timing.wait_us,
                meta.timing.receive_us
            ],
        )
        .map_err(RecordError::at(RecordStep::WriteIndex))?;
        let rowid = tx.last_insert_rowid();

        tx.exec(
            "INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)\nVALUES(?,?,?,?,?,?,?)",
            params![
                id,
                TextBytes(req_head.as_bytes()),
                req_b.inline.as_deref(),
                opt_nonempty(&req_b.hash),
                TextBytes(resp_head.as_bytes()),
                resp_b.inline.as_deref(),
                opt_nonempty(&resp_b.hash)
            ],
        )
        .map_err(RecordError::at(RecordStep::WriteBody))?;

        for h in [&req_b.hash, &resp_b.hash] {
            if h.is_empty() {
                continue;
            }
            tx.exec(
                "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                params![h, id],
            )
            .map_err(RecordError::at(RecordStep::RegisterBlobRef))?;
        }

        if self.fts {
            let idx = [
                raw_url,
                req_head,
                req_b.index.as_str(),
                resp_head,
                resp_b.index.as_str(),
            ]
            .join("\n");
            tx.exec(
                "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
                params![rowid, TextBytes(idx.as_bytes())],
            )
            .map_err(RecordError::at(RecordStep::WriteFullText))?;
        }

        tx.commit().map_err(RecordError::at(RecordStep::Commit))?;
        Ok(())
    }

    pub(crate) fn spill(&self, body: &[u8], content_type: &str) -> StoredBody {
        self.spill_at(body, content_type, MAX_INLINE_BODY)
    }

    pub(crate) fn spill_at(
        &self,
        body: &[u8],
        content_type: &str,
        max_inline: usize,
    ) -> StoredBody {
        if body.is_empty() {
            return StoredBody::default();
        }
        let is_text = !kage_mime::is_binary(content_type, body);
        let index_text = if is_text {
            kage_charset::decode(content_type, clip_bytes(body, MAX_INDEX_BODY)).into_owned()
        } else {
            String::new()
        };
        if body.len() <= max_inline {
            return StoredBody {
                inline: Some(body.to_vec()),
                hash: String::new(),
                index: index_text,
            };
        }

        let hash = sha256_hex(body);
        let blob_dir = self.dir.join("_blobs").join("sha256").join(&hash[..2]);
        if let Err(err) = create_dir_0700(&blob_dir) {
            error!(err = %err, "[traffic] failed to create blob directory");
            return StoredBody {
                inline: Some(clip_bytes(body, BLOB_PREVIEW).to_vec()),
                hash: String::new(),
                index: index_text,
            };
        }
        let _ = enforce_mode_0700(&blob_dir);

        let blob_path = crate::listener::raw_tcp::blob_file(&blob_dir, &hash);
        if !crate::listener::raw_tcp::blob_stored(&blob_dir, &hash) {
            if let Err(err) =
                crate::listener::raw_tcp::write_blob_atomic(&blob_dir, &blob_path, &hash, body)
            {
                error!(hash = %hash, err = %err, "[traffic] failed to write blob");
                return StoredBody {
                    inline: Some(clip_bytes(body, BLOB_PREVIEW).to_vec()),
                    hash: String::new(),
                    index: index_text,
                };
            }
        } else if blob_path.exists()
            && let Err(err) = enforce_mode_0600(&blob_path)
        {
            error!(hash = %hash, err = %err, "[traffic] failed to restrict blob");
        }

        // The preview keeps the body's bytes: readers decode them in the body's charset.
        let inline = if is_text {
            clip_bytes(body, BLOB_PREVIEW).to_vec()
        } else {
            binary_tag(content_type, body).into_bytes()
        };
        StoredBody {
            inline: Some(inline),
            hash,
            index: index_text,
        }
    }

    pub(crate) fn spill_trace(&self, lines: &[TraceLine]) -> Vec<StoredBody> {
        lines.iter().map(|l| self.spill(&l.after, "")).collect()
    }

    /// Turns the raw spool file `raw` (`len` bytes hashing to `hash`) into what
    /// [`Traffic::record_spooled`] stores: the body inline when small, else its preview and a
    /// zstd blob beside `raw`. Blocking, without the write lock.
    pub(crate) fn prepare_spool(
        &self,
        raw: &Path,
        len: u64,
        hash: String,
        header: &Headers,
    ) -> io::Result<SpooledBody> {
        if len == 0 {
            return Ok(SpooledBody::lost(0));
        }
        let mut prefix = Vec::new();
        File::open(raw)?
            .take(len.min(MAX_INDEX_BODY as u64))
            .read_to_end(&mut prefix)?;
        let ct = header.get("Content-Type");
        let is_text = !kage_mime::is_binary(&ct, &prefix);
        let index = index_body(header, &prefix).unwrap_or_else(|| {
            if is_text {
                kage_charset::decode(&ct, &prefix).into_owned()
            } else {
                String::new()
            }
        });
        let wire_len = i64::try_from(len).unwrap_or(i64::MAX);
        if len <= MAX_INLINE_BODY as u64 {
            return Ok(SpooledBody {
                stored: StoredBody {
                    inline: Some(prefix),
                    hash: String::new(),
                    index,
                },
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
                inline: Some(preview),
                hash,
                index,
            },
            blob: Some(tmp),
            len: wire_len,
        })
    }

    /// Moves a prepared spool blob into the blob store (under the write lock, so blob GC never
    /// sees it unreferenced); the body without its blob when that fails.
    fn adopt_spool(&self, s: &SpooledBody) -> StoredBody {
        let hash = &s.stored.hash;
        let Some(tmp) = s.blob.as_ref().filter(|_| !hash.is_empty()) else {
            return s.stored.clone();
        };
        let unstored = || StoredBody {
            inline: s.stored.inline.clone(),
            hash: String::new(),
            index: s.stored.index.clone(),
        };
        let blob_dir = self.dir.join("_blobs").join("sha256").join(&hash[..2]);
        if let Err(err) = create_dir_0700(&blob_dir) {
            error!(err = %err, "[traffic] failed to create blob directory");
            return unstored();
        }
        let _ = enforce_mode_0700(&blob_dir);
        let blob_path = crate::listener::raw_tcp::blob_file(&blob_dir, hash);
        // Already stored: the temp goes when the spool drops.
        if !crate::listener::raw_tcp::blob_stored(&blob_dir, hash)
            && let Err(err) = std::fs::rename(&tmp.0, &blob_path)
            && !blob_path.exists()
        {
            error!(hash = %hash, err = %err, "[traffic] failed to store spooled blob");
            return unstored();
        }
        if blob_path.exists()
            && let Err(err) = enforce_mode_0600(&blob_path)
        {
            error!(hash = %hash, err = %err, "[traffic] failed to restrict blob");
        }
        s.stored.clone()
    }
}

/// Inserts (or replaces) one `exchanges` row with its provenance columns.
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

pub(crate) const INSERT_EXCHANGE_SQL: &str = "INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,origin,tag,parent_id,fp_id,proto,ip,started_ms,blocked_us,wait_us,receive_us)\nVALUES(?,?,?,?,?,?,?,?,?,?,'',?,?,?,?,?,?,?,?,?,?)";

/// Cleans dependent rows if an `id` already exists in `exchanges` before `INSERT OR REPLACE`.
pub(crate) fn clear_replaced_exchange(
    tx: &mut TxGuard,
    id: &str,
    fts: bool,
) -> Result<(), RecordError> {
    if fts {
        tx.exec(
            "DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE id=?)",
            params![id],
        )
        .map_err(RecordError::at(RecordStep::WriteFullText))?;
        tx.exec(
            "DELETE FROM ex_fts_pending WHERE rowid IN (SELECT rowid FROM exchanges WHERE id=?)",
            params![id],
        )
        .map_err(RecordError::at(RecordStep::WriteFullText))?;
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
    let (rewritten, rule_ids) = applied_rules(&job.lines);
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
    use kage_engine::Headers;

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

        let rq = RequestView {
            method: "GET".into(),
            url: Some("https://a.test/hi".parse().expect("uri")),
            proto: "HTTP/2".into(),
            header: Headers::new(),
            raw_host: "a.test".into(),
            body: Vec::new(),
            unavailable: false,
        };
        let rs = ResponseView {
            status: 200,
            header: Headers::new(),
            body: b"ok".to_vec(),
        };
        tr.record_views(
            rq,
            rs,
            &[],
            RecordMeta {
                origin: crate::origin::REPEATER.into(),
                replay_tx: Some(tx),
                proto: "HTTP/2".into(),
                ..RecordMeta::default()
            },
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
}

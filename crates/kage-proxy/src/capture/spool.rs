//! Tees a streamed body to disk while it is forwarded unchanged, so an exchange of any size is
//! recorded in full without holding its body in memory.
//!
//! [`tee`] wraps the body: each chunk goes through a bounded channel (backpressure on the
//! forwarded stream) to a task that appends it to a raw temp file under `_blobs/spool` on the
//! blocking pool and hashes it. When the stream ends the raw file becomes a [`SpooledBody`]
//! (`Traffic::prepare_spool`), reported on the returned oneshot.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use futures_util::Stream;
use kage_engine::{BodyStream, ProxyError};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::PollSender;

use crate::rewrite::secrets::{Hider, Secrets, without_field};
use crate::store::agent::{coded_reader, head_headers_joined};
use crate::store::perms::create_dir_0700;
use crate::store::{SpoolTmp, SpooledBody, Traffic};

/// Chunks queued between the stream and the disk writer.
const SPOOL_QUEUE: usize = 64;
/// Chunks written in one blocking-pool call.
const SPOOL_BATCH: usize = 64;
/// Write buffer of the raw spool file.
const SPOOL_BUF: usize = 256 << 10;

/// How a teed body ended.
#[derive(Debug)]
pub(crate) struct SpoolOutcome {
    pub body: SpooledBody,
    /// Secrets were left out of it.
    pub hid: bool,
    /// It is kept without its `Content-Encoding`, which hid them.
    pub decoded: bool,
    /// What follows what is kept was too large, or did not decode.
    pub cut: bool,
    /// The stream reached its end (not an error or a drop).
    pub complete: bool,
    /// Why the body was not stored (`body` then holds nothing but its length).
    pub error: Option<String>,
    /// When the stream ended.
    pub ended: Instant,
}

/// Wraps `inner`, the body of the message with the stored head `head`, so its chunks are also written to disk; the receiver resolves once the
/// stream ended and the body is ready to record, or fails when the traffic store went away
/// first. The values of `secrets` are left out: of a compressed body once all of it is there.
pub(crate) fn tee(
    t: &Arc<Traffic>,
    inner: BodyStream,
    head: String,
    secrets: Secrets,
) -> (BodyStream, oneshot::Receiver<SpoolOutcome>) {
    let (tx, mut rx) = mpsc::channel::<Bytes>(SPOOL_QUEUE);
    let (out_tx, out_rx) = oneshot::channel();
    let end: Arc<OnceLock<(bool, Instant)>> = Arc::new(OnceLock::new());
    let weak = Arc::downgrade(t);
    let mut writer = Writer::new(t.dir.join("_blobs").join("spool"), secrets, &head);
    let end_c = Arc::clone(&end);
    tokio::spawn(async move {
        while let Some(first) = rx.recv().await {
            let mut batch = Vec::with_capacity(1);
            batch.push(first);
            while batch.len() < SPOOL_BATCH {
                match rx.try_recv() {
                    Ok(c) => batch.push(c),
                    Err(_) => break,
                }
            }
            writer = match tokio::task::spawn_blocking(move || {
                for c in &batch {
                    writer.write(c);
                }
                writer
            })
            .await
            {
                Ok(w) => w,
                Err(_) => return,
            };
        }
        let (complete, ended) = end_c.get().copied().unwrap_or((false, Instant::now()));
        let Some(t) = weak.upgrade() else {
            return;
        };
        let Ok(outcome) =
            tokio::task::spawn_blocking(move || writer.finish(&t, &head, complete, ended)).await
        else {
            return;
        };
        let _ = out_tx.send(outcome);
    });
    let s = TeeStream {
        inner,
        tx: Some(PollSender::new(tx)),
        end,
    };
    (Box::pin(s), out_rx)
}

/// The raw spool file being written (on the blocking pool between batches).
struct Writer {
    dir: PathBuf,
    file: Option<BufWriter<File>>,
    raw: Option<SpoolTmp>,
    hasher: Sha256,
    len: u64,
    error: Option<String>,
    hider: Option<Hider>,
    /// Those to look for once the body is decoded.
    within: Option<Secrets>,
}

/// Most bytes kept of a decoded body.
const MAX_DECODED: u64 = 1 << 30;

impl Writer {
    fn new(dir: PathBuf, secrets: Secrets, head: &str) -> Self {
        let any = !secrets.is_empty();
        let coded = any && !head_headers_joined(head, "Content-Encoding").is_empty();
        Self {
            dir,
            file: None,
            raw: None,
            hasher: Sha256::new(),
            len: 0,
            error: None,
            hider: (any && !coded).then(|| Hider::new(secrets.clone())),
            within: coded.then_some(secrets),
        }
    }

    fn write(&mut self, c: &[u8]) {
        let Some(h) = &mut self.hider else {
            return self.store(c);
        };
        let mut out = Vec::with_capacity(c.len());
        h.push(c, &mut out);
        self.store(&out);
    }

    fn store(&mut self, c: &[u8]) {
        if c.is_empty() {
            return;
        }
        self.len += c.len() as u64;
        if self.error.is_some() {
            return;
        }
        if let Err(e) = self.append(c) {
            self.error = Some(e.to_string());
            self.file = None;
            self.raw = None;
        }
    }

    fn append(&mut self, c: &[u8]) -> std::io::Result<()> {
        if self.file.is_none() {
            create_dir_0700(&self.dir)?;
            let path = self.dir.join(format!("{}.tmp", uuid::Uuid::new_v4()));
            #[cfg(unix)]
            let f = {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)?
            };
            #[cfg(not(unix))]
            let f = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)?;
            self.raw = Some(SpoolTmp(path));
            self.file = Some(BufWriter::with_capacity(SPOOL_BUF, f));
        }
        self.hasher.update(c);
        if let Some(f) = &mut self.file {
            f.write_all(c)?;
        }
        Ok(())
    }

    /// Writes out what is buffered.
    fn close(&mut self) {
        if let Some(mut f) = self.file.take()
            && let Err(e) = f.flush()
            && self.error.is_none()
        {
            self.error = Some(e.to_string());
        }
    }

    /// The compressed body written here, decoded and without the secrets, whether its end is
    /// missing and whether it was decoded; `None` when it holds none.
    fn without_secrets(&mut self, head: &str) -> Option<(Self, bool, bool)> {
        let secrets = self.within.take()?;
        let raw = self.raw.as_ref().filter(|_| self.error.is_none())?;
        let mut plain = Self::new(self.dir.clone(), Secrets::default(), "");
        let file = match File::open(&raw.0) {
            Ok(f) => f,
            Err(e) => {
                self.error = Some(e.to_string());
                return None;
            }
        };
        let (reader, coded) = coded_reader(head, Box::new(std::io::BufReader::new(file)));
        let hid = secrets.hide_coded(reader, MAX_DECODED, |b| {
            plain.store(b);
            plain.error.is_none()
        });
        plain.close();
        hid.any.then_some((plain, hid.cut, coded))
    }

    fn finish(mut self, t: &Traffic, head: &str, complete: bool, ended: Instant) -> SpoolOutcome {
        let mut hid = false;
        if let Some(mut h) = self.hider.take() {
            let mut out = Vec::new();
            h.end(&mut out);
            self.store(&out);
            hid = h.hid;
        }
        self.close();
        let mut cut = false;
        let mut decoded = false;
        let mut plain_head = None;
        if let Some((plain, was_cut, coded)) = self.without_secrets(head) {
            self = plain;
            (hid, cut, decoded) = (true, was_cut, coded);
            plain_head = coded.then(|| without_field(head, "Content-Encoding"));
        }
        let head = plain_head.as_deref().unwrap_or(head);
        let body = match (&self.error, &self.raw) {
            (None, Some(raw)) => {
                let hash = hex::encode(self.hasher.finalize_reset());
                match t.prepare_spool(&raw.0, self.len, hash, head) {
                    Ok(b) => b,
                    Err(e) => {
                        self.error = Some(e.to_string());
                        SpooledBody::lost(self.len)
                    }
                }
            }
            _ => SpooledBody::lost(self.len),
        };
        // Dropping `raw` removes the raw temp; the prepared blob is its own temp.
        drop(self.raw.take());
        SpoolOutcome {
            body,
            hid,
            decoded,
            cut,
            complete,
            error: self.error,
            ended,
        }
    }
}

/// The forwarded body: every chunk also goes to the spool task.
struct TeeStream {
    inner: BodyStream,
    tx: Option<PollSender<Bytes>>,
    end: Arc<OnceLock<(bool, Instant)>>,
}

impl TeeStream {
    fn finish(&mut self, complete: bool) {
        let _ = self.end.set((complete, Instant::now()));
        // Closes the channel: the spool task finishes the file.
        self.tx = None;
    }
}

impl Stream for TeeStream {
    type Item = Result<Bytes, ProxyError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(tx) = &mut self.tx {
            match tx.poll_reserve(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {}
                // The spool task is gone: keep forwarding.
                Poll::Ready(Err(_)) => self.tx = None,
            }
        }
        match self.inner.as_mut().poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => {
                if !chunk.is_empty()
                    && let Some(tx) = &mut self.tx
                {
                    let _ = tx.send_item(chunk.clone());
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(e))) => {
                self.finish(false);
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                self.finish(true);
                Poll::Ready(None)
            }
        }
    }
}

impl Drop for TeeStream {
    fn drop(&mut self) {
        self.finish(false);
    }
}

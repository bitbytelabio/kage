//! The THREADED engine: one task per connection slot, raw HTTP/1.1 with optional pipelining,
//! last-byte gates and mid-request pauses.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio::io::{AsyncWriteExt, WriteHalf};

use super::{BoxIo, EngineCore, Job};
use kage_wire::bytes::find;
use kage_wire::http1::{ReadError, ResponseReader, read_response};

enum WriteFail {
    Io(io::Error),
    EarlyRead,
}

impl From<io::Error> for WriteFail {
    fn from(e: io::Error) -> Self {
        WriteFail::Io(e)
    }
}

struct Conn {
    id: String,
    reader: ResponseReader,
    writer: WriteHalf<BoxIo>,
    /// Requests written on this connection.
    sent: usize,
    /// Responses read on this connection.
    answered: usize,
}

pub(crate) async fn worker(core: Arc<EngineCore>) {
    tokio::select! {
        () = run(Arc::clone(&core)) => {}
        () = core.cancel.cancelled() => {}
    }
}

/// The next job, with its slot; `None` when cancelled.
async fn next_job(core: &Arc<EngineCore>) -> Option<Job> {
    loop {
        let job = core.next_job().await?;
        if let Some(job) = core.seat(job).await {
            return Some(job);
        }
    }
}

async fn run(core: Arc<EngineCore>) {
    let mut failures: u32 = 0;
    loop {
        let Some(job) = next_job(&core).await else {
            return;
        };
        let io = match core.connect().await {
            Ok((io, _)) => io,
            Err(e) => {
                core.retry_or_fail(job, format!("connect: {e}"));
                failures += 1;
                tokio::time::sleep(Duration::from_millis(200 << failures.min(7))).await;
                continue;
            }
        };
        failures = 0;
        let id = (core.connections.fetch_add(1, Ordering::Relaxed) + 1).to_string();
        let (rd, writer) = tokio::io::split(io);
        let mut conn = Conn {
            id,
            reader: ResponseReader::new(Box::new(rd), core.cfg.read_size),
            writer,
            sent: 0,
            answered: 0,
        };
        let mut held = Some(job);
        loop {
            let first = match held.take() {
                Some(job) => job,
                None => match next_job(&core).await {
                    Some(job) => job,
                    None => return,
                },
            };
            let room = core.cfg.requests_per_connection - conn.sent;
            let first_gated = first.gate.is_some();
            let mut batch = vec![first];
            // Never pipeline gated jobs: two jobs on the same worker cannot both wait at a gate.
            if !first_gated {
                while batch.len() < core.cfg.read_freq.min(room) {
                    match core.try_next_slotted() {
                        Some(mut job) if job.gate.is_some() => {
                            // Do not hold a second pool permit while `batch` runs: release its
                            // slot and return it to the front of the retry queue.
                            job.release_slot();
                            core.queue.push_retry(job);
                            break;
                        }
                        Some(job) => batch.push(job),
                        None => break,
                    }
                }
            }
            if !conn.run_batch(&core, batch).await || conn.sent >= core.cfg.requests_per_connection
            {
                break;
            }
        }
    }
}

impl Conn {
    /// Writes then reads one batch; returns whether the connection can be reused.
    async fn run_batch(&mut self, core: &Arc<EngineCore>, batch: Vec<Job>) -> bool {
        let mut written: VecDeque<(Job, Instant)> = VecDeque::with_capacity(batch.len());
        let mut pending: VecDeque<Job> = batch.into();
        while let Some(mut job) = pending.pop_front() {
            match self.write_job(core, &mut job).await {
                Ok(sent) => {
                    core.sent.fetch_add(1, Ordering::Relaxed);
                    self.sent += 1;
                    written.push_back((job, sent));
                }
                Err(fail) => {
                    let err = match fail {
                        WriteFail::Io(e) => {
                            let err = format!("write: {e}");
                            core.retry_or_fail(job, err.clone());
                            err
                        }
                        WriteFail::EarlyRead => {
                            let err = "early-response".to_owned();
                            core.fail_permanently(job, err.clone());
                            err
                        }
                    };
                    for (job, _) in written {
                        core.retry_or_fail(job, err.clone());
                    }
                    for job in pending {
                        core.retry_or_fail(job, err.clone());
                    }
                    return false;
                }
            }
        }

        let ignore_length = core.ignore_length.load(Ordering::Relaxed);
        while let Some((job, sent)) = written.pop_front() {
            let mut on_chunk = |chunk: &[u8]| core.read_event(chunk);
            let res = read_response(
                &mut self.reader,
                job.head_request,
                ignore_length,
                core.cfg.timeout,
                &mut on_chunk,
                &|m: &str| core.log.line(m),
            )
            .await;
            match res {
                Ok(resp) => {
                    self.answered += 1;
                    let close = resp.close_after;
                    core.finish(job, &self.id, sent, resp);
                    if close {
                        for (job, _) in written {
                            core.requeue(job);
                        }
                        return false;
                    }
                }
                Err(e) => {
                    let err = e.to_string();
                    // A connection the server closed after answering earlier requests never saw
                    // this one.
                    if matches!(e, ReadError::Eof) && self.answered > 0 {
                        core.requeue(job);
                        for (job, _) in written {
                            core.requeue(job);
                        }
                    } else {
                        core.retry_or_fail(job, err.clone());
                        for (job, _) in written {
                            core.retry_or_fail(job, err.clone());
                        }
                    }
                    return false;
                }
            }
        }
        true
    }

    async fn write(&mut self, timeout: Duration, bytes: &[u8]) -> io::Result<()> {
        let fut = async {
            self.writer.write_all(bytes).await?;
            self.writer.flush().await
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timed out"))?
    }

    /// Writes one request; returns when it counts as sent.
    async fn write_job(&mut self, core: &EngineCore, job: &mut Job) -> Result<Instant, WriteFail> {
        let bytes = Arc::clone(&job.bytes);
        self.write_parts(core, job, &bytes).await
    }

    async fn write_parts(
        &mut self,
        core: &EngineCore,
        job: &mut Job,
        bytes: &[u8],
    ) -> Result<Instant, WriteFail> {
        let len = bytes.len();
        let timeout = core.cfg.timeout;
        if let Some(gate) = job.gate.clone() {
            let split = len.saturating_sub(1);
            self.write(timeout, &bytes[..split]).await?;
            job.gate_reached = true;
            gate.wait_for_go().await;
            self.write(timeout, &bytes[split..]).await?;
            return Ok(Instant::now());
        }
        if job.pause_before != 0 {
            let end = if job.pause_before < 0 {
                len as i64 + job.pause_before
            } else {
                job.pause_before - 1
            };
            let end = end.clamp(0, len as i64) as usize;
            self.write(timeout, &bytes[..end]).await?;
            let sent = Instant::now();
            self.pause(core, job.pause_time_ms).await?;
            self.write(timeout, &bytes[end..]).await?;
            return Ok(sent);
        }
        if !job.pause_markers.is_empty() {
            let sent = Instant::now();
            let mut at = 0;
            while let Some(end) = job
                .pause_markers
                .iter()
                .filter(|m| !m.is_empty())
                .filter_map(|m| find(&bytes[at..], m).map(|i| at + i + m.len()))
                .min()
            {
                self.write(timeout, &bytes[at..end]).await?;
                at = end;
                self.pause(core, job.pause_time_ms).await?;
            }
            self.write(timeout, &bytes[at..]).await?;
            return Ok(sent);
        }
        self.write(timeout, bytes).await?;
        Ok(Instant::now())
    }

    /// Waits up to `ms` or until the server sends something.
    async fn pause(&mut self, core: &EngineCore, ms: u64) -> Result<(), WriteFail> {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(ms)) => Ok(()),
            r = self.reader.fill_more() => match r {
                Ok(n) if n > 0 && core.cfg.explode_on_early_read => Err(WriteFail::EarlyRead),
                Ok(_) => Ok(()),
                Err(e) => Err(WriteFail::Io(e)),
            },
        }
    }
}

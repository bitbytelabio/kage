//! The HTTP2 engine: our own frame client, one connection per slot, many streams per connection.

use std::collections::HashMap;
use std::io;
use std::mem;
use std::pin::pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use super::{BoxIo, EngineCore, Job, lock, signed_us};
use crate::endpoint::Scheme;
use crate::h2::frame::{self, Frame};
use crate::h2::hpack;
use crate::h2::translate::{render_head, to_h2};
use crate::http1::{MAX_RESPONSE, decode_body};

const DEFAULT_WINDOW: i64 = 65_535;
const OUR_WINDOW: u32 = 1 << 30;
const CANCEL: u32 = 0x8;
/// Largest header block (HEADERS plus CONTINUATION frames) the reader buffers.
const MAX_HEADER_BLOCK: usize = 1 << 20;
/// We never raise SETTINGS_MAX_FRAME_SIZE, so the peer may not send larger frames.
const MAX_FRAME: usize = 16_384;
/// We never advertise SETTINGS_HEADER_TABLE_SIZE, so the peer's table stays at the default.
const HEADER_TABLE_SIZE: usize = 4_096;

/// How a stream's last frame goes out.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinalFrame {
    /// Right after the request's other frames.
    Streamed,
    /// Held back on purpose (single-packet attack); timeouts start when it is sent.
    Held,
}

pub(crate) struct StreamState {
    job: Job,
    window: i64,
    status: Option<Vec<u8>>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Vec<u8>,
    header_at: Option<Instant>,
    /// When the request's last frame was written; the stream completes only once this is set.
    sent: Option<Instant>,
    opened_at: Instant,
    final_frame: FinalFrame,
    /// When END_STREAM arrived.
    ended: Option<Instant>,
}

pub(crate) struct ConnState {
    pub(crate) max_concurrent: usize,
    initial_window: i64,
    pub(crate) max_frame: usize,
    conn_window: i64,
    streams: HashMap<u32, StreamState>,
    goaway: bool,
    pub(crate) closed: bool,
    /// Streams that completed with a response.
    completed: usize,
}

impl ConnState {
    pub(crate) fn in_flight(&self) -> usize {
        self.streams.len()
    }

    /// The connection send window and the initial window of new streams.
    pub(crate) fn send_windows(&self) -> (i64, i64) {
        (self.conn_window, self.initial_window)
    }
}

pub(crate) struct ConnShared {
    core: Arc<EngineCore>,
    conn_id: String,
    writer: tokio::sync::Mutex<WriteHalf<BoxIo>>,
    pub(crate) state: Mutex<ConnState>,
    /// Window updates, completed streams, settings, GOAWAY and closure.
    changed: Notify,
    pub(crate) ping_ack: Notify,
    pub(crate) settings_seen: watch::Sender<bool>,
}

/// An open HTTP/2 connection; dropping it stops the reader task.
pub(crate) struct H2Conn {
    pub(crate) shared: Arc<ConnShared>,
    reader: JoinHandle<()>,
}

impl Drop for H2Conn {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl H2Conn {
    /// Connects, negotiates h2 (ALPN or prior knowledge) and starts the reader task.
    pub(crate) async fn open(core: &Arc<EngineCore>) -> Result<H2Conn, String> {
        let (io, alpn) = core.connect().await.map_err(|e| format!("connect: {e}"))?;
        if core.cfg.endpoint.scheme == Scheme::Https && alpn.as_deref() != Some(b"h2") {
            return Err("server did not negotiate h2 (ALPN)".to_owned());
        }
        let conn_id = (core.connections.fetch_add(1, Ordering::Relaxed) + 1).to_string();
        let (rd, mut wr) = tokio::io::split(io);
        let mut hello = frame::PREFACE.to_vec();
        hello.extend(frame::settings(&[
            (frame::SETTINGS_ENABLE_PUSH, 0),
            (frame::SETTINGS_INITIAL_WINDOW_SIZE, OUR_WINDOW),
        ]));
        hello.extend(frame::window_update(0, OUR_WINDOW - DEFAULT_WINDOW as u32));
        wr.write_all(&hello)
            .await
            .map_err(|e| format!("write: {e}"))?;
        wr.flush().await.map_err(|e| format!("write: {e}"))?;
        let shared = Arc::new(ConnShared {
            core: Arc::clone(core),
            conn_id,
            writer: tokio::sync::Mutex::new(wr),
            state: Mutex::new(ConnState {
                max_concurrent: 100,
                initial_window: DEFAULT_WINDOW,
                max_frame: 16_384,
                conn_window: DEFAULT_WINDOW,
                streams: HashMap::new(),
                goaway: false,
                closed: false,
                completed: 0,
            }),
            changed: Notify::new(),
            ping_ack: Notify::new(),
            settings_seen: watch::Sender::new(false),
        });
        let reader = tokio::spawn(reader_loop(Arc::clone(&shared), rd));
        Ok(H2Conn { shared, reader })
    }
}

impl ConnShared {
    pub(crate) async fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let mut w = self.writer.lock().await;
        w.write_all(bytes).await?;
        w.flush().await
    }

    /// Registers stream `id` for `job`, `reserved` body bytes already taken from the send
    /// windows; its response completes once [`ConnShared::mark_sent`] ran.
    pub(crate) fn register(&self, id: u32, job: Job, reserved: usize, final_frame: FinalFrame) {
        let mut st = lock(&self.state);
        let reserved = reserved as i64;
        let window = st.initial_window - reserved;
        st.conn_window -= reserved;
        st.streams.insert(
            id,
            StreamState {
                job,
                window,
                status: None,
                headers: Vec::new(),
                body: Vec::new(),
                header_at: None,
                sent: None,
                opened_at: Instant::now(),
                final_frame,
                ended: None,
            },
        );
    }

    pub(crate) fn mark_sent(&self, id: u32, at: Instant) {
        let done = {
            let mut st = lock(&self.state);
            match st.streams.get_mut(&id) {
                Some(s) => {
                    s.sent = Some(at);
                    if s.ended.is_some() {
                        st.streams.remove(&id)
                    } else {
                        None
                    }
                }
                None => None,
            }
        };
        if let Some(s) = done {
            self.finish(s);
        }
    }

    fn finish(&self, s: StreamState) {
        let sent = s.sent.unwrap_or_else(Instant::now);
        let ended = s.ended.unwrap_or_else(Instant::now);
        let header_at = s.header_at.unwrap_or(ended);
        let head = render_head(s.status.as_deref().unwrap_or(b"0"), &s.headers);
        let body = decode_body(&head, s.body);
        {
            let core = &self.core;
            let mut rec = lock(&s.job.record);
            rec.connection_id = self.conn_id.clone();
            rec.sent_us = core.us_since_start(sent);
            rec.ttfb_us = signed_us(sent, header_at);
            rec.ttlb_us = signed_us(sent, ended);
            rec.arrival_us = core.us_since_start(header_at);
            let mut response = head;
            response.extend_from_slice(&body);
            rec.set_response(Some(response));
            rec.error = None;
            if let Some(gate) = &s.job.gate {
                gate.record_answer(rec.id, rec.ttfb_us);
            }
        }
        lock(&self.state).completed += 1;
        self.core.complete(s.job);
        self.changed.notify_waiters();
    }

    /// Marks the connection closed and fails every open stream.
    pub(crate) fn fail_all(&self, err: &str) {
        let streams = {
            let mut st = lock(&self.state);
            st.closed = true;
            mem::take(&mut st.streams)
        };
        for (_, s) in streams {
            self.core.retry_or_fail(s.job, err.to_owned());
        }
        self.settings_seen.send_replace(true);
        self.changed.notify_waiters();
        self.ping_ack.notify_waiters();
    }

    fn fail_stream(&self, id: u32, err: String, retry: bool) {
        let s = lock(&self.state).streams.remove(&id);
        if let Some(mut s) = s {
            if !retry {
                s.job.attempts = u32::MAX;
            }
            self.core.retry_or_fail(s.job, err);
            self.changed.notify_waiters();
        }
    }

    /// Waits until `ready` holds for the connection state or the connection closes.
    pub(crate) async fn wait_until(&self, ready: impl Fn(&ConnState) -> bool) {
        loop {
            let mut notified = pin!(self.changed.notified());
            notified.as_mut().enable();
            {
                let st = lock(&self.state);
                if st.closed || ready(&st) {
                    return;
                }
            }
            notified.await;
        }
    }

    /// Writes `body` as DATA frames within the peer's flow-control windows.
    async fn send_body(&self, id: u32, body: &[u8]) -> io::Result<()> {
        let mut off = 0;
        while off < body.len() {
            let n = loop {
                let mut notified = pin!(self.changed.notified());
                notified.as_mut().enable();
                {
                    let mut st = lock(&self.state);
                    if st.closed {
                        return Err(io::ErrorKind::BrokenPipe.into());
                    }
                    let conn_window = st.conn_window;
                    let max_frame = st.max_frame;
                    let Some(s) = st.streams.get_mut(&id) else {
                        // Reset or timed out: nothing left to send.
                        return Ok(());
                    };
                    let avail = conn_window
                        .min(s.window)
                        .min(max_frame as i64)
                        .min((body.len() - off) as i64);
                    if avail > 0 {
                        s.window -= avail;
                        st.conn_window -= avail;
                        break avail as usize;
                    }
                }
                notified.await;
            };
            let end = off + n == body.len();
            self.write(&frame::data(id, &body[off..off + n], end))
                .await?;
            off += n;
        }
        Ok(())
    }

    /// Sends one request on stream `id`; a request that can't be translated fails at once.
    async fn send_request(&self, id: u32, job: Job) -> io::Result<()> {
        let req = match to_h2(&job.bytes, &self.core.cfg.endpoint) {
            Ok(r) => r,
            Err(e) => {
                let mut job = job;
                job.attempts = u32::MAX;
                self.core.retry_or_fail(job, e);
                return Ok(());
            }
        };
        let block = hpack::encode(&req.headers);
        let max_frame = lock(&self.state).max_frame;
        self.register(id, job, 0, FinalFrame::Streamed);
        self.write(&frame::headers(id, &block, req.body.is_empty(), max_frame))
            .await?;
        self.send_body(id, &req.body).await?;
        self.core.sent.fetch_add(1, Ordering::Relaxed);
        self.mark_sent(id, Instant::now());
        Ok(())
    }

    fn check_timeouts(&self) -> Vec<u32> {
        let timeout = self.core.cfg.timeout;
        let st = lock(&self.state);
        st.streams
            .iter()
            .filter(|(_, s)| {
                let since = match (s.sent, s.final_frame) {
                    (Some(sent), _) => Some(sent),
                    (None, FinalFrame::Streamed) => Some(s.opened_at),
                    (None, FinalFrame::Held) => None,
                };
                since.is_some_and(|t| t.elapsed() > timeout)
            })
            .map(|(&id, _)| id)
            .collect()
    }
}

/// Frames read so far of a header block that has not seen END_HEADERS.
struct PartialBlock {
    stream: u32,
    end_stream: bool,
    block: Vec<u8>,
}

async fn reader_loop(shared: Arc<ConnShared>, mut rd: ReadHalf<BoxIo>) {
    let mut decoder = loona_hpack::Decoder::new();
    decoder.set_max_allowed_table_size(HEADER_TABLE_SIZE);
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut partial: Option<PartialBlock> = None;
    let mut received: u64 = 0;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let err = 'conn: loop {
        loop {
            if frame::next_len(&buf).is_some_and(|len| len > MAX_FRAME) {
                break 'conn "frame exceeds SETTINGS_MAX_FRAME_SIZE".to_owned();
            }
            let Some(f) = frame::parse(&mut buf) else {
                break;
            };
            if let Err(e) = handle(&shared, f, &mut decoder, &mut partial, &mut received).await {
                break 'conn e;
            }
        }
        tokio::select! {
            r = rd.read(&mut chunk) => match r {
                Ok(0) => break "connection closed".to_owned(),
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) => break format!("read: {e}"),
            },
            _ = tick.tick() => {
                for id in shared.check_timeouts() {
                    let _ = shared.write(&frame::rst_stream(id, CANCEL)).await;
                    shared.fail_stream(id, "timeout".to_owned(), true);
                }
            }
        }
    };
    shared.fail_all(&err);
}

async fn handle(
    shared: &ConnShared,
    f: Frame,
    decoder: &mut loona_hpack::Decoder<'static>,
    partial: &mut Option<PartialBlock>,
    received: &mut u64,
) -> Result<(), String> {
    if partial.is_some() && f.kind != frame::CONTINUATION {
        return Err("expected CONTINUATION".to_owned());
    }
    match f.kind {
        frame::SETTINGS if !f.has(frame::ACK) => {
            {
                let mut st = lock(&shared.state);
                for [a, b, c, d, e, g] in f.payload.as_chunks::<6>().0 {
                    let id = u16::from_be_bytes([*a, *b]);
                    let v = u32::from_be_bytes([*c, *d, *e, *g]);
                    match id {
                        frame::SETTINGS_MAX_CONCURRENT_STREAMS => st.max_concurrent = v as usize,
                        frame::SETTINGS_INITIAL_WINDOW_SIZE => {
                            let delta = i64::from(v) - st.initial_window;
                            st.initial_window = i64::from(v);
                            for s in st.streams.values_mut() {
                                s.window += delta;
                            }
                        }
                        frame::SETTINGS_MAX_FRAME_SIZE => {
                            st.max_frame = (v as usize).clamp(16_384, (1 << 24) - 1)
                        }
                        _ => {}
                    }
                }
            }
            shared
                .write(&frame::settings_ack())
                .await
                .map_err(|e| format!("write: {e}"))?;
            shared.settings_seen.send_replace(true);
            shared.changed.notify_waiters();
        }
        frame::PING => {
            if f.has(frame::ACK) {
                shared.ping_ack.notify_waiters();
            } else {
                let payload: [u8; 8] = f
                    .payload
                    .get(..8)
                    .and_then(|p| p.try_into().ok())
                    .unwrap_or_default();
                shared
                    .write(&frame::ping(payload, true))
                    .await
                    .map_err(|e| format!("write: {e}"))?;
            }
        }
        frame::WINDOW_UPDATE => {
            let inc = f.payload.get(..4).map_or(0, |p| {
                u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff
            });
            let mut st = lock(&shared.state);
            if f.stream == 0 {
                st.conn_window += i64::from(inc);
            } else if let Some(s) = st.streams.get_mut(&f.stream) {
                s.window += i64::from(inc);
            }
            drop(st);
            shared.changed.notify_waiters();
        }
        frame::HEADERS => {
            *partial = Some(PartialBlock {
                stream: f.stream,
                end_stream: f.has(frame::END_STREAM),
                block: f.payload,
            });
            if f.flags & frame::END_HEADERS != 0 {
                finish_block(shared, decoder, partial)?;
            }
        }
        frame::CONTINUATION => {
            let Some(p) = partial.as_mut().filter(|p| p.stream == f.stream) else {
                return Err("unexpected CONTINUATION".to_owned());
            };
            p.block.extend_from_slice(&f.payload);
            if p.block.len() > MAX_HEADER_BLOCK {
                return Err("header block too large".to_owned());
            }
            if f.flags & frame::END_HEADERS != 0 {
                finish_block(shared, decoder, partial)?;
            }
        }
        frame::DATA => {
            *received += f.wire_len as u64;
            if *received > 1 << 29 {
                let inc = u32::try_from(*received).unwrap_or(u32::MAX);
                *received = 0;
                shared
                    .write(&frame::window_update(0, inc))
                    .await
                    .map_err(|e| format!("write: {e}"))?;
            }
            let too_large = {
                let mut st = lock(&shared.state);
                match st.streams.get_mut(&f.stream) {
                    Some(s) => {
                        s.body.extend_from_slice(&f.payload);
                        s.body.len() > MAX_RESPONSE
                    }
                    None => false,
                }
            };
            if too_large {
                let _ = shared.write(&frame::rst_stream(f.stream, CANCEL)).await;
                shared.fail_stream(f.stream, "Response too large - 10mb max".to_owned(), false);
            } else if f.has(frame::END_STREAM) {
                end_stream(shared, f.stream);
            }
        }
        frame::RST_STREAM => {
            let code = f
                .payload
                .get(..4)
                .map_or(0, |p| u32::from_be_bytes([p[0], p[1], p[2], p[3]]));
            // A server may answer before the request is complete and then reset the stream
            // (RFC 9113 section 8.1): the response stands.
            let answered = {
                let mut st = lock(&shared.state);
                match st.streams.get(&f.stream) {
                    Some(s) if s.ended.is_some() => st.streams.remove(&f.stream),
                    _ => None,
                }
            };
            match answered {
                Some(s) => shared.finish(s),
                None => shared.fail_stream(f.stream, format!("stream reset: {code}"), true),
            }
        }
        frame::GOAWAY => {
            let last = f.payload.get(..4).map_or(0, |p| {
                u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff
            });
            let unprocessed: Vec<StreamState> = {
                let mut st = lock(&shared.state);
                st.goaway = true;
                let ids: Vec<u32> = st.streams.keys().copied().filter(|&id| id > last).collect();
                ids.into_iter()
                    .filter_map(|id| st.streams.remove(&id))
                    .collect()
            };
            for s in unprocessed {
                shared.core.requeue(s.job);
            }
            shared.changed.notify_waiters();
        }
        frame::PUSH_PROMISE => {
            return Err("server sent PUSH_PROMISE although push is disabled".to_owned());
        }
        _ => {}
    }
    Ok(())
}

fn finish_block(
    shared: &ConnShared,
    decoder: &mut loona_hpack::Decoder<'static>,
    partial: &mut Option<PartialBlock>,
) -> Result<(), String> {
    let Some(p) = partial.take() else {
        return Ok(());
    };
    // Decoded fields are capped like the block: indexed fields can expand a small block a lot.
    let mut fields = Vec::new();
    let mut size = 0;
    decoder
        .decode_with_cb(&p.block, |name, value| {
            size += name.len() + value.len() + 32;
            if size <= MAX_HEADER_BLOCK {
                fields.push((name.into_owned(), value.into_owned()));
            }
        })
        .map_err(|e| format!("HPACK: {e}"))?;
    if size > MAX_HEADER_BLOCK {
        return Err("decoded header list too large".to_owned());
    }
    let status = fields
        .iter()
        .find(|(n, _)| n == b":status")
        .map(|(_, v)| v.clone());
    let interim = status.as_deref().is_some_and(|s| s.first() == Some(&b'1'));
    if interim {
        return Ok(());
    }
    {
        let mut st = lock(&shared.state);
        if let Some(s) = st.streams.get_mut(&p.stream)
            && s.status.is_none()
        {
            s.status = Some(status.unwrap_or_else(|| b"0".to_vec()));
            s.headers = fields;
            s.header_at = Some(Instant::now());
        }
    }
    if p.end_stream {
        end_stream(shared, p.stream);
    }
    Ok(())
}

fn end_stream(shared: &ConnShared, id: u32) {
    let done = {
        let mut st = lock(&shared.state);
        match st.streams.get_mut(&id) {
            Some(s) => {
                s.ended = Some(Instant::now());
                if s.sent.is_some() {
                    st.streams.remove(&id)
                } else {
                    None
                }
            }
            None => None,
        }
    };
    if let Some(s) = done {
        shared.finish(s);
    }
}

pub(crate) async fn worker(core: Arc<EngineCore>) {
    tokio::select! {
        () = run(Arc::clone(&core)) => {}
        () = core.cancel.cancelled() => {}
    }
}

async fn run(core: Arc<EngineCore>) {
    let mut failures: u32 = 0;
    let per_conn = core.cfg.requests_per_connection;
    loop {
        let Some(job) = core.queue.next_job(&core.cancel).await else {
            return;
        };
        let conn = match H2Conn::open(&core).await {
            Ok(c) => c,
            Err(e) => {
                core.retry_or_fail(job, e);
                failures += 1;
                tokio::time::sleep(Duration::from_millis(200 << failures.min(7))).await;
                continue;
            }
        };
        let shared = &conn.shared;
        let mut held = Some(job);
        let mut next_id: u32 = 1;
        let mut closed_why = "connection closed";
        let mut opened = 0;
        while opened < per_conn {
            let room = shared
                .wait_until(|st| st.goaway || st.in_flight() < st.max_concurrent.min(per_conn));
            if tokio::time::timeout(core.cfg.timeout, room).await.is_err() {
                if lock(&shared.state).max_concurrent == 0 {
                    closed_why = "server allows 0 concurrent streams";
                    break;
                }
                continue;
            }
            if lock(&shared.state).closed || lock(&shared.state).goaway {
                break;
            }
            let job = match held.take() {
                Some(job) => job,
                None => tokio::select! {
                    job = core.queue.next_job(&core.cancel) => match job {
                        Some(job) => job,
                        None => return,
                    },
                    () = shared.wait_until(|st| st.goaway) => break,
                },
            };
            let id = next_id;
            next_id += 2;
            opened += 1;
            if let Err(e) = shared.send_request(id, job).await {
                shared.fail_all(&format!("write: {e}"));
                break;
            }
        }
        if let Some(job) = held {
            core.retry_or_fail(job, closed_why.to_owned());
        }
        shared.wait_until(|st| st.in_flight() == 0).await;
        // Streams registered while the connection was closing are still here.
        shared.fail_all("connection closed");
        // A connection that answered nothing (GOAWAY loops, resets) backs off like a failed
        // connect.
        if lock(&shared.state).completed > 0 {
            failures = 0;
        } else {
            failures += 1;
            tokio::time::sleep(Duration::from_millis(200 << failures.min(7))).await;
        }
    }
}

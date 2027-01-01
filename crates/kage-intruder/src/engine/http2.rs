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
use crate::h2::translate::{render_head, to_h2};
use kage_http::hpack;
use kage_wire::endpoint::Scheme;
use kage_wire::frame::{self, Frame};
use kage_wire::http1::{MAX_RESPONSE, decode_body};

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
    pub(crate) goaway: bool,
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
        Self::from_io(core, io).await
    }

    pub(crate) async fn from_io(core: &Arc<EngineCore>, io: BoxIo) -> Result<H2Conn, String> {
        let conn_id = (core.connections.fetch_add(1, Ordering::Relaxed) + 1).to_string();
        let (rd, mut wr) = tokio::io::split(io);
        let mut hello = frame::PREFACE.to_vec();
        hello.extend(frame::settings(&[
            (frame::SETTINGS_ENABLE_PUSH, 0),
            (frame::SETTINGS_INITIAL_WINDOW_SIZE, OUR_WINDOW),
        ]));
        hello.extend(frame::window_update(0, OUR_WINDOW - DEFAULT_WINDOW as u32));
        tokio::time::timeout(core.cfg.timeout, async {
            wr.write_all(&hello).await?;
            wr.flush().await
        })
        .await
        .map_err(|_| "write preface: timed out".to_owned())?
        .map_err(|e| format!("write: {e}"))?;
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

/// Marks the connection closed before releasing `ConnShared::writer` if a write is cancelled or
/// fails mid-frame, so no subsequent task can append bytes after a partial HTTP/2 frame.
struct CloseOnCancel<'a> {
    state: &'a Mutex<ConnState>,
    armed: bool,
}

impl Drop for CloseOnCancel<'_> {
    fn drop(&mut self) {
        if self.armed {
            lock(self.state).closed = true;
        }
    }
}

impl ConnShared {
    pub(crate) async fn write(&self, bytes: &[u8]) -> io::Result<()> {
        self.write_timeout(bytes, self.core.cfg.timeout).await
    }

    async fn write_timeout(&self, bytes: &[u8], timeout: Duration) -> io::Result<()> {
        let fut = async {
            let mut w = self.writer.lock().await;
            if lock(&self.state).closed {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            let mut guard = CloseOnCancel {
                state: &self.state,
                armed: true,
            };
            let res = async {
                w.write_all(bytes).await?;
                w.flush().await
            }
            .await;
            if res.is_ok() {
                guard.armed = false;
            }
            res
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timed out"))?
    }

    /// Registers stream `id` for `job`, `reserved` body bytes already taken from the send
    /// windows; returns `false` if the connection is already closed or received GOAWAY.
    pub(crate) fn register(
        &self,
        id: u32,
        job: Job,
        reserved: usize,
        final_frame: FinalFrame,
    ) -> bool {
        let mut st = lock(&self.state);
        if st.closed || st.goaway {
            drop(st);
            self.core.requeue(job);
            return false;
        }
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
        true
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
        self.core.responded(&head);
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
        if let Some(s) = s {
            if retry {
                self.core.retry_or_fail(s.job, err);
            } else {
                self.core.fail_permanently(s.job, err);
            }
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
                    if s.ended.is_some() {
                        // Peer already sent a complete response (END_STREAM): stop uploading so
                        // `mark_sent` can deliver it immediately without blocking on flow control.
                        return Ok(());
                    }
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
    /// Opens stream `id` for `job`. `Ok(false)`: the connection closed or got GOAWAY before
    /// the stream opened, and the job went back to the queue.
    async fn send_request(&self, id: u32, job: Job) -> io::Result<bool> {
        let req = match to_h2(&job.bytes, &self.core.cfg.endpoint, job.kettled) {
            Ok(r) => r,
            Err(e) => {
                self.core.fail_permanently(job, e);
                return Ok(true);
            }
        };
        let block = hpack::encode(&req.headers);
        let max_frame = lock(&self.state).max_frame;
        if !self.register(id, job, 0, FinalFrame::Streamed) {
            return Ok(false);
        }
        self.write(&frame::headers(id, &block, req.body.is_empty(), max_frame))
            .await?;
        self.send_body(id, &req.body).await?;
        self.core.sent.fetch_add(1, Ordering::Relaxed);
        self.mark_sent(id, Instant::now());
        Ok(true)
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
    let mut saw_settings_in_batch = false;
    let err = 'conn: loop {
        loop {
            if frame::next_len(&buf).is_some_and(|len| len > MAX_FRAME) {
                break 'conn "frame exceeds SETTINGS_MAX_FRAME_SIZE".to_owned();
            }
            let f = match frame::parse(&mut buf) {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => break 'conn e.to_string(),
            };
            if f.kind == frame::SETTINGS && !f.has(frame::ACK) {
                saw_settings_in_batch = true;
            }
            if let Err(e) = handle(&shared, f, &mut decoder, &mut partial, &mut received).await {
                break 'conn e;
            }
        }
        if saw_settings_in_batch {
            saw_settings_in_batch = false;
            shared.settings_seen.send_replace(true);
            shared.changed.notify_waiters();
        }
        tokio::select! {
            r = rd.read(&mut chunk) => match r {
                Ok(0) => break "connection closed".to_owned(),
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) => break format!("read: {e}"),
            },
            _ = tick.tick() => {
                for id in shared.check_timeouts() {
                    shared.fail_stream(id, "timeout".to_owned(), true);
                    if let Err(e) = shared
                        .write_timeout(&frame::rst_stream(id, CANCEL), Duration::from_millis(100))
                        .await
                    {
                        break 'conn format!("write RST_STREAM: {e}");
                    }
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
                shared.fail_stream(f.stream, "Response too large - 10mb max".to_owned(), false);
                shared
                    .write_timeout(
                        &frame::rst_stream(f.stream, CANCEL),
                        Duration::from_millis(100),
                    )
                    .await
                    .map_err(|e| format!("write RST_STREAM: {e}"))?;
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
        if let Some(s) = st.streams.get_mut(&p.stream) {
            if s.status.is_none() {
                s.status = Some(status.unwrap_or_else(|| b"0".to_vec()));
                s.headers = fields;
                s.header_at = Some(Instant::now());
            } else {
                // Preserve HTTP/2 response trailers (e.g. gRPC grpc-status).
                s.headers
                    .extend(fields.into_iter().filter(|(n, _)| !n.starts_with(b":")));
            }
        }
    }
    if p.end_stream {
        end_stream(shared, p.stream);
    }
    Ok(())
}

fn end_stream(shared: &ConnShared, id: u32) {
    let mut wake = false;
    let done = {
        let mut st = lock(&shared.state);
        match st.streams.get_mut(&id) {
            Some(s) => {
                s.ended = Some(Instant::now());
                if s.sent.is_some() {
                    st.streams.remove(&id)
                } else {
                    wake = true;
                    None
                }
            }
            None => None,
        }
    };
    if let Some(s) = done {
        shared.finish(s);
    } else if wake {
        shared.changed.notify_waiters();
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
        let Some(job) = core.next_job().await else {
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
        while opened < per_conn && next_id <= 0x7fff_fffd {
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
                    job = core.next_job() => match job {
                        Some(job) => job,
                        None => return,
                    },
                    () = shared.wait_until(|st| st.goaway) => break,
                },
            };
            let id = next_id;
            next_id += 2;
            opened += 1;
            match shared.send_request(id, job).await {
                Ok(true) => {}
                // GOAWAY or closure won the race: the accepted streams drain below.
                Ok(false) => break,
                Err(e) => {
                    shared.fail_all(&format!("write: {e}"));
                    break;
                }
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

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::{LogSink, RunConfig, TableRow, run};
    use kage_http::hpack;
    use kage_wire::bytes::find;
    use kage_wire::frame;

    /// What the HTTP/1 back-end behind the downgrading front-end keeps between requests.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Backend {
        /// Unparsed bytes prefix the next request, from any connection.
        Shared,
        /// Nothing is kept; a request left over that starts with `HEAD ` is answered inside
        /// the response body.
        Tunnel,
        /// A page that quotes an HTTP/1 status line in every response body.
        Quote,
    }

    type Fields = Vec<(Vec<u8>, Vec<u8>)>;

    /// The HTTP/1.1 request an HTTP/2 front-end forwards, field bytes unchanged.
    fn downgrade(fields: &Fields, body: &[u8]) -> Vec<u8> {
        let pseudo = |name: &[u8]| {
            fields
                .iter()
                .find(|(n, _)| n == name)
                .map_or(&[][..], |(_, v)| v.as_slice())
        };
        let mut out = [
            pseudo(b":method"),
            b" ",
            pseudo(b":path"),
            b" HTTP/1.1\r\nhost: ",
            pseudo(b":authority"),
            b"\r\n",
        ]
        .concat();
        for (name, value) in fields.iter().filter(|(n, _)| !n.starts_with(b":")) {
            out.extend_from_slice(name);
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(body);
        out
    }

    /// Parses one request off `leftover + request` and returns the response body.
    fn backend_reply(request: &[u8], backend: Backend, leftover: &Mutex<Vec<u8>>) -> Vec<u8> {
        let mut left = leftover.lock().unwrap();
        let mut data = match backend {
            Backend::Shared => std::mem::take(&mut *left),
            Backend::Tunnel | Backend::Quote => Vec::new(),
        };
        data.extend_from_slice(request);
        let head_len = find(&data, b"\r\n\r\n").map_or(data.len(), |i| i + 4);
        let lines: Vec<&[u8]> = data[..head_len]
            .split(|&b| b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .collect();
        let chunked = lines
            .iter()
            .any(|l| l.eq_ignore_ascii_case(b"transfer-encoding: chunked"));
        let end = if chunked {
            find(&data[head_len..], b"0\r\n\r\n").map_or(data.len(), |i| head_len + i + 5)
        } else {
            let length = lines
                .iter()
                .find_map(|l| {
                    let colon = l.iter().position(|&b| b == b':')?;
                    l[..colon]
                        .eq_ignore_ascii_case(b"content-length")
                        .then(|| {
                            std::str::from_utf8(&l[colon + 1..])
                                .ok()
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })?
                })
                .unwrap_or(0);
            (head_len + length).min(data.len())
        };
        let path = lines[0].split(|&b| b == b' ').nth(1).unwrap_or_default();
        let mut body = if path == b"/robots.txt" || path.starts_with(b"/fjn") {
            b"Disallow: /smuggled\n".to_vec()
        } else if path == b"/admin" {
            b"admin area\n".to_vec()
        } else if path == b"/reflect" {
            b"reflected request\n".to_vec()
        } else {
            b"home".to_vec()
        };
        let rest = &data[end..];
        match backend {
            Backend::Shared => *left = rest.to_vec(),
            Backend::Tunnel => {
                if rest.starts_with(b"HEAD ")
                    || rest.starts_with(b"GET ")
                    || rest.starts_with(b"POST ")
                {
                    body.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n");
                }
            }
            Backend::Quote => {
                body = b"page quotes HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n".to_vec();
            }
        }
        body
    }

    /// A job for an engine test: one GET, no callback.
    fn plain_job() -> super::super::Job {
        super::super::Job {
            record: Arc::default(),
            bytes: Arc::from(&b"GET / HTTP/1.1\r\nHost: t\r\n\r\n"[..]),
            callback: super::super::Callback::Sync(Arc::default()),
            gate: None,
            gate_reached: false,
            pause_before: 0,
            pause_time_ms: 0,
            pause_markers: Vec::new(),
            delay_ms: 0,
            attempts: 0,
            head_request: false,
            kettled: false,
            slot: None,
        }
    }

    #[tokio::test]
    async fn send_request_after_goaway_keeps_accepted_streams() {
        // A server that answers the preface with empty SETTINGS and then only reads.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            let mut preface = [0u8; 24];
            if tcp.read_exact(&mut preface).await.is_err() {
                return;
            }
            let _ = tcp.write_all(&frame::settings(&[])).await;
            let mut sink = vec![0u8; 4096];
            while matches!(tcp.read(&mut sink).await, Ok(n) if n > 0) {}
        });
        let mut opts = rhai::Map::new();
        opts.insert("endpoint".into(), format!("http://{addr}").into());
        opts.insert("engine".into(), "http2".into());
        let cfg = super::super::EngineConfig::from_map(&opts, 0).expect("config");
        let (events, _rx) = std::sync::mpsc::channel();
        let core = Arc::new(
            super::super::EngineCore::new(
                cfg,
                events,
                tokio::runtime::Handle::current(),
                crate::log::Log(None),
                None,
                None,
                super::super::RunHooks::default(),
            )
            .expect("engine"),
        );
        let conn = super::H2Conn::open(&core).await.expect("connect");
        let shared = &conn.shared;
        assert!(shared.register(1, plain_job(), 0, super::FinalFrame::Streamed));
        super::lock(&shared.state).goaway = true;
        let opened = shared
            .send_request(3, plain_job())
            .await
            .expect("no write error");
        assert!(!opened, "GOAWAY won the race: the stream never opened");
        {
            let st = super::lock(&shared.state);
            assert!(!st.closed, "the connection is not failed");
            assert!(
                st.streams.contains_key(&1),
                "the accepted stream still drains"
            );
        }
        assert!(
            core.queue.try_next().is_some(),
            "the job went back to the queue"
        );
    }

    /// Three padding octets announced in a frame that has two left.
    fn badly_padded(kind: u8, flags: u8) -> Vec<u8> {
        let mut f = vec![0, 0, 3, kind, frame::PADDED | flags, 0, 0, 0, 1];
        f.extend_from_slice(&[3, b'h', b'i']);
        f
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bad_padding_is_an_error_row_not_an_empty_response() {
        const ONE: &str = r#"
            fn queue_requests(target, wordlists) {
                let engine = request_engine(#{ endpoint: target.endpoint, engine: "http2",
                    concurrent_connections: 1, max_retries_per_request: 0 });
                engine.queue(target.req);
            }
            fn handle_response(req, interesting) { table.add(req); }
        "#;
        let block = hpack::encode(&[(b":status", b"200")]);
        let replies = [
            badly_padded(frame::HEADERS, frame::END_HEADERS | frame::END_STREAM),
            [
                frame::headers(1, &block, false, 16_384),
                badly_padded(frame::DATA, frame::END_STREAM),
            ]
            .concat(),
        ];
        for reply in replies {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("local addr");
            let server = tokio::spawn(async move {
                let (mut tcp, _) = listener.accept().await.expect("accept");
                let mut buf = vec![0; frame::PREFACE.len()];
                tcp.read_exact(&mut buf).await.expect("preface");
                buf.clear();
                tcp.write_all(&frame::settings(&[])).await.expect("write");
                let mut answered = false;
                // Until the client closes the connection.
                while matches!(tcp.read_buf(&mut buf).await, Ok(n) if n > 0) {
                    while let Some(f) = frame::parse(&mut buf).expect("padding") {
                        if f.kind == frame::HEADERS && !answered {
                            tcp.write_all(&reply).await.expect("write");
                            answered = true;
                        }
                    }
                }
            });
            let cfg = RunConfig {
                script: ONE.to_owned(),
                request: b"GET / HTTP/1.1\r\nHost: t\r\n\r\n".to_vec(),
                endpoint: format!("http://{addr}"),
                ..RunConfig::default()
            };
            let rt = tokio::runtime::Handle::current();
            let out = tokio::task::spawn_blocking(move || run(cfg, rt))
                .await
                .expect("script thread")
                .expect("run");
            assert_eq!(out.script_error, None);
            assert_eq!(out.rows.len(), 1, "{:?}", out.rows);
            let error = out.rows[0].error.as_deref().unwrap_or_default();
            assert!(error.contains("padding"), "{:?}", out.rows);
            tokio::time::timeout(std::time::Duration::from_secs(5), server)
                .await
                .expect("the client closes the connection")
                .expect("server");
        }
    }

    /// An h2c (prior knowledge) front-end that downgrades every stream to HTTP/1.1 for
    /// `backend`; returns its endpoint.
    async fn downgrading_server(backend: Backend) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let leftover = Arc::new(Mutex::new(Vec::new()));
        tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    return;
                };
                let leftover = Arc::clone(&leftover);
                tokio::spawn(async move {
                    let mut preface = [0u8; 24];
                    if tcp.read_exact(&mut preface).await.is_err() {
                        return;
                    }
                    let hello = frame::settings(&[(frame::SETTINGS_MAX_CONCURRENT_STREAMS, 100)]);
                    if tcp.write_all(&hello).await.is_err() {
                        return;
                    }
                    let mut decoder = loona_hpack::Decoder::new();
                    let mut streams: HashMap<u32, (Fields, Vec<u8>)> = HashMap::new();
                    let mut buf = Vec::new();
                    let mut chunk = vec![0u8; 64 * 1024];
                    loop {
                        let n = match tcp.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        let mut out = Vec::new();
                        while let Some(f) = frame::parse(&mut buf).expect("padding") {
                            match f.kind {
                                frame::SETTINGS if !f.has(frame::ACK) => {
                                    out.extend(frame::settings_ack());
                                }
                                frame::PING if !f.has(frame::ACK) => {
                                    let p: [u8; 8] =
                                        f.payload.as_slice().try_into().expect("8-byte PING");
                                    out.extend(frame::ping(p, true));
                                }
                                frame::HEADERS => {
                                    let mut fields = Fields::new();
                                    decoder
                                        .decode_with_cb(&f.payload, |n, v| {
                                            fields.push((n.into_owned(), v.into_owned()));
                                        })
                                        .expect("HPACK");
                                    streams.insert(f.stream, (fields, Vec::new()));
                                }
                                frame::DATA => {
                                    streams
                                        .entry(f.stream)
                                        .or_default()
                                        .1
                                        .extend_from_slice(&f.payload);
                                }
                                _ => {}
                            }
                            let ended = matches!(f.kind, frame::HEADERS | frame::DATA)
                                && f.has(frame::END_STREAM);
                            let Some((fields, body)) =
                                ended.then(|| streams.remove(&f.stream)).flatten()
                            else {
                                continue;
                            };
                            let reply =
                                backend_reply(&downgrade(&fields, &body), backend, &leftover);
                            let block = hpack::encode(&[(b":status", b"200")]);
                            out.extend(frame::headers(f.stream, &block, false, 16_384));
                            out.extend(frame::data(f.stream, &reply, true));
                        }
                        if tcp.write_all(&out).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        format!("http://{addr}")
    }

    async fn run_at(
        endpoint: String,
        name: &str,
        request: &str,
        base_input: &str,
    ) -> (Vec<TableRow>, Vec<String>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let log: LogSink = Arc::new(move |s| sink.lock().expect("log").push(s.to_owned()));
        let cfg = RunConfig {
            script: crate::example(name).unwrap().to_owned(),
            request: request.as_bytes().to_vec(),
            endpoint,
            base_input: base_input.to_owned(),
            log: Some(log),
            ..RunConfig::default()
        };
        let rt = tokio::runtime::Handle::current();
        let out = tokio::task::spawn_blocking(move || run(cfg, rt))
            .await
            .expect("script thread")
            .expect("run");
        assert_eq!(out.script_error, None);
        assert_eq!(out.callback_errors, 0);
        let lines = lines.lock().expect("log").clone();
        (out.rows, lines)
    }

    async fn run_example(
        name: &str,
        request: &str,
        backend: Backend,
    ) -> (String, Vec<TableRow>, Vec<String>) {
        let endpoint = downgrading_server(backend).await;
        let (rows, lines) = run_at(endpoint.clone(), name, request, "").await;
        (endpoint, rows, lines)
    }

    fn verdict(lines: &[String]) -> serde_json::Value {
        let last = lines
            .iter()
            .rev()
            .find(|l| l.starts_with('{'))
            .expect("a verdict line");
        serde_json::from_str(last).unwrap_or_else(|e| panic!("verdict {last:?}: {e}"))
    }

    async fn run_printed_calls(backend: Backend, lines: &[String]) {
        let v = verdict(lines);
        let mut calls: Vec<(serde_json::Value, String)> = Vec::new();
        if let Some(n) = v.get("next")
            && !n.is_null()
        {
            calls.push((n.clone(), "next".to_owned()));
        }
        if let Some(arr) = v.get("uses").and_then(|x| x.as_array()) {
            for u in arr {
                if let Some(c) = u.get("intruder") {
                    calls.push((
                        c.clone(),
                        format!("use {}", u["name"].as_str().unwrap_or("")),
                    ));
                }
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for (c, kind) in calls {
            let ex = c["example"].as_str().expect("example");
            let req = c["request"].as_str().expect("request");
            let bi = c.get("base_input").and_then(|x| x.as_str()).unwrap_or("");
            if !seen.insert(format!("{ex}\0{req}\0{bi}")) {
                continue;
            }
            let target = downgrading_server(backend).await;
            let (rows, lines2) = run_at(target, ex, req, bi).await;
            if kind == "use reflect" {
                assert!(
                    req.contains("\r\n\r\n"),
                    "reflect call lacks a blank header line: {c}"
                );
            }
            let v2 = verdict(&lines2);
            assert_eq!(
                v2["verdict"], "confirmed",
                "printed {kind} call {c} did not confirm: {v2}"
            );
            assert!(!rows.is_empty());
        }
    }

    fn response(row: &TableRow) -> &str {
        row.response.as_deref().unwrap_or_default()
    }

    fn assert_smuggled(rows: &[TableRow]) {
        assert_eq!(rows.len(), 5, "{rows:?}");
        assert!(
            rows.iter()
                .all(|r| r.label == "victim" && response(r).contains("Disallow: /smuggled")),
            "{rows:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn smuggle_h2_cl_example() {
        let req = "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n";
        let (_, rows, lines) = run_example("smuggle-h2-cl", req, Backend::Shared).await;
        assert_smuggled(&rows);
        assert_eq!(verdict(&lines)["verdict"], "confirmed");
        run_printed_calls(Backend::Shared, &lines).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn smuggle_h2_te_example() {
        let req = "POST / HTTP/1.1\r\nhost: t\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n";
        let (_, rows, lines) = run_example("smuggle-h2-te", req, Backend::Shared).await;
        assert_smuggled(&rows);
        assert_eq!(verdict(&lines)["verdict"], "confirmed");
        run_printed_calls(Backend::Shared, &lines).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn smuggle_h2_tunnel_example() {
        for req in [
            "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\nFOO BAR AAH\r\n\r\n",
            // The tunnel needs the transfer-encoding header ^~ injects to reach the back-end.
            "POST / HTTP/1.1\r\nhost: t\r\nfoo: b^~transfer-encoding: chunked\r\n\r\n0\r\n\r\nFOO BAR AAH\r\n\r\n",
        ] {
            let (_, rows, lines) = run_example("smuggle-h2-tunnel", req, Backend::Tunnel).await;
            assert!(rows.len() >= 2, "{rows:?}");
            assert!(
                rows.iter().all(|r| response(r).contains("HTTP/1.1 200 OK")),
                "{rows:?}"
            );
            assert_eq!(verdict(&lines)["verdict"], "confirmed");
            run_printed_calls(Backend::Tunnel, &lines).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn smuggle_h2_tunnel_quote_never_confirms() {
        let req = "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\nFOO BAR AAH\r\n\r\n";
        let (_, rows, lines) = run_example("smuggle-h2-tunnel", req, Backend::Quote).await;
        assert!(rows.is_empty(), "{rows:?}");
        assert_eq!(verdict(&lines)["verdict"], "open");
    }

    fn test_h2_core(
        timeout_secs: i64,
    ) -> (
        Arc<super::super::EngineCore>,
        std::sync::mpsc::Receiver<super::super::Event>,
    ) {
        let mut opts = rhai::Map::new();
        opts.insert("endpoint".into(), "http://127.0.0.1:80".into());
        opts.insert("engine".into(), "http2".into());
        opts.insert("timeout".into(), timeout_secs.into());
        let cfg = super::super::EngineConfig::from_map(&opts, 0).expect("config");
        let (events, rx) = std::sync::mpsc::channel();
        let core = Arc::new(
            super::super::EngineCore::new(
                cfg,
                events,
                tokio::runtime::Handle::current(),
                crate::log::Log(None),
                None,
                None,
                super::super::RunHooks::default(),
            )
            .expect("engine"),
        );
        (core, rx)
    }

    #[tokio::test]
    async fn early_end_stream_wakes_send_body_and_delivers_response() {
        let (client, mut server) = tokio::io::duplex(256 * 1024);
        let srv = tokio::spawn(async move {
            let mut preface = [0u8; 24];
            server.read_exact(&mut preface).await.unwrap();
            server.write_all(&frame::settings(&[])).await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = vec![0u8; 32 * 1024];
            let mut replied = false;
            loop {
                let n = match server.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                while let Some(f) = frame::parse(&mut buf).expect("padding") {
                    if f.kind == frame::HEADERS && f.stream == 1 && !replied {
                        // Answer 413 + END_STREAM immediately without WINDOW_UPDATE or RST_STREAM.
                        let block = hpack::encode(&[(b":status", b"413")]);
                        server
                            .write_all(&frame::headers(1, &block, true, 16_384))
                            .await
                            .unwrap();
                        replied = true;
                    }
                }
            }
        });

        let (core, rx) = test_h2_core(5);
        let conn = super::H2Conn::from_io(&core, Box::new(client))
            .await
            .expect("from_io");

        // Body exceeds default 65,535-byte flow-control window.
        let body = "x".repeat(100_000);
        let raw = format!(
            "POST /upload HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut job = plain_job();
        job.bytes = Arc::from(raw.into_bytes());

        let sent = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            conn.shared.send_request(1, job),
        )
        .await
        .expect("send_request must wake immediately on early END_STREAM")
        .expect("send_request ok");
        assert!(sent);

        let ev = rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .expect("completion event");
        match ev {
            super::super::Event::Completed { record, .. } => {
                let rec = super::lock(&record);
                assert_eq!(rec.error, None);
                assert_eq!(rec.status(), 413);
            }
            _ => panic!("expected Completed"),
        }
        drop(conn);
        srv.abort();
    }

    #[tokio::test]
    async fn rst_stream_write_timeout_tears_down_connection() {
        // Tiny 64-byte duplex: after the 58-byte preface/settings/window_update is read, filling
        // the 64-byte buffer causes the 13-byte RST_STREAM write to block past its 100ms timeout.
        let (client, mut server) = tokio::io::duplex(64);
        let srv = tokio::spawn(async move {
            let mut init = [0u8; 58];
            server.read_exact(&mut init).await.unwrap();
            // Stop reading so the client->server buffer stays full and blocks RST_STREAM.
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });

        let (core, _rx) = test_h2_core(1);
        let conn = super::H2Conn::from_io(&core, Box::new(client))
            .await
            .expect("from_io");

        // Fill the 64-byte client->server duplex buffer completely (3*17 + 13 = 64 bytes).
        let mut filler = Vec::new();
        for _ in 0..3 {
            filler.extend(frame::ping(*b"01234567", false));
        }
        filler.extend(frame::window_update(0, 1));
        assert_eq!(filler.len(), 64);
        conn.shared.write(&filler).await.expect("fill buffer");

        // Register stream 1 (already past timeout) and stream 3 (still healthy).
        assert!(
            conn.shared
                .register(1, plain_job(), 0, super::FinalFrame::Streamed)
        );
        assert!(
            conn.shared
                .register(3, plain_job(), 0, super::FinalFrame::Streamed)
        );
        super::lock(&conn.shared.state)
            .streams
            .get_mut(&1)
            .unwrap()
            .opened_at = std::time::Instant::now() - std::time::Duration::from_secs(10);

        // Wait for reader_loop's 1s tick + 100ms RST_STREAM timeout to tear down the connection.
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            conn.shared.wait_until(|st| st.closed),
        )
        .await
        .expect("connection must tear down when RST_STREAM write times out");

        assert!(super::lock(&conn.shared.state).closed);
        assert!(super::lock(&conn.shared.state).streams.is_empty());
        // Any subsequent write must fail immediately rather than appending after a partial frame.
        let err = conn.shared.write(&frame::settings_ack()).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        // Healthy stream 3 was cleanly requeued by fail_all.
        assert!(core.queue.try_next().is_some());
        drop(conn);
        srv.abort();
    }
}

//! Proxy flow, HTTP headers, WebSocket and SSE data structures.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime};

use http::{HeaderMap, Uri};
use kage_http::canonical_key;
use tokio::sync::Notify;
use uuid::Uuid;

use crate::connection::ConnContext;

/// Canonical-keyed, sorted HTTP header map preserving raw value bytes.
///
/// Matches `kage_rewrite::Header` (`BTreeMap<String, Vec<Vec<u8>>>`) so rewrite
/// hooks and traffic recording share one zero-conversion representation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers(pub BTreeMap<String, Vec<Vec<u8>>>);

impl Headers {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, key: &str, value: impl Into<Vec<u8>>) {
        self.0.insert(canonical_key(key), vec![value.into()]);
    }

    pub fn add(&mut self, key: &str, value: impl Into<Vec<u8>>) {
        self.0
            .entry(canonical_key(key))
            .or_default()
            .push(value.into());
    }

    pub fn del(&mut self, key: &str) {
        self.0.remove(&canonical_key(key));
    }

    pub fn get_bytes(&self, key: &str) -> &[u8] {
        self.0
            .get(&canonical_key(key))
            .and_then(|vs| vs.first())
            .map_or(&[], Vec::as_slice)
    }

    pub fn get(&self, key: &str) -> String {
        String::from_utf8_lossy(self.get_bytes(key)).into_owned()
    }

    pub fn values(&self, key: &str) -> &[Vec<u8>] {
        self.0.get(&canonical_key(key)).map_or(&[], Vec::as_slice)
    }

    pub fn has(&self, key: &str) -> bool {
        self.0.contains_key(&canonical_key(key))
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &[Vec<u8>])> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_slice()))
    }

    pub fn from_http_headers(map: &http::HeaderMap) -> Self {
        let mut out = Self::new();
        for (name, val) in map {
            out.add(name.as_str(), val.as_bytes().to_vec());
        }
        out
    }

    pub fn to_http_headers(&self) -> http::HeaderMap {
        let mut out = http::HeaderMap::new();
        for (k, vs) in &self.0 {
            if let Ok(name) = http::HeaderName::from_bytes(k.as_bytes()) {
                for v in vs {
                    if let Ok(val) = http::HeaderValue::from_bytes(v) {
                        out.append(name.clone(), val);
                    }
                }
            }
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Completion signal fired once a flow has finished.
#[derive(Debug, Clone)]
pub struct FlowDone {
    inner: Arc<FlowDoneInner>,
}

#[derive(Debug)]
struct FlowDoneInner {
    done: AtomicBool,
    notify: Notify,
}

impl FlowDone {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(FlowDoneInner {
                done: AtomicBool::new(false),
                notify: Notify::new(),
            }),
        }
    }

    pub fn is_done(&self) -> bool {
        self.inner.done.load(Ordering::Acquire)
    }

    pub fn finish(&self) {
        if !self.inner.done.swap(true, Ordering::Release) {
            self.inner.notify.notify_waiters();
        }
    }

    pub async fn wait(&self) {
        if self.is_done() {
            return;
        }
        let notified = self.inner.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_done() {
            return;
        }
        notified.await;
    }
}

impl Default for FlowDone {
    fn default() -> Self {
        Self::new()
    }
}

/// RAII guard that finishes a [`FlowDone`] signal on drop.
pub(crate) struct FlowDoneGuard(pub FlowDone);

impl Drop for FlowDoneGuard {
    fn drop(&mut self) {
        self.0.finish();
    }
}

/// Raw client request metadata captured before any addon mutation.
#[derive(Debug, Clone)]
pub struct RawRequestInfo {
    pub method: String,
    /// The request target as received, filled to absolute form like [`FlowRequest::url`].
    pub url: Uri,
    pub proto: String,
    pub host: String,
}

/// Proxied HTTP request on a [`Flow`].
#[derive(Debug, Clone)]
pub struct FlowRequest {
    pub method: String,
    /// The request target as received: absolute form (an origin-form target inside a MITM
    /// tunnel gets the tunnel's scheme and the `Host` header), authority form for `CONNECT`.
    /// Path and query keep their bytes.
    pub url: Uri,
    pub proto: String,
    pub header: Headers,
    /// Canonical header names in the client's wire order (first occurrence). The upstream
    /// request lists headers in this order, then any other names in `header`.
    pub header_order: Vec<String>,
    pub body: Vec<u8>,
    pub trailers: Option<Headers>,
    pub raw: RawRequestInfo,
    /// Send the `Content-Length` header as set instead of the body's length (an Intercept
    /// edit that kept the typed value; a shorter value truncates the body).
    pub keep_length: bool,
}

impl FlowRequest {
    pub fn new(method: String, url: Uri, proto: String, header: Headers, raw_host: String) -> Self {
        let raw = RawRequestInfo {
            method: method.clone(),
            url: url.clone(),
            proto: proto.clone(),
            host: raw_host,
        };
        Self {
            method,
            url,
            proto,
            header,
            header_order: Vec::new(),
            body: Vec::new(),
            trailers: None,
            raw,
            keep_length: false,
        }
    }
}

/// Proxied HTTP response on a [`Flow`].
#[derive(Debug, Clone)]
pub struct FlowResponse {
    pub status_code: u16,
    pub header: Headers,
    /// `None` during `response_headers` unless an addon short-circuits by setting a body.
    pub body: Option<Vec<u8>>,
    /// Trailing HTTP headers (e.g. gRPC `grpc-status` / `grpc-message` over HTTP/2).
    pub trailers: Option<Headers>,
    /// Whether the upstream closed the connection (`Connection: close` sent to client).
    pub close: bool,
    /// Send the `Content-Length` header as set instead of the body's length.
    pub keep_length: bool,
}

impl FlowResponse {
    pub fn new(status_code: u16, header: Headers) -> Self {
        Self {
            status_code,
            header,
            body: None,
            trailers: None,
            close: false,
            keep_length: false,
        }
    }

    pub fn with_body(status_code: u16, header: Headers, body: Vec<u8>) -> Self {
        Self {
            status_code,
            header,
            body: Some(body),
            trailers: None,
            close: false,
            keep_length: false,
        }
    }
}

/// The head of a request as handed to the upstream transport: after addons, the breakpoint and
/// the proxy's own framing (hop-by-hop headers dropped, `Content-Length` recomputed).
#[derive(Debug, Clone)]
pub struct UpstreamHead {
    pub version: http::Version,
    /// HTTP/2 and HTTP/3: the `:authority` sent.
    pub authority: Option<http::uri::Authority>,
    /// The header fields; their values share the storage of the request sent.
    pub headers: HeaderMap,
}

/// The head of a response as the server sent it, before the breakpoint and addons.
#[derive(Debug, Clone)]
pub struct ReceivedHead {
    pub status: u16,
    /// The header fields; their values share the storage of the response received.
    pub headers: HeaderMap,
    /// The address it came from (an upstream proxy's when there is one); `None` when unknown.
    pub peer: Option<SocketAddr>,
}

/// Who changed or dropped a WebSocket message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageEditor {
    /// What kind of thing did it, in the embedder's terms (`intercept`, `rule`, `hook`).
    pub kind: &'static str,
    /// Its id; 0 without one.
    pub id: i64,
    pub name: String,
    /// What it wrote is secret: the changed message may be forwarded, not stored.
    pub sensitive: bool,
    /// The secrets it is known to write.
    pub secrets: Vec<String>,
}

/// One captured WebSocket message (`1` = text, `2` = binary).
#[derive(Debug, Clone)]
pub struct WebSocketMessage {
    pub msg_type: i32,
    /// The message as forwarded; as received when it was dropped.
    pub content: Vec<u8>,
    /// The message as its sender sent it, when it was changed on the way.
    pub original: Option<Vec<u8>>,
    /// Who changed or dropped it, in order.
    pub edited_by: Vec<MessageEditor>,
    pub from_client: bool,
    pub timestamp: SystemTime,
    /// The message is not forwarded: the breakpoint dropped it, or an addon in
    /// `websocket_message`.
    pub dropped: bool,
    /// Injected by an operator through [`WebSocketData::inject`], not relayed from a peer.
    pub injected: bool,
}

/// A message an operator sends into a live WebSocket ([`WebSocketData::inject`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsInject {
    /// A text (`binary = false`) or binary message to one peer.
    Message {
        to_server: bool,
        binary: bool,
        content: Vec<u8>,
    },
    /// A Ping control frame to one peer (at most 125 payload bytes); not recorded.
    Ping { to_server: bool, payload: Vec<u8> },
    /// A Pong control frame to one peer (at most 125 payload bytes); not recorded.
    Pong { to_server: bool, payload: Vec<u8> },
    /// A Close frame with `code` and `reason` (at most 123 bytes): to both sides (`to: None`,
    /// which ends the relay), or to the server (`Some(true)`) or the client (`Some(false)`)
    /// only, whose Close reply then reaches the other side.
    Close {
        code: u16,
        reason: String,
        to: Option<bool>,
    },
}

/// Maximum WebSocket messages retained in memory on a [`Flow`] to bound long-lived streams.
const MAX_WS_MESSAGES: usize = 4_096;
/// Maximum retained WebSocket payload bytes on a [`Flow`].
const MAX_WS_BYTES: usize = 16 << 20;

/// WebSocket message log on a [`Flow`], protected by a public [`Mutex`].
#[derive(Debug, Default)]
pub struct WebSocketData {
    pub messages: Mutex<Vec<WebSocketMessage>>,
    meta: Mutex<(usize, usize)>, // (base_offset, retained_bytes)
    /// Sender into the running relay; `None` before it starts and after it ends.
    inject: Mutex<Option<tokio::sync::mpsc::UnboundedSender<WsInject>>>,
}

impl WebSocketData {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_message(&self, msg_type: i32, content: Vec<u8>, from_client: bool) -> usize {
        self.push(msg_type, content, from_client, false)
    }

    /// Logs a message an operator injected (see [`Self::inject`]).
    pub fn add_injected(&self, msg_type: i32, content: Vec<u8>, from_client: bool) -> usize {
        self.push(msg_type, content, from_client, true)
    }

    /// Queues `m` on the running relay; `false` when the connection is not (or no longer) live.
    pub fn inject(&self, m: WsInject) -> bool {
        self.inject
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|tx| tx.send(m).is_ok())
    }

    /// Whether the relay is running.
    pub fn is_live(&self) -> bool {
        self.inject
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|tx| !tx.is_closed())
    }

    pub(crate) fn set_injector(&self, tx: Option<tokio::sync::mpsc::UnboundedSender<WsInject>>) {
        *self.inject.lock().unwrap_or_else(|e| e.into_inner()) = tx;
    }

    /// Makes the connection live for a relay of the caller's own (a socket Kage opened):
    /// [`Self::inject`] feeds the returned receiver until [`Self::detach_injector`].
    pub fn attach_injector(&self) -> tokio::sync::mpsc::UnboundedReceiver<WsInject> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.set_injector(Some(tx));
        rx
    }

    /// Ends what [`Self::attach_injector`] started: the connection is no longer live.
    pub fn detach_injector(&self) {
        self.set_injector(None);
    }

    fn push(&self, msg_type: i32, content: Vec<u8>, from_client: bool, injected: bool) -> usize {
        self.log(WebSocketMessage {
            msg_type,
            content,
            original: None,
            edited_by: Vec::new(),
            from_client,
            timestamp: SystemTime::now(),
            dropped: false,
            injected,
        })
    }

    /// Logs `msg`; its logical index.
    pub fn log(&self, msg: WebSocketMessage) -> usize {
        let msg_bytes = msg.content.len();
        let mut guard = self.messages.lock().unwrap_or_else(|e| e.into_inner());
        let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        guard.push(msg);
        meta.1 = meta.1.saturating_add(msg_bytes);
        while guard.len() > MAX_WS_MESSAGES || (guard.len() > 1 && meta.1 > MAX_WS_BYTES) {
            let evicted = guard.remove(0);
            meta.0 += 1;
            meta.1 = meta.1.saturating_sub(evicted.content.len());
        }
        meta.0 + guard.len() - 1
    }

    /// Content and dropped flag of message `idx` (as returned by `add_message`), while retained.
    pub fn message_state(&self, idx: usize) -> Option<(Vec<u8>, bool)> {
        let guard = self.messages.lock().unwrap_or_else(|e| e.into_inner());
        let base = self.meta.lock().unwrap_or_else(|e| e.into_inner()).0;
        let rel = idx.checked_sub(base)?;
        guard.get(rel).map(|m| (m.content.clone(), m.dropped))
    }

    /// Returns all retained messages at or after logical `cursor` and advances `cursor`.
    pub fn messages_since(&self, cursor: &mut usize) -> Vec<WebSocketMessage> {
        let guard = self.messages.lock().unwrap_or_else(|e| e.into_inner());
        let base = self.meta.lock().unwrap_or_else(|e| e.into_inner()).0;
        let total = base + guard.len();
        if *cursor < base {
            *cursor = base;
        }
        if *cursor >= total {
            *cursor = total;
            return Vec::new();
        }
        let rel = *cursor - base;
        let out = guard[rel..].to_vec();
        *cursor = total;
        out
    }
}

/// One parsed Server-Sent Event.
#[derive(Debug, Clone)]
pub struct SseEvent {
    pub id: String,
    pub event: String,
    pub data: String,
    pub retry: i32,
    pub raw: String,
    pub time: SystemTime,
}

/// Maximum SSE events retained in memory on a [`Flow`] to avoid unbounded RAM growth.
const MAX_SSE_RETAINED_EVENTS: usize = 4096;
/// Maximum total SSE event bytes retained in memory on a [`Flow`].
const MAX_SSE_RETAINED_BYTES: usize = 16 << 20;

/// SSE event log on a [`Flow`], protected by a public [`Mutex`].
#[derive(Debug, Default)]
pub struct SseData {
    pub events: Mutex<Vec<SseEvent>>,
    base_index: std::sync::atomic::AtomicUsize,
    retained_bytes: std::sync::atomic::AtomicUsize,
}

impl SseData {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_event(&self, event: SseEvent) {
        let ev_bytes = event.raw.len() + event.data.len();
        let mut guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
        guard.push(event);
        let mut total = self
            .retained_bytes
            .fetch_add(ev_bytes, std::sync::atomic::Ordering::Relaxed)
            + ev_bytes;
        let mut evicted = 0usize;
        while guard.len() > MAX_SSE_RETAINED_EVENTS
            || (guard.len() > 1 && total > MAX_SSE_RETAINED_BYTES)
        {
            let removed = guard.remove(0);
            let rm_bytes = removed.raw.len() + removed.data.len();
            total = total.saturating_sub(rm_bytes);
            evicted += 1;
        }
        if evicted > 0 {
            self.base_index
                .fetch_add(evicted, std::sync::atomic::Ordering::Relaxed);
            self.retained_bytes
                .store(total, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Returns all events added since logical cursor `*cursor` and advances `*cursor`.
    pub fn events_since(&self, cursor: &mut usize) -> Vec<SseEvent> {
        let guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
        let base = self.base_index.load(std::sync::atomic::Ordering::Relaxed);
        let end = base + guard.len();
        let start_logical = (*cursor).max(base).min(end);
        let start = start_logical - base;
        let slice = guard[start..].to_vec();
        *cursor = end;
        slice
    }
}

/// When the proxy reached each step of a flow.
#[derive(Debug, Clone, Copy)]
pub struct FlowTimings {
    /// Request head received from the client.
    pub start: Instant,
    /// Request handed to the upstream transport.
    pub upstream_start: Option<Instant>,
    /// Upstream response head received.
    pub response_headers: Option<Instant>,
    /// Buffered response body complete.
    pub response_done: Option<Instant>,
}

impl FlowTimings {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            upstream_start: None,
            response_headers: None,
            response_done: None,
        }
    }
}

/// One HTTP request/response, CONNECT, WebSocket, or SSE flow.
#[derive(Debug)]
pub struct Flow {
    pub id: [u8; 16],
    pub conn_context: Arc<ConnContext>,
    pub request: FlowRequest,
    pub response: Option<FlowResponse>,
    /// What went to the server; `None` until it is sent (and without addons, which record it).
    pub upstream: Option<UpstreamHead>,
    /// What the server answered; `None` until then (and without addons).
    pub received: Option<ReceivedHead>,
    /// State the embedder's addons and breakpoint keep with the flow.
    pub ext: http::Extensions,
    pub websocket: Option<Arc<WebSocketData>>,
    pub sse: Option<Arc<SseData>>,
    pub stream: bool,
    pub use_separate_client: bool,
    pub start_time: SystemTime,
    pub timings: FlowTimings,
    done: FlowDone,
}

impl Flow {
    pub fn new(conn_context: Arc<ConnContext>, request: FlowRequest) -> Self {
        Self {
            id: Uuid::new_v4().into_bytes(),
            conn_context,
            request,
            response: None,
            upstream: None,
            received: None,
            ext: http::Extensions::new(),
            websocket: None,
            sse: None,
            stream: false,
            use_separate_client: false,
            start_time: SystemTime::now(),
            timings: FlowTimings::new(),
            done: FlowDone::new(),
        }
    }

    pub fn with_id(mut self, id: [u8; 16]) -> Self {
        self.id = id;
        self
    }

    pub fn done(&self) -> FlowDone {
        self.done.clone()
    }

    pub fn finish(&self) {
        self.done.finish();
    }
}

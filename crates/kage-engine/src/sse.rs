//! Server-Sent Events parser (WHATWG HTML §9.2.6) and stream wrapper.
//!
//! Splits events on blank lines (`\n\n`, `\r\n\r\n`, `\r\r`, or mixed line terminators), strips
//! an optional leading UTF-8 BOM, strips at most one leading ASCII space after `:`, drops
//! empty-data events, defaults event type to `"message"`, and fires `sse_end` on EOF or drop.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::SystemTime;

use bytes::Bytes;
use futures_util::Stream;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use crate::addon::{Addon, BodyStream};
use crate::error::ProxyError;
use crate::flow::{Flow, SseEvent};

/// Maximum buffered bytes for a single incomplete SSE event before discarding until the next
/// blank line.
pub const MAX_SSE_BUFFER: usize = 8 << 20;

/// Incremental WHATWG §9.2.6 SSE parser with a hard [`MAX_SSE_BUFFER`] cap.
#[derive(Debug)]
pub struct SseParser {
    buffer: Vec<u8>,
    overflowed: bool,
    pending_cr: bool,
    at_line_start: bool,
    bom_done: bool,
    bom_buf: [u8; 3],
    bom_len: u8,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SseParser {
    pub fn new() -> Self {
        Self {
            buffer: Vec::with_capacity(1024),
            overflowed: false,
            pending_cr: false,
            at_line_start: true,
            bom_done: false,
            bom_buf: [0; 3],
            bom_len: 0,
        }
    }

    /// Current buffered incomplete-event byte length (always `<= MAX_SSE_BUFFER`).
    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// Feeds raw bytes from the wire and returns any complete events.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        let mut out = Vec::new();
        let mut slice = chunk;

        // Strip a single optional leading UTF-8 BOM (0xEF 0xBB 0xBF) at stream start.
        if !self.bom_done {
            const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
            while !slice.is_empty() && usize::from(self.bom_len) < 3 {
                let b = slice[0];
                let idx = usize::from(self.bom_len);
                if b == BOM[idx] {
                    self.bom_buf[idx] = b;
                    self.bom_len += 1;
                    slice = &slice[1..];
                    if self.bom_len == 3 {
                        self.bom_done = true;
                        self.bom_len = 0;
                        break;
                    }
                } else {
                    self.bom_done = true;
                    let prefix_len = usize::from(self.bom_len);
                    let prefix = self.bom_buf;
                    self.bom_len = 0;
                    self.feed_bytes(&prefix[..prefix_len], &mut out);
                    break;
                }
            }
            if !self.bom_done {
                return out;
            }
        }

        self.feed_bytes(slice, &mut out);
        out
    }

    fn feed_bytes(&mut self, bytes: &[u8], out: &mut Vec<SseEvent>) {
        for &b in bytes {
            if self.pending_cr {
                self.pending_cr = false;
                if b == b'\n' {
                    continue;
                }
            }

            if b == b'\r' || b == b'\n' {
                if b == b'\r' {
                    self.pending_cr = true;
                }
                if self.at_line_start {
                    // Blank line: terminates the current event (or recovers from overflow).
                    if self.overflowed {
                        self.overflowed = false;
                    } else if let Some(ev) = self.take_event() {
                        out.push(ev);
                    }
                } else {
                    self.at_line_start = true;
                    if !self.overflowed {
                        if self.buffer.len() < MAX_SSE_BUFFER {
                            self.buffer.push(b'\n');
                        } else {
                            self.buffer.clear();
                            self.overflowed = true;
                        }
                    }
                }
                continue;
            }

            self.at_line_start = false;
            if self.overflowed {
                continue;
            }
            if self.buffer.len() < MAX_SSE_BUFFER {
                self.buffer.push(b);
            } else {
                self.buffer.clear();
                self.overflowed = true;
            }
        }
    }

    fn take_event(&mut self) -> Option<SseEvent> {
        if self.buffer.is_empty() {
            return None;
        }
        if self.buffer.last() == Some(&b'\n') {
            self.buffer.pop();
        }
        let text = String::from_utf8_lossy(&self.buffer);
        let ev = parse_sse_event(&text);
        self.buffer.clear();
        if ev.data.is_empty() { None } else { Some(ev) }
    }

    /// Flushes any remaining buffered bytes at EOF/close as one final event if `data` is non-empty.
    pub fn flush(&mut self) -> Option<SseEvent> {
        if !self.bom_done && self.bom_len > 0 {
            self.bom_done = true;
            let prefix_len = usize::from(self.bom_len);
            let prefix = self.bom_buf;
            self.bom_len = 0;
            let mut ignored = Vec::new();
            self.feed_bytes(&prefix[..prefix_len], &mut ignored);
        }
        if self.overflowed {
            self.overflowed = false;
            self.pending_cr = false;
            self.at_line_start = true;
            self.buffer.clear();
            return None;
        }
        self.pending_cr = false;
        self.at_line_start = true;
        self.take_event()
    }
}

/// Parses one raw SSE event block per WHATWG HTML §9.2.6.
pub fn parse_sse_event(text: &str) -> SseEvent {
    let mut event = SseEvent {
        id: String::new(),
        event: "message".to_owned(),
        data: String::new(),
        retry: 0,
        raw: text.to_owned(),
        time: SystemTime::now(),
    };

    let mut has_data = false;
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        let (field, value) = match line.find(':') {
            Some(idx) => {
                let v = &line[idx + 1..];
                (&line[..idx], v.strip_prefix(' ').unwrap_or(v))
            }
            None => (line, ""),
        };
        match field {
            "data" => {
                if has_data {
                    event.data.push('\n');
                }
                event.data.push_str(value);
                has_data = true;
            }
            "event" => {
                if !value.is_empty() {
                    event.event = value.to_owned();
                }
            }
            "id" => {
                if !value.contains('\0') {
                    event.id = value.to_owned();
                }
            }
            "retry" => {
                if !value.is_empty()
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(r) = value.parse::<i32>()
                {
                    event.retry = r;
                }
            }
            _ => {}
        }
    }

    event
}

/// What a body yields: a chunk, an error or its end.
type Yielded = Option<Result<Bytes, ProxyError>>;

/// Wraps a streaming SSE response body and forwards its chunks verbatim. `Addon::sse_message`
/// runs for the events a chunk completes before the chunk goes on, as it does for a WebSocket
/// message: addons miss no event, and a slow one holds up its own stream and fills no queue.
/// `Addon::sse_end` runs after the last event, also when the client leaves.
pub(crate) struct SseBodyStream {
    inner: BodyStream,
    parser: SseParser,
    flow: Arc<Flow>,
    addons: Arc<[Arc<dyn Addon>]>,
    /// The hooks running on the blocking pool, and what the stream yields once they are done.
    running: Option<(JoinHandle<()>, Yielded)>,
    ended: bool,
    rt: Handle,
}

impl SseBodyStream {
    pub(crate) fn new(inner: BodyStream, flow: Arc<Flow>, addons: Vec<Arc<dyn Addon>>) -> Self {
        Self {
            inner,
            parser: SseParser::new(),
            flow,
            addons: addons.into(),
            running: None,
            ended: false,
            rt: Handle::current(),
        }
    }

    /// Logs `events` on the flow and shows them to the addons, then the end of the stream when it
    /// has `ended`.
    fn hooks(&self, events: Vec<SseEvent>) -> impl FnOnce() + Send + 'static {
        let (flow, addons) = (Arc::clone(&self.flow), Arc::clone(&self.addons));
        let ended = self.ended;
        move || {
            for ev in events {
                if let Some(sse) = &flow.sse {
                    sse.add_event(ev);
                }
                for addon in addons.iter() {
                    if catch_unwind(AssertUnwindSafe(|| addon.sse_message(&flow))).is_err() {
                        tracing::error!("an addon panicked on a server-sent event");
                    }
                }
            }
            if ended {
                for addon in addons.iter() {
                    if catch_unwind(AssertUnwindSafe(|| addon.sse_end(&flow))).is_err() {
                        tracing::error!("an addon panicked at the end of an event stream");
                    }
                }
            }
        }
    }
}

impl Stream for SseBodyStream {
    type Item = Result<Bytes, ProxyError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Yielded> {
        let this = &mut *self;
        loop {
            if let Some((hooks, _)) = &mut this.running {
                // A hook that panicked does not hold back the chunk.
                let _ = ready!(Pin::new(hooks).poll(cx));
                return Poll::Ready(this.running.take().and_then(|(_, item)| item));
            }
            if this.ended {
                return Poll::Ready(None);
            }
            let item = ready!(this.inner.as_mut().poll_next(cx));
            let events = if let Some(Ok(chunk)) = &item {
                let events = this.parser.feed(chunk);
                if events.is_empty() {
                    return Poll::Ready(item);
                }
                events
            } else {
                this.ended = true;
                this.parser.flush().into_iter().collect()
            };
            this.running = Some((this.rt.spawn_blocking(this.hooks(events)), item));
        }
    }
}

impl Drop for SseBodyStream {
    fn drop(&mut self) {
        // Hooks that are running finish on their own.
        if self.ended {
            return;
        }
        self.ended = true;
        let tail = self.parser.flush();
        let last = self.hooks(tail.into_iter().collect());
        let running = self.running.take();
        self.rt.spawn(async move {
            if let Some((hooks, _)) = running {
                let _ = hooks.await;
            }
            let _ = tokio::task::spawn_blocking(last).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use futures_util::StreamExt as _;

    use super::*;

    #[test]
    fn whatwg_crlf_cr_bom_whitespace_and_leading_empty_data() {
        let mut p = SseParser::new();
        // Leading BOM split across chunks + CRLF + single-space stripping + trailing space kept.
        assert!(p.feed(&[0xEF, 0xBB]).is_empty());
        let evs = p.feed(
            b"\xBFdata:  a \r\n\r\nevent: custom\rdata:\rdata: b\r\r: comment\ndata\n\ndata: tail",
        );
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].event, "message");
        assert_eq!(evs[0].data, " a ");
        assert_eq!(evs[1].event, "custom");
        assert_eq!(evs[1].data, "\nb");
        let tail = p.flush().expect("tail");
        assert_eq!(tail.data, "tail");
    }
    /// Notes what the hooks were called for.
    #[derive(Default)]
    struct Seen {
        log: std::sync::Mutex<Vec<String>>,
        ended: tokio::sync::Notify,
        /// The event it panics on.
        panics_on: &'static str,
    }

    impl Seen {
        fn log(&self) -> Vec<String> {
            self.log.lock().expect("log").clone()
        }
    }

    impl Addon for Seen {
        fn sse_message(&self, flow: &Flow) {
            // Slower than the chunks come.
            std::thread::sleep(std::time::Duration::from_micros(100));
            let sse = flow.sse.as_ref().expect("an event stream");
            let data = sse
                .events
                .lock()
                .expect("events")
                .last()
                .expect("one")
                .data
                .clone();
            assert_ne!(data, self.panics_on);
            self.log.lock().expect("log").push(data);
        }

        fn sse_end(&self, _flow: &Flow) {
            self.log.lock().expect("log").push("end".to_owned());
            self.ended.notify_one();
        }
    }

    fn stream(addon: &Arc<Seen>, chunks: Vec<String>, open: bool) -> SseBodyStream {
        use crate::connection::{ClientConn, ConnContext};
        use crate::flow::{FlowRequest, Headers, SseData};
        let conn = Arc::new(ConnContext::new(Arc::new(ClientConn::new(None))));
        let request = FlowRequest::new(
            "GET".into(),
            "https://sse.test/feed".parse().expect("uri"),
            "HTTP/1.1".into(),
            Headers::new(),
            "sse.test".into(),
        );
        let mut flow = Flow::new(conn, request);
        flow.sse = Some(Arc::new(SseData::new()));
        let chunks = futures_util::stream::iter(chunks.into_iter().map(|c| Ok(Bytes::from(c))));
        let inner: BodyStream = if open {
            Box::pin(chunks.chain(futures_util::stream::pending()))
        } else {
            Box::pin(chunks)
        };
        SseBodyStream::new(
            inner,
            Arc::new(flow),
            vec![Arc::clone(addon) as Arc<dyn Addon>],
        )
    }

    #[tokio::test]
    async fn addons_see_every_event_of_a_burst_before_the_client_does() {
        let addon = Arc::new(Seen::default());
        let burst: String = (0..2000).map(|i| format!("data: {i}\n\n")).collect();
        let mut s = stream(&addon, vec![burst.clone(), "data: tail".to_owned()], false);
        let first = s.next().await.expect("open").expect("chunk");
        assert_eq!(first, burst);
        let mut want: Vec<String> = (0..2000).map(|i| i.to_string()).collect();
        assert_eq!(addon.log(), want);
        assert_eq!(s.next().await.expect("open").expect("chunk"), "data: tail");
        assert!(s.next().await.is_none());
        want.extend(["tail".to_owned(), "end".to_owned()]);
        assert_eq!(addon.log(), want);
        drop(s);
        assert_eq!(addon.log().len(), want.len(), "it ends once");
    }

    #[tokio::test]
    async fn a_client_that_leaves_or_an_addon_that_panics_does_not_lose_the_end() {
        let addon = Arc::new(Seen {
            panics_on: "bad",
            ..Seen::default()
        });
        let chunks = [
            "data: a\n\n",
            "data: bad\n\ndata: next\n\n",
            "data: b\n\ndata: cut",
        ];
        let mut s = stream(&addon, chunks.map(str::to_owned).to_vec(), true);
        for chunk in &chunks[..2] {
            assert_eq!(s.next().await.expect("open").expect("chunk"), chunk);
        }
        // Dropped while the hooks of the last chunk run.
        assert!(futures_util::poll!(s.next()).is_pending());
        drop(s);
        addon.ended.notified().await;
        assert_eq!(addon.log(), ["a", "next", "b", "cut", "end"]);
    }
}

//! Server-Sent Events parser (WHATWG HTML §9.2.6) and stream wrapper.
//!
//! Splits events on blank lines (`\n\n`, `\r\n\r\n`, `\r\r`, or mixed line terminators), strips
//! an optional leading UTF-8 BOM, strips at most one leading ASCII space after `:`, drops
//! empty-data events, defaults event type to `"message"`, and fires `sse_end` on EOF or drop.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::SystemTime;

use bytes::Bytes;
use futures_util::Stream;

use tokio::sync::mpsc;

use crate::addon::{Addon, BodyStream};
use crate::error::ProxyError;
use crate::flow::{Flow, SseEvent};

/// Maximum buffered bytes for a single incomplete SSE event before discarding until the next
/// blank line.
pub const MAX_SSE_BUFFER: usize = 8 << 20;

/// Bounded per-stream SSE hook queue capacity.
const SSE_HOOK_QUEUE_CAP: usize = 512;

/// Maximum events dispatched in a single `spawn_blocking` batch.
const SSE_HOOK_BATCH_MAX: usize = 64;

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

/// Wraps a streaming SSE response body, forwarding raw chunks verbatim while dispatching
/// `Addon::sse_message` and `Addon::sse_end` sequentially via an async task that only borrows
/// Tokio's blocking pool while callbacks are actively executing.
pub(crate) struct SseBodyStream {
    inner: BodyStream,
    parser: SseParser,
    hook_tx: Option<mpsc::Sender<SseEvent>>,
    ended: bool,
}

impl SseBodyStream {
    pub(crate) fn new(inner: BodyStream, flow: Arc<Flow>, addons: Vec<Arc<dyn Addon>>) -> Self {
        let hook_tx = if addons.is_empty() && flow.sse.is_none() {
            None
        } else {
            let (tx, mut rx) = mpsc::channel::<SseEvent>(SSE_HOOK_QUEUE_CAP);
            let addons: Arc<[Arc<dyn Addon>]> = Arc::from(addons);
            tokio::spawn(async move {
                while let Some(first) = rx.recv().await {
                    let mut batch = Vec::with_capacity(1);
                    batch.push(first);
                    while batch.len() < SSE_HOOK_BATCH_MAX {
                        match rx.try_recv() {
                            Ok(ev) => batch.push(ev),
                            Err(_) => break,
                        }
                    }
                    let flow_b = Arc::clone(&flow);
                    let addons_b = Arc::clone(&addons);
                    let _ = tokio::task::spawn_blocking(move || {
                        for ev in batch {
                            if let Some(sse) = &flow_b.sse {
                                sse.add_event(ev);
                            }
                            for addon in addons_b.iter() {
                                addon.sse_message(&flow_b);
                            }
                        }
                    })
                    .await;
                }
                // Channel closed on EOF, error, or Drop: always fire `sse_end`.
                let _ = tokio::task::spawn_blocking(move || {
                    for addon in addons.iter() {
                        addon.sse_end(&flow);
                    }
                })
                .await;
            });
            Some(tx)
        };
        Self {
            inner,
            parser: SseParser::new(),
            hook_tx,
            ended: false,
        }
    }

    fn emit_event(&self, ev: SseEvent) {
        if let Some(tx) = &self.hook_tx {
            let _ = tx.try_send(ev);
        }
    }

    fn finish(&mut self) {
        if self.ended {
            return;
        }
        self.ended = true;
        if let Some(ev) = self.parser.flush() {
            self.emit_event(ev);
        }
        // Dropping `hook_tx` closes the channel so the async consumer fires `sse_end`
        // unconditionally even if the bounded queue was full.
        self.hook_tx.take();
    }
}

impl Stream for SseBodyStream {
    type Item = Result<Bytes, ProxyError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.ended {
            return Poll::Ready(None);
        }
        match self.inner.as_mut().poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => {
                if !chunk.is_empty() {
                    let events = self.parser.feed(&chunk);
                    for ev in events {
                        self.emit_event(ev);
                    }
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(err))) => {
                self.finish();
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                self.finish();
                Poll::Ready(None)
            }
        }
    }
}

impl Drop for SseBodyStream {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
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
}

//! Server-Sent Events parser and stream wrapper (with the ADR-034 drop fix).
//!
//! Splits events on a literal `\n\n`, trims lines and field/value,
//! dropping empty-data events, default event `"message"`, and firing `sse_end` on EOF or drop so
//! no stream entry leaks on client disconnect (ADR-034).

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

/// Maximum buffered bytes for a single incomplete SSE event before discarding until `\n\n` (P2-4).
pub const MAX_SSE_BUFFER: usize = 8 << 20;

/// Incremental SSE parser, with a hard
/// [`MAX_SSE_BUFFER`] memory cap against hostile origins that omit `\n\n`.
#[derive(Debug, Default)]
pub struct SseParser {
    buffer: Vec<u8>,
    overflowed: bool,
    overflow_prev_lf: bool,
}

impl SseParser {
    pub fn new() -> Self {
        Self {
            buffer: Vec::with_capacity(1024),
            overflowed: false,
            overflow_prev_lf: false,
        }
    }

    /// Current buffered incomplete-event byte length (always `<= MAX_SSE_BUFFER`).
    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// Feeds raw bytes from the wire and returns any complete events delimited by literal `\n\n`.
    pub fn feed(&mut self, mut chunk: &[u8]) -> Vec<SseEvent> {
        let mut out = Vec::new();
        while !chunk.is_empty() {
            if self.overflowed {
                // Scan for the next `\n\n` delimiter (handling a `\n` split across chunks).
                if self.overflow_prev_lf && chunk[0] == b'\n' {
                    self.overflowed = false;
                    self.overflow_prev_lf = false;
                    chunk = &chunk[1..];
                    continue;
                }
                if let Some(end) = find_double_lf(chunk) {
                    self.overflowed = false;
                    self.overflow_prev_lf = false;
                    chunk = &chunk[end + 2..];
                    continue;
                }
                self.overflow_prev_lf = chunk.last() == Some(&b'\n');
                break;
            }

            let avail = MAX_SSE_BUFFER.saturating_sub(self.buffer.len());
            if chunk.len() <= avail {
                self.buffer.extend_from_slice(chunk);
                chunk = &[];
            } else {
                let take = avail;
                self.buffer.extend_from_slice(&chunk[..take]);
                chunk = &chunk[take..];
            }

            while let Some(end) = find_double_lf(&self.buffer) {
                let raw_bytes = &self.buffer[..end];
                if !raw_bytes.is_empty() {
                    let text = String::from_utf8_lossy(raw_bytes);
                    let ev = parse_sse_event(&text);
                    if !ev.data.is_empty() {
                        out.push(ev);
                    }
                }
                self.buffer.drain(..end + 2);
            }

            // If we hit the cap with no `\n\n` boundary, discard this oversized event and skip
            // until the next `\n\n` so hostile origins cannot OOM the proxy.
            if !chunk.is_empty() && self.buffer.len() >= MAX_SSE_BUFFER {
                self.overflow_prev_lf = self.buffer.last() == Some(&b'\n');
                self.buffer.clear();
                self.overflowed = true;
            }
        }
        out
    }

    /// Flushes any remaining buffered bytes at EOF/close as one final event if `data` is non-empty.
    pub fn flush(&mut self) -> Option<SseEvent> {
        if self.overflowed {
            self.overflowed = false;
            self.overflow_prev_lf = false;
            self.buffer.clear();
            return None;
        }
        if self.buffer.is_empty() {
            return None;
        }
        let text = String::from_utf8_lossy(&self.buffer);
        let ev = parse_sse_event(&text);
        self.buffer.clear();
        if ev.data.is_empty() { None } else { Some(ev) }
    }
}

fn find_double_lf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\n\n")
}

/// Parses one raw SSE event block.
pub fn parse_sse_event(text: &str) -> SseEvent {
    let mut event = SseEvent {
        id: String::new(),
        event: "message".to_owned(),
        data: String::new(),
        retry: 0,
        raw: text.to_owned(),
        time: SystemTime::now(),
    };

    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        if let Some(idx) = line.find(':') {
            let field = line[..idx].trim();
            let value = line[idx + 1..].trim();
            match field {
                "data" => {
                    if !event.data.is_empty() {
                        event.data.push('\n');
                    }
                    event.data.push_str(value);
                }
                "event" => {
                    event.event = value.to_owned();
                }
                "id" => {
                    event.id = value.to_owned();
                }
                "retry" => {
                    if let Ok(r) = value.parse::<i32>() {
                        event.retry = r;
                    }
                }
                _ => {}
            }
        }
    }

    event
}

enum SseHookOp {
    Message(SseEvent),
    End,
}

/// Wraps a streaming SSE response body, forwarding raw chunks verbatim while dispatching
/// `Addon::sse_message` and `Addon::sse_end` sequentially on a blocking worker thread so
/// `poll_next` and `Drop` never stall Tokio async executor threads (P2-4, ADR-034).
pub(crate) struct SseBodyStream {
    inner: BodyStream,
    parser: SseParser,
    hook_tx: Option<mpsc::UnboundedSender<SseHookOp>>,
    ended: bool,
}

impl SseBodyStream {
    pub(crate) fn new(inner: BodyStream, flow: Arc<Flow>, addons: Vec<Arc<dyn Addon>>) -> Self {
        let hook_tx = if addons.is_empty() && flow.sse.is_none() {
            None
        } else {
            let (tx, mut rx) = mpsc::unbounded_channel::<SseHookOp>();
            tokio::task::spawn_blocking(move || {
                while let Some(op) = rx.blocking_recv() {
                    match op {
                        SseHookOp::Message(ev) => {
                            if let Some(sse) = &flow.sse {
                                sse.add_event(ev);
                            }
                            for addon in &addons {
                                addon.sse_message(&flow);
                            }
                        }
                        SseHookOp::End => {
                            for addon in &addons {
                                addon.sse_end(&flow);
                            }
                            break;
                        }
                    }
                }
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
            let _ = tx.send(SseHookOp::Message(ev));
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
        if let Some(tx) = self.hook_tx.take() {
            let _ = tx.send(SseHookOp::End);
        }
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
        // ADR-034: always fire `sse_end` on drop so client disconnects never leak stream rows.
        self.finish();
    }
}

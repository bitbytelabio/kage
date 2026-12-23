//! Async breakpoint that can hold, edit or drop a buffered flow or a WebSocket message
//! (Burp-style intercept).

use std::future::Future;
use std::pin::Pin;

use crate::flow::{Flow, MessageEditor};

/// What the proxy does with a flow after a [`Breakpoint`] releases it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Continue with the (possibly edited) flow.
    Forward,
    /// Answer the client with an empty `502` and stop processing the flow; addons get
    /// `request_error`. A dropped WebSocket message is not forwarded; addons see it marked as
    /// dropped.
    Drop,
}

/// Future returned by [`Breakpoint`] hooks.
pub type BreakpointFuture<'a> = Pin<Box<dyn Future<Output = Verdict> + Send + 'a>>;

/// A WebSocket text or binary message on its way through the relay.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WsFrame {
    /// Sent by the client (else by the server).
    pub from_client: bool,
    /// A binary message (else text). An edited text message that is no longer UTF-8 goes out
    /// as binary.
    pub binary: bool,
    pub content: Vec<u8>,
    /// Set by a breakpoint that changes `content`: the message as received.
    pub original: Option<Vec<u8>>,
    /// Set by a breakpoint that changes or drops the message: who did.
    pub edited_by: Vec<MessageEditor>,
}

/// Holds buffered flows until released. Unlike [`crate::Addon`] hooks, which run on blocking
/// threads, these are awaited on the connection task, so a held flow ties up no thread.
///
/// Streamed bodies, SSE and `CONNECT` never reach a breakpoint; WebSocket messages reach
/// [`Breakpoint::websocket_message`].
pub trait Breakpoint: Send + Sync {
    /// Called with the buffered request after addon `request` hooks; may edit `flow.request`.
    fn request<'a>(&'a self, flow: &'a mut Flow) -> BreakpointFuture<'a>;
    /// Called with the buffered response (body set) before addon `response` hooks; may edit
    /// `flow.response`.
    fn response<'a>(&'a self, flow: &'a mut Flow) -> BreakpointFuture<'a>;
    /// Called with each WebSocket text or binary message of `flow` before addons see it (and
    /// before it is recorded); may edit `msg` (keeping its `original`). Holding it pauses that direction of the relay.
    fn websocket_message<'a>(
        &'a self,
        _flow: &'a Flow,
        _msg: &'a mut WsFrame,
    ) -> BreakpointFuture<'a> {
        Box::pin(std::future::ready(Verdict::Forward))
    }
}

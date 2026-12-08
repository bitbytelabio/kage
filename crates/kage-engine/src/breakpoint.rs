//! Async breakpoint that can hold, edit or drop a buffered flow (Burp-style intercept).

use std::future::Future;
use std::pin::Pin;

use crate::flow::Flow;

/// What the proxy does with a flow after a [`Breakpoint`] releases it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Continue with the (possibly edited) flow.
    Forward,
    /// Answer the client with an empty `502` and stop processing the flow; addons get
    /// `request_error`.
    Drop,
}

/// Future returned by [`Breakpoint`] hooks.
pub type BreakpointFuture<'a> = Pin<Box<dyn Future<Output = Verdict> + Send + 'a>>;

/// Holds buffered flows until released. Unlike [`crate::Addon`] hooks, which run on blocking
/// threads, these are awaited on the connection task, so a held flow ties up no thread.
///
/// Streamed bodies, SSE, WebSocket and `CONNECT` never reach a breakpoint.
pub trait Breakpoint: Send + Sync {
    /// Called with the buffered request after addon `request` hooks; may edit `flow.request`.
    fn request<'a>(&'a self, flow: &'a mut Flow) -> BreakpointFuture<'a>;
    /// Called with the buffered response (body set) before addon `response` hooks; may edit
    /// `flow.response`.
    fn response<'a>(&'a self, flow: &'a mut Flow) -> BreakpointFuture<'a>;
}

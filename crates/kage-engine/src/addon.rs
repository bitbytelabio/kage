//! Addon trait: the hook points the proxy calls for each connection, flow and message.

use std::pin::Pin;

use bytes::Bytes;
use futures_util::Stream;

use crate::connection::{ClientConn, ConnContext};
use crate::error::ProxyError;
use crate::flow::Flow;

/// Boxed streaming body passed through `stream_request_modifier` and `stream_response_modifier`.
pub type BodyStream = Pin<Box<dyn Stream<Item = Result<Bytes, ProxyError>> + Send + 'static>>;

/// Hook interface implemented by proxy addons (every hook defaults to a no-op).
pub trait Addon: Send + Sync {
    fn client_connected(&self, _client: &ClientConn) {}
    fn client_disconnected(&self, _client: &ClientConn) {}
    fn server_connected(&self, _conn: &ConnContext) {}
    fn server_disconnected(&self, _conn: &ConnContext) {}
    fn tls_established_server(&self, _conn: &ConnContext) {}

    fn request_headers(&self, _flow: &mut Flow) {}
    fn request(&self, _flow: &mut Flow) {}
    fn response_headers(&self, _flow: &mut Flow) {}
    fn response(&self, _flow: &mut Flow) {}
    fn request_error(&self, _flow: &Flow, _err: &ProxyError) {}
    fn http_connect_error(&self, _flow: &Flow, _err: &ProxyError) {}
    /// The client aborted the TLS handshake with the MITM certificate of `authority`, as a client
    /// pinning its certificates does.
    fn client_tls_failed(&self, _conn: &ConnContext, _authority: &str, _err: &std::io::Error) {}

    fn stream_request_modifier(&self, _flow: &Flow, body: BodyStream) -> BodyStream {
        body
    }

    fn stream_response_modifier(&self, _flow: &Flow, body: BodyStream) -> BodyStream {
        body
    }

    fn websocket_start(&self, _flow: &Flow) {}
    fn websocket_message(&self, _flow: &Flow) {}
    fn websocket_end(&self, _flow: &Flow) {}

    fn sse_start(&self, _flow: &mut Flow) {}
    fn sse_message(&self, _flow: &Flow) {}
    fn sse_end(&self, _flow: &Flow) {}
}

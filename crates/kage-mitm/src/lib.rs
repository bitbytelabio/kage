//! kage MITM proxy stack (ADR-018, ADR-034).
//!
//! An addon-driven HTTP/HTTPS/WebSocket intercepting proxy built on `hyper 1`, `hyper-util`,
//! `rustls 0.23` (`aws-lc-rs`), `tokio-rustls`, `rcgen 0.14`, `x509-parser`, and
//! `tokio-tungstenite 0.30`, with `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

mod addon;
mod attacker;
mod breakpoint;
mod ca;
mod connection;
mod detect;
mod entry;
mod error;
#[cfg(feature = "browser-fingerprint")]
mod fingerprint;
mod flow;
mod sse;
mod upstream;
mod websocket;

pub use addon::{Addon, BodyStream};
pub use breakpoint::{Breakpoint, BreakpointFuture, Verdict};
pub use ca::SelfSignCa;
pub use connection::{ClientConn, ConnContext, ServerConn};
pub use detect::{
    DEFAULT_STREAM_LARGE_BODIES, DIRECT_REQUEST_BODY, canonical_addr, detect_content_type, is_tls,
    is_websocket_plain, proto_string, uri_addr, uri_host_port, uri_hostname, url_addr,
    url_hostname,
};
pub use entry::{
    InterceptRequestInfo, Proxy, ProxyOptions, ShouldInterceptFn, TUNNEL_PEEK_TIMEOUT,
    TunnelDialFn, TunnelDialFuture, TunnelOutcome,
};
pub use error::{CaError, ProxyError, ProxyErrorKind};
#[cfg(feature = "browser-fingerprint")]
pub use fingerprint::public::{
    ClientFingerprint, connect_fingerprinted_tls, fingerprinted_h2_send,
};
pub use flow::{
    Flow, FlowDone, FlowRequest, FlowResponse, Headers, RawRequestInfo, SseData, SseEvent,
    WebSocketData, WebSocketMessage,
};
pub use sse::{MAX_SSE_BUFFER, SseParser, parse_sse_event};
pub use upstream::{
    BoxUpstreamIo, PrefixedStream, UpstreamIo, UpstreamProxyFn, UpstreamRequestInfo,
    build_upstream_tls_config, dial_http_connect_upstream, dial_socks5_upstream, dial_upstream,
    server_name_for_upstream,
};

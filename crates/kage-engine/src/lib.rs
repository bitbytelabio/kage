//! kage MITM proxy stack (ADR-018, ADR-034).
//!
//! An addon-driven HTTP/HTTPS/WebSocket intercepting proxy built on `hyper 1`, `hyper-util`,
//! `rustls 0.23` (`aws-lc-rs`), `tokio-rustls`, `rcgen 0.14`, `x509-parser`, and
//! `tokio-tungstenite 0.30`, with `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

mod addon;
mod altsvc;
mod breakpoint;
mod ca;
mod connection;
mod detect;
mod entry;
mod error;
#[cfg(feature = "browser-fingerprint")]
mod fingerprint;
mod flow;
mod forward;
mod h2c;
mod pkcs11;
mod quic;
mod reverse;
mod sse;
pub mod stealth;
mod udp;
mod upstream;
mod websocket;

pub use addon::{Addon, BodyStream};
pub use altsvc::UpstreamH3;
pub use breakpoint::{Breakpoint, BreakpointFuture, Verdict, WsFrame};
pub use ca::{CA_CERT_FILE, CA_KEY_FILE, SelfSignCa};
pub use connection::{ClientConn, ConnContext, ServerConn};
pub use detect::{
    DEFAULT_STREAM_LARGE_BODIES, DIRECT_REQUEST_BODY, canonical_addr, is_tls, is_websocket_plain,
    proto_string, uri_addr, uri_host_port, uri_hostname, url_addr, url_hostname,
};
pub use entry::{
    HostRoutesFn, InterceptRequestInfo, Proxy, ProxyOptions, RouteHint, ShouldInterceptFn,
    TUNNEL_PEEK_TIMEOUT, TunnelDialFn, TunnelDialFuture, TunnelOutcome,
};
pub use error::{CaError, ProxyError, ProxyErrorKind};
#[cfg(feature = "browser-fingerprint")]
pub use fingerprint::enabled as fingerprint_mirroring;
#[cfg(feature = "browser-fingerprint")]
pub use fingerprint::oracle::serve_fingerprint_oracle;
#[cfg(feature = "browser-fingerprint")]
pub use fingerprint::profiles::{
    BrowserProfileInfo, browser_profiles, profile_fingerprint, stealth_profile_fingerprint,
};
#[cfg(feature = "browser-fingerprint")]
pub use fingerprint::public::{
    ClientFingerprint, QuicFingerprint, connect_fingerprinted_tls, connect_fingerprinted_tls_h1,
    connect_fingerprinted_tls_h2, fingerprinted_h2_send, fingerprinted_h3_send, h3_fingerprint,
};
pub use flow::{
    Flow, FlowDone, FlowRequest, FlowResponse, FlowTimings, Headers, MessageEditor, RawRequestInfo,
    ReceivedHead, SseData, SseEvent, UpstreamHead, WebSocketData, WebSocketMessage, WsInject,
};
pub use forward::client_response_headers;
pub use kage_quic::quic::SocketFactory;
pub use pkcs11::{Pkcs11Spec, load_pkcs11_key};
pub use quic::{QUIC_HELLO_TIMEOUT, QuicClientIo, QuicOutcome, QuicResolveFn};
pub use reverse::ReverseTarget;
pub use sse::{MAX_SSE_BUFFER, SseParser, parse_sse_event};
pub use udp::{UdpAssociation, decode_udp, encode_udp, h3_socket, relays_udp};
pub use upstream::{
    BoxUpstreamIo, ClientCertRule, DirectTcpDialFn, PrefixedStream, UpstreamIo, UpstreamProxyFn,
    UpstreamRequestInfo, UpstreamTlsPolicy, build_upstream_tls_config, dial_http_connect_upstream,
    dial_socks4_upstream, dial_socks5_upstream, dial_upstream, dial_upstream_with, load_ca_bundle,
    load_client_cert, p12_to_pem, quic_crypto, server_name_for_upstream,
};

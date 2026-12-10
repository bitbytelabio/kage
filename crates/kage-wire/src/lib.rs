//! Byte-faithful HTTP wire client shared by the Repeater (`kage-proxy` raw replay) and the
//! intruder engines: HTTP/1 message splitting and response reading, an HTTP/2 frame codec with
//! a stateless HPACK encoder, endpoints, and a one-shot dial / TLS / send API ([`send`]).
//!
//! Requests go out exactly as given: no header normalization, reordering or validation.

#![forbid(unsafe_code)]

pub mod bytes;
pub mod endpoint;
pub mod frame;
pub mod hpack;
pub mod http1;
pub mod send;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

pub use endpoint::{Endpoint, Scheme};
pub use send::{
    H1Response, H2Response, connect_tcp, dial, dial_quic, h1_to_h2_fields, resolve_addrs, send_h1,
    send_h2, send_h3, tls_rustls, tls_with_policy,
};

/// Resolves a host and port to the only addresses a connection may use (a scope gate); the
/// error text explains the refusal.
pub type Resolve = Arc<
    dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, String>> + Send>>
        + Send
        + Sync,
>;

/// Why a wire exchange failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WireError {
    #[error("{0}")]
    Endpoint(String),
    #[error("resolve: {0}")]
    Resolve(String),
    #[error("connect: {0}")]
    Dial(String),
    #[error("TLS: {0}")]
    Tls(String),
    #[error("io: {0}")]
    Io(String),
    #[error("timed out")]
    Timeout,
    #[error("protocol: {0}")]
    Protocol(String),
}

impl From<std::io::Error> for WireError {
    fn from(err: std::io::Error) -> Self {
        WireError::Io(err.to_string())
    }
}

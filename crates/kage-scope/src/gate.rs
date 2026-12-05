//! The embedder's target policy port: [`ScopeGate`] decides where a connection may go.

use std::net::IpAddr;

use futures_util::future::BoxFuture;

/// A boxed error from the embedder's policy.
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Where a gated connection or datagram may go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// Connect by name; the system resolver picks the addresses.
    System,
    /// Connect only to these addresses, in order.
    Pinned(Vec<IpAddr>),
}

/// Why a [`ScopeGate`] gave no route.
#[derive(Debug, thiserror::Error)]
pub enum GateError {
    /// The policy refused the target before any connection; `code` is the embedder's control
    /// code, `message` its full text.
    #[error("{message}")]
    Blocked { code: String, message: String },
    /// The policy could not decide (store unavailable, lookup failed, ...).
    #[error(transparent)]
    Other(BoxError),
}

/// The embedder's target policy: where a connection or datagram to `addr` may go, decided
/// before any connection.
pub trait ScopeGate: Send + Sync {
    /// `network`: tcp | tcp4 | tcp6 | udp | udp4 | udp6; `addr`: `host:port` or `[v6]:port`.
    fn route(&self, network: String, addr: String) -> BoxFuture<'static, Result<Route, GateError>>;
}

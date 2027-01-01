//! The `kaged` wire protocol, shared by the daemon and every client:
//!
//! - [`v0`]: the frozen `Bootstrap` service (`Hello`, `Shutdown`); any `kage` can talk to any
//!   `kaged` through it.
//! - [`v1`]: the versioned `Kage` API (sessions, `Call`, `Exec`, `Ref`, `Watch`, `ReadBlob`).
//! - [`paths`]: the per-data-directory registry layout (`_kaged/`), socket paths and the
//!   per-user daemon index.
//! - [`projects`]: the user's projects, shared by the CLI and the desktop app.
//! - [`uds`]: the Unix-socket channel; [`tcp`]: a control port's channel (`--control-tcp`) and its
//!   token.
//! - [`spawn`]: locating, starting and probing `kaged`.
//! - [`RpcError`]: kage error codes, hints and exit codes carried in gRPC metadata.

#![forbid(unsafe_code)]

pub mod paths;
pub mod projects;
pub mod spawn;
pub mod tcp;
pub mod uds;

mod error;

pub use error::{RpcError, exit};

/// The frozen bootstrap service.
#[allow(unreachable_pub, clippy::all, missing_docs)]
pub mod v0 {
    tonic::include_proto!("kage.v0");
}

/// The versioned API.
#[allow(unreachable_pub, clippy::all, missing_docs)]
pub mod v1 {
    tonic::include_proto!("kage.v1");
}

/// Protocol version of [`v1`]; a client and daemon with different values do not talk `v1`.
pub const PROTOCOL: u32 = 1;

/// Largest `ReadBlob` chunk.
pub const MAX_CHUNK: usize = 1 << 20;

/// Largest gRPC message kaged and its clients exchange (a 512 MiB replay body base64-encoded fits).
pub const MAX_MESSAGE: usize = 1 << 30;

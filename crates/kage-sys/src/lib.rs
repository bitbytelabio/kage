//! OS calls kage needs that cannot be made without `unsafe`: each block states why it is sound.
//!
//! - [`pf`] (macOS): the original destination of a connection redirected by a pf `rdr` rule.
//! - [`route`] (macOS): the default IPv4 interface, and binding sockets to it (`IP_BOUND_IF`).

#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(target_os = "macos")]
pub mod pf;
#[cfg(target_os = "macos")]
pub mod route;

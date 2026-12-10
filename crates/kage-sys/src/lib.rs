//! OS calls kage needs that cannot be made without `unsafe`: each block states why it is sound.
//!
//! - [`pf`] (macOS): the original destination of a connection redirected by a pf `rdr` rule.

#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(target_os = "macos")]
pub mod pf;

//! kage's one domain API surface.
//!
//! - [`registry`] (always built, Rhai-free): every domain function with its dotted name,
//!   parameters, return type, docs, example and effect tag (`reads`, `mutates`, `sends`),
//!   plus a JSON-in/JSON-out handler. The `Call` RPC, the CLI verbs, the Rhai bindings and
//!   `kage ref` all derive from it.
//! - `engine` (feature `engine`): the Rhai exec engine over the registry, per-session
//!   persistent state, budgets and the `ref` index.

#![forbid(unsafe_code)]

pub mod registry;

#[cfg(feature = "engine")]
pub mod engine;

pub use registry::{Args, CallError, Effect, FnDesc, Param, Registry};

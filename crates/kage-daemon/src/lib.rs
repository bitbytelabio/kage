//! `kaged`, the kage daemon: one per project data directory, the single writer of its store.
//!
//! It owns the capture proxy (`kage-proxy`), sessions with sliding leases, the persisted event
//! log, the scope view, the function registry (`kage-script`) and the Rhai exec engine, and
//! serves them over gRPC (`kage-rpc`) on a Unix socket found through `<data>/_kaged/`.

#![forbid(unsafe_code)]

pub mod ca;
pub mod cli;

mod config;
mod confine;
mod control;
mod daemon;
mod egress;
mod events;
mod fns;
mod jobs;
mod lifecycle;
mod oast;
mod pacer;
mod pools;
mod scope;
mod service;
mod sessions;
mod state;
mod util;

pub use daemon::{Daemon, DaemonOptions, ListenerOptions, UpstreamH3Opt, run};

/// `kage ref <query>` without a running daemon: the same index `kaged` serves.
pub fn reference(query: &str, limit: usize) -> String {
    local_engine().reference(query, limit)
}

/// `api.md`: every registry function and type (`kage ref --dump`).
pub fn api_dump() -> String {
    local_engine().dump()
}

/// `.d.rhai` definitions for editors (`kage ref --defs`).
pub fn definitions() -> String {
    local_engine().definitions()
}

/// Every registry function's descriptor (CLI argument binding and per-verb help).
pub fn functions() -> &'static [kage_script::FnDesc] {
    static DESCS: std::sync::OnceLock<Vec<kage_script::FnDesc>> = std::sync::OnceLock::new();
    DESCS.get_or_init(|| fns::build().descs().cloned().collect())
}

/// The bundled example scripts `(name, text)`.
pub fn examples() -> &'static [(&'static str, &'static str)] {
    kage_script::engine::RefIndex::examples()
}

fn local_engine() -> kage_script::engine::Engine<daemon::Cx> {
    let rt = tokio::runtime::Handle::try_current().unwrap_or_else(|_| {
        // Callers outside a runtime only read docs; a throwaway runtime serves the handle.
        static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        RT.get_or_init(|| {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("build a current-thread runtime")
        })
        .handle()
        .clone()
    });
    kage_script::engine::Engine::new(std::sync::Arc::new(fns::build()), rt)
}

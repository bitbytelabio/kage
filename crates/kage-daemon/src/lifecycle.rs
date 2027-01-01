//! Registry, liveness lock and the persisted proxy address of one data directory.

use std::fs::{self, File, TryLockError};
use std::net::TcpListener;
use std::path::Path;

use kage_rpc::paths::{DaemonPaths, Record, open_lock, user_index_dir, write_atomic_0600};
use kage_rpc::projects::Projects;
use kage_rpc::{RpcError, exit};

/// The liveness lock, held (flocked) for the daemon's lifetime.
pub(crate) struct LivenessLock {
    _file: File,
}

/// Takes `kaged.lock`, or explains which daemon holds it.
pub(crate) fn acquire(paths: &DaemonPaths) -> Result<LivenessLock, RpcError> {
    let file = open_lock(&paths.lock).map_err(|e| {
        RpcError::new(
            "io",
            format!("open {}: {e}", paths.lock.display()),
            exit::RUNTIME,
        )
    })?;
    match file.try_lock() {
        Ok(()) => Ok(LivenessLock { _file: file }),
        Err(TryLockError::WouldBlock) => {
            let who = Record::read(&paths.record).map_or_else(
                |_| "another kaged".to_owned(),
                |r| {
                    format!(
                        "kaged pid {} ({}, proxy {})",
                        r.pid,
                        if r.managed { "managed" } else { "user-run" },
                        r.proxy_addr
                    )
                },
            );
            Err(RpcError::new(
                "daemon_running",
                format!("{who} already serves {}", paths.data.display()),
                exit::DAEMON,
            )
            .with_hint(
                "use the running daemon (kage daemon status), or stop it with `kage daemon stop`",
            ))
        }
        Err(TryLockError::Error(e)) => Err(RpcError::new(
            "io",
            format!("lock {}: {e}", paths.lock.display()),
            exit::RUNTIME,
        )),
    }
}

/// Default proxy address on first start.
const DEFAULT_LISTEN: &str = "127.0.0.1:8080";

/// Binds the proxy listener: an explicit `listen`, else the configured `proxy.listen`, else the
/// persisted address, else `127.0.0.1:8080`, else a free loopback port. The bound address is
/// persisted. A configured address that is taken falls back to the persisted one (or a free
/// port) and returns a warning saying so.
pub(crate) fn bind_proxy(
    paths: &DaemonPaths,
    listen: Option<&str>,
    configured: Option<&str>,
) -> Result<(TcpListener, Option<String>), RpcError> {
    let persisted = fs::read_to_string(&paths.proxy_addr)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let mut warning = None;
    let listener = match (listen, configured, &persisted) {
        (Some(addr), _, _) => TcpListener::bind(addr).map_err(|e| taken(addr, &e, "--listen"))?,
        (None, Some(cfg), _) => match TcpListener::bind(cfg) {
            Ok(l) => l,
            Err(e) => {
                warning = Some(format!("proxy.listen {cfg} unavailable: {e}"));
                persisted
                    .as_deref()
                    .filter(|p| *p != cfg)
                    .and_then(|p| TcpListener::bind(p).ok())
                    .map_or_else(|| TcpListener::bind("127.0.0.1:0"), Ok)
                    .map_err(|e| RpcError::new("bind", format!("bind proxy: {e}"), exit::RUNTIME))?
            }
        },
        (None, None, Some(addr)) => TcpListener::bind(addr.as_str())
            .map_err(|e| taken(addr, &e, "the persisted proxy address"))?,
        (None, None, None) => TcpListener::bind(DEFAULT_LISTEN)
            .or_else(|_| TcpListener::bind("127.0.0.1:0"))
            .map_err(|e| RpcError::new("bind", format!("bind proxy: {e}"), exit::RUNTIME))?,
    };
    let local = listener
        .local_addr()
        .map_err(|e| RpcError::new("bind", format!("proxy address: {e}"), exit::RUNTIME))?;
    write_atomic_0600(&paths.proxy_addr, local.to_string().as_bytes())
        .map_err(|e| RpcError::new("io", format!("persist proxy address: {e}"), exit::RUNTIME))?;
    Ok((
        listener,
        warning.map(|w| format!("{w}; listening on {local}")),
    ))
}

fn taken(addr: &str, e: &std::io::Error, what: &str) -> RpcError {
    RpcError::new(
        "proxy_port_taken",
        format!("cannot bind {what} {addr}: {e}"),
        exit::DAEMON,
    )
    .with_hint("free the port, or start once with `kaged --listen 127.0.0.1:<port>` to move it (re-run `eval \"$(kage env)\"` afterwards)")
}

/// Writes `kaged.json` and the per-user index entry, and puts the project on the user's list.
pub(crate) fn publish(paths: &DaemonPaths, rec: &Record) -> std::io::Result<()> {
    rec.write(&paths.record)?;
    // The list only helps people find the project again: failing to write it stops nothing.
    if let Some(Err(err)) =
        Projects::of_user().map(|list| list.remember(&paths.data, rec.started_at))
    {
        tracing::warn!(%err, "[kaged] the project list was not updated");
    }
    if let Some(dir) = user_index_dir()
        && kage_rpc::paths::create_dir_0700(&dir).is_ok()
    {
        let _ = rec.write(&dir.join(format!("{}.json", kage_rpc::paths::data_key(&paths.data))));
    }
    Ok(())
}

/// Removes the registry record, the index entry and the socket.
pub(crate) fn unpublish(paths: &DaemonPaths) {
    let _ = fs::remove_file(&paths.record);
    let _ = fs::remove_file(&paths.socket);
    if let Some(dir) = user_index_dir() {
        let _ =
            fs::remove_file(dir.join(format!("{}.json", kage_rpc::paths::data_key(&paths.data))));
    }
}

/// Canonicalises (creating it 0700 first) the data directory.
pub(crate) fn canonical_data(data: &Path) -> Result<std::path::PathBuf, RpcError> {
    kage_rpc::paths::create_dir_0700(data)
        .and_then(|()| fs::canonicalize(data))
        .map_err(|e| {
            RpcError::new(
                "io",
                format!("data dir {}: {e}", data.display()),
                exit::RUNTIME,
            )
        })
}

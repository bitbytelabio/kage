//! Locating, spawning and probing kaged (shared by the kage CLI and Kage Desktop).

use std::fs::{self, TryLockError};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::paths::{DaemonPaths, open_lock};
use crate::{RpcError, exit};

/// How long a spawner waits for the daemon it started.
const SPAWN_WAIT: Duration = Duration::from_secs(10);

/// The `kaged` executable: `$KAGED`, next to the running executable, else `kaged` on `PATH`.
pub fn kaged_exe() -> PathBuf {
    if let Some(p) = std::env::var_os("KAGED").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    if let Ok(me) = std::env::current_exe()
        && let Some(dir) = me.parent()
    {
        let sib = dir.join("kaged");
        if sib.is_file() {
            return sib;
        }
    }
    PathBuf::from("kaged")
}

/// The `kaged` executable [`kaged_exe`] names, if it exists (a bare name is looked up on
/// `PATH`).
pub fn find_kaged() -> Option<PathBuf> {
    let exe = kaged_exe();
    if exe.components().count() > 1 {
        return exe.is_file().then_some(exe);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(&exe))
        .find(|p| p.is_file())
}

/// Whether some process holds `kaged.lock`.
pub fn lock_held(paths: &DaemonPaths) -> bool {
    let Ok(f) = open_lock(&paths.lock) else {
        return false;
    };
    match f.try_lock() {
        Ok(()) => false,
        Err(TryLockError::WouldBlock) => true,
        Err(TryLockError::Error(_)) => false,
    }
}

/// Starts `kaged` for `paths.data` unless one already runs, and waits until it holds its lock
/// and wrote its record. `managed` daemons idle-exit once no client needs them.
pub async fn spawn_daemon(paths: &DaemonPaths, managed: bool) -> Result<(), RpcError> {
    let spawn_lock = open_lock(&paths.spawn_lock)
        .map_err(|e| RpcError::new("io", format!("spawn lock: {e}"), exit::RUNTIME))?;
    // Serialise spawns: whoever waits here finds the daemon the first spawner started.
    let lock = tokio::task::spawn_blocking(move || spawn_lock.lock().map(|()| spawn_lock))
        .await
        .map_err(|e| RpcError::new("io", e.to_string(), exit::RUNTIME))?
        .map_err(|e| RpcError::new("io", format!("spawn lock: {e}"), exit::RUNTIME))?;
    if lock_held(paths) {
        return Ok(());
    }
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.log)
        .map_err(|e| {
            RpcError::new(
                "io",
                format!("open {}: {e}", paths.log.display()),
                exit::RUNTIME,
            )
        })?;
    let log2 = log
        .try_clone()
        .map_err(|e| RpcError::new("io", e.to_string(), exit::RUNTIME))?;
    let exe = kaged_exe();
    let mut cmd = Command::new(&exe);
    cmd.arg("--data").arg(&paths.data);
    if managed {
        cmd.arg("--managed");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log2));
    if let Some(v) = std::env::var_os("KAGE_IDLE_EXIT") {
        cmd.arg("--idle-exit").arg(v);
    }
    if let Some(v) = std::env::var_os("KAGE_LEASE_TTL") {
        cmd.arg("--lease-ttl").arg(v);
    }
    {
        use std::os::unix::process::CommandExt as _;
        // Its own process group: a Ctrl-C or a killed shell job does not take it down.
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|e| {
        RpcError::new(
            "daemon_unavailable",
            format!("spawn {}: {e}", exe.display()),
            exit::DAEMON,
        )
        .with_hint("install kaged next to kage, put it on PATH, or set KAGED")
    })?;
    let deadline = Instant::now() + SPAWN_WAIT;
    loop {
        if lock_held(paths) && paths.record.is_file() {
            break;
        }
        if let Ok(Some(status)) = child.try_wait() {
            let tail = fs::read_to_string(&paths.log).unwrap_or_default();
            let last: Vec<&str> = tail.lines().rev().take(3).collect();
            // Whatever kaged exited with, the client's answer is a daemon failure (exit 4).
            return Err(RpcError::new(
                "daemon_start",
                format!(
                    "kaged exited with {status}: {}",
                    last.into_iter().rev().collect::<Vec<_>>().join(" | ")
                ),
                exit::DAEMON,
            )
            .with_hint(format!("see {}", paths.log.display())));
        }
        if Instant::now() >= deadline {
            return Err(RpcError::new(
                "daemon_unavailable",
                "kaged did not start within 10 s",
                exit::DAEMON,
            )
            .with_hint(format!("see {}", paths.log.display())));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    drop(lock);
    // Reap it in the background if it ever exits while we run.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

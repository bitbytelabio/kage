//! Finding, spawning and talking to `kaged`.

use std::fs::{self, TryLockError};
use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use kage_rpc::paths::{DaemonPaths, Record, open_lock};
use kage_rpc::v0::bootstrap_client::BootstrapClient;
use kage_rpc::v0::{HelloReq, HelloResp, ShutdownReq};
use kage_rpc::v1::kage_client::KageClient;
use kage_rpc::v1::{CallReq, OpenSessionReq};
use kage_rpc::{PROTOCOL, RpcError, exit};
use serde_json::Value;
use tonic::transport::Channel;

/// How long `kage` waits for a spawned daemon.
const SPAWN_WAIT: Duration = Duration::from_secs(10);

/// The project data directory: `--data`, `KAGE_DATA`, the nearest `kage-data/` above the
/// working directory that holds `_kaged/` or `_index/` (stopping at `$HOME`), else a new
/// `./kage-data`. Always canonical.
pub(crate) fn resolve_data(flag: Option<&Path>) -> Result<PathBuf, RpcError> {
    let io = |p: &Path, e: std::io::Error| {
        RpcError::new(
            "io",
            format!("data dir {}: {e}", p.display()),
            exit::RUNTIME,
        )
    };
    if let Some(p) = flag.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("KAGE_DATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }) {
        kage_rpc::paths::create_dir_0700(&p).map_err(|e| io(&p, e))?;
        return fs::canonicalize(&p).map_err(|e| io(&p, e));
    }
    let cwd = std::env::current_dir().map_err(|e| io(Path::new("."), e))?;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut dir = Some(cwd.as_path());
    while let Some(d) = dir {
        let cand = d.join("kage-data");
        if cand.join("_kaged").is_dir() || cand.join("_index").is_dir() {
            return fs::canonicalize(&cand).map_err(|e| io(&cand, e));
        }
        if home.as_deref() == Some(d) {
            break;
        }
        dir = d.parent();
    }
    let p = cwd.join("kage-data");
    kage_rpc::paths::create_dir_0700(&p).map_err(|e| io(&p, e))?;
    let p = fs::canonicalize(&p).map_err(|e| io(&p, e))?;
    eprintln!("kage: created new project data dir {}", p.display());
    Ok(p)
}

/// The session key: `--session`, `KAGE_SESSION`, `omp:$PI_SESSION_ID`, else `tty:<ppid>`.
pub(crate) fn session_key(flag: Option<&str>) -> String {
    if let Some(s) = flag.filter(|s| !s.is_empty()) {
        return s.to_owned();
    }
    if let Some(s) = std::env::var("KAGE_SESSION").ok().filter(|s| !s.is_empty()) {
        return s;
    }
    if let Some(s) = std::env::var("PI_SESSION_ID")
        .ok()
        .filter(|s| !s.is_empty())
    {
        return format!("omp:{s}");
    }
    format!("tty:{}", std::os::unix::process::parent_id())
}

/// The `kaged` executable: `$KAGED`, next to this `kage`, else `kaged` on `PATH`.
fn kaged_exe() -> PathBuf {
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

/// Whether some process holds `kaged.lock`.
pub(crate) fn lock_held(paths: &DaemonPaths) -> bool {
    let Ok(f) = open_lock(&paths.lock) else {
        return false;
    };
    match f.try_lock() {
        Ok(()) => false,
        Err(TryLockError::WouldBlock) => true,
        Err(TryLockError::Error(_)) => false,
    }
}

/// A connection to the project's daemon.
pub(crate) struct Conn {
    pub boot: BootstrapClient<Channel>,
    pub api: KageClient<Channel>,
    pub hello: HelloResp,
    pub paths: DaemonPaths,
    /// The session key this invocation acts as.
    pub session: String,
}

fn daemon_err(msg: impl Into<String>) -> RpcError {
    RpcError::new("daemon_unavailable", msg, exit::DAEMON)
}

async fn dial(
    paths: &DaemonPaths,
) -> Result<(BootstrapClient<Channel>, KageClient<Channel>, HelloResp), RpcError> {
    let rec = Record::read(&paths.record)
        .map_err(|e| daemon_err(format!("read {}: {e}", paths.record.display())))?;
    let ch = kage_rpc::uds::connect(&rec.socket)
        .await
        .map_err(|e| daemon_err(format!("connect {}: {e}", rec.socket.display())))?;
    let mut boot = BootstrapClient::new(ch.clone());
    let hello = boot
        .hello(HelloReq {
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol: PROTOCOL,
        })
        .await
        .map_err(|s| daemon_err(format!("hello: {}", s.message())))?
        .into_inner();
    let api = KageClient::new(ch)
        .max_decoding_message_size(64 << 20)
        .max_encoding_message_size(64 << 20);
    Ok((boot, api, hello))
}

/// Whether `line` (an active-work entry) is the lease of `key`.
pub(crate) fn own_lease(line: &str, key: &str) -> bool {
    let Some(rest) = line.strip_prefix("lease ") else {
        return false;
    };
    let (handle, lease_key) = rest.split_once(" key=").unwrap_or((rest, ""));
    handle == key || lease_key == key
}

/// `--project` / `kage://@proj/…`: this invocation reads another project, so every connection
/// acts through a read-only session there.
static READ_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn set_read_only() {
    READ_ONLY.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn read_only() -> bool {
    READ_ONLY.load(std::sync::atomic::Ordering::Relaxed)
}

/// Connects to the daemon of `data`, spawning a managed one when none runs. `spawn = false`
/// only attaches.
pub(crate) async fn connect(data: &Path, session: String, spawn: bool) -> Result<Conn, RpcError> {
    let mut c = connect_rw(data, session, spawn).await?;
    if READ_ONLY.load(std::sync::atomic::Ordering::Relaxed) {
        let s = c
            .open_session(kage_rpc::v1::OpenSessionReq {
                key: format!("{}#ro", c.session),
                ro: true,
                reuse: true,
                ..kage_rpc::v1::OpenSessionReq::default()
            })
            .await?;
        c.session = s.handle;
    }
    Ok(c)
}

async fn connect_rw(data: &Path, session: String, spawn: bool) -> Result<Conn, RpcError> {
    let paths = DaemonPaths::new(data);
    paths.ensure_dirs().map_err(|e| {
        RpcError::new(
            "io",
            format!("create {}: {e}", paths.dir.display()),
            exit::RUNTIME,
        )
    })?;
    for _ in 0..3 {
        if lock_held(&paths) {
            let deadline = Instant::now() + SPAWN_WAIT;
            // A daemon that just started may not have published its record yet.
            let dialed = loop {
                match dial(&paths).await {
                    Ok(x) => break Some(x),
                    // The daemon is exiting (idle or stopped) and let go of its lock: start anew.
                    Err(_) if !lock_held(&paths) => break None,
                    Err(e) if Instant::now() >= deadline => {
                        return Err(e.with_hint("see _kaged/kaged.log; `kage daemon status`"));
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            };
            let Some((boot, api, hello)) = dialed else {
                continue;
            };
            if hello.protocol == PROTOCOL {
                return Ok(Conn {
                    boot,
                    api,
                    hello,
                    paths,
                    session,
                });
            }
            skew(boot, &hello, &session, &paths).await?;
            continue;
        }
        if !spawn {
            return Err(daemon_err(format!("no kaged serves {}", data.display()))
                .with_hint("any other kage verb starts one"));
        }
        spawn_daemon(&paths).await?;
    }
    Err(daemon_err("could not reach kaged"))
}

/// Protocol mismatch: restart an idle managed daemon, else refuse (exit 4).
async fn skew(
    mut boot: BootstrapClient<Channel>,
    hello: &HelloResp,
    session: &str,
    paths: &DaemonPaths,
) -> Result<(), RpcError> {
    let base = format!(
        "kaged pid {} speaks protocol {} (this kage: {PROTOCOL}, version {})",
        hello.pid,
        hello.protocol,
        env!("CARGO_PKG_VERSION")
    );
    if hello.mode != "managed" {
        return Err(RpcError::new("protocol", base, exit::DAEMON)
            .with_hint("restart kaged (it is user-run; kage never stops it)"));
    }
    let others: Vec<&String> = hello
        .active_work
        .iter()
        .filter(|w| !own_lease(w, session))
        .collect();
    if !others.is_empty() {
        let list: Vec<&str> = others.iter().map(|s| s.as_str()).collect();
        return Err(RpcError::new(
            "protocol",
            format!("{base}; it has active work: {}", list.join("; ")),
            exit::DAEMON,
        )
        .with_hint("finish or close these, or run kage daemon stop --force"));
    }
    boot.shutdown(ShutdownReq {
        force: true,
        reason: "protocol skew".to_owned(),
    })
    .await
    .map_err(|s| daemon_err(format!("shutdown for restart: {}", s.message())))?;
    let deadline = Instant::now() + SPAWN_WAIT;
    while lock_held(paths) {
        if Instant::now() >= deadline {
            return Err(daemon_err("old kaged did not exit"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

async fn spawn_daemon(paths: &DaemonPaths) -> Result<(), RpcError> {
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
    cmd.arg("--data")
        .arg(&paths.data)
        .arg("--managed")
        .stdin(Stdio::null())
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
        daemon_err(format!("spawn {}: {e}", exe.display()))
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
            return Err(daemon_err("kaged did not start within 10 s")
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

/// The idempotency key every call of this invocation carries (`--idempotency-key`).
static IDEMPOTENCY_KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub(crate) fn set_idempotency_key(k: String) {
    let _ = IDEMPOTENCY_KEY.set(k);
}

impl Conn {
    /// Calls a registry function with JSON arguments.
    pub(crate) async fn call(&mut self, func: &str, args: Value) -> Result<Value, RpcError> {
        let key = IDEMPOTENCY_KEY.get().cloned().unwrap_or_default();
        self.call_idempotent(func, args, key).await
    }

    /// [`Conn::call`] with an explicit idempotency key (empty: none).
    pub(crate) async fn call_idempotent(
        &mut self,
        func: &str,
        args: Value,
        idempotency_key: String,
    ) -> Result<Value, RpcError> {
        let resp = self
            .api
            .call(CallReq {
                session: self.session.clone(),
                r#fn: func.to_owned(),
                args_json: args.to_string(),
                idempotency_key,
            })
            .await
            .map_err(|s| RpcError::from_status(&s))?
            .into_inner();
        serde_json::from_str(&resp.result_json)
            .map_err(|e| RpcError::new("protocol", format!("bad result JSON: {e}"), exit::RUNTIME))
    }

    /// Opens (or reuses) the session of this invocation.
    pub(crate) async fn open_session(
        &mut self,
        req: OpenSessionReq,
    ) -> Result<kage_rpc::v1::Session, RpcError> {
        Ok(self
            .api
            .open_session(req)
            .await
            .map_err(|s| RpcError::from_status(&s))?
            .into_inner())
    }
}

/// Whether stdout is a terminal (tables) or not (NDJSON for agents).
pub(crate) fn stdout_tty() -> bool {
    std::io::stdout().is_terminal()
}

/// A unique-enough suffix for files in the project's private daemon dir.
pub(crate) fn rand_suffix() -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{n:x}")
}

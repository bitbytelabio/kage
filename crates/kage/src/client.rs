//! Finding, spawning and talking to `kaged`.

use std::fs;
use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kage_rpc::paths::{DaemonPaths, Record};
use kage_rpc::spawn::{lock_held, spawn_daemon};
use kage_rpc::v0::bootstrap_client::BootstrapClient;
use kage_rpc::v0::{HelloReq, HelloResp, ShutdownReq};
use kage_rpc::v1::kage_client::KageClient;
use kage_rpc::v1::{CallReq, OpenSessionReq};
use kage_rpc::{PROTOCOL, RpcError, exit};
use serde_json::Value;
use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Channel;

/// How long `kage` waits for a spawned daemon.
const SPAWN_WAIT: Duration = Duration::from_secs(10);

fn explicit_data(flag: Option<&Path>) -> Option<PathBuf> {
    flag.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("KAGE_DATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    })
}

fn walk_data(cwd: &Path) -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut dir = Some(cwd);
    while let Some(d) = dir {
        let cand = d.join("kage-data");
        if cand.join("_kaged").is_dir() || cand.join("_index").is_dir() {
            return Some(cand);
        }
        if home.as_deref() == Some(d) {
            break;
        }
        dir = d.parent();
    }
    None
}

/// Finds an existing project data directory without creating any directory: `--data`, `KAGE_DATA`,
/// or the nearest `kage-data/` above cwd holding `_kaged/` or `_index/` (stopping at `$HOME`).
/// Returns `Ok(None)` when none exists yet.
pub(crate) fn find_data(flag: Option<&Path>) -> Result<Option<PathBuf>, RpcError> {
    let io = |p: &Path, e: std::io::Error| {
        RpcError::new(
            "io",
            format!("data dir {}: {e}", p.display()),
            exit::RUNTIME,
        )
    };
    if let Some(p) = explicit_data(flag) {
        if !p.exists() {
            return Ok(None);
        }
        return fs::canonicalize(&p).map(Some).map_err(|e| io(&p, e));
    }
    let cwd = std::env::current_dir().map_err(|e| io(Path::new("."), e))?;
    match walk_data(&cwd) {
        Some(cand) => fs::canonicalize(&cand).map(Some).map_err(|e| io(&cand, e)),
        None => Ok(None),
    }
}

/// Error returned when a non-spawning probe (`daemon status`/`stop`) finds no data directory.
pub(crate) fn no_daemon_err(flag: Option<&Path>) -> RpcError {
    let label = explicit_data(flag)
        .or_else(|| std::env::current_dir().ok().map(|d| d.join("kage-data")))
        .unwrap_or_else(|| PathBuf::from("./kage-data"));
    daemon_err(format!("no kaged serves {}", label.display()))
        .with_hint("any other kage verb starts one")
}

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
    if let Some(p) = explicit_data(flag) {
        kage_rpc::paths::create_dir_0700(&p).map_err(|e| io(&p, e))?;
        return fs::canonicalize(&p).map_err(|e| io(&p, e));
    }
    let cwd = std::env::current_dir().map_err(|e| io(Path::new("."), e))?;
    if let Some(cand) = walk_data(&cwd) {
        return fs::canonicalize(&cand).map_err(|e| io(&cand, e));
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

/// Adds `authorization: Bearer <token>` to every call of a remote connection.
#[derive(Clone, Default)]
pub(crate) struct Auth(Option<MetadataValue<Ascii>>);

impl tonic::service::Interceptor for Auth {
    fn call(&mut self, mut req: tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> {
        if let Some(v) = &self.0 {
            req.metadata_mut().insert("authorization", v.clone());
        }
        Ok(req)
    }
}

/// The channel of a connection: the daemon socket, or a control port with its token.
pub(crate) type Chan = InterceptedService<Channel, Auth>;

/// A connection to the project's daemon.
pub(crate) struct Conn {
    pub boot: BootstrapClient<Chan>,
    pub api: KageClient<Chan>,
    pub hello: HelloResp,
    /// The local daemon's files; `None` over `--remote`.
    pub paths: Option<DaemonPaths>,
    /// The session key this invocation acts as.
    pub session: String,
}

fn daemon_err(msg: impl Into<String>) -> RpcError {
    RpcError::new("daemon_unavailable", msg, exit::DAEMON)
}

/// `kage --remote HOST:PORT`: every connection goes to that control port with `token`.
pub(crate) struct Remote {
    pub addr: String,
    token: String,
}

static REMOTE: std::sync::OnceLock<Remote> = std::sync::OnceLock::new();

pub(crate) fn set_remote(addr: String, token: String) {
    let _ = REMOTE.set(Remote { addr, token });
}

pub(crate) fn remote() -> Option<&'static Remote> {
    REMOTE.get()
}

const REMOTE_HINT: &str = "start kaged with --control-tcp 127.0.0.1:PORT; from another host tunnel it: ssh -L PORT:127.0.0.1:PORT host";

/// The clients of `ch`, and the daemon's hello.
async fn hello(
    ch: Channel,
    auth: Auth,
) -> Result<(BootstrapClient<Chan>, KageClient<Chan>, HelloResp), tonic::Status> {
    let mut boot = BootstrapClient::with_interceptor(ch.clone(), auth.clone());
    let hello = boot
        .hello(HelloReq {
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol: PROTOCOL,
        })
        .await?
        .into_inner();
    let api = KageClient::with_interceptor(ch, auth)
        .max_decoding_message_size(kage_rpc::MAX_MESSAGE)
        .max_encoding_message_size(kage_rpc::MAX_MESSAGE);
    Ok((boot, api, hello))
}

async fn dial(
    paths: &DaemonPaths,
) -> Result<(BootstrapClient<Chan>, KageClient<Chan>, HelloResp), RpcError> {
    let rec = Record::read(&paths.record)
        .map_err(|e| daemon_err(format!("read {}: {e}", paths.record.display())))?;
    let ch = kage_rpc::uds::connect(&rec.socket)
        .await
        .map_err(|e| daemon_err(format!("connect {}: {e}", rec.socket.display())))?;
    hello(ch, Auth::default())
        .await
        .map_err(|s| daemon_err(format!("hello: {}", s.message())))
}

/// Connects to the control port of `--remote` (no spawning, no protocol restart).
async fn connect_remote(r: &Remote, session: String) -> Result<Conn, RpcError> {
    let token = MetadataValue::try_from(format!("Bearer {}", r.token)).map_err(|_| {
        RpcError::new(
            "usage",
            "the control token has characters a header cannot carry",
            exit::USAGE,
        )
    })?;
    let ch = kage_rpc::tcp::connect(&r.addr).await.map_err(|e| {
        daemon_err(format!("cannot reach kaged at {}: {e}", r.addr)).with_hint(REMOTE_HINT)
    })?;
    let (boot, api, hello) = hello(ch, Auth(Some(token)))
        .await
        .map_err(|s| RpcError::from_status(&s))?;
    if hello.protocol != PROTOCOL {
        return Err(RpcError::new(
            "protocol",
            format!(
                "kaged at {} speaks protocol {} (this kage: {PROTOCOL}, version {})",
                r.addr,
                hello.protocol,
                env!("CARGO_PKG_VERSION")
            ),
            exit::DAEMON,
        )
        .with_hint("use a kage of the daemon's version"));
    }
    Ok(Conn {
        boot,
        api,
        hello,
        paths: None,
        session,
    })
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
    let mut c = match remote() {
        Some(r) => connect_remote(r, session).await?,
        None => connect_rw(data, session, spawn).await?,
    };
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
                    paths: Some(paths),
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
        paths.ensure_dirs().map_err(|e| {
            RpcError::new(
                "io",
                format!("create {}: {e}", paths.dir.display()),
                exit::RUNTIME,
            )
        })?;
        spawn_daemon(&paths, true).await?;
    }
    Err(daemon_err("could not reach kaged"))
}

/// Protocol mismatch: restart an idle managed daemon, else refuse (exit 4).
async fn skew(
    mut boot: BootstrapClient<Chan>,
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

/// The idempotency key every call of this invocation carries (`--idempotency-key`).
static IDEMPOTENCY_KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub(crate) fn set_idempotency_key(k: String) {
    let _ = IDEMPOTENCY_KEY.set(k);
}

/// The invocation's `--idempotency-key` / `KAGE_IDEMPOTENCY_KEY`, if set.
pub(crate) fn idempotency_key() -> Option<&'static str> {
    IDEMPOTENCY_KEY
        .get()
        .map(String::as_str)
        .filter(|k| !k.is_empty())
}

impl Conn {
    /// The local daemon's files, or the usage error of `what` over `--remote`.
    pub(crate) fn local_paths(&self, what: &str) -> Result<&DaemonPaths, RpcError> {
        self.paths.as_ref().ok_or_else(|| {
            RpcError::new(
                "usage",
                format!("{what} works with a local daemon only; drop --remote"),
                exit::USAGE,
            )
        })
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_data_does_not_create_missing_dir() {
        let missing =
            std::env::temp_dir().join(format!("kage-find-data-missing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&missing);
        assert_eq!(find_data(Some(&missing)).unwrap(), None);
        assert!(!missing.exists(), "find_data must not create directories");
    }

    #[tokio::test]
    async fn connect_no_spawn_does_not_create_kaged_dir() {
        let dir = std::env::temp_dir().join(format!("kage-no-spawn-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let err = connect_rw(&dir, "test:1".to_owned(), false)
            .await
            .err()
            .expect("no daemon running");
        assert_eq!(err.exit, exit::DAEMON);
        assert!(
            !dir.join("_kaged").exists(),
            "connect(spawn=false) must not create _kaged/"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

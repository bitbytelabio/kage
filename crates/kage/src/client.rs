//! Finding, spawning and talking to `kaged`.

use std::fs;
use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kage_rpc::paths::{DaemonPaths, Record};
use kage_rpc::projects::{self, DATA_DIR, Projects};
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

/// Where a resolved project data directory came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DataSource {
    Flag,
    Env,
    FoundAbove,
    New,
}

impl DataSource {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            DataSource::Flag => "flag",
            DataSource::Env => "environment",
            DataSource::FoundAbove => "found above",
            DataSource::New => "new",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedData {
    pub(crate) data: PathBuf,
    pub(crate) source: DataSource,
}

fn explicit_data(flag: Option<&Path>) -> Option<(PathBuf, DataSource)> {
    if let Some(p) = flag {
        return Some((p.to_path_buf(), DataSource::Flag));
    }
    std::env::var_os("KAGE_DATA")
        .filter(|v| !v.is_empty())
        .map(|v| (PathBuf::from(v), DataSource::Env))
}

/// Resolves an `@NAME` or `@gui` reference against `projects`.
pub(crate) fn resolve_project_ref(
    name: &str,
    projects: Option<&Projects>,
) -> Result<PathBuf, RpcError> {
    if name.is_empty() {
        return Err(
            RpcError::new("usage", "empty project name after @", exit::USAGE)
                .with_hint("give @NAME, @gui, or ./@name for a directory starting with @"),
        );
    }
    let projects = projects.ok_or_else(|| {
        RpcError::new(
            "runtime",
            "cannot find the project list: HOME is not set",
            exit::RUNTIME,
        )
    })?;
    projects.find(name)
}

/// Picks `dir/kage-data` when `dir` holds a `kage-data/` directory (even if not yet populated),
/// otherwise `dir` itself (supporting flat desktop projects). An unrelated `_index/` does not
/// override an empty `kage-data/`.
fn pick_data_dir(dir: &Path) -> PathBuf {
    let nested = dir.join(DATA_DIR);
    if projects::is_data_dir(&nested) {
        return nested;
    }
    if dir.join("_kaged").is_dir() {
        return dir.to_path_buf();
    }
    if nested.is_dir() {
        nested
    } else {
        dir.to_path_buf()
    }
}

fn walk_data_from(cwd: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let home_canon = home.and_then(|h| fs::canonicalize(h).ok());
    let mut dir = Some(cwd);
    while let Some(d) = dir {
        let nested = d.join(DATA_DIR);
        if projects::is_data_dir(&nested) {
            return Some(nested);
        }
        if d.join("_kaged").is_dir() {
            return Some(d.to_path_buf());
        }
        if home == Some(d) || home_canon.as_deref() == Some(d) {
            break;
        }
        dir = d.parent();
    }
    None
}

fn walk_data(cwd: &Path) -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    walk_data_from(cwd, home.as_deref())
}

fn resolve_explicit_path(
    spec: &Path,
    source: DataSource,
    projects: Option<&Projects>,
) -> Result<ResolvedData, RpcError> {
    if let Some(name) = spec.to_str().and_then(|s| s.strip_prefix('@')) {
        return resolve_project_ref(name, projects).map(|data| ResolvedData { data, source });
    }
    Ok(ResolvedData {
        data: pick_data_dir(spec),
        source,
    })
}

fn inspect_with(
    explicit: Option<(PathBuf, DataSource)>,
    cwd: &Path,
    home: Option<&Path>,
    projects: Option<&Projects>,
) -> Result<ResolvedData, RpcError> {
    if let Some((spec, source)) = explicit {
        let mut r = resolve_explicit_path(&spec, source, projects)?;
        if r.data.exists() {
            r.data = fs::canonicalize(&r.data).map_err(|e| data_io(&r.data, e))?;
        } else if r.data.is_relative() {
            r.data = cwd.join(&r.data);
        }
        return Ok(r);
    }
    if let Some(cand) = walk_data_from(cwd, home) {
        return Ok(ResolvedData {
            data: fs::canonicalize(&cand).map_err(|e| data_io(&cand, e))?,
            source: DataSource::FoundAbove,
        });
    }
    Ok(ResolvedData {
        data: cwd.join(DATA_DIR),
        source: DataSource::New,
    })
}

fn data_io(p: &Path, e: std::io::Error) -> RpcError {
    RpcError::new(
        "io",
        format!("data dir {}: {e}", p.display()),
        exit::RUNTIME,
    )
}

/// Resolves the project data directory and its source without creating any directory.
pub(crate) fn inspect_data(flag: Option<&Path>) -> Result<ResolvedData, RpcError> {
    let explicit = explicit_data(flag);
    let need_projects = explicit
        .as_ref()
        .is_some_and(|(p, _)| p.to_str().is_some_and(|s| s.starts_with('@')));
    let projects = need_projects.then(Projects::of_user).flatten();
    let cwd = std::env::current_dir().map_err(|e| data_io(Path::new("."), e))?;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    inspect_with(explicit, &cwd, home.as_deref(), projects.as_ref())
}

/// Finds an existing project data directory without creating any directory: `--data`, `KAGE_DATA`
/// (accepting `@NAME` and `@gui`), or the nearest `kage-data/` or flat data dir above cwd
/// (stopping at `$HOME`). Returns `Ok(None)` when none exists yet.
pub(crate) fn find_data(flag: Option<&Path>) -> Result<Option<PathBuf>, RpcError> {
    if let Some((spec, source)) = explicit_data(flag) {
        let is_ref = spec.to_str().is_some_and(|s| s.starts_with('@'));
        let projects = is_ref.then(Projects::of_user).flatten();
        let r = resolve_explicit_path(&spec, source, projects.as_ref())?;
        if is_ref {
            return Ok(Some(r.data));
        }
        if !r.data.exists() {
            return Ok(None);
        }
        return fs::canonicalize(&r.data)
            .map(Some)
            .map_err(|e| data_io(&r.data, e));
    }
    let cwd = std::env::current_dir().map_err(|e| data_io(Path::new("."), e))?;
    match walk_data(&cwd) {
        Some(cand) => fs::canonicalize(&cand)
            .map(Some)
            .map_err(|e| data_io(&cand, e)),
        None => Ok(None),
    }
}

/// Error returned when a non-spawning probe (`daemon status`/`stop`) finds no data directory.
pub(crate) fn no_daemon_err(flag: Option<&Path>) -> RpcError {
    let label = explicit_data(flag)
        .map(|(p, _)| p)
        .or_else(|| std::env::current_dir().ok().map(|d| d.join(DATA_DIR)))
        .unwrap_or_else(|| PathBuf::from(format!("./{DATA_DIR}")));
    daemon_err(format!("no kaged serves {}", label.display()))
        .with_hint("any other kage verb starts one")
}

/// The project data directory: `--data`, `KAGE_DATA` (accepting `@NAME` and `@gui`; a project
/// directory containing `kage-data/` uses that), the nearest `kage-data/` or flat data dir above
/// the working directory (stopping at `$HOME`), else a new `./kage-data`. Always canonical.
pub(crate) fn resolve_data(flag: Option<&Path>) -> Result<PathBuf, RpcError> {
    if let Some((spec, source)) = explicit_data(flag) {
        let is_ref = spec.to_str().is_some_and(|s| s.starts_with('@'));
        let projects = is_ref.then(Projects::of_user).flatten();
        let r = resolve_explicit_path(&spec, source, projects.as_ref())?;
        if is_ref {
            return Ok(r.data);
        }
        if !projects::is_data_dir(&r.data) {
            kage_rpc::paths::create_dir_0700(&r.data).map_err(|e| data_io(&r.data, e))?;
        }
        return fs::canonicalize(&r.data).map_err(|e| data_io(&r.data, e));
    }
    let cwd = std::env::current_dir().map_err(|e| data_io(Path::new("."), e))?;
    if let Some(cand) = walk_data(&cwd) {
        return fs::canonicalize(&cand).map_err(|e| data_io(&cand, e));
    }
    let p = cwd.join(DATA_DIR);
    kage_rpc::paths::create_dir_0700(&p).map_err(|e| data_io(&p, e))?;
    let p = fs::canonicalize(&p).map_err(|e| data_io(&p, e))?;
    eprintln!("kage: created new project data dir {}", p.display());
    if let Some(msg) = gui_project_notice(&p, Projects::of_user().as_ref()) {
        eprintln!("{msg}");
    }
    Ok(p)
}

/// Notice printed when creating a new `./kage-data` while the desktop app shows another project.
fn gui_project_notice(created: &Path, projects: Option<&Projects>) -> Option<String> {
    let front = projects?.front()?;
    (front != created).then(|| {
        format!(
            "kage: the desktop app shows {} ({}); use --data @gui to talk to it",
            projects::name(&front),
            front.display()
        )
    })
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

    #[test]
    fn resolution_order_at_refs_flat_layout_and_nested_data_dir() {
        let root = std::env::temp_dir().join(format!("kage-client-res-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();

        let state = root.join("state");
        let list = Projects::at(state);

        // Nested project (shop/kage-data) and flat legacy project (legacy/_kaged).
        let shop = root.join("home/shop");
        let shop_data = shop.join(DATA_DIR);
        fs::create_dir_all(shop_data.join("_kaged")).unwrap();
        fs::create_dir_all(shop.join("sub")).unwrap();

        let legacy = root.join("home/legacy");
        fs::create_dir_all(legacy.join("_kaged")).unwrap();
        fs::create_dir_all(legacy.join("sub")).unwrap();

        // A directory whose name literally starts with `@`.
        let at_dir = root.join("home/@local");
        fs::create_dir_all(at_dir.join("_kaged")).unwrap();

        // Directory with both kage-data/ and flat _kaged/: kage-data/ wins.
        let both = root.join("home/both");
        fs::create_dir_all(both.join("_kaged")).unwrap();
        fs::create_dir_all(both.join(DATA_DIR).join("_kaged")).unwrap();

        // Empty folder outside projects: resolves to New without creating anything.
        let empty = root.join("home/empty");
        fs::create_dir_all(&empty).unwrap();

        let home = root.join("home");
        list.remember(&shop_data, 10).unwrap();
        list.remember(&legacy, 20).unwrap();

        // 1. Flag beats env and cwd discovery; project dir with kage-data/ descends into it.
        let r = inspect_with(
            Some((shop.clone(), DataSource::Flag)),
            &legacy,
            Some(&home),
            Some(&list),
        )
        .unwrap();
        assert_eq!((r.data, r.source), (shop_data.clone(), DataSource::Flag));

        // 2. `@NAME` resolves via Projects::find.
        let r = inspect_with(
            Some((PathBuf::from("@shop"), DataSource::Env)),
            &empty,
            Some(&home),
            Some(&list),
        )
        .unwrap();
        assert_eq!((r.data, r.source), (shop_data.clone(), DataSource::Env));

        // 3. `@gui` resolves only while desktop's project daemon holds its lock.
        list.set_front(Some(&shop_data)).unwrap();
        assert_eq!(
            inspect_with(
                Some((PathBuf::from("@gui"), DataSource::Flag)),
                &empty,
                Some(&home),
                Some(&list),
            )
            .unwrap_err()
            .code,
            "not_found"
        );
        let lock = kage_rpc::paths::open_lock(&DaemonPaths::new(&shop_data).lock).unwrap();
        lock.lock().unwrap();
        let r = inspect_with(
            Some((PathBuf::from("@gui"), DataSource::Flag)),
            &empty,
            Some(&home),
            Some(&list),
        )
        .unwrap();
        assert_eq!((r.data, r.source), (shop_data.clone(), DataSource::Flag));

        // Notice fires when creating a new dir while GUI shows another project.
        let notice = gui_project_notice(&empty.join(DATA_DIR), Some(&list)).expect("notice");
        assert!(
            notice.contains("shop") && notice.contains("--data @gui"),
            "{notice}"
        );
        assert!(gui_project_notice(&shop_data, Some(&list)).is_none());

        // 4. `./@local` reaches the real directory whose name starts with `@`.
        let r = inspect_with(
            Some((PathBuf::from("./@local"), DataSource::Flag)),
            &home,
            Some(&home),
            Some(&list),
        )
        .unwrap();
        assert_eq!((r.data, r.source), (at_dir, DataSource::Flag));

        // 5. Empty `@` is a usage error.
        assert_eq!(
            resolve_project_ref("", Some(&list)).unwrap_err().code,
            "usage"
        );

        // 6. Discovery finds nested kage-data/, flat layout, and prefers kage-data/ at each level.
        let r = inspect_with(None, &shop.join("sub"), Some(&home), Some(&list)).unwrap();
        assert_eq!(
            (r.data, r.source),
            (shop_data.clone(), DataSource::FoundAbove)
        );

        let r = inspect_with(None, &legacy.join("sub"), Some(&home), Some(&list)).unwrap();
        assert_eq!((r.data, r.source), (legacy, DataSource::FoundAbove));

        let r = inspect_with(None, &both, Some(&home), Some(&list)).unwrap();
        assert_eq!(
            (r.data, r.source),
            (both.join(DATA_DIR), DataSource::FoundAbove)
        );

        // 7. Empty directory yields New and creates nothing.
        let r = inspect_with(None, &empty, Some(&home), Some(&list)).unwrap();
        assert_eq!((r.data, r.source), (empty.join(DATA_DIR), DataSource::New));
        assert!(!empty.join(DATA_DIR).exists());

        // 8. Project dir with an empty kage-data/ still picks kage-data/ instead of the parent.
        let fresh = root.join("home/fresh");
        fs::create_dir_all(fresh.join(DATA_DIR)).unwrap();
        assert_eq!(pick_data_dir(&fresh), fresh.join(DATA_DIR));

        // 9. An unrelated _index/ without _kaged/ is not claimed by ancestor discovery and does
        //    not override an empty kage-data/ in pick_data_dir.
        let unrelated = root.join("home/site");
        fs::create_dir_all(unrelated.join("_index")).unwrap();
        fs::create_dir_all(unrelated.join("pages")).unwrap();
        let r = inspect_with(None, &unrelated.join("pages"), Some(&home), Some(&list)).unwrap();
        assert_eq!(
            (r.data, r.source),
            (unrelated.join("pages").join(DATA_DIR), DataSource::New)
        );
        fs::create_dir_all(unrelated.join(DATA_DIR)).unwrap();
        assert_eq!(pick_data_dir(&unrelated), unrelated.join(DATA_DIR));

        // 10. A symlinked $HOME still stops walk_data_from before escaping above $HOME.
        #[cfg(unix)]
        {
            fs::create_dir_all(root.join(DATA_DIR).join("_kaged")).unwrap();
            let home_link = root.join("home-link");
            std::os::unix::fs::symlink(&home, &home_link).unwrap();
            assert_eq!(walk_data_from(&empty, Some(&home_link)), None);
        }

        drop(lock);
        let _ = fs::remove_dir_all(&root);
    }
}

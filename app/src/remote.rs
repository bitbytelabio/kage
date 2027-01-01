//! Projects on another machine. Its `kaged` listens on loopback and on its Unix socket only, so
//! the app reaches it through the system's `ssh`, which forwards that socket to one here, or
//! through a control port (`kaged --control-tcp`).
//!
//! One `ssh` per open project carries the login, the forwarded socket, the `kage` commands and
//! the file copies. Its remote side waits for the end of its input, so it ends with the
//! [`Tunnel`] and also when this app is killed.

use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fmt, fs, io,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use kage_rpc::{
    paths,
    projects::{self, Served},
    tcp::Auth,
};
use nix::{
    sys::signal::{Signal, kill},
    unistd::Pid,
};
use serde::Deserialize;
use serde_json::Value;
use tokio::{
    io::{
        AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _,
        BufReader,
    },
    process::{Child, Command},
    time::timeout,
};

use super::project;

/// The line after which the output of a remote command starts: a login shell may print first.
const MARK: &str = "\nKAGE-REMOTE\n";
/// What [`MARK`] may be preceded by at most.
const MAX_NOISE: usize = 64 << 10;
/// How long ssh may take to log in (its own limit is `ConnectTimeout` per address).
const LOGIN_WAIT: Duration = Duration::from_secs(60);
/// How long a `kage` command there may take: starting a daemon waits up to 10 s itself.
const COMMAND_WAIT: Duration = Duration::from_secs(45);

/// Options of every `ssh` the app runs. The user's configuration applies to the rest: keys,
/// jump hosts and above all the host key check, which nothing here may weaken.
const OPTIONS: [&str; 8] = [
    // Nobody sees a prompt.
    "BatchMode=yes",
    "ConnectTimeout=20",
    "ServerAliveInterval=10",
    "ServerAliveCountMax=3",
    // Made for the user's own sessions: their ports may be taken, their command is not ours.
    "ClearAllForwardings=yes",
    "RemoteCommand=none",
    "PermitLocalCommand=no",
    // Why a forwarded connection was refused is logged at this level.
    "LogLevel=INFO",
];

/// Keeps the session, and with it the connection, until its input ends.
const HOLD: &str = "echo; echo KAGE-REMOTE; exec cat >/dev/null";

/// Runs `kage` ($1: its path, or the name to look up) with the arguments after it. A shell
/// started by sshd often has a short PATH, and `$XDG_RUNTIME_DIR` goes away with the login while
/// the daemon and its socket stay.
const KAGE: &str = r#"echo; echo KAGE-REMOTE; unset XDG_RUNTIME_DIR; PATH="$PATH:$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin"; export PATH; k=$1; shift; case "$k" in "~/"*) k="$HOME/${k#??}";; esac; command -v "$k" >/dev/null 2>&1 || exit 96; exec "$k" "$@""#;

/// The exit code of [`KAGE`] when there is no `kage`.
const NO_KAGE: i32 = 96;

/// Writes its input to $2 in the directory $1. A copy cut short removes itself: $3 is the size.
const PUT: &str = r#"echo; echo KAGE-REMOTE; umask 077; mkdir -p -- "$1" && cat > "$2" && test $(wc -c < "$2") -eq "$3" && exit 0; rm -f -- "$2"; exit 1"#;

const GET: &str = r#"echo; echo KAGE-REMOTE; exec cat -- "$1""#;
const HEAD: &str = r#"echo; echo KAGE-REMOTE; exec head -c "$2" < "$1""#;
const MKDIR: &str = r#"echo; echo KAGE-REMOTE; umask 077; exec mkdir -p -- "$1""#;
const RM: &str = r#"echo; echo KAGE-REMOTE; exec rm -f -- "$@""#;

/// Why another machine's project cannot be used: one sentence with the next step, and what ssh
/// or the remote command printed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Failure {
    pub message: String,
    pub detail: String,
    /// Trying again may help without the user doing anything.
    pub transient: bool,
}

impl Failure {
    fn lasting(message: impl Into<String>, detail: &str) -> Self {
        Self {
            message: message.into(),
            detail: detail.trim().to_owned(),
            transient: false,
        }
    }

    fn passing(message: impl Into<String>, detail: &str) -> Self {
        Self {
            transient: true,
            ..Self::lasting(message, detail)
        }
    }

    /// What ssh's `stderr` says about reaching `host`.
    fn of_ssh(host: &str, stderr: &str) -> Self {
        let text = stderr.to_ascii_lowercase();
        let has = |parts: &[&str]| parts.iter().any(|p| text.contains(p));
        if has(&["remote host identification has changed"]) {
            return Self::lasting(
                format!(
                    "The host key of {host} is not the one this computer knows. If the machine was set up again, remove the old key with `ssh-keygen -R`, compare the new fingerprint and connect again. If not, somebody may be answering in its place."
                ),
                stderr,
            );
        }
        if has(&["host key verification failed", "host key is known for"]) {
            return Self::lasting(
                format!(
                    "This computer does not know the host key of {host} yet. Run `ssh {host}` once in a terminal, compare the fingerprint, then connect again."
                ),
                stderr,
            );
        }
        if has(&["permission denied", "too many authentication failures"]) {
            return Self::lasting(
                format!(
                    "{host} refused the login. Kage cannot answer a password prompt: load your key with `ssh-add`, or install it with `ssh-copy-id {host}`, then connect again."
                ),
                stderr,
            );
        }
        if has(&["bad configuration option", "bad owner or permissions"]) {
            return Self::lasting(
                "ssh does not accept its configuration. Correct ~/.ssh/config, then connect again.",
                stderr,
            );
        }
        if has(&["hostname contains invalid characters"]) {
            return Self::lasting(bad_host(host).message, stderr);
        }
        if has(&["administratively prohibited"]) {
            return Self::lasting(
                format!(
                    "{host} does not forward Unix sockets. Set `AllowStreamLocalForwarding yes` in its sshd_config, or connect through a control port."
                ),
                stderr,
            );
        }
        if has(&["could not resolve hostname"]) {
            return Self::passing(
                format!("{host} is not a known host. Check the name and your network."),
                stderr,
            );
        }
        if has(&["connection refused"]) {
            return Self::passing(
                format!(
                    "{host} refuses ssh connections. Turn on its ssh server (Remote Login on a Mac), or check the port."
                ),
                stderr,
            );
        }
        if has(&[
            "timed out",
            "no route to host",
            "network is unreachable",
            "network is down",
            "host is down",
            "not responding",
        ]) {
            return Self::passing(
                format!(
                    "{host} does not answer. Check that it is on and can be reached from here."
                ),
                stderr,
            );
        }
        Self::passing(
            format!(
                "The ssh connection to {host} failed. Check the connection in a terminal, then try again."
            ),
            stderr,
        )
    }

    /// The sentence with the last line printed, for places that show one line.
    pub(super) fn line(&self) -> String {
        match self.detail.lines().rev().find(|l| !l.trim().is_empty()) {
            Some(last) => format!("{} ({})", self.message, last.trim()),
            None => self.message.clone(),
        }
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self::lasting(message, "")
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        Self::lasting(message, "")
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.line())
    }
}

/// Where this app finds `ssh` and keeps what belongs to remote projects.
#[derive(Debug)]
pub(super) struct Env {
    ssh: PathBuf,
    /// Private directory of the control and the forwarded sockets, with a short path.
    sockets: PathBuf,
    /// The ssh configuration, read for host names to suggest.
    config: Option<PathBuf>,
    /// Holds one directory per remote project for what the app itself saves with a project.
    state: Option<PathBuf>,
}

impl Env {
    pub(super) fn of_user() -> Self {
        let mut sockets = paths::runtime_dir();
        // ssh first binds its control socket with 17 more characters, and a socket path has at
        // most 104 bytes on macOS.
        if sockets.as_os_str().len() > 64 {
            sockets = PathBuf::from(format!("/tmp/kage-{}", kage_rpc::uds::current_uid()));
        }
        Self {
            ssh: "ssh".into(),
            sockets,
            config: project::home_dir().map(|h| h.join(".ssh/config")),
            state: paths::user_kage_dir().map(|d| d.join("remote")),
        }
    }

    /// Everything under `dir`, with `dir/ssh` as the ssh program.
    #[cfg(test)]
    pub(super) fn at(dir: &Path) -> Self {
        Self {
            ssh: dir.join("ssh"),
            sockets: dir.join("s"),
            config: Some(dir.join("ssh_config")),
            state: Some(dir.join("remote-state")),
        }
    }

    /// Removes the sockets of app instances that are gone.
    pub(super) fn sweep(&self) {
        let Ok(entries) = fs::read_dir(&self.sockets) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let owner = name
                .to_str()
                .and_then(|n| n.strip_prefix('r'))
                .and_then(|n| n.split_once('-'))
                .filter(|(_, rest)| rest.ends_with(".c") || rest.ends_with(".s"))
                .and_then(|(pid, _)| pid.parse::<i32>().ok());
            if owner.is_some_and(|pid| pid > 0 && kill(Pid::from_raw(pid), None).is_err()) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// The hosts ~/.ssh/config names, in order. Patterns are left out.
    pub(super) fn config_hosts(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(config) = &self.config {
            collect_hosts(
                config,
                config.parent().unwrap_or(Path::new("/")),
                0,
                &mut out,
            );
        }
        let mut seen = BTreeSet::new();
        out.retain(|h| seen.insert(h.clone()));
        out
    }
}

/// Adds the names of the `Host` lines of `file` and of the files it includes (relative to
/// `base`, as ssh reads them).
fn collect_hosts(file: &Path, base: &Path, depth: u8, out: &mut Vec<String>) {
    let Ok(text) = fs::read_to_string(file) else {
        return;
    };
    for line in text.lines() {
        let line = line.trim();
        let Some((key, rest)) = line.split_once(|c: char| c.is_whitespace() || c == '=') else {
            continue;
        };
        let values = rest
            .trim_start_matches(|c: char| c.is_whitespace() || c == '=')
            .split_whitespace()
            .map(|v| v.trim_matches('"'));
        if key.eq_ignore_ascii_case("host") {
            out.extend(
                values
                    .filter(|v| !v.contains(['*', '?', '!']) && parse_host(v).is_ok())
                    .map(str::to_owned),
            );
        } else if key.eq_ignore_ascii_case("include") && depth < 4 {
            for value in values {
                let path = match value.strip_prefix("~/") {
                    Some(rest) => base.parent().unwrap_or(base).join(rest),
                    None => base.join(value),
                };
                for file in expand(&path) {
                    collect_hosts(&file, base, depth + 1, out);
                }
            }
        }
    }
}

/// The files `path` names, where its last component may have `*`.
fn expand(path: &Path) -> Vec<PathBuf> {
    let Some(pattern) = path.file_name().and_then(OsStr::to_str) else {
        return Vec::new();
    };
    if !pattern.contains('*') {
        return vec![path.to_path_buf()];
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let matches = |name: &str| {
        let (first, last) = (parts[0], parts[parts.len() - 1]);
        if name.len() < first.len() + last.len()
            || !name.starts_with(first)
            || !name.ends_with(last)
        {
            return false;
        }
        let mut rest = &name[first.len()..name.len() - last.len()];
        parts[1..parts.len() - 1].iter().all(|p| {
            rest.find(p).is_some_and(|i| {
                rest = &rest[i + p.len()..];
                true
            })
        })
    };
    let mut found: Vec<PathBuf> = path
        .parent()
        .and_then(|dir| fs::read_dir(dir).ok())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| !n.starts_with('.') && matches(n))
        })
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}

fn bad_host(host: &str) -> Failure {
    Failure::lasting(
        format!(
            "{host:?} is not a host ssh can take. Use a name from ~/.ssh/config, user@host or ssh://user@host:port."
        ),
        "",
    )
}

/// The ssh destination typed as `raw`: a name of ~/.ssh/config, `user@host` or an `ssh://`
/// address. What ssh or a `ProxyCommand` of the user could read as something else is refused.
pub(super) fn parse_host(raw: &str) -> Result<String, Failure> {
    let host = raw.trim();
    let name = host.strip_prefix("ssh://").unwrap_or(host);
    let bad = name.is_empty()
        || name.starts_with('-')
        || name.contains("@-")
        || name.ends_with('@')
        || name
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "'\"`$\\;&<>|(){}".contains(c));
    if bad {
        return Err(bad_host(host));
    }
    Ok(host.to_owned())
}

/// `arg` as one word for the login shell of the other machine, whichever that is: inside single
/// quotes sh takes everything as is, fish does too but for `\` and `'`, so those two are put in
/// double quotes.
fn quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for c in arg.chars() {
        match c {
            '\'' => out.push_str(r#"'"'"'"#),
            '\\' => out.push_str(r#"'"\\"'"#),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// The command line that runs the sh `script` with `args` as its `$1…`.
fn remote_command(script: &str, args: &[&str]) -> String {
    let mut out = format!("sh -c {} kage", quote(script));
    for arg in args {
        out.push(' ');
        out.push_str(&quote(arg));
    }
    out
}

/// `path` for an option in which ssh replaces `%` tokens.
fn tokens(path: &Path) -> String {
    path.to_string_lossy().replace('%', "%%")
}

/// `path` as one side of `-L`, where a colon separates the two.
fn forward_side(path: &Path) -> String {
    tokens(path).replace('\\', r"\\").replace(':', r"\:")
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Reads past [`MARK`] and returns what was read after it; `None` when the output ends first.
async fn skip_noise(out: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    loop {
        if let Some(at) = find(&buf, MARK.as_bytes()) {
            return Ok(Some(buf.split_off(at + MARK.len())));
        }
        if buf.len() > MAX_NOISE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "The remote login shell printed too much. Silence its startup messages, then try again.",
            ));
        }
        if out.read_buf(&mut buf).await? == 0 {
            return Ok(None);
        }
    }
}

/// A `kage project ls` row of another machine.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub(super) struct Listed {
    pub name: String,
    pub data: PathBuf,
    #[serde(default)]
    pub opened: i64,
    #[serde(default)]
    pub running: bool,
}

/// What a remote command printed after [`MARK`], and its exit code.
struct Reply {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: String,
}

/// The ssh server can still answer keepalives while a shell or a file operation is stuck.
/// Bound idle time, not the duration or size of the transfer. A timeout drops the child and
/// the partial file; keep polling the same copy after progress, never restart it.
#[derive(Default)]
struct CopyActivity(AtomicBool);

impl CopyActivity {
    async fn copy(
        &self,
        from: impl AsyncRead + Unpin,
        to: &mut (impl AsyncWrite + Unpin),
    ) -> io::Result<()> {
        let mut input = BufReader::with_capacity(256 << 10, from);
        loop {
            let chunk = input.fill_buf().await?;
            if chunk.is_empty() {
                return to.flush().await;
            }
            let n = to.write(chunk).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            input.consume(n);
            self.0.store(true, Ordering::Relaxed);
        }
    }

    async fn wait<T>(
        &self,
        host: &str,
        idle: Duration,
        work: impl Future<Output = T>,
    ) -> Result<T, Failure> {
        tokio::pin!(work);
        loop {
            match timeout(idle, work.as_mut()).await {
                Ok(result) => return Ok(result),
                Err(_) if self.0.swap(false, Ordering::Relaxed) => (),
                Err(_) => {
                    return Err(Failure::passing(
                        format!(
                            "The file transfer with {host} stalled. Check the connection and try again."
                        ),
                        "",
                    ));
                }
            }
        }
    }
}

/// Another machine, as the system's `ssh` reaches it.
#[derive(Debug)]
pub(super) struct Ssh {
    env: Arc<Env>,
    /// What ssh connects to ([`parse_host`]).
    pub host: String,
    /// The path of `kage` there; empty: looked up.
    pub kage: String,
    /// The name of this value's sockets in `env.sockets`.
    stem: String,
}

impl Ssh {
    pub(super) fn new(env: Arc<Env>, host: &str, kage: &str) -> Result<Self, Failure> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Ok(Self {
            env,
            host: parse_host(host)?,
            kage: kage.trim().to_owned(),
            stem: format!(
                "r{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ),
        })
    }

    /// The socket commands reach the [`Tunnel`]'s connection through, so that they need no
    /// login of their own.
    fn control(&self) -> PathBuf {
        self.env.sockets.join(format!("{}.c", self.stem))
    }

    /// Local receipts for disposable copies. A read-only or absent home directory must not
    /// prevent a transfer: the private runtime area of the ssh sockets is writable too.
    pub(super) fn pending_dirs(&self, site: &Site) -> (Option<PathBuf>, PathBuf) {
        let key = remote_key(&self.host, site.data());
        (
            site.files().map(|d| d.join("pending")),
            self.env.sockets.join(key).join("pending"),
        )
    }

    /// The daemon's socket, forwarded here.
    pub(super) fn socket(&self) -> PathBuf {
        self.env.sockets.join(format!("{}.s", self.stem))
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.env.ssh);
        // No terminal, no X11 and no agent forwarding.
        cmd.args(["-T", "-x", "-a"]);
        for option in OPTIONS {
            cmd.args(["-o", option]);
        }
        cmd
    }

    /// `ssh` running `script` there; dropping the child ends it.
    fn script(&self, script: &str, args: &[&str]) -> Command {
        let mut cmd = self.command();
        cmd.args(["-o", "ControlMaster=no", "-S"])
            .arg(tokens(&self.control()))
            .arg("--")
            .arg(&self.host)
            .arg(remote_command(script, args))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        cmd
    }

    fn not_started(&self, e: &io::Error) -> Failure {
        if e.kind() == io::ErrorKind::NotFound {
            "ssh is not installed on this computer. Install OpenSSH, then connect again.".into()
        } else {
            Failure::lasting("Could not run ssh on this computer.", &e.to_string())
        }
    }

    /// Why a command that exited with `code` did not do its work, when ssh is the reason.
    fn ssh_failed(&self, code: Option<i32>, marked: bool, stderr: &str) -> Option<Failure> {
        if code == Some(255) {
            return Some(Failure::of_ssh(&self.host, stderr));
        }
        (!marked).then(|| {
            Failure::lasting(
                format!(
                    "{} does not run commands for this login. Connect to an account with a shell.",
                    self.host
                ),
                stderr,
            )
        })
    }

    async fn run(&self, script: &str, args: &[&str]) -> Result<Reply, Failure> {
        let output = timeout(COMMAND_WAIT, self.script(script, args).output())
            .await
            .map_err(|_| {
                Failure::passing(
                    format!(
                        "{} did not answer within {} s. Check the connection and try again.",
                        self.host,
                        COMMAND_WAIT.as_secs()
                    ),
                    "",
                )
            })?
            .map_err(|e| self.not_started(&e))?;
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let code = output.status.code();
        let at = find(&output.stdout, MARK.as_bytes());
        if let Some(failure) = self.ssh_failed(code, at.is_some(), &stderr) {
            return Err(failure);
        }
        let mut stdout = output.stdout;
        stdout.drain(..at.map_or(0, |at| at + MARK.len()));
        Ok(Reply {
            code,
            stdout,
            stderr,
        })
    }

    /// Runs a script that prints nothing; `what` completes "Could not …".
    async fn act(&self, script: &str, args: &[&str], what: &str) -> Result<Vec<u8>, Failure> {
        let reply = self.run(script, args).await?;
        if reply.code == Some(0) {
            Ok(reply.stdout)
        } else {
            Err(self.failed(what, &reply.stderr))
        }
    }

    fn failed(&self, what: &str, stderr: &str) -> Failure {
        Failure::lasting(format!("Could not {what} on {}.", self.host), stderr)
    }

    /// The JSON lines `kage ARGS` prints there.
    async fn kage(&self, args: &[&str]) -> Result<Vec<Value>, Failure> {
        let program = if self.kage.is_empty() {
            "kage"
        } else {
            &self.kage
        };
        let mut all = vec![program, "--json"];
        all.extend(args);
        let reply = self.run(KAGE, &all).await?;
        let lines = || {
            String::from_utf8_lossy(&reply.stdout)
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .collect::<Vec<_>>()
        };
        match reply.code {
            Some(0) => Ok(lines()),
            Some(NO_KAGE) => Err(Failure::lasting(
                if self.kage.is_empty() {
                    format!(
                        "Kage is not installed on {0} (looked in PATH, ~/.local/bin, /opt/homebrew/bin and /usr/local/bin). Install it there, or enter its path as \"kage there\" under Connect to a remote daemon….",
                        self.host
                    )
                } else {
                    format!(
                        "There is no {} on {}. Correct the path of kage, or leave it empty to have it found.",
                        self.kage, self.host
                    )
                },
                "",
            )),
            _ => {
                let error = lines()
                    .iter()
                    .find_map(|v| v.get("error").cloned())
                    .unwrap_or_default();
                let text = |key: &str| error[key].as_str().unwrap_or_default().to_owned();
                // An older kage does not know `project serve`, or `project` at all.
                if text("message").contains("unknown verb")
                    || reply.stderr.contains("unrecognized subcommand")
                {
                    return Err(self.too_old(program).await);
                }
                let (message, hint) = (text("message"), text("hint"));
                if message.is_empty() {
                    return Err(self.failed("run kage", &reply.stderr));
                }
                Err(Failure {
                    message: if hint.is_empty() {
                        format!("Kage on {}: {message}", self.host)
                    } else {
                        format!("Kage on {}: {message} ({hint})", self.host)
                    },
                    detail: String::new(),
                    transient: text("code") == "daemon_unavailable",
                })
            }
        }
    }

    async fn too_old(&self, program: &str) -> Failure {
        let version = match self.run(KAGE, &[program, "--version"]).await {
            Ok(r) => String::from_utf8_lossy(&r.stdout).trim().to_owned(),
            Err(e) => return e,
        };
        let version = version.strip_prefix("kage ").unwrap_or(&version);
        Failure::lasting(
            format!(
                "Kage {version} on {0} is too old for this app ({1}). Update Kage on {0}, then connect again.",
                self.host,
                env!("CARGO_PKG_VERSION")
            ),
            "",
        )
    }

    /// The projects of that machine's user, last opened first.
    pub(super) async fn list(&self) -> Result<Vec<Listed>, Failure> {
        let rows = self.kage(&["project", "ls"]).await?;
        Ok(rows
            .into_iter()
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect())
    }

    /// Starts the daemon of the project at `target` unless one runs; with `create`, a folder
    /// without a project gets one.
    async fn serve(&self, target: &str, create: bool) -> Result<Served, Failure> {
        let mut args = vec!["project", "serve"];
        if create {
            args.push("--create");
        }
        args.extend(["--", target]);
        self.kage(&args)
            .await?
            .into_iter()
            .find_map(|v| serde_json::from_value(v).ok())
            .ok_or_else(|| self.failed("start the project", ""))
    }

    /// Creates the directory `dir`, private when new.
    pub(super) async fn create_dir(&self, dir: &Path) -> Result<(), Failure> {
        let what = "create a folder for the file";
        self.act(MKDIR, &[&dir.to_string_lossy()], what)
            .await
            .map(drop)
    }

    pub(super) async fn remove(&self, paths: &[&str]) -> Result<(), Failure> {
        self.act(RM, paths, "remove the copied files")
            .await
            .map(drop)
    }

    /// The file at `path` there, of at most `max` bytes.
    async fn read(&self, path: &Path, max: u64) -> Result<Vec<u8>, Failure> {
        let limit = max.saturating_add(1).to_string();
        let bytes = self
            .act(HEAD, &[&path.to_string_lossy(), &limit], "read the file")
            .await?;
        if bytes.len() as u64 > max {
            return Err(format!("{} on {} is too large.", path.display(), self.host).into());
        }
        Ok(bytes)
    }

    /// Copies the local file `src` to the new file `dest` there, creating its directory.
    /// Dropping the future stops the copy, which then removes itself.
    pub(super) async fn upload(&self, src: &Path, dest: &Path) -> Result<(), Failure> {
        let local = |e: io::Error| Failure::from(format!("{}: {e}", src.display()));
        let file = tokio::fs::File::open(src).await.map_err(local)?;
        let size = file.metadata().await.map_err(local)?.len();
        let dir = dest.parent().unwrap_or(dest).to_string_lossy();
        let mut child = self
            .script(PUT, &[&dir, &dest.to_string_lossy(), &size.to_string()])
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| self.not_started(&e))?;
        let input = child.stdin.take();
        let activity = CopyActivity::default();
        let copy = async {
            let mut input = input?;
            // A write fails when the other side gave up: its own error says why.
            activity.copy(file.take(size), &mut input).await.ok()?;
            input.shutdown().await.ok()
        };
        let work = async { tokio::join!(copy, child.wait_with_output()) };
        let (_, output) = activity.wait(&self.host, LOGIN_WAIT, work).await?;
        let output = output.map_err(|e| self.not_started(&e))?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        let marked = find(&output.stdout, MARK.as_bytes()).is_some();
        if let Some(failure) = self.ssh_failed(output.status.code(), marked, &stderr) {
            return Err(failure);
        }
        if output.status.success() {
            Ok(())
        } else {
            Err(self.failed("write the file", &stderr))
        }
    }

    /// Copies the file `from` there to `to` here, which appears only once it is whole.
    pub(super) async fn download(&self, from: &Path, to: &Path) -> Result<(), Failure> {
        let (part, mut file) = Partial::create(to)
            .map_err(|e| Failure::from(format!("Cannot write {}: {e}", to.display())))?;
        let mut child = self
            .script(GET, &[&from.to_string_lossy()])
            .spawn()
            .map_err(|e| self.not_started(&e))?;
        let (Some(mut out), Some(mut err)) = (child.stdout.take(), child.stderr.take()) else {
            return Err(self.failed("read the file", ""));
        };
        let mut stderr = Vec::new();
        let activity = CopyActivity::default();
        let copy = async {
            let Some(first) = skip_noise(&mut out).await? else {
                return Ok(false);
            };
            file.write_all(&first).await?;
            activity.copy(out, &mut file).await?;
            Ok::<_, io::Error>(true)
        };
        let work = async {
            // After a banner or disk error do not wait for stderr EOF from a child still running.
            let (marked, _) =
                tokio::try_join!(copy, err.read_to_end(&mut stderr)).map_err(|e| {
                    match e.kind() {
                        io::ErrorKind::InvalidData => Failure::from(e.to_string()),
                        _ => Failure::from(format!("Cannot write {}: {e}", to.display())),
                    }
                })?;
            let status = child.wait().await.map_err(|e| self.not_started(&e))?;
            Ok::<_, Failure>((marked, status))
        };
        let (marked, status) = activity.wait(&self.host, LOGIN_WAIT, work).await??;
        let stderr = String::from_utf8_lossy(&stderr);
        if let Some(failure) = self.ssh_failed(status.code(), marked, &stderr) {
            return Err(failure);
        }
        if !status.success() {
            return Err(self.failed("read the file", &stderr));
        }
        part.finish(to)
            .map_err(|e| Failure::from(format!("Cannot write {}: {e}", to.display())))
    }
}

/// A download in progress, beside its destination; removed unless finished.
struct Partial(Option<PathBuf>);

impl Partial {
    fn create(to: &Path) -> io::Result<(Self, tokio::fs::File)> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut name = std::ffi::OsString::from(".");
        name.push(to.file_name().unwrap_or(OsStr::new("kage")));
        name.push(format!(
            ".{}-{}.part",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let path = to.with_file_name(name);
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok((Self(Some(path)), tokio::fs::File::from_std(file)))
    }

    fn finish(mut self, to: &Path) -> io::Result<()> {
        if let Some(path) = self.0.as_ref() {
            fs::rename(path, to)?;
            self.0 = None;
        }
        Ok(())
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// A request to a running ssh (`ssh -O`).
#[derive(Clone, Copy)]
enum Forwarding {
    Add,
    Cancel,
}

impl Forwarding {
    fn as_str(self) -> &'static str {
        match self {
            Self::Add => "forward",
            Self::Cancel => "cancel",
        }
    }
}

/// The running `ssh` of a machine; dropping it ends the process and removes its sockets.
#[derive(Debug)]
pub(super) struct Tunnel {
    ssh: Arc<Ssh>,
    child: Child,
    /// The end of what ssh printed.
    stderr: Arc<Mutex<String>>,
    /// The remote socket forwarded to [`Ssh::socket`].
    forwarded: Option<PathBuf>,
    /// The daemon was started a moment ago: the next attach need not ask for it.
    fresh: bool,
}

impl Tunnel {
    /// Logs in to the machine.
    pub(super) async fn open(ssh: &Arc<Ssh>) -> Result<Self, Failure> {
        let here = |e: io::Error| {
            Failure::lasting(
                format!(
                    "Cannot use the socket folder {}.",
                    ssh.env.sockets.display()
                ),
                &e.to_string(),
            )
        };
        paths::create_dir_0700(&ssh.env.sockets).map_err(here)?;
        for stale in [ssh.control(), ssh.socket()] {
            let _ = fs::remove_file(stale);
        }
        let mut child = ssh
            .command()
            // `ControlPersist` of the user would leave the process behind.
            .args(["-M", "-o", "ControlPersist=no", "-S"])
            .arg(tokens(&ssh.control()))
            .arg("--")
            .arg(&ssh.host)
            .arg(remote_command(HOLD, &[]))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| ssh.not_started(&e))?;
        let (out, err) = (child.stdout.take(), child.stderr.take());
        let stderr = Arc::new(Mutex::new(String::new()));
        let log = stderr.clone();
        let mut reader = tokio::spawn(async move {
            let Some(mut err) = err else { return };
            let mut buf = [0; 4096];
            while let Ok(n @ 1..) = err.read(&mut buf).await {
                if let Ok(mut log) = log.lock() {
                    log.push_str(&String::from_utf8_lossy(&buf[..n]));
                    let mut cut = log.len().saturating_sub(8 << 10);
                    while !log.is_char_boundary(cut) {
                        cut += 1;
                    }
                    log.drain(..cut);
                }
            }
        });
        // From here on, leaving ends the process.
        let mut tunnel = Self {
            ssh: ssh.clone(),
            child,
            stderr,
            forwarded: None,
            fresh: false,
        };
        let login = async {
            match out {
                Some(mut out) => skip_noise(&mut out).await.map(|bytes| bytes.is_some()),
                None => Ok(false),
            }
        };
        match timeout(LOGIN_WAIT, login).await {
            Ok(Ok(true)) => Ok(tunnel),
            Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => Err(e.to_string().into()),
            Ok(_) => {
                let code = match timeout(Duration::from_secs(5), tunnel.child.wait()).await {
                    Ok(Ok(status)) => status.code(),
                    _ => None,
                };
                // The reader ends with the process: then everything it said is there.
                let _ = timeout(Duration::from_secs(1), &mut reader).await;
                let stderr = tunnel.stderr();
                Err(ssh
                    .ssh_failed(code, false, &stderr)
                    .unwrap_or_else(|| Failure::of_ssh(&ssh.host, &stderr)))
            }
            Err(_) => Err(Failure::passing(
                format!(
                    "{} did not finish the login within {} s. Check that ssh works without a prompt, then try again.",
                    ssh.host,
                    LOGIN_WAIT.as_secs()
                ),
                &tunnel.stderr(),
            )),
        }
    }

    pub(super) fn ssh(&self) -> &Arc<Ssh> {
        &self.ssh
    }

    fn stderr(&self) -> String {
        self.stderr.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub(super) fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Whether [`Tunnel::serve`] ran since the last call.
    pub(super) fn take_fresh(&mut self) -> bool {
        std::mem::take(&mut self.fresh)
    }

    /// Starts the daemon of the project at `target` unless one runs, and forwards its socket to
    /// [`Ssh::socket`].
    pub(super) async fn serve(&mut self, target: &str, create: bool) -> Result<Served, Failure> {
        let served = self.ssh.serve(target, create).await?;
        if self.forwarded.as_ref() != Some(&served.socket) {
            if let Some(old) = self.forwarded.take() {
                // The new one takes its place below, whatever this says.
                let _ = self.ask(Forwarding::Cancel, &old).await;
                let _ = fs::remove_file(self.ssh.socket());
            }
            self.ask(Forwarding::Add, &served.socket).await?;
            self.forwarded = Some(served.socket.clone());
        }
        self.fresh = true;
        Ok(served)
    }

    /// Asks the running ssh to add or cancel the forwarding of `socket`.
    async fn ask(&self, request: Forwarding, socket: &Path) -> Result<(), Failure> {
        let ssh = &self.ssh;
        let sides = format!("{}:{}", forward_side(&ssh.socket()), forward_side(socket));
        let output = Command::new(&ssh.env.ssh)
            // Without the user's configuration: its forwardings would be requested too.
            .args(["-F", "/dev/null", "-S"])
            .arg(tokens(&ssh.control()))
            .args(["-O", request.as_str(), "-L"])
            .arg(sides)
            .arg("--")
            .arg(&ssh.host)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        let output = timeout(COMMAND_WAIT, output)
            .await
            .map_err(|_| Failure::passing(format!("{} did not answer.", ssh.host), ""))?
            .map_err(|e| ssh.not_started(&e))?;
        if output.status.success() {
            return Ok(());
        }
        Err(Failure::passing(
            format!("ssh could not forward the daemon's socket on {}.", ssh.host),
            &String::from_utf8_lossy(&output.stderr),
        ))
    }

    /// Why a call through the forwarded socket failed, when ssh said so.
    pub(super) fn refused(&self) -> Option<Failure> {
        let stderr = self.stderr();
        stderr
            .contains("administratively prohibited")
            .then(|| Failure::of_ssh(&self.ssh.host, &stderr))
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        // A terminated ssh also ends its `ProxyCommand` or jump host; tokio reaps it.
        if let Some(pid) = self.child.id().and_then(|p| i32::try_from(p).ok()) {
            let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
        }
        for socket in [self.ssh.control(), self.ssh.socket()] {
            let _ = fs::remove_file(socket);
        }
    }
}

/// A control port (`kaged --control-tcp`), usually the local end of a tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Port {
    /// `host:port`.
    pub addr: String,
    pub auth: Auth,
    /// Where the token was read from, to open the project again.
    pub token_file: Option<PathBuf>,
}

impl Port {
    pub(super) fn new(
        addr: &str,
        token: &str,
        token_file: Option<PathBuf>,
    ) -> Result<Self, Failure> {
        let addr = addr
            .trim()
            .trim_start_matches("http://")
            .trim_end_matches('/');
        let valid = addr
            .rsplit_once(':')
            .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok())
            && !addr.contains(|c: char| c.is_whitespace() || "/?#@".contains(c));
        if !valid {
            return Err(
                "Enter the address of the control port as host:port, for example 127.0.0.1:9000."
                    .into(),
            );
        }
        let token = token.trim();
        if token.is_empty() {
            return Err(
                "Enter the control token (kaged writes it to _kaged/control.token in the project)."
                    .into(),
            );
        }
        let auth = Auth::bearer(token).ok_or("The control token has characters it cannot have.")?;
        Ok(Self {
            addr: addr.to_owned(),
            auth,
            token_file,
        })
    }
}

/// How another machine is reached.
#[derive(Clone, Debug)]
pub(super) enum Via {
    Ssh(Arc<Ssh>),
    Port(Arc<Port>),
}

impl Via {
    /// What the app calls the machine.
    pub(super) fn name(&self) -> &str {
        match self {
            Self::Ssh(ssh) => &ssh.host,
            Self::Port(port) => &port.addr,
        }
    }
}

/// A project of another machine.
#[derive(Debug)]
pub(super) struct Remote {
    pub via: Via,
    /// Its data directory there.
    pub data: PathBuf,
    /// The directory of what this app saves with the project.
    files: Option<PathBuf>,
}

/// Where a project is.
#[derive(Clone, Debug)]
pub(super) enum Site {
    /// A data directory of this machine.
    Local(PathBuf),
    Remote(Arc<Remote>),
}

impl PartialEq for Site {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Local(a), Self::Local(b)) => a == b,
            (Self::Remote(a), Self::Remote(b)) => {
                let same_way = matches!(
                    (&a.via, &b.via),
                    (Via::Ssh(_), Via::Ssh(_)) | (Via::Port(_), Via::Port(_))
                );
                same_way && a.via.name() == b.via.name() && a.data == b.data
            }
            _ => false,
        }
    }
}

impl From<PathBuf> for Site {
    fn from(data: PathBuf) -> Self {
        Self::Local(data)
    }
}

fn remote_key(host: &str, data: &Path) -> String {
    paths::data_key(Path::new(&format!("{host}\n{}", data.display())))
}

impl Site {
    /// The project at `data` of the machine `via` reaches.
    pub(super) fn remote(env: &Env, via: Via, data: PathBuf) -> Self {
        // An ssh alias may have the same spelling as a control address. They need not be
        // the same machine, so keep their saved files apart just as `Site::eq` does.
        let files = env.state.as_ref().map(|dir| {
            let key = remote_key(via.name(), &data);
            match &via {
                Via::Ssh(_) => dir.join(key),
                Via::Port(_) => dir.join("ports").join(key),
            }
        });
        Self::Remote(Arc::new(Remote { files, via, data }))
    }

    /// The data directory, when it is on this machine.
    pub(super) fn local(&self) -> Option<&Path> {
        match self {
            Self::Local(data) => Some(data),
            Self::Remote(_) => None,
        }
    }

    /// The data directory on the machine of the daemon.
    pub(super) fn data(&self) -> &Path {
        match self {
            Self::Local(data) => data,
            Self::Remote(remote) => &remote.data,
        }
    }

    pub(super) fn via(&self) -> Option<&Via> {
        match self {
            Self::Local(_) => None,
            Self::Remote(remote) => Some(&remote.via),
        }
    }

    pub(super) fn ssh(&self) -> Option<&Arc<Ssh>> {
        match self.via() {
            Some(Via::Ssh(ssh)) => Some(ssh),
            _ => None,
        }
    }

    /// The machine the project is on, when it is not this one.
    pub(super) fn host(&self) -> Option<&str> {
        self.via().map(Via::name)
    }

    /// Where this app keeps what it saves with the project (Repeater tabs, Intruder attacks,
    /// Decoder recipes): the data directory, or for a remote project a directory here.
    pub(super) fn files(&self) -> Option<PathBuf> {
        match self {
            Self::Local(data) => Some(data.clone()),
            Self::Remote(remote) => remote.files.clone(),
        }
    }

    /// `acme`, or `acme on box`.
    pub(super) fn title(&self) -> String {
        match self {
            Self::Local(data) => project::display_name(data),
            Self::Remote(r) => format!("{} on {}", projects::name(&r.data), r.via.name()),
        }
    }

    /// The name alone, for files made from the project.
    pub(super) fn name(&self) -> String {
        match self {
            Self::Local(data) => project::display_name(data),
            Self::Remote(r) => projects::name(&r.data),
        }
    }

    /// The project folder as the user knows it: `/work/acme`, or `box:/work/acme`.
    pub(super) fn place(&self) -> String {
        let root = project::project_root(self.data()).display();
        match self.host() {
            None => root.to_string(),
            Some(host) => format!("{host}:{root}"),
        }
    }

    /// The command that points `kage` at the project, in a terminal of its machine (ssh) or of
    /// this one (control port).
    pub(super) fn cli_command(&self) -> String {
        match self.via() {
            Some(Via::Port(port)) => {
                let file = port
                    .token_file
                    .as_deref()
                    .unwrap_or(Path::new("TOKEN_FILE"));
                format!(
                    "export KAGE_REMOTE={} KAGE_REMOTE_TOKEN_FILE={}",
                    project::shell_quote(&port.addr),
                    project::shell_quote(&file.to_string_lossy())
                )
            }
            _ => project::cli_env_command(self.data()),
        }
    }
}

/// Why no file is copied to or from a project behind a control port.
pub(super) fn no_copies(port: &Port) -> String {
    format!(
        "{} is a control port, which carries no files. Open the project over ssh for this.",
        port.addr
    )
}

/// The file at `path` on the machine of `site`'s daemon, of at most `max` bytes.
pub(super) async fn read(site: Option<Site>, path: String, max: u64) -> Result<Vec<u8>, String> {
    let path = PathBuf::from(path);
    match site.as_ref().and_then(Site::via) {
        None => {
            let read = move || -> io::Result<Vec<u8>> {
                use std::io::Read as _;
                let mut bytes = Vec::new();
                fs::File::open(&path)?
                    .take(max.saturating_add(1))
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 > max {
                    return Err(io::Error::other("the file is too large"));
                }
                Ok(bytes)
            };
            tokio::task::spawn_blocking(read)
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
        Some(Via::Ssh(ssh)) => ssh.read(&path, max).await.map_err(|e| e.line()),
        Some(Via::Port(port)) => Err(no_copies(port)),
    }
}

/// The file at `path` on the machine of `site`'s daemon as a file here, for the app to show: the
/// same one, or a copy among the project's files of this app.
pub(super) async fn fetch(site: Site, path: PathBuf) -> Result<PathBuf, String> {
    match site.via() {
        None => Ok(path),
        Some(Via::Port(port)) => Err(no_copies(port)),
        Some(Via::Ssh(ssh)) => {
            let dir = site
                .files()
                .ok_or("This app has no folder for files of remote projects.")?
                .join("fetched");
            let name = path.file_name().ok_or("The daemon named no file.")?;
            let here = dir.join(name);
            paths::create_dir_0700(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            ssh.download(&path, &here).await.map_err(|e| e.line())?;
            Ok(here)
        }
    }
}

#[cfg(test)]
#[path = "remote_tests.rs"]
mod tests;

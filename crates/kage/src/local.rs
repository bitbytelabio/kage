//! `kage run -- CMD…`: runs a command with all its traffic captured. On Linux the command gets
//! its own user and network namespace whose only route is a TUN device; `kage` relays the
//! device's packets to kaged (`net.local_open`), which records them like transparent-proxy
//! traffic under the session tag. macOS has no such namespaces: use `kaged --tun` or
//! `--transparent` there.

use std::path::{Path, PathBuf};

use kage_rpc::{RpcError, exit};

/// Why `kage run` cannot capture on this OS.
#[cfg(not(target_os = "linux"))]
const UNSUPPORTED: &str = "local-process capture needs Linux (user + network namespaces); on macOS use kaged --tun or --transparent";

#[derive(clap::Args)]
pub(crate) struct RunArgs {
    /// Tag of the recorded exchanges (default: the session's).
    #[arg(long)]
    tag: Option<String>,
    /// The command and its arguments.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    cmd: Vec<String>,
}

#[derive(clap::Args)]
pub(crate) struct NetnsArgs {
    #[arg(long)]
    socket: PathBuf,
    /// `ADDR/PREFIX` of the namespace's TUN device.
    #[arg(long)]
    address: String,
    #[arg(long)]
    gateway: std::net::Ipv4Addr,
    /// The CA certificate the command should trust.
    #[arg(long)]
    ca: PathBuf,
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    cmd: Vec<String>,
}

#[cfg(not(target_os = "linux"))]
pub(crate) async fn run(
    _data: Option<&Path>,
    _session: Option<&str>,
    _args: RunArgs,
) -> Result<u8, RpcError> {
    Err(RpcError::new("usage", UNSUPPORTED, exit::USAGE))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn netns_main(_a: &NetnsArgs) -> u8 {
    eprintln!("kage run: {UNSUPPORTED}");
    exit::USAGE
}

/// The exit code a shell reports for `status`: the code, or 128 + the signal.
#[cfg(target_os = "linux")]
fn code_of(status: std::process::ExitStatus) -> u8 {
    use std::os::unix::process::ExitStatusExt as _;
    match (status.code(), status.signal()) {
        (Some(c), _) => u8::try_from(c & 0xff).unwrap_or(1),
        (None, Some(s)) => u8::try_from(128 + s).unwrap_or(255),
        (None, None) => 1,
    }
}

#[cfg(target_os = "linux")]
pub(crate) async fn run(
    data: Option<&Path>,
    session: Option<&str>,
    args: RunArgs,
) -> Result<u8, RpcError> {
    use serde_json::json;
    let data = crate::client::resolve_data(data)?;
    let key = crate::client::session_key(session);
    let mut c = crate::client::connect(&data, key, true).await?;
    let mut open = json!({});
    if let Some(t) = &args.tag {
        open["tag"] = json!(t);
    }
    let cap = c.call("net.local_open", open).await?;
    let id = cap["id"].as_u64().unwrap_or(0);
    let s = |k: &str| cap[k].as_str().unwrap_or_default().to_owned();
    let exe = std::env::current_exe()
        .map_err(|e| RpcError::new("runtime", format!("own path: {e}"), exit::RUNTIME))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("__netns-run")
        .args(["--socket", &s("socket")])
        .args(["--address", &s("address")])
        .args(["--gateway", &s("gateway")])
        .args(["--ca", &s("ca")])
        .arg("--")
        .args(&args.cmd);
    let child = tokio::task::spawn_blocking(move || cmd.status());
    tokio::pin!(child);
    let status = loop {
        tokio::select! {
            r = &mut child => break r,
            // Ctrl-C reaches the command; `kage run` waits for it and then cleans up.
            _ = tokio::signal::ctrl_c() => {}
        }
    };
    let _ = c.call("net.local_close", json!({"id": id})).await;
    let status = status
        .map_err(|e| RpcError::new("runtime", e.to_string(), exit::RUNTIME))?
        .map_err(|e| {
            RpcError::new(
                "runtime",
                format!("start the namespace: {e}"),
                exit::RUNTIME,
            )
        })?;
    Ok(code_of(status))
}

/// A failure of the namespace side, with its exit code.
#[cfg(target_os = "linux")]
struct Failure {
    message: String,
    exit: u8,
}

#[cfg(target_os = "linux")]
impl Failure {
    fn runtime(what: &str, e: impl std::fmt::Display) -> Self {
        Self {
            message: format!("{what}: {e}"),
            exit: exit::RUNTIME,
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn netns_main(a: &NetnsArgs) -> u8 {
    match netns(a) {
        Ok(code) => code,
        Err(f) => {
            eprintln!("kage run: {}", f.message);
            f.exit
        }
    }
}

/// Enters the namespaces (still single-threaded), then serves the TUN device and runs the
/// command.
#[cfg(target_os = "linux")]
fn netns(a: &NetnsArgs) -> Result<u8, Failure> {
    use nix::mount::{MsFlags, mount};
    use nix::sched::{CloneFlags, unshare};
    let uid = nix::unistd::getuid();
    let gid = nix::unistd::getgid();
    let flags = if uid.is_root() {
        CloneFlags::CLONE_NEWNET | CloneFlags::CLONE_NEWNS
    } else {
        CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET | CloneFlags::CLONE_NEWNS
    };
    match unshare(flags) {
        Ok(()) => {}
        Err(nix::errno::Errno::EPERM | nix::errno::Errno::EINVAL) => {
            return Err(Failure {
                message: "unprivileged user namespaces are off: sysctl kernel.unprivileged_userns_clone=1, or on Ubuntu 24.04+ kernel.apparmor_restrict_unprivileged_userns=0, or run as root".to_owned(),
                exit: exit::DAEMON,
            });
        }
        Err(e) => return Err(Failure::runtime("unshare", e)),
    }
    if !uid.is_root() {
        let write = |f: &str, v: String| std::fs::write(f, v).map_err(|e| Failure::runtime(f, e));
        write("/proc/self/setgroups", "deny".to_owned())?;
        write("/proc/self/uid_map", format!("{uid} {uid} 1"))?;
        write("/proc/self/gid_map", format!("{gid} {gid} 1"))?;
    }
    // Mounts stay in this namespace; the command resolves names through the gateway.
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(|e| Failure::runtime("make / private", e))?;
    // Build the runtime and install our SIGINT catcher BEFORE creating temp files so Ctrl-C
    // keeps the TUN relay alive until the child exits and never skips cleanup. POSIX `execve`
    // resets a caught signal handler back to `SIG_DFL` in the child automatically.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Failure::runtime("runtime", e))?;
    rt.block_on(async {
        use std::io::Write as _;
        use tokio::signal::unix::{SignalKind, signal};

        let mut sigint =
            signal(SignalKind::interrupt()).map_err(|e| Failure::runtime("SIGINT handler", e))?;
        // A fresh name, created exclusively: nobody can plant the file (or a symlink) first.
        let resolv =
            std::env::temp_dir().join(format!("kage-resolv-{}.conf", uuid::Uuid::new_v4()));
        let wrote = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&resolv)
            .and_then(|mut f| f.write_all(format!("nameserver {}\n", a.gateway).as_bytes()));
        let res = match wrote {
            Ok(()) => match mount(
                Some(&resolv),
                "/etc/resolv.conf",
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            ) {
                Ok(()) => serve(a, &mut sigint).await,
                Err(e) => Err(Failure::runtime("bind resolv.conf", e)),
            },
            Err(e) => Err(Failure::runtime("write resolv.conf", e)),
        };
        let _ = std::fs::remove_file(&resolv);
        res
    })
}

/// Brings up `kage0` and its routes, relays its packets to kaged and runs the command.
#[cfg(target_os = "linux")]
async fn serve(a: &NetnsArgs, sigint: &mut tokio::signal::unix::Signal) -> Result<u8, Failure> {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use rtnetlink::{LinkUnspec, RouteMessageBuilder};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (addr, prefix) = a
        .address
        .split_once('/')
        .and_then(|(ip, p)| Some((ip.parse::<Ipv4Addr>().ok()?, p.parse::<u8>().ok()?)))
        .ok_or_else(|| Failure::runtime("address", &a.address))?;
    let dev = Arc::new(
        tun_rs::DeviceBuilder::new()
            .name("kage0")
            .ipv4(addr, prefix, None)
            .mtu(1500)
            .build_async()
            .map_err(|e| Failure::runtime("create kage0", e))?,
    );
    let index = dev
        .if_index()
        .map_err(|e| Failure::runtime("kage0 index", e))?;
    let (conn, handle, _) =
        rtnetlink::new_connection().map_err(|e| Failure::runtime("netlink", e))?;
    tokio::spawn(conn);
    handle
        .link()
        .set(LinkUnspec::new_with_name("lo").up().build())
        .execute()
        .await
        .map_err(|e| Failure::runtime("lo up", e))?;
    handle
        .route()
        .add(
            RouteMessageBuilder::<Ipv4Addr>::new()
                .output_interface(index)
                .gateway(a.gateway)
                .build(),
        )
        .execute()
        .await
        .map_err(|e| Failure::runtime("default route", e))?;

    let sock = tokio::net::UnixStream::connect(&a.socket)
        .await
        .map_err(|e| Failure::runtime("connect to kaged", e))?;
    let (mut rd, mut wr) = sock.into_split();
    let up = {
        let dev = Arc::clone(&dev);
        async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                let Ok(n) = dev.recv(&mut buf).await else {
                    return;
                };
                let Ok(len) = u16::try_from(n) else {
                    continue;
                };
                let mut frame = Vec::with_capacity(n + 2);
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(&buf[..n]);
                if wr.write_all(&frame).await.is_err() {
                    return;
                }
            }
        }
    };
    let down = async move {
        let mut len = [0u8; 2];
        loop {
            if rd.read_exact(&mut len).await.is_err() {
                return;
            }
            let mut p = vec![0u8; usize::from(u16::from_be_bytes(len))];
            if rd.read_exact(&mut p).await.is_err() {
                return;
            }
            let _ = dev.send(&p).await;
        }
    };
    tokio::spawn(up);
    tokio::spawn(down);

    let (prog, rest) = a
        .cmd
        .split_first()
        .ok_or_else(|| Failure::runtime("command", "none given"))?;
    let mut cmd = std::process::Command::new(prog);
    cmd.args(rest);
    // OpenSSL-style variables replace the trust store: give them the system roots plus the
    // kage CA, so hosts kage passes through still verify. Node adds its extra certs on top.
    let bundle = ca_bundle(&a.ca).map_err(|e| Failure::runtime("CA bundle", e))?;
    for var in ["SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"] {
        cmd.env(var, &bundle);
    }
    cmd.env("NODE_EXTRA_CA_CERTS", &a.ca);
    let waited = match cmd.spawn() {
        Ok(child) => wait_ignoring_sigint(child, sigint)
            .await
            .map_err(|e| Failure::runtime("wait", e)),
        Err(e) => Err(Failure::runtime(prog, e)),
    };
    if bundle != a.ca {
        let _ = std::fs::remove_file(&bundle);
    }
    Ok(code_of(waited?))
}

/// Waits for `child` while draining `SIGINT` on `sigint` (POSIX `execve` resets the caught
/// signal handler back to `SIG_DFL` in the child, so Ctrl-C reaches only the child).
#[cfg(any(target_os = "linux", all(unix, test)))]
async fn wait_ignoring_sigint(
    mut child: std::process::Child,
    sigint: &mut tokio::signal::unix::Signal,
) -> Result<std::process::ExitStatus, String> {
    let wait = tokio::task::spawn_blocking(move || child.wait());
    tokio::pin!(wait);
    let mut sigint_open = true;
    let res = loop {
        tokio::select! {
            r = &mut wait => break r,
            ev = sigint.recv(), if sigint_open => {
                if ev.is_none() {
                    sigint_open = false;
                }
            }
        }
    };
    res.map_err(|e| e.to_string())?.map_err(|e| e.to_string())
}

/// System trust bundles, in the order they are looked for.
#[cfg(target_os = "linux")]
const SYSTEM_BUNDLES: [&str; 5] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// A temporary bundle (0600) of the system roots (`$SSL_CERT_FILE`, else the first readable
/// system bundle) and the kage CA; the kage CA alone when there are no system roots.
#[cfg(target_os = "linux")]
fn ca_bundle(kage_ca: &Path) -> std::io::Result<PathBuf> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let system = std::env::var_os("SSL_CERT_FILE")
        .map(PathBuf::from)
        .into_iter()
        .chain(SYSTEM_BUNDLES.iter().map(PathBuf::from))
        .find_map(|p| std::fs::read(p).ok());
    let Some(system) = system else {
        return Ok(kage_ca.to_path_buf());
    };
    let ca = std::fs::read(kage_ca)?;
    let path = std::env::temp_dir().join(format!("kage-run-{}-ca.pem", std::process::id()));
    // A stale file (or a planted link) is removed, then the name is created exclusively.
    let _ = std::fs::remove_file(&path);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?
        .write_all(&build_bundle(Some(&system), &ca))?;
    Ok(path)
}

/// `system` roots, then the kage CA.
#[cfg(any(target_os = "linux", test))]
fn build_bundle(system: Option<&[u8]>, ca: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(s) = system {
        out.extend_from_slice(s);
        out.push(b'\n');
    }
    out.extend_from_slice(ca);
    out
}

#[cfg(test)]
mod tests {
    use super::build_bundle;

    #[test]
    fn ca_bundle_appends_kage_ca() {
        let b = build_bundle(Some(b"SYSTEM"), b"KAGE");
        assert!(b.starts_with(b"SYSTEM"));
        assert!(b.ends_with(b"KAGE"));
        assert_eq!(build_bundle(None, b"KAGE"), b"KAGE");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wait_ignoring_sigint_delivers_sigint_to_child() {
        use std::io::{BufRead as _, BufReader};
        use std::process::{Command, Stdio};
        use tokio::signal::unix::{SignalKind, signal};

        let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler");
        let mut child = Command::new("sh")
            .args([
                "-c",
                "trap 'kill $pid 2>/dev/null; exit 42' INT; echo ready; sleep 10 & pid=$!; wait $pid",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn sh");
        let pid = child.id();
        let mut out = BufReader::new(child.stdout.take().expect("stdout"));
        let mut line = String::new();
        out.read_line(&mut line).expect("read ready");
        assert_eq!(line.trim(), "ready");
        let kill_status = Command::new("kill")
            .args(["-INT", &pid.to_string()])
            .status()
            .expect("kill -INT");
        assert!(kill_status.success());
        let status = super::wait_ignoring_sigint(child, &mut sigint)
            .await
            .expect("wait");
        assert_eq!(status.code(), Some(42));
    }
}

//! The `kaged` command line.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;

use crate::daemon::{DaemonOptions, ListenerOptions, UpstreamH3Opt};
use crate::util::parse_duration;

#[derive(Parser)]
#[command(
    name = "kaged",
    version,
    about = "kage daemon: capture proxy, store, sessions, events and exec for one project data directory"
)]
struct Args {
    /// Project data directory (index, blobs, CA, vault, registry).
    #[arg(long, env = "KAGE_DATA")]
    data: PathBuf,
    /// Spawned by `kage`: exit when idle (no leases, jobs, held items, profiles or traffic).
    #[arg(long)]
    managed: bool,
    /// Idle window of a managed daemon (`15m`, `90s`, `2h`).
    #[arg(long, default_value = "15m", value_parser = parse_duration)]
    idle_exit: Duration,
    /// Sliding lease TTL of sessions.
    #[arg(long, default_value = "2h", value_parser = parse_duration)]
    lease_ttl: Duration,
    /// Also serve the API on this loopback TCP address for a browser UI (gRPC-Web or gRPC;
    /// bearer token in `_kaged/control.token`). Loopback only; reach it from another machine
    /// with `ssh -L PORT:127.0.0.1:PORT host` and `kage --remote 127.0.0.1:PORT --token-file …`.
    #[arg(long, value_name = "127.0.0.1:PORT")]
    control_tcp: Option<std::net::SocketAddr>,
    /// A browser origin allowed to call --control-tcp (repeatable), e.g. http://localhost:5173.
    #[arg(long, value_name = "ORIGIN", requires = "control_tcp")]
    control_origin: Vec<String>,
    /// Lets tamper hooks call local_rpc(method, params) on a helper process (Frida bridge,
    /// python-crypto…) listening on this Unix socket: unix:///absolute/path.sock. Off by default.
    #[arg(long, value_name = "unix:///PATH", value_parser = parse_hook_rpc)]
    hook_rpc: Option<PathBuf>,
    /// Longest local_rpc call (1s to 10s); hook budgets grow by this much.
    #[arg(long, default_value = "2s", value_parser = parse_hook_rpc_timeout, requires = "hook_rpc")]
    hook_rpc_timeout: Duration,
    /// A PKCS#11 module (.so/.dylib) that net.cert_add client keys may load into kaged
    /// (repeatable). Off by default: without it no PKCS#11 key loads.
    #[arg(long, value_name = "PATH")]
    pkcs11_module: Vec<PathBuf>,
    #[command(flatten)]
    listeners: ListenerArgs,
}

/// Parses `unix:///absolute/path.sock`; the socket need not exist yet.
fn parse_hook_rpc(s: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(
        s.strip_prefix("unix://")
            .ok_or("expected unix:///absolute/path.sock")?,
    );
    if !path.is_absolute() {
        return Err("the socket path must be absolute (unix:///…)".into());
    }
    std::os::unix::net::SocketAddr::from_pathname(&path)
        .map_err(|e| format!("socket path: {e}"))?;
    Ok(path)
}

fn parse_hook_rpc_timeout(s: &str) -> Result<Duration, String> {
    let d = parse_duration(s)?;
    if (Duration::from_secs(1)..=Duration::from_secs(10)).contains(&d) {
        Ok(d)
    } else {
        Err("must be 1s to 10s".into())
    }
}

#[derive(clap::Args)]
struct ListenerArgs {
    /// Listen address of the HTTP(S) proxy. Persisted in `_kaged/proxy.addr` and reused by
    /// every later start; default `127.0.0.1:8080`, else a free port.
    #[arg(long)]
    listen: Option<String>,
    /// Upstream the recorded traffic is forwarded through: a proxy URL, or
    /// `wireguard://NAME[,NAME…][?mode=rotate]` for tunnels stored with `kage net wg add`.
    #[arg(long)]
    upstream: Option<String>,
    /// Also listen for SOCKS5 CONNECT on this address.
    #[arg(long)]
    socks5: Option<String>,
    /// Enable SOCKS5 UDP ASSOCIATE (needs --socks5).
    #[arg(long, requires = "socks5")]
    socks5_udp: bool,
    /// Also listen for transparently redirected TCP on this address (Linux `SO_ORIGINAL_DST`,
    /// macOS pf `rdr`; root on macOS).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(long)]
    transparent: Option<String>,
    /// Also listen for TPROXY-redirected UDP on this address.
    #[cfg(target_os = "linux")]
    #[arg(long, value_name = "ADDR")]
    transparent_udp: Option<String>,
    /// Send HTTP/1 and HTTP/2 clients' requests upstream over HTTP/3: `off` (default),
    /// `alt-svc` (once the origin advertises h3), `force` (h3 first, fall back to TCP).
    #[arg(long, value_enum, default_value_t = UpstreamH3Opt::Off)]
    upstream_h3: UpstreamH3Opt,
    /// Reverse QUIC listener: `LISTEN=URL`.
    #[arg(long, value_name = "LISTEN=URL")]
    quic_reverse: Option<String>,
    /// Reverse HTTP(S) listener `LISTEN=URL` (repeatable): plain or TLS clients, HTTP/1.1 or
    /// HTTP/2, all sent to URL (`http://` or `https://host[:port]`) with Host rewritten.
    #[arg(long, value_name = "LISTEN=URL")]
    reverse: Vec<String>,
    /// TCP reverse listener `LISTEN=HOST:PORT` (repeatable): every connection goes to HOST:PORT
    /// through the MITM proxy (TLS and HTTP recorded as exchanges, other bytes as raw streams).
    #[arg(long, value_name = "LISTEN=HOST:PORT")]
    tcp_reverse: Vec<String>,
    /// TUN mode `NAME[=ADDR/PREFIX]` (root; default 10.0.86.1/24; macOS names are utunN or
    /// empty): traffic the OS routes into the device is recorded.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(long, value_name = "NAME[=CIDR]")]
    tun: Option<String>,
    /// DNS mode: a forwarding resolver on this UDP+TCP address recording every query
    /// (`LISTEN` or `LISTEN=UPSTREAM`, default upstream: the system resolver).
    #[arg(long, value_name = "LISTEN[=UPSTREAM]")]
    dns: Option<String>,
    /// Also listen for WireGuard clients on this UDP address.
    #[arg(long, value_name = "ADDR")]
    wireguard: Option<String>,
    /// Host[:port] devices dial for --wireguard (default: the bound address).
    #[arg(long, requires = "wireguard")]
    wireguard_endpoint: Option<String>,
}

/// Runs `kaged` and returns its exit code (`4` when another daemon holds the data directory
/// or the persisted proxy port is taken).
pub fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("KAGED_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();
    let l = args.listeners;
    let opts = DaemonOptions {
        data: args.data,
        managed: args.managed,
        idle_exit: args.idle_exit,
        lease_ttl: args.lease_ttl,
        control_tcp: args.control_tcp,
        control_origins: args.control_origin,
        hook_rpc: args.hook_rpc.map(|socket| kage_hook::LocalRpc {
            socket,
            timeout: args.hook_rpc_timeout,
        }),
        pkcs11_modules: args.pkcs11_module,
        listeners: ListenerOptions {
            listen: l.listen,
            upstream: l.upstream,
            socks5: l.socks5,
            socks5_udp: l.socks5_udp,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            transparent: l.transparent,
            #[cfg(target_os = "linux")]
            transparent_udp: l.transparent_udp,
            upstream_h3: l.upstream_h3,
            quic_reverse: l.quic_reverse,
            reverse: l.reverse,
            tcp_reverse: l.tcp_reverse,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tun: l.tun,
            dns: l.dns,
            wireguard: l.wireguard,
            wireguard_endpoint: l.wireguard_endpoint,
        },
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("kaged: start runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let res = rt.block_on(crate::daemon::run(opts));
    // Blocking work still in flight (an exec, a body read) must not keep the process alive.
    rt.shutdown_timeout(Duration::from_secs(1));
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("kaged: error[{}]: {}", err.code, err.message);
            if !err.hint.is_empty() {
                eprintln!("kaged: hint: {}", err.hint);
            }
            ExitCode::from(err.exit)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_rpc_flags_validate() {
        assert_eq!(
            parse_hook_rpc("unix:///tmp/b.sock"),
            Ok(PathBuf::from("/tmp/b.sock"))
        );
        assert!(parse_hook_rpc("tcp://127.0.0.1:9000").is_err());
        assert!(parse_hook_rpc("unix://rel.sock").is_err());
        assert!(parse_hook_rpc(&format!("unix:///{}", "a".repeat(200))).is_err());
        assert_eq!(parse_hook_rpc_timeout("3s"), Ok(Duration::from_secs(3)));
        assert!(parse_hook_rpc_timeout("0").is_err());
        assert!(parse_hook_rpc_timeout("11s").is_err());
        assert!(Args::try_parse_from(["kaged", "--data", "/d"]).is_ok());
        let two = Args::try_parse_from([
            "kaged",
            "--data",
            "/d",
            "--pkcs11-module",
            "/a.so",
            "--pkcs11-module",
            "/b.so",
        ])
        .expect("repeatable");
        assert_eq!(two.pkcs11_module.len(), 2);
        assert!(
            Args::try_parse_from(["kaged", "--data", "/d", "--hook-rpc-timeout", "3s"]).is_err(),
            "the timeout needs --hook-rpc"
        );
    }
}

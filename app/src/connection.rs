use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use kage_rpc::{
    PROTOCOL,
    paths::{DaemonPaths, Record},
    tcp::{self, Auth, AuthChannel},
    v0::{HelloReq, HelloResp, bootstrap_client::BootstrapClient},
};
use tokio::{
    sync::mpsc,
    task::spawn_blocking,
    time::{sleep, timeout},
};
use tonic::transport::Channel;

use super::{
    events::{Events, Level, now},
    remote::{Failure, Site, Ssh, Tunnel, Via},
};

pub(super) type Client = BootstrapClient<AuthChannel>;
pub(super) type Update = (u64, Result<DaemonInfo, ConnectError>);

/// How long a daemon here may take to answer, and one on another machine.
const LOCAL_WAIT: Duration = Duration::from_secs(3);
const REMOTE_WAIT: Duration = Duration::from_secs(15);

/// Where a daemon is reached from this app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Endpoint {
    /// Its Unix socket, or the one ssh forwards to it.
    Socket(PathBuf),
    /// A control port and its token.
    Port { addr: String, auth: Auth },
}

impl Endpoint {
    pub(super) async fn channel(&self) -> Result<(Channel, Auth), String> {
        match self {
            Self::Socket(path) => kage_rpc::uds::connect(path)
                .await
                .map(|ch| (ch, Auth::default())),
            Self::Port { addr, auth } => tcp::connect(addr).await.map(|ch| (ch, auth.clone())),
        }
        .map_err(|e| e.to_string())
    }

    /// A client of the service that every version of kaged has.
    pub(super) async fn bootstrap(&self) -> Result<Client, String> {
        let (channel, auth) = self.channel().await?;
        Ok(BootstrapClient::with_interceptor(channel, auth))
    }
}

#[derive(Debug, PartialEq)]
pub(super) struct DaemonInfo {
    pub data: PathBuf,
    pub endpoint: Endpoint,
    pub pid: u32,
    pub version: String,
    pub protocol: u32,
    pub mode: String,
    pub started_at: i64,
    pub proxy_addr: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) enum ConnectError {
    Unavailable,
    TimedOut,
    InvalidRecord,
    WrongProject,
    Incompatible {
        server: u32,
    },
    /// The user stopped the daemon of a remote project, which a reconnect would start again.
    Stopped,
    /// The way to the other machine failed.
    Remote(Failure),
}

impl ConnectError {
    fn transient(&self) -> bool {
        match self {
            Self::Unavailable | Self::TimedOut => true,
            Self::Remote(failure) => failure.transient,
            Self::InvalidRecord
            | Self::WrongProject
            | Self::Incompatible { .. }
            | Self::Stopped => false,
        }
    }

    /// The sentence shown; `host` is the machine of a remote project.
    pub(super) fn message(&self, host: Option<&str>) -> String {
        match (self, host) {
            (Self::Unavailable, None) => "kaged is unavailable.".into(),
            (Self::Unavailable, Some(h)) => format!("kaged on {h} is unavailable."),
            (Self::TimedOut, None) => "kaged did not respond within 3 seconds.".into(),
            (Self::TimedOut, Some(h)) => format!(
                "kaged on {h} did not respond within {} seconds.",
                REMOTE_WAIT.as_secs()
            ),
            (Self::InvalidRecord, _) => {
                "Cannot read a valid daemon record for this project.".into()
            }
            (Self::WrongProject, _) => "The daemon belongs to a different project.".into(),
            (Self::Incompatible { server }, None) => {
                format!("Protocol mismatch: client {PROTOCOL}, server {server}.")
            }
            (Self::Incompatible { server }, Some(h)) => {
                let versions = format!("protocol {server} there, {PROTOCOL} here");
                if *server < PROTOCOL {
                    format!(
                        "Kage on {h} is older than this app ({versions}). Update Kage on {h}, restart its daemon, then connect again."
                    )
                } else {
                    format!(
                        "This app is older than Kage on {h} ({versions}). Update this app, then connect again."
                    )
                }
            }
            (Self::Stopped, _) => "kaged is stopped. Restart daemon starts it again.".into(),
            (Self::Remote(failure), _) => failure.message.clone(),
        }
    }

    /// What ssh printed, when that is the reason.
    pub(super) fn detail(&self) -> Option<&str> {
        match self {
            Self::Remote(failure) if !failure.detail.is_empty() => Some(&failure.detail),
            _ => None,
        }
    }
}

fn validate(data: &Path, endpoint: Endpoint, hello: HelloResp) -> Result<DaemonInfo, ConnectError> {
    if hello.data_dir != data.to_string_lossy() {
        return Err(ConnectError::WrongProject);
    }
    if hello.protocol != PROTOCOL {
        return Err(ConnectError::Incompatible {
            server: hello.protocol,
        });
    }
    Ok(DaemonInfo {
        data: data.to_owned(),
        endpoint,
        pid: hello.pid,
        version: hello.version,
        protocol: hello.protocol,
        mode: hello.mode,
        started_at: hello.started_at,
        proxy_addr: hello.proxy_addr,
    })
}

pub(super) async fn say_hello(client: &mut Client) -> Result<HelloResp, tonic::Status> {
    let request = HelloReq {
        client_version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol: PROTOCOL,
    };
    client.hello(request).await.map(tonic::Response::into_inner)
}

async fn hello(
    client: &mut Client,
    data: &Path,
    endpoint: Endpoint,
) -> Result<DaemonInfo, ConnectError> {
    let hello = say_hello(client).await.map_err(|status| {
        if status.code() == tonic::Code::Unauthenticated {
            ConnectError::Remote(BAD_TOKEN.into())
        } else {
            ConnectError::Unavailable
        }
    })?;
    validate(data, endpoint, hello)
}

/// What a control port answers a wrong token with.
pub(super) const BAD_TOKEN: &str =
    "The daemon refused the control token. Enter the one in _kaged/control.token of the project.";

/// The endpoint of the daemon that serves the local `data` now.
async fn local_endpoint(data: &Path) -> Result<Endpoint, ConnectError> {
    let path = DaemonPaths::new(data).record;
    let record = spawn_blocking(move || Record::read(&path))
        .await
        .map_err(|_| ConnectError::InvalidRecord)?
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                ConnectError::Unavailable
            } else {
                ConnectError::InvalidRecord
            }
        })?;
    if record.data_dir != data {
        return Err(ConnectError::WrongProject);
    }
    Ok(Endpoint::Socket(record.socket))
}

/// Logs in to the machine of `ssh` unless `tunnel` is, and has the daemon of `data` started and
/// its socket forwarded.
async fn ssh_endpoint(
    ssh: &Arc<Ssh>,
    data: &Path,
    tunnel: &mut Option<Tunnel>,
) -> Result<Endpoint, ConnectError> {
    if !tunnel.as_mut().is_some_and(Tunnel::alive) {
        // The old one removes its sockets before the new one makes them.
        *tunnel = None;
        *tunnel = Some(Tunnel::open(ssh).await.map_err(ConnectError::Remote)?);
    }
    if let Some(tunnel) = tunnel
        && !tunnel.take_fresh()
    {
        tunnel
            .serve(&data.to_string_lossy(), /* create= */ false)
            .await
            .map_err(ConnectError::Remote)?;
        tunnel.take_fresh();
    }
    Ok(Endpoint::Socket(ssh.socket()))
}

async fn attach(
    site: &Site,
    tunnel: &mut Option<Tunnel>,
) -> Result<(Client, DaemonInfo), ConnectError> {
    let (endpoint, wait) = match site.via() {
        None => (local_endpoint(site.data()).await?, LOCAL_WAIT),
        Some(Via::Ssh(ssh)) => (ssh_endpoint(ssh, site.data(), tunnel).await?, REMOTE_WAIT),
        Some(Via::Port(port)) => {
            let endpoint = Endpoint::Port {
                addr: port.addr.clone(),
                auth: port.auth.clone(),
            };
            (endpoint, REMOTE_WAIT)
        }
    };
    let greeted = timeout(wait, async {
        let mut client = endpoint
            .bootstrap()
            .await
            .map_err(|_| ConnectError::Unavailable)?;
        let info = hello(&mut client, site.data(), endpoint).await?;
        Ok((client, info))
    })
    .await
    .unwrap_or(Err(ConnectError::TimedOut));
    match greeted {
        // ssh accepts a connection here before it asks the other side.
        Err(ConnectError::Unavailable) => Err(tunnel
            .as_ref()
            .and_then(Tunnel::refused)
            .map_or(ConnectError::Unavailable, ConnectError::Remote)),
        greeted => greeted,
    }
}

#[derive(Default)]
struct Backoff(usize);

impl Backoff {
    fn delay(&mut self, online: bool) -> Duration {
        if online {
            self.0 = 0;
            return Duration::from_secs(5);
        }
        let delay = [1, 2, 4, 8, 15][self.0];
        self.0 = (self.0 + 1).min(4);
        Duration::from_secs(delay)
    }
}

/// Connects to the daemon of `site` and reports on it until the receiver goes. `tunnel` is the
/// ssh connection of a remote project when there is one already; it ends with this task. While
/// `hold` is true a daemon that went away is left alone: connecting over ssh would start it.
pub(super) async fn monitor(
    site: Site,
    mut tunnel: Option<Tunnel>,
    hold: Arc<AtomicBool>,
    generation: u64,
    tx: mpsc::Sender<Update>,
) {
    let mut client: Option<(Client, Endpoint)> = None;
    let mut backoff = Backoff::default();
    let wait = if site.via().is_some() {
        REMOTE_WAIT
    } else {
        LOCAL_WAIT
    };
    loop {
        if client.is_none() && hold.load(Ordering::Acquire) {
            sleep(Duration::from_millis(200)).await;
            continue;
        }
        let result = match client.as_mut() {
            Some((client, endpoint)) => timeout(wait, hello(client, site.data(), endpoint.clone()))
                .await
                .unwrap_or(Err(ConnectError::TimedOut)),
            None if site.via().is_none() => timeout(wait, attach(&site, &mut tunnel))
                .await
                .unwrap_or(Err(ConnectError::TimedOut))
                .map(|(c, info)| {
                    client = Some((c, info.endpoint.clone()));
                    info
                }),
            // Every step of it has its own limit: a login takes longer than an answer.
            None => attach(&site, &mut tunnel).await.map(|(c, info)| {
                if site.ssh().is_some() {
                    let site = site.clone();
                    tokio::spawn(async move {
                        super::transfer::cleanup_remote(&site, super::transfer::Cleanup::Reconnect)
                            .await;
                    });
                }
                client = Some((c, info.endpoint.clone()));
                info
            }),
        };
        let blocked = result.as_ref().is_err_and(|e| !e.transient());
        if let Err(e) = &result {
            client = None;
            // A connection that went silent (sleep, another network) is not coming back.
            if *e == ConnectError::TimedOut {
                tunnel = None;
            }
        }
        let delay = backoff.delay(result.is_ok());
        if tx.send((generation, result)).await.is_err() || blocked {
            break;
        }
        sleep(delay).await;
    }
}

#[derive(Default, Clone, PartialEq, Debug)]
pub(super) enum ConnectionState {
    #[default]
    Connecting,
    Connected,
    Reconnecting,
    Blocked(ConnectError),
}

#[derive(Default)]
pub(super) struct Connection {
    pub project: Option<Site>,
    pub generation: u64,
    pub state: ConnectionState,
    /// Why the last attempt failed, until one succeeds.
    pub problem: Option<ConnectError>,
    pub info: Option<DaemonInfo>,
    pub events: Events,
    pub frozen_at: i64,
    /// The last daemon event sequence shown, so a restarted feed resumes after it.
    pub seen: i64,
}

impl Connection {
    /// The machine of the open project, when it is not this one.
    pub(super) fn host(&self) -> Option<&str> {
        self.project.as_ref().and_then(Site::host)
    }

    pub(super) fn select(&mut self, site: Site) {
        self.generation += 1;
        let changed = self.project.as_ref() != Some(&site);
        // Also when it is the same project: its way there may be another one.
        self.project = Some(site);
        self.problem = None;
        if changed {
            self.info = None;
            self.seen = 0;
            self.events.clear();
        }
        if self.state == ConnectionState::Connected {
            self.frozen_at = now();
        }
        if changed || self.state != ConnectionState::Connecting {
            let line = match self.host() {
                None => "Connecting to kaged".to_owned(),
                Some(host) => format!("Connecting to kaged on {host}"),
            };
            self.events.push(Level::Info, "connection", line);
        }
        self.state = ConnectionState::Connecting;
    }

    pub(super) fn accept(&mut self, (generation, result): Update) -> bool {
        if generation != self.generation {
            return false;
        }
        match result {
            Ok(info) => {
                self.problem = None;
                if self.state == ConnectionState::Connected && self.info.as_ref() == Some(&info) {
                    return false;
                }
                let old_pid = self.info.as_ref().map(|old| old.pid);
                let old_version = self.info.as_ref().map(|old| old.version.as_str());
                let replaced = self
                    .info
                    .as_ref()
                    .is_some_and(|old| old.pid != info.pid || old.version != info.version);
                if self.state != ConnectionState::Connected || replaced {
                    let place = self.host().map(|h| format!(" on {h}")).unwrap_or_default();
                    let notice = version_notice(
                        old_version,
                        &info.version,
                        env!("CARGO_PKG_VERSION"),
                        old_pid.is_none() || replaced,
                        self.host(),
                    );
                    self.events.push(
                        Level::Info,
                        "connection",
                        format!("Connected to kaged{place} · PID {}", info.pid),
                    );
                    if let Some((level, line)) = notice {
                        self.events.push(level, "connection", line);
                    }
                }
                self.info = Some(info);
                self.state = ConnectionState::Connected;
            }
            Err(e) => {
                let next = if e.transient() {
                    ConnectionState::Reconnecting
                } else {
                    ConnectionState::Blocked(e.clone())
                };
                let message = e.message(self.host());
                let repeated = self.host().is_none()
                    || self
                        .problem
                        .as_ref()
                        .is_some_and(|old| old.message(self.host()) == message);
                if self.state == next && repeated {
                    return false;
                }
                if self.state == ConnectionState::Connected {
                    self.frozen_at = now();
                }
                let line = match &e {
                    ConnectError::Remote(failure) => failure.line(),
                    _ => message,
                };
                let level = if e.transient() {
                    Level::Warning
                } else {
                    Level::Error
                };
                self.events.push(level, "connection", line);
                self.state = next;
                self.problem = Some(e);
            }
        }
        true
    }
}

/// Event-log warning when the daemon version changed or differs from this desktop build.
fn version_notice(
    old_version: Option<&str>,
    new_version: &str,
    app_version: &str,
    fresh_or_replaced: bool,
    host: Option<&str>,
) -> Option<(Level, String)> {
    fn show(v: &str) -> &str {
        if v.is_empty() { "unknown" } else { v }
    }
    let new_v = show(new_version);
    let advice = match host {
        None => "restart the app or daemon so both match".to_owned(),
        Some(host) => {
            format!("update the older one (the app here, or Kage on {host}) so both match")
        }
    };
    if let Some(old) = old_version.filter(|old| *old != new_version) {
        let old_v = show(old);
        let line = if new_version != app_version {
            format!(
                "kaged version changed from {old_v} to {new_v} (desktop is {app_version}); {advice}."
            )
        } else {
            format!("kaged version changed from {old_v} to {new_v}.")
        };
        return Some((Level::Warning, line));
    }
    if fresh_or_replaced && new_version != app_version {
        return Some((
            Level::Warning,
            format!("kaged {new_v} differs from desktop {app_version}; {advice}."),
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socket() -> Endpoint {
        Endpoint::Socket(PathBuf::new())
    }

    fn response(pid: u32) -> HelloResp {
        HelloResp {
            pid,
            version: "other".into(),
            data_dir: "/A".into(),
            protocol: PROTOCOL,
            ..Default::default()
        }
    }

    #[test]
    fn check_identity_not_package_version() {
        let a = Path::new("/A");
        assert_eq!(validate(a, socket(), response(5)).unwrap().version, "other");
        assert_eq!(
            validate(Path::new("/B"), socket(), response(5)),
            Err(ConnectError::WrongProject)
        );
        let mut h = response(5);
        h.protocol = 999;
        assert_eq!(
            validate(a, socket(), h),
            Err(ConnectError::Incompatible { server: 999 })
        );
    }

    #[test]
    fn offline_snapshot_recovery_and_late_results() {
        let mut c = Connection::default();
        let ok = |pid| validate(Path::new("/A"), socket(), response(pid));
        let site = |data: &str| Site::Local(data.into());
        c.select(site("/A"));
        assert!(c.accept((1, ok(1))));
        assert!(!c.accept((1, ok(1))));
        assert!(c.accept((1, Err(ConnectError::TimedOut))));
        assert_eq!(c.state, ConnectionState::Reconnecting);
        assert_eq!(c.info.as_ref().unwrap().pid, 1);
        assert!(!c.accept((1, Err(ConnectError::Unavailable))));
        assert!(c.accept((1, ok(2))));
        assert_eq!(c.info.as_ref().unwrap().pid, 2);
        assert_eq!(c.events.rows.len(), 6);
        c.select(site("/A"));
        assert!(c.info.is_some());
        assert_eq!(c.events.rows.len(), 7);
        c.select(site("/B"));
        assert!(!c.accept((1, ok(1))));
        assert!(!c.accept((2, Err(ConnectError::InvalidRecord))));
        assert!(c.info.is_none());
        assert_eq!(c.events.rows.len(), 1);
        assert!(c.accept((3, Err(ConnectError::WrongProject))));
        assert_eq!(
            c.state,
            ConnectionState::Blocked(ConnectError::WrongProject)
        );
    }

    #[test]
    fn version_notice_reports_changes_and_mismatches() {
        let (lvl, line) = version_notice(Some("1.0.0"), "2.0.0", "2.0.0", true, None)
            .expect("daemon version change must be logged");
        assert_eq!(lvl, Level::Warning);
        assert_eq!(line, "kaged version changed from 1.0.0 to 2.0.0.");

        let (lvl, line) = version_notice(Some("1.0.0"), "2.0.0", "1.5.0", true, None)
            .expect("daemon version change differing from app must be logged");
        assert_eq!(lvl, Level::Warning);
        assert!(
            line.contains("1.0.0") && line.contains("2.0.0") && line.contains("1.5.0"),
            "notice must include old, new, and app versions: {line}"
        );
        assert!(
            line.contains("restart"),
            "notice must include a remediation hint: {line}"
        );

        let (_, line) = version_notice(None, "1.0.0", "2.0.0", true, None)
            .expect("initial version mismatch must be logged");
        assert!(
            line.contains("1.0.0") && line.contains("2.0.0") && line.contains("restart"),
            "mismatch notice must include both versions and hint: {line}"
        );
        assert_eq!(
            version_notice(Some("1.0.0"), "1.0.0", "2.0.0", false, None),
            None,
            "same daemon recovering from a timeout must not repeat the mismatch warning"
        );
        assert_eq!(
            version_notice(Some("1.0.0"), "1.0.0", "1.0.0", true, None),
            None
        );

        let (_, line) = version_notice(None, "1.0.0", "2.0.0", true, Some("box"))
            .expect("a remote mismatch must be logged");
        assert!(line.contains("Kage on box"), "names the other side: {line}");

        let mut c = Connection::default();
        c.select(Site::Local("/A".into()));
        let with_version = |pid: u32, v: &str| {
            let mut h = response(pid);
            h.version = v.into();
            validate(Path::new("/A"), socket(), h)
        };
        assert!(c.accept((1, with_version(1, env!("CARGO_PKG_VERSION")))));
        assert!(c.accept((1, with_version(2, "9.9.9"))));
        let last = c.events.rows.back().expect("version warning row");
        assert_eq!(last.level, Level::Warning);
        assert!(
            last.message.contains(env!("CARGO_PKG_VERSION")) && last.message.contains("9.9.9"),
            "event log line must name both versions: {}",
            last.message
        );
    }

    #[test]
    fn capped_backoff_resets_after_hello() {
        let mut b = Backoff::default();
        assert_eq!(
            [false, false, false, false, false, false, true, false].map(|ok| b.delay(ok).as_secs()),
            [1, 2, 4, 8, 15, 15, 5, 1]
        );
    }
}

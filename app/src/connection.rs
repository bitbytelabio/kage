use std::{
    io,
    path::{Path, PathBuf},
    time::Duration,
};

use kage_rpc::{
    PROTOCOL,
    paths::{DaemonPaths, Record},
    v0::{HelloReq, HelloResp, bootstrap_client::BootstrapClient},
};
use tokio::{
    sync::mpsc,
    task::spawn_blocking,
    time::{sleep, timeout},
};
use tonic::transport::Channel;

use super::events::{Events, Level, now};

type Client = BootstrapClient<Channel>;
pub(super) type Update = (u64, Result<DaemonInfo, ConnectError>);

#[derive(Debug, PartialEq)]
pub(super) struct DaemonInfo {
    pub data: PathBuf,
    pub socket: PathBuf,
    pub pid: u32,
    pub version: String,
    pub protocol: u32,
    pub mode: String,
    pub started_at: i64,
    pub proxy_addr: String,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum ConnectError {
    Unavailable,
    TimedOut,
    InvalidRecord,
    WrongProject,
    Incompatible { server: u32 },
}

impl ConnectError {
    fn transient(self) -> bool {
        matches!(self, Self::Unavailable | Self::TimedOut)
    }

    pub(super) fn message(self) -> String {
        match self {
            Self::Unavailable => "kaged is unavailable.".into(),
            Self::TimedOut => "kaged did not respond within 3 seconds.".into(),
            Self::InvalidRecord => "Cannot read a valid daemon record for this project.".into(),
            Self::WrongProject => "The daemon belongs to a different project.".into(),
            Self::Incompatible { server } => {
                format!("Protocol mismatch: client {PROTOCOL}, server {server}.")
            }
        }
    }
}

fn validate(data: &Path, socket: PathBuf, hello: HelloResp) -> Result<DaemonInfo, ConnectError> {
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
        socket,
        pid: hello.pid,
        version: hello.version,
        protocol: hello.protocol,
        mode: hello.mode,
        started_at: hello.started_at,
        proxy_addr: hello.proxy_addr,
    })
}

async fn hello(
    client: &mut Client,
    data: &Path,
    socket: PathBuf,
) -> Result<DaemonInfo, ConnectError> {
    let response = client
        .hello(HelloReq {
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol: PROTOCOL,
        })
        .await
        .map_err(|_| ConnectError::Unavailable)?;
    validate(data, socket, response.into_inner())
}

async fn attach(data: &Path) -> Result<(Client, DaemonInfo), ConnectError> {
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
    let channel = kage_rpc::uds::connect(&record.socket)
        .await
        .map_err(|_| ConnectError::Unavailable)?;
    let mut client = Client::new(channel);
    let info = hello(&mut client, data, record.socket).await?;
    Ok((client, info))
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

pub(super) async fn monitor(data: PathBuf, generation: u64, tx: mpsc::Sender<Update>) {
    let mut channel: Option<(Client, PathBuf)> = None;
    let mut backoff = Backoff::default();
    loop {
        let result = timeout(Duration::from_secs(3), async {
            if let Some((client, socket)) = channel.as_mut() {
                hello(client, &data, socket.clone()).await
            } else {
                let (client, info) = attach(&data).await?;
                channel = Some((client, info.socket.clone()));
                Ok(info)
            }
        })
        .await
        .unwrap_or(Err(ConnectError::TimedOut));
        let blocked = result.as_ref().is_err_and(|e| !e.transient());
        if result.is_err() {
            channel = None;
        }
        let delay = backoff.delay(result.is_ok());
        if tx.send((generation, result)).await.is_err() || blocked {
            break;
        }
        sleep(delay).await;
    }
}

#[derive(Default, Clone, Copy, PartialEq, Debug)]
pub(super) enum ConnectionState {
    #[default]
    Connecting,
    Connected,
    Reconnecting,
    Blocked(ConnectError),
}

#[derive(Default)]
pub(super) struct Connection {
    pub project: Option<PathBuf>,
    pub generation: u64,
    pub state: ConnectionState,
    pub info: Option<DaemonInfo>,
    pub events: Events,
    pub frozen_at: i64,
    /// The last daemon event sequence shown, so a restarted feed resumes after it.
    pub seen: i64,
}

impl Connection {
    pub(super) fn select(&mut self, path: PathBuf) {
        self.generation += 1;
        let changed = self.project.as_ref() != Some(&path);
        if changed {
            self.project = Some(path);
            self.info = None;
            self.seen = 0;
            self.events.clear();
        }
        if self.state == ConnectionState::Connected {
            self.frozen_at = now();
        }
        if changed || self.state != ConnectionState::Connecting {
            self.events
                .push(Level::Info, "connection", "Connecting to kaged");
        }
        self.state = ConnectionState::Connecting;
    }

    pub(super) fn accept(&mut self, (generation, result): Update) -> bool {
        if generation != self.generation {
            return false;
        }
        let previous = self.state;
        match result {
            Ok(info) => {
                if previous == ConnectionState::Connected && self.info.as_ref() == Some(&info) {
                    return false;
                }
                if previous != ConnectionState::Connected
                    || self.info.as_ref().is_none_or(|old| old.pid != info.pid)
                {
                    self.events.push(
                        Level::Info,
                        "connection",
                        format!("Connected to kaged · PID {}", info.pid),
                    );
                }
                self.info = Some(info);
                self.state = ConnectionState::Connected;
            }
            Err(e) => {
                let next = if e.transient() {
                    ConnectionState::Reconnecting
                } else {
                    ConnectionState::Blocked(e)
                };
                if previous == next {
                    return false;
                }
                if previous == ConnectionState::Connected {
                    self.frozen_at = now();
                }
                self.events.push(
                    if e.transient() {
                        Level::Warning
                    } else {
                        Level::Error
                    },
                    "connection",
                    e.message(),
                );
                self.state = next;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(
            validate(a, PathBuf::new(), response(5)).unwrap().version,
            "other"
        );
        assert_eq!(
            validate(Path::new("/B"), PathBuf::new(), response(5)),
            Err(ConnectError::WrongProject)
        );
        let mut h = response(5);
        h.protocol = 999;
        assert_eq!(
            validate(a, PathBuf::new(), h),
            Err(ConnectError::Incompatible { server: 999 })
        );
    }

    #[test]
    fn offline_snapshot_recovery_and_late_results() {
        let mut c = Connection::default();
        let ok = |pid| validate(Path::new("/A"), PathBuf::new(), response(pid));
        c.select("/A".into());
        assert!(c.accept((1, ok(1))));
        assert!(!c.accept((1, ok(1))));
        assert!(c.accept((1, Err(ConnectError::TimedOut))));
        assert_eq!(c.state, ConnectionState::Reconnecting);
        assert_eq!(c.info.as_ref().unwrap().pid, 1);
        assert!(!c.accept((1, Err(ConnectError::Unavailable))));
        assert!(c.accept((1, ok(2))));
        assert_eq!(c.info.as_ref().unwrap().pid, 2);
        assert_eq!(c.events.rows.len(), 4);
        c.select("/A".into());
        assert!(c.info.is_some());
        assert_eq!(c.events.rows.len(), 5);
        c.select("/B".into());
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
    fn capped_backoff_resets_after_hello() {
        let mut b = Backoff::default();
        assert_eq!(
            [false, false, false, false, false, false, true, false].map(|ok| b.delay(ok).as_secs()),
            [1, 2, 4, 8, 15, 15, 5, 1]
        );
    }
}

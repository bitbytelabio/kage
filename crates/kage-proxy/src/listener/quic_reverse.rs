//! Reverse QUIC listener: clients talk HTTP/3 to kage as if it were `target`; every flow goes
//! through the MITM proxy's [`kage_engine::Proxy::serve_quic`] (QUIC that is not interceptable
//! HTTP/3 is relayed to the target unchanged).

use std::collections::HashMap;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use kage_engine::{Headers, QuicClientIo, QuicOutcome, QuicResolveFn};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::socks5::normalize_bind_addr;
use crate::error::{Error, Result};
use crate::net::{DialError, Udp4ResolverFn};
use crate::store::Traffic;

/// A client session without datagrams for this long is dropped.
pub const DEFAULT_QUIC_REVERSE_IDLE: Duration = Duration::from_secs(60);
/// Maximum concurrent client UDP sessions tracked by a reverse QUIC listener.
const MAX_QUIC_REVERSE_SESSIONS: usize = 1024;

/// Settings of [`Traffic::start_quic_reverse`].
#[derive(Debug, Clone)]
pub struct QuicReverseConfig {
    /// UDP listen address, e.g. `127.0.0.1:4433`.
    pub listen: String,
    /// The origin clients reach through the listener (`https://host[:port]`).
    pub target: String,
}

pub(crate) struct QuicReverseServer {
    stop: CancellationToken,
    tasks: super::Tasks,
}

impl QuicReverseServer {
    pub(crate) fn close(&self) {
        self.stop.cancel();
    }
}

const FLOW_QUEUE_CAP: usize = 512;

struct Session {
    id: u64,
    tx: mpsc::Sender<Bytes>,
    last: Instant,
}

type Sessions = Arc<Mutex<HashMap<SocketAddr, Session>>>;

fn lock(s: &Sessions) -> std::sync::MutexGuard<'_, HashMap<SocketAddr, Session>> {
    s.lock().expect("QUIC reverse lock holders never panic")
}

/// `host:port` of an `https://` target URL.
fn target_authority(target: &str) -> Option<String> {
    let u = url::Url::parse(target.trim()).ok()?;
    if u.scheme() != "https" {
        return None;
    }
    let host = u.host_str()?;
    let port = u.port_or_known_default()?;
    Some(if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

impl Traffic {
    /// Starts the reverse QUIC listener; returns its bound address.
    pub async fn start_quic_reverse(self: &Arc<Self>, cfg: QuicReverseConfig) -> Result<String> {
        let listen_err = |source| Error::ListenQuicReverse {
            addr: cfg.listen.clone(),
            source,
        };
        let authority = target_authority(&cfg.target).ok_or_else(|| {
            listen_err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("target {:?} is not an https URL", cfg.target),
            ))
        })?;
        let sock = UdpSocket::bind(normalize_bind_addr(&cfg.listen))
            .await
            .map_err(listen_err)?;
        let local = sock.local_addr()?;
        let stop = CancellationToken::new();
        {
            let mut guard = self
                .quic_reverse
                .lock()
                .expect("QUIC reverse lock holders never panic");
            if guard.is_some() {
                return Err(Error::QuicReverseAlreadyRunning);
            }
            let srv = Arc::new(QuicReverseServer {
                stop: stop.clone(),
                tasks: super::Tasks::default(),
            });
            let sock = Arc::new(sock);
            srv.tasks.watch(&sock);
            srv.tasks.push(tokio::spawn(serve(
                Arc::clone(&self.proxy),
                Arc::downgrade(self),
                sock,
                local,
                authority,
                stop,
            )));
            *guard = Some(srv);
        }
        Ok(local.to_string())
    }

    /// Stops the QUIC reverse listener and waits until its address is free; `false` when none
    /// ran.
    pub async fn stop_quic_reverse(&self) -> bool {
        let Some(srv) = self
            .quic_reverse
            .lock()
            .expect("QUIC reverse lock holders never panic")
            .take()
        else {
            return false;
        };
        srv.close();
        srv.tasks.join().await;
        true
    }
}

async fn serve(
    proxy: Arc<kage_engine::Proxy>,
    t: std::sync::Weak<Traffic>,
    sock: Arc<UdpSocket>,
    local: SocketAddr,
    authority: String,
    stop: CancellationToken,
) {
    let sessions: Sessions = Arc::new(Mutex::new(HashMap::new()));
    let mut next_id = 1u64;
    let (out_tx, mut out_rx) = mpsc::channel::<(Bytes, SocketAddr)>(2048);
    let writer = Arc::clone(&sock);
    let writer_stop = stop.clone();
    tokio::spawn(async move {
        loop {
            let Some((b, to)) = (tokio::select! {
                biased;
                () = writer_stop.cancelled() => None,
                msg = out_rx.recv() => msg,
            }) else {
                return;
            };
            let _ = writer.send_to(&b, to).await;
        }
    });
    let mut buf = vec![0u8; 65_535];
    let mut sweep = tokio::time::interval(Duration::from_secs(5));
    loop {
        let (n, src) = tokio::select! {
            () = stop.cancelled() => {
                lock(&sessions).clear();
                return;
            }
            _ = sweep.tick() => {
                let now = Instant::now();
                lock(&sessions).retain(|_, s| now.duration_since(s.last) < DEFAULT_QUIC_REVERSE_IDLE);
                continue;
            }
            r = sock.recv_from(&mut buf) => match r {
                Ok(pair) => pair,
                Err(_) => continue,
            },
        };
        let d = Bytes::copy_from_slice(&buf[..n]);
        let mut map = lock(&sessions);
        if let Some(s) = map.get_mut(&src) {
            match s.tx.try_send(d.clone()) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {
                    s.last = Instant::now();
                    continue;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        if map.len() >= MAX_QUIC_REVERSE_SESSIONS {
            let now = Instant::now();
            map.retain(|_, s| now.duration_since(s.last) < DEFAULT_QUIC_REVERSE_IDLE);
            if map.len() >= MAX_QUIC_REVERSE_SESSIONS {
                continue;
            }
        }
        let (tx, rx) = mpsc::channel(FLOW_QUEUE_CAP);
        let _ = tx.try_send(d);
        let id = next_id;
        next_id = next_id.wrapping_add(1);
        map.insert(
            src,
            Session {
                id,
                tx,
                last: Instant::now(),
            },
        );
        drop(map);
        let out = out_tx.clone();
        let reply_sessions = Arc::clone(&sessions);
        let reply: Arc<dyn Fn(Bytes) + Send + Sync> = Arc::new(move |b| {
            if let Some(s) = lock(&reply_sessions).get_mut(&src).filter(|s| s.id == id) {
                s.last = Instant::now();
            }
            let _ = out.try_send((b, src));
        });
        let proxy = Arc::clone(&proxy);
        let authority = authority.clone();
        let sessions = Arc::clone(&sessions);
        let sess_stop = stop.clone();
        let t = t.clone();
        tokio::spawn(async move {
            let resolve = proxy.udp_resolver(authority.clone());
            let outcome = tokio::select! {
                biased;
                () = sess_stop.cancelled() => None,
                o = proxy.serve_quic(
                    src,
                    local,
                    authority,
                    Headers::new(),
                    Arc::clone(&resolve),
                    QuicClientIo {
                        rx,
                        tx: Arc::clone(&reply),
                    },
                ) => Some(o),
            };
            if let Some(QuicOutcome::Opaque { buffered, rx }) = outcome {
                let resolved = tokio::select! {
                    biased;
                    () = sess_stop.cancelled() => None,
                    r = resolve() => r.ok(),
                };
                if let Some(addrs) = resolved {
                    let bind = |s: &UdpSocket| match t.upgrade() {
                        Some(t) => t.bind_upstream_udp(s),
                        None => Ok(()),
                    };
                    tokio::select! {
                        biased;
                        () = sess_stop.cancelled() => {}
                        () = relay_opaque(&addrs, buffered, rx, reply, DEFAULT_QUIC_REVERSE_IDLE, &bind) => {}
                    }
                }
            }
            let mut map = lock(&sessions);
            if map.get(&src).is_some_and(|s| s.id == id) {
                map.remove(&src);
            }
        });
    }
}

/// Relays a flow kage does not intercept: `buffered` then `rx` to the first of `addrs`, and
/// replies back through `reply`, until neither side sent anything for `idle`.
pub(crate) async fn relay_opaque(
    addrs: &[SocketAddr],
    buffered: Vec<Bytes>,
    mut rx: mpsc::Receiver<Bytes>,
    reply: Arc<dyn Fn(Bytes) + Send + Sync>,
    idle: Duration,
    bind: &(dyn Fn(&UdpSocket) -> std::io::Result<()> + Send + Sync),
) {
    let Some(target) = addrs.first().copied() else {
        return;
    };
    let local: SocketAddr = if target.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let Ok(up) = UdpSocket::bind(local).await else {
        return;
    };
    if crate::net_rules::binds_to_tun_if(target) && bind(&up).is_err() {
        return;
    }
    if up.connect(target).await.is_err() {
        return;
    }
    for d in buffered {
        let _ = up.send(&d).await;
    }
    let mut buf = vec![0u8; 65_535];
    loop {
        tokio::select! {
            d = rx.recv() => match d {
                Some(d) => { let _ = up.send(&d).await; }
                None => return,
            },
            r = up.recv(&mut buf) => match r {
                Ok(n) => reply(Bytes::copy_from_slice(&buf[..n])),
                Err(_) => return,
            },
            () = tokio::time::sleep(idle) => return,
        }
    }
}

/// Where a UDP flow to `dst` may go: the configured resolver `dial` (its gate maps to
/// [`kage_engine::ProxyError::Blocked`]), else the proxy's UDP resolver.
pub(crate) fn flow_resolver(
    dial: Option<&Udp4ResolverFn>,
    proxy: &kage_engine::Proxy,
    dst: SocketAddrV4,
) -> QuicResolveFn {
    let Some(f) = dial.cloned() else {
        return proxy.udp_resolver(dst.to_string());
    };
    Arc::new(move || {
        let f = Arc::clone(&f);
        Box::pin(async move {
            match f(crate::net::CancellationToken::new(), dst.to_string()).await {
                Ok(addr) => Ok(vec![SocketAddr::V4(addr)]),
                Err(DialError::Blocked(code)) => Err(kage_engine::ProxyError::Blocked {
                    message: code.clone(),
                    code,
                }),
                Err(err) => Err(kage_engine::ProxyError::UpstreamDial(format!(
                    "dial udp {dst}: {err}"
                ))),
            }
        })
    })
}

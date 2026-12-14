//! Local-process capture (`kage run`, Linux): the command runs in its own user and network
//! namespace whose only route is a TUN device; `kage` relays that device's IP packets over a
//! Unix socket into this listener's netstack. Packets are framed with a 2-byte big-endian
//! length.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use crate::error::{Error, Result};
use crate::listener::netstack::{self, FlowOwner, StackHost};
use crate::listener::socks5::{DEFAULT_SOCKS5_MAX_CONCURRENT, wait_stop};
use crate::net::{DialFn, Udp4ResolverFn};
use crate::pace::Pacer;
use crate::store::Traffic;

/// The namespace's gateway: DNS to it is forwarded, `http://` to it serves the CA page.
pub const LOCAL_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 85, 1);
/// The address of the namespace's TUN device.
pub const LOCAL_ADDRESS: &str = "10.0.85.2/24";
const LOCAL_MTU: usize = 1500;
/// How long the socket waits for `kage run` to connect.
const CONNECT_WAIT: Duration = Duration::from_secs(30);
/// Most `kage run` captures open at once.
pub const MAX_LOCAL_CAPTURES: usize = 16;
/// How long flows outlive the connection, so ones still in the tunnel peek get recorded.
const LOCAL_EXIT_DRAIN: Duration =
    kage_engine::TUNNEL_PEEK_TIMEOUT.saturating_add(Duration::from_secs(1));

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// One `kage run` capture: its socket, the session tag its exchanges carry, and where DNS goes.
#[derive(Debug, Clone)]
pub struct LocalConfig {
    pub socket: PathBuf,
    pub tag: String,
    pub dns_upstream: SocketAddr,
}

pub(crate) struct LocalServer {
    t: Weak<Traffic>,
    pacer: Arc<dyn Pacer>,
    sem: Arc<Semaphore>,
    stop_tx: watch::Sender<bool>,
    cfg: LocalConfig,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    draining: AtomicBool,
    closed: AtomicBool,
    done: Notify,
    /// UDP flows (DNS, QUIC) running now: the drain waits for them too.
    udp: Arc<std::sync::atomic::AtomicUsize>,
}

struct FinishGuard {
    srv: Arc<LocalServer>,
    t: Weak<Traffic>,
    id: u64,
}

impl Drop for FinishGuard {
    fn drop(&mut self) {
        if let Some(tr) = self.t.upgrade() {
            tr.local
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.id);
        }
        self.srv.close();
    }
}

impl LocalServer {
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.stop_tx.send(true);
        for t in self
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            t.abort();
        }
        let _ = std::fs::remove_file(&self.cfg.socket);
        self.done.notify_waiters();
    }

    async fn drain_and_close(self: &Arc<Self>, t: &Weak<Traffic>, id: u64) {
        if !self.draining.swap(true, Ordering::AcqRel) {
            let srv = Arc::clone(self);
            let t = t.clone();
            // Spawn the drain loop detached so cancelling the caller (e.g. a dropped
            // `net.local_close` RPC) cannot skip cleanup and deadlock `relay` or retries.
            tokio::spawn(async move {
                let _guard = FinishGuard {
                    srv: Arc::clone(&srv),
                    t,
                    id,
                };
                let _ = std::fs::remove_file(&srv.cfg.socket);
                let mut stop = srv.stop_tx.subscribe();
                let deadline = tokio::time::Instant::now() + LOCAL_EXIT_DRAIN;
                // Brief grace so packets already queued in the Unix socket spawn their flow task,
                // then wait up to `LOCAL_EXIT_DRAIN` until active flows finish recording.
                let min_grace = tokio::time::Instant::now() + Duration::from_millis(50);
                loop {
                    if *stop.borrow() {
                        break;
                    }
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    if now >= min_grace
                        && srv.sem.available_permits() >= DEFAULT_SOCKS5_MAX_CONCURRENT
                        && srv.udp.load(Ordering::Acquire) == 0
                    {
                        break;
                    }
                    let step = (deadline - now).min(Duration::from_millis(25));
                    tokio::select! {
                        () = wait_stop(&mut stop) => break,
                        () = tokio::time::sleep(step) => {}
                    }
                }
            });
        }
        let notified = self.done.notified();
        tokio::pin!(notified);
        // Registered before the check: `close` wakes only waiters already registered.
        notified.as_mut().enable();
        if !self.closed.load(Ordering::Acquire) {
            notified.await;
        }
    }
}

impl StackHost for LocalServer {
    fn traffic(&self) -> &Weak<Traffic> {
        &self.t
    }

    fn pacer(&self) -> &Arc<dyn Pacer> {
        &self.pacer
    }

    fn sem(&self) -> &Arc<Semaphore> {
        &self.sem
    }

    fn stop(&self) -> watch::Receiver<bool> {
        self.stop_tx.subscribe()
    }

    fn udp_active(&self) -> Option<&Arc<std::sync::atomic::AtomicUsize>> {
        Some(&self.udp)
    }

    fn mitm(&self) -> bool {
        true
    }

    fn dial_context(&self) -> Option<DialFn> {
        self.t
            .upgrade()
            .map(|t| t.routed_dialer(crate::net::direct_dialer()))
    }

    fn dial_context_udp(&self) -> Option<Udp4ResolverFn> {
        None
    }

    fn service_addr(&self) -> Option<Ipv4Addr> {
        Some(LOCAL_GATEWAY)
    }

    fn dns_upstream(&self) -> Option<SocketAddr> {
        Some(self.cfg.dns_upstream)
    }

    fn owner(&self, _src: SocketAddrV4) -> Option<FlowOwner> {
        Some(FlowOwner {
            tag: format!("local:{}", self.cfg.tag),
            stop: self.stop_tx.subscribe(),
        })
    }
}

impl Traffic {
    /// Listens on `cfg.socket` (0600) for one `kage run` connection and serves its packets;
    /// returns the capture's id. It ends when the connection does (or none comes in 30 s).
    pub async fn start_local(self: &Arc<Self>, cfg: LocalConfig) -> Result<u64> {
        use std::os::unix::fs::PermissionsExt as _;
        let io = |what: &str, e: std::io::Error| Error::Local(format!("{what}: {e}"));
        let full = || {
            Error::Local(format!(
                "too many `kage run` captures open (max {MAX_LOCAL_CAPTURES})"
            ))
        };
        if self.local.lock().unwrap_or_else(|e| e.into_inner()).len() >= MAX_LOCAL_CAPTURES {
            return Err(full());
        }
        let _ = std::fs::remove_file(&cfg.socket);
        let listener = UnixListener::bind(&cfg.socket).map_err(|e| io("bind", e))?;
        std::fs::set_permissions(&cfg.socket, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| io("chmod", e))?;
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let (stop_tx, _) = watch::channel(false);
        let srv = Arc::new(LocalServer {
            t: Arc::downgrade(self),
            pacer: Arc::clone(&self.pacer),
            sem: Arc::new(Semaphore::new(DEFAULT_SOCKS5_MAX_CONCURRENT)),
            stop_tx,
            cfg,
            tasks: Mutex::new(Vec::new()),
            draining: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            done: Notify::new(),
            udp: Arc::default(),
        });
        let mut local = self.local.lock().unwrap_or_else(|e| e.into_inner());
        if local.len() >= MAX_LOCAL_CAPTURES {
            let _ = std::fs::remove_file(&srv.cfg.socket);
            return Err(full());
        }
        let stack = match netstack::spawn(Arc::clone(&srv) as Arc<dyn StackHost>, LOCAL_MTU) {
            Ok(s) => s,
            Err(e) => {
                let _ = std::fs::remove_file(&srv.cfg.socket);
                return Err(io("netstack", e));
            }
        };
        let mut tasks = stack.tasks;
        tasks.push(tokio::spawn(relay(
            Arc::downgrade(self),
            id,
            Arc::clone(&srv),
            listener,
            stack.ingress,
            stack.egress,
        )));
        *srv.tasks.lock().unwrap_or_else(|e| e.into_inner()) = tasks;
        local.insert(id, srv);
        Ok(id)
    }

    /// Ends capture `id` immediately; `false` when it is not running.
    pub fn stop_local(&self, id: u64) -> bool {
        let srv = self
            .local
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        srv.map(|s| s.close()).is_some()
    }

    /// Ends capture `id` after draining active in-flight flows (up to `LOCAL_EXIT_DRAIN`) so
    /// exchanges still finishing when `kage run` exits are recorded before teardown.
    pub async fn stop_local_drain(self: &Arc<Self>, id: u64) -> bool {
        let srv = self
            .local
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned();
        let Some(srv) = srv else {
            return false;
        };
        srv.drain_and_close(&Arc::downgrade(self), id).await;
        true
    }
}

/// Serves the one connection: framed packets both ways until either side ends.
async fn relay(
    t: Weak<Traffic>,
    id: u64,
    srv: Arc<LocalServer>,
    listener: UnixListener,
    ingress: mpsc::Sender<Vec<u8>>,
    mut egress: mpsc::Receiver<Vec<u8>>,
) {
    let mut stop = srv.stop_tx.subscribe();
    let conn = tokio::select! {
        () = wait_stop(&mut stop) => None,
        r = tokio::time::timeout(CONNECT_WAIT, listener.accept()) => r.ok().and_then(Result::ok),
    };
    if let Some((conn, _)) = conn {
        let (mut rd, mut wr) = conn.into_split();
        let read = async {
            let mut len = [0u8; 2];
            loop {
                if rd.read_exact(&mut len).await.is_err() {
                    return;
                }
                let mut p = vec![0u8; usize::from(u16::from_be_bytes(len))];
                if rd.read_exact(&mut p).await.is_err() {
                    return;
                }
                let _ = ingress.try_send(p);
            }
        };
        let write = async {
            while let Some(p) = egress.recv().await {
                let Ok(len) = u16::try_from(p.len()) else {
                    continue;
                };
                let mut frame = Vec::with_capacity(p.len() + 2);
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(&p);
                if wr.write_all(&frame).await.is_err() {
                    return;
                }
            }
        };
        tokio::select! {
            () = read => {}
            () = write => {}
            () = wait_stop(&mut stop) => {}
        }
    }
    srv.drain_and_close(&t, id).await;
}

/// The `Traffic` slot of running captures, by id.
pub(crate) type LocalServers = Mutex<HashMap<u64, Arc<LocalServer>>>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TrafficOptions;

    #[tokio::test]
    async fn cancelling_winning_drain_and_close_still_completes_for_waiters() {
        let dir = std::env::temp_dir().join(format!(
            "kage-local-drain-{}-{}",
            std::process::id(),
            crate::store::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        let (stop_tx, _) = watch::channel(false);
        let id = 42u64;
        let srv = Arc::new(LocalServer {
            t: Arc::downgrade(&tr),
            pacer: Arc::clone(&tr.pacer),
            sem: Arc::new(Semaphore::new(DEFAULT_SOCKS5_MAX_CONCURRENT)),
            stop_tx,
            cfg: LocalConfig {
                socket: dir.join("unused.sock"),
                tag: "t".into(),
                dns_upstream: "127.0.0.1:53".parse().expect("sa"),
            },
            tasks: Mutex::new(Vec::new()),
            draining: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            done: Notify::new(),
            udp: Arc::default(),
        });
        tr.local
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, Arc::clone(&srv));

        // Start winning drain_and_close and immediately cancel it while inside min_grace.
        let srv1 = Arc::clone(&srv);
        let weak = Arc::downgrade(&tr);
        let cancelled =
            tokio::time::timeout(Duration::from_millis(10), srv1.drain_and_close(&weak, id)).await;
        assert!(cancelled.is_err(), "winner cancelled during drain grace");

        // A second waiter (like `relay` or a retried `net.local_close`) must complete without deadlocking.
        tokio::time::timeout(Duration::from_secs(2), srv.drain_and_close(&weak, id))
            .await
            .expect("second waiter must not deadlock");
        assert!(srv.closed.load(Ordering::Acquire));
        assert!(
            !tr.local
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&id)
        );

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

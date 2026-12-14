//! TUN mode: a TUN device whose IPv4 packets go through the userspace netstack, so whatever the
//! OS routes into it (a user's traffic by policy routing on Linux, a range on macOS) is
//! recorded like transparent-proxy traffic. Needs root to create the device.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use crate::error::{Error, Result};
use crate::listener::netstack::{self, FlowOwner, StackHost};
use crate::listener::socks5::{DEFAULT_SOCKS5_MAX_CONCURRENT, wait_stop};
use crate::net::{DialFn, Udp4ResolverFn};
use crate::pace::Pacer;
use crate::store::Traffic;

/// A TUN device to create: its name (empty: the OS picks; macOS names are `utunN`), its
/// address with prefix, and MTU.
#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: String,
    /// `ADDR/PREFIX`, default `10.0.86.1/24`.
    pub cidr: String,
    pub mtu: u16,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            cidr: "10.0.86.1/24".to_owned(),
            mtu: 1500,
        }
    }
}

/// Lifecycle slot of `Traffic::tun` preventing concurrent `start_tun` TOCTOU races.
#[derive(Default)]
pub(crate) enum TunSlot {
    #[default]
    Stopped,
    Starting,
    Running(Arc<TunServer>),
}

impl TunSlot {
    #[cfg(target_os = "macos")]
    pub(crate) fn running(&self) -> Option<&Arc<TunServer>> {
        match self {
            Self::Running(s) => Some(s),
            Self::Stopped | Self::Starting => None,
        }
    }

    pub(crate) fn take_running(&mut self) -> Option<Arc<TunServer>> {
        match std::mem::replace(self, Self::Stopped) {
            Self::Running(s) => Some(s),
            other => {
                *self = other;
                None
            }
        }
    }
}

struct StartGuard<'a> {
    traffic: &'a Traffic,
    committed: bool,
}

impl Drop for StartGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let mut slot = self.traffic.tun.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(*slot, TunSlot::Starting) {
                *slot = TunSlot::Stopped;
            }
        }
    }
}

pub(crate) struct TunServer {
    t: Weak<Traffic>,
    pacer: Arc<dyn Pacer>,
    sem: Arc<Semaphore>,
    stop_tx: watch::Sender<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// The default interface upstream sockets are bound to: a route into the device must not
    /// carry kage's own dials back into it. Stored atomically so interface changes refresh cleanly.
    #[cfg(target_os = "macos")]
    bound_if: Arc<std::sync::atomic::AtomicU32>,
    #[cfg(target_os = "macos")]
    tun_name: Arc<str>,
}

impl TunServer {
    /// The interface-bound dialer kage's own dials take while the device runs.
    #[cfg(target_os = "macos")]
    pub(crate) fn bound_dial(&self) -> DialFn {
        bound_dialer(Arc::clone(&self.bound_if), Arc::clone(&self.tun_name))
    }

    pub(crate) fn close(&self) {
        let _ = self.stop_tx.send(true);
        #[cfg(target_os = "macos")]
        if let Some(t) = self.t.upgrade() {
            t.proxy.set_direct_tcp_dialer(None);
            t.proxy.set_allow_tunnel_h3(true);
        }
        for t in self
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            t.abort();
        }
    }
}

impl StackHost for TunServer {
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

    fn mitm(&self) -> bool {
        true
    }

    #[cfg(not(target_os = "macos"))]
    fn dial_context(&self) -> Option<DialFn> {
        self.t
            .upgrade()
            .map(|t| t.routed_dialer(crate::net::direct_dialer()))
    }

    #[cfg(target_os = "macos")]
    fn dial_context(&self) -> Option<DialFn> {
        self.t.upgrade().map(|t| {
            t.routed_dialer(bound_dialer(
                Arc::clone(&self.bound_if),
                Arc::clone(&self.tun_name),
            ))
        })
    }

    /// The MITM's upstream QUIC endpoint is not interface-bound: QUIC is relayed as is.
    #[cfg(target_os = "macos")]
    fn quic_mitm(&self) -> bool {
        false
    }

    #[cfg(target_os = "macos")]
    fn bind_udp(&self, s: &tokio::net::UdpSocket) -> io::Result<()> {
        use std::os::fd::AsFd as _;
        // The device carries IPv4 only: an IPv6 socket keeps the system route.
        if s.local_addr()?.is_ipv6() {
            return Ok(());
        }
        // A stale lookup is redone in the background: this runs on async workers.
        let idx = current_bound_if(&self.bound_if, &self.tun_name, true)?;
        match kage_sys::route::bind_ipv4_to_ifindex(s.as_fd(), idx) {
            Ok(()) => Ok(()),
            Err(_) => {
                let fresh = refresh_bound_if(&self.bound_if, &self.tun_name)?;
                kage_sys::route::bind_ipv4_to_ifindex(s.as_fd(), fresh)
            }
        }
    }

    fn dial_context_udp(&self) -> Option<Udp4ResolverFn> {
        None
    }

    fn service_addr(&self) -> Option<Ipv4Addr> {
        None
    }

    fn dns_upstream(&self) -> Option<SocketAddr> {
        None
    }

    fn owner(&self, _src: SocketAddrV4) -> Option<FlowOwner> {
        Some(FlowOwner {
            tag: "tun:tun".to_owned(),
            stop: self.stop_tx.subscribe(),
        })
    }
}

/// When the bound interface was last looked up (unix seconds): binding a socket to an interface
/// that went down succeeds silently, so a lookup older than [`BOUND_IF_TTL_SECS`] is redone.
#[cfg(target_os = "macos")]
static BOUND_IF_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(target_os = "macos")]
const BOUND_IF_TTL_SECS: u64 = 15;

#[cfg(target_os = "macos")]
fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The bound interface. Past its TTL it is rechecked: in the background with `background`
/// (the caller is on an async worker; the current one is used meanwhile), else in place.
#[cfg(target_os = "macos")]
fn current_bound_if(
    slot: &Arc<std::sync::atomic::AtomicU32>,
    tun_name: &Arc<str>,
    background: bool,
) -> io::Result<std::num::NonZeroU32> {
    use std::sync::atomic::Ordering;
    let Some(idx) = std::num::NonZeroU32::new(slot.load(Ordering::Relaxed)) else {
        return refresh_bound_if(slot, tun_name);
    };
    let at = BOUND_IF_AT.load(Ordering::Relaxed);
    if unix_secs().saturating_sub(at) < BOUND_IF_TTL_SECS {
        return Ok(idx);
    }
    if !background {
        return recheck_bound_if(slot, tun_name, idx);
    }
    // One recheck at a time: whoever moves the timestamp runs it.
    if BOUND_IF_AT
        .compare_exchange(at, unix_secs(), Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
        && let Ok(rt) = tokio::runtime::Handle::try_current()
    {
        let (slot, tun_name) = (Arc::clone(slot), Arc::clone(tun_name));
        rt.spawn_blocking(move || recheck_bound_if(&slot, &tun_name, idx));
    }
    Ok(idx)
}

/// Keeps `idx` while it is usable (a new lookup could pick another interface once the TUN's
/// routes cover the probe targets); else looks one up again.
#[cfg(target_os = "macos")]
fn recheck_bound_if(
    slot: &std::sync::atomic::AtomicU32,
    tun_name: &str,
    idx: std::num::NonZeroU32,
) -> io::Result<std::num::NonZeroU32> {
    if kage_sys::route::ifindex_usable(idx) {
        BOUND_IF_AT.store(unix_secs(), std::sync::atomic::Ordering::Relaxed);
        return Ok(idx);
    }
    refresh_bound_if(slot, tun_name)
}

#[cfg(target_os = "macos")]
fn refresh_bound_if(
    slot: &std::sync::atomic::AtomicU32,
    tun_name: &str,
) -> io::Result<std::num::NonZeroU32> {
    let idx = kage_sys::route::default_ipv4_ifindex_excluding(Some(tun_name))?;
    slot.store(idx.get(), std::sync::atomic::Ordering::Relaxed);
    BOUND_IF_AT.store(unix_secs(), std::sync::atomic::Ordering::Relaxed);
    Ok(idx)
}

/// [`current_bound_if`] / [`refresh_bound_if`] off the async workers (`getifaddrs` and route
/// probes block).
#[cfg(target_os = "macos")]
async fn bound_if_blocking(
    slot: &Arc<std::sync::atomic::AtomicU32>,
    tun_name: &Arc<str>,
    refresh: bool,
) -> io::Result<std::num::NonZeroU32> {
    let (slot, tun_name) = (Arc::clone(slot), Arc::clone(tun_name));
    tokio::task::spawn_blocking(move || {
        if refresh {
            refresh_bound_if(&slot, &tun_name)
        } else {
            current_bound_if(&slot, &tun_name, false)
        }
    })
    .await
    .map_err(io::Error::other)?
}

/// Dials `addr`: an IPv4 address outside loopback over a socket bound to `bound_if`
/// (refreshing the interface once on interface/route errors, e.g. a Wi-Fi/VPN switch);
/// loopback and IPv6 (the device is IPv4-only, so neither routes into it) as usual.
#[cfg(target_os = "macos")]
async fn connect_bound_v4(
    addr: &str,
    bound_if: &Arc<std::sync::atomic::AtomicU32>,
    tun_name: &Arc<str>,
) -> io::Result<tokio::net::TcpStream> {
    use std::os::fd::AsFd as _;
    let all: Vec<SocketAddr> = tokio::net::lookup_host(addr).await?.collect();
    let (addrs, plain): (Vec<SocketAddr>, Vec<SocketAddr>) = all
        .into_iter()
        .partition(|&a| crate::net_rules::binds_to_tun_if(a));
    if addrs.is_empty() {
        let mut last = io::Error::new(io::ErrorKind::NotFound, format!("dial {addr}: no address"));
        for a in plain {
            match tokio::net::TcpStream::connect(a).await {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        return Err(last);
    }
    let try_with = async |idx: std::num::NonZeroU32| -> io::Result<tokio::net::TcpStream> {
        let mut last = io::Error::new(
            io::ErrorKind::NotFound,
            format!("dial {addr}: no IPv4 address"),
        );
        for &a in &addrs {
            let attempt = async {
                let s = tokio::net::TcpSocket::new_v4()?;
                kage_sys::route::bind_ipv4_to_ifindex(s.as_fd(), idx)?;
                s.connect(a).await
            };
            match attempt.await {
                Ok(stream) => return Ok(stream),
                Err(e) => last = e,
            }
        }
        Err(last)
    };
    let idx = bound_if_blocking(bound_if, tun_name, false).await?;
    match try_with(idx).await {
        Ok(stream) => Ok(stream),
        Err(first_err) => {
            if let Ok(fresh) = bound_if_blocking(bound_if, tun_name, true).await
                && fresh != idx
            {
                try_with(fresh).await
            } else {
                Err(first_err)
            }
        }
    }
}

/// Dials like [`crate::net::direct_dialer`], over IPv4 sockets bound to `bound_if`.
#[cfg(target_os = "macos")]
fn bound_dialer(bound_if: Arc<std::sync::atomic::AtomicU32>, tun_name: Arc<str>) -> DialFn {
    use crate::net::{BoxConn, CancellationToken, DIRECT_DIAL_TIMEOUT, DialError};
    Arc::new(
        move |cancel: CancellationToken, _network: String, addr: String| {
            let bound_if = Arc::clone(&bound_if);
            let tun_name = Arc::clone(&tun_name);
            Box::pin(async move {
                let connect = connect_bound_v4(&addr, &bound_if, &tun_name);
                tokio::select! {
                    () = cancel.cancelled() => Err(DialError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        format!("dial {addr}: cancelled"),
                    ))),
                    res = tokio::time::timeout(DIRECT_DIAL_TIMEOUT, connect) => match res {
                        Err(_) => Err(DialError::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("dial {addr}: timed out"),
                        ))),
                        Ok(Ok(stream)) => Ok(Box::new(stream) as BoxConn),
                        Ok(Err(err)) => Err(DialError::Io(err)),
                    },
                }
            })
        },
    )
}

/// `ADDR/PREFIX` as an IPv4 address and prefix length.
pub(crate) fn parse_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let (addr, prefix) = cidr.trim().split_once('/')?;
    let prefix: u8 = prefix.parse().ok()?;
    (prefix <= 32).then_some((addr.parse().ok()?, prefix))
}

impl Traffic {
    /// Creates the TUN device and serves its packets; returns the device's name.
    pub async fn start_tun(self: &Arc<Self>, cfg: TunConfig) -> Result<String> {
        let tun_err = |e: io::Error| Error::Tun(e.to_string());
        let (addr, prefix) = parse_cidr(&cfg.cidr)
            .ok_or_else(|| Error::Tun(format!("TUN address {:?} must be ADDR/PREFIX", cfg.cidr)))?;
        {
            let mut slot = self.tun.lock().unwrap_or_else(|e| e.into_inner());
            if !matches!(*slot, TunSlot::Stopped) {
                return Err(Error::Tun("a TUN device is already running".to_owned()));
            }
            *slot = TunSlot::Starting;
        }
        let mut guard = StartGuard {
            traffic: self,
            committed: false,
        };
        // Before the device exists, so its routes cannot be mistaken for the default one.
        #[cfg(target_os = "macos")]
        let bound_if = kage_sys::route::default_ipv4_ifindex().map_err(|e| {
            Error::Tun(format!(
                "no default IPv4 interface to bind upstream sockets to: {e}"
            ))
        })?;
        let mut builder = tun_rs::DeviceBuilder::new();
        if !cfg.name.is_empty() {
            builder = builder.name(&cfg.name);
        }
        let dev = Arc::new(
            builder
                .ipv4(addr, prefix, None)
                .mtu(cfg.mtu)
                .build_async()
                .map_err(tun_err)?,
        );
        let name = dev.name().map_err(tun_err)?;
        let (stop_tx, _) = watch::channel(false);
        #[cfg(target_os = "macos")]
        let (bound_if_slot, tun_name) = (
            Arc::new(std::sync::atomic::AtomicU32::new(bound_if.get())),
            Arc::<str>::from(name.as_str()),
        );
        let srv = Arc::new(TunServer {
            t: Arc::downgrade(self),
            pacer: Arc::clone(&self.pacer),
            sem: Arc::new(Semaphore::new(DEFAULT_SOCKS5_MAX_CONCURRENT)),
            stop_tx,
            tasks: Mutex::new(Vec::new()),
            #[cfg(target_os = "macos")]
            bound_if: Arc::clone(&bound_if_slot),
            #[cfg(target_os = "macos")]
            tun_name: Arc::clone(&tun_name),
        });
        let stack = netstack::spawn(Arc::clone(&srv) as Arc<dyn StackHost>, usize::from(cfg.mtu))
            .map_err(tun_err)?;

        let mut slot = self.tun.lock().unwrap_or_else(|e| e.into_inner());
        if *self.closed.0.lock().unwrap_or_else(|e| e.into_inner()) {
            *slot = TunSlot::Stopped;
            guard.committed = true;
            drop(slot);
            for t in stack.tasks {
                t.abort();
            }
            return Err(Error::Tun("traffic store is closed".to_owned()));
        }
        #[cfg(target_os = "macos")]
        {
            let b_slot = Arc::clone(&bound_if_slot);
            let t_name = Arc::clone(&tun_name);
            self.proxy
                .set_direct_tcp_dialer(Some(Arc::new(move |addr: String| {
                    let b_slot = Arc::clone(&b_slot);
                    let t_name = Arc::clone(&t_name);
                    Box::pin(async move {
                        let s = connect_bound_v4(&addr, &b_slot, &t_name).await?;
                        Ok(Box::new(s) as kage_engine::BoxUpstreamIo)
                    })
                })));
            self.proxy.set_allow_tunnel_h3(false);
        }
        let mut tasks = stack.tasks;
        tasks.push(tokio::spawn(dev_in(
            Arc::clone(&dev),
            stack.ingress,
            srv.stop_tx.subscribe(),
            usize::from(cfg.mtu),
        )));
        tasks.push(tokio::spawn(dev_out(
            dev,
            stack.egress,
            srv.stop_tx.subscribe(),
        )));
        *srv.tasks.lock().unwrap_or_else(|e| e.into_inner()) = tasks;
        *slot = TunSlot::Running(srv);
        guard.committed = true;
        drop(slot);
        Ok(name)
    }
}

/// Packets the OS routed into the device go into the stack.
async fn dev_in(
    dev: Arc<tun_rs::AsyncDevice>,
    ingress: mpsc::Sender<Vec<u8>>,
    mut stop: watch::Receiver<bool>,
    mtu: usize,
) {
    let mut buf = vec![0u8; mtu.max(1500) + 64];
    loop {
        let n = tokio::select! {
            () = wait_stop(&mut stop) => return,
            r = dev.recv(&mut buf) => match r {
                Ok(n) => n,
                Err(err) => {
                    tracing::debug!("[traffic/tun] read: {err}");
                    return;
                }
            },
        };
        let _ = ingress.try_send(buf[..n].to_vec());
    }
}

/// The stack's packets go back out of the device.
async fn dev_out(
    dev: Arc<tun_rs::AsyncDevice>,
    mut egress: mpsc::Receiver<Vec<u8>>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let p = tokio::select! {
            () = wait_stop(&mut stop) => return,
            p = egress.recv() => match p {
                Some(p) => p,
                None => return,
            },
        };
        if let Err(err) = dev.send(&p).await {
            tracing::debug!("[traffic/tun] write: {err}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{StartGuard, TunConfig, TunSlot, parse_cidr};
    use crate::{Traffic, TrafficOptions};

    #[test]
    fn cidrs_parse() {
        assert_eq!(
            parse_cidr("10.0.86.1/24"),
            Some(("10.0.86.1".parse().expect("ip"), 24))
        );
        assert_eq!(parse_cidr("10.0.86.1"), None);
        assert_eq!(parse_cidr("10.0.86.1/33"), None);
    }

    #[tokio::test]
    async fn tun_slot_prevents_concurrent_start_and_rolls_back_on_drop() {
        let dir = std::env::temp_dir().join(format!(
            "kage-tun-slot-{}-{}",
            std::process::id(),
            crate::store::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");

        // Hold Starting slot: a concurrent start_tun must fail immediately.
        {
            *tr.tun.lock().unwrap_or_else(|e| e.into_inner()) = TunSlot::Starting;
            let _guard = StartGuard {
                traffic: &tr,
                committed: false,
            };
            let err = tr
                .start_tun(TunConfig::default())
                .await
                .expect_err("concurrent start_tun must be rejected");
            assert!(
                err.to_string().contains("already running"),
                "unexpected error: {err}"
            );
            // take_running does not clear Starting.
            assert!(
                tr.tun
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take_running()
                    .is_none()
            );
            assert!(matches!(
                *tr.tun.lock().unwrap_or_else(|e| e.into_inner()),
                TunSlot::Starting
            ));
        }
        // Dropping StartGuard without commit resets Starting back to Stopped.
        assert!(matches!(
            *tr.tun.lock().unwrap_or_else(|e| e.into_inner()),
            TunSlot::Stopped
        ));

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

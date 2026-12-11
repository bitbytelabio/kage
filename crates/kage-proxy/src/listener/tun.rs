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
        let idx = current_bound_if(&self.bound_if, &self.tun_name)?;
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

#[cfg(target_os = "macos")]
fn current_bound_if(
    slot: &std::sync::atomic::AtomicU32,
    tun_name: &str,
) -> io::Result<std::num::NonZeroU32> {
    if let Some(idx) = std::num::NonZeroU32::new(slot.load(std::sync::atomic::Ordering::Relaxed)) {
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
    Ok(idx)
}

/// Dials an IPv4 socket bound to `bound_if`, refreshing the interface once on interface/route
/// errors (e.g. Wi-Fi/VPN switch).
#[cfg(target_os = "macos")]
async fn connect_bound_v4(
    addr: &str,
    bound_if: &std::sync::atomic::AtomicU32,
    tun_name: &str,
) -> io::Result<tokio::net::TcpStream> {
    use std::os::fd::AsFd as _;
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(addr)
        .await?
        .filter(SocketAddr::is_ipv4)
        .collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("dial {addr}: no IPv4 address"),
        ));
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
    let idx = current_bound_if(bound_if, tun_name)?;
    match try_with(idx).await {
        Ok(stream) => Ok(stream),
        Err(first_err) => {
            if let Ok(fresh) = refresh_bound_if(bound_if, tun_name)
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
        if self.tun.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
            return Err(Error::Tun("a TUN device is already running".to_owned()));
        }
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
        let srv = Arc::new(TunServer {
            t: Arc::downgrade(self),
            pacer: Arc::clone(&self.pacer),
            sem: Arc::new(Semaphore::new(DEFAULT_SOCKS5_MAX_CONCURRENT)),
            stop_tx,
            tasks: Mutex::new(Vec::new()),
            #[cfg(target_os = "macos")]
            bound_if: bound_if_slot,
            #[cfg(target_os = "macos")]
            tun_name,
        });
        let stack = netstack::spawn(Arc::clone(&srv) as Arc<dyn StackHost>, usize::from(cfg.mtu))
            .map_err(tun_err)?;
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
        *self.tun.lock().unwrap_or_else(|e| e.into_inner()) = Some(srv);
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
    use super::parse_cidr;

    #[test]
    fn cidrs_parse() {
        assert_eq!(
            parse_cidr("10.0.86.1/24"),
            Some(("10.0.86.1".parse().expect("ip"), 24))
        );
        assert_eq!(parse_cidr("10.0.86.1"), None);
        assert_eq!(parse_cidr("10.0.86.1/33"), None);
    }
}

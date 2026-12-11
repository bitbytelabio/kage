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
    /// carry kage's own dials back into it.
    #[cfg(target_os = "macos")]
    bound_if: std::num::NonZeroU32,
}

impl TunServer {
    pub(crate) fn close(&self) {
        let _ = self.stop_tx.send(true);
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
        self.t
            .upgrade()
            .map(|t| t.routed_dialer(bound_dialer(self.bound_if)))
    }

    /// The MITM's upstream QUIC endpoint is not interface-bound: QUIC is relayed as is.
    #[cfg(target_os = "macos")]
    fn quic_mitm(&self) -> bool {
        false
    }

    #[cfg(target_os = "macos")]
    fn bind_udp(&self, s: &tokio::net::UdpSocket) -> io::Result<()> {
        use std::os::fd::AsFd as _;
        kage_sys::route::bind_ipv4_to_ifindex(s.as_fd(), self.bound_if)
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

/// Dials like [`crate::net::direct_dialer`], over IPv4 sockets bound to interface `idx`.
#[cfg(target_os = "macos")]
fn bound_dialer(idx: std::num::NonZeroU32) -> DialFn {
    use std::os::fd::AsFd as _;

    use crate::net::{BoxConn, CancellationToken, DIRECT_DIAL_TIMEOUT, DialError};
    Arc::new(
        move |cancel: CancellationToken, _network: String, addr: String| {
            Box::pin(async move {
                let connect = async {
                    let mut last = io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("dial {addr}: no IPv4 address"),
                    );
                    for a in tokio::net::lookup_host(&addr).await? {
                        if !a.is_ipv4() {
                            continue;
                        }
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
        let srv = Arc::new(TunServer {
            t: Arc::downgrade(self),
            pacer: Arc::clone(&self.pacer),
            sem: Arc::new(Semaphore::new(DEFAULT_SOCKS5_MAX_CONCURRENT)),
            stop_tx,
            tasks: Mutex::new(Vec::new()),
            #[cfg(target_os = "macos")]
            bound_if,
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

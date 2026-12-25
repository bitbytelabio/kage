//! Opt-in Linux TPROXY transparent UDP listener (IPv4 only, zero `unsafe`).
//!
//! Datagrams redirected by an iptables `TPROXY` rule arrive with their original destination in
//! an `IP_ORIGDSTADDR` control message. Each `(client, original destination)` pair is a flow:
//! QUIC flows go through the MITM proxy as HTTP/3 (with `mitm`), everything else is relayed.
//! Replies leave from a socket bound to the original destination (`IP_TRANSPARENT`), so the
//! client sees them from the address it talked to.

use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::error::{Result, TransparentUdpError};
use crate::net::Udp4ResolverFn;
use crate::store::Traffic;

pub const DEFAULT_TRANSPARENT_UDP_ADDR: &str = "127.0.0.1:1082";
const DEFAULT_MAX_FLOWS: usize = 1024;
const DEFAULT_IDLE: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct TransparentUdpConfig {
    pub addr: String,
    /// Concurrent flows; datagrams opening more are dropped. `0` = 1024.
    pub max_flows: usize,
    /// A flow without datagrams for this long ends. Zero = 60 s.
    pub idle_timeout: Duration,
    /// Serves QUIC flows through the MITM proxy as HTTP/3. Default `true`.
    pub mitm: bool,
    /// Resolves (and gates) a flow's original destination; `None` uses the proxy's UDP
    /// resolver (its scope gate, else the address itself).
    pub dial_context_udp: Option<Udp4ResolverFn>,
}

impl Default for TransparentUdpConfig {
    fn default() -> Self {
        Self {
            addr: String::new(),
            max_flows: 0,
            idle_timeout: Duration::ZERO,
            mitm: true,
            dial_context_udp: None,
        }
    }
}

impl TransparentUdpConfig {
    pub fn with_defaults(mut self) -> Self {
        if self.addr.trim().is_empty() {
            self.addr = DEFAULT_TRANSPARENT_UDP_ADDR.to_owned();
        }
        if self.max_flows == 0 {
            self.max_flows = DEFAULT_MAX_FLOWS;
        }
        if self.idle_timeout.is_zero() {
            self.idle_timeout = DEFAULT_IDLE;
        }
        self
    }
}

pub(crate) struct TransparentUdpServer {
    stop: CancellationToken,
    tasks: super::Tasks,
}

impl TransparentUdpServer {
    pub(crate) fn close(&self) {
        self.stop.cancel();
    }
}

impl Traffic {
    /// Starts the transparent UDP listener; returns its bound address.
    pub async fn start_transparent_udp(
        self: &Arc<Self>,
        cfg: TransparentUdpConfig,
    ) -> Result<String> {
        let cfg = cfg.with_defaults();
        let bind = resolve_bind(&cfg.addr).await?;
        let stop = CancellationToken::new();
        let tasks = super::Tasks::default();
        let bound = imp::start(self, cfg, bind, stop.clone(), &tasks).await?;
        {
            let mut guard = self
                .transparent_udp
                .lock()
                .expect("transparent UDP lock holders never panic");
            if guard.is_some() {
                stop.cancel();
                return Err(TransparentUdpError::AlreadyRunning.into());
            }
            *guard = Some(Arc::new(TransparentUdpServer { stop, tasks }));
        }
        Ok(bound.to_string())
    }

    /// Stops the transparent UDP listener and waits until its address is free; `false` when
    /// none ran.
    pub async fn stop_transparent_udp(&self) -> bool {
        let Some(srv) = self
            .transparent_udp
            .lock()
            .expect("transparent UDP lock holders never panic")
            .take()
        else {
            return false;
        };
        srv.close();
        srv.tasks.join().await;
        true
    }
}

async fn resolve_bind(addr: &str) -> Result<SocketAddrV4> {
    let norm = crate::listener::socks5::normalize_bind_addr(addr);
    let bind_err = |source| TransparentUdpError::Bind {
        addr: addr.to_owned(),
        source,
    };
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host(&norm)
        .await
        .map_err(bind_err)?
        .collect();
    resolved
        .into_iter()
        .find_map(|a| match a {
            SocketAddr::V4(v4) => Some(v4),
            SocketAddr::V6(_) => None,
        })
        .ok_or_else(|| {
            bind_err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no IPv4 address (transparent UDP is IPv4 only)",
            ))
            .into()
        })
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub(super) async fn start(
        _t: &Arc<Traffic>,
        _cfg: TransparentUdpConfig,
        _bind: SocketAddrV4,
        _stop: CancellationToken,
        _tasks: &crate::listener::Tasks,
    ) -> Result<SocketAddrV4> {
        Err(TransparentUdpError::NotLinux.into())
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::collections::HashMap;
    use std::io::{self, IoSliceMut};
    use std::net::Ipv4Addr;
    use std::os::fd::AsRawFd;
    use std::sync::{Mutex, Weak};
    use std::time::Instant;

    use bytes::Bytes;
    use kage_engine::{Headers, QuicClientIo, QuicOutcome};
    use nix::sys::socket::{
        AddressFamily, ControlMessageOwned, MsgFlags, SockFlag, SockType, SockaddrIn, bind,
        connect, recvmsg, setsockopt, socket, sockopt,
    };
    use tokio::io::Interest;
    use tokio::net::UdpSocket;
    use tokio::sync::mpsc;

    use super::*;
    use crate::listener::quic_reverse::{flow_resolver, flow_upstream, relay_opaque};

    /// A UDP socket with `IP_TRANSPARENT` bound to `local`, optionally connected to `peer`.
    fn transparent_socket(
        local: SocketAddrV4,
        orig_dst: bool,
        peer: Option<SocketAddrV4>,
    ) -> io::Result<UdpSocket> {
        let fd = socket(
            AddressFamily::Inet,
            SockType::Datagram,
            SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
            None,
        )?;
        setsockopt(&fd, sockopt::IpTransparent, &true)?;
        setsockopt(&fd, sockopt::ReuseAddr, &true)?;
        if orig_dst {
            setsockopt(&fd, sockopt::Ipv4OrigDstAddr, &true)?;
        }
        bind(fd.as_raw_fd(), &SockaddrIn::from(local))?;
        if let Some(peer) = peer {
            connect(fd.as_raw_fd(), &SockaddrIn::from(peer))?;
        }
        UdpSocket::from_std(std::net::UdpSocket::from(fd))
    }

    /// One datagram with its source and original destination.
    async fn recv_orig(
        sock: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddrV4, Option<SocketAddrV4>)> {
        sock.async_io(Interest::READABLE, || {
            let mut iov = [IoSliceMut::new(buf)];
            let mut cmsg = nix::cmsg_space!(nix::libc::sockaddr_in);
            let msg = recvmsg::<SockaddrIn>(
                sock.as_raw_fd(),
                &mut iov,
                Some(&mut cmsg),
                MsgFlags::empty(),
            )?;
            let src = msg
                .address
                .map(SocketAddrV4::from)
                .ok_or_else(|| io::Error::other("datagram without a source"))?;
            let mut dst = None;
            for c in msg.cmsgs()? {
                if let ControlMessageOwned::Ipv4OrigDstAddr(a) = c {
                    dst = Some(SocketAddrV4::new(
                        Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
                        u16::from_be(a.sin_port),
                    ));
                }
            }
            Ok((msg.bytes, src, dst))
        })
        .await
    }

    /// Maximum buffered datagrams queued per transparent UDP flow before dropping excess packets.
    const FLOW_QUEUE_CAP: usize = 512;

    struct Flow {
        id: u64,
        tx: mpsc::Sender<Bytes>,
        last: Instant,
    }

    type Flows = Arc<Mutex<HashMap<(SocketAddrV4, SocketAddrV4), Flow>>>;

    fn lock(f: &Flows) -> std::sync::MutexGuard<'_, HashMap<(SocketAddrV4, SocketAddrV4), Flow>> {
        f.lock().expect("transparent UDP lock holders never panic")
    }

    pub(super) async fn start(
        t: &Arc<Traffic>,
        cfg: TransparentUdpConfig,
        bind_addr: SocketAddrV4,
        stop: CancellationToken,
        tasks: &crate::listener::Tasks,
    ) -> Result<SocketAddrV4> {
        let sock = transparent_socket(bind_addr, true, None).map_err(|source| {
            TransparentUdpError::Bind {
                addr: cfg.addr.clone(),
                source,
            }
        })?;
        let SocketAddr::V4(bound) = sock.local_addr()? else {
            return Err(TransparentUdpError::NotLinux.into());
        };
        let proxy = cfg.mitm.then(|| Arc::clone(&t.proxy));
        let fallback = Arc::clone(&t.proxy);
        let t = Arc::downgrade(t);
        tasks.push(tokio::spawn(serve(
            sock, bound, cfg, proxy, fallback, t, stop,
        )));
        Ok(bound)
    }

    async fn serve(
        sock: UdpSocket,
        bound: SocketAddrV4,
        cfg: TransparentUdpConfig,
        proxy: Option<Arc<kage_engine::Proxy>>,
        resolver_proxy: Arc<kage_engine::Proxy>,
        t: Weak<Traffic>,
        stop: CancellationToken,
    ) {
        let flows: Flows = Arc::new(Mutex::new(HashMap::new()));
        let mut next_id = 1u64;
        let mut buf = vec![0u8; 65_535];
        let mut sweep = tokio::time::interval(Duration::from_secs(5));
        loop {
            let (n, client, dst) = tokio::select! {
                () = stop.cancelled() => {
                    lock(&flows).clear();
                    return;
                }
                _ = sweep.tick() => {
                    let idle = cfg.idle_timeout;
                    lock(&flows).retain(|_, f| f.last.elapsed() < idle);
                    continue;
                }
                r = recv_orig(&sock, &mut buf) => match r {
                    Ok((n, client, Some(dst))) => (n, client, dst),
                    _ => continue,
                },
            };
            // Guard against unspecified / port-0 / self-redirect UDP amplification loops.
            if dst.ip().is_unspecified()
                || dst.port() == 0
                || crate::listener::transparent::is_self_redirect(
                    *dst.ip(),
                    i32::from(dst.port()),
                    SocketAddr::V4(bound),
                )
            {
                continue;
            }
            let d = Bytes::copy_from_slice(&buf[..n]);
            let key = (client, dst);
            let mut map = lock(&flows);
            if let Some(f) = map.get_mut(&key) {
                match f.tx.try_send(d.clone()) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {
                        f.last = Instant::now();
                        continue;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
            if map.len() >= cfg.max_flows {
                map.retain(|_, f| !f.tx.is_closed());
                if map.len() >= cfg.max_flows {
                    continue;
                }
            }
            let quic = d.len() >= 1200 && d[0] & 0x80 != 0;
            let (tx, rx) = mpsc::channel(FLOW_QUEUE_CAP);
            let _ = tx.try_send(d);
            let id = next_id;
            next_id = next_id.wrapping_add(1);
            map.insert(
                key,
                Flow {
                    id,
                    tx,
                    last: Instant::now(),
                },
            );
            drop(map);
            let reply_sock = match transparent_socket(dst, false, Some(client)) {
                Ok(s) => Arc::new(s),
                Err(err) => {
                    tracing::debug!("transparent UDP reply socket for {dst}: {err}");
                    let mut map = lock(&flows);
                    if map.get(&key).is_some_and(|f| f.id == id) {
                        map.remove(&key);
                    }
                    continue;
                }
            };
            // TPROXY's socket lookup prefers this connected socket for the flow's later
            // datagrams, so they arrive here rather than on the listener.
            let reader = {
                let sock = Arc::clone(&reply_sock);
                let flows = Arc::clone(&flows);
                let stop = stop.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_535];
                    loop {
                        let n = tokio::select! {
                            biased;
                            () = stop.cancelled() => return,
                            r = sock.recv(&mut buf) => match r {
                                Ok(n) => n,
                                Err(_) => return,
                            }
                        };
                        let mut map = lock(&flows);
                        let Some(f) = map.get_mut(&key).filter(|f| f.id == id) else {
                            return;
                        };
                        if matches!(
                            f.tx.try_send(Bytes::copy_from_slice(&buf[..n])),
                            Err(mpsc::error::TrySendError::Closed(_))
                        ) {
                            return;
                        }
                        f.last = Instant::now();
                    }
                })
            };
            let reply_flows = Arc::clone(&flows);
            let reply: Arc<dyn Fn(Bytes) + Send + Sync> = Arc::new(move |b| {
                if let Some(f) = lock(&reply_flows).get_mut(&key).filter(|f| f.id == id) {
                    f.last = Instant::now();
                }
                let _ = reply_sock.try_send(&b);
            });
            let resolve = flow_resolver(cfg.dial_context_udp.as_ref(), &resolver_proxy, dst);
            let proxy = if quic { proxy.clone() } else { None };
            let flows = Arc::clone(&flows);
            let idle = cfg.idle_timeout;
            let flow_stop = stop.clone();
            let t = t.clone();
            tokio::spawn(async move {
                let outcome = match proxy {
                    Some(proxy) => {
                        tokio::select! {
                            biased;
                            () = flow_stop.cancelled() => None,
                            o = proxy.serve_quic(
                                SocketAddr::V4(client),
                                SocketAddr::V4(dst),
                                dst.to_string(),
                                Headers::new(),
                                Arc::clone(&resolve),
                                QuicClientIo {
                                    rx,
                                    tx: Arc::clone(&reply),
                                },
                            ) => Some(o),
                        }
                    }
                    None => Some(QuicOutcome::Opaque {
                        buffered: Vec::new(),
                        rx,
                        sni: None,
                    }),
                };
                if let Some(QuicOutcome::Opaque { buffered, rx, sni }) = outcome {
                    let resolved = tokio::select! {
                        biased;
                        () = flow_stop.cancelled() => None,
                        r = resolve() => r.ok(),
                    };
                    let via = t
                        .upgrade()
                        .map(|t| flow_upstream(&t, sni.as_deref(), &dst.to_string()));
                    if let (Some(addrs), Some(via)) = (resolved, via) {
                        tokio::select! {
                            biased;
                            () = flow_stop.cancelled() => {}
                            () = relay_opaque(
                                &addrs,
                                buffered,
                                rx,
                                reply,
                                idle,
                                &|_| Ok(()),
                                via.as_ref(),
                            ) => {}
                        }
                    }
                }
                reader.abort();
                let mut map = lock(&flows);
                if map.get(&key).is_some_and(|f| f.id == id) {
                    map.remove(&key);
                }
            });
        }
    }
}

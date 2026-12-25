//! One upstream tunnel: a boringtun session and a smoltcp stack behind a UDP socket.
//!
//! A [`Tunnel`] holds the config and the health; a [`Run`] is one live session, started by the
//! first dial and ended when it is idle, dead or stopped. One driver task per run moves the
//! packets: [`Run::pass`] decrypts datagrams straight into the stack and encrypts the stack's
//! packets into a batch while it holds the lock, and the batch is sent after the lock is gone.

use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Deref;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use boringtun::noise::errors::WireGuardError as SessionError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{Socket, dns, tcp, udp};
use smoltcp::time::Instant as StackInstant;
use smoltcp::wire::{DnsQueryType, HardwareAddress, IpCidr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

use super::disguise::{Disguise, tcp_clock};
use super::{WireGuardClientConfig, WireGuardUpstreamStatus};
use crate::store::Traffic;

/// Between handshake attempts.
const HANDSHAKE_RETRY: Duration = secs(2);
const HANDSHAKE_LIMIT: Duration = secs(6);
/// Longer than the 10 s after which a live peer answers data with at least a keepalive.
const CONNECT_LIMIT: Duration = secs(15);
/// Longer than those 10 s too.
const RESOLVE_LIMIT: Duration = secs(12);
/// Data without any answer for this long means a dead peer. boringtun retries the handshake
/// after 15 s, so a peer that only restarted answers in time.
const UNANSWERED_LIMIT: Duration = secs(20);
/// How long a failed tunnel counts as [`Health::Down`].
const RETRY_DELAY: Duration = Duration::from_secs(30);
/// A caller that waited for another one's failed dial shares a failure this recent.
const FRESH_FAILURE: Duration = Duration::from_secs(5);
/// WireGuard refuses a session older than this.
const SESSION_LIFE: Duration = Duration::from_secs(180);
const IDLE_LIMIT: Duration = Duration::from_secs(180);
const TICK: Duration = Duration::from_millis(250);
/// After a receive error, so that ICMP refusals cannot spin the driver.
const RECV_BACKOFF: Duration = Duration::from_millis(100);

/// The receive and send buffer of a new connection next to `open` others. A small receive
/// window caps a download: 256 KiB over a round trip of 230 ms at 1 MB/s. But the memory counts
/// in full once the allocator reuses it, and 512 connections with 5 MiB each take 2.5 GiB.
///
/// smoltcp shifts the 65 535 of its SYN by the window scale and panics when a target sends that
/// much to a smaller buffer, so the receive buffers are exactly that size.
const fn tcp_buffers(open: usize) -> (usize, usize) {
    match open {
        0..8 => (65_535 << 6, 1 << 20),
        8..64 => (65_535 << 4, 256 << 10),
        _ => (65_535 << 2, 128 << 10),
    }
}
const TCP_KEEP_ALIVE: Duration = Duration::from_secs(25);
const TCP_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a dropped stream may take to close before it is reset.
const CLOSE_LIMIT: Duration = Duration::from_secs(10);
/// The same for a stream dropped with data still to deliver.
const FLUSH_LIMIT: Duration = Duration::from_secs(60);
const UDP_PACKETS: usize = 256;
const UDP_BUFFER: usize = 256 * 1024;

/// The local ports of Linux.
const FIRST_PORT: u16 = 32_768;
const PORTS: u16 = 28_232;

const NAME_TTL: Duration = Duration::from_secs(60);
const MAX_NAMES: usize = 1024;
/// Asked when the config has no `DNS`.
const DEFAULT_DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

/// Datagrams handled per pass and direction, so that neither starves the other and the lock is
/// never held for long.
const BATCH: usize = 64;
const MAX_DATAGRAM: usize = 65_535;
/// What WireGuard adds to a packet, and the least room boringtun wants (a handshake).
const DATA_OVERHEAD: usize = 32;
const HANDSHAKE_LEN: usize = 148;
/// boringtun's cookie reply: message type 3, 64 bytes.
const COOKIE_REPLY: (u8, usize) = (3, 64);
/// boringtun shifts a session index left by 8 bits.
const INDEX_MASK: u32 = 0x00ff_ffff;

const UDP_HEADER: usize = 8;
/// The stack's ICMPv6 errors may be this long whatever the MTU.
const MIN_IPV6_MTU: usize = 1280;

/// The reason of a dial that lost its run to [`Tunnel::stop`].
const STOPPED: &str = "the tunnel was stopped";

/// `n` seconds; tests run the same waits five times faster.
const fn secs(n: u64) -> Duration {
    if cfg!(test) {
        Duration::from_millis(n * 200)
    } else {
        Duration::from_secs(n)
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Why a dial through a tunnel failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DialError {
    /// The tunnel does not work: another one may be tried.
    Down(String),
    /// `AllowedIPs` does not cover the address, or the tunnel has none of its family.
    Unreachable(String),
    /// The tunnel works but the name did not resolve through it.
    NotResolved(String),
    /// The target reset the connection.
    Refused,
    /// The target did not answer through a live tunnel.
    Timeout,
}

/// Whether to send new traffic to a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Health {
    /// Up, or not known to be broken.
    Ready,
    /// Failed less than the retry delay ago.
    Down,
    /// Failed, and due for a [`Tunnel::probe`].
    Probe,
}

pub(super) struct Tunnel {
    name: String,
    cfg: Arc<WireGuardClientConfig>,
    traffic: Weak<Traffic>,
    /// The name servers it can reach.
    dns: Vec<IpAddr>,
    /// Held while the tunnel is brought up.
    dial: Arc<tokio::sync::Mutex<()>>,
    /// Locked before a run's stack, never after it.
    state: Mutex<State>,
    names: Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>,
    stop: CancellationToken,
}

#[derive(Default)]
struct State {
    run: Option<Arc<Run>>,
    connecting: bool,
    /// Set while the tunnel is down.
    failure: Option<Failure>,
    /// Bytes of the ended runs.
    rx_bytes: u64,
    tx_bytes: u64,
}

struct Failure {
    at: Instant,
    error: String,
}

impl State {
    /// Ends the live run, if any.
    fn retire(&mut self) {
        if let Some(run) = self.run.take() {
            let stats = run.end();
            self.rx_bytes += stats.rx_bytes;
            self.tx_bytes += stats.tx_bytes;
        }
    }

    fn is_live(&self, run: &Arc<Run>) -> bool {
        self.run.as_ref().is_some_and(|r| Arc::ptr_eq(r, run))
    }
}

/// Marks the tunnel as connecting until it is dropped.
struct Connecting<'a>(&'a Mutex<State>);

impl<'a> Connecting<'a> {
    fn new(state: &'a Mutex<State>) -> Self {
        lock(state).connecting = true;
        Self(state)
    }
}

impl Drop for Connecting<'_> {
    fn drop(&mut self) {
        lock(self.0).connecting = false;
    }
}

impl Tunnel {
    pub(super) fn new(
        name: String,
        cfg: WireGuardClientConfig,
        traffic: Weak<Traffic>,
    ) -> Arc<Self> {
        let configured = if cfg.dns.is_empty() {
            &[DEFAULT_DNS][..]
        } else {
            &cfg.dns
        };
        let mut dns = Vec::new();
        for &ip in configured {
            if cfg.allows(ip) && cfg.has_family(ip) && !dns.contains(&ip) {
                dns.push(ip);
            }
        }
        Arc::new(Self {
            name,
            cfg: Arc::new(cfg),
            traffic,
            dns,
            dial: Arc::default(),
            state: Mutex::default(),
            names: Mutex::default(),
            stop: CancellationToken::new(),
        })
    }

    pub(super) fn config(&self) -> &WireGuardClientConfig {
        &self.cfg
    }

    pub(super) fn health(&self) -> Health {
        match &lock(&self.state).failure {
            None => Health::Ready,
            Some(f) if f.at.elapsed() < RETRY_DELAY => Health::Down,
            Some(_) => Health::Probe,
        }
    }

    /// Tries to bring the tunnel up in the background; does nothing while a try runs.
    pub(super) fn probe(self: &Arc<Self>) {
        let Ok(dial) = Arc::clone(&self.dial).try_lock_owned() else {
            return;
        };
        let tunnel = Arc::clone(self);
        tokio::spawn(async move {
            // A failure is kept in the state.
            let _ = tunnel.bring_up().await;
            drop(dial);
        });
    }

    /// The addresses of `host` (an IP literal passes through), asked over the tunnel only.
    pub(super) async fn resolve(self: &Arc<Self>, host: &str) -> Result<Vec<IpAddr>, DialError> {
        if let Ok(ip) = host.parse() {
            return Ok(vec![ip]);
        }
        let began = Instant::now();
        // The stack compares the name in a reply byte by byte.
        let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        if let Some((at, ips)) = lock(&self.names).get(&name)
            && at.elapsed() < NAME_TTL
        {
            return Ok(ips.clone());
        }
        if self.dns.is_empty() {
            return Err(DialError::NotResolved(
                "the tunnel has no DNS server it can reach; add DNS = … to its config".to_owned(),
            ));
        }
        let hold = self.ensure_up().await?;
        let ips = self.lookup(&hold, &name, began).await?;
        let mut names = lock(&self.names);
        if names.len() >= MAX_NAMES {
            names.clear();
        }
        names.insert(name, (Instant::now(), ips.clone()));
        Ok(ips)
    }

    /// Asks for IPv4 addresses, then for IPv6 ones when there are none. A server that answers
    /// is final; one that stays silent for its share of the time hands over to the next.
    async fn lookup(
        &self,
        hold: &Hold,
        name: &str,
        began: Instant,
    ) -> Result<Vec<IpAddr>, DialError> {
        let deadline = began + RESOLVE_LIMIT;
        let v4 = self.cfg.v4.map(|_| DnsQueryType::A);
        let v6 = self.cfg.v6.map(|_| DnsQueryType::Aaaa);
        let mut servers = self.dns.len();
        for kind in v4.into_iter().chain(v6) {
            loop {
                let share = deadline.saturating_duration_since(Instant::now()) / servers as u32;
                let mut query = hold.query(self.dns.len() - servers, name, kind)?;
                let answer = tokio::select! {
                    biased;
                    r = timeout(share, poll_fn(|cx| query.poll(cx))) => r,
                    () = hold.stop.cancelled() => return Err(self.ended()),
                };
                match answer {
                    Ok(ips) if ips.is_empty() => break,
                    Ok(ips) => return Ok(ips),
                    Err(_) if servers == 1 => {
                        return Err(self.silent_since(began, hold).unwrap_or_else(|| {
                            DialError::NotResolved(format!(
                                "no DNS server answered for {name:?} through the tunnel"
                            ))
                        }));
                    }
                    Err(_) => servers -= 1,
                }
            }
        }
        Err(DialError::NotResolved(format!("{name:?} has no address")))
    }

    pub(super) async fn connect(
        self: &Arc<Self>,
        ip: IpAddr,
        port: u16,
    ) -> Result<WgStream, DialError> {
        let began = Instant::now();
        if !self.cfg.allows(ip) {
            return Err(DialError::Unreachable(format!(
                "AllowedIPs does not cover {ip}"
            )));
        }
        let Some(local) = self.cfg.local_ip(ip) else {
            return Err(DialError::Unreachable(format!(
                "the tunnel has no address to reach {ip} from"
            )));
        };
        let stream = self
            .ensure_up()
            .await?
            .tcp(local, SocketAddr::new(ip, port))?;
        match timeout_at(began + CONNECT_LIMIT, stream.connected()).await {
            Ok(true) => Ok(stream),
            Ok(false) if stream.run.stop.is_cancelled() => Err(self.ended()),
            Ok(false) => Err(DialError::Refused),
            Err(_) => Err(self
                .silent_since(began, &stream.run)
                .unwrap_or(DialError::Timeout)),
        }
    }

    /// Takes the tunnel down when its peer has sent nothing since `began`, and says so.
    fn silent_since(&self, began: Instant, run: &Hold) -> Option<DialError> {
        if run.stack().link.last_rx >= began {
            return None;
        }
        let reason = format!("{} stopped answering", self.cfg.endpoint);
        self.down(Some(&run.0), &reason);
        Some(DialError::Down(reason))
    }

    pub(super) async fn udp(self: &Arc<Self>) -> Result<WgUdp, DialError> {
        self.ensure_up().await?.udp()
    }

    pub(super) fn status(&self) -> WireGuardUpstreamStatus {
        let st = lock(&self.state);
        let live = st.run.as_ref().map(|r| r.stats()).unwrap_or_default();
        let (state, error) = match &st.failure {
            _ if st.connecting => ("connecting", ""),
            Some(f) => ("down", f.error.as_str()),
            None if live.handshake.is_some() => ("up", ""),
            None => ("idle", ""),
        };
        WireGuardUpstreamStatus {
            name: self.name.clone(),
            endpoint: self.cfg.endpoint.clone(),
            state,
            last_handshake_secs: live.handshake.map(|d| d.as_secs()),
            rx_bytes: st.rx_bytes + live.rx_bytes,
            tx_bytes: st.tx_bytes + live.tx_bytes,
            connections: live.connections,
            error: error.to_owned(),
        }
    }

    /// Ends the session and every connection for good.
    pub(super) fn stop(&self) {
        self.stop.cancel();
        lock(&self.state).retire();
    }

    /// The live run when its session is fresh.
    fn live(&self) -> Option<Hold> {
        let run = lock(&self.state).run.clone()?;
        Run::hold(&run).filter(|h| h.is_up())
    }

    /// A run with a fresh session. One caller at a time brings the tunnel up, the others wait
    /// for its result.
    async fn ensure_up(self: &Arc<Self>) -> Result<Hold, DialError> {
        if let Some(hold) = self.live() {
            return Ok(hold);
        }
        let _dial = match self.dial.try_lock() {
            Ok(dial) => dial,
            Err(_) => {
                let dial = self.dial.lock().await;
                if let Some(f) = &lock(&self.state).failure
                    && f.at.elapsed() < FRESH_FAILURE
                {
                    return Err(DialError::Down(f.error.clone()));
                }
                dial
            }
        };
        self.bring_up().await
    }

    /// Call it with `dial` held.
    async fn bring_up(self: &Arc<Self>) -> Result<Hold, DialError> {
        if let Some(hold) = self.live() {
            return Ok(hold);
        }
        let _connecting = Connecting::new(&self.state);
        let deadline = Instant::now() + HANDSHAKE_LIMIT;
        let old = lock(&self.state).run.clone();
        let hold = match old.as_ref().and_then(Run::hold) {
            Some(hold) => hold,
            None => {
                let started = tokio::select! {
                    biased;
                    () = self.stop.cancelled() => return Err(self.ended()),
                    r = self.start(deadline) => r,
                };
                match started {
                    Ok(hold) => hold,
                    Err(reason) => {
                        self.down(None, &reason);
                        return Err(DialError::Down(reason));
                    }
                }
            }
        };
        let up = tokio::select! {
            biased;
            () = hold.stop.cancelled() => return Err(self.ended()),
            r = timeout_at(deadline, hold.handshake()) => r.is_ok(),
        };
        if !up {
            let reason = format!(
                "{} did not answer the WireGuard handshake",
                self.cfg.endpoint
            );
            self.down(Some(&hold.0), &reason);
            return Err(DialError::Down(reason));
        }
        lock(&self.state).failure = None;
        tracing::info!(
            "[traffic/wireguard] tunnel {:?} is up ({})",
            self.name,
            self.cfg.endpoint
        );
        Ok(hold)
    }

    /// Opens the socket of a new run and starts its driver.
    async fn start(self: &Arc<Self>, deadline: Instant) -> Result<Hold, String> {
        let endpoint = &self.cfg.endpoint;
        let addrs = timeout_at(deadline, tokio::net::lookup_host(endpoint))
            .await
            .map_err(|_| format!("resolve {endpoint}: timed out"))?
            .map_err(|e| format!("resolve {endpoint}: {e}"))?;
        let mut error = format!("{endpoint} has no address");
        for addr in addrs {
            let sock = match self.open(addr).await {
                Ok(sock) => sock,
                Err(e) => {
                    error = format!("open a socket to {addr}: {e}");
                    continue;
                }
            };
            let hold = Run::begin(
                Arc::clone(&self.cfg),
                &self.dns,
                sock,
                addr.ip(),
                self.stop.child_token(),
            )
            .map_err(|e| format!("random numbers: {e}"))?;
            {
                let mut st = lock(&self.state);
                // `stop` cancels before it takes the lock, so it cannot miss this run.
                if self.stop.is_cancelled() {
                    return Err(STOPPED.to_owned());
                }
                st.retire();
                st.run = Some(Arc::clone(&hold.0));
            }
            tokio::spawn(Arc::clone(self).drive(Arc::clone(&hold.0)));
            return Ok(hold);
        }
        Err(error)
    }

    async fn open(&self, endpoint: SocketAddr) -> io::Result<UdpSocket> {
        let any: IpAddr = if endpoint.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let sock = UdpSocket::bind((any, 0)).await?;
        // The default holds about 90 datagrams: a burst overflows it, and every loss stalls a
        // stream. The system may grant less.
        #[cfg(target_os = "linux")]
        let _ = nix::sys::socket::setsockopt(&sock, nix::sys::socket::sockopt::RcvBuf, &(4 << 20));
        if crate::net_rules::binds_to_tun_if(endpoint) {
            self.traffic
                .upgrade()
                .ok_or_else(|| io::Error::other("the proxy is closed"))?
                .bind_upstream_udp(&sock)?;
        }
        sock.connect(endpoint).await?;
        Ok(sock)
    }

    /// Takes the tunnel down; `run` is the one that failed, and only the live one counts.
    fn down(&self, run: Option<&Arc<Run>>, reason: &str) {
        {
            let mut st = lock(&self.state);
            if self.stop.is_cancelled() || run.is_some_and(|r| !st.is_live(r)) {
                return;
            }
            st.retire();
            st.failure = Some(Failure {
                at: Instant::now(),
                error: reason.to_owned(),
            });
        }
        tracing::warn!(
            "[traffic/wireguard] tunnel {:?} is down: {reason}",
            self.name
        );
    }

    /// Why a run ended under its user.
    fn ended(&self) -> DialError {
        let st = lock(&self.state);
        DialError::Down(
            st.failure
                .as_ref()
                .map_or_else(|| STOPPED.to_owned(), |f| f.error.clone()),
        )
    }

    /// Moves the packets of `run` until it ends.
    async fn drive(self: Arc<Self>, run: Arc<Run>) {
        let _retire = Retire {
            tunnel: &self,
            run: &run,
        };
        let mut batch = Batch::default();
        loop {
            let next = run.pass(&mut batch);
            run.send(&mut batch).await;
            let wait = match next {
                Next::Wait(Duration::ZERO) => {
                    tokio::task::yield_now().await;
                    if run.stop.is_cancelled() {
                        return;
                    }
                    continue;
                }
                Next::Wait(wait) => wait,
                Next::Backoff => {
                    tokio::select! {
                        () = run.stop.cancelled() => return,
                        () = sleep(RECV_BACKOFF) => continue,
                    }
                }
                Next::Idle => return,
                Next::Down(reason) => return self.down(Some(&run), &reason),
            };
            tokio::select! {
                () = run.stop.cancelled() => return,
                _ = run.sock.readable() => {}
                () = run.wake.notified() => {}
                () = sleep(wait) => {}
            }
        }
    }
}

impl WireGuardClientConfig {
    /// The tunnel's own address of `peer`'s family.
    fn local_ip(&self, peer: IpAddr) -> Option<IpAddr> {
        match peer {
            IpAddr::V4(_) => self.v4.map(IpAddr::V4),
            IpAddr::V6(_) => self.v6.map(IpAddr::V6),
        }
    }
}

/// Ends the run with its driver, however that ends: without a driver its users would hang.
struct Retire<'a> {
    tunnel: &'a Tunnel,
    run: &'a Arc<Run>,
}

impl Drop for Retire<'_> {
    fn drop(&mut self) {
        let mut st = lock(&self.tunnel.state);
        if st.is_live(self.run) {
            st.retire();
        }
    }
}

/// One live session. Everything that uses it has a [`Hold`].
struct Run {
    cfg: Arc<WireGuardClientConfig>,
    /// Connected to the endpoint.
    sock: UdpSocket,
    /// The stack has something to send.
    wake: Notify,
    /// A handshake completed.
    up: Notify,
    stop: CancellationToken,
    /// Time zero of the stack.
    epoch: Instant,
    stack: Mutex<Stack>,
}

struct Stack {
    iface: Interface,
    sockets: SocketSet<'static>,
    link: Link,
    /// One DNS socket per server: a socket with several would wait 10 s for a silent one.
    dns: Vec<SocketHandle>,
    /// Dropped streams that are still closing, and when they are reset.
    closing: Vec<(SocketHandle, Instant)>,
    holds: usize,
    idle_since: Instant,
    timers_at: Instant,
    /// The run is over; nothing drives new sockets.
    ended: bool,
}

/// What the driver does after a pass.
enum Next {
    /// Waits this long at most for a datagram or a wakeup.
    Wait(Duration),
    /// The socket failed to receive.
    Backoff,
    /// Ends the run; the next dial starts a new one.
    Idle,
    Down(String),
}

#[derive(Default)]
struct Stats {
    /// Age of the session, `None` without one.
    handshake: Option<Duration>,
    rx_bytes: u64,
    tx_bytes: u64,
    connections: usize,
}

impl Run {
    /// A new run and its first user; the caller starts the driver.
    fn begin(
        cfg: Arc<WireGuardClientConfig>,
        dns: &[IpAddr],
        sock: UdpSocket,
        endpoint: IpAddr,
        stop: CancellationToken,
    ) -> Result<Hold, getrandom::Error> {
        let now = Instant::now();
        let mut link = Link {
            out: Outgoing {
                tunn: Tunn::new(
                    StaticSecret::from(cfg.private_key),
                    PublicKey::from(cfg.peer_public),
                    cfg.preshared,
                    cfg.keepalive,
                    getrandom::u32()? & INDEX_MASK,
                    None,
                ),
                batch: Batch::default(),
                packet: vec![0; cfg.mtu.max(MIN_IPV6_MTU)],
                disguise: Disguise::default(),
                last_tx: None,
                unanswered_since: None,
            },
            cfg: Arc::clone(&cfg),
            endpoint,
            datagram: vec![0; MAX_DATAGRAM],
            packet: vec![0; MAX_DATAGRAM],
            last_rx: now,
            budget: 0,
            more: false,
            failed: false,
            handshake: false,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = getrandom::u64()?;
        let mut wire = Wire {
            link: &mut link,
            sock: &sock,
            now,
        };
        let mut iface = Interface::new(config, &mut wire, StackInstant::ZERO);
        iface.update_ip_addrs(|addrs| {
            let v4 = cfg.v4.map(|ip| IpCidr::new(ip.into(), 32));
            let v6 = cfg.v6.map(|ip| IpCidr::new(ip.into(), 128));
            // The stack has room for two.
            addrs.extend(v4.into_iter().chain(v6));
        });
        // A socket only sends when a route covers its target; on an IP device the gateway is
        // never contacted.
        let routes = iface.routes_mut();
        if let Some(ip) = cfg.v4 {
            let _ = routes.add_default_ipv4_route(ip);
        }
        if let Some(ip) = cfg.v6 {
            let _ = routes.add_default_ipv6_route(ip);
        }
        let mut sockets = SocketSet::new(Vec::new());
        let dns = dns
            .iter()
            .map(|&ip| sockets.add(dns::Socket::new(&[ip.into()], Vec::new())))
            .collect();
        Ok(Hold(Arc::new(Self {
            cfg,
            sock,
            wake: Notify::new(),
            up: Notify::new(),
            stop,
            epoch: now,
            stack: Mutex::new(Stack {
                iface,
                sockets,
                link,
                dns,
                closing: Vec::new(),
                holds: 1,
                idle_since: now,
                timers_at: now,
                ended: false,
            }),
        })))
    }

    fn stack(&self) -> MutexGuard<'_, Stack> {
        lock(&self.stack)
    }

    /// Keeps the run from ending as idle; `None` once it ended.
    fn hold(run: &Arc<Self>) -> Option<Hold> {
        let mut st = run.stack();
        if st.ended {
            return None;
        }
        st.holds += 1;
        Some(Hold(Arc::clone(run)))
    }

    fn is_up(&self) -> bool {
        self.stack().link.session_age().is_some()
    }

    /// Asks for a session until there is one.
    async fn handshake(&self) {
        loop {
            let up = self.up.notified();
            tokio::pin!(up);
            // Before the check, so that a handshake in between is not missed.
            up.as_mut().enable();
            if self.is_up() {
                return;
            }
            {
                let out = &mut self.stack().link.out;
                let room = out.batch.room(HANDSHAKE_LEN);
                if let TunnResult::WriteToNetwork(d) =
                    out.tunn.format_handshake_initiation(room, true)
                {
                    let len = d.len();
                    out.batch.push(len);
                }
            }
            self.wake.notify_one();
            let _ = timeout(HANDSHAKE_RETRY, up).await;
        }
    }

    /// Takes in the waiting datagrams, runs the stack and the timers, and swaps what is to be
    /// sent into the empty `batch`.
    fn pass(&self, batch: &mut Batch) -> Next {
        let mut guard = self.stack();
        let st = &mut *guard;
        let now = Instant::now();
        let clock = now.duration_since(self.epoch).as_micros() as i64;
        let clock = StackInstant::from_micros(clock);
        st.link.budget = BATCH;
        st.link.more = false;
        st.link.failed = false;
        let mut wire = Wire {
            link: &mut st.link,
            sock: &self.sock,
            now,
        };
        st.iface.poll(clock, &mut wire, &mut st.sockets);
        if std::mem::take(&mut st.link.handshake) {
            self.up.notify_waiters();
        }
        let end = if now >= st.timers_at {
            st.timers(now)
        } else {
            None
        };
        // With a full batch the last ACK of a stream may not have left yet.
        if !st.link.out.batch.is_full() {
            st.reap(now);
        }
        std::mem::swap(&mut st.link.out.batch, batch);
        if let Some(end) = end {
            end
        } else if st.link.failed {
            Next::Backoff
        } else if st.link.more {
            Next::Wait(Duration::ZERO)
        } else {
            let timers = st.timers_at.duration_since(now);
            let stack = st.iface.poll_delay(clock, &st.sockets);
            Next::Wait(stack.map_or(timers, |d| timers.min(d.into())))
        }
    }

    /// Sends and empties `batch`. A datagram the system refuses is lost, like on any network.
    async fn send(&self, batch: &mut Batch) {
        let mut rest = &batch.buf[..];
        for &len in &batch.lens {
            let (datagram, tail) = rest.split_at(len);
            rest = tail;
            tokio::select! {
                biased;
                _ = self.sock.send(datagram) => {}
                () = self.stop.cancelled() => break,
            }
        }
        batch.clear();
    }

    fn stats(&self) -> Stats {
        self.stack().stats()
    }

    /// Closes every socket for good and stops the driver.
    fn end(&self) -> Stats {
        self.stop.cancel();
        let mut st = self.stack();
        st.ended = true;
        let stats = st.stats();
        for (_, socket) in st.sockets.iter_mut() {
            match socket {
                Socket::Tcp(s) => s.abort(),
                Socket::Udp(s) => s.close(),
                _ => {}
            }
        }
        stats
    }
}

impl Stack {
    fn tcp(&mut self, handle: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut(handle)
    }

    fn udp(&mut self, handle: SocketHandle) -> &mut udp::Socket<'static> {
        self.sockets.get_mut(handle)
    }

    fn stats(&self) -> Stats {
        let (_, tx, rx, _, _) = self.link.out.tunn.stats();
        let sockets = self
            .sockets
            .iter()
            .filter(|(_, s)| matches!(s, Socket::Tcp(_) | Socket::Udp(_)))
            .count();
        Stats {
            handshake: self.link.session_age(),
            rx_bytes: rx as u64,
            tx_bytes: tx as u64,
            connections: sockets - self.closing.len(),
        }
    }

    /// An unused local port, an even one for TCP as Linux picks them. The run must not have
    /// ended: nothing would drive a new socket.
    fn free_port(&self, tcp: bool) -> Result<u16, DialError> {
        if self.ended {
            return Err(DialError::Down(STOPPED.to_owned()));
        }
        let first = getrandom::u32().unwrap_or_default() as u16 % PORTS;
        (0..PORTS)
            .map(|i| FIRST_PORT + (first + i) % PORTS)
            .filter(|port| !tcp || port % 2 == 0)
            .find(|&port| {
                !self.sockets.iter().any(|(_, s)| match s {
                    Socket::Tcp(s) => s.local_endpoint().is_some_and(|e| e.port == port),
                    Socket::Udp(s) => s.endpoint().port == port,
                    _ => false,
                })
            })
            .ok_or_else(|| DialError::Unreachable("the tunnel has no free port".to_owned()))
    }

    /// The session's timers and the checks for a dead or unused tunnel.
    fn timers(&mut self, now: Instant) -> Option<Next> {
        self.timers_at = now + TICK;
        let out = &mut self.link.out;
        match out.tunn.update_timers(out.batch.room(HANDSHAKE_LEN)) {
            TunnResult::WriteToNetwork(d) => {
                let len = d.len();
                out.batch.push(len);
            }
            // boringtun also gives up on a healthy session nobody sent data through.
            TunnResult::Err(SessionError::ConnectionExpired) => {
                let used = out
                    .last_tx
                    .is_some_and(|t| now.duration_since(t) < SESSION_LIFE);
                return Some(if used {
                    Next::Down("the WireGuard session expired".to_owned())
                } else {
                    Next::Idle
                });
            }
            _ => {}
        }
        if out
            .unanswered_since
            .is_some_and(|t| now.duration_since(t) >= UNANSWERED_LIMIT)
        {
            return Some(Next::Down(format!(
                "{} stopped answering",
                self.link.cfg.endpoint
            )));
        }
        if self.holds == 0 && now.duration_since(self.idle_since) >= IDLE_LIMIT {
            // Here, under the lock: a dial after it must not take this run.
            self.ended = true;
            return Some(Next::Idle);
        }
        // The stack drops received data at the end of TIME-WAIT, but keeps that of an aborted
        // socket for its reader.
        for (_, socket) in self.sockets.iter_mut() {
            if let Socket::Tcp(s) = socket
                && s.state() == tcp::State::TimeWait
            {
                s.abort();
            }
        }
        None
    }

    /// Removes the dropped streams that are closed and resets the ones that take too long.
    fn reap(&mut self, now: Instant) {
        let sockets = &mut self.sockets;
        self.closing.retain(|&(handle, until)| {
            let socket = sockets.get_mut::<tcp::Socket<'static>>(handle);
            let done = match socket.state() {
                tcp::State::TimeWait => true,
                // An aborted socket has its remote address until the reset left.
                tcp::State::Closed => socket.remote_endpoint().is_none(),
                _ => {
                    if now >= until {
                        socket.abort();
                    }
                    false
                }
            };
            if done {
                sockets.remove(handle);
            }
            !done
        });
    }
}

/// The WireGuard session and its buffers.
struct Link {
    out: Outgoing,
    cfg: Arc<WireGuardClientConfig>,
    endpoint: IpAddr,
    /// The last received datagram and the packet in it.
    datagram: Vec<u8>,
    packet: Vec<u8>,
    /// The last authenticated datagram.
    last_rx: Instant,
    /// Datagrams this pass may still receive.
    budget: usize,
    /// The pass stopped at a limit: more is waiting.
    more: bool,
    /// Receiving failed in this pass.
    failed: bool,
    /// A handshake completed in this pass.
    handshake: bool,
}

/// The sending half: packets are encrypted into the batch the driver sends.
struct Outgoing {
    tunn: Tunn,
    batch: Batch,
    /// The packet being built.
    packet: Vec<u8>,
    disguise: Disguise,
    /// The last data packet; keepalives and handshakes do not count.
    last_tx: Option<Instant>,
    /// The first data packet since the peer last sent anything.
    unanswered_since: Option<Instant>,
}

/// Datagrams back to back in one reused buffer.
#[derive(Default)]
struct Batch {
    buf: Vec<u8>,
    lens: Vec<usize>,
    used: usize,
}

impl Batch {
    /// Space for one more datagram of up to `len` bytes; [`Self::push`] keeps it.
    fn room(&mut self, len: usize) -> &mut [u8] {
        let end = self.used + len.max(HANDSHAKE_LEN);
        if self.buf.len() < end {
            self.buf.resize(end.next_power_of_two(), 0);
        }
        &mut self.buf[self.used..end]
    }

    fn push(&mut self, len: usize) {
        self.used += len;
        self.lens.push(len);
    }

    fn is_full(&self) -> bool {
        self.lens.len() >= BATCH
    }

    fn clear(&mut self) {
        self.lens.clear();
        self.used = 0;
    }
}

impl Outgoing {
    /// Encrypts the first `len` bytes of `packet`.
    fn seal(&mut self, len: usize, now: Instant) {
        let room = self.batch.room(len + DATA_OVERHEAD);
        // Without a session boringtun keeps the packet and asks for one.
        if let TunnResult::WriteToNetwork(d) = self.tunn.encapsulate(&self.packet[..len], room) {
            let len = d.len();
            self.batch.push(len);
        }
        self.sent(now);
    }

    /// Sends the packets boringtun kept until there was a session.
    fn flush(&mut self, now: Instant) {
        loop {
            let room = self.batch.room(self.packet.len() + DATA_OVERHEAD);
            let TunnResult::WriteToNetwork(d) = self.tunn.decapsulate(None, &[], room) else {
                return;
            };
            let len = d.len();
            self.batch.push(len);
            // It keeps keepalives too, and a peer never answers those.
            if len > DATA_OVERHEAD {
                self.sent(now);
            }
        }
    }

    fn sent(&mut self, now: Instant) {
        self.last_tx = Some(now);
        self.unanswered_since.get_or_insert(now);
    }
}

impl Link {
    /// Age of the session, `None` without a usable one.
    fn session_age(&self) -> Option<Duration> {
        self.out
            .tunn
            .time_since_last_handshake()
            .filter(|age| *age < SESSION_LIFE)
    }

    /// Decrypts the first `len` bytes of `datagram`; the length of the packet it left in
    /// `packet`, if there is one for the stack.
    fn open(&mut self, len: usize, now: Instant) -> Option<usize> {
        // boringtun takes an empty datagram, which anyone can send, for a call of its own.
        if len == 0 {
            return None;
        }
        let mut packet = None;
        let mut flush = false;
        match self.out.tunn.decapsulate(
            Some(self.endpoint),
            &self.datagram[..len],
            &mut self.packet,
        ) {
            TunnResult::WriteToNetwork(d) => {
                let cookie = d.len() == COOKIE_REPLY.1 && d[0] == COOKIE_REPLY.0;
                self.out.batch.room(d.len())[..d.len()].copy_from_slice(d);
                self.out.batch.push(d.len());
                // A cookie answers a datagram that only passed the MAC check.
                if cookie {
                    return None;
                }
                flush = true;
            }
            TunnResult::WriteToTunnelV4(p, src) => {
                packet = self.cfg.allows(src.into()).then_some(p.len());
            }
            TunnResult::WriteToTunnelV6(p, src) => {
                packet = self.cfg.allows(src.into()).then_some(p.len());
            }
            TunnResult::Done => {}
            TunnResult::Err(_) => return None,
        }
        self.last_rx = now;
        self.out.unanswered_since = None;
        if flush {
            self.handshake = true;
            self.out.flush(now);
        }
        packet
    }
}

/// The stack's network device: the session over the UDP socket.
struct Wire<'a> {
    link: &'a mut Link,
    sock: &'a UdpSocket,
    now: Instant,
}

struct Rx<'a>(&'a [u8]);

struct Tx<'a> {
    out: &'a mut Outgoing,
    now: Instant,
}

impl Device for Wire<'_> {
    type RxToken<'a>
        = Rx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Tx<'a>
    where
        Self: 'a;

    fn receive(&mut self, _: StackInstant) -> Option<(Rx<'_>, Tx<'_>)> {
        let link = &mut *self.link;
        let len = loop {
            if link.budget == 0 || link.out.batch.is_full() {
                link.more = true;
                return None;
            }
            link.budget -= 1;
            let len = match self.sock.try_recv(&mut link.datagram) {
                Ok(len) => len,
                Err(e) => {
                    link.failed = e.kind() != io::ErrorKind::WouldBlock;
                    return None;
                }
            };
            if let Some(len) = link.open(len, self.now) {
                break len;
            }
        };
        link.out.disguise.received(&link.packet[..len]);
        let tx = Tx {
            out: &mut link.out,
            now: self.now,
        };
        Some((Rx(&link.packet[..len]), tx))
    }

    fn transmit(&mut self, _: StackInstant) -> Option<Tx<'_>> {
        if self.link.out.batch.is_full() {
            self.link.more = true;
            return None;
        }
        Some(Tx {
            out: &mut self.link.out,
            now: self.now,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.link.cfg.mtu;
        // `Disguise` changes the headers and fills these in.
        caps.checksum.ipv4 = Checksum::Rx;
        caps.checksum.tcp = Checksum::Rx;
        caps
    }
}

impl RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let packet = &mut self.out.packet[..len];
        let r = f(packet);
        if self.out.disguise.apply(packet) {
            self.out.seal(len, self.now);
        }
        r
    }
}

/// A user of a run.
struct Hold(Arc<Run>);

impl Deref for Hold {
    type Target = Run;

    fn deref(&self) -> &Run {
        &self.0
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        let mut st = self.stack();
        st.holds -= 1;
        if st.holds == 0 {
            st.idle_since = Instant::now();
        }
    }
}

impl Hold {
    /// Starts a connection from `local` to `remote`.
    fn tcp(self, local: IpAddr, remote: SocketAddr) -> Result<WgStream, DialError> {
        let (recv, send) = tcp_buffers(self.stack().stats().connections);
        let buffer = |len| tcp::SocketBuffer::new(vec![0; len]);
        let mut socket = tcp::Socket::new(buffer(recv), buffer(send));
        // Without it one lost burst can stall an upload for a minute.
        socket.set_congestion_control(tcp::CongestionControl::Cubic);
        socket.set_nagle_enabled(false);
        socket.set_keep_alive(Some(TCP_KEEP_ALIVE.into()));
        socket.set_timeout(Some(TCP_TIMEOUT.into()));
        socket.set_tsval_generator(Some(tcp_clock));
        let socket = {
            let mut st = self.stack();
            let port = st.free_port(true)?;
            socket
                .connect(st.iface.context(), remote, (local, port))
                .map_err(|e| DialError::Unreachable(format!("{remote}: {e}")))?;
            st.sockets.add(socket)
        };
        self.wake.notify_one();
        Ok(WgStream { socket, run: self })
    }

    fn udp(self) -> Result<WgUdp, DialError> {
        let buffer = || {
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_PACKETS],
                vec![0; UDP_BUFFER],
            )
        };
        let mut socket = udp::Socket::new(buffer(), buffer());
        let socket = {
            let mut st = self.stack();
            let port = st.free_port(false)?;
            socket
                .bind(port)
                .map_err(|e| DialError::Unreachable(format!("bind port {port}: {e}")))?;
            st.sockets.add(socket)
        };
        Ok(WgUdp { socket, run: self })
    }

    /// Asks the DNS server with this index.
    fn query(&self, server: usize, name: &str, kind: DnsQueryType) -> Result<Query<'_>, DialError> {
        let mut guard = self.stack();
        let st = &mut *guard;
        let socket = st.dns[server];
        let query = st
            .sockets
            .get_mut::<dns::Socket<'static>>(socket)
            .start_query(st.iface.context(), name, kind)
            .map_err(|e| DialError::NotResolved(format!("{name:?}: {e}")))?;
        drop(guard);
        self.wake.notify_one();
        Ok(Query {
            run: self,
            socket,
            query,
            answered: false,
        })
    }
}

/// A DNS question; dropping it cancels it.
struct Query<'a> {
    run: &'a Run,
    socket: SocketHandle,
    query: dns::QueryHandle,
    /// The stack forgot the query with its answer.
    answered: bool,
}

impl Query<'_> {
    /// The addresses in the answer, none for a negative one.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Vec<IpAddr>> {
        let mut st = self.run.stack();
        let socket = st.sockets.get_mut::<dns::Socket<'static>>(self.socket);
        let ips = match socket.get_query_result(self.query) {
            Err(dns::GetQueryResultError::Pending) => {
                socket.register_query_waker(self.query, cx.waker());
                return Poll::Pending;
            }
            Err(dns::GetQueryResultError::Failed) => Vec::new(),
            Ok(ips) => ips.into_iter().map(IpAddr::from).collect(),
        };
        self.answered = true;
        Poll::Ready(ips)
    }
}

impl Drop for Query<'_> {
    fn drop(&mut self) {
        if !self.answered {
            self.run
                .stack()
                .sockets
                .get_mut::<dns::Socket<'static>>(self.socket)
                .cancel_query(self.query);
        }
    }
}

/// A TCP connection through a tunnel.
pub(super) struct WgStream {
    socket: SocketHandle,
    run: Hold,
}

impl WgStream {
    /// Waits for the target; `false` when it refused or the run ended.
    async fn connected(&self) -> bool {
        poll_fn(|cx| {
            let mut st = self.run.stack();
            let socket = st.tcp(self.socket);
            match socket.state() {
                tcp::State::SynSent | tcp::State::SynReceived => {
                    socket.register_send_waker(cx.waker());
                    Poll::Pending
                }
                state => Poll::Ready(state != tcp::State::Closed),
            }
        })
        .await
    }
}

impl AsyncRead for WgStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.remaining();
        let mut st = self.run.stack();
        let socket = st.tcp(self.socket);
        while buf.remaining() > 0 {
            let read = socket.recv(|data| {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                (n, n)
            });
            match read {
                Ok(0) if buf.remaining() == before => {
                    socket.register_recv_waker(cx.waker());
                    return Poll::Pending;
                }
                Ok(0) => break,
                Ok(_) => {}
                Err(_) if buf.remaining() < before => break,
                Err(tcp::RecvError::Finished) => return Poll::Ready(Ok(())),
                Err(tcp::RecvError::InvalidState) => {
                    return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
                }
            }
        }
        drop(st);
        // The window has grown.
        self.run.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WgStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut st = self.run.stack();
        let socket = st.tcp(self.socket);
        match socket.send_slice(buf) {
            Ok(0) if !buf.is_empty() => {
                socket.register_send_waker(cx.waker());
                Poll::Pending
            }
            Ok(n) => {
                drop(st);
                self.run.wake.notify_one();
                Poll::Ready(Ok(n))
            }
            Err(tcp::SendError::InvalidState) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Ready once the target has everything: what a dropped stream still holds may be cut off.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.run.stack();
        let socket = st.tcp(self.socket);
        socket.close();
        let done = if socket.send_queue() == 0 {
            Poll::Ready(Ok(()))
        } else if socket.state() == tcp::State::Closed {
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        } else {
            socket.register_send_waker(cx.waker());
            Poll::Pending
        };
        drop(st);
        self.run.wake.notify_one();
        done
    }
}

impl Drop for WgStream {
    fn drop(&mut self) {
        let mut st = self.run.stack();
        if st.ended {
            st.sockets.remove(self.socket);
            return;
        }
        let socket = st.tcp(self.socket);
        let limit = if socket.send_queue() == 0 {
            CLOSE_LIMIT
        } else {
            FLUSH_LIMIT
        };
        socket.close();
        st.closing.push((self.socket, Instant::now() + limit));
        drop(st);
        self.run.wake.notify_one();
    }
}

/// A UDP socket through a tunnel.
pub(super) struct WgUdp {
    socket: SocketHandle,
    run: Hold,
}

impl WgUdp {
    /// Queues a datagram; one the tunnel cannot carry (address, family, MTU, full queue) is
    /// dropped.
    pub(super) fn send_to(&self, payload: &[u8], dst: SocketAddr) {
        let cfg = &self.run.cfg;
        let Some(local) = cfg.local_ip(dst.ip()).filter(|_| cfg.allows(dst.ip())) else {
            return;
        };
        let ip_header = if dst.is_ipv4() { 20 } else { 40 };
        if payload.len() + UDP_HEADER + ip_header > cfg.mtu {
            return;
        }
        let mut meta = udp::UdpMetadata::from(dst);
        meta.local_address = Some(local.into());
        if self
            .run
            .stack()
            .udp(self.socket)
            .send_slice(payload, meta)
            .is_ok()
        {
            self.run.wake.notify_one();
        }
    }

    /// Replaces `buf` with the next datagram and returns its source; `ConnectionAborted` once
    /// the tunnel stopped.
    pub(super) async fn recv_from(&self, buf: &mut Vec<u8>) -> io::Result<SocketAddr> {
        poll_fn(|cx| {
            let mut st = self.run.stack();
            let socket = st.udp(self.socket);
            if let Ok((payload, meta)) = socket.recv() {
                buf.clear();
                buf.extend_from_slice(payload);
                return Poll::Ready(Ok(meta.endpoint.into()));
            }
            if !socket.is_open() {
                return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
            }
            socket.register_recv_waker(cx.waker());
            Poll::Pending
        })
        .await
    }
}

impl Drop for WgUdp {
    fn drop(&mut self) {
        self.run.stack().sockets.remove(self.socket);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use smoltcp::wire::IpListenEndpoint;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::task::AbortHandle;

    use super::*;

    const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
    const TARGET6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 8));
    /// The peer drops everything sent to it.
    const BLACK_HOLE: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 66));
    const DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 53));
    const ECHO: u16 = 7;
    /// The UDP echo of this comes from [`BLACK_HOLE`].
    const SPOOF: &[u8] = b"spoof";
    const MTU: usize = 1420;

    /// Regression: a target that sent more than the buffer holds before the first ACK stopped the
    /// tunnel with a panic in smoltcp, which had announced a window larger than the buffer.
    #[test]
    fn a_receive_buffer_holds_what_the_syn_announces() {
        let mut total = 0;
        for open in 0..512 {
            let (recv, send) = tcp_buffers(open);
            // As smoltcp derives it.
            let scale = usize::BITS - recv.leading_zeros() - 16;
            assert_eq!(65_535 << scale, recv, "with {open} others");
            total += recv + send;
        }
        assert!(total < 300 << 20, "{total} bytes for a full bridge");
    }

    /// A VPN server that is every address behind it: TCP and UDP echo on port 7, DNS on 53,
    /// a reset for any other TCP port.
    struct Peer {
        endpoint: String,
        secret: StaticSecret,
        client: StaticSecret,
        shared: Arc<Shared>,
        task: AbortHandle,
    }

    #[derive(Default)]
    struct Shared {
        /// Ignores the client, like a dead server.
        mute: AtomicBool,
        datagrams: AtomicUsize,
        echoed: AtomicUsize,
        asked: Mutex<Vec<String>>,
    }

    impl Drop for Peer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    #[derive(Default)]
    struct Queue {
        rx: VecDeque<Vec<u8>>,
        tx: Vec<Vec<u8>>,
    }

    struct QueueRx(Vec<u8>);
    struct QueueTx<'a>(&'a mut Vec<Vec<u8>>);

    impl RxToken for QueueRx {
        fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
            f(&self.0)
        }
    }

    impl TxToken for QueueTx<'_> {
        fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
            let mut packet = vec![0; len];
            let r = f(&mut packet);
            self.0.push(packet);
            r
        }
    }

    impl Device for Queue {
        type RxToken<'a> = QueueRx;
        type TxToken<'a> = QueueTx<'a>;

        fn receive(&mut self, _: StackInstant) -> Option<(QueueRx, QueueTx<'_>)> {
            Some((QueueRx(self.rx.pop_front()?), QueueTx(&mut self.tx)))
        }

        fn transmit(&mut self, _: StackInstant) -> Option<QueueTx<'_>> {
            (self.tx.len() < 256).then_some(QueueTx(&mut self.tx))
        }

        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = MTU;
            caps
        }
    }

    impl Peer {
        async fn start() -> Self {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let secret = StaticSecret::from([7; 32]);
            let client = StaticSecret::from([9; 32]);
            let tunn = Tunn::new(
                secret.clone(),
                PublicKey::from(&client),
                Some([3; 32]),
                None,
                1,
                None,
            );
            let shared = Arc::<Shared>::default();
            Self {
                endpoint: sock.local_addr().unwrap().to_string(),
                secret,
                client,
                task: tokio::spawn(serve(sock, tunn, Arc::clone(&shared))).abort_handle(),
                shared,
            }
        }

        fn config(&self) -> WireGuardClientConfig {
            WireGuardClientConfig {
                private_key: self.client.to_bytes(),
                v4: Some(Ipv4Addr::new(10, 9, 0, 2)),
                v6: Some("fd09::2".parse().unwrap()),
                dns: vec![DNS],
                mtu: MTU,
                peer_public: PublicKey::from(&self.secret).to_bytes(),
                preshared: Some([3; 32]),
                endpoint: self.endpoint.clone(),
                allowed: vec![
                    (Ipv4Addr::UNSPECIFIED.into(), 0),
                    (Ipv6Addr::UNSPECIFIED.into(), 0),
                ],
                keepalive: None,
            }
        }

        fn tunnel(&self) -> Arc<Tunnel> {
            tunnel(self.config())
        }

        fn mute(&self) {
            self.shared.mute.store(true, Ordering::SeqCst);
        }

        fn datagrams(&self) -> usize {
            self.shared.datagrams.load(Ordering::SeqCst)
        }

        fn asked(&self) -> Vec<String> {
            lock(&self.shared.asked).clone()
        }
    }

    fn tunnel(cfg: WireGuardClientConfig) -> Arc<Tunnel> {
        Tunnel::new("us".to_owned(), cfg, Weak::new())
    }

    async fn serve(sock: UdpSocket, mut tunn: Tunn, shared: Arc<Shared>) {
        let epoch = Instant::now();
        let mut queue = Queue::default();
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut queue,
            StackInstant::ZERO,
        );
        let (v4, v6) = (Ipv4Addr::new(10, 9, 0, 1), "fd09::1".parse().unwrap());
        iface.update_ip_addrs(|a| {
            a.extend([
                IpCidr::new(IpAddr::V4(v4).into(), 32),
                IpCidr::new(IpAddr::V6(v6).into(), 128),
            ]);
        });
        iface.set_any_ip(true);
        iface.routes_mut().add_default_ipv4_route(v4).unwrap();
        iface.routes_mut().add_default_ipv6_route(v6).unwrap();
        let mut sockets = SocketSet::new(Vec::new());
        let tcp: Vec<_> = (0..4)
            .map(|_| {
                let buffer = || tcp::SocketBuffer::new(vec![0; 1 << 20]);
                let mut s = tcp::Socket::new(buffer(), buffer());
                s.listen(ECHO).unwrap();
                sockets.add(s)
            })
            .collect();
        let udp = [ECHO, 53].map(|port| {
            let buffer =
                || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 65_536]);
            let mut s = udp::Socket::new(buffer(), buffer());
            s.bind(port).unwrap();
            sockets.add(s)
        });
        let (mut datagram, mut out) = (vec![0; 65_535], vec![0; 65_535]);
        let mut client = None;
        loop {
            let clock = StackInstant::from_micros(epoch.elapsed().as_micros() as i64);
            let wait = iface
                .poll_delay(clock, &sockets)
                .map_or(TICK, Duration::from)
                .min(TICK);
            let mut next = if wait.is_zero() {
                tokio::task::yield_now().await;
                sock.try_recv_from(&mut datagram).ok()
            } else {
                timeout(wait, sock.recv_from(&mut datagram))
                    .await
                    .ok()
                    .map(Result::unwrap)
            };
            while let Some((len, from)) = next {
                shared.datagrams.fetch_add(1, Ordering::SeqCst);
                if !shared.mute.load(Ordering::SeqCst) {
                    client = Some(from);
                    match tunn.decapsulate(Some(from.ip()), &datagram[..len], &mut out) {
                        TunnResult::WriteToNetwork(d) => {
                            sock.send_to(d, from).await.unwrap();
                        }
                        TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                            if Tunn::dst_address(p) != Some(BLACK_HOLE) {
                                queue.rx.push_back(p.to_vec());
                            }
                        }
                        TunnResult::Done => {}
                        TunnResult::Err(e) => panic!("the peer got a bad datagram: {e:?}"),
                    }
                }
                next = (queue.rx.len() < 64)
                    .then(|| sock.try_recv_from(&mut datagram).ok())
                    .flatten();
            }
            let clock = StackInstant::from_micros(epoch.elapsed().as_micros() as i64);
            iface.poll(clock, &mut queue, &mut sockets);
            for &handle in &tcp {
                let s = sockets.get_mut::<tcp::Socket<'_>>(handle);
                if !s.is_open() {
                    s.abort();
                    s.listen(ECHO).unwrap();
                }
                while s.can_recv() && s.can_send() {
                    let room = s.send_capacity() - s.send_queue();
                    let data = s
                        .recv(|d| {
                            let n = d.len().min(room);
                            (n, d[..n].to_vec())
                        })
                        .unwrap();
                    s.send_slice(&data).unwrap();
                    shared.echoed.fetch_add(data.len(), Ordering::SeqCst);
                }
                if s.state() == tcp::State::CloseWait && !s.can_recv() {
                    s.close();
                }
            }
            for handle in udp {
                let s = sockets.get_mut::<udp::Socket<'_>>(handle);
                while let Ok((payload, mut meta)) = s.recv() {
                    let payload = payload.to_vec();
                    if payload == SPOOF {
                        meta.local_address = Some(BLACK_HOLE.into());
                    }
                    if s.endpoint() == IpListenEndpoint::from(ECHO) {
                        s.send_slice(&payload, meta).unwrap();
                    } else if meta.local_address == Some(DNS.into()) {
                        let (name, reply) = answer(&payload);
                        lock(&shared.asked).push(name);
                        s.send_slice(&reply, meta).unwrap();
                    }
                }
            }
            iface.poll(clock, &mut queue, &mut sockets);
            let Some(client) = client.filter(|_| !shared.mute.load(Ordering::SeqCst)) else {
                queue.tx.clear();
                continue;
            };
            if let TunnResult::WriteToNetwork(d) = tunn.update_timers(&mut out) {
                sock.send_to(d, client).await.unwrap();
            }
            for packet in queue.tx.drain(..) {
                if let TunnResult::WriteToNetwork(d) = tunn.encapsulate(&packet, &mut out) {
                    sock.send_to(d, client).await.unwrap();
                }
            }
        }
    }

    /// The DNS zone behind the tunnel: `four.test` has an A record, `six.test` an AAAA record,
    /// other names do not exist. Returns the question as `NAME TYPE` too.
    fn answer(query: &[u8]) -> (String, Vec<u8>) {
        let mut at = 12;
        let mut labels = Vec::new();
        while query[at] != 0 {
            let end = at + 1 + usize::from(query[at]);
            labels.push(String::from_utf8(query[at + 1..end].to_vec()).unwrap());
            at = end;
        }
        let kind = u16::from_be_bytes([query[at + 1], query[at + 2]]);
        let name = labels.join(".");
        let (rcode, data) = match (name.as_str(), kind, TARGET, TARGET6) {
            ("four.test", 1, IpAddr::V4(ip), _) => (0, ip.octets().to_vec()),
            ("six.test", 28, _, IpAddr::V6(ip)) => (0, ip.octets().to_vec()),
            ("four.test" | "six.test", ..) => (0, Vec::new()),
            _ => (3, Vec::new()),
        };
        let mut reply = query[..2].to_vec();
        reply.extend([0x81, 0x80 | rcode, 0, 1, 0, u8::from(!data.is_empty())]);
        reply.extend([0; 4]);
        reply.extend(&query[12..at + 5]);
        if !data.is_empty() {
            reply.extend([0xc0, 12]);
            reply.extend(kind.to_be_bytes());
            reply.extend([0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
            reply.extend(data);
        }
        (format!("{name} {kind}"), reply)
    }

    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "timed out: {what}");
            sleep(Duration::from_millis(10)).await;
        }
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_carries_data_both_ways() {
        let peer = Peer::start().await;
        let t = peer.tunnel();
        assert_eq!((t.status().state, t.health()), ("idle", Health::Ready));
        for ip in [TARGET, TARGET6] {
            let data = pattern(3 << 20);
            let stream = t.connect(ip, ECHO).await.unwrap();
            assert_eq!((t.status().state, t.status().connections), ("up", 1));
            let (mut read, mut write) = tokio::io::split(stream);
            let sent = data.clone();
            let writer = tokio::spawn(async move {
                write.write_all(&sent).await.unwrap();
                write.shutdown().await.unwrap();
            });
            let mut got = Vec::new();
            read.read_to_end(&mut got).await.unwrap();
            writer.await.unwrap();
            assert!(got == data, "{ip}: {} bytes came back", got.len());
        }
        let status = t.status();
        assert_eq!((status.connections, status.error.as_str()), (0, ""));
        assert!(status.rx_bytes > 6 << 20 && status.tx_bytes > 6 << 20);
        assert!(status.last_handshake_secs.is_some());
        t.stop();
        let ended = t.status();
        assert_eq!(ended.state, "idle");
        assert!(ended.rx_bytes >= status.rx_bytes, "ended runs still count");
        assert!(matches!(
            t.connect(TARGET, ECHO).await,
            Err(DialError::Down(_))
        ));
    }

    #[tokio::test]
    async fn a_dropped_stream_still_delivers_its_data() {
        let peer = Peer::start().await;
        let t = peer.tunnel();
        let mut stream = t.connect(TARGET, ECHO).await.unwrap();
        stream.write_all(&pattern(200_000)).await.unwrap();
        drop(stream);
        until("the peer has everything", || {
            peer.shared.echoed.load(Ordering::SeqCst) == 200_000
        })
        .await;
        until("the socket is gone", || {
            let st = lock(&t.state);
            st.run.as_ref().unwrap().stack().closing.is_empty()
        })
        .await;
    }

    #[tokio::test]
    async fn received_data_outlives_the_connection() {
        let peer = Peer::start().await;
        let t = peer.tunnel();
        let mut stream = t.connect(TARGET, ECHO).await.unwrap();
        let data = pattern(100_000);
        stream.write_all(&data).await.unwrap();
        stream.shutdown().await.unwrap();
        until("the connection is closed", || {
            stream.run.stack().tcp(stream.socket).state() == tcp::State::Closed
        })
        .await;
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert!(got == data, "{} bytes", got.len());
        assert_eq!(stream.read(&mut [0; 8]).await.unwrap(), 0);
        assert!(stream.write(b"x").await.is_err());
    }

    #[tokio::test]
    async fn a_refused_connection_leaves_the_tunnel_up() {
        let peer = Peer::start().await;
        let t = peer.tunnel();
        assert_eq!(t.connect(TARGET, 9).await.err(), Some(DialError::Refused));
        assert_eq!((t.status().state, t.health()), ("up", Health::Ready));
    }

    #[tokio::test]
    async fn addresses_outside_the_tunnel_are_refused_without_a_handshake() {
        let peer = Peer::start().await;
        let mut cfg = peer.config();
        cfg.allowed = vec![(TARGET, 32), (Ipv6Addr::UNSPECIFIED.into(), 0)];
        cfg.v6 = None;
        let t = tunnel(cfg);
        for ip in [BLACK_HOLE, TARGET6] {
            assert!(matches!(
                t.connect(ip, ECHO).await,
                Err(DialError::Unreachable(_))
            ));
        }
        // The configured server is outside AllowedIPs.
        assert!(matches!(
            t.resolve("four.test").await,
            Err(DialError::NotResolved(e)) if e.contains("add DNS")
        ));
        assert_eq!(t.resolve("198.51.100.8").await, Ok(vec![TARGET]));
        assert_eq!((peer.datagrams(), t.status().state), (0, "idle"));
    }

    #[tokio::test]
    async fn a_closed_endpoint_takes_the_tunnel_down() {
        let peer = Peer::start().await;
        let mut cfg = peer.config();
        let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cfg.endpoint = closed.local_addr().unwrap().to_string();
        drop(closed);
        let t = tunnel(cfg);
        let began = Instant::now();
        let (a, b) = tokio::join!(t.connect(TARGET, ECHO), async {
            until("connecting", || t.status().state == "connecting").await;
            t.probe();
            t.udp().await
        });
        let Err(DialError::Down(reason)) = a else {
            panic!("connected to nothing");
        };
        assert_eq!(b.err(), Some(DialError::Down(reason.clone())));
        assert!(
            began.elapsed() < HANDSHAKE_LIMIT * 2,
            "the second caller shares the first one's failure"
        );
        assert_eq!(t.health(), Health::Down);
        let status = t.status();
        assert_eq!((status.state, status.error), ("down", reason));

        lock(&t.state).failure.as_mut().unwrap().at -= RETRY_DELAY;
        assert_eq!(t.health(), Health::Probe);
        t.probe();
        until("the probe runs", || t.status().state == "connecting").await;
        until("the probe failed", || t.health() == Health::Down).await;
    }

    #[tokio::test]
    async fn a_failed_tunnel_recovers() {
        let peer = Peer::start().await;
        let t = peer.tunnel();
        t.down(None, "test");
        assert_eq!(t.health(), Health::Down);
        t.connect(TARGET, ECHO).await.unwrap();
        assert_eq!((t.status().state, t.health()), ("up", Health::Ready));
    }

    #[tokio::test]
    async fn a_silent_target_is_not_a_dead_tunnel() {
        let peer = Peer::start().await;
        let dead = Peer::start().await;
        let (t, d) = (peer.tunnel(), dead.tunnel());
        d.connect(TARGET, ECHO).await.unwrap();
        dead.mute();
        let (silent, down) = tokio::join!(t.connect(BLACK_HOLE, 80), d.connect(TARGET, ECHO));
        assert_eq!(silent.err(), Some(DialError::Timeout));
        assert_eq!(t.health(), Health::Ready);
        assert!(matches!(down, Err(DialError::Down(_))));
        assert_eq!(d.health(), Health::Down);
    }

    #[tokio::test]
    async fn names_resolve_through_the_tunnel() {
        let peer = Peer::start().await;
        let t = peer.tunnel();
        assert_eq!(t.resolve("Four.TEST.").await, Ok(vec![TARGET]));
        assert_eq!(t.resolve("four.test").await, Ok(vec![TARGET]));
        assert_eq!(peer.asked(), ["four.test 1"], "the second one is cached");
        assert_eq!(t.resolve("six.test").await, Ok(vec![TARGET6]));
        for bad in ["none.test", "a..test", ""] {
            assert!(
                matches!(t.resolve(bad).await, Err(DialError::NotResolved(_))),
                "{bad:?}"
            );
        }
        assert_eq!(t.status().connections, 0, "queries are not connections");
    }

    #[tokio::test]
    async fn a_silent_name_server_hands_over() {
        let peer = Peer::start().await;
        let mut cfg = peer.config();
        cfg.dns = vec![BLACK_HOLE, BLACK_HOLE, DNS];
        let t = tunnel(cfg);
        assert_eq!(t.resolve("four.test").await, Ok(vec![TARGET]));

        let mut cfg = peer.config();
        cfg.dns = vec![BLACK_HOLE];
        let t = tunnel(cfg);
        let began = Instant::now();
        assert!(matches!(
            t.resolve("four.test").await,
            Err(DialError::NotResolved(_))
        ));
        assert!(began.elapsed() < RESOLVE_LIMIT + Duration::from_secs(1));
        // A caller that gives up leaves no query behind.
        assert!(timeout(RECV_BACKOFF, t.resolve("four.test")).await.is_err());
        assert_eq!(peer.asked(), ["four.test 1"]);
    }

    #[tokio::test]
    async fn udp_echo_and_what_the_tunnel_cannot_carry() {
        let peer = Peer::start().await;
        let mut cfg = peer.config();
        cfg.allowed = vec![(TARGET, 32), (TARGET6, 128)];
        let t = tunnel(cfg);
        let udp = t.udp().await.unwrap();
        let mut buf = Vec::new();
        for (ip, max) in [(TARGET, MTU - 28), (TARGET6, MTU - 48)] {
            let dst = SocketAddr::new(ip, ECHO);
            udp.send_to(&pattern(max + 1), dst);
            udp.send_to(b"elsewhere", SocketAddr::new(BLACK_HOLE, ECHO));
            udp.send_to(SPOOF, SocketAddr::new(TARGET, ECHO));
            udp.send_to(&pattern(max), dst);
            assert_eq!(udp.recv_from(&mut buf).await.unwrap(), dst);
            assert!(buf == pattern(max), "{} bytes from {ip}", buf.len());
        }
        assert_eq!(t.status().connections, 1);

        let (end, ()) = tokio::join!(udp.recv_from(&mut buf), async { t.stop() });
        assert_eq!(end.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        udp.send_to(b"late", SocketAddr::new(TARGET, ECHO));
        assert!(matches!(t.udp().await, Err(DialError::Down(_))));
    }

    #[tokio::test]
    async fn a_peer_that_goes_silent_takes_the_tunnel_down() {
        let peer = Peer::start().await;
        let t = peer.tunnel();
        let udp = t.udp().await.unwrap();
        let dst = SocketAddr::new(TARGET, ECHO);
        let mut buf = Vec::new();
        udp.send_to(b"ping", dst);
        udp.recv_from(&mut buf).await.unwrap();
        let mut stream = t.connect(TARGET, ECHO).await.unwrap();
        peer.mute();
        let began = Instant::now();
        udp.send_to(b"ping", dst);
        let end = udp.recv_from(&mut buf).await.unwrap_err();
        assert_eq!(end.kind(), io::ErrorKind::ConnectionAborted);
        let took = began.elapsed();
        assert!(
            took >= UNANSWERED_LIMIT && took < UNANSWERED_LIMIT * 2,
            "{took:?}"
        );
        assert_eq!((t.status().state, t.health()), ("down", Health::Down));
        assert_eq!(
            stream.read(&mut [0; 8]).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    #[tokio::test]
    async fn a_lookup_finds_out_that_the_peer_is_gone() {
        let peer = Peer::start().await;
        let t = peer.tunnel();
        assert_eq!(t.resolve("four.test").await, Ok(vec![TARGET]));
        peer.mute();
        // Another tunnel must be tried, so this is not a name without an answer.
        let err = t.resolve("other.test").await.unwrap_err();
        assert!(matches!(err, DialError::Down(_)), "{err:?}");
        assert_eq!(t.health(), Health::Down);
    }

    #[tokio::test]
    async fn an_empty_datagram_is_no_sign_of_life() {
        let peer = Peer::start().await;
        let t = peer.tunnel();
        let hold = t.ensure_up().await.unwrap();
        let mut st = hold.stack();
        let (last_rx, now) = (st.link.last_rx, Instant::now());
        st.link.out.unanswered_since = Some(last_rx);
        assert_eq!(st.link.open(0, now), None);
        assert_eq!(st.link.last_rx, last_rx);
        assert_eq!(st.link.out.unanswered_since, Some(last_rx));
    }

    #[tokio::test]
    async fn a_connection_that_breaks_is_reset_and_not_ended() {
        let peer = Peer::start().await;
        let t = peer.tunnel();
        let tunnels = std::collections::BTreeMap::from([("us".to_owned(), Arc::clone(&t))]);
        let bridge = super::super::bridge::Bridge::start(Arc::new(tunnels.into())).unwrap();
        let spec = super::super::Spec {
            mode: super::super::Mode::Failover,
            names: "us",
        };
        let target = SocketAddr::new(TARGET, ECHO).to_string();
        let policy = kage_engine::UpstreamTlsPolicy::insecure();
        let mut conn =
            kage_engine::dial_upstream(Some(&bridge.url(&spec, &target)), &target, &policy)
                .await
                .unwrap();
        conn.write_all(b"ping").await.unwrap();
        conn.read_exact(&mut [0; 4]).await.unwrap();
        t.stop();
        // An end would make a cut-off body pass as complete.
        let end = conn.read(&mut [0; 4]).await.unwrap_err();
        assert_eq!(end.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn only_data_waits_for_an_answer() {
        let peer = Peer::start().await;
        let t = peer.tunnel();
        let hold = t.start(Instant::now() + HANDSHAKE_LIMIT).await.unwrap();
        let unanswered = || hold.stack().link.out.unanswered_since;
        // boringtun keeps this keepalive until there is a session.
        hold.stack().link.out.tunn.encapsulate(&[], &mut [0; 256]);
        hold.handshake().await;
        assert_eq!(unanswered(), None);

        let udp = t.udp().await.unwrap();
        udp.send_to(b"to nobody", SocketAddr::new(BLACK_HOLE, ECHO));
        until("the datagram left", || unanswered().is_some()).await;
        udp.send_to(b"ping", SocketAddr::new(TARGET, ECHO));
        udp.recv_from(&mut Vec::new()).await.unwrap();
        assert_eq!(unanswered(), None);
    }

    #[tokio::test]
    async fn an_idle_run_ends_and_the_next_dial_starts_another() {
        let peer = Peer::start().await;
        let t = peer.tunnel();
        let stream = t.connect(TARGET, ECHO).await.unwrap();
        let run = Arc::clone(&stream.run.0);
        run.stack().idle_since -= IDLE_LIMIT;
        sleep(TICK * 2).await;
        assert_eq!(t.status().state, "up", "a connection keeps it");
        drop(stream);
        run.stack().idle_since -= IDLE_LIMIT;
        until("the run ends", || t.status().state == "idle").await;
        assert!(run.stop.is_cancelled() && Run::hold(&run).is_none());
        assert_eq!(t.health(), Health::Ready);
        t.connect(TARGET, ECHO).await.unwrap();
        assert_eq!(t.status().state, "up");
    }
}

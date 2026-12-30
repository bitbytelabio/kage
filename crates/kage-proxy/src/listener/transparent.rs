//! Opt-in transparent TCP inbound listener (IPv4 only): the original destination comes from
//! `SO_ORIGINAL_DST` on Linux and from pf's redirect state (`DIOCNATLOOK`, kage-sys) on macOS.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use crate::net::{BoxConn, CancellationToken, ConnIo, DialFn, HintDialFn, direct_dialer};
use crate::pace::{Pacer, addr_host_key, governed_dial};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::{Semaphore, watch};
use tracing::error;

use crate::error::{Result, TransparentTcpError};
use crate::listener::raw_tcp::RawTcpCapture;
use crate::listener::socks5::{
    DEFAULT_SOCKS5_DIAL_TIMEOUT, DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT, DEFAULT_SOCKS5_IDLE_TIMEOUT,
    DEFAULT_SOCKS5_MAX_BYTES_PER_DIR, DEFAULT_SOCKS5_MAX_CONCURRENT, DEFAULT_SOCKS5_PACE_TIMEOUT,
    DEFAULT_SOCKS5_PREVIEW_BYTES, Relay, Tunnel, mitm_proxy, normalize_bind_addr, tunnel_or_relay,
    wait_stop,
};
use crate::store::{Traffic, split_host_port_strict};
use kage_engine::{Headers, RouteHint};
use kage_scope::join_host_port;

pub const DEFAULT_TRANSPARENT_TCP_ADDR: &str = "127.0.0.1:1081";
pub(crate) const AF_INET: u16 = 2;
const LINUX_AF_INET6: u16 = 10;
pub(crate) const SOCKADDR_IN_SIZE: usize = 16;

#[cfg(any(target_os = "linux", target_os = "macos"))]
const TRANSPARENT_TCP_SUPPORTED: bool = true;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const TRANSPARENT_TCP_SUPPORTED: bool = false;

pub type OrigDstFn =
    Arc<dyn Fn(&TcpStream) -> Result<(Ipv4Addr, i32), TransparentTcpError> + Send + Sync>;

#[derive(Clone)]
pub struct TransparentTcpConfig {
    pub addr: String,
    pub max_concurrent: usize,
    pub max_bytes_per_dir: i64,
    pub preview_bytes: usize,
    pub idle_timeout: Duration,
    pub handshake_timeout: Duration,
    pub dial_timeout: Duration,
    pub pace_timeout: Duration,
    pub dial_context: Option<DialFn>,
    /// Dials a tunnel to an address whose TLS name has an upstream route of its own, when
    /// `dial_context` is set. `None`: such a tunnel fails if the route is a WireGuard one, else
    /// it is dialed by its address.
    pub dial_hinted: Option<HintDialFn>,
    pub orig_dst: Option<OrigDstFn>,
    /// Serves redirected connections through the MITM proxy: TLS and HTTP/1 are recorded as
    /// exchanges, anything else as a raw stream. Default `true`.
    pub mitm: bool,
}

impl Default for TransparentTcpConfig {
    fn default() -> Self {
        Self {
            addr: String::new(),
            max_concurrent: 0,
            max_bytes_per_dir: 0,
            preview_bytes: 0,
            idle_timeout: Duration::ZERO,
            handshake_timeout: Duration::ZERO,
            dial_timeout: Duration::ZERO,
            pace_timeout: Duration::ZERO,
            dial_context: None,
            dial_hinted: None,
            orig_dst: None,
            mitm: true,
        }
    }
}

impl TransparentTcpConfig {
    pub fn with_defaults(mut self) -> Self {
        if self.addr.trim().is_empty() {
            self.addr = DEFAULT_TRANSPARENT_TCP_ADDR.to_owned();
        }
        if self.max_concurrent == 0 {
            self.max_concurrent = DEFAULT_SOCKS5_MAX_CONCURRENT;
        }
        if self.max_bytes_per_dir <= 0 {
            self.max_bytes_per_dir = DEFAULT_SOCKS5_MAX_BYTES_PER_DIR;
        }
        if self.preview_bytes == 0 {
            self.preview_bytes = DEFAULT_SOCKS5_PREVIEW_BYTES;
        }
        if self.idle_timeout.is_zero() {
            self.idle_timeout = DEFAULT_SOCKS5_IDLE_TIMEOUT;
        }
        if self.handshake_timeout.is_zero() {
            self.handshake_timeout = DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT;
        }
        if self.dial_timeout.is_zero() {
            self.dial_timeout = DEFAULT_SOCKS5_DIAL_TIMEOUT;
        }
        if self.pace_timeout.is_zero() {
            self.pace_timeout = DEFAULT_SOCKS5_PACE_TIMEOUT;
        }
        if self.dial_context.is_none() {
            self.dial_context = Some(direct_dialer());
        }
        if self.orig_dst.is_none() {
            self.orig_dst = Some(Arc::new(original_dst_ipv4));
        }
        self
    }
}

/// Parses a 16-byte Linux `struct sockaddr_in` returned by `SO_ORIGINAL_DST`.
pub fn parse_original_dst_ipv4(raw: &[u8]) -> Result<(Ipv4Addr, i32), TransparentTcpError> {
    if raw.len() < SOCKADDR_IN_SIZE {
        return Err(TransparentTcpError::ShortOriginalDst { len: raw.len() });
    }
    let family = u16::from_ne_bytes([raw[0], raw[1]]);
    if family != AF_INET {
        if family == LINUX_AF_INET6 {
            return Err(TransparentTcpError::Ipv6Unsupported);
        }
        return Err(TransparentTcpError::UnsupportedFamily { family });
    }
    let port = i32::from(u16::from_be_bytes([raw[2], raw[3]]));
    if !(1..=65535).contains(&port) {
        return Err(TransparentTcpError::InvalidPort { port });
    }
    let ip = Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
    if ip.is_unspecified() {
        return Err(TransparentTcpError::InvalidAddress { ip });
    }
    Ok((ip, port))
}

/// Reports whether `(orig_ip, orig_port)` points back at the transparent listener itself.
pub fn is_self_redirect(orig_ip: Ipv4Addr, orig_port: i32, local_addr: SocketAddr) -> bool {
    if orig_port <= 0 || i32::from(local_addr.port()) != orig_port {
        return false;
    }
    match local_addr.ip() {
        IpAddr::V4(v4) => v4.is_unspecified() || v4 == orig_ip,
        IpAddr::V6(v6) => {
            v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(|v4| v4 == orig_ip)
        }
    }
}

#[cfg(target_os = "linux")]
fn original_dst_ipv4(conn: &TcpStream) -> Result<(Ipv4Addr, i32), TransparentTcpError> {
    use nix::sys::socket::{getsockopt, sockopt};
    if let Ok(local) = conn.local_addr()
        && matches!(local.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none())
    {
        return Err(TransparentTcpError::Ipv6Unsupported);
    }
    let addr = getsockopt(conn, sockopt::OriginalDst)
        .map_err(|source| TransparentTcpError::GetOriginalDst { source })?;
    let family: u16 = addr.sin_family;
    if family == LINUX_AF_INET6 {
        return Err(TransparentTcpError::Ipv6Unsupported);
    }
    if family != AF_INET {
        return Err(TransparentTcpError::UnsupportedSocketFamily { family });
    }
    let port = i32::from(u16::from_be(addr.sin_port));
    if !(1..=65535).contains(&port) {
        return Err(TransparentTcpError::InvalidPort { port });
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    if ip.is_unspecified() {
        return Err(TransparentTcpError::InvalidAddress { ip });
    }
    Ok((ip, port))
}

#[cfg(target_os = "macos")]
fn original_dst_ipv4(conn: &TcpStream) -> Result<(Ipv4Addr, i32), TransparentTcpError> {
    let v4 = |a: SocketAddr| match a {
        SocketAddr::V4(v4) => Ok(v4),
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map(|ip| std::net::SocketAddrV4::new(ip, v6.port()))
            .ok_or(TransparentTcpError::Ipv6Unsupported),
    };
    let io = |source| TransparentTcpError::Natlook { source };
    let client = v4(conn.peer_addr().map_err(io)?)?;
    let local = v4(conn.local_addr().map_err(io)?)?;
    let orig = kage_sys::pf::natlook(client, local).map_err(io)?;
    let port = i32::from(orig.port());
    if !(1..=65535).contains(&port) {
        return Err(TransparentTcpError::InvalidPort { port });
    }
    if orig.ip().is_unspecified() {
        return Err(TransparentTcpError::InvalidAddress { ip: *orig.ip() });
    }
    Ok((*orig.ip(), port))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn original_dst_ipv4(_conn: &TcpStream) -> Result<(Ipv4Addr, i32), TransparentTcpError> {
    Err(TransparentTcpError::Unsupported)
}

pub(crate) struct TransparentServer {
    t: Weak<Traffic>,
    pacer: Arc<dyn Pacer>,
    cfg: TransparentTcpConfig,
    bound_addr: SocketAddr,
    sem: Arc<Semaphore>,
    stop_tx: watch::Sender<bool>,
    stopped: AtomicBool,
    /// Dials go through kage's routes (no `dial_context` was given): see `Socks5Server`.
    own_routes: bool,
    tasks: super::Tasks,
}

impl TransparentServer {
    pub(crate) fn close(&self) {
        self.stopped.store(true, Ordering::Release);
        self.stop_tx.send_replace(true);
    }

    fn subscribe_stop(&self) -> watch::Receiver<bool> {
        self.stop_tx.subscribe()
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Dials the original destination through the egress governor, by the route of its TLS name
    /// with a `hint`.
    async fn dial(&self, target_addr: &str, hint: Option<RouteHint>) -> Option<BoxConn> {
        let mut dial_fn = self.cfg.dial_context.clone().unwrap_or_else(direct_dialer);
        if let Some(hint) = hint {
            let hinted = self.cfg.dial_hinted.as_ref();
            dial_fn = hinted_dialer(&self.t, self.own_routes, hinted, dial_fn, hint)?;
        }
        dial_governed(
            self.pacer.as_ref(),
            &dial_fn,
            self.cfg.pace_timeout,
            self.cfg.dial_timeout,
            self.subscribe_stop(),
            target_addr,
        )
        .await
    }
}

impl Traffic {
    /// Binds and starts the opt-in transparent TCP inbound listener. Outside Linux and macOS
    /// returns [`TransparentTcpError::Unsupported`] unless a test `orig_dst` hook is supplied.
    pub async fn start_transparent_tcp(
        self: &Arc<Self>,
        cfg: TransparentTcpConfig,
    ) -> Result<String> {
        if !TRANSPARENT_TCP_SUPPORTED && cfg.orig_dst.is_none() {
            return Err(TransparentTcpError::Unsupported.into());
        }
        // Every connection's lookup needs /dev/pf (root): fail now, not per connection.
        #[cfg(target_os = "macos")]
        if cfg.orig_dst.is_none() {
            kage_sys::pf::probe().map_err(|source| TransparentTcpError::Natlook { source })?;
        }
        let mut cfg = cfg;
        let own_routes = cfg.dial_context.is_none();
        if own_routes {
            cfg.dial_context = Some(self.routed_dialer(self.direct_dialer()));
        }
        let cfg = cfg.with_defaults();
        let Some((host, _port)) = split_host_port_strict(&cfg.addr) else {
            return Err(TransparentTcpError::InvalidListenAddr { addr: cfg.addr }.into());
        };
        let host_clean = host.trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = host_clean.parse::<IpAddr>()
            && matches!(ip, IpAddr::V6(_))
        {
            return Err(TransparentTcpError::Ipv6Unsupported.into());
        }
        let listen_err = |source| TransparentTcpError::Listen {
            addr: cfg.addr.clone(),
            source,
        };

        // P2-1: normalize a bare `:port` and resolve via `lookup_host` picking the first IPv4
        // address (returning TransparentTcpIpv6Unsupported if only IPv6 resolves, matching tcp4).
        let norm_addr = normalize_bind_addr(&cfg.addr);
        let resolved: Vec<SocketAddr> =
            lookup_host(&norm_addr).await.map_err(listen_err)?.collect();
        let bind_v4 = match resolved.iter().find(|a| a.is_ipv4()).copied() {
            Some(a) => a,
            None if !resolved.is_empty() => {
                return Err(TransparentTcpError::Ipv6Unsupported.into());
            }
            None => {
                return Err(TransparentTcpError::NoIpv4Resolved { addr: cfg.addr }.into());
            }
        };

        let listener = TcpListener::bind(bind_v4).await.map_err(listen_err)?;
        let bound_addr = listener.local_addr()?;

        let (stop_tx, _) = watch::channel(false);
        let srv = Arc::new(TransparentServer {
            t: Arc::downgrade(self),
            pacer: Arc::clone(&self.pacer),
            sem: Arc::new(Semaphore::new(
                cfg.max_concurrent.min(Semaphore::MAX_PERMITS),
            )),
            stop_tx,
            stopped: AtomicBool::new(false),
            cfg,
            bound_addr,
            own_routes,
            tasks: super::Tasks::default(),
        });

        {
            let mut guard = self.transparent.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.as_ref() {
                return Err(TransparentTcpError::AlreadyRunning {
                    addr: existing.bound_addr,
                }
                .into());
            }
            *guard = Some(Arc::clone(&srv));
        }

        let srv_loop = Arc::clone(&srv);
        srv.tasks.push(tokio::spawn(async move {
            serve_transparent(srv_loop, listener).await;
        }));

        Ok(bound_addr.to_string())
    }

    /// Stops the transparent TCP listener and waits until its address is free; `false` when
    /// none ran.
    pub async fn stop_transparent(&self) -> bool {
        let Some(srv) = self
            .transparent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            return false;
        };
        srv.close();
        srv.tasks.join().await;
        true
    }

    /// Returns the bound transparent TCP listener address, or `""` when disabled.
    pub fn transparent_tcp_addr(&self) -> String {
        self.transparent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| s.bound_addr.to_string())
            .unwrap_or_default()
    }
}

async fn serve_transparent(srv: Arc<TransparentServer>, listener: TcpListener) {
    let mut stop_rx = srv.subscribe_stop();
    loop {
        if *stop_rx.borrow() {
            return;
        }
        tokio::select! {
            biased;
            _ = wait_stop(&mut stop_rx) => return,
            res = listener.accept() => {
                let (stream, _) = match res {
                    Ok(v) => v,
                    Err(err) => {
                        if srv.is_stopped() {
                            return;
                        }
                        error!(err = %err, "[traffic/transparent] transparent proxy accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let srv_conn = Arc::clone(&srv);
                tokio::spawn(async move {
                    handle_transparent_conn(srv_conn, stream).await;
                });
            }
        }
    }
}

/// Runs a blocking OS lookup (`/dev/pf` ioctl, `getsockopt`) without stalling other tasks
/// on a multi-threaded runtime.
fn blocking_io<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

async fn handle_transparent_conn(srv: Arc<TransparentServer>, client: TcpStream) {
    let orig_fn = srv
        .cfg
        .orig_dst
        .clone()
        .unwrap_or_else(|| Arc::new(original_dst_ipv4));
    // The permit first: a flood of connections cannot queue lookups past the limit.
    let Ok(_permit) = srv.sem.clone().try_acquire_owned() else {
        return;
    };
    let Ok((orig_ip, orig_port)) = blocking_io(|| orig_fn(&client)) else {
        return;
    };
    if orig_ip.is_unspecified() || !(1..=65535).contains(&orig_port) {
        return;
    }
    if is_self_redirect(orig_ip, orig_port, srv.bound_addr) {
        return;
    }

    let host = orig_ip.to_string();
    let target_addr = join_host_port(&host, &orig_port.to_string());
    // With per-host routes the MITM learns the TLS name first: the dial waits for it, so a
    // name routed through a proxy is never dialed directly by its IP.
    let lazy = srv.cfg.mitm && awaits_name(&srv.t, &host);
    let upstream: BoxConn = if lazy {
        let (s2, target) = (Arc::clone(&srv), target_addr.clone());
        Box::new(crate::net::LazyConn::new(
            Box::pin(async move { s2.dial(&target, None).await }),
            crate::net::LAZY_DIAL_GRACE,
        ))
    } else {
        let Some(u) = srv.dial(&target_addr, None).await else {
            return;
        };
        u
    };

    let started_at = SystemTime::now();
    let Ok(remote) = client.peer_addr() else {
        return;
    };
    let relay = Relay {
        max_bytes: srv.cfg.max_bytes_per_dir,
        idle: srv.cfg.idle_timeout,
        stops: [srv.subscribe_stop(), srv.subscribe_stop()],
    };
    let proxy = mitm_proxy(&srv.t, srv.cfg.mitm);
    let redial: kage_engine::TunnelDialFn = {
        let srv = Arc::clone(&srv);
        let target_addr = target_addr.clone();
        Arc::new(move |hint: Option<RouteHint>| {
            let srv = Arc::clone(&srv);
            let target = target_addr.clone();
            Box::pin(async move {
                srv.dial(&target, hint)
                    .await
                    .map(|c| Box::new(ConnIo(c)) as kage_engine::BoxUpstreamIo)
                    .ok_or_else(|| {
                        kage_engine::ProxyError::UpstreamDial(format!(
                            "tunnel re-dial to {target} failed"
                        ))
                    })
            })
        })
    };
    let tunnel = Tunnel {
        client,
        remote,
        traffic: srv.t.clone(),
        authority: target_addr.clone(),
        connect_headers: Headers::new(),
        upstream,
        redial,
    };
    let Some((c2s_cap, s2c_cap)) = tunnel_or_relay(proxy, tunnel, relay).await else {
        return;
    };
    let ended_at = SystemTime::now();

    let Some(t) = srv.t.upgrade() else {
        return;
    };
    let cap = RawTcpCapture {
        // Nothing in the stream says who sent it.
        tag: String::new(),
        host,
        port: orig_port,
        started_at: Some(started_at),
        ended_at: Some(ended_at),
        c2s_bytes: c2s_cap.total,
        s2c_bytes: s2c_cap.total,
        c2s_data: c2s_cap.buf,
        s2c_data: s2c_cap.buf,
        truncated: c2s_cap.truncated || s2c_cap.truncated,
        paced: false,
    };
    let preview = srv.cfg.preview_bytes;
    let res = tokio::task::spawn_blocking(move || t.record_raw_tcp_stream(cap, preview)).await;
    if let Ok(Err(err)) = res {
        error!(target = %target_addr, err = %err, "[traffic/transparent] failed to record raw TCP stream");
    }
}

/// A front end's dialer for a target whose TLS name has the route `hint`, not the one of its
/// address: kage's own with `own_routes`, else the caller's `dial_hinted`. A caller without one
/// gets its `dial` back, unless the route is a tunnel: `dial` would go around it, so `None`.
pub(crate) fn hinted_dialer(
    t: &Weak<Traffic>,
    own_routes: bool,
    dial_hinted: Option<&HintDialFn>,
    dial: DialFn,
    hint: RouteHint,
) -> Option<DialFn> {
    let proxy = hint.0;
    if own_routes {
        let t = t.upgrade()?;
        let tls = t.upstream_tls();
        return Some(crate::net::routed_dialer(
            Arc::new(move |_: &str| (proxy.clone(), Arc::clone(&tls))),
            t.direct_dialer(),
        ));
    }
    match dial_hinted {
        Some(f) => Some(f(proxy)),
        None if proxy.as_ref().is_some_and(kage_engine::relays_udp) => None,
        None => Some(dial),
    }
}

/// Whether the dial to `host` waits for the tunnel's TLS name: with per-host routes the name
/// behind an address may have another route, which dialing by the address would go around.
pub(crate) fn awaits_name(t: &Weak<Traffic>, host: &str) -> bool {
    host.parse::<IpAddr>().is_ok() && t.upgrade().is_some_and(|t| t.has_routes())
}

/// Like [`awaits_name`], but only for routes into a tunnel: a front end that tells its client
/// whether the dial worked gives that up only when an early dial could show the real address.
pub(crate) fn awaits_tunnel_name(t: &Weak<Traffic>, host: &str) -> bool {
    host.parse::<IpAddr>().is_ok() && t.upgrade().is_some_and(|t| t.has_tunnel_routes())
}

/// Dials `target_addr` through the egress governor; `None` when the dial failed or `stop_rx`
/// signalled a stop.
pub(crate) async fn dial_governed(
    pacer: &dyn Pacer,
    dial_fn: &DialFn,
    pace_timeout: Duration,
    dial_timeout: Duration,
    mut stop_rx: watch::Receiver<bool>,
    target_addr: &str,
) -> Option<BoxConn> {
    if *stop_rx.borrow() {
        return None;
    }
    let cancel = CancellationToken::new();
    let pace_key = addr_host_key(pacer, "tcp", target_addr);
    let fut = governed_dial(
        pacer,
        &cancel,
        &pace_key,
        pace_timeout,
        dial_fn,
        dial_timeout,
        target_addr.to_owned(),
    );
    tokio::select! {
        biased;
        _ = wait_stop(&mut stop_rx) => {
            cancel.cancel();
            None
        }
        r = fut => r.ok(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::listener::socks5::{SOCKS5_REP_CONNECTION_REFUSED, SOCKS5_REP_SUCCESS};
    use crate::{
        Socks5Config, TcpReverseConfig, TrafficOptions, UpstreamRoute, WireGuardClientConfig,
        WireGuardConfig,
    };

    const WAIT: Duration = Duration::from_secs(10);
    /// A connection that did not come this long after it could have was not made.
    const QUIET: Duration = Duration::from_millis(300);

    /// A front end that hands a connection to an address to the MITM proxy.
    #[derive(Debug, Clone, Copy)]
    enum Front {
        Socks5,
        TcpReverse,
        Transparent,
        /// A device on the WireGuard listener.
        Device,
    }

    struct Fixture {
        dir: std::path::PathBuf,
        tr: Arc<Traffic>,
        /// The device: another proxy whose upstream is the WireGuard listener of `tr`.
        phone: Option<Arc<Traffic>>,
    }

    impl Fixture {
        /// A `Traffic` whose `named.test` goes to `proxy`; everything else is direct.
        fn new(proxy: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("kage-late-dial-{}", uuid::Uuid::new_v4()));
            let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
            tr.set_upstream_routes(&[UpstreamRoute {
                hosts: "named.test".to_owned(),
                proxy: proxy.to_owned(),
            }])
            .expect("routes");
            Self {
                dir,
                tr,
                phone: None,
            }
        }

        /// A client connection to `target` through a new `front`.
        async fn connect(
            &mut self,
            front: Front,
            target: SocketAddr,
            dial_context: Option<DialFn>,
            dial_hinted: Option<HintDialFn>,
        ) -> TcpStream {
            let addr = "127.0.0.1:0".to_owned();
            let SocketAddr::V4(v4) = target else {
                panic!("{target} is not IPv4");
            };
            let bound = match front {
                Front::Socks5 => {
                    let cfg = Socks5Config {
                        addr,
                        dial_context,
                        dial_hinted,
                        ..Socks5Config::default()
                    };
                    self.tr.start_socks5(cfg).await
                }
                Front::TcpReverse => {
                    let cfg = TcpReverseConfig {
                        listen: addr,
                        target: target.to_string(),
                        dial_context,
                        dial_hinted,
                    };
                    self.tr.start_tcp_reverse(cfg).await
                }
                Front::Transparent => {
                    let cfg = TransparentTcpConfig {
                        addr,
                        dial_context,
                        dial_hinted,
                        orig_dst: Some(Arc::new(move |_| Ok((*v4.ip(), i32::from(v4.port()))))),
                        ..TransparentTcpConfig::default()
                    };
                    self.tr.start_transparent_tcp(cfg).await
                }
                Front::Device => {
                    let cfg = WireGuardConfig {
                        addr,
                        dial_context,
                        dial_hinted,
                        ..WireGuardConfig::default()
                    };
                    let endpoint = self.tr.start_wireguard(cfg).await.expect("start");
                    self.tr.add_wireguard_peer("phone").expect("peer");
                    let conf = self.tr.wireguard_client_config("phone", &endpoint);
                    let conf = WireGuardClientConfig::parse(&conf.expect("config"));
                    let phone = Traffic::open(self.dir.join("phone"), TrafficOptions::new(""));
                    let phone = self.phone.insert(phone.expect("open"));
                    phone
                        .set_wireguard_upstreams(vec![("kage".to_owned(), conf.expect("parses"))])
                        .expect("tunnel");
                    phone
                        .set_upstream_proxy("wireguard://kage")
                        .expect("upstream");
                    let cfg = Socks5Config {
                        addr: "127.0.0.1:0".to_owned(),
                        mitm: false,
                        ..Socks5Config::default()
                    };
                    phone.start_socks5(cfg).await
                }
            };
            let mut conn = TcpStream::connect(bound.expect("start"))
                .await
                .expect("connect");
            if let Front::Socks5 | Front::Device = front {
                assert_eq!(socks_connect(&mut conn, v4).await, SOCKS5_REP_SUCCESS);
            }
            conn
        }

        fn close(self) {
            for tr in self.phone.iter().chain([&self.tr]) {
                tr.close().expect("close");
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// CONNECTs to `target` and returns the reply code.
    async fn socks_connect(conn: &mut TcpStream, target: std::net::SocketAddrV4) -> u8 {
        let mut request = vec![5, 1, 0, 5, 1, 0, 1];
        request.extend_from_slice(&target.ip().octets());
        request.extend_from_slice(&target.port().to_be_bytes());
        conn.write_all(&request).await.expect("request");
        let mut answer = [0u8; 12];
        conn.read_exact(&mut answer).await.expect("answer");
        answer[3]
    }

    /// The first flight of a TLS client that asks for `named.test`.
    fn hello() -> Vec<u8> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let name = "named.test".try_into().expect("name");
        let mut tls = rustls::ClientConnection::new(Arc::new(cfg), name).expect("client");
        let mut out = Vec::new();
        tls.write_tls(&mut out).expect("hello");
        out
    }

    async fn ends(mut conn: TcpStream) {
        let mut rest = Vec::new();
        // A reset ends it too.
        let _ = tokio::time::timeout(WAIT, conn.read_to_end(&mut rest))
            .await
            .expect("the connection ends");
    }

    async fn listener() -> (TcpListener, SocketAddr) {
        let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = ln.local_addr().expect("addr");
        (ln, addr)
    }

    #[tokio::test]
    async fn a_routed_name_is_never_dialed_by_its_address() {
        // A device may not reach this machine's loopback, so it has no target to watch here.
        for front in [Front::Socks5, Front::TcpReverse, Front::Transparent] {
            let (target, target_addr) = listener().await;
            // Without a config for it, nothing reaches this tunnel.
            let mut f = Fixture::new("wireguard://us");
            let mut conn = f.connect(front, target_addr, None, None).await;
            conn.write_all(&hello()).await.expect("hello");
            ends(conn).await;
            let direct = tokio::time::timeout(QUIET, target.accept()).await;
            assert!(direct.is_err(), "{front:?} dialed the address directly");
            f.close();
        }
        // A redirected connection has no dial error to report, so it waits for any route.
        let (target, target_addr) = listener().await;
        let (proxy, proxy_addr) = listener().await;
        let mut f = Fixture::new(&format!("socks5h://{proxy_addr}"));
        let mut conn = f.connect(Front::Transparent, target_addr, None, None).await;
        conn.write_all(&hello()).await.expect("hello");
        tokio::time::timeout(WAIT, proxy.accept())
            .await
            .expect("the route's proxy is not dialed")
            .expect("accept");
        let direct = tokio::time::timeout(QUIET, target.accept()).await;
        assert!(direct.is_err(), "the address was dialed directly");
        f.close();
    }

    /// A documentation address (RFC 5737): the caller's dialers never connect to it.
    const FAR: &str = "198.51.100.8:443";

    /// The dials of a caller's own dialers. Their connections stay open and silent.
    #[derive(Default)]
    struct Dials {
        made: Mutex<Vec<(&'static str, tokio::io::DuplexStream)>>,
    }

    impl Dials {
        fn dialer(self: &Arc<Self>, label: &'static str) -> DialFn {
            let dials = Arc::clone(self);
            Arc::new(move |_, _, _| {
                let (conn, peer) = tokio::io::duplex(4096);
                dials.made.lock().expect("dials").push((label, peer));
                Box::pin(async { Ok(Box::new(conn) as BoxConn) })
            })
        }

        fn labels(&self) -> Vec<&'static str> {
            let made = self.made.lock().expect("dials");
            made.iter().map(|(label, _)| *label).collect()
        }

        /// Waits for `n` dials.
        async fn reach(&self, n: usize) {
            let made = tokio::time::timeout(WAIT, async {
                while self.labels().len() < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            assert!(made.await.is_ok(), "{n} dials, not {:?}", self.labels());
        }
    }

    #[tokio::test]
    async fn a_callers_front_end_dials_a_routed_name_by_its_hinted_dialer() {
        let addr = FAR.parse().expect("addr");
        for front in [
            Front::Socks5,
            Front::TcpReverse,
            Front::Transparent,
            Front::Device,
        ] {
            let mut f = Fixture::new("wireguard://us");
            let dials = Arc::new(Dials::default());
            let by_name = dials.dialer("by name");
            let hinted: HintDialFn = Arc::new(move |route: Option<url::Url>| {
                assert!(route.as_ref().is_some_and(kage_engine::relays_udp));
                Arc::clone(&by_name)
            });
            let own = dials.dialer("by address");
            let mut conn = f.connect(front, addr, Some(own), Some(hinted)).await;
            conn.write_all(&hello()).await.expect("hello");
            dials.reach(1).await;
            assert_eq!(dials.labels(), ["by name"], "{front:?}");
            f.close();
        }
    }

    #[tokio::test]
    async fn without_a_hinted_dialer_only_a_tunnel_route_fails() {
        let addr = FAR.parse().expect("addr");
        // How many dials each makes before it knows the name.
        for (front, first) in [
            (Front::Socks5, 1),
            (Front::TcpReverse, 1),
            (Front::Transparent, 0),
            (Front::Device, 0),
        ] {
            for (route, fails) in [("wireguard://us", true), ("socks5h://127.0.0.1:1", false)] {
                let mut f = Fixture::new(route);
                let dials = Arc::new(Dials::default());
                let own = dials.dialer("by address");
                let mut conn = f.connect(front, addr, Some(own), None).await;
                dials.reach(first).await;
                conn.write_all(&hello()).await.expect("hello");
                if fails {
                    // The netstack may drop a device's connection without telling the device.
                    if let Front::Device = front {
                        tokio::time::sleep(QUIET).await;
                    } else {
                        ends(conn).await;
                    }
                    assert_eq!(
                        dials.labels().len(),
                        first,
                        "{front:?} dialed past the tunnel"
                    );
                } else {
                    dials.reach(first + 1).await;
                }
                f.close();
            }
        }
    }

    #[tokio::test]
    async fn a_refusing_target_is_a_socks5_error_unless_names_go_into_a_tunnel() {
        let (gone, addr) = listener().await;
        drop(gone);
        let SocketAddr::V4(v4) = addr else {
            panic!("{addr} is not IPv4");
        };
        let mut f = Fixture::new("wireguard://us");
        // Nobody waits for the name of a closed port for long.
        ends(f.connect(Front::Socks5, addr, None, None).await).await;

        f.tr.set_upstream_routes(&[UpstreamRoute {
            hosts: "named.test".to_owned(),
            proxy: "http://127.0.0.1:1".to_owned(),
        }])
        .expect("an ordinary route");
        let socks = f.tr.socks5_addr();
        let mut conn = TcpStream::connect(socks).await.expect("connect");
        let code = socks_connect(&mut conn, v4).await;
        assert_eq!(code, SOCKS5_REP_CONNECTION_REFUSED);
        f.close();
    }
}

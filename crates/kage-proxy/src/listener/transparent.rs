//! Opt-in transparent TCP inbound listener (IPv4 only): the original destination comes from
//! `SO_ORIGINAL_DST` on Linux and from pf's redirect state (`DIOCNATLOOK`, kage-sys) on macOS.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use crate::net::{BoxConn, CancellationToken, ConnIo, DialFn, direct_dialer};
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
use kage_engine::Headers;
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

    /// Dials the original destination through the egress governor.
    async fn dial(&self, target_addr: &str) -> Option<BoxConn> {
        let dial_fn = self.cfg.dial_context.clone().unwrap_or_else(direct_dialer);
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
    let lazy = srv.cfg.mitm && srv.t.upgrade().is_some_and(|t| t.has_routes());
    let upstream: BoxConn = if lazy {
        let (s2, target) = (Arc::clone(&srv), target_addr.clone());
        Box::new(crate::net::LazyConn::new(
            Box::pin(async move { s2.dial(&target).await }),
            crate::net::LAZY_DIAL_GRACE,
        ))
    } else {
        let Some(u) = srv.dial(&target_addr).await else {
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
        Arc::new(move |hint: Option<kage_engine::RouteHint>| {
            let srv = Arc::clone(&srv);
            let target = target_addr.clone();
            Box::pin(async move {
                match hint {
                    Some(h) if srv.own_routes => {
                        dial_hinted(&srv.t, srv.pacer.as_ref(), srv.subscribe_stop(), &target, h)
                            .await
                    }
                    _ => srv.dial(&target).await,
                }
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

/// A front end's re-dial of `target_addr` the way its TLS name routes (`hint`), not its
/// address: through the hint's upstream proxy or direct, paced like the front end's own dials.
pub(crate) async fn dial_hinted(
    t: &Weak<Traffic>,
    pacer: &dyn Pacer,
    stop_rx: watch::Receiver<bool>,
    target_addr: &str,
    hint: kage_engine::RouteHint,
) -> Option<BoxConn> {
    let t = t.upgrade()?;
    let tls = t.upstream_tls();
    let proxy = hint.0;
    let dial_fn = crate::net::routed_dialer(
        Arc::new(move |_: &str| (proxy.clone(), Arc::clone(&tls))),
        t.direct_dialer(),
    );
    dial_governed(
        pacer,
        &dial_fn,
        DEFAULT_SOCKS5_PACE_TIMEOUT,
        DEFAULT_SOCKS5_DIAL_TIMEOUT,
        stop_rx,
        target_addr,
    )
    .await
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

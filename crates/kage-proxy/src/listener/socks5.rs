//! Opt-in RFC 1928/1929 SOCKS5 CONNECT (and UDP ASSOCIATE
//! dispatch) listener enforcing loopback-only auth, the injected dialer (target pinning), the
//! injected [`Pacer`], bounded capture, and `raw_tcp_streams` persistence.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tracing::{debug, error};

use crate::error::{Error, Result};
use base64::Engine as _;
use kage_engine::{Headers, RouteHint, TunnelOutcome};

use crate::listener::raw_tcp::RawTcpCapture;
use crate::listener::raw_udp::RawUdpCapture;
use crate::listener::socks5_udp::handle_udp_associate;
use crate::listener::transparent::{awaits_tunnel_name, hinted_dialer};
use crate::net::{
    BoxConn, CancellationToken, ConnIo, DialError, DialFn, HintDialFn, IdleIo, LAZY_DIAL_GRACE,
    LazyConn, Udp4ResolverFn, direct_dialer, system_udp4_resolver,
};
use crate::pace::{GovernedDialError, PACE_WAIT_MAX, Pacer, addr_host_key, governed_dial};
use crate::rewrite::flow::proxy_tag;
use crate::store::{BLOB_PREVIEW, Traffic, is_loopback_addr};
use kage_scope::join_host_port;

pub const DEFAULT_SOCKS5_ADDR: &str = "127.0.0.1:1080";
pub const DEFAULT_SOCKS5_MAX_CONCURRENT: usize = 64;
pub const DEFAULT_SOCKS5_MAX_BYTES_PER_DIR: i64 = 4 * 1024 * 1024;
pub const DEFAULT_SOCKS5_PREVIEW_BYTES: usize = BLOB_PREVIEW;
pub const DEFAULT_SOCKS5_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_SOCKS5_DIAL_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_SOCKS5_PACE_TIMEOUT: Duration = PACE_WAIT_MAX;
pub const DEFAULT_SOCKS5_UDP_MAX_DATAGRAMS: usize = 1000;
pub const DEFAULT_SOCKS5_UDP_MAX_BYTES: i64 = 4 * 1024 * 1024;
pub const DEFAULT_SOCKS5_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_SOCKS5_UDP_MAX_DATAGRAM_SIZE: usize = 65535;
/// Connections still in the SOCKS5 handshake at once; more are closed at accept.
const MAX_PENDING_SOCKS5_HANDSHAKES: usize = 256;
pub(crate) const SOCKS5_VERSION: u8 = 0x05;
pub(crate) const SOCKS5_AUTH_NONE: u8 = 0x00;
pub(crate) const SOCKS5_AUTH_USER_PASS: u8 = 0x02;
pub(crate) const SOCKS5_AUTH_NO_ACCEPT: u8 = 0xFF;
pub(crate) const SOCKS5_USER_PASS_VER: u8 = 0x01;
pub(crate) const SOCKS5_CMD_CONNECT: u8 = 0x01;
pub(crate) const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;
pub(crate) const SOCKS5_ATYP_IPV4: u8 = 0x01;
pub(crate) const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
pub(crate) const SOCKS5_ATYP_IPV6: u8 = 0x04;
pub(crate) const SOCKS5_REP_SUCCESS: u8 = 0x00;
pub(crate) const SOCKS5_REP_GENERAL_FAILURE: u8 = 0x01;
pub(crate) const SOCKS5_REP_NOT_ALLOWED: u8 = 0x02;
pub(crate) const SOCKS5_REP_NETWORK_UNREACHABLE: u8 = 0x03;
pub(crate) const SOCKS5_REP_HOST_UNREACHABLE: u8 = 0x04;
pub(crate) const SOCKS5_REP_CONNECTION_REFUSED: u8 = 0x05;
pub(crate) const SOCKS5_REP_TTL_EXPIRED: u8 = 0x06;
pub(crate) const SOCKS5_REP_CMD_NOT_SUPPORTED: u8 = 0x07;
pub(crate) const SOCKS5_REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

pub type OnRecordTcpFn = Arc<dyn Fn(RawTcpCapture) + Send + Sync>;
pub type OnRecordUdpFn = Arc<dyn Fn(RawUdpCapture) + Send + Sync>;

#[derive(Clone)]
pub struct Socks5Config {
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
    pub on_record: Option<OnRecordTcpFn>,
    pub enable_udp: bool,
    pub udp_max_datagrams: usize,
    pub udp_max_bytes: i64,
    pub udp_idle_timeout: Duration,
    pub udp_preview_bytes: usize,
    pub resolve_udp4: Option<Udp4ResolverFn>,
    pub on_record_udp: Option<OnRecordUdpFn>,
    /// Serves CONNECT tunnels through the MITM proxy: TLS and HTTP/1 are recorded as exchanges,
    /// anything else as a raw stream. Default `true`.
    pub mitm: bool,
    /// Accepts connections from non-loopback peer addresses (required when bound on `0.0.0.0` or
    /// a LAN interface). Default `false` (loopback peers only).
    pub allow_non_loopback: bool,
}

impl Default for Socks5Config {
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
            on_record: None,
            enable_udp: false,
            udp_max_datagrams: 0,
            udp_max_bytes: 0,
            udp_idle_timeout: Duration::ZERO,
            udp_preview_bytes: 0,
            resolve_udp4: None,
            on_record_udp: None,
            mitm: true,
            allow_non_loopback: false,
        }
    }
}

impl Socks5Config {
    pub fn with_defaults(mut self) -> Self {
        if self.addr.trim().is_empty() {
            self.addr = DEFAULT_SOCKS5_ADDR.to_owned();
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
        if self.udp_max_datagrams == 0 {
            self.udp_max_datagrams = DEFAULT_SOCKS5_UDP_MAX_DATAGRAMS;
        }
        if self.udp_max_bytes <= 0 {
            self.udp_max_bytes = DEFAULT_SOCKS5_UDP_MAX_BYTES;
        }
        if self.udp_idle_timeout.is_zero() {
            self.udp_idle_timeout = DEFAULT_SOCKS5_UDP_IDLE_TIMEOUT;
        }
        if self.udp_preview_bytes == 0 {
            self.udp_preview_bytes = self.preview_bytes;
        }
        if self.resolve_udp4.is_none() {
            self.resolve_udp4 = Some(system_udp4_resolver());
        }
        self
    }
}

pub(crate) fn normalize_bind_addr(addr: &str) -> String {
    if addr.starts_with(':') {
        format!("0.0.0.0{addr}")
    } else {
        addr.to_owned()
    }
}

/// Level-triggered stop waiter on a `watch::Receiver<bool>` (cannot miss a signal).
pub(crate) async fn wait_stop(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

pub(crate) struct Socks5Server {
    pub(crate) t: Weak<Traffic>,
    pub(crate) pacer: Arc<dyn Pacer>,
    pub(crate) cfg: Socks5Config,
    pub(crate) bound_addr: SocketAddr,
    pub(crate) sem: Arc<Semaphore>,
    /// Bounds connections still negotiating (auth and request).
    pub(crate) hs_sem: Arc<Semaphore>,
    pub(crate) stop_tx: watch::Sender<bool>,
    pub(crate) stopped: AtomicBool,
    /// Dials go through kage's routes (no `dial_context` was given): a tunnel's TLS name may
    /// pick another route (`RouteHint`). A caller's own dialer asks `cfg.dial_hinted`.
    pub(crate) own_routes: bool,
    pub(crate) tasks: super::Tasks,
}

impl Socks5Server {
    pub(crate) fn close(&self) {
        self.stopped.store(true, Ordering::Release);
        self.stop_tx.send_replace(true);
    }

    pub(crate) fn subscribe_stop(&self) -> watch::Receiver<bool> {
        self.stop_tx.subscribe()
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Records a stream off the async workers (the store write is blocking).
    pub(crate) async fn record_capture(&self, rec: RawTcpCapture) {
        if let Some(t) = self.t.upgrade() {
            let (copy, preview) = (rec.clone(), self.cfg.preview_bytes);
            let res =
                tokio::task::spawn_blocking(move || t.record_raw_tcp_stream(copy, preview)).await;
            if let Ok(Err(err)) = res {
                error!(
                    host = %rec.host,
                    port = rec.port,
                    err = %err,
                    "[traffic/socks5] failed to record raw tcp stream"
                );
            }
        }
        if let Some(cb) = &self.cfg.on_record {
            cb(rec);
        }
    }
}

impl Traffic {
    /// Binds and starts the opt-in RFC 1928 SOCKS5 listener on this `Traffic` instance.
    pub async fn start_socks5(self: &Arc<Self>, cfg: Socks5Config) -> Result<String> {
        let mut cfg = cfg;
        let own_routes = cfg.dial_context.is_none();
        if own_routes {
            cfg.dial_context = Some(self.routed_dialer(self.direct_dialer()));
        }
        let cfg = cfg.with_defaults();
        let bind_addr = normalize_bind_addr(&cfg.addr);
        let listener =
            TcpListener::bind(&bind_addr)
                .await
                .map_err(|source| Error::ListenSocks5 {
                    addr: cfg.addr.clone(),
                    source,
                })?;
        let bound_addr = listener.local_addr()?;

        let (stop_tx, _) = watch::channel(false);
        let srv = Arc::new(Socks5Server {
            t: Arc::downgrade(self),
            pacer: Arc::clone(&self.pacer),
            sem: Arc::new(Semaphore::new(
                cfg.max_concurrent.min(Semaphore::MAX_PERMITS),
            )),
            hs_sem: Arc::new(Semaphore::new(MAX_PENDING_SOCKS5_HANDSHAKES)),
            stop_tx,
            stopped: AtomicBool::new(false),
            cfg,
            bound_addr,
            own_routes,
            tasks: super::Tasks::default(),
        });

        {
            let mut guard = self.socks.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_some() {
                return Err(Error::Socks5AlreadyRunning);
            }
            *guard = Some(Arc::clone(&srv));
        }

        let srv_loop = Arc::clone(&srv);
        srv.tasks.push(tokio::spawn(async move {
            serve_socks5(srv_loop, listener).await;
        }));

        Ok(bound_addr.to_string())
    }

    /// Stops the SOCKS5 listener and waits until its address is free; `false` when none ran.
    pub async fn stop_socks5(&self) -> bool {
        let Some(srv) = self.socks.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return false;
        };
        srv.close();
        srv.tasks.join().await;
        true
    }

    /// Returns the bound SOCKS5 listener address, or `""` when disabled.
    pub fn socks5_addr(&self) -> String {
        self.socks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| s.bound_addr.to_string())
            .unwrap_or_default()
    }

    /// Reports whether the running SOCKS5 listener accepts RFC 1928 UDP ASSOCIATE.
    pub fn socks5_udp_enabled(&self) -> bool {
        self.socks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|s| s.cfg.enable_udp)
    }
}

async fn serve_socks5(srv: Arc<Socks5Server>, listener: TcpListener) {
    let mut stop_rx = srv.subscribe_stop();
    loop {
        if *stop_rx.borrow() {
            return;
        }
        tokio::select! {
            biased;
            _ = wait_stop(&mut stop_rx) => return,
            res = listener.accept() => {
                let (stream, remote) = match res {
                    Ok(v) => v,
                    Err(err) => {
                        if srv.is_stopped() {
                            return;
                        }
                        error!(err = %err, "[traffic/socks5] socks5 accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(hs_permit) = Arc::clone(&srv.hs_sem).try_acquire_owned() else {
                    debug!(%remote, "[traffic/socks5] too many pending handshakes, closed");
                    continue;
                };
                let srv_conn = Arc::clone(&srv);
                tokio::spawn(async move {
                    handle_socks5_conn(srv_conn, stream, remote, hs_permit).await;
                });
            }
        }
    }
}

/// `hs_permit` is held until the request is read: one deadline covers auth and request.
async fn handle_socks5_conn(
    srv: Arc<Socks5Server>,
    mut client: TcpStream,
    remote: SocketAddr,
    hs_permit: OwnedSemaphorePermit,
) {
    let now = tokio::time::Instant::now();
    // A huge timeout means "no limit" rather than an overflow.
    let hs_deadline = now
        .checked_add(srv.cfg.handshake_timeout)
        .unwrap_or_else(|| now + Duration::from_secs(365 * 86_400));
    let auth_res = tokio::time::timeout_at(
        hs_deadline,
        negotiate_auth(
            &mut client,
            remote,
            srv.pacer.pace_user(),
            srv.cfg.allow_non_loopback,
        ),
    )
    .await;
    let Ok(Some(SocksAuth {
        paced,
        proxy_authorization,
    })) = auth_res
    else {
        return;
    };

    let req_res = tokio::time::timeout_at(
        hs_deadline,
        read_socks5_request(&mut client, srv.cfg.enable_udp),
    )
    .await;
    drop(hs_permit);
    let Ok((cmd, atyp, host, port, rep)) = req_res else {
        return;
    };
    if rep != SOCKS5_REP_SUCCESS {
        let _ = write_socks5_reply(&mut client, rep, None).await;
        return;
    }

    let mut connect_headers = Headers::new();
    if let Some(auth) = proxy_authorization {
        connect_headers.set("Proxy-Authorization", auth);
    }
    let udp = cmd == SOCKS5_CMD_UDP_ASSOCIATE;
    let target_addr = join_host_port(&host, &port.to_string());
    let url = if udp {
        format!("udp://{target_addr}")
    } else {
        target_addr.clone()
    };
    let guarded = srv
        .t
        .upgrade()
        .map(|t| t.tunnel_guarded(url, &connect_headers));
    if let Some(Err(why)) = guarded {
        debug!(%remote, target = %target_addr, %why, "[traffic/socks5] refused by the guard");
        let _ = write_socks5_reply(&mut client, SOCKS5_REP_NOT_ALLOWED, None).await;
        return;
    }
    if udp {
        handle_udp_associate(srv, client, remote, atyp, host, port, connect_headers).await;
        return;
    }

    let Ok(_permit) = srv.sem.clone().try_acquire_owned() else {
        let _ = write_socks5_reply(&mut client, SOCKS5_REP_GENERAL_FAILURE, None).await;
        return;
    };

    // The client sends its TLS hello only after the success reply, so a target dialed by its
    // name's route that then refuses shows as a closed connection, not as a SOCKS5 error.
    let by_name = srv.own_routes || srv.cfg.dial_hinted.is_some();
    let upstream: BoxConn = if srv.cfg.mitm && by_name && awaits_tunnel_name(&srv.t, &host) {
        let (s2, target) = (Arc::clone(&srv), target_addr.clone());
        Box::new(LazyConn::new(
            Box::pin(async move { dial_socks5_target(&s2, &target, None).await.ok() }),
            LAZY_DIAL_GRACE,
        ))
    } else {
        match dial_socks5_target(&srv, &target_addr, None).await {
            Ok(c) => c,
            Err(rep) => {
                let _ = write_socks5_reply(&mut client, rep, None).await;
                return;
            }
        }
    };

    if write_socks5_reply(&mut client, SOCKS5_REP_SUCCESS, None)
        .await
        .is_err()
    {
        return;
    }

    let started_at = SystemTime::now();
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
                dial_socks5_target(&srv, &target, hint)
                    .await
                    .map(|c| Box::new(ConnIo(c)) as kage_engine::BoxUpstreamIo)
                    .map_err(|rep| {
                        kage_engine::ProxyError::UpstreamDial(format!(
                            "tunnel re-dial to {target} failed (SOCKS5 reply {rep:#04x})"
                        ))
                    })
            })
        })
    };
    let tag = proxy_tag(&connect_headers.get("Proxy-Authorization")).unwrap_or_default();
    let tunnel = Tunnel {
        client,
        remote,
        traffic: srv.t.clone(),
        authority: target_addr,
        connect_headers,
        upstream,
        redial,
    };
    let Some((c2s_cap, s2c_cap)) = tunnel_or_relay(proxy, tunnel, relay).await else {
        return;
    };
    let ended_at = SystemTime::now();

    srv.record_capture(RawTcpCapture {
        tag,
        host,
        port,
        started_at: Some(started_at),
        ended_at: Some(ended_at),
        c2s_bytes: c2s_cap.total,
        s2c_bytes: s2c_cap.total,
        c2s_data: c2s_cap.buf,
        s2c_data: s2c_cap.buf,
        truncated: c2s_cap.truncated || s2c_cap.truncated,
        paced,
    })
    .await;
}

/// What the SOCKS5 handshake authenticated.
struct SocksAuth {
    /// The username marks the connection for pacing.
    paced: bool,
    /// `Basic` credentials of a username/password login, as an HTTP proxy client sends them.
    proxy_authorization: Option<String>,
}

async fn negotiate_auth<S>(
    conn: &mut S,
    remote: SocketAddr,
    pace_user: &str,
    allow_non_loopback: bool,
) -> Option<SocksAuth>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut hdr = [0u8; 2];
    conn.read_exact(&mut hdr).await.ok()?;
    if hdr[0] != SOCKS5_VERSION || hdr[1] == 0 {
        return None;
    }
    let mut methods = vec![0u8; usize::from(hdr[1])];
    conn.read_exact(&mut methods).await.ok()?;

    let has_none = methods.contains(&SOCKS5_AUTH_NONE);
    let has_user_pass = methods.contains(&SOCKS5_AUTH_USER_PASS);

    // Loopback-only guard unless the listener explicitly opted into non-loopback peers.
    if !allow_non_loopback && !is_loopback_addr(remote) {
        let _ = conn
            .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPT])
            .await;
        return None;
    }
    if has_user_pass {
        conn.write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_USER_PASS])
            .await
            .ok()?;
        return read_socks5_user_pass(conn, pace_user).await;
    }
    if has_none {
        conn.write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NONE])
            .await
            .ok()?;
        return Some(SocksAuth {
            paced: false,
            proxy_authorization: None,
        });
    }
    let _ = conn
        .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPT])
        .await;
    None
}

async fn read_socks5_user_pass<S>(conn: &mut S, pace_user: &str) -> Option<SocksAuth>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = [0u8; 2];
    conn.read_exact(&mut head).await.ok()?;
    if head[0] != SOCKS5_USER_PASS_VER {
        let _ = conn.write_all(&[SOCKS5_USER_PASS_VER, 0x01]).await;
        return None;
    }
    let mut uname = vec![0u8; usize::from(head[1])];
    conn.read_exact(&mut uname).await.ok()?;
    let mut plen = [0u8; 1];
    conn.read_exact(&mut plen).await.ok()?;
    let mut pass = vec![0u8; usize::from(plen[0])];
    conn.read_exact(&mut pass).await.ok()?;
    conn.write_all(&[SOCKS5_USER_PASS_VER, 0x00]).await.ok()?;
    let mut basic = uname.clone();
    basic.push(b':');
    basic.extend_from_slice(&pass);
    Some(SocksAuth {
        paced: uname == pace_user.as_bytes(),
        proxy_authorization: Some(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(basic)
        )),
    })
}

pub(crate) async fn read_socks5_request(
    conn: &mut TcpStream,
    enable_udp: bool,
) -> (u8, u8, String, i32, u8) {
    let mut hdr = [0u8; 4];
    if conn.read_exact(&mut hdr).await.is_err() {
        return (0, 0, String::new(), 0, SOCKS5_REP_GENERAL_FAILURE);
    }
    if hdr[0] != SOCKS5_VERSION || hdr[2] != 0x00 {
        return (0, 0, String::new(), 0, SOCKS5_REP_GENERAL_FAILURE);
    }
    let cmd = hdr[1];
    let atyp = hdr[3];

    let host = match atyp {
        SOCKS5_ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            if conn.read_exact(&mut ip).await.is_err() {
                return (cmd, atyp, String::new(), 0, SOCKS5_REP_GENERAL_FAILURE);
            }
            Ipv4Addr::from(ip).to_string()
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut l = [0u8; 1];
            if conn.read_exact(&mut l).await.is_err() || l[0] == 0 {
                return (cmd, atyp, String::new(), 0, SOCKS5_REP_GENERAL_FAILURE);
            }
            let mut dom = vec![0u8; usize::from(l[0])];
            if conn.read_exact(&mut dom).await.is_err() {
                return (cmd, atyp, String::new(), 0, SOCKS5_REP_GENERAL_FAILURE);
            }
            let s = String::from_utf8_lossy(&dom).trim().to_owned();
            if s.is_empty() {
                return (cmd, atyp, String::new(), 0, SOCKS5_REP_GENERAL_FAILURE);
            }
            s
        }
        SOCKS5_ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            if conn.read_exact(&mut ip).await.is_err() {
                return (cmd, atyp, String::new(), 0, SOCKS5_REP_GENERAL_FAILURE);
            }
            Ipv6Addr::from(ip).to_string()
        }
        _ => return (cmd, atyp, String::new(), 0, SOCKS5_REP_ATYP_NOT_SUPPORTED),
    };

    let mut pbuf = [0u8; 2];
    if conn.read_exact(&mut pbuf).await.is_err() {
        return (cmd, atyp, String::new(), 0, SOCKS5_REP_GENERAL_FAILURE);
    }
    let port = i32::from(u16::from_be_bytes(pbuf));

    match cmd {
        SOCKS5_CMD_CONNECT => {
            if !(1..=65535).contains(&port) {
                return (cmd, atyp, String::new(), 0, SOCKS5_REP_GENERAL_FAILURE);
            }
            (cmd, atyp, host, port, SOCKS5_REP_SUCCESS)
        }
        SOCKS5_CMD_UDP_ASSOCIATE => {
            if !enable_udp {
                return (cmd, atyp, String::new(), 0, SOCKS5_REP_CMD_NOT_SUPPORTED);
            }
            if atyp == SOCKS5_ATYP_IPV6 {
                return (cmd, atyp, String::new(), 0, SOCKS5_REP_ATYP_NOT_SUPPORTED);
            }
            (cmd, atyp, host, port, SOCKS5_REP_SUCCESS)
        }
        _ => (cmd, atyp, String::new(), 0, SOCKS5_REP_CMD_NOT_SUPPORTED),
    }
}

pub(crate) async fn write_socks5_reply(
    conn: &mut TcpStream,
    rep: u8,
    bind_addr: Option<SocketAddr>,
) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(22);
    out.push(SOCKS5_VERSION);
    out.push(rep);
    out.push(0x00);
    let port = match bind_addr {
        Some(SocketAddr::V4(v4)) => {
            out.push(SOCKS5_ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            v4.port()
        }
        Some(SocketAddr::V6(v6)) => {
            if let Some(ip4) = v6.ip().to_ipv4_mapped() {
                out.push(SOCKS5_ATYP_IPV4);
                out.extend_from_slice(&ip4.octets());
            } else {
                out.push(SOCKS5_ATYP_IPV6);
                out.extend_from_slice(&v6.ip().octets());
            }
            v6.port()
        }
        None => {
            out.push(SOCKS5_ATYP_IPV4);
            out.extend_from_slice(&[0, 0, 0, 0]);
            0
        }
    };
    out.extend_from_slice(&port.to_be_bytes());
    conn.write_all(&out).await
}

/// Dials a CONNECT target, by the route of its TLS name with a `hint`; the error is the SOCKS5
/// reply.
async fn dial_socks5_target(
    srv: &Socks5Server,
    target_addr: &str,
    hint: Option<RouteHint>,
) -> Result<BoxConn, u8> {
    let mut stop_rx = srv.subscribe_stop();
    if *stop_rx.borrow() {
        return Err(SOCKS5_REP_GENERAL_FAILURE);
    }
    let cancel = CancellationToken::new();
    let pace_key = addr_host_key(srv.pacer.as_ref(), "tcp", target_addr);
    let mut dial_fn = srv.cfg.dial_context.clone().unwrap_or_else(direct_dialer);
    if let Some(hint) = hint {
        let hinted = srv.cfg.dial_hinted.as_ref();
        dial_fn = hinted_dialer(&srv.t, srv.own_routes, hinted, dial_fn, hint)
            .ok_or(SOCKS5_REP_GENERAL_FAILURE)?;
    }
    let fut = governed_dial(
        srv.pacer.as_ref(),
        &cancel,
        &pace_key,
        srv.cfg.pace_timeout,
        &dial_fn,
        srv.cfg.dial_timeout,
        target_addr.to_owned(),
    );
    let res = tokio::select! {
        biased;
        _ = wait_stop(&mut stop_rx) => {
            cancel.cancel();
            return Err(SOCKS5_REP_GENERAL_FAILURE);
        }
        r = fut => r,
    };
    match res {
        Ok(conn) => Ok(conn),
        Err(GovernedDialError::Paced) => Err(SOCKS5_REP_NOT_ALLOWED),
        Err(GovernedDialError::Dial(err)) => Err(map_dial_error_to_socks5_reply(&err)),
    }
}

/// Maps a dial failure to the SOCKS5 reply code: policy refusals are `0x02`, everything else is
/// classified by its message.
pub(crate) fn map_dial_error_to_socks5_reply(err: &DialError) -> u8 {
    if matches!(err, DialError::Blocked(_)) {
        return SOCKS5_REP_NOT_ALLOWED;
    }
    let low = err.to_string().to_lowercase();
    if low.contains("deadline exceeded") || low.contains("timed out") {
        return SOCKS5_REP_TTL_EXPIRED;
    }
    if low.contains("connection refused") {
        return SOCKS5_REP_CONNECTION_REFUSED;
    }
    if low.contains("network is unreachable") {
        return SOCKS5_REP_NETWORK_UNREACHABLE;
    }
    if low.contains("no route to host")
        || low.contains("no such host")
        || low.contains("host is unreachable")
        || low.contains("lookup ")
    {
        return SOCKS5_REP_HOST_UNREACHABLE;
    }
    SOCKS5_REP_GENERAL_FAILURE
}

pub(crate) struct LimitedCapture {
    pub max: i64,
    pub total: i64,
    pub buf: Vec<u8>,
    pub truncated: bool,
}

impl LimitedCapture {
    pub(crate) fn new(max: i64) -> Self {
        Self {
            max,
            total: 0,
            buf: Vec::new(),
            truncated: false,
        }
    }

    pub(crate) fn record(&mut self, p: &[u8]) {
        if p.is_empty() {
            return;
        }
        self.total += p.len() as i64;
        let rem = self.max - self.buf.len() as i64;
        if rem <= 0 {
            self.truncated = true;
            return;
        }
        if p.len() as i64 > rem {
            self.buf.extend_from_slice(&p[..rem as usize]);
            self.truncated = true;
            return;
        }
        self.buf.extend_from_slice(p);
    }
}

/// Byte limit, idle timeout and stop signals (client→server, server→client) of a relay.
pub(crate) struct Relay {
    pub(crate) max_bytes: i64,
    pub(crate) idle: Duration,
    pub(crate) stops: [watch::Receiver<bool>; 2],
}

/// The MITM proxy that serves tunnels, when `mitm` is on and the store is alive.
pub(crate) fn mitm_proxy(t: &Weak<Traffic>, mitm: bool) -> Option<Arc<kage_engine::Proxy>> {
    if !mitm {
        return None;
    }
    t.upgrade().map(|t| Arc::clone(&t.proxy))
}

/// A front end's client connection and the upstream it dialed for it.
pub(crate) struct Tunnel<C> {
    pub(crate) client: C,
    pub(crate) remote: SocketAddr,
    pub(crate) traffic: Weak<Traffic>,
    /// `host:port` the client asked for (SOCKS5) or was headed to (transparent, WireGuard).
    pub(crate) authority: String,
    /// Headers the MITM proxy's addons see on the tunnel's CONNECT (SOCKS5 credentials, the
    /// WireGuard peer tag).
    pub(crate) connect_headers: Headers,
    pub(crate) upstream: BoxConn,
    /// Dials `authority` again the way `upstream` was dialed.
    pub(crate) redial: kage_engine::TunnelDialFn,
}

/// Serves `tunnel` through `proxy` when given; relays what the proxy hands back (or
/// everything, without one) and returns its client→server and server→client captures. `None`
/// when the proxy served it as HTTP(S), whose exchanges are recorded, or when the request guard
/// refused the tunnel or bytes nobody could read in it. A served tunnel ends once no byte moved
/// for the relay's idle timeout.
pub(crate) async fn tunnel_or_relay<C>(
    proxy: Option<Arc<kage_engine::Proxy>>,
    tunnel: Tunnel<C>,
    relay: Relay,
) -> Option<(LimitedCapture, LimitedCapture)>
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let asked = tunnel.traffic.upgrade().map_or(Ok(false), |t| {
        t.tunnel_guarded(tunnel.authority.clone(), &tunnel.connect_headers)
    });
    let must_inspect = match asked {
        Ok(must) => must,
        Err(why) => {
            debug!(remote = %tunnel.remote, target = %tunnel.authority, %why, "[traffic] tunnel refused by the guard");
            return None;
        }
    };
    let Some(proxy) = proxy else {
        if must_inspect {
            return None;
        }
        return Some(relay_pair(tunnel.client, tunnel.upstream, relay).await);
    };
    let upstream: kage_engine::BoxUpstreamIo = Box::new(ConnIo(tunnel.upstream));
    let client = IdleIo::new(tunnel.client, relay.idle);
    let mut stop = relay.stops[0].clone();
    let served = tokio::select! {
        out = proxy.serve_tunnel(
            client,
            Some(tunnel.remote),
            tunnel.authority,
            tunnel.connect_headers,
            upstream,
            tunnel.redial,
        ) => out,
        // Closing the listener ends the tunnels it serves.
        () = wait_stop(&mut stop) => return None,
    };
    match served {
        TunnelOutcome::Handled => None,
        TunnelOutcome::Opaque { .. } if must_inspect => None,
        TunnelOutcome::Opaque { client, upstream } => {
            Some(relay_pair(client, upstream, relay).await)
        }
    }
}

/// Relays both directions between `client` and `upstream` until both end.
async fn relay_pair<C, U>(client: C, upstream: U, relay: Relay) -> (LimitedCapture, LimitedCapture)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let Relay {
        max_bytes,
        idle,
        stops: [c2s_stop, s2c_stop],
    } = relay;
    let (mut cli_r, mut cli_w) = tokio::io::split(client);
    let (mut up_r, mut up_w) = tokio::io::split(upstream);
    // Shared bidirectional activity clock so unidirectional transfers do not trip idle timeout.
    let last_active = Arc::new(Mutex::new(Instant::now()));
    let c2s_last = Arc::clone(&last_active);
    let s2c_last = Arc::clone(&last_active);
    // A half that fails or idles out ends the other one too: its peer is gone, and the other
    // half would otherwise wait out a long idle timeout on a dead connection.
    let (abort_tx, abort_rx) = watch::channel(false);
    let (mut c2s_abort, mut s2c_abort) = (abort_rx.clone(), abort_rx);
    let c2s_fut = async {
        let mut stop = c2s_stop;
        let (cap, end) = relay_half_shared(
            &mut up_w,
            &mut cli_r,
            max_bytes,
            idle,
            &mut stop,
            &mut c2s_abort,
            &c2s_last,
        )
        .await;
        match end {
            HalfEnd::Eof if !*stop.borrow() => {
                tokio::select! {
                    biased;
                    _ = wait_stop(&mut stop) => {}
                    _ = tokio::time::timeout(Duration::from_secs(2), up_w.shutdown()) => {}
                }
            }
            HalfEnd::Error | HalfEnd::Idle => {
                let _ = abort_tx.send(true);
            }
            _ => {}
        }
        cap
    };
    let s2c_fut = async {
        let mut stop = s2c_stop;
        let (cap, end) = relay_half_shared(
            &mut cli_w,
            &mut up_r,
            max_bytes,
            idle,
            &mut stop,
            &mut s2c_abort,
            &s2c_last,
        )
        .await;
        match end {
            HalfEnd::Eof if !*stop.borrow() => {
                tokio::select! {
                    biased;
                    _ = wait_stop(&mut stop) => {}
                    _ = tokio::time::timeout(Duration::from_secs(2), cli_w.shutdown()) => {}
                }
            }
            HalfEnd::Error | HalfEnd::Idle => {
                let _ = abort_tx.send(true);
            }
            _ => {}
        }
        cap
    };
    tokio::join!(c2s_fut, s2c_fut)
}

#[allow(dead_code)]
pub(crate) async fn relay_half<W, R>(
    dst: &mut W,
    src: &mut R,
    max_bytes: i64,
    idle: Duration,
    mut stop_rx: watch::Receiver<bool>,
) -> LimitedCapture
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let last_active = Mutex::new(Instant::now());
    let (_keep, mut never) = watch::channel(false);
    relay_half_shared(
        dst,
        src,
        max_bytes,
        idle,
        &mut stop_rx,
        &mut never,
        &last_active,
    )
    .await
    .0
}

/// How one relay direction ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HalfEnd {
    /// The source closed cleanly (half-close: the other direction may go on).
    Eof,
    /// A read or write failed or timed out.
    Error,
    /// No byte moved in either direction for the idle timeout.
    Idle,
    /// The listener stopped or the other direction aborted.
    Stopped,
}

async fn relay_half_shared<W, R>(
    dst: &mut W,
    src: &mut R,
    max_bytes: i64,
    idle: Duration,
    stop_rx: &mut watch::Receiver<bool>,
    abort_rx: &mut watch::Receiver<bool>,
    last_active: &Mutex<Instant>,
) -> (LimitedCapture, HalfEnd)
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let mut cap = LimitedCapture::new(max_bytes);
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        if *stop_rx.borrow() {
            return (cap, HalfEnd::Stopped);
        }
        let read_res = loop {
            if idle.is_zero() {
                break tokio::select! {
                    biased;
                    _ = wait_stop(stop_rx) => return (cap, HalfEnd::Stopped),
                    _ = wait_stop(abort_rx) => return (cap, HalfEnd::Stopped),
                    r = src.read(&mut buf) => r,
                };
            }
            let elapsed = last_active
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .elapsed();
            if elapsed >= idle {
                return (cap, HalfEnd::Idle);
            }
            let rem = idle - elapsed;
            tokio::select! {
                biased;
                _ = wait_stop(stop_rx) => return (cap, HalfEnd::Stopped),
                _ = wait_stop(abort_rx) => return (cap, HalfEnd::Stopped),
                r = src.read(&mut buf) => break r,
                () = tokio::time::sleep(rem) => {
                    if last_active
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .elapsed()
                        >= idle
                    {
                        return (cap, HalfEnd::Idle);
                    }
                }
            }
        };
        let n = match read_res {
            Ok(0) => return (cap, HalfEnd::Eof),
            Ok(n) => n,
            Err(_) => return (cap, HalfEnd::Error),
        };
        *last_active.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
        let chunk = &buf[..n];
        cap.record(chunk);
        let write_fut = async {
            if !idle.is_zero() {
                match tokio::time::timeout(idle, dst.write_all(chunk)).await {
                    Ok(r) => r,
                    Err(_) => Err(std::io::Error::from(std::io::ErrorKind::TimedOut)),
                }
            } else {
                dst.write_all(chunk).await
            }
        };
        let write_res = tokio::select! {
            biased;
            _ = wait_stop(stop_rx) => return (cap, HalfEnd::Stopped),
            _ = wait_stop(abort_rx) => return (cap, HalfEnd::Stopped),
            r = write_fut => r,
        };
        if write_res.is_err() {
            return (cap, HalfEnd::Error);
        }
        *last_active.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }
}

#[allow(dead_code)]
pub(crate) fn ip_to_v4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use super::*;

    /// An upstream whose reads fail with a reset and whose writes succeed.
    struct ResetIo;

    impl AsyncRead for ResetIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
        }
    }

    impl AsyncWrite for ResetIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn relay_pair_ends_both_halves_when_one_side_resets() {
        let (client, mut peer) = tokio::io::duplex(1024);
        let (_stop_tx, stop_rx) = watch::channel(false);
        let relay = Relay {
            max_bytes: 1024,
            idle: Duration::from_secs(120),
            stops: [stop_rx.clone(), stop_rx],
        };
        tokio::time::timeout(Duration::from_secs(5), relay_pair(client, ResetIo, relay))
            .await
            .expect("the client half ends with the upstream");
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(1), peer.read(&mut buf))
            .await
            .expect("peer sees the close")
            .expect("read");
        assert_eq!(n, 0, "the client gets EOF");
    }

    #[tokio::test]
    async fn negotiate_auth_enforces_or_allows_non_loopback_per_config() {
        let lan_peer: SocketAddr = "192.168.1.50:44444".parse().expect("sa");
        let lo_peer: SocketAddr = "127.0.0.1:44444".parse().expect("sa");

        // Default (allow_non_loopback = false) rejects non-loopback peer with 0xFF.
        let (mut srv_io, mut cli_io) = tokio::io::duplex(64);
        cli_io
            .write_all(&[SOCKS5_VERSION, 1, SOCKS5_AUTH_NONE])
            .await
            .expect("write");
        let res = negotiate_auth(&mut srv_io, lan_peer, "", false).await;
        assert!(res.is_none());
        let mut rep = [0u8; 2];
        cli_io.read_exact(&mut rep).await.expect("read");
        assert_eq!(rep, [SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPT]);

        // allow_non_loopback = true accepts non-loopback peer.
        let (mut srv_io, mut cli_io) = tokio::io::duplex(64);
        cli_io
            .write_all(&[SOCKS5_VERSION, 1, SOCKS5_AUTH_NONE])
            .await
            .expect("write");
        let res = negotiate_auth(&mut srv_io, lan_peer, "", true).await;
        assert!(res.is_some());
        cli_io.read_exact(&mut rep).await.expect("read");
        assert_eq!(rep, [SOCKS5_VERSION, SOCKS5_AUTH_NONE]);

        // Loopback peer is always accepted even when allow_non_loopback = false.
        let (mut srv_io, mut cli_io) = tokio::io::duplex(64);
        cli_io
            .write_all(&[SOCKS5_VERSION, 1, SOCKS5_AUTH_NONE])
            .await
            .expect("write");
        let res = negotiate_auth(&mut srv_io, lo_peer, "", false).await;
        assert!(res.is_some());
        cli_io.read_exact(&mut rep).await.expect("read");
        assert_eq!(rep, [SOCKS5_VERSION, SOCKS5_AUTH_NONE]);
    }
}

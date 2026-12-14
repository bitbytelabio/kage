//! RFC 1928 §7 UDP ASSOCIATE (IPv4 first, P4.1c),
//! per-datagram injected resolver + pacer slot, and `raw_udp_datagrams` recording.
//!
//! With `mitm` on, a QUIC connection (a long-header datagram of at least 1200 bytes opening a
//! destination) is handed to the MITM proxy as HTTP/3; its exchanges are recorded instead of
//! its datagrams. QUIC the proxy does not intercept falls back to the plain relay.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::net::{CancellationToken, system_udp4_resolver};
use crate::pace::addr_host_key;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tracing::error;

use bytes::Bytes;
use kage_engine::{Headers, QuicClientIo, QuicOutcome, QuicResolveFn};
use tokio::sync::mpsc;

use crate::listener::raw_udp::RawUdpCapture;
use crate::listener::socks5::{
    DEFAULT_SOCKS5_UDP_MAX_DATAGRAM_SIZE, SOCKS5_ATYP_DOMAIN, SOCKS5_ATYP_IPV4,
    SOCKS5_REP_GENERAL_FAILURE, SOCKS5_REP_SUCCESS, Socks5Server, wait_stop, write_socks5_reply,
};
use crate::store::unix_now_millis;
use kage_scope::join_host_port;

static FALLBACK_UDP_ASSOC_SEQ: AtomicI64 = AtomicI64::new(0);
/// Client datagrams resolving or sending at once per association; more are dropped.
/// An opaque (not intercepted) QUIC-looking flow ends after this long without a datagram.
const QUIC_FLOW_IDLE: Duration = Duration::from_secs(60);
const MAX_PENDING_UDP_SENDS: usize = 32;
/// QUIC flows one association may hold; datagrams opening more are dropped.
const MAX_QUIC_FLOWS_PER_ASSOC: usize = 64;

/// A malformed RFC 1928 §7 UDP request header.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Socks5UdpError {
    #[error("short SOCKS5 UDP packet")]
    ShortPacket,
    #[error("non-zero SOCKS5 UDP RSV field")]
    BadReserved,
    #[error("SOCKS5 UDP fragmentation (FRAG != 0) is not supported")]
    Fragmented,
    #[error("unsupported SOCKS5 UDP address type (IPv4/domain only)")]
    UnsupportedAtyp,
    #[error("invalid SOCKS5 UDP destination address or port")]
    BadDestination,
}

/// Parses an RFC 1928 §7 UDP request header (`RSV | FRAG | ATYP | DST.ADDR | DST.PORT | DATA`).
pub fn parse_socks5_udp_header(pkt: &[u8]) -> Result<(u8, String, i32, &[u8]), Socks5UdpError> {
    if pkt.len() < 4 {
        return Err(Socks5UdpError::ShortPacket);
    }
    if pkt[0] != 0x00 || pkt[1] != 0x00 {
        return Err(Socks5UdpError::BadReserved);
    }
    if pkt[2] != 0x00 {
        return Err(Socks5UdpError::Fragmented);
    }
    let atyp = pkt[3];
    let mut off = 4usize;
    let host = match atyp {
        SOCKS5_ATYP_IPV4 => {
            if pkt.len() < off + 6 {
                return Err(Socks5UdpError::ShortPacket);
            }
            let ip = Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]);
            if ip.is_unspecified() {
                return Err(Socks5UdpError::BadDestination);
            }
            off += 4;
            ip.to_string()
        }
        SOCKS5_ATYP_DOMAIN => {
            if pkt.len() < off + 1 {
                return Err(Socks5UdpError::ShortPacket);
            }
            let dom_len = usize::from(pkt[off]);
            off += 1;
            if dom_len == 0 || pkt.len() < off + dom_len + 2 {
                return Err(Socks5UdpError::ShortPacket);
            }
            let s = String::from_utf8_lossy(&pkt[off..off + dom_len])
                .trim()
                .to_owned();
            if s.is_empty() {
                return Err(Socks5UdpError::BadDestination);
            }
            off += dom_len;
            s
        }
        _ => return Err(Socks5UdpError::UnsupportedAtyp),
    };

    let port = i32::from(u16::from_be_bytes([pkt[off], pkt[off + 1]]));
    off += 2;
    if !(1..=65535).contains(&port) {
        return Err(Socks5UdpError::BadDestination);
    }
    Ok((atyp, host, port, &pkt[off..]))
}

/// Wraps an IPv4 upstream reply datagram in an RFC 1928 §7 UDP header.
pub fn build_socks5_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, Socks5UdpError> {
    if src_port == 0 {
        return Err(Socks5UdpError::BadDestination);
    }
    let mut out = Vec::with_capacity(10 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00, SOCKS5_ATYP_IPV4]);
    out.extend_from_slice(&src_ip.octets());
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn new_udp_assoc_id(srv: &Socks5Server) -> String {
    let n = if let Some(t) = srv.t.upgrade() {
        t.seq.fetch_add(1, Ordering::Relaxed) + 1
    } else {
        FALLBACK_UDP_ASSOC_SEQ.fetch_add(1, Ordering::Relaxed) + 1
    };
    format!("udpa-{}-{:04}", unix_now_millis(), n.rem_euclid(10_000))
}

struct AssocState {
    client_udp_addr: Option<SocketAddrV4>,
    allowed_peers: HashMap<SocketAddrV4, String>,
    datagram_count: usize,
    byte_count: i64,
    last_activity: Instant,
}

impl AssocState {
    fn consume_budget(&mut self, payload_len: usize, max_dgrams: usize, max_bytes: i64) -> bool {
        if self.datagram_count + 1 > max_dgrams || self.byte_count + payload_len as i64 > max_bytes
        {
            return false;
        }
        self.datagram_count += 1;
        self.byte_count += payload_len as i64;
        self.last_activity = Instant::now();
        true
    }
}

pub(crate) async fn handle_udp_associate(
    srv: Arc<Socks5Server>,
    mut client: TcpStream,
    remote: SocketAddr,
    req_atyp: u8,
    req_host: String,
    req_port: i32,
    connect_headers: Headers,
) {
    let Ok(_permit) = srv.sem.clone().try_acquire_owned() else {
        let _ = write_socks5_reply(&mut client, SOCKS5_REP_GENERAL_FAILURE, None).await;
        return;
    };

    let bind_ip = client
        .local_addr()
        .ok()
        .and_then(|a| match a.ip() {
            IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
            _ => None,
        })
        .unwrap_or(Ipv4Addr::LOCALHOST);

    let Ok(relay_sock) = UdpSocket::bind(SocketAddrV4::new(bind_ip, 0)).await else {
        let _ = write_socks5_reply(&mut client, SOCKS5_REP_GENERAL_FAILURE, None).await;
        return;
    };
    let Ok(upstream_sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).await
    else {
        let _ = write_socks5_reply(&mut client, SOCKS5_REP_GENERAL_FAILURE, None).await;
        return;
    };
    let mut upstream_lo: Option<Arc<UdpSocket>> = None;
    if let Some(t) = srv.t.upgrade()
        && t.tun_active()
    {
        // When macOS `--tun` is running, bind the external upstream socket to the default
        // interface and keep a separate unbound socket for loopback destinations.
        if t.bind_upstream_udp(&upstream_sock).is_err() {
            let _ = write_socks5_reply(&mut client, SOCKS5_REP_GENERAL_FAILURE, None).await;
            return;
        }
        let Ok(lo_sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).await else {
            let _ = write_socks5_reply(&mut client, SOCKS5_REP_GENERAL_FAILURE, None).await;
            return;
        };
        upstream_lo = Some(Arc::new(lo_sock));
    }
    let Ok(relay_addr) = relay_sock.local_addr() else {
        let _ = write_socks5_reply(&mut client, SOCKS5_REP_GENERAL_FAILURE, None).await;
        return;
    };

    if write_socks5_reply(&mut client, SOCKS5_REP_SUCCESS, Some(relay_addr))
        .await
        .is_err()
    {
        return;
    }

    let mut expected_client_ip: Option<Ipv4Addr> = None;
    let mut expected_client_port: u16 = 0;
    if req_atyp == SOCKS5_ATYP_IPV4 {
        if let Ok(ip) = req_host.parse::<Ipv4Addr>()
            && !ip.is_unspecified()
        {
            expected_client_ip = Some(ip);
        }
        if (1..=65535).contains(&req_port) {
            expected_client_port = req_port as u16;
        }
    }
    if expected_client_ip.is_none() {
        expected_client_ip = match remote.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(v6) => v6.to_ipv4_mapped(),
        };
    }

    let assoc_id = new_udp_assoc_id(&srv);
    let relay = Arc::new(relay_sock);
    let upstream = Arc::new(upstream_sock);
    // P0-1: level-triggered watch channel + cancellation token so close/idle/budget
    // notifications can NEVER be missed while a task awaits DNS, egress, send_to, or recording.
    let (close_tx, close_rx) = watch::channel(false);
    let assoc_ctx = CancellationToken::new();
    let assoc_cancel = assoc_ctx.clone();
    let state = Arc::new(Mutex::new(AssocState {
        client_udp_addr: None,
        allowed_peers: HashMap::new(),
        datagram_count: 0,
        byte_count: 0,
        last_activity: Instant::now(),
    }));

    let trigger_close = |tx: &watch::Sender<bool>, cancel: &CancellationToken| {
        let _ = tx.send(true);
        cancel.cancel();
    };

    // Task 1: Watch TCP control connection (EOF closes the association) & server stop.
    let tx_ctrl = close_tx.clone();
    let mut rx_ctrl = close_rx.clone();
    let cancel_ctrl = assoc_cancel.clone();
    let mut stop_ctrl = srv.subscribe_stop();
    let ctrl_fut = async move {
        let mut discard = [0u8; 64];
        loop {
            if *rx_ctrl.borrow() || *stop_ctrl.borrow() {
                trigger_close(&tx_ctrl, &cancel_ctrl);
                return;
            }
            tokio::select! {
                biased;
                _ = wait_stop(&mut stop_ctrl) => {
                    trigger_close(&tx_ctrl, &cancel_ctrl);
                    return;
                }
                _ = wait_stop(&mut rx_ctrl) => return,
                r = client.read(&mut discard) => {
                    match r {
                        Ok(0) | Err(_) => {
                            trigger_close(&tx_ctrl, &cancel_ctrl);
                            return;
                        }
                        Ok(_) => {}
                    }
                }
            }
        }
    };

    // Task 2: Idle watchdog.
    let tx_idle = close_tx.clone();
    let mut rx_idle = close_rx.clone();
    let cancel_idle = assoc_cancel.clone();
    let st_idle = Arc::clone(&state);
    let idle_timeout = srv.cfg.udp_idle_timeout;
    let idle_fut = async move {
        if idle_timeout.is_zero() {
            wait_stop(&mut rx_idle).await;
            return;
        }
        loop {
            if *rx_idle.borrow() {
                return;
            }
            let sleep_for = {
                let g = st_idle.lock().unwrap_or_else(|e| e.into_inner());
                let elapsed = g.last_activity.elapsed();
                if elapsed >= idle_timeout {
                    trigger_close(&tx_idle, &cancel_idle);
                    return;
                }
                idle_timeout - elapsed
            };
            tokio::select! {
                biased;
                _ = wait_stop(&mut rx_idle) => return,
                _ = tokio::time::sleep(sleep_for) => {}
            }
        }
    };

    // Task 3: c2s relay
    let srv_c2s = Arc::clone(&srv);
    let relay_c2s = Arc::clone(&relay);
    let up_c2s = Arc::clone(&upstream);
    let up_lo_c2s = upstream_lo.clone();
    let st_c2s = Arc::clone(&state);
    let tx_c2s = close_tx.clone();
    let mut rx_c2s = close_rx.clone();
    let cancel_c2s = assoc_cancel.clone();
    let ctx_c2s = assoc_ctx.clone();
    let aid_c2s = assoc_id.clone();
    let quic_proxy = crate::listener::socks5::mitm_proxy(&srv.t, srv.cfg.mitm);
    let quic_flows: QuicFlows = Arc::new(Mutex::new(HashMap::new()));
    let next_flow_id = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let quic_flows_cleanup = Arc::clone(&quic_flows);
    let c2s_fut = async move {
        // Dropped with the relay: pending sends are aborted.
        let mut sends = tokio::task::JoinSet::new();
        let mut buf = vec![0u8; DEFAULT_SOCKS5_UDP_MAX_DATAGRAM_SIZE];
        loop {
            if *rx_c2s.borrow() {
                return;
            }
            let (n, from) = tokio::select! {
                biased;
                _ = wait_stop(&mut rx_c2s) => return,
                r = relay_c2s.recv_from(&mut buf) => match r {
                    Ok(v) => v,
                    Err(_) => return,
                }
            };
            if !accept_client_udp_source(from, expected_client_ip, expected_client_port, &st_c2s) {
                continue;
            }
            let Ok((_, dst_host, dst_port, payload)) = parse_socks5_udp_header(&buf[..n]) else {
                continue;
            };
            let payload_copy = payload.to_vec();
            let target_addr = join_host_port(&dst_host, &dst_port.to_string());
            if let Some(proxy) = &quic_proxy {
                let (existing, open_flows) = {
                    let flows = lock_flows(&quic_flows);
                    (flows.get(&target_addr).map(|e| e.tx.clone()), flows.len())
                };
                let opens = existing.is_none() && starts_quic_flow(&payload_copy);
                if opens && open_flows >= MAX_QUIC_FLOWS_PER_ASSOC {
                    // Dropped before it costs budget; the client retries or gives up.
                    continue;
                }
                if existing.is_some() || opens {
                    let within_budget = st_c2s
                        .lock()
                        .expect("UDP association lock holders never panic")
                        .consume_budget(
                            payload_copy.len(),
                            srv_c2s.cfg.udp_max_datagrams,
                            srv_c2s.cfg.udp_max_bytes,
                        );
                    if !within_budget {
                        trigger_close(&tx_c2s, &cancel_c2s);
                        return;
                    }
                    let d = Bytes::from(payload_copy);
                    let forwarded = match existing {
                        Some(tx) => !matches!(
                            tx.try_send(d.clone()),
                            Err(mpsc::error::TrySendError::Closed(_))
                        ),
                        None => false,
                    };
                    if !forwarded {
                        let (tx, rx) = mpsc::channel(512);
                        let _ = tx.try_send(d);
                        let flow_id =
                            next_flow_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        lock_flows(&quic_flows)
                            .insert(target_addr.clone(), QuicFlowEntry { id: flow_id, tx });
                        tokio::spawn(quic_flow(QuicFlowCtx {
                            srv: Arc::clone(&srv_c2s),
                            proxy: Arc::clone(proxy),
                            flows: Arc::clone(&quic_flows),
                            flow_id,
                            state: Arc::clone(&st_c2s),
                            relay: Arc::clone(&relay_c2s),
                            upstream: Arc::clone(&up_c2s),
                            upstream_lo: up_lo_c2s.clone(),
                            assoc_ctx: ctx_c2s.clone(),
                            assoc_id: aid_c2s.clone(),
                            host: dst_host,
                            port: dst_port,
                            target_addr,
                            connect_headers: connect_headers.clone(),
                            rx,
                        }));
                    }
                    continue;
                }
            }
            // Each datagram resolves and sends on its own task, so a slow resolve never holds
            // up the next one; past the cap datagrams are dropped.
            while sends.try_join_next().is_some() {}
            if sends.len() >= MAX_PENDING_UDP_SENDS {
                continue;
            }
            sends.spawn(send_c2s_datagram(C2sDatagram {
                srv: Arc::clone(&srv_c2s),
                assoc_ctx: ctx_c2s.clone(),
                state: Arc::clone(&st_c2s),
                upstream: Arc::clone(&up_c2s),
                upstream_lo: up_lo_c2s.clone(),
                close_tx: tx_c2s.clone(),
                close_rx: rx_c2s.clone(),
                assoc_id: aid_c2s.clone(),
                host: dst_host,
                port: dst_port,
                target_addr,
                payload: payload_copy,
            }));
        }
    };

    // Task 4: s2c relay
    let srv_s2c = Arc::clone(&srv);
    let relay_s2c = Arc::clone(&relay);
    let up_s2c = Arc::clone(&upstream);
    let up_lo_s2c = upstream_lo;
    let st_s2c = Arc::clone(&state);
    let tx_s2c = close_tx;
    let mut rx_s2c = close_rx;
    let cancel_s2c = assoc_cancel;
    let aid_s2c = assoc_id;
    let s2c_fut = async move {
        let mut buf = vec![0u8; DEFAULT_SOCKS5_UDP_MAX_DATAGRAM_SIZE];
        let mut buf_lo = if up_lo_s2c.is_some() {
            vec![0u8; DEFAULT_SOCKS5_UDP_MAX_DATAGRAM_SIZE]
        } else {
            Vec::new()
        };
        loop {
            if *rx_s2c.borrow() {
                return;
            }
            let (n, from, from_lo) = tokio::select! {
                _ = wait_stop(&mut rx_s2c) => return,
                r = up_s2c.recv_from(&mut buf) => match r {
                    Ok((n, from)) => (n, from, false),
                    Err(_) => return,
                },
                r = recv_from_opt(up_lo_s2c.as_deref(), &mut buf_lo) => match r {
                    Ok((n, from)) => (n, from, true),
                    Err(_) => return,
                },
            };
            let SocketAddr::V4(from_v4) = from else {
                continue;
            };
            let (orig_host, cli_addr) = {
                let g = st_s2c.lock().unwrap_or_else(|e| e.into_inner());
                let Some(h) = g.allowed_peers.get(&from_v4).cloned() else {
                    continue;
                };
                let Some(c) = g.client_udp_addr else {
                    continue;
                };
                (h, c)
            };
            let payload_copy = if from_lo {
                buf_lo[..n].to_vec()
            } else {
                buf[..n].to_vec()
            };
            let within_budget = {
                let mut g = st_s2c.lock().unwrap_or_else(|e| e.into_inner());
                g.consume_budget(
                    payload_copy.len(),
                    srv_s2c.cfg.udp_max_datagrams,
                    srv_s2c.cfg.udp_max_bytes,
                )
            };
            if !within_budget {
                trigger_close(&tx_s2c, &cancel_s2c);
                return;
            }
            let Ok(wrapped) = build_socks5_udp_packet(*from_v4.ip(), from_v4.port(), &payload_copy)
            else {
                continue;
            };
            let send_res = tokio::select! {
                biased;
                _ = wait_stop(&mut rx_s2c) => return,
                r = relay_s2c.send_to(&wrapped, SocketAddr::V4(cli_addr)) => r,
            };
            if send_res.is_err() {
                continue;
            }
            record_udp_capture(
                &srv_s2c,
                RawUdpCapture {
                    association_id: aid_s2c.clone(),
                    host: orig_host,
                    port: i32::from(from_v4.port()),
                    direction: "s2c".to_owned(),
                    timestamp: Some(SystemTime::now()),
                    payload: payload_copy,
                },
            );
        }
    };

    tokio::join!(ctrl_fut, idle_fut, c2s_fut, s2c_fut);
    // Drop all flow senders so spawned QUIC flow tasks break any Arc cycle and exit promptly.
    lock_flows(&quic_flows_cleanup).clear();
}

/// Selects the interface-bound upstream socket for external IPv4 targets and the unbound
/// loopback socket when `--tun` is active and `dst` does not route through the TUN interface.
fn pick_upstream<'a, T>(dst: SocketAddr, upstream: &'a T, upstream_lo: Option<&'a T>) -> &'a T {
    if let Some(lo) = upstream_lo
        && !crate::net_rules::binds_to_tun_if(dst)
    {
        lo
    } else {
        upstream
    }
}

async fn recv_from_opt(
    sock: Option<&UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

/// One client datagram on its way upstream.
struct C2sDatagram {
    srv: Arc<Socks5Server>,
    assoc_ctx: CancellationToken,
    state: Arc<Mutex<AssocState>>,
    upstream: Arc<UdpSocket>,
    upstream_lo: Option<Arc<UdpSocket>>,
    close_tx: watch::Sender<bool>,
    close_rx: watch::Receiver<bool>,
    assoc_id: String,
    host: String,
    port: i32,
    target_addr: String,
    payload: Vec<u8>,
}

/// Resolves and paces the destination, takes budget (closing the association when it runs
/// out), allows replies from it, sends and records the datagram.
async fn send_c2s_datagram(d: C2sDatagram) {
    let mut rx = d.close_rx;
    let dst_v4 = tokio::select! {
        biased;
        _ = wait_stop(&mut rx) => return,
        r = resolve_and_pace_udp4(&d.srv, &d.assoc_ctx, &d.target_addr) => match r {
            Some(v) => v,
            None => return,
        }
    };
    if *rx.borrow() {
        return;
    }
    let within_budget = {
        let mut g = d.state.lock().unwrap_or_else(|e| e.into_inner());
        let ok = g.consume_budget(
            d.payload.len(),
            d.srv.cfg.udp_max_datagrams,
            d.srv.cfg.udp_max_bytes,
        );
        if ok {
            g.allowed_peers.insert(dst_v4, d.host.clone());
        }
        ok
    };
    if !within_budget {
        let _ = d.close_tx.send(true);
        d.assoc_ctx.cancel();
        return;
    }
    let dst = SocketAddr::V4(dst_v4);
    let sock = pick_upstream(dst, &d.upstream, d.upstream_lo.as_ref());
    let send_res = tokio::select! {
        biased;
        _ = wait_stop(&mut rx) => return,
        r = sock.send_to(&d.payload, dst) => r,
    };
    if send_res.is_err() {
        return;
    }
    record_udp_capture(
        &d.srv,
        RawUdpCapture {
            association_id: d.assoc_id,
            host: d.host,
            port: d.port,
            direction: "c2s".to_owned(),
            timestamp: Some(SystemTime::now()),
            payload: d.payload,
        },
    );
}

struct QuicFlowEntry {
    id: u64,
    tx: mpsc::Sender<Bytes>,
}

/// Datagram channels of an association's QUIC flows, by `host:port` target.
type QuicFlows = Arc<Mutex<HashMap<String, QuicFlowEntry>>>;

fn lock_flows(f: &QuicFlows) -> std::sync::MutexGuard<'_, HashMap<String, QuicFlowEntry>> {
    f.lock().expect("QUIC flow table lock holders never panic")
}

struct QuicFlowGuard {
    flows: QuicFlows,
    target_addr: String,
    id: u64,
}

impl Drop for QuicFlowGuard {
    fn drop(&mut self) {
        let mut map = lock_flows(&self.flows);
        if map.get(&self.target_addr).is_some_and(|e| e.id == self.id) {
            map.remove(&self.target_addr);
        }
    }
}

/// A long-header datagram padded like a client Initial (RFC 9000 §14.1).
fn starts_quic_flow(payload: &[u8]) -> bool {
    payload.len() >= 1200 && payload.first().is_some_and(|b| b & 0x80 != 0)
}

struct QuicFlowCtx {
    srv: Arc<Socks5Server>,
    proxy: Arc<kage_engine::Proxy>,
    flows: QuicFlows,
    flow_id: u64,
    state: Arc<Mutex<AssocState>>,
    relay: Arc<UdpSocket>,
    upstream: Arc<UdpSocket>,
    upstream_lo: Option<Arc<UdpSocket>>,
    assoc_ctx: CancellationToken,
    assoc_id: String,
    host: String,
    port: i32,
    target_addr: String,
    connect_headers: Headers,
    rx: mpsc::Receiver<Bytes>,
}

/// Serves one QUIC flow of an association through the MITM proxy; relays it (and records its
/// datagrams) when the proxy hands it back.
async fn quic_flow(cx: QuicFlowCtx) {
    let QuicFlowCtx {
        srv,
        proxy,
        flows,
        flow_id,
        state,
        relay,
        upstream,
        upstream_lo,
        assoc_ctx,
        assoc_id,
        host,
        port,
        target_addr,
        connect_headers,
        rx,
    } = cx;
    let _guard = QuicFlowGuard {
        flows,
        target_addr: target_addr.clone(),
        id: flow_id,
    };
    let Some(dst_v4) = resolve_and_pace_udp4(&srv, &assoc_ctx, &target_addr).await else {
        return;
    };
    if assoc_ctx.is_cancelled() {
        return;
    }
    let Some(client_v4) = state
        .lock()
        .expect("UDP association lock holders never panic")
        .client_udp_addr
    else {
        return;
    };
    let reply_relay = Arc::clone(&relay);
    let reply_ctx = assoc_ctx.clone();
    let reply: Arc<dyn Fn(Bytes) + Send + Sync> = Arc::new(move |b| {
        if reply_ctx.is_cancelled() {
            return;
        }
        if let Ok(wrapped) = build_socks5_udp_packet(*dst_v4.ip(), dst_v4.port(), &b) {
            let _ = reply_relay.try_send_to(&wrapped, SocketAddr::V4(client_v4));
        }
    });
    let resolve: QuicResolveFn =
        Arc::new(move || Box::pin(async move { Ok(vec![SocketAddr::V4(dst_v4)]) }));
    let local = relay
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let outcome = tokio::select! {
        biased;
        () = assoc_ctx.cancelled() => return,
        o = proxy.serve_quic(
            SocketAddr::V4(client_v4),
            local,
            target_addr.clone(),
            connect_headers,
            resolve,
            QuicClientIo { rx, tx: reply },
        ) => o,
    };
    let QuicOutcome::Opaque { buffered, mut rx } = outcome else {
        return;
    };
    if assoc_ctx.is_cancelled() {
        return;
    }
    // Plain relay from here: the s2c task forwards replies once the peer is allowed.
    state
        .lock()
        .expect("UDP association lock holders never panic")
        .allowed_peers
        .insert(dst_v4, host.clone());
    let dst = SocketAddr::V4(dst_v4);
    let send_sock = Arc::clone(pick_upstream(dst, &upstream, upstream_lo.as_ref()));
    let send = |payload: Bytes| {
        let upstream = Arc::clone(&send_sock);
        let srv = Arc::clone(&srv);
        let (assoc_id, host) = (assoc_id.clone(), host.clone());
        async move {
            if upstream.send_to(&payload, dst).await.is_ok() {
                record_udp_capture(
                    &srv,
                    RawUdpCapture {
                        association_id: assoc_id,
                        host,
                        port,
                        direction: "c2s".to_owned(),
                        timestamp: Some(SystemTime::now()),
                        payload: payload.to_vec(),
                    },
                );
            }
        }
    };
    for d in buffered {
        if assoc_ctx.is_cancelled() {
            return;
        }
        send(d).await;
    }
    loop {
        let d = tokio::select! {
            biased;
            () = assoc_ctx.cancelled() => return,
            msg = tokio::time::timeout(QUIC_FLOW_IDLE, rx.recv()) => match msg {
                Ok(Some(d)) => d,
                _ => return,
            },
        };
        send(d).await;
    }
}

fn accept_client_udp_source(
    from: SocketAddr,
    expected_ip: Option<Ipv4Addr>,
    expected_port: u16,
    state: &Mutex<AssocState>,
) -> bool {
    let from_v4 = match from {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip4) => SocketAddrV4::new(ip4, v6.port()),
            None => return false,
        },
    };
    if let Some(exp_ip) = expected_ip
        && *from_v4.ip() != exp_ip
    {
        return false;
    }
    if expected_port > 0 && from_v4.port() != expected_port {
        return false;
    }
    let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
    match g.client_udp_addr {
        None => {
            g.client_udp_addr = Some(from_v4);
            true
        }
        Some(pinned) => pinned == from_v4,
    }
}

/// Resolves `target_addr` to a dialable IPv4 address and takes a pacer slot;
/// `None` drops the datagram.
async fn resolve_and_pace_udp4(
    srv: &Socks5Server,
    assoc_ctx: &CancellationToken,
    target_addr: &str,
) -> Option<SocketAddrV4> {
    let resolver = srv
        .cfg
        .resolve_udp4
        .clone()
        .unwrap_or_else(system_udp4_resolver);
    let dst_v4 = tokio::time::timeout(
        srv.cfg.dial_timeout,
        resolver(assoc_ctx.child_token(), target_addr.to_owned()),
    )
    .await
    .ok()?
    .ok()?;
    if dst_v4.port() == 0 {
        return None;
    }

    let pacer = srv.pacer.as_ref();
    if !pacer.is_off() {
        let pace_key = addr_host_key(pacer, "udp", target_addr);
        let _guard =
            tokio::time::timeout(srv.cfg.pace_timeout, pacer.acquire(assoc_ctx, &pace_key))
                .await
                .ok()?
                .ok()?;
    }
    Some(dst_v4)
}

/// Records a datagram off the async workers (the store write is blocking); not awaited.
fn record_udp_capture(srv: &Socks5Server, rec: RawUdpCapture) {
    if let Some(cb) = &srv.cfg.on_record_udp {
        cb(rec);
        return;
    }
    let Some(t) = srv.t.upgrade() else {
        return;
    };
    let preview = srv.cfg.udp_preview_bytes;
    tokio::task::spawn_blocking(move || {
        let (assoc, host, port) = (rec.association_id.clone(), rec.host.clone(), rec.port);
        if let Err(err) = t.record_raw_udp_datagram(rec, preview) {
            error!(
                assoc = %assoc,
                dst_host = %host,
                dst_port = port,
                err = %err,
                "[traffic/socks5-udp] failed to record UDP datagram"
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::pick_upstream;
    use std::net::SocketAddr;

    #[test]
    fn pick_upstream_routes_loopback_to_unbound_socket_when_tun_active() {
        let bound = "bound";
        let lo = "loopback";
        let dst_lo: SocketAddr = "127.0.0.1:5353".parse().expect("sa");
        let dst_lo2: SocketAddr = "127.0.0.2:8080".parse().expect("sa");
        let dst_ext: SocketAddr = "8.8.8.8:53".parse().expect("sa");

        assert_eq!(*pick_upstream(dst_lo, &bound, Some(&lo)), "loopback");
        assert_eq!(*pick_upstream(dst_lo2, &bound, Some(&lo)), "loopback");
        assert_eq!(*pick_upstream(dst_ext, &bound, Some(&lo)), "bound");
        assert_eq!(*pick_upstream(dst_lo, &bound, None), "bound");
    }
}

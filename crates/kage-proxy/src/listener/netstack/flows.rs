//! Per-flow handling of netstack traffic: TCP through the transparent MITM path, QUIC through
//! the HTTP/3 MITM path, other UDP relayed, DNS to the service address forwarded.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use futures_util::StreamExt;
use kage_engine::{Headers, QuicClientIo, QuicOutcome, RouteHint};
use netstack_smoltcp::TcpStream;
use netstack_smoltcp::udp::{ReadHalf, UdpMsg};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::error;

use super::{StackHost, onboard};
use crate::listener::dns::DnsClient;
use crate::listener::quic_reverse::{flow_resolver, flow_upstream, relay_opaque};
use crate::listener::raw_tcp::RawTcpCapture;
use crate::listener::socks5::{
    DEFAULT_SOCKS5_DIAL_TIMEOUT, DEFAULT_SOCKS5_IDLE_TIMEOUT, DEFAULT_SOCKS5_MAX_BYTES_PER_DIR,
    DEFAULT_SOCKS5_PACE_TIMEOUT, DEFAULT_SOCKS5_PREVIEW_BYTES, Relay, Tunnel, mitm_proxy,
    tunnel_or_relay, wait_stop,
};
use crate::listener::transparent::{dial_governed, hinted_dialer};
use crate::net::{BoxConn, ConnIo, direct_dialer};
use crate::rewrite::flow::proxy_tag;

const MAX_FLOWS: usize = 1024;
/// UDP flow slots only DNS to the service address may take, so relayed flows cannot starve
/// name resolution.
const DNS_RESERVE: usize = 64;
/// Most relayed UDP flows one device address may hold.
const MAX_FLOWS_PER_SRC: usize = 256;
const DNS_IDLE: Duration = Duration::from_secs(10);
const UDP_IDLE: Duration = Duration::from_secs(60);
const SWEEP_EVERY: Duration = Duration::from_secs(5);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The CONNECT header that tags a flow's exchanges: `tag` is `user:tag` Basic credentials.
fn tag_headers(tag: &str) -> Headers {
    let mut h = Headers::new();
    h.set(
        "Proxy-Authorization",
        format!("Basic {}", STANDARD.encode(tag)),
    );
    h
}

fn dns_client(host: &Arc<dyn StackHost>, src: SocketAddrV4) -> DnsClient {
    let host = Arc::clone(host);
    DnsClient {
        addr: SocketAddr::V4(src),
        tag: Arc::new(move || host.dns_tag(src)),
    }
}

/// A destination on the host kage runs on (or no host at all): never dialed for a device, so
/// a tunnel peer cannot reach kage's own loopback services. LAN addresses stay reachable.
pub(super) fn host_local_dst(dst: SocketAddrV4) -> bool {
    let ip = dst.ip();
    dst.port() == 0
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip.octets()[0] == 0
        || ip.is_broadcast()
        || ip.is_multicast()
}

/// Dials `authority` for a flow, by the route of its TLS name with a `hint`; `stop` (its
/// owner's) ends a pending dial.
async fn dial(
    host: &dyn StackHost,
    authority: &str,
    stop: watch::Receiver<bool>,
    hint: Option<RouteHint>,
) -> Option<BoxConn> {
    let mut dial_fn = host.dial_context().unwrap_or_else(direct_dialer);
    if let Some(hint) = hint {
        let hinted = host.dial_hinted();
        dial_fn = hinted_dialer(
            host.traffic(),
            host.own_routes(),
            hinted.as_ref(),
            dial_fn,
            hint,
        )?;
    }
    dial_governed(
        host.pacer().as_ref(),
        &dial_fn,
        DEFAULT_SOCKS5_PACE_TIMEOUT,
        DEFAULT_SOCKS5_DIAL_TIMEOUT,
        stop,
        authority,
    )
    .await
}

/// Ensures a dropped `handle_tcp` task cleans up its tracking entry and aborts the smoltcp
/// socket (via synthetic RST) if the peer never closed it cleanly.
struct TcpCleanup {
    table: super::TcpTable,
    rst_tx: mpsc::Sender<Vec<u8>>,
    src: SocketAddrV4,
    dst: SocketAddrV4,
    id: u64,
}

impl Drop for TcpCleanup {
    fn drop(&mut self) {
        super::finish_tcp_track(&self.table, &self.rst_tx, self.src, self.dst, self.id);
    }
}

/// A device's connection as the proxy gets it. A WebSocket keeps it after its tunnel is served:
/// `_open` tells [`handle_tcp`], whose end resets the connection, when nobody holds it any more.
struct ClientIo {
    stream: TcpStream,
    _open: oneshot::Sender<()>,
}

impl AsyncRead for ClientIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ClientIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// One TCP connection a device opened: the CA page on the service address, anything else
/// dialed and served like a transparent-proxy connection.
pub(super) async fn handle_tcp(
    host: Arc<dyn StackHost>,
    stream: TcpStream,
    src: SocketAddr,
    dst: SocketAddr,
    tcp_table: super::TcpTable,
    rst_tx: mpsc::Sender<Vec<u8>>,
) {
    let (SocketAddr::V4(src4), SocketAddr::V4(dst4)) = (src, dst) else {
        return;
    };
    // netstack-smoltcp hands the stream over at the SYN: nothing is dialed until the client
    // completes the handshake (a SYN flood holds only reservations, swept after
    // `HALF_OPEN_TIMEOUT`).
    let track = tcp_table
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&(src4, dst4))
        .filter(|t| t.closing.is_none())
        .map(|t| (t.id, t.established, Arc::clone(&t.ready)));
    let Some((track_id, established, ready)) = track else {
        return;
    };
    let _cleanup = TcpCleanup {
        table: Arc::clone(&tcp_table),
        rst_tx,
        src: src4,
        dst: dst4,
        id: track_id,
    };
    if !established
        && tokio::time::timeout(super::HALF_OPEN_TIMEOUT, ready.notified())
            .await
            .is_err()
    {
        return;
    }
    let reserved = tcp_table
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_mut(&(src4, dst4))
        .filter(|t| t.id == track_id && t.established && t.closing.is_none())
        .and_then(|t| t.permit.take());
    let Some(_permit) = reserved else {
        return;
    };
    let Some(mut owner) = host.owner(src4) else {
        return;
    };
    if host.service_addr() == Some(*dst4.ip()) {
        let Some(t) = host.traffic().upgrade() else {
            return;
        };
        match (dst4.port(), host.dns_upstream()) {
            (80, _) => {
                tokio::select! {
                    () = wait_stop(&mut owner.stop) => {}
                    () = onboard::serve(stream, t.ca_cert_path()) => {}
                }
            }
            (53, Some(up)) => {
                let from = dns_client(&host, src4);
                tokio::select! {
                    () = wait_stop(&mut owner.stop) => {}
                    () = crate::listener::dns::relay_tcp_dns(t, stream, from, up) => {}
                }
            }
            _ => {}
        }
        return;
    }
    if host_local_dst(dst4) {
        return;
    }

    let authority = dst4.to_string();
    // With per-host routes the MITM learns the TLS name first: the dial waits for it, so a
    // name routed through a proxy is never dialed directly by its IP.
    let lazy = host.mitm() && host.traffic().upgrade().is_some_and(|t| t.has_routes());
    let upstream: BoxConn = if lazy {
        let (h, target, stop) = (Arc::clone(&host), authority.clone(), owner.stop.clone());
        Box::new(crate::net::LazyConn::new(
            Box::pin(async move { dial(h.as_ref(), &target, stop, None).await }),
            crate::net::LAZY_DIAL_GRACE,
        ))
    } else {
        let Some(u) = dial(host.as_ref(), &authority, owner.stop.clone(), None).await else {
            return;
        };
        u
    };
    let started_at = SystemTime::now();
    let relay = Relay {
        max_bytes: DEFAULT_SOCKS5_MAX_BYTES_PER_DIR,
        idle: DEFAULT_SOCKS5_IDLE_TIMEOUT,
        stops: [owner.stop.clone(), owner.stop.clone()],
    };
    let proxy = mitm_proxy(host.traffic(), host.mitm());
    let redial: kage_engine::TunnelDialFn = {
        let host = Arc::clone(&host);
        let stop = owner.stop.clone();
        let authority = authority.clone();
        Arc::new(move |hint: Option<RouteHint>| {
            let host = Arc::clone(&host);
            let stop = stop.clone();
            let target = authority.clone();
            Box::pin(async move {
                dial(host.as_ref(), &target, stop, hint)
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
    let connect_headers = tag_headers(&owner.tag);
    let tag = proxy_tag(&connect_headers.get("Proxy-Authorization")).unwrap_or_default();
    let (open, dropped) = oneshot::channel();
    let tunnel = Tunnel {
        client: ClientIo {
            stream,
            _open: open,
        },
        remote: src,
        traffic: host.traffic().clone(),
        authority: authority.clone(),
        connect_headers,
        upstream,
        redial,
    };
    let Some((c2s_cap, s2c_cap)) = tunnel_or_relay(proxy, tunnel, relay).await else {
        tokio::select! {
            _ = dropped => {}
            () = wait_stop(&mut owner.stop) => {}
        }
        return;
    };
    let ended_at = SystemTime::now();

    let Some(t) = host.traffic().upgrade() else {
        return;
    };
    let cap = RawTcpCapture {
        tag,
        host: dst4.ip().to_string(),
        port: i32::from(dst4.port()),
        started_at: Some(started_at),
        ended_at: Some(ended_at),
        c2s_bytes: c2s_cap.total,
        s2c_bytes: s2c_cap.total,
        c2s_data: c2s_cap.buf,
        s2c_data: s2c_cap.buf,
        truncated: c2s_cap.truncated || s2c_cap.truncated,
        paced: false,
    };
    let recorded = tokio::task::spawn_blocking(move || {
        t.record_raw_tcp_stream(cap, DEFAULT_SOCKS5_PREVIEW_BYTES)
    })
    .await;
    if let Ok(Err(err)) = recorded {
        error!(target = %authority, err = %err, "[traffic/netstack] failed to record raw TCP stream");
    }
}

/// Maximum buffered inbound datagrams queued per UDP flow before dropping excess packets.
const FLOW_QUEUE_CAP: usize = 512;

struct Flow {
    /// Tells this flow from a later one under the same key.
    id: u64,
    tx: mpsc::Sender<Bytes>,
    last: Instant,
    idle: Duration,
}

type FlowKey = (SocketAddrV4, SocketAddrV4);
type Flows = Arc<Mutex<HashMap<FlowKey, Flow>>>;

/// Whether `map` can take another flow, after dropping ended ones when it is full.
fn has_room(map: &mut HashMap<FlowKey, Flow>, cap: usize) -> bool {
    if map.len() >= cap {
        map.retain(|_, f| !f.tx.is_closed());
    }
    map.len() < cap
}

/// Groups the devices' UDP datagrams into `(device, destination)` flows: DNS to the service
/// address goes to the upstream resolver, QUIC through the MITM proxy (with `mitm`), anything
/// else is relayed. Replies go to `reply_tx` as (payload, reply source, device address).
pub(super) async fn serve_udp(
    host: Arc<dyn StackHost>,
    mut read: ReadHalf,
    reply_tx: mpsc::Sender<UdpMsg>,
) {
    let flows: Flows = Arc::new(Mutex::new(HashMap::new()));
    let mut next_id: u64 = 0;
    let mut stop = host.stop();
    let mut sweep = tokio::time::interval(SWEEP_EVERY);
    loop {
        let (payload, src, dst) = tokio::select! {
            () = wait_stop(&mut stop) => return,
            _ = sweep.tick() => {
                lock(&flows).retain(|_, f| f.last.elapsed() < f.idle);
                continue;
            }
            m = read.next() => match m {
                Some(m) => m,
                None => return,
            },
        };
        let (SocketAddr::V4(src), SocketAddr::V4(dst)) = (src, dst) else {
            continue;
        };
        let key = (src, dst);
        let d = Bytes::from(payload);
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
        let dns = host.service_addr() == Some(*dst.ip());
        if (dns && dst.port() != 53) || (!dns && host_local_dst(dst)) {
            continue;
        }
        if !has_room(
            &mut map,
            if dns {
                MAX_FLOWS
            } else {
                MAX_FLOWS - DNS_RESERVE
            },
        ) || (!dns && map.keys().filter(|k| k.0.ip() == src.ip()).count() >= MAX_FLOWS_PER_SRC)
        {
            continue;
        }
        let Some(t) = host.traffic().upgrade() else {
            return;
        };
        let Some(owner) = host.owner(src) else {
            continue;
        };
        next_id += 1;
        let id = next_id;
        let idle = if dns { DNS_IDLE } else { UDP_IDLE };
        let quic = !dns && host.mitm() && d.len() >= 1200 && d[0] & 0x80 != 0;
        let (tx, rx) = mpsc::channel(FLOW_QUEUE_CAP);
        let _ = tx.try_send(d);
        map.insert(
            key,
            Flow {
                id,
                tx,
                last: Instant::now(),
                idle,
            },
        );
        drop(map);

        let reply: Arc<dyn Fn(Bytes) + Send + Sync> = {
            let reply_tx = reply_tx.clone();
            let flows_s2c = Arc::clone(&flows);
            Arc::new(move |b: Bytes| {
                if let Some(f) = lock(&flows_s2c).get_mut(&key)
                    && f.id == id
                {
                    f.last = Instant::now();
                }
                let _ = reply_tx.try_send((b.to_vec(), SocketAddr::V4(dst), SocketAddr::V4(src)));
            })
        };
        let flows = Arc::clone(&flows);
        let dns_upstream = host.dns_upstream();
        let resolve = flow_resolver(host.dial_context_udp().as_ref(), &t.proxy, dst);
        let proxy = quic.then(|| Arc::clone(&t.proxy));
        let tag = owner.tag;
        let mut peer_stop = owner.stop;
        let dns_from = dns_client(&host, src);
        let bind_host = Arc::clone(&host);
        let bind_arc: crate::listener::dns::BindUdpFn =
            Arc::new(move |s: &tokio::net::UdpSocket| bind_host.bind_udp(s));
        let flow = async move {
            if dns {
                if let Some(up) = dns_upstream {
                    crate::listener::dns::relay_udp_dns(t, rx, reply, dns_from, up, idle, bind_arc)
                        .await;
                }
            } else {
                let outcome = match proxy {
                    Some(proxy) => {
                        proxy
                            .serve_quic(
                                SocketAddr::V4(src),
                                SocketAddr::V4(dst),
                                dst.to_string(),
                                tag_headers(&tag),
                                Arc::clone(&resolve),
                                QuicClientIo {
                                    rx,
                                    tx: Arc::clone(&reply),
                                },
                            )
                            .await
                    }
                    None => QuicOutcome::Opaque {
                        buffered: Vec::new(),
                        rx,
                        sni: None,
                    },
                };
                if let QuicOutcome::Opaque { buffered, rx, sni } = outcome
                    && let Ok(addrs) = resolve().await
                {
                    let via = flow_upstream(&t, sni.as_deref(), &dst.to_string());
                    relay_opaque(
                        &addrs,
                        buffered,
                        rx,
                        reply,
                        idle,
                        bind_arc.as_ref(),
                        via.as_ref(),
                    )
                    .await;
                }
            }
        };
        let active = host.udp_active().map(|a| {
            a.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            UdpActive(Arc::clone(a))
        });
        tokio::spawn(async move {
            let _active = active;
            tokio::select! {
                () = flow => {}
                // A removed owner's flows end with it.
                () = wait_stop(&mut peer_stop) => {}
            }
            let mut map = lock(&flows);
            if map.get(&key).is_some_and(|f| f.id == id) {
                map.remove(&key);
            }
        });
    }
}

/// One running UDP flow in its host's count, until dropped.
struct UdpActive(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for UdpActive {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dead_udp_flows_are_pruned_at_cap() {
        let mut map = HashMap::new();
        let mut live = Vec::new();
        for i in 0..4u16 {
            let (tx, rx) = mpsc::channel(1);
            if i < 2 {
                live.push(rx);
            }
            let a: SocketAddrV4 = format!("10.0.0.1:{}", 1000 + i).parse().unwrap();
            map.insert(
                (a, a),
                Flow {
                    id: u64::from(i),
                    tx,
                    last: Instant::now(),
                    idle: UDP_IDLE,
                },
            );
        }
        assert!(has_room(&mut map, 4));
        assert_eq!(map.len(), 2);
        assert!(!has_room(&mut map, 2));
        drop(live);
    }

    #[test]
    fn host_local_destinations_are_refused_and_lan_is_not() {
        for (dst, local) in [
            ("127.0.0.1:8080", true),
            ("127.1.2.3:443", true),
            ("0.0.0.0:80", true),
            ("0.1.2.3:80", true),
            ("255.255.255.255:53", true),
            ("224.0.0.251:5353", true),
            ("93.184.215.14:0", true),
            ("192.168.1.5:8080", false),
            ("10.0.0.1:22", false),
            ("93.184.215.14:443", false),
        ] {
            assert_eq!(host_local_dst(dst.parse().unwrap()), local, "{dst}");
        }
    }
}

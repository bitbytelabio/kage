//! Per-flow handling of tunnel traffic: TCP through the transparent MITM path, QUIC through
//! the HTTP/3 MITM path, other UDP relayed, DNS to the tunnel address forwarded.

use std::collections::HashMap;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use futures_util::StreamExt;
use kage_engine::{Headers, QuicClientIo, QuicOutcome};
use netstack_smoltcp::TcpStream;
use netstack_smoltcp::udp::{ReadHalf, UdpMsg};
use tokio::sync::{mpsc, watch};
use tracing::error;

use super::tunnel::WireGuardServer;
use super::{WIREGUARD_TUNNEL_ADDR, lock, onboard};
use crate::listener::quic_reverse::{flow_resolver, relay_opaque};
use crate::listener::raw_tcp::RawTcpCapture;
use crate::listener::socks5::{
    DEFAULT_SOCKS5_DIAL_TIMEOUT, DEFAULT_SOCKS5_IDLE_TIMEOUT, DEFAULT_SOCKS5_MAX_BYTES_PER_DIR,
    DEFAULT_SOCKS5_PACE_TIMEOUT, DEFAULT_SOCKS5_PREVIEW_BYTES, Relay, Tunnel, mitm_proxy,
    tunnel_or_relay, wait_stop,
};
use crate::listener::transparent::dial_governed;
use crate::net::{BoxConn, ConnIo, direct_dialer};

const MAX_FLOWS: usize = 1024;
const DNS_IDLE: Duration = Duration::from_secs(10);
const UDP_IDLE: Duration = Duration::from_secs(60);
const SWEEP_EVERY: Duration = Duration::from_secs(5);

/// The CONNECT header that tags a peer's exchanges with its name.
fn tag_headers(name: &str) -> Headers {
    let mut h = Headers::new();
    h.set(
        "Proxy-Authorization",
        format!("Basic {}", STANDARD.encode(format!("wireguard:{name}"))),
    );
    h
}

/// A destination on the host kage runs on (or no host at all): never dialed for a device, so
/// a tunnel peer cannot reach kage's own loopback services. LAN addresses stay reachable.
fn host_local_dst(dst: SocketAddrV4) -> bool {
    let ip = dst.ip();
    dst.port() == 0
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip.octets()[0] == 0
        || ip.is_broadcast()
        || ip.is_multicast()
}

impl WireGuardServer {
    /// Dials `authority` for a peer; `stop` (the peer's, which a server close also sets) ends
    /// a pending dial.
    async fn dial(&self, authority: &str, stop: watch::Receiver<bool>) -> Option<BoxConn> {
        let dial_fn = self.cfg.dial_context.clone().unwrap_or_else(direct_dialer);
        dial_governed(
            self.pacer.as_ref(),
            &dial_fn,
            DEFAULT_SOCKS5_PACE_TIMEOUT,
            DEFAULT_SOCKS5_DIAL_TIMEOUT,
            stop,
            authority,
        )
        .await
    }
}

/// One TCP connection a device opened: the CA page on the tunnel address, anything else
/// dialed and served like a transparent-proxy connection.
pub(super) async fn handle_tcp(
    srv: Arc<WireGuardServer>,
    stream: TcpStream,
    src: SocketAddr,
    dst: SocketAddr,
) {
    let (SocketAddr::V4(src4), SocketAddr::V4(dst4)) = (src, dst) else {
        return;
    };
    let Some(peer) = srv.peers().by_ip.get(src4.ip()).cloned() else {
        return;
    };
    let Ok(_permit) = Arc::clone(&srv.sem).try_acquire_owned() else {
        return;
    };
    if *dst4.ip() == WIREGUARD_TUNNEL_ADDR {
        let ca_path = match srv.t.upgrade() {
            Some(t) if dst4.port() == 80 => t.ca_cert_path(),
            _ => return,
        };
        onboard::serve(stream, ca_path).await;
        return;
    }
    if host_local_dst(dst4) {
        return;
    }

    let authority = dst4.to_string();
    let Some(upstream) = srv.dial(&authority, peer.stop.subscribe()).await else {
        return;
    };
    let started_at = SystemTime::now();
    let relay = Relay {
        max_bytes: DEFAULT_SOCKS5_MAX_BYTES_PER_DIR,
        idle: DEFAULT_SOCKS5_IDLE_TIMEOUT,
        stops: [peer.stop.subscribe(), peer.stop.subscribe()],
    };
    let proxy = mitm_proxy(&srv.t, srv.cfg.mitm);
    let redial: kage_engine::TunnelDialFn = {
        let srv = Arc::clone(&srv);
        let peer = Arc::clone(&peer);
        let authority = authority.clone();
        Arc::new(move || {
            let srv = Arc::clone(&srv);
            let stop = peer.stop.subscribe();
            let target = authority.clone();
            Box::pin(async move {
                srv.dial(&target, stop)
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
        client: stream,
        remote: src,
        authority: authority.clone(),
        connect_headers: tag_headers(&peer.name),
        upstream,
        redial,
    };
    let Some((c2s_cap, s2c_cap)) = tunnel_or_relay(proxy, tunnel, relay).await else {
        return;
    };
    let ended_at = SystemTime::now();

    if let Some(t) = srv.t.upgrade()
        && let Err(err) = t.record_raw_tcp_stream(
            RawTcpCapture {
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
            },
            DEFAULT_SOCKS5_PREVIEW_BYTES,
        )
    {
        error!(target = %authority, err = %err, "[traffic/wireguard] failed to record raw TCP stream");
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

/// Groups the devices' UDP datagrams into `(device, destination)` flows: DNS to the tunnel
/// address goes to the upstream resolver, QUIC through the MITM proxy (with `mitm`), anything
/// else is relayed. Replies go to `reply_tx` as (payload, reply source, device address).
pub(super) async fn serve_udp(
    srv: Arc<WireGuardServer>,
    mut read: ReadHalf,
    reply_tx: mpsc::Sender<UdpMsg>,
) {
    let flows: Flows = Arc::new(Mutex::new(HashMap::new()));
    let mut next_id: u64 = 0;
    let mut stop = srv.stop_tx.subscribe();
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
        if map.len() >= MAX_FLOWS {
            continue;
        }
        let dns = *dst.ip() == WIREGUARD_TUNNEL_ADDR;
        if (dns && dst.port() != 53) || (!dns && host_local_dst(dst)) {
            continue;
        }
        let Some(t) = srv.t.upgrade() else { return };
        let Some(peer) = srv.peers().by_ip.get(src.ip()).cloned() else {
            continue;
        };
        next_id += 1;
        let id = next_id;
        let idle = if dns { DNS_IDLE } else { UDP_IDLE };
        let quic = !dns && srv.cfg.mitm && d.len() >= 1200 && d[0] & 0x80 != 0;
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
        let dns_upstream = srv.cfg.dns_upstream;
        let resolve = flow_resolver(srv.cfg.dial_context_udp.as_ref(), &t.proxy, dst);
        let proxy = quic.then(|| Arc::clone(&t.proxy));
        let mut peer_stop = peer.stop.subscribe();
        let flow = async move {
            if dns {
                if let Some(up) = dns_upstream {
                    relay_opaque(&[up], Vec::new(), rx, reply, idle).await;
                }
            } else {
                let outcome = match proxy {
                    Some(proxy) => {
                        proxy
                            .serve_quic(
                                SocketAddr::V4(src),
                                SocketAddr::V4(dst),
                                dst.to_string(),
                                tag_headers(&peer.name),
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
                    },
                };
                if let QuicOutcome::Opaque { buffered, rx } = outcome
                    && let Ok(addrs) = resolve().await
                {
                    relay_opaque(&addrs, buffered, rx, reply, idle).await;
                }
            }
        };
        tokio::spawn(async move {
            tokio::select! {
                () = flow => {}
                // A removed peer's flows end with it.
                () = wait_stop(&mut peer_stop) => {}
            }
            let mut map = lock(&flows);
            if map.get(&key).is_some_and(|f| f.id == id) {
                map.remove(&key);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::host_local_dst;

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

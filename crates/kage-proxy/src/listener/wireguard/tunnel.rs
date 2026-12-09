//! WireGuard crypto (boringtun) and packet routing between the UDP socket and the netstack.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, Weak};
use std::time::Duration;

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, UdpPacket};
use netstack_smoltcp::udp::UdpMsg;
use netstack_smoltcp::{StackBuilder, TcpListener};
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use super::keys::{StoredPeer, secret_from_b64};
use super::{PeerStats, PeerStatsMap, WIREGUARD_MTU, WireGuardConfig, flows, lock};
use crate::error::WireGuardError;
use crate::listener::socks5::{DEFAULT_SOCKS5_MAX_CONCURRENT, wait_stop};
use crate::pace::Pacer;
use crate::store::Traffic;

/// Room for a full datagram plus the WireGuard data header.
const BUF_LEN: usize = 65_535 + 32;
/// Decrypted packets waiting for the netstack; more are dropped.
const INGRESS_QUEUE: usize = 1024;
/// Handshake messages per second before the rate limiter demands cookies. Each handshake is
/// counted twice (the peer lookup, then boringtun's own check), so this allows ~100/s.
const HANDSHAKE_RATE_LIMIT: u64 = 200;
/// Netstack-bound UDP replies waiting; more are dropped.
const UDP_REPLY_QUEUE: usize = 1024;
/// boringtun's cookie reply: message type 3, 64 bytes.
const COOKIE_REPLY: (u8, usize) = (3, 64);
/// boringtun shifts a session index left by 8 bits.
const INDEX_MASK: u32 = 0x00ff_ffff;

/// One device: its WireGuard session and where it last sent from.
pub(super) struct PeerState {
    pub(super) name: String,
    pub(super) ip: Ipv4Addr,
    idx: u32,
    tunn: Mutex<Tunn>,
    endpoint: Mutex<Option<SocketAddr>>,
    /// Set when the peer is removed or the listener stops: its flows end, so a device that
    /// later gets this address never sees them.
    pub(super) stop: watch::Sender<bool>,
}

#[derive(Default)]
pub(super) struct PeerTable {
    by_key: HashMap<[u8; 32], Arc<PeerState>>,
    by_idx: HashMap<u32, Arc<PeerState>>,
    pub(super) by_ip: HashMap<Ipv4Addr, Arc<PeerState>>,
}

pub(crate) struct WireGuardServer {
    pub(super) t: Weak<Traffic>,
    pub(super) pacer: Arc<dyn Pacer>,
    pub(super) cfg: WireGuardConfig,
    pub(crate) bound_addr: SocketAddr,
    server_secret: StaticSecret,
    server_public: PublicKey,
    rate_limiter: Arc<RateLimiter>,
    peers: RwLock<PeerTable>,
    next_index: AtomicU32,
    pub(super) sem: Arc<Semaphore>,
    pub(super) stop_tx: watch::Sender<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl WireGuardServer {
    /// Builds the netstack and starts the socket, netstack, timer and flow tasks.
    pub(super) fn spawn(
        t: &Arc<Traffic>,
        cfg: WireGuardConfig,
        sock: UdpSocket,
        bound_addr: SocketAddr,
        server_secret: StaticSecret,
    ) -> Result<Arc<Self>, WireGuardError> {
        let (stack, runner, udp, tcp) = StackBuilder::default()
            .enable_tcp(true)
            .enable_udp(true)
            .enable_icmp(true)
            .mtu(WIREGUARD_MTU)
            .build()
            .map_err(WireGuardError::Netstack)?;
        let (Some(runner), Some(udp), Some(tcp)) = (runner, udp, tcp) else {
            return Err(WireGuardError::Netstack(io::Error::other(
                "netstack built without TCP or UDP",
            )));
        };
        let server_public = PublicKey::from(&server_secret);
        let (stop_tx, _) = watch::channel(false);
        let srv = Arc::new(Self {
            t: Arc::downgrade(t),
            pacer: Arc::clone(&t.pacer),
            cfg,
            bound_addr,
            rate_limiter: Arc::new(RateLimiter::new(&server_public, HANDSHAKE_RATE_LIMIT)),
            server_secret,
            server_public,
            peers: RwLock::new(PeerTable::default()),
            next_index: AtomicU32::new(1),
            sem: Arc::new(Semaphore::new(DEFAULT_SOCKS5_MAX_CONCURRENT)),
            stop_tx,
            tasks: Mutex::new(Vec::new()),
        });

        let sock = Arc::new(sock);
        let (stack_sink, stack_stream) = stack.split();
        let (ingress_tx, ingress_rx) = mpsc::channel(INGRESS_QUEUE);
        let (udp_read, udp_write) = udp.split();
        let (udp_tx, udp_rx) = mpsc::channel(UDP_REPLY_QUEUE);
        let tasks = vec![
            tokio::spawn(async move {
                if let Err(err) = runner.await {
                    tracing::debug!("[traffic/wireguard] netstack runner ended: {err}");
                }
            }),
            tokio::spawn(Arc::clone(&srv).net_in(Arc::clone(&sock), ingress_tx)),
            tokio::spawn(Arc::clone(&srv).stack_in(stack_sink, ingress_rx)),
            tokio::spawn(Arc::clone(&srv).net_out(Arc::clone(&sock), stack_stream)),
            tokio::spawn(Arc::clone(&srv).timers(sock)),
            tokio::spawn(Arc::clone(&srv).tcp_accept(tcp)),
            tokio::spawn(flows::serve_udp(Arc::clone(&srv), udp_read, udp_tx)),
            tokio::spawn(Arc::clone(&srv).udp_out(udp_write, udp_rx)),
        ];
        *lock(&srv.tasks) = tasks;
        Ok(srv)
    }

    /// Signals stop and aborts every task. The port is free once the returned handles finish:
    /// the tasks own the socket.
    pub(crate) fn close(&self) -> Vec<JoinHandle<()>> {
        let _ = self.stop_tx.send(true);
        for peer in self.peers().by_key.values() {
            let _ = peer.stop.send(true);
        }
        let tasks: Vec<JoinHandle<()>> = lock(&self.tasks).drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        tasks
    }

    pub(super) fn peers(&self) -> RwLockReadGuard<'_, PeerTable> {
        self.peers
            .read()
            .expect("WireGuard peer table writers never panic")
    }

    /// Replaces the peer table; peers whose key is unchanged keep their live session.
    pub(crate) fn set_peers(&self, peers: &[StoredPeer]) {
        let mut table = self
            .peers
            .write()
            .expect("WireGuard peer table writers never panic");
        let old = std::mem::take(&mut *table);
        for p in peers {
            let Some(secret) = secret_from_b64(&p.private_key) else {
                tracing::warn!(
                    "[traffic/wireguard] peer {:?} has an invalid private key; skipped",
                    p.name
                );
                continue;
            };
            let key = *PublicKey::from(&secret).as_bytes();
            let state = match old.by_key.get(&key) {
                Some(s) => Arc::clone(s),
                None => {
                    let idx = self.next_index.fetch_add(1, Ordering::Relaxed) & INDEX_MASK;
                    Arc::new(PeerState {
                        name: p.name.clone(),
                        ip: p.address,
                        idx,
                        tunn: Mutex::new(Tunn::new(
                            self.server_secret.clone(),
                            PublicKey::from(key),
                            None,
                            None,
                            idx,
                            Some(Arc::clone(&self.rate_limiter)),
                        )),
                        endpoint: Mutex::new(None),
                        stop: watch::channel(false).0,
                    })
                }
            };
            table.by_idx.insert(state.idx, Arc::clone(&state));
            table.by_ip.insert(state.ip, Arc::clone(&state));
            table.by_key.insert(key, state);
        }
        for (key, gone) in &old.by_key {
            if !table.by_key.contains_key(key) {
                let _ = gone.stop.send(true);
            }
        }
    }

    pub(crate) fn peer_stats(&self) -> PeerStatsMap {
        self.peers()
            .by_key
            .values()
            .map(|p| {
                let (since, tx, rx, _, _) = lock(&p.tunn).stats();
                let stats = PeerStats {
                    last_handshake_secs: since.map(|d| d.as_secs()),
                    endpoint: *lock(&p.endpoint),
                    rx_bytes: rx as u64,
                    tx_bytes: tx as u64,
                };
                (p.name.clone(), stats)
            })
            .collect()
    }

    /// The peer a datagram belongs to: by static key for a handshake initiation, else by the
    /// session index it names.
    fn find_peer(&self, packet: &Packet<'_>) -> Option<Arc<PeerState>> {
        let table = self.peers();
        match packet {
            Packet::HandshakeInit(h) => {
                let half =
                    parse_handshake_anon(&self.server_secret, &self.server_public, h).ok()?;
                table.by_key.get(&half.peer_static_public).cloned()
            }
            Packet::HandshakeResponse(p) => table.by_idx.get(&(p.receiver_idx >> 8)).cloned(),
            Packet::PacketCookieReply(p) => table.by_idx.get(&(p.receiver_idx >> 8)).cloned(),
            Packet::PacketData(p) => table.by_idx.get(&(p.receiver_idx >> 8)).cloned(),
        }
    }

    /// Datagrams from devices: handshakes are answered, decrypted packets go to the netstack.
    async fn net_in(self: Arc<Self>, sock: Arc<UdpSocket>, ingress: mpsc::Sender<Vec<u8>>) {
        let mut stop = self.stop_tx.subscribe();
        let mut rbuf = vec![0u8; 65_535];
        let mut wbuf = vec![0u8; BUF_LEN];
        let mut replies: Vec<Vec<u8>> = Vec::new();
        loop {
            let (n, from) = tokio::select! {
                () = wait_stop(&mut stop) => return,
                r = sock.recv_from(&mut rbuf) => match r {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::debug!("[traffic/wireguard] recv: {err}");
                        continue;
                    }
                },
            };
            let datagram = &rbuf[..n];
            // MACs and the handshake rate limit are checked before any key work.
            let peer = match self
                .rate_limiter
                .verify_packet(Some(from.ip()), datagram, &mut wbuf)
            {
                Ok(packet) => self.find_peer(&packet),
                Err(TunnResult::WriteToNetwork(cookie)) => {
                    let _ = sock.send_to(cookie, from).await;
                    continue;
                }
                Err(_) => continue,
            };
            let Some(peer) = peer else { continue };

            let mut to_stack = None;
            let accepted = {
                let mut tunn = lock(&peer.tunn);
                match tunn.decapsulate(Some(from.ip()), datagram, &mut wbuf) {
                    TunnResult::WriteToNetwork(b) => {
                        // A cookie reply answers a packet that only passed the MAC check: it
                        // must not move the peer's endpoint or drain queued encrypted packets
                        // to an unverified source address.
                        let cookie = b.len() == COOKIE_REPLY.1 && b[0] == COOKIE_REPLY.0;
                        replies.push(b.to_vec());
                        if !cookie {
                            while let TunnResult::WriteToNetwork(b) =
                                tunn.decapsulate(None, &[], &mut wbuf)
                            {
                                replies.push(b.to_vec());
                            }
                        }
                        !cookie
                    }
                    // A peer may only send from its own tunnel address.
                    TunnResult::WriteToTunnelV4(p, src) => {
                        if src == peer.ip && stack_accepts(p) {
                            to_stack = Some(p.to_vec());
                        }
                        true
                    }
                    TunnResult::Err(_) => false,
                    TunnResult::WriteToTunnelV6(..) | TunnResult::Done => true,
                }
            };
            if accepted {
                *lock(&peer.endpoint) = Some(from);
            }
            for reply in replies.drain(..) {
                let _ = sock.send_to(&reply, from).await;
            }
            if let Some(p) = to_stack {
                let _ = ingress.try_send(p);
            }
        }
    }

    /// Feeds decrypted packets into the netstack.
    async fn stack_in<S>(self: Arc<Self>, mut sink: S, mut ingress: mpsc::Receiver<Vec<u8>>)
    where
        S: futures_util::Sink<Vec<u8>, Error = io::Error> + Unpin,
    {
        let mut stop = self.stop_tx.subscribe();
        loop {
            let p = tokio::select! {
                () = wait_stop(&mut stop) => return,
                p = ingress.recv() => match p {
                    Some(p) => p,
                    None => return,
                },
            };
            if let Err(err) = sink.send(p).await {
                if err.kind() == io::ErrorKind::BrokenPipe {
                    return;
                }
                tracing::debug!("[traffic/wireguard] netstack rejected a packet: {err}");
            }
        }
    }

    /// Encrypts the netstack's packets to the device owning their destination address.
    async fn net_out<S>(self: Arc<Self>, sock: Arc<UdpSocket>, mut stream: S)
    where
        S: futures_util::Stream<Item = io::Result<Vec<u8>>> + Unpin,
    {
        let mut stop = self.stop_tx.subscribe();
        let mut obuf = vec![0u8; BUF_LEN];
        loop {
            let p = tokio::select! {
                () = wait_stop(&mut stop) => return,
                p = stream.next() => match p {
                    Some(Ok(p)) => p,
                    Some(Err(_)) => continue,
                    None => return,
                },
            };
            if p.len() < 20 || p[0] >> 4 != 4 {
                continue;
            }
            let Ok(dst) = <[u8; 4]>::try_from(&p[16..20]).map(Ipv4Addr::from) else {
                continue;
            };
            let Some(peer) = self.peers().by_ip.get(&dst).cloned() else {
                continue;
            };
            let Some(endpoint) = *lock(&peer.endpoint) else {
                continue;
            };
            let out = match lock(&peer.tunn).encapsulate(&p, &mut obuf) {
                TunnResult::WriteToNetwork(b) => b.to_vec(),
                _ => continue,
            };
            let _ = sock.send_to(&out, endpoint).await;
        }
    }

    /// Drives every session's timers (keepalives, rekeys, handshake retries) and resets the
    /// handshake rate limiter once a second.
    async fn timers(self: Arc<Self>, sock: Arc<UdpSocket>) {
        let mut stop = self.stop_tx.subscribe();
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        let mut buf = vec![0u8; BUF_LEN];
        loop {
            tokio::select! {
                () = wait_stop(&mut stop) => return,
                _ = tick.tick() => {}
            }
            // Resets at most once a second on its own.
            self.rate_limiter.reset_count();
            let peers: Vec<Arc<PeerState>> = self.peers().by_key.values().cloned().collect();
            for peer in peers {
                let out = match lock(&peer.tunn).update_timers(&mut buf) {
                    TunnResult::WriteToNetwork(b) => b.to_vec(),
                    _ => continue,
                };
                let endpoint = *lock(&peer.endpoint);
                if let Some(endpoint) = endpoint {
                    let _ = sock.send_to(&out, endpoint).await;
                }
            }
        }
    }

    async fn tcp_accept(self: Arc<Self>, mut listener: TcpListener) {
        let mut stop = self.stop_tx.subscribe();
        loop {
            let (stream, src, dst) = tokio::select! {
                () = wait_stop(&mut stop) => return,
                c = listener.next() => match c {
                    Some(c) => c,
                    None => return,
                },
            };
            tokio::spawn(flows::handle_tcp(Arc::clone(&self), stream, src, dst));
        }
    }

    /// Writes UDP replies (payload, reply source, device address) into the netstack.
    async fn udp_out<S>(self: Arc<Self>, mut sink: S, mut rx: mpsc::Receiver<UdpMsg>)
    where
        S: futures_util::Sink<UdpMsg, Error = io::Error> + Unpin,
    {
        let mut stop = self.stop_tx.subscribe();
        loop {
            let msg = tokio::select! {
                () = wait_stop(&mut stop) => return,
                m = rx.recv() => match m {
                    Some(m) => m,
                    None => return,
                },
            };
            if let Err(err) = sink.send(msg).await {
                tracing::debug!("[traffic/wireguard] UDP reply dropped: {err}");
            }
        }
    }
}

/// Whether the netstack can parse `p`: a well-formed IPv4 packet whose TCP or UDP header is
/// intact. The netstack's UDP stream ends at the first malformed datagram, so a device must not
/// be able to send one.
fn stack_accepts(p: &[u8]) -> bool {
    let Ok(ip) = Ipv4Packet::new_checked(p) else {
        return false;
    };
    match ip.next_header() {
        IpProtocol::Udp => UdpPacket::new_checked(ip.payload()).is_ok(),
        IpProtocol::Tcp => TcpPacket::new_checked(ip.payload()).is_ok(),
        IpProtocol::Icmp => true,
        _ => false,
    }
}

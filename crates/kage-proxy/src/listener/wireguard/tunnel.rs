//! WireGuard crypto (boringtun) and packet routing between the UDP socket and the netstack
//! ([`crate::listener::netstack`]).

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, Weak};
use std::time::Duration;

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use super::keys::{StoredPeer, secret_from_b64};
use super::{PeerStats, PeerStatsMap, WIREGUARD_MTU, WIREGUARD_TUNNEL_ADDR, WireGuardConfig, lock};
use crate::error::WireGuardError;
use crate::listener::dns::DNS_TAG;
use crate::listener::netstack::{self, FlowOwner, StackHost};
use crate::listener::socks5::{DEFAULT_SOCKS5_MAX_CONCURRENT, wait_stop};
use crate::net::{DialFn, HintDialFn, Udp4ResolverFn};
use crate::pace::Pacer;
use crate::store::Traffic;

/// Room for a full datagram plus the WireGuard data header.
const BUF_LEN: usize = 65_535 + 32;
/// Handshake messages per second before the rate limiter demands cookies. Each handshake is
/// counted twice (the peer lookup, then boringtun's own check), so this allows ~100/s.
const HANDSHAKE_RATE_LIMIT: u64 = 200;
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
    /// Exchange tag of flows that start from now on; the name unless overridden.
    tag: Mutex<String>,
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
    /// Dials go through kage's routes (no `dial_context` was given).
    own_routes: bool,
}

impl WireGuardServer {
    /// Builds the netstack and starts the socket, netstack, timer and flow tasks.
    pub(super) fn spawn(
        t: &Arc<Traffic>,
        cfg: WireGuardConfig,
        sock: UdpSocket,
        bound_addr: SocketAddr,
        server_secret: StaticSecret,
        own_routes: bool,
    ) -> Result<Arc<Self>, WireGuardError> {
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
            own_routes,
        });

        let stack = netstack::spawn(Arc::clone(&srv) as Arc<dyn StackHost>, WIREGUARD_MTU)
            .map_err(WireGuardError::Netstack)?;
        let sock = Arc::new(sock);
        let mut tasks = stack.tasks;
        tasks.extend([
            tokio::spawn(Arc::clone(&srv).net_in(Arc::clone(&sock), stack.ingress)),
            tokio::spawn(Arc::clone(&srv).net_out(Arc::clone(&sock), stack.egress)),
            tokio::spawn(Arc::clone(&srv).timers(sock)),
        ]);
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
                        tag: Mutex::new(p.name.clone()),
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

    /// Sets the exchange tag of the flows peer `name` starts from now on. False: no such peer.
    pub(super) fn set_peer_tag(&self, name: &str, tag: &str) -> bool {
        let table = self.peers();
        let peer = table.by_key.values().find(|p| p.name == name);
        if let Some(peer) = peer {
            *lock(&peer.tag) = tag.to_owned();
        }
        peer.is_some()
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
                        if src == peer.ip {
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

    /// Encrypts the netstack's packets to the device owning their destination address.
    async fn net_out(self: Arc<Self>, sock: Arc<UdpSocket>, mut egress: mpsc::Receiver<Vec<u8>>) {
        let mut stop = self.stop_tx.subscribe();
        let mut obuf = vec![0u8; BUF_LEN];
        loop {
            let p = tokio::select! {
                () = wait_stop(&mut stop) => return,
                p = egress.recv() => match p {
                    Some(p) => p,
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
}

impl StackHost for WireGuardServer {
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
        self.cfg.mitm
    }

    fn dial_context(&self) -> Option<DialFn> {
        self.cfg.dial_context.clone()
    }

    fn own_routes(&self) -> bool {
        self.own_routes
    }

    fn dial_hinted(&self) -> Option<HintDialFn> {
        self.cfg.dial_hinted.clone()
    }

    fn dial_context_udp(&self) -> Option<Udp4ResolverFn> {
        self.cfg.dial_context_udp.clone()
    }

    fn service_addr(&self) -> Option<Ipv4Addr> {
        Some(WIREGUARD_TUNNEL_ADDR)
    }

    fn dns_upstream(&self) -> Option<SocketAddr> {
        self.cfg.dns_upstream
    }

    fn dns_tag(&self, src: SocketAddrV4) -> String {
        let table = self.peers();
        let peer = table.by_ip.get(src.ip());
        peer.map_or_else(|| DNS_TAG.to_owned(), |p| lock(&p.tag).clone())
    }

    /// The peer owning the tunnel address; its flows end when it is removed.
    fn owner(&self, src: SocketAddrV4) -> Option<FlowOwner> {
        let peer = self.peers().by_ip.get(src.ip()).cloned()?;
        Some(FlowOwner {
            tag: format!("wireguard:{}", lock(&peer.tag)),
            stop: peer.stop.subscribe(),
        })
    }
}

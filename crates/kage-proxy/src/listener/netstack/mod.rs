//! A userspace TCP/IP stack (smoltcp) serving IP packets from a WireGuard tunnel, a TUN device
//! or a `kage run` namespace: TCP flows go through the transparent MITM path, QUIC through the
//! HTTP/3 MITM path, other UDP is relayed, DNS to the service address is forwarded.

pub(crate) mod flows;
mod onboard;

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, Weak};

use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, UdpPacket};
use netstack_smoltcp::udp::UdpMsg;
use netstack_smoltcp::{StackBuilder, TcpListener};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use crate::listener::socks5::wait_stop;
use crate::net::{DialFn, HintDialFn, Udp4ResolverFn};
use crate::pace::Pacer;
use crate::store::Traffic;

/// Packets queued into the stack before new ones are dropped.
const INGRESS_QUEUE: usize = 1024;
/// Packets queued out of the stack before new ones are dropped.
const EGRESS_QUEUE: usize = 1024;
/// UDP replies queued into the stack.
const UDP_REPLY_QUEUE: usize = 1024;
/// The stack's own packet and connection queues.
const STACK_QUEUE: usize = 1024;
/// Each TCP connection's receive and send windows (allocated per SYN).
const STACK_TCP_BUFFER: u32 = 64 * 1024;
/// Most live/closing smoltcp TCP sockets tracked at once (caps total buffer memory).
const MAX_ACTIVE_TCP_SOCKETS: usize = 128;
/// Channel carrying internal synthetic RST packets back into smoltcp so dropped flows
/// release their 256 KiB buffers immediately instead of lingering in `FinWait1`, `LastAck` or
/// `TimeWait`.
const RST_QUEUE: usize = 256;
/// How long a SYN's reservation waits for the client to complete the handshake before it is
/// reset and its permit freed (nothing is dialed before that).
pub(super) const HALF_OPEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
/// How often half-open and closing entries are swept.
const HALF_OPEN_SWEEP: std::time::Duration = std::time::Duration::from_secs(5);
/// How long an ended flow's socket may stay silent before its entry goes (each packet it
/// sends restarts the wait).
const CLOSING_LINGER: std::time::Duration = std::time::Duration::from_secs(5);
/// Most ended flows followed at once (the oldest goes first); not counted against
/// [`MAX_ACTIVE_TCP_SOCKETS`], so a burst of short connections never blocks new ones.
const MAX_CLOSING_TCP: usize = 512;
/// How soon a RST at an ACK already reset is sent again.
const CLOSING_RST_EVERY: std::time::Duration = std::time::Duration::from_millis(500);

/// Bookkeeping for one TCP 4-tuple inside smoltcp.
pub(super) struct TcpTrack {
    /// Monotonic flow generation ID so `handle_tcp` and `TcpCleanup` only operate on the
    /// exact connection instance they accepted (never a reused 4-tuple).
    pub(super) id: u64,
    /// Next sequence number smoltcp expects from the client: the SYN's, then only what
    /// smoltcp's own ACKs say (client packets cannot move it, so a synthetic RST lands in
    /// smoltcp's window unless a delayed ACK lags; see `closing`).
    pub(super) client_next_seq: u32,
    /// Permit reserved on SYN before smoltcp allocates the socket; taken by `handle_tcp`.
    pub(super) permit: Option<OwnedSemaphorePermit>,
    /// When the SYN was let in.
    pub(super) born: std::time::Instant,
    /// The client acknowledged the handshake.
    pub(super) established: bool,
    /// Wakes `handle_tcp`, which waits for the handshake before it takes the permit and dials.
    pub(super) ready: Arc<tokio::sync::Notify>,
    /// The flow ended and was reset: when the socket last sent, and the ACK and time of the
    /// last RST. A packet the socket still sends brings a RST at exactly its ACK (again after
    /// [`CLOSING_RST_EVERY`] for the same ACK: one queued behind data was out of window),
    /// until one lands and the socket goes quiet.
    pub(super) closing: Option<(std::time::Instant, u32, std::time::Instant)>,
}

pub(super) type TcpKey = (SocketAddrV4, SocketAddrV4);
pub(super) type TcpTable = Arc<Mutex<HashMap<TcpKey, TcpTrack>>>;

/// Aborts a dropped flow's smoltcp socket, freeing its buffers now. The RST goes whatever the
/// client sent: a client FIN or RST (spoofed, or never acknowledged) does not close the socket
/// by itself, and a socket already closed ignores it. The entry stays a while as `closing`
/// (still counted against [`MAX_ACTIVE_TCP_SOCKETS`]) so a RST that missed a lagging ACK is
/// sent again at the socket's next packet.
pub(super) fn finish_tcp_track(
    table: &TcpTable,
    rst_tx: &mpsc::Sender<Vec<u8>>,
    src: SocketAddrV4,
    dst: SocketAddrV4,
    id: u64,
) {
    let seq = {
        let mut table = table.lock().unwrap_or_else(|e| e.into_inner());
        let Some(t) = table.get_mut(&(src, dst)) else {
            return;
        };
        if t.id != id || t.closing.is_some() {
            return;
        }
        t.permit = None;
        let now = std::time::Instant::now();
        t.closing = Some((now, t.client_next_seq, now));
        let seq = t.client_next_seq;
        let closing: Vec<(TcpKey, std::time::Instant)> = table
            .iter()
            .filter_map(|(k, t)| t.closing.map(|(at, ..)| (*k, at)))
            .collect();
        if closing.len() > MAX_CLOSING_TCP
            && let Some((oldest, _)) = closing.iter().min_by_key(|(_, at)| *at)
        {
            table.remove(oldest);
        }
        seq
    };
    send_rst(rst_tx, build_ipv4_tcp_rst(src, dst, seq));
}

/// Queues a synthetic RST; a full queue waits on a task rather than dropping it (bounded by
/// the tracked sockets and their RST spacing).
fn send_rst(rst_tx: &mpsc::Sender<Vec<u8>>, rst: Vec<u8>) {
    if let Err(mpsc::error::TrySendError::Full(rst)) = rst_tx.try_send(rst)
        && let Ok(rt) = tokio::runtime::Handle::try_current()
    {
        let tx = rst_tx.clone();
        rt.spawn(async move {
            let _ = tx.send(rst).await;
        });
    }
}

/// Builds a valid 40-byte IPv4 + TCP RST packet from `src` to `dst` at sequence number `seq`.
fn build_ipv4_tcp_rst(src: SocketAddrV4, dst: SocketAddrV4, seq: u32) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    // IPv4 header (20 bytes)
    pkt[0] = 0x45; // version 4, IHL 5
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&src.ip().octets());
    pkt[16..20].copy_from_slice(&dst.ip().octets());
    let ip_sum = inet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    // TCP header (20 bytes)
    pkt[20..22].copy_from_slice(&src.port().to_be_bytes());
    pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[32] = 0x50; // data offset 5 (20 bytes)
    pkt[33] = 0x04; // RST
    let tcp_sum = tcp_checksum(src.ip().octets(), dst.ip().octets(), &pkt[20..40]);
    pkt[36..38].copy_from_slice(&tcp_sum.to_be_bytes());
    pkt
}

fn inet_checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in bytes.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum = sum.wrapping_add(u32::from(word));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_checksum(src: [u8; 4], dst: [u8; 4], tcp: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + tcp.len());
    pseudo.extend_from_slice(&src);
    pseudo.extend_from_slice(&dst);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(tcp);
    inet_checksum(&pseudo)
}

/// Who a flow belongs to: the `user:tag` credentials tagging its exchanges, and a stop signal
/// ending its flows (a removed WireGuard peer, a closed listener).
pub(crate) struct FlowOwner {
    pub(crate) tag: String,
    pub(crate) stop: watch::Receiver<bool>,
}

/// What the netstack needs from the listener that feeds it.
pub(crate) trait StackHost: Send + Sync + 'static {
    fn traffic(&self) -> &Weak<Traffic>;
    fn pacer(&self) -> &Arc<dyn Pacer>;
    /// Caps concurrent TCP flows.
    fn sem(&self) -> &Arc<Semaphore>;
    /// Ends every task and flow of the stack.
    fn stop(&self) -> watch::Receiver<bool>;
    /// Serve TCP and QUIC flows through the MITM proxy.
    fn mitm(&self) -> bool;
    fn dial_context(&self) -> Option<DialFn>;
    fn dial_context_udp(&self) -> Option<Udp4ResolverFn>;
    /// `dial_context` goes through kage's routes, so a tunnel's TLS name may pick another
    /// route (`RouteHint`); a caller's own dialer asks [`Self::dial_hinted`] (default: kage's).
    /// UDP follows a tunnel upstream either way.
    fn own_routes(&self) -> bool {
        true
    }
    fn dial_hinted(&self) -> Option<HintDialFn> {
        None
    }
    /// The host's own address in the network: UDP :53 to it goes to [`Self::dns_upstream`],
    /// TCP :80 serves the CA page.
    fn service_addr(&self) -> Option<Ipv4Addr>;
    fn dns_upstream(&self) -> Option<SocketAddr>;
    /// Exchange tag of a DNS query from `src` that starts now.
    fn dns_tag(&self, _src: SocketAddrV4) -> String {
        crate::listener::dns::DNS_TAG.to_owned()
    }
    /// Prepares a relay's upstream UDP socket (default: as every listener's, bound to a
    /// macOS `--tun` device's interface while one runs).
    fn bind_udp(&self, s: &tokio::net::UdpSocket) -> io::Result<()> {
        self.traffic()
            .upgrade()
            .map_or(Ok(()), |t| t.bind_upstream_udp(s))
    }
    /// The owner of flows from `src`; `None` drops them.
    fn owner(&self, src: SocketAddrV4) -> Option<FlowOwner>;
    /// Counts the UDP flows (DNS, QUIC, relays) running now, for a host that waits for them
    /// (default: not counted).
    fn udp_active(&self) -> Option<&Arc<std::sync::atomic::AtomicUsize>> {
        None
    }
}

/// A running stack: IP packets go in through `ingress` and come out of `egress`.
pub(crate) struct Netstack {
    pub(crate) ingress: mpsc::Sender<Vec<u8>>,
    pub(crate) egress: mpsc::Receiver<Vec<u8>>,
    pub(crate) tasks: Vec<JoinHandle<()>>,
}

/// Builds a stack for `host` and starts its tasks.
pub(crate) fn spawn(host: Arc<dyn StackHost>, mtu: usize) -> io::Result<Netstack> {
    let (stack, runner, udp, tcp) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(true)
        .stack_buffer_size(STACK_QUEUE)
        .udp_buffer_size(STACK_QUEUE)
        .tcp_buffer_size(STACK_QUEUE)
        .tcp_recv_buffer_size(STACK_TCP_BUFFER)
        .tcp_send_buffer_size(STACK_TCP_BUFFER)
        .mtu(mtu)
        .build()?;
    let (Some(runner), Some(udp), Some(tcp)) = (runner, udp, tcp) else {
        return Err(io::Error::other("netstack built without TCP or UDP"));
    };
    let (stack_sink, stack_stream) = stack.split();
    let (ingress_tx, ingress_rx) = mpsc::channel(INGRESS_QUEUE);
    let (egress_tx, egress_rx) = mpsc::channel(EGRESS_QUEUE);
    let (rst_tx, rst_rx) = mpsc::channel(RST_QUEUE);
    let (udp_read, udp_write) = udp.split();
    let (udp_tx, udp_rx) = mpsc::channel(UDP_REPLY_QUEUE);
    let tcp_table: TcpTable = Arc::new(Mutex::new(HashMap::new()));
    let tasks = vec![
        tokio::spawn(async move {
            if let Err(err) = runner.await {
                tracing::debug!("[traffic/netstack] runner ended: {err}");
            }
        }),
        tokio::spawn(stack_in(
            Arc::clone(&host),
            stack_sink,
            ingress_rx,
            rst_rx,
            Arc::clone(&tcp_table),
        )),
        tokio::spawn(stack_out(
            host.stop(),
            stack_stream,
            egress_tx,
            Arc::clone(&tcp_table),
            rst_tx.clone(),
        )),
        tokio::spawn(tcp_accept(
            Arc::clone(&host),
            tcp,
            Arc::clone(&tcp_table),
            rst_tx,
        )),
        tokio::spawn(flows::serve_udp(Arc::clone(&host), udp_read, udp_tx)),
        tokio::spawn(udp_out(host.stop(), udp_write, udp_rx)),
    ];
    Ok(Netstack {
        ingress: ingress_tx,
        egress: egress_rx,
        tasks,
    })
}

/// Parses an IPv4 TCP packet's `(src, dst, tcp_flags, seq, ack, payload_len)`.
fn parse_ipv4_tcp(p: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, u8, u32, u32, u32)> {
    let ip = Ipv4Packet::new_checked(p).ok()?;
    if ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    let src_ip = Ipv4Addr::from(ip.src_addr().octets());
    let dst_ip = Ipv4Addr::from(ip.dst_addr().octets());
    let src = SocketAddrV4::new(src_ip, tcp.src_port());
    let dst = SocketAddrV4::new(dst_ip, tcp.dst_port());
    let flags = ip.payload().get(13).copied().unwrap_or(0);
    let seq = tcp.seq_number().0 as u32;
    let ack = tcp.ack_number().0 as u32;
    let payload_len = u32::try_from(tcp.payload().len()).unwrap_or(0);
    Some((src, dst, flags, seq, ack, payload_len))
}

/// Whether `host` will serve a TCP SYN from `src` to `dst` (drops rejected targets before
/// netstack-smoltcp allocates 256 KiB of socket buffers for them).
fn syn_allowed(host: &dyn StackHost, src: SocketAddrV4, dst: SocketAddrV4) -> bool {
    // A source the stack's IP filter drops (unspecified, broadcast, multicast) would never get
    // a socket, so its reservation would never be released.
    let ip = src.ip();
    if src.port() == 0
        || ip.is_unspecified()
        || ip.octets()[0] == 0
        || ip.is_broadcast()
        || ip.is_multicast()
    {
        return false;
    }
    if host.owner(src).is_none() {
        return false;
    }
    if host.service_addr() == Some(*dst.ip()) {
        return matches!((dst.port(), host.dns_upstream()), (80, _) | (53, Some(_)));
    }
    !flows::host_local_dst(dst)
}

/// Feeds packets the stack can parse into it; rejects SYNs for unserved/local targets,
/// deduplicates live 4-tuples, and reserves a flow permit before smoltcp allocates buffers.
async fn stack_in<S>(
    host: Arc<dyn StackHost>,
    mut sink: S,
    mut ingress: mpsc::Receiver<Vec<u8>>,
    mut rst_rx: mpsc::Receiver<Vec<u8>>,
    tcp_table: TcpTable,
) where
    S: futures_util::Sink<Vec<u8>, Error = io::Error> + Unpin,
{
    let mut stop = host.stop();
    let mut sweep = tokio::time::interval(HALF_OPEN_SWEEP);
    let mut next_tcp_id: u64 = 0;
    loop {
        // Prioritize synthetic RSTs so aborted sockets free their buffers immediately.
        let p = tokio::select! {
            biased;
            () = wait_stop(&mut stop) => return,
            Some(rst) = rst_rx.recv() => {
                if let Err(err) = sink.send(rst).await
                    && err.kind() == io::ErrorKind::BrokenPipe
                {
                    return;
                }
                continue;
            }
            _ = sweep.tick() => {
                // Handshakes never completed: reset and released. Ended flows past their
                // linger: forgotten.
                let stale: Vec<Vec<u8>> = {
                    let mut table = tcp_table.lock().unwrap_or_else(|e| e.into_inner());
                    let mut out = Vec::new();
                    table.retain(|(src, dst), t| match t.closing {
                        Some((seen, ..)) => seen.elapsed() < CLOSING_LINGER,
                        None if !t.established && t.born.elapsed() >= HALF_OPEN_TIMEOUT => {
                            out.push(build_ipv4_tcp_rst(*src, *dst, t.client_next_seq));
                            t.ready.notify_one();
                            false
                        }
                        None => true,
                    });
                    out
                };
                for rst in stale {
                    if let Err(err) = sink.send(rst).await
                        && err.kind() == io::ErrorKind::BrokenPipe
                    {
                        return;
                    }
                }
                continue;
            }
            p = ingress.recv() => match p {
                Some(p) => p,
                None => return,
            },
        };
        if !stack_accepts(&p) {
            continue;
        }
        let mut reserved = None;
        let tcp = parse_ipv4_tcp(&p);
        if let Some((src, dst, flags, seq, _ack, _len)) = tcp {
            if flags & 0x04 != 0 {
                // RST (or RST+ACK) aborts a half-open connection immediately instead of
                // triggering a spurious dial or pinning the slot until HALF_OPEN_TIMEOUT.
                let mut table = tcp_table.lock().unwrap_or_else(|e| e.into_inner());
                if table
                    .get(&(src, dst))
                    .is_some_and(|t| !t.established && t.closing.is_none())
                    && let Some(t) = table.remove(&(src, dst))
                {
                    t.ready.notify_one();
                }
            } else if flags & 0x16 == 0x10 {
                // The client's first pure ACK (SYN and RST clear) completes the handshake:
                // `handle_tcp` may now dial.
                let mut table = tcp_table.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(t) = table.get_mut(&(src, dst))
                    && !t.established
                    && t.closing.is_none()
                {
                    t.established = true;
                    t.ready.notify_one();
                }
            } else if flags & 0x16 == 0x02 {
                if !syn_allowed(host.as_ref(), src, dst) {
                    continue;
                }
                let mut old_seq = None;
                let inserted = {
                    let mut table = tcp_table.lock().unwrap_or_else(|e| e.into_inner());
                    let live = table.values().filter(|t| t.closing.is_none()).count();
                    let blocked = match table.get(&(src, dst)) {
                        Some(t) if t.closing.is_some() => {
                            old_seq = Some(t.client_next_seq);
                            false
                        }
                        Some(_) => true,
                        None => false,
                    };
                    if blocked || live >= MAX_ACTIVE_TCP_SOCKETS {
                        None
                    } else if let Ok(permit) = Arc::clone(host.sem()).try_acquire_owned() {
                        next_tcp_id += 1;
                        let id = next_tcp_id;
                        table.insert(
                            (src, dst),
                            TcpTrack {
                                id,
                                client_next_seq: seq.wrapping_add(1),
                                permit: Some(permit),
                                born: std::time::Instant::now(),
                                established: false,
                                ready: Arc::default(),
                                closing: None,
                            },
                        );
                        Some((src, dst, id))
                    } else {
                        None
                    }
                };
                let Some(res) = inserted else {
                    continue;
                };
                reserved = Some(res);
                if let Some(old_seq) = old_seq
                    && let Err(err) = sink.send(build_ipv4_tcp_rst(src, dst, old_seq)).await
                {
                    let mut table = tcp_table.lock().unwrap_or_else(|e| e.into_inner());
                    if table.get(&(src, dst)).is_some_and(|t| t.id == res.2) {
                        table.remove(&(src, dst));
                    }
                    if err.kind() == io::ErrorKind::BrokenPipe {
                        return;
                    }
                    tracing::debug!("[traffic/netstack] the stack rejected a reuse RST: {err}");
                    continue;
                }
            }
        }
        if let Err(err) = sink.send(p).await {
            // A SYN the stack refused gets no socket: its reservation goes now.
            if let Some((src, dst, id)) = reserved {
                let mut table = tcp_table.lock().unwrap_or_else(|e| e.into_inner());
                if table.get(&(src, dst)).is_some_and(|t| t.id == id) {
                    table.remove(&(src, dst));
                }
            }
            if err.kind() == io::ErrorKind::BrokenPipe {
                return;
            }
            tracing::debug!("[traffic/netstack] the stack rejected a packet: {err}");
        }
    }
}

/// Hands the stack's IPv4 packets to the listener and tracks smoltcp's exact `recv_next` ACK;
/// a packet from an ended flow's socket brings a RST at that ACK.
async fn stack_out<S>(
    mut stop: watch::Receiver<bool>,
    mut stream: S,
    egress: mpsc::Sender<Vec<u8>>,
    tcp_table: TcpTable,
    rst_tx: mpsc::Sender<Vec<u8>>,
) where
    S: futures_util::Stream<Item = io::Result<Vec<u8>>> + Unpin,
{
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
        if let Some((server, client, flags, _seq, ack, _len)) = parse_ipv4_tcp(&p) {
            let mut table = tcp_table.lock().unwrap_or_else(|e| e.into_inner());
            if flags & 0x04 != 0 {
                // The socket reset itself: nothing is left to abort.
                if table
                    .get(&(client, server))
                    .is_some_and(|t| t.closing.is_some())
                {
                    table.remove(&(client, server));
                }
            } else if let Some(t) = table.get_mut(&(client, server))
                && flags & 0x10 != 0
            {
                t.client_next_seq = ack;
                if let Some((seen, reset, reset_at)) = &mut t.closing {
                    let now = std::time::Instant::now();
                    *seen = now;
                    if *reset != ack || now.duration_since(*reset_at) >= CLOSING_RST_EVERY {
                        *reset = ack;
                        *reset_at = now;
                        send_rst(&rst_tx, build_ipv4_tcp_rst(client, server, ack));
                    }
                }
            }
        }
        if egress.send(p).await.is_err() {
            return;
        }
    }
}

async fn tcp_accept(
    host: Arc<dyn StackHost>,
    mut listener: TcpListener,
    tcp_table: TcpTable,
    rst_tx: mpsc::Sender<Vec<u8>>,
) {
    let mut stop = host.stop();
    loop {
        let (stream, src, dst) = tokio::select! {
            () = wait_stop(&mut stop) => return,
            c = listener.next() => match c {
                Some(c) => c,
                None => return,
            },
        };
        tokio::spawn(flows::handle_tcp(
            Arc::clone(&host),
            stream,
            src,
            dst,
            Arc::clone(&tcp_table),
            rst_tx.clone(),
        ));
    }
}

/// Writes UDP replies (payload, reply source, device address) into the stack.
async fn udp_out<S>(mut stop: watch::Receiver<bool>, mut sink: S, mut rx: mpsc::Receiver<UdpMsg>)
where
    S: futures_util::Sink<UdpMsg, Error = io::Error> + Unpin,
{
    loop {
        let msg = tokio::select! {
            () = wait_stop(&mut stop) => return,
            m = rx.recv() => match m {
                Some(m) => m,
                None => return,
            },
        };
        if let Err(err) = sink.send(msg).await {
            tracing::debug!("[traffic/netstack] UDP reply dropped: {err}");
        }
    }
}

/// Whether `p` (an IPv4 packet [`stack_accepts`]) opens a TCP connection: SYN without ACK/RST.
#[cfg(test)]
fn is_tcp_syn(p: &[u8]) -> bool {
    let ihl = usize::from(p[0] & 0x0f) * 4;
    p.len() > ihl + 13 && p[9] == 6 && p[ihl + 13] & 0x16 == 0x02
}

/// Whether the stack can parse `p`: a well-formed IPv4 packet whose TCP or UDP header is
/// intact. The stack's UDP stream ends at the first malformed datagram, so a device must not
/// be able to send one.
pub(crate) fn stack_accepts(p: &[u8]) -> bool {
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

#[cfg(test)]
mod tests {
    use super::{FlowOwner, StackHost, build_ipv4_tcp_rst, is_tcp_syn, syn_allowed};
    use std::sync::{Arc, Weak};
    use tokio::sync::{Semaphore, watch};

    struct Host {
        traffic: Weak<crate::store::Traffic>,
        pacer: Arc<dyn crate::pace::Pacer>,
        sem: Arc<Semaphore>,
        stop: watch::Receiver<bool>,
    }

    impl StackHost for Host {
        fn traffic(&self) -> &Weak<crate::store::Traffic> {
            &self.traffic
        }
        fn pacer(&self) -> &Arc<dyn crate::pace::Pacer> {
            &self.pacer
        }
        fn sem(&self) -> &Arc<Semaphore> {
            &self.sem
        }
        fn stop(&self) -> watch::Receiver<bool> {
            self.stop.clone()
        }
        fn mitm(&self) -> bool {
            false
        }
        fn dial_context(&self) -> Option<crate::net::DialFn> {
            None
        }
        fn dial_context_udp(&self) -> Option<crate::net::Udp4ResolverFn> {
            None
        }
        fn service_addr(&self) -> Option<std::net::Ipv4Addr> {
            None
        }
        fn dns_upstream(&self) -> Option<std::net::SocketAddr> {
            None
        }
        fn owner(&self, _src: SocketAddrV4) -> Option<FlowOwner> {
            Some(FlowOwner {
                tag: String::new(),
                stop: self.stop.clone(),
            })
        }
    }

    #[test]
    fn syns_the_stack_would_filter_reserve_nothing() {
        let (_tx, stop) = watch::channel(false);
        let host = Host {
            traffic: Weak::new(),
            pacer: Arc::new(crate::pace::NoopPacer),
            sem: Arc::new(Semaphore::new(64)),
            stop,
        };
        let dst = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443);
        for src in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            assert!(
                !syn_allowed(&host, SocketAddrV4::new(src, 4000), dst),
                "{src}"
            );
        }
        assert!(!syn_allowed(
            &host,
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 0),
            dst
        ));
        assert!(syn_allowed(
            &host,
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 4000),
            dst
        ));
    }
    use netstack_smoltcp::smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, TcpPacket};
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn is_tcp_syn_flags() {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[9] = 6;
        p[33] = 0x02;
        assert!(is_tcp_syn(&p));
        p[33] = 0x12;
        assert!(!is_tcp_syn(&p));
        p[33] = 0x02;
        p[9] = 17;
        assert!(!is_tcp_syn(&p));
    }

    #[test]
    fn synthetic_rst_has_valid_ipv4_and_tcp_checksums() {
        let src = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 54321);
        let dst = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443);
        let pkt = build_ipv4_tcp_rst(src, dst, 0x1234_5678);
        assert_eq!(pkt.len(), 40);
        let ip = Ipv4Packet::new_checked(&pkt).expect("valid ipv4");
        assert!(ip.verify_checksum());
        assert_eq!(ip.next_header(), IpProtocol::Tcp);
        let tcp = TcpPacket::new_checked(ip.payload()).expect("valid tcp");
        assert!(tcp.rst());
        assert_eq!(tcp.seq_number().0, 0x1234_5678);
        assert!(tcp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr()),
        ));
    }

    fn build_ipv4_tcp(src: SocketAddrV4, dst: SocketAddrV4, flags: u8, seq: u32) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.ip().octets());
        pkt[16..20].copy_from_slice(&dst.ip().octets());
        let ip_sum = super::inet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        pkt[20..22].copy_from_slice(&src.port().to_be_bytes());
        pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        let tcp_sum = super::tcp_checksum(src.ip().octets(), dst.ip().octets(), &pkt[20..40]);
        pkt[36..38].copy_from_slice(&tcp_sum.to_be_bytes());
        pkt
    }

    #[tokio::test]
    async fn stack_in_aborts_half_open_on_rst_and_reuses_closing_four_tuple() {
        let (stop_tx, stop) = watch::channel(false);
        let sem = Arc::new(Semaphore::new(64));
        let host: Arc<dyn StackHost> = Arc::new(Host {
            traffic: Weak::new(),
            pacer: Arc::new(crate::pace::NoopPacer),
            sem: Arc::clone(&sem),
            stop,
        });
        let (in_tx, in_rx) = tokio::sync::mpsc::channel(16);
        let (rst_tx, rst_rx) = tokio::sync::mpsc::channel(16);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        let sink = futures_util::sink::unfold(out_tx, |tx, pkt: Vec<u8>| async move {
            let _ = tx.send(pkt).await;
            Ok::<_, std::io::Error>(tx)
        });
        let table: super::TcpTable =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let task = tokio::spawn(super::stack_in(
            Arc::clone(&host),
            Box::pin(sink),
            in_rx,
            rst_rx,
            Arc::clone(&table),
        ));

        let src = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 40000);
        let dst = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443);

        // 1. Half-open SYN followed by RST+ACK (0x14): must abort, NOT establish, and wake ready.
        in_tx
            .send(build_ipv4_tcp(src, dst, 0x02, 10))
            .await
            .unwrap();
        let _ = out_rx.recv().await.unwrap();
        let (id1, ready1) = {
            let t = table.lock().unwrap();
            let tr = t.get(&(src, dst)).expect("tracked");
            assert!(!tr.established);
            (tr.id, Arc::clone(&tr.ready))
        };
        assert_eq!(sem.available_permits(), 63);
        in_tx
            .send(build_ipv4_tcp(src, dst, 0x14, 11))
            .await
            .unwrap();
        let _ = out_rx.recv().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), ready1.notified())
            .await
            .expect("RST+ACK wakes ready immediately");
        assert!(table.lock().unwrap().get(&(src, dst)).is_none());
        assert_eq!(sem.available_permits(), 64);

        // 2. Half-open SYN followed by pure RST (0x04): also aborts and wakes immediately.
        in_tx
            .send(build_ipv4_tcp(src, dst, 0x02, 20))
            .await
            .unwrap();
        let _ = out_rx.recv().await.unwrap();
        let (id2, ready2) = {
            let t = table.lock().unwrap();
            let tr = t.get(&(src, dst)).expect("tracked");
            assert!(tr.id > id1);
            (tr.id, Arc::clone(&tr.ready))
        };
        in_tx
            .send(build_ipv4_tcp(src, dst, 0x04, 21))
            .await
            .unwrap();
        let _ = out_rx.recv().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), ready2.notified())
            .await
            .expect("pure RST wakes ready immediately");
        assert!(table.lock().unwrap().get(&(src, dst)).is_none());
        assert_eq!(sem.available_permits(), 64);

        // 3. SYN -> ACK -> finish_tcp_track (closing) -> immediate SYN reuse on same 4-tuple.
        in_tx
            .send(build_ipv4_tcp(src, dst, 0x02, 100))
            .await
            .unwrap();
        let _ = out_rx.recv().await.unwrap();
        let id3 = table.lock().unwrap().get(&(src, dst)).expect("tracked").id;
        assert!(id3 > id2);
        in_tx
            .send(build_ipv4_tcp(src, dst, 0x10, 101))
            .await
            .unwrap();
        let _ = out_rx.recv().await.unwrap();
        assert!(table.lock().unwrap().get(&(src, dst)).unwrap().established);

        super::finish_tcp_track(&table, &rst_tx, src, dst, id3);
        let _ = out_rx.recv().await.unwrap(); // synthetic RST from finish_tcp_track
        assert!(
            table
                .lock()
                .unwrap()
                .get(&(src, dst))
                .unwrap()
                .closing
                .is_some()
        );

        // New SYN during CLOSING_LINGER must flush old socket with RST(old_seq=101) before SYN.
        in_tx
            .send(build_ipv4_tcp(src, dst, 0x02, 500))
            .await
            .unwrap();
        let first = out_rx.recv().await.unwrap();
        let second = out_rx.recv().await.unwrap();
        let (_, _, f1, seq1, _, _) = super::parse_ipv4_tcp(&first).expect("rst");
        let (_, _, f2, seq2, _, _) = super::parse_ipv4_tcp(&second).expect("syn");
        assert_eq!(f1 & 0x04, 0x04, "synthetic RST precedes new SYN");
        assert_eq!(seq1, 101, "RST carries old client_next_seq");
        assert_eq!(f2 & 0x16, 0x02, "new SYN follows RST");
        assert_eq!(seq2, 500);

        let id4 = {
            let t = table.lock().unwrap();
            let tr = t.get(&(src, dst)).expect("reused");
            assert!(tr.id > id3);
            assert!(tr.closing.is_none());
            assert_eq!(tr.client_next_seq, 501);
            tr.id
        };

        // 4. Stale generation cleanup (id3) must not close or reset the reused flow (id4).
        super::finish_tcp_track(&table, &rst_tx, src, dst, id3);
        {
            let t = table.lock().unwrap();
            let tr = t.get(&(src, dst)).expect("still present");
            assert_eq!(tr.id, id4);
            assert!(
                tr.closing.is_none(),
                "stale id must not mark new flow closing"
            );
        }

        let _ = stop_tx.send(true);
        let _ = task.await;
    }
}

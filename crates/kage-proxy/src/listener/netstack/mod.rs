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
use crate::net::{DialFn, Udp4ResolverFn};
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
/// release their 256 KiB buffers immediately instead of lingering in `FinWait1` for 2 h.
const RST_QUEUE: usize = 256;

/// Bookkeeping for one TCP 4-tuple inside smoltcp.
pub(super) struct TcpTrack {
    /// Next sequence number smoltcp expects from the client (updated from smoltcp's ACK).
    pub(super) client_next_seq: u32,
    /// True once the client sent FIN or RST (smoltcp will close cleanly on its own).
    pub(super) peer_closed: bool,
    /// Permit reserved on SYN before smoltcp allocates the socket; taken by `handle_tcp`.
    pub(super) permit: Option<OwnedSemaphorePermit>,
}

pub(super) type TcpKey = (SocketAddrV4, SocketAddrV4);
pub(super) type TcpTable = Arc<Mutex<HashMap<TcpKey, TcpTrack>>>;

/// Aborts a dropped smoltcp socket if the peer never sent FIN/RST, freeing its buffers now.
pub(super) fn finish_tcp_track(
    table: &TcpTable,
    rst_tx: &mpsc::Sender<Vec<u8>>,
    src: SocketAddrV4,
    dst: SocketAddrV4,
) {
    let entry = table
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(src, dst));
    if let Some(t) = entry
        && !t.peer_closed
    {
        let rst = build_ipv4_tcp_rst(src, dst, t.client_next_seq);
        let _ = rst_tx.try_send(rst);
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
    /// The host's own address in the network: UDP :53 to it goes to [`Self::dns_upstream`],
    /// TCP :80 serves the CA page.
    fn service_addr(&self) -> Option<Ipv4Addr>;
    fn dns_upstream(&self) -> Option<SocketAddr>;
    /// Serve QUIC flows through the MITM proxy (default: `mitm()`).
    fn quic_mitm(&self) -> bool {
        self.mitm()
    }
    /// Prepares a relay's upstream UDP socket (default: nothing).
    fn bind_udp(&self, _s: &tokio::net::UdpSocket) -> io::Result<()> {
        Ok(())
    }
    /// The owner of flows from `src`; `None` drops them.
    fn owner(&self, src: SocketAddrV4) -> Option<FlowOwner>;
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
            p = ingress.recv() => match p {
                Some(p) => p,
                None => return,
            },
        };
        if !stack_accepts(&p) {
            continue;
        }
        if let Some((src, dst, flags, seq, _ack, payload_len)) = parse_ipv4_tcp(&p) {
            let syn = flags & 0x02 != 0;
            let ack = flags & 0x10 != 0;
            let fin = flags & 0x01 != 0;
            let rst = flags & 0x04 != 0;
            if syn && !ack {
                if !syn_allowed(host.as_ref(), src, dst) {
                    continue;
                }
                let mut table = tcp_table.lock().unwrap_or_else(|e| e.into_inner());
                if table.contains_key(&(src, dst)) || table.len() >= MAX_ACTIVE_TCP_SOCKETS {
                    continue;
                }
                let Ok(permit) = Arc::clone(host.sem()).try_acquire_owned() else {
                    continue;
                };
                table.insert(
                    (src, dst),
                    TcpTrack {
                        client_next_seq: seq.wrapping_add(1),
                        peer_closed: false,
                        permit: Some(permit),
                    },
                );
            } else {
                let mut table = tcp_table.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(t) = table.get_mut(&(src, dst)) {
                    let advance = payload_len.wrapping_add(u32::from(fin));
                    let next = seq.wrapping_add(advance);
                    if (next.wrapping_sub(t.client_next_seq) as i32) > 0 {
                        t.client_next_seq = next;
                    }
                    if fin || rst {
                        t.peer_closed = true;
                    }
                }
            }
        }
        if let Err(err) = sink.send(p).await {
            if err.kind() == io::ErrorKind::BrokenPipe {
                return;
            }
            tracing::debug!("[traffic/netstack] the stack rejected a packet: {err}");
        }
    }
}

/// Hands the stack's IPv4 packets to the listener and tracks smoltcp's exact `recv_next` ACK.
async fn stack_out<S>(
    mut stop: watch::Receiver<bool>,
    mut stream: S,
    egress: mpsc::Sender<Vec<u8>>,
    tcp_table: TcpTable,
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
            if let Some(t) = table.get_mut(&(client, server))
                && flags & 0x10 != 0
            {
                t.client_next_seq = ack;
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

/// Whether `p` (an IPv4 packet [`stack_accepts`]) opens a TCP connection: SYN without ACK.
#[cfg(test)]
fn is_tcp_syn(p: &[u8]) -> bool {
    let ihl = usize::from(p[0] & 0x0f) * 4;
    p.len() > ihl + 13 && p[9] == 6 && p[ihl + 13] & 0x12 == 0x02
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
    use super::{build_ipv4_tcp_rst, is_tcp_syn};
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
}

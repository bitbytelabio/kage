//! A userspace TCP/IP stack (smoltcp) serving IP packets from a WireGuard tunnel, a TUN device
//! or a `kage run` namespace: TCP flows go through the transparent MITM path, QUIC through the
//! HTTP/3 MITM path, other UDP is relayed, DNS to the service address is forwarded.

pub(crate) mod flows;
mod onboard;

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Weak};

use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, UdpPacket};
use netstack_smoltcp::udp::UdpMsg;
use netstack_smoltcp::{StackBuilder, TcpListener};
use tokio::sync::{Semaphore, mpsc, watch};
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
    let (udp_read, udp_write) = udp.split();
    let (udp_tx, udp_rx) = mpsc::channel(UDP_REPLY_QUEUE);
    let tasks = vec![
        tokio::spawn(async move {
            if let Err(err) = runner.await {
                tracing::debug!("[traffic/netstack] runner ended: {err}");
            }
        }),
        tokio::spawn(stack_in(Arc::clone(&host), stack_sink, ingress_rx)),
        tokio::spawn(stack_out(host.stop(), stack_stream, egress_tx)),
        tokio::spawn(tcp_accept(Arc::clone(&host), tcp)),
        tokio::spawn(flows::serve_udp(Arc::clone(&host), udp_read, udp_tx)),
        tokio::spawn(udp_out(host.stop(), udp_write, udp_rx)),
    ];
    Ok(Netstack {
        ingress: ingress_tx,
        egress: egress_rx,
        tasks,
    })
}

/// Feeds packets the stack can parse into it; a SYN while every flow permit is taken is
/// dropped before the stack allocates a socket for it.
async fn stack_in<S>(host: Arc<dyn StackHost>, mut sink: S, mut ingress: mpsc::Receiver<Vec<u8>>)
where
    S: futures_util::Sink<Vec<u8>, Error = io::Error> + Unpin,
{
    let mut stop = host.stop();
    loop {
        let p = tokio::select! {
            () = wait_stop(&mut stop) => return,
            p = ingress.recv() => match p {
                Some(p) => p,
                None => return,
            },
        };
        if !stack_accepts(&p) || (is_tcp_syn(&p) && host.sem().available_permits() == 0) {
            continue;
        }
        if let Err(err) = sink.send(p).await {
            if err.kind() == io::ErrorKind::BrokenPipe {
                return;
            }
            tracing::debug!("[traffic/netstack] the stack rejected a packet: {err}");
        }
    }
}

/// Hands the stack's IPv4 packets to the listener.
async fn stack_out<S>(mut stop: watch::Receiver<bool>, mut stream: S, egress: mpsc::Sender<Vec<u8>>)
where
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
        if egress.send(p).await.is_err() {
            return;
        }
    }
}

async fn tcp_accept(host: Arc<dyn StackHost>, mut listener: TcpListener) {
    let mut stop = host.stop();
    loop {
        let (stream, src, dst) = tokio::select! {
            () = wait_stop(&mut stop) => return,
            c = listener.next() => match c {
                Some(c) => c,
                None => return,
            },
        };
        tokio::spawn(flows::handle_tcp(Arc::clone(&host), stream, src, dst));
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
    use super::is_tcp_syn;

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
}

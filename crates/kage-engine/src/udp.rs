//! UDP through a SOCKS5 upstream that relays it (RFC 1928 UDP ASSOCIATE).

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use kage_quic::quic::{SocketFactory, VirtualSocket, virtual_socket};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::detect::url_addr;
use crate::error::ProxyError;
use crate::upstream::{Socks5Cmd, push_socks5_ip, socks5_auth, socks5_request};

/// Bound of opening an association; the proxy may bring its tunnel up first.
const ASSOCIATE_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest datagram of a relay, SOCKS5 header included.
const MAX_DATAGRAM: usize = 65_535;
/// Datagrams of one QUIC connection that may wait for the relay socket; more are lost, as with
/// a full socket buffer.
const QUIC_SEND_QUEUE: usize = 512;

/// Whether `proxy` relays UDP: a SOCKS5 URL marked `#udp` by the WireGuard upstream bridge.
pub fn relays_udp(proxy: &url::Url) -> bool {
    matches!(proxy.scheme(), "socks5" | "socks5h") && proxy.fragment() == Some("udp")
}

/// `payload` behind the SOCKS5 UDP request header for `dst`.
pub fn encode_udp(dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV=0, FRAG=0
    push_socks5_ip(&mut out, dst.ip());
    out.extend_from_slice(&dst.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// The address and payload of a SOCKS5 UDP datagram; `None` for a malformed or fragmented one,
/// or one addressed by name.
pub fn decode_udp(packet: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (head, rest) = packet.split_first_chunk::<4>()?;
    let (ip, rest) = match head {
        [0x00, 0x00, 0x00, 0x01] => {
            let (ip, rest) = rest.split_first_chunk::<4>()?;
            (IpAddr::from(*ip), rest)
        }
        [0x00, 0x00, 0x00, 0x04] => {
            let (ip, rest) = rest.split_first_chunk::<16>()?;
            (IpAddr::from(*ip), rest)
        }
        _ => return None,
    };
    let (port, payload) = rest.split_first_chunk::<2>()?;
    Some((SocketAddr::new(ip, u16::from_be_bytes(*port)), payload))
}

/// One UDP ASSOCIATE: datagrams to any address through the proxy, until it is dropped.
pub struct UdpAssociation {
    /// Connected to `relay_addr`.
    relay: UdpSocket,
    relay_addr: SocketAddr,
    /// The association lives as long as this connection.
    control: TcpStream,
    /// Holds one received datagram while its payload is copied out.
    buf: Mutex<Box<[u8]>>,
}

impl UdpAssociation {
    /// Asks `proxy` for an association, within 10 seconds.
    pub async fn open(proxy: &url::Url) -> Result<Self, ProxyError> {
        tokio::time::timeout(ASSOCIATE_TIMEOUT, Self::associate(proxy))
            .await
            .map_err(|_| ProxyError::UpstreamDial("socks5 udp associate: timed out".to_owned()))?
    }

    async fn associate(proxy: &url::Url) -> Result<Self, ProxyError> {
        let udp_err = |e: io::Error| ProxyError::UpstreamDial(format!("socks5 udp associate: {e}"));
        let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(udp_err)?;
        let local = relay.local_addr().map_err(udp_err)?;
        let proxy_addr = url_addr(proxy);
        let mut control = TcpStream::connect(&proxy_addr)
            .await
            .map_err(|e| ProxyError::UpstreamDial(format!("socks5 dial {proxy_addr}: {e}")))?;
        socks5_auth(&mut control, proxy).await?;
        let relay_addr = socks5_request(&mut control, Socks5Cmd::UdpAssociate, &local.to_string())
            .await?
            .ok_or_else(|| {
                ProxyError::UpstreamDial(
                    "socks5 udp associate: the reply names no relay address".to_owned(),
                )
            })?;
        relay.connect(relay_addr).await.map_err(udp_err)?;
        Ok(Self {
            relay,
            relay_addr,
            control,
            buf: Mutex::new(vec![0; MAX_DATAGRAM].into_boxed_slice()),
        })
    }

    /// Hands `payload` for `dst` to the proxy. An error means it was not sent at all: there is
    /// no other way out.
    pub async fn send_to(&self, payload: &[u8], dst: SocketAddr) -> io::Result<()> {
        self.check_control()?;
        self.relay.send(&encode_udp(dst, payload)).await.map(drop)
    }

    /// The next datagram and its source; `ConnectionAborted` once the proxy ended the
    /// association. Cancel safe.
    pub async fn recv_from(&self) -> io::Result<(Bytes, SocketAddr)> {
        loop {
            tokio::select! {
                ready = self.relay.readable() => {
                    ready.map_err(|_| association_ended())?;
                    if let Some(got) = self.try_recv()? {
                        return Ok(got);
                    }
                }
                ready = self.control.readable() => {
                    ready.map_err(|_| association_ended())?;
                    self.check_control()?;
                }
            }
        }
    }

    /// The datagram that waits, if there is one and it is the relay's.
    fn try_recv(&self) -> io::Result<Option<(Bytes, SocketAddr)>> {
        let mut buf = self
            .buf
            .lock()
            .expect("the buffer lock is only held inside try_recv, which never panics");
        match self.relay.try_recv_from(&mut buf) {
            // Anything on this host could send to the socket until it was connected.
            Ok((_, from)) if from != self.relay_addr => Ok(None),
            Ok((n, _)) => {
                Ok(decode_udp(&buf[..n])
                    .map(|(src, payload)| (Bytes::copy_from_slice(payload), src)))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            // The relay's port closed.
            Err(_) => Err(association_ended()),
        }
    }

    /// Fails once the proxy closed the control connection, which carries nothing else.
    fn check_control(&self) -> io::Result<()> {
        let mut skip = [0u8; 64];
        loop {
            match self.control.try_read(&mut skip) {
                Ok(n) if n > 0 => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                _ => return Err(association_ended()),
            }
        }
    }
}

fn association_ended() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "the proxy ended the UDP association",
    )
}

/// The sockets an HTTP/3 dial through `proxy` uses: `None` without a proxy, an error for one
/// that does not relay UDP.
pub fn h3_socket(proxy: Option<&url::Url>) -> Result<Option<SocketFactory>, ProxyError> {
    let Some(proxy) = proxy else {
        return Ok(None);
    };
    if !relays_udp(proxy) {
        return Err(ProxyError::UpstreamDial(
            "HTTP/3 cannot go through an upstream proxy".to_owned(),
        ));
    }
    let proxy = proxy.clone();
    let factory: SocketFactory = Arc::new(move |target| {
        let proxy = proxy.clone();
        Box::pin(async move { open_quic_socket(&proxy, target).await })
    });
    Ok(Some(factory))
}

async fn open_quic_socket(
    proxy: &url::Url,
    target: SocketAddr,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let assoc = UdpAssociation::open(proxy)
        .await
        .map_err(io::Error::other)?;
    // quinn only dials addresses of its socket's family.
    let ip: IpAddr = if target.is_ipv4() {
        Ipv4Addr::LOCALHOST.into()
    } else {
        Ipv6Addr::LOCALHOST.into()
    };
    let local = SocketAddr::new(ip, assoc.relay.local_addr()?.port());
    let (out, queued) = mpsc::channel(QUIC_SEND_QUEUE);
    let (socket, inbound) = virtual_socket(
        local,
        Arc::new(move |dst, data| {
            let _ = out.try_send((dst, data));
        }),
    );
    let ended = Arc::new(AtomicBool::new(false));
    tokio::spawn(pump(assoc, queued, inbound, Arc::clone(&ended)));
    Ok(Arc::new(RelayedSocket { socket, ended }))
}

/// Moves the datagrams of one QUIC endpoint until it drops its socket or the association ends.
async fn pump(
    assoc: UdpAssociation,
    mut queued: mpsc::Receiver<(SocketAddr, Bytes)>,
    inbound: mpsc::UnboundedSender<(SocketAddr, Bytes)>,
    ended: Arc<AtomicBool>,
) {
    loop {
        tokio::select! {
            next = queued.recv() => {
                let Some((dst, data)) = next else { return };
                if assoc.send_to(&data, dst).await.is_err() {
                    break;
                }
            }
            got = assoc.recv_from() => {
                let Ok((data, src)) = got else { break };
                if inbound.send((src, data)).is_err() {
                    return;
                }
            }
        }
    }
    // Set before `inbound` drops, which wakes the endpoint to see it.
    ended.store(true, Ordering::Release);
}

/// The socket of a QUIC endpoint behind an association. It fails once the association ended, so
/// the connection closes at once and the next dial opens a new one, instead of idling out.
#[derive(Debug)]
struct RelayedSocket {
    socket: Arc<VirtualSocket>,
    ended: Arc<AtomicBool>,
}

impl AsyncUdpSocket for RelayedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.socket).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.socket.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let polled = self.socket.poll_recv(cx, bufs, meta);
        if polled.is_pending() && self.ended.load(Ordering::Acquire) {
            return Poll::Ready(Err(association_ended()));
        }
        polled
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_header_round_trips_both_families() {
        let v4: SocketAddr = "198.51.100.7:5353".parse().expect("v4");
        let v6: SocketAddr = "[2001:db8::7]:443".parse().expect("v6");
        let packet = encode_udp(v4, b"hi");
        assert_eq!(packet, b"\x00\x00\x00\x01\xc6\x33\x64\x07\x14\xe9hi");
        for (addr, payload) in [(v4, &b"hi"[..]), (v6, b"hello"), (v6, b"")] {
            assert_eq!(
                decode_udp(&encode_udp(addr, payload)),
                Some((addr, payload))
            );
        }
    }

    #[test]
    fn fragments_names_and_short_datagrams_are_refused() {
        let good = encode_udp("198.51.100.7:53".parse().expect("addr"), b"x");
        let mut fragment = good.clone();
        fragment[2] = 1;
        assert_eq!(decode_udp(&fragment), None);
        assert_eq!(decode_udp(b"\x00\x00\x00\x03\x04a.io\x00\x35x"), None);
        for n in 0..good.len() - 1 {
            assert_eq!(decode_udp(&good[..n]), None, "{n} bytes");
        }
        assert_eq!(decode_udp(&[0, 0, 0, 4, 1, 2, 3, 4, 5, 6]), None);
    }

    #[test]
    fn only_a_marked_socks5_proxy_carries_http3() {
        let url = |s: &str| url::Url::parse(s).expect("url");
        assert!(h3_socket(None).expect("direct").is_none());
        assert!(
            h3_socket(Some(&url("socks5h://us:t@127.0.0.1:1#udp")))
                .expect("a relay")
                .is_some()
        );
        for ordinary in [
            "socks5h://127.0.0.1:1",
            "http://127.0.0.1:1#udp",
            "socks4a://127.0.0.1:1#udp",
        ] {
            let err = h3_socket(Some(&url(ordinary)))
                .err()
                .unwrap_or_else(|| panic!("{ordinary} was accepted"));
            assert_eq!(
                err.to_string(),
                "HTTP/3 cannot go through an upstream proxy"
            );
        }
    }
}

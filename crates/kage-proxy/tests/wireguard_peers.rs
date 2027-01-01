//! Devices on the WireGuard listener: the tag their traffic carries
//! ([`Traffic::set_wireguard_peer_tag`]), and devices whose datagrams a relay on this machine
//! brings, so that all come from loopback.

use std::assert_matches;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use futures_util::{SinkExt, StreamExt};
use kage_proxy::{
    BoxConn, DialFn, Error, PageQuery, Traffic, TrafficOptions, WIREGUARD_TUNNEL_ADDR,
    WireGuardConfig, WireGuardError,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

const IN_TIME: Duration = Duration::from_secs(20);
const DNS: SocketAddrV4 = SocketAddrV4::new(WIREGUARD_TUNNEL_ADDR, 53);
/// Where devices think the servers of [`Lab`] are: they may not reach this machine's loopback.
const SITE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 8);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("kage-wg-peers-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The recording proxy with a WireGuard listener, and the servers devices talk to.
struct Lab {
    traffic: Arc<Traffic>,
    wireguard: String,
    /// Answers `done:<path>` and keeps the connection open; echoes WebSocket messages.
    web: SocketAddrV4,
    _servers: JoinSet<()>,
    _dir: TempDir,
}

impl Lab {
    async fn start() -> Self {
        let mut servers = JoinSet::new();
        let web = TcpListener::bind("127.0.0.1:0").await.expect("bind web");
        let web_port = web.local_addr().expect("web address").port();
        servers.spawn(async move {
            while let Ok((conn, _)) = web.accept().await {
                tokio::spawn(serve_web(conn));
            }
        });
        let (resolver, resolver_tcp) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind resolver");
            let addr = udp.local_addr().expect("resolver address");
            // Another process may hold the TCP port of that number.
            if let Ok(tcp) = TcpListener::bind(addr).await {
                break (udp, tcp);
            }
        };
        let resolver_addr = resolver.local_addr().expect("resolver address");
        servers.spawn(async move {
            let mut query = [0u8; 512];
            while let Ok((n, from)) = resolver.recv_from(&mut query).await {
                query[2] |= 0x80;
                let _ = resolver.send_to(&query[..n], from).await;
            }
        });
        servers.spawn(async move {
            while let Ok((mut conn, _)) = resolver_tcp.accept().await {
                let Ok(len) = conn.read_u16().await else {
                    continue;
                };
                let mut query = vec![0u8; usize::from(len)];
                conn.read_exact(&mut query).await.expect("query");
                query[2] |= 0x80;
                let _ = conn.write_all(&len.to_be_bytes()).await;
                let _ = conn.write_all(&query).await;
            }
        });

        let dial: DialFn = Arc::new(|_, _, addr: String| {
            let site: SocketAddrV4 = addr.parse().expect("IPv4 target");
            Box::pin(async move {
                let conn = TcpStream::connect((Ipv4Addr::LOCALHOST, site.port())).await?;
                Ok(Box::new(conn) as BoxConn)
            })
        });
        let dir = TempDir::new();
        let traffic =
            Traffic::open(&dir.0, TrafficOptions::new("127.0.0.1:0")).expect("open traffic");
        let config = WireGuardConfig {
            addr: "127.0.0.1:0".into(),
            dial_context: Some(dial),
            dns_upstream: Some(resolver_addr),
            ..WireGuardConfig::default()
        };
        let wireguard = traffic.start_wireguard(config).await;
        Self {
            traffic,
            wireguard: wireguard.expect("start WireGuard"),
            web: SocketAddrV4::new(SITE, web_port),
            _servers: servers,
            _dir: dir,
        }
    }

    /// Adds the peer `name` and its device, which sends from a loopback port.
    async fn device(&self, name: &str) -> Device {
        let peer = self.traffic.add_wireguard_peer(name).expect("add peer");
        let config = self.traffic.wireguard_client_config(name, &self.wireguard);
        let config = config.expect("client config");
        let key = |field: &str| -> [u8; 32] {
            let value = config.lines().find_map(|l| l.strip_prefix(field));
            base64::engine::general_purpose::STANDARD
                .decode(value.expect("key in the config").trim())
                .expect("base64 key")
                .try_into()
                .expect("32-byte key")
        };
        let secret = StaticSecret::from(key("PrivateKey = "));
        let public = PublicKey::from(key("PublicKey = "));
        Device {
            ip: peer.address,
            tunn: Tunn::new(secret, public, None, None, 1, None),
            sock: self.relay_socket(0).await,
        }
    }

    /// A socket to the listener from loopback `port`; 0 is any.
    async fn relay_socket(&self, port: u16) -> UdpSocket {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await;
        let sock = sock.expect("bind relay socket");
        sock.connect(&self.wireguard).await.expect("connect");
        sock
    }

    /// The tag of the recorded exchange whose URL contains `part`.
    async fn tag_of(&self, part: &str) -> String {
        let found = async {
            loop {
                self.traffic.flush();
                let page = self.traffic.page(&PageQuery::default(), 0, 100);
                let (rows, _) = page.expect("page");
                if let Some(row) = rows.into_iter().find(|r| r.url.contains(part)) {
                    return row.tag;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let found = timeout(IN_TIME, found).await;
        found.unwrap_or_else(|_| panic!("no exchange for {part}"))
    }

    fn set_tag(&self, tag: Option<&str>) {
        let set = self.traffic.set_wireguard_peer_tag("phone", tag);
        set.expect("set tag");
    }

    fn endpoint(&self, name: &str) -> String {
        let status = self.traffic.wireguard_status().expect("status");
        let peer = status.peers.into_iter().find(|p| p.peer.name == name);
        peer.expect("known peer").endpoint
    }
}

async fn serve_web(mut conn: TcpStream) {
    // Kage dials anew for a WebSocket, so its handshake is the first request.
    let mut start = [0u8; 1024];
    let n = conn.peek(&mut start).await.expect("peek");
    if String::from_utf8_lossy(&start[..n]).contains("Sec-WebSocket-Key") {
        let mut ws = tokio_tungstenite::accept_async(conn).await.expect("ws");
        while let Some(Ok(message)) = ws.next().await {
            let _ = ws.send(message).await;
        }
        return;
    }
    let mut request = Vec::new();
    while let Ok(1..) = conn.read_buf(&mut request).await {
        if !request.ends_with(b"\r\n\r\n") {
            continue;
        }
        let text = String::from_utf8(std::mem::take(&mut request)).expect("ASCII request");
        let body = format!("done:{}", text.split(' ').nth(1).expect("path"));
        let len = body.len();
        let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n{body}");
        let _ = conn.write_all(answer.as_bytes()).await;
    }
}

struct Device {
    ip: Ipv4Addr,
    tunn: Tunn,
    sock: UdpSocket,
}

impl Device {
    async fn send(&mut self, packet: &[u8]) {
        let mut out = vec![0u8; packet.len() + 148];
        if let TunnResult::WriteToNetwork(b) = self.tunn.encapsulate(packet, &mut out) {
            self.sock.send(b).await.expect("send");
        }
    }

    /// The next packet from the tunnel; handshakes are answered on the way.
    async fn receive(&mut self) -> Vec<u8> {
        let mut datagram = vec![0u8; 65_535];
        let mut out = vec![0u8; 65_600];
        loop {
            let n = timeout(IN_TIME, self.sock.recv(&mut datagram)).await;
            let n = n.expect("a datagram in time").expect("receive");
            let mut result = self.tunn.decapsulate(None, &datagram[..n], &mut out);
            while let TunnResult::WriteToNetwork(b) = result {
                self.sock.send(b).await.expect("send");
                result = self.tunn.decapsulate(None, &[], &mut out);
            }
            if let TunnResult::WriteToTunnelV4(packet, _) = result {
                return packet.to_vec();
            }
        }
    }

    /// Asks for `name` over UDP from `port` and waits for the answer.
    async fn resolve(&mut self, port: u16, name: &str) {
        let builder =
            PacketBuilder::ipv4(self.ip.octets(), DNS.ip().octets(), 64).udp(port, DNS.port());
        let mut packet = Vec::new();
        let query = dns_query(name);
        builder.write(&mut packet, &query).expect("UDP packet");
        self.send(&packet).await;
        loop {
            let packet = self.receive().await;
            let sliced = SlicedPacket::from_ip(&packet).expect("IP packet");
            if let Some(TransportSlice::Udp(udp)) = sliced.transport
                && udp.destination_port() == port
            {
                return;
            }
        }
    }

    /// Opens a TCP connection from `port`.
    async fn connect(&mut self, port: u16, to: SocketAddrV4) -> Conn {
        let mut conn = Conn {
            port,
            to,
            seq: 1000,
            next: 0,
        };
        conn.send(self, "S", b"").await;
        conn.seq += 1;
        conn.next = conn.receive(self).await.0.wrapping_add(1);
        conn.send(self, "A", b"").await;
        conn
    }
}

/// A TCP connection of a device, made by hand: loopback loses and swaps nothing.
struct Conn {
    port: u16,
    to: SocketAddrV4,
    seq: u32,
    /// The next sequence number from the other side.
    next: u32,
}

impl Conn {
    /// `flags`: `S`yn or `A`ck.
    async fn send(&self, device: &mut Device, flags: &str, payload: &[u8]) {
        let builder = PacketBuilder::ipv4(device.ip.octets(), self.to.ip().octets(), 64).tcp(
            self.port,
            self.to.port(),
            self.seq,
            65_535,
        );
        let builder = match flags {
            "S" => builder.syn(),
            _ => builder.ack(self.next),
        };
        let mut packet = Vec::new();
        builder.write(&mut packet, payload).expect("TCP packet");
        device.send(&packet).await;
    }

    /// Sequence number and payload of the next segment.
    async fn receive(&self, device: &mut Device) -> (u32, Vec<u8>) {
        loop {
            let packet = device.receive().await;
            let sliced = SlicedPacket::from_ip(&packet).expect("IP packet");
            if let Some(TransportSlice::Tcp(tcp)) = sliced.transport
                && tcp.destination_port() == self.port
            {
                assert!(!tcp.rst(), "the connection from {} was reset", self.port);
                return (tcp.sequence_number(), tcp.payload().to_vec());
            }
        }
    }

    /// Sends `data` and reads until `answer` came.
    async fn ask(&mut self, device: &mut Device, data: &[u8], answer: &str) {
        self.send(device, "A", data).await;
        self.seq += data.len() as u32;
        let mut got = String::new();
        while !got.contains(answer) {
            let (seq, payload) = self.receive(device).await;
            if seq == self.next {
                self.next = self.next.wrapping_add(payload.len() as u32);
                got.push_str(&String::from_utf8_lossy(&payload));
            }
            if !payload.is_empty() {
                self.send(device, "A", b"").await;
            }
        }
    }

    async fn get(&mut self, device: &mut Device, path: &str) {
        let request = format!("GET {path} HTTP/1.1\r\nHost: {}\r\n\r\n", self.to);
        let answer = format!("done:{path}");
        self.ask(device, request.as_bytes(), &answer).await;
    }

    /// Not for the first request of a connection: kage relays that as raw TCP, without a tag.
    async fn upgrade(&mut self, device: &mut Device, path: &str) {
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            self.to
        );
        self.ask(device, request.as_bytes(), "\r\n\r\n").await;
    }

    /// Sends a WebSocket text message and waits for its echo.
    async fn say(&mut self, device: &mut Device, text: &str) {
        // Final text frame, masked with zeros.
        let mut frame = vec![0x81, 0x80 | text.len() as u8, 0, 0, 0, 0];
        frame.extend_from_slice(text.as_bytes());
        self.ask(device, &frame, text).await;
    }

    async fn resolve(&mut self, device: &mut Device, name: &str) {
        let query = dns_query(name);
        let mut framed = (query.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&query);
        self.ask(device, &framed, name).await;
    }
}

/// A query for the addresses of `<name>.test`.
fn dns_query(name: &str) -> Vec<u8> {
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in [name, "test"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    query
}

#[tokio::test]
async fn what_starts_after_a_tag_change_carries_the_new_tag() {
    const LEASE: &str = "t7-i3-device-phone";
    let lab = Lab::start().await;
    let mut phone = lab.device("phone").await;

    let mut web = phone.connect(40_000, lab.web).await;
    web.get(&mut phone, "/before").await;
    let mut ws = phone.connect(40_001, lab.web).await;
    ws.get(&mut phone, "/page-before").await;
    ws.upgrade(&mut phone, "/chat-before").await;
    let mut dns = phone.connect(40_002, DNS).await;
    dns.resolve(&mut phone, "tcp-before").await;
    phone.resolve(40_003, "udp-before").await;

    lab.set_tag(Some(LEASE));
    // Open connections keep their tag. DNS has none to keep: each lookup is a row of its own,
    // also when the resolver of the device goes on using its socket.
    web.get(&mut phone, "/still-open").await;
    ws.say(&mut phone, "still open").await;
    dns.resolve(&mut phone, "tcp-during").await;
    phone.resolve(40_003, "udp-during").await;
    let mut ws = phone.connect(40_010, lab.web).await;
    ws.get(&mut phone, "/during").await;
    ws.upgrade(&mut phone, "/chat-during").await;
    ws.say(&mut phone, "hello").await;

    lab.set_tag(None);
    phone.resolve(40_003, "udp-after").await;
    let mut web = phone.connect(40_020, lab.web).await;
    web.get(&mut phone, "/after").await;

    for (part, tag) in [
        ("/before", "phone"),
        ("/chat-before", "phone"),
        ("tcp-before.test", "phone"),
        ("udp-before.test", "phone"),
        ("/still-open", "phone"),
        ("tcp-during.test", LEASE),
        ("udp-during.test", LEASE),
        ("/during", LEASE),
        ("/chat-during", LEASE),
        ("udp-after.test", "phone"),
        ("/after", "phone"),
    ] {
        assert_eq!(lab.tag_of(part).await, tag, "{part}");
    }
}

/// A WebSocket outlives the tunnel it began in, but not its device.
#[tokio::test]
async fn removing_a_device_ends_its_websocket() {
    let lab = Lab::start().await;
    let mut phone = lab.device("phone").await;
    let mut ws = phone.connect(40_000, lab.web).await;
    ws.get(&mut phone, "/page").await;
    ws.upgrade(&mut phone, "/chat").await;
    ws.say(&mut phone, "hello").await;
    assert_eq!(lab.traffic.websockets().len(), 1);

    lab.traffic
        .remove_wireguard_peer("phone")
        .expect("remove peer");
    let ended = async {
        while !lab.traffic.websockets().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(IN_TIME, ended).await.expect("the WebSocket ends");
}

#[tokio::test]
async fn a_tag_that_cannot_be_set_is_refused() {
    let lab = Lab::start().await;
    lab.traffic.add_wireguard_peer("phone").expect("add peer");
    let set = |name: &str, tag: Option<&str>| match lab.traffic.set_wireguard_peer_tag(name, tag) {
        Ok(()) => None,
        Err(Error::WireGuard(err)) => Some(err),
        Err(err) => panic!("unexpected error: {err}"),
    };
    let longest = "t".repeat(64);
    assert_matches!(set("phone", Some(&longest)), None);
    for bad in ["", "a b", "a:b", &"t".repeat(65)] {
        let refused = set("phone", Some(bad));
        assert_matches!(refused, Some(WireGuardError::InvalidPeerTag { .. }));
    }
    let unknown = set("tablet", Some("t1"));
    assert_matches!(unknown, Some(WireGuardError::PeerNotFound { .. }));
    lab.traffic.stop_wireguard().await;
    let stopped = set("phone", Some("t1"));
    assert_matches!(stopped, Some(WireGuardError::NotRunning));
}

/// A relay brings the devices' datagrams from a loopback socket for each, a new one whenever it
/// reconnects. The device knows nothing of that: no new handshake, and its connections go on.
#[tokio::test]
async fn devices_behind_a_relay_on_loopback_work_side_by_side() {
    const ROUNDS: u16 = 5;
    let lab = Lab::start().await;
    let mut devices = [lab.device("phone").await, lab.device("tablet").await];

    let run = async |name: &str, device: &mut Device| {
        let mut open = device.connect(40_000, lab.web).await;
        for round in 1..=ROUNDS {
            device.resolve(41_000, &format!("{name}-{round}")).await;
            let mut web = device.connect(40_000 + round, lab.web).await;
            web.get(device, &format!("/{name}/{round}")).await;
            open.get(device, &format!("/{name}/open/{round}")).await;
            let from = device.sock.local_addr().expect("relay address");
            assert_eq!(lab.endpoint(name), from.to_string());
            device.sock = lab.relay_socket(0).await;
        }
        open
    };
    let [phone, tablet] = &mut devices;
    let (mut phone_conn, mut tablet_conn) =
        tokio::join!(run("phone", phone), run("tablet", tablet));

    // Each gets the port the other had: the listener still knows it as the other's.
    phone_conn.get(phone, "/phone/settled").await;
    tablet_conn.get(tablet, "/tablet/settled").await;
    let port = |device: &Device| match device.sock.local_addr() {
        Ok(SocketAddr::V4(addr)) => addr.port(),
        other => panic!("no IPv4 address: {other:?}"),
    };
    let (phone_port, tablet_port) = (port(phone), port(tablet));
    phone.sock = lab.relay_socket(0).await;
    tablet.sock = lab.relay_socket(phone_port).await;
    phone.sock = lab.relay_socket(tablet_port).await;
    phone_conn.get(phone, "/phone/swapped").await;
    tablet_conn.get(tablet, "/tablet/swapped").await;

    for name in ["phone", "tablet"] {
        for round in 1..=ROUNDS {
            for part in [
                format!("/{name}/{round}"),
                format!("/{name}/open/{round}"),
                format!("{name}-{round}.test"),
            ] {
                assert_eq!(lab.tag_of(&part).await, name, "{part}");
            }
        }
        assert_eq!(lab.tag_of(&format!("/{name}/swapped")).await, name);
    }
}

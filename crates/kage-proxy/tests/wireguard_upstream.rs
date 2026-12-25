//! WireGuard tunnels as upstreams ([`Traffic::set_wireguard_upstreams`]): TCP, UDP and HTTP/3
//! through a tunnel, and nothing past a dead one. The VPN server is a second [`Traffic`] with a
//! WireGuard listener.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use bytes::Bytes;
use etherparse::{NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use kage_proxy::{
    BoxConn, DialFn, ExchangeMeta, PageQuery, QuicReverseConfig, ReplayHttp, ReplayMode,
    ReplayRequest, Socks5Config, Traffic, TrafficOptions, Udp4ResolverFn, WireGuardClientConfig,
    WireGuardConfig, WireGuardUpstreamStatus, build_socks5_udp_packet, parse_socks5_udp_header,
};
use kage_quic::quic::{InitialParser, InitialStatus};
use kage_quic::quinn;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::timeout;

/// A dead tunnel takes six seconds to be given up on.
const IN_TIME: Duration = Duration::from_secs(30);
/// Traffic that did not arrive this long after its flow ended never left.
const QUIET: Duration = Duration::from_millis(300);
/// Addresses only a [`Vpn`] can reach: it sends them to the servers on this machine.
const SITE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 8);
const OTHER_SITE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);
const UDP_SITE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
const BULK: usize = 5 << 20;

type Tunnel = (String, WireGuardClientConfig);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("kage-wg-upstream-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn v4(addr: SocketAddr) -> SocketAddrV4 {
    match addr {
        SocketAddr::V4(addr) => addr,
        SocketAddr::V6(addr) => panic!("{addr} is not IPv4"),
    }
}

async fn udp_socket() -> UdpSocket {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await;
    sock.expect("bind UDP socket")
}

fn tunnel(peer: &Traffic, name: &str, endpoint: &str) -> Tunnel {
    peer.add_wireguard_peer(name).expect("add peer");
    let conf = peer.wireguard_client_config(name, endpoint);
    let conf = WireGuardClientConfig::parse(&conf.expect("client config"));
    (name.to_owned(), conf.expect("the config parses"))
}

/// A VPN server that maps every address to this machine.
struct Vpn {
    traffic: Arc<Traffic>,
    endpoint: String,
    /// The names its DNS server was asked for; every one is at [`SITE`].
    asked: Arc<Mutex<Vec<String>>>,
    _servers: JoinSet<()>,
    _dir: TempDir,
}

impl Vpn {
    /// `mitm` records HTTP exchanges; without it TCP and QUIC are relayed as they are.
    async fn start(mitm: bool) -> Self {
        let resolver = udp_socket().await;
        let resolver_addr = resolver.local_addr().expect("resolver address");
        let asked = Arc::new(Mutex::new(Vec::new()));
        let mut servers = JoinSet::new();
        servers.spawn(serve_dns(resolver, Arc::clone(&asked)));

        let dial: DialFn = Arc::new(|_, _, addr: String| {
            let site: SocketAddrV4 = addr.parse().expect("IPv4 target");
            Box::pin(async move {
                let conn = TcpStream::connect((Ipv4Addr::LOCALHOST, site.port())).await?;
                Ok(Box::new(conn) as BoxConn)
            })
        });
        let dial_udp: Udp4ResolverFn = Arc::new(|_, addr: String| {
            let site: SocketAddrV4 = addr.parse().expect("IPv4 target");
            Box::pin(async move { Ok(SocketAddrV4::new(Ipv4Addr::LOCALHOST, site.port())) })
        });
        let dir = TempDir::new();
        let traffic = Traffic::open(&dir.0, TrafficOptions::new("127.0.0.1:0")).expect("open VPN");
        let config = WireGuardConfig {
            addr: "127.0.0.1:0".into(),
            mitm,
            dial_context: Some(dial),
            dial_context_udp: Some(dial_udp),
            dns_upstream: Some(resolver_addr),
            ..WireGuardConfig::default()
        };
        let endpoint = traffic.start_wireguard(config).await;
        Self {
            traffic,
            endpoint: endpoint.expect("start WireGuard"),
            asked,
            _servers: servers,
            _dir: dir,
        }
    }

    /// A tunnel to this server as its peer `name`.
    fn tunnel(&self, name: &str) -> Tunnel {
        tunnel(&self.traffic, name, &self.endpoint)
    }

    /// The recorded web exchanges, once there are `n`.
    async fn exchanges(&self, n: usize) -> Vec<ExchangeMeta> {
        let mut rows = Vec::new();
        let found = timeout(IN_TIME, async {
            loop {
                let page = self.traffic.page(&PageQuery::default(), 0, 100);
                rows = page.expect("page").0;
                rows.retain(|r| r.url.starts_with("http"));
                if rows.len() >= n {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(found.is_ok(), "fewer than {n} exchanges: {rows:?}");
        rows
    }

    /// The hosts of the first `n` recorded exchanges.
    async fn hosts(&self, n: usize) -> Vec<Ipv4Addr> {
        let host = |row: ExchangeMeta| {
            let url = url::Url::parse(&row.url).expect("recorded URL");
            let host = url.host_str().expect("host");
            host.parse().expect("IPv4 host")
        };
        self.exchanges(n).await.into_iter().map(host).collect()
    }
}

/// Answers every A query with [`SITE`] and any other with no record.
async fn serve_dns(sock: UdpSocket, asked: Arc<Mutex<Vec<String>>>) {
    let mut query = [0u8; 512];
    while let Ok((n, from)) = sock.recv_from(&mut query).await {
        let mut labels = Vec::new();
        let mut at = 12;
        while query[at] != 0 {
            let end = at + 1 + usize::from(query[at]);
            labels.push(String::from_utf8_lossy(&query[at + 1..end]).to_lowercase());
            at = end;
        }
        asked.lock().expect("names").push(labels.join("."));
        // The root label, type and class end the question; an OPT record may follow it.
        let end = at + 5;
        assert!(end <= n, "truncated query");
        let is_a = query[at + 1..at + 3] == [0, 1];
        let mut reply = query[..end].to_vec();
        reply[2] |= 0x80;
        reply[3] = 0x80;
        reply[6..12].copy_from_slice(&[0, u8::from(is_a), 0, 0, 0, 0]);
        if is_a {
            reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            reply.extend_from_slice(&SITE.octets());
        }
        let _ = sock.send_to(&reply, from).await;
    }
}

/// The proxy under test.
struct Client {
    traffic: Arc<Traffic>,
    http: reqwest::Client,
    _dir: TempDir,
}

impl Client {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let addr = listener.local_addr().expect("proxy address").to_string();
        let dir = TempDir::new();
        let traffic = Traffic::open(&dir.0, TrafficOptions::new(addr)).expect("open proxy");
        let serving = Arc::clone(&traffic);
        tokio::spawn(async move {
            let _ = serving.serve_listener(listener).await;
        });
        let proxy = reqwest::Proxy::all(traffic.proxy_addr()).expect("proxy URL");
        let http = reqwest::Client::builder().timeout(IN_TIME).proxy(proxy);
        Self {
            traffic,
            http: http.build().expect("HTTP client"),
            _dir: dir,
        }
    }

    /// A proxy with `tunnels` whose traffic all goes to `upstream`.
    async fn through(tunnels: Vec<Tunnel>, upstream: &str) -> Self {
        let client = Self::start().await;
        client.set_tunnels(tunnels);
        client.set_upstream(upstream);
        client
    }

    fn set_tunnels(&self, tunnels: Vec<Tunnel>) {
        let set = self.traffic.set_wireguard_upstreams(tunnels);
        set.expect("set tunnels");
    }

    /// `""` goes direct.
    fn set_upstream(&self, url: &str) {
        self.traffic.set_upstream_proxy(url).expect("set upstream");
    }

    /// The tunnel `dead`, to a UDP port nobody listens on.
    async fn dead_tunnel(&self) -> Tunnel {
        let closed = udp_socket().await.local_addr().expect("address");
        tunnel(&self.traffic, "dead", &closed.to_string())
    }

    fn status(&self, name: &str) -> WireGuardUpstreamStatus {
        let all = self.traffic.wireguard_upstreams();
        let found = all.into_iter().find(|t| t.name == name);
        found.expect("configured tunnel")
    }

    /// Waits until the tunnel `name` was given up on, which only traffic sent to it causes.
    async fn went_down(&self, name: &str) {
        let down = timeout(IN_TIME, async {
            while self.status(name).state != "down" {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let down = down.await;
        assert!(down.is_ok(), "still up: {:?}", self.status(name));
        assert!(!self.status(name).error.is_empty(), "a reason is given");
    }

    async fn get(&self, url: &str) -> (u16, String) {
        let answer = self.http.get(url).send().await.expect("an answer");
        let status = answer.status().as_u16();
        (status, answer.text().await.expect("body"))
    }

    /// An application that sends its UDP through the proxy's SOCKS5 listener.
    async fn udp_app(&self) -> Association {
        let config = Socks5Config {
            addr: "127.0.0.1:0".into(),
            enable_udp: true,
            ..Socks5Config::default()
        };
        let listener = self.traffic.start_socks5(config).await;
        let conn = TcpStream::connect(listener.expect("start SOCKS5")).await;
        let mut conn = conn.expect("connect");
        conn.write_all(&[5, 1, 0]).await.expect("greet");
        assert_eq!(read_array(&mut conn).await, [5, 0]);
        Association::open(conn).await
    }

    /// Serves `https://<target>` to QUIC clients on the returned address.
    async fn quic_reverse(&self, target: SocketAddrV4) -> SocketAddr {
        let config = QuicReverseConfig {
            listen: "127.0.0.1:0".into(),
            target: format!("https://{target}"),
        };
        let bound = self.traffic.start_quic_reverse(config).await;
        bound.expect("start").parse().expect("bound address")
    }

    fn pass_through(&self, host: Ipv4Addr) {
        let rules = self.traffic.set_tls_passthrough(&[host.to_string()], &[]);
        rules.expect("set passthrough");
    }

    /// The SOCKS5 bridge as a consumer of `wireguard://us` dials it: address and credentials.
    fn bridge(&self) -> url::Url {
        let url = self.traffic.resolve_upstream("wireguard://us", "site.test");
        url.expect("the tunnel is configured")
    }
}

/// An HTTP/1 origin that ends the connection with each answer, so none carries two requests:
/// `/bulk` answers [`BULK`] bytes and the SHA-256 of the body it got, any other path
/// `ok:<path>`.
struct Origin {
    port: u16,
    connections: Arc<AtomicUsize>,
    _task: JoinSet<()>,
}

impl Origin {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await;
        Self::on(listener.expect("bind origin"))
    }

    fn on(listener: TcpListener) -> Self {
        let port = listener.local_addr().expect("origin address").port();
        let connections = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&connections);
        let mut task = JoinSet::new();
        task.spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(conn), service_fn(answer))
                        .await;
                });
            }
        });
        Self {
            port,
            connections,
            _task: task,
        }
    }

    fn url(&self, host: impl std::fmt::Display, path: &str) -> String {
        format!("http://{host}:{}{path}", self.port)
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

async fn answer(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if req.uri().path() != "/bulk" {
        let body = format!("ok:{}", req.uri().path());
        return Ok(Response::new(Full::new(body.into())));
    }
    let got = req.into_body().collect().await?.to_bytes();
    let answer = Response::builder()
        .header("x-got", sha256(&got))
        .body(Full::new(bulk(2).into()));
    Ok(answer.expect("response"))
}

fn sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// [`BULK`] bytes without a short period, so that lost or swapped segments change the hash.
fn bulk(seed: u32) -> Vec<u8> {
    let mut x = seed;
    let next = |_| {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        x.to_be_bytes()
    };
    (0..BULK / 4).flat_map(next).collect()
}

/// A UDP server that sends every datagram back and remembers it.
struct Echo {
    port: u16,
    seen: Arc<Mutex<Vec<Bytes>>>,
    _task: JoinSet<()>,
}

impl Echo {
    async fn start() -> Self {
        let sock = udp_socket().await;
        let port = sock.local_addr().expect("echo address").port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let mut task = JoinSet::new();
        task.spawn(async move {
            let mut buf = vec![0u8; 65_535];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                let datagram = Bytes::copy_from_slice(&buf[..n]);
                log.lock().expect("log").push(datagram);
                let _ = sock.send_to(&buf[..n], from).await;
            }
        });
        Self {
            port,
            seen,
            _task: task,
        }
    }

    fn seen(&self) -> Vec<Bytes> {
        self.seen.lock().expect("log").clone()
    }

    /// Every datagram that arrived, late ones included: nothing new came for [`QUIET`].
    async fn settled(&self) -> Vec<Bytes> {
        loop {
            let before = self.seen().len();
            tokio::time::sleep(QUIET).await;
            let seen = self.seen();
            if seen.len() == before {
                return seen;
            }
        }
    }
}

async fn read_array<const N: usize>(conn: &mut TcpStream) -> [u8; N] {
    let mut buf = [0u8; N];
    let read = timeout(IN_TIME, conn.read_exact(&mut buf)).await;
    read.expect("an answer in time").expect("read");
    buf
}

/// Sends a SOCKS5 request and returns the reply's code and address.
async fn socks_request(conn: &mut TcpStream, command: u8, to: SocketAddrV4) -> (u8, SocketAddrV4) {
    let mut request = vec![5, command, 0, 1];
    request.extend_from_slice(&to.ip().octets());
    request.extend_from_slice(&to.port().to_be_bytes());
    conn.write_all(&request).await.expect("request");
    let [_, code, _, _, a, b, c, d, p, q] = read_array(conn).await;
    let addr = SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), u16::from_be_bytes([p, q]));
    (code, addr)
}

const CONNECT: u8 = 1;
const UDP_ASSOCIATE: u8 = 3;

/// Connects to the bridge at `url` and sends its user name with the password `token`.
async fn log_in(url: &url::Url, token: &str) -> TcpStream {
    let addr = (Ipv4Addr::LOCALHOST, url.port().expect("bridge port"));
    let mut conn = TcpStream::connect(addr).await.expect("connect bridge");
    conn.write_all(&[5, 1, 2]).await.expect("greet");
    assert_eq!(read_array(&mut conn).await, [5, 2]);
    let user: Vec<u8> = percent_encoding::percent_decode_str(url.username()).collect();
    let mut login = vec![1, u8::try_from(user.len()).expect("user length")];
    login.extend_from_slice(&user);
    login.push(u8::try_from(token.len()).expect("token length"));
    login.extend_from_slice(token.as_bytes());
    conn.write_all(&login).await.expect("log in");
    conn
}

/// What the other side still sends before it hangs up.
async fn until_closed(conn: &mut TcpStream) -> Vec<u8> {
    let mut rest = Vec::new();
    let end = timeout(IN_TIME, conn.read_to_end(&mut rest)).await;
    // A reset hangs up too.
    let _ = end.expect("hangs up");
    rest
}

/// A SOCKS5 UDP association and the socket it was made for.
struct Association {
    sock: UdpSocket,
    relay: SocketAddrV4,
    _control: TcpStream,
}

impl Association {
    /// `control` has passed the authentication.
    async fn open(mut control: TcpStream) -> Self {
        let sock = udp_socket().await;
        let own = v4(sock.local_addr().expect("address"));
        let (code, relay) = socks_request(&mut control, UDP_ASSOCIATE, own).await;
        assert_eq!(code, 0, "UDP ASSOCIATE");
        Self {
            sock,
            relay,
            _control: control,
        }
    }

    async fn send(&self, to: SocketAddrV4, payload: &[u8]) {
        let packet = build_socks5_udp_packet(*to.ip(), to.port(), payload).expect("packet");
        let sent = self.sock.send_to(&packet, self.relay).await;
        sent.expect("send");
    }

    async fn receive(&self) -> (SocketAddrV4, Vec<u8>) {
        let mut buf = vec![0u8; 65_535];
        let n = timeout(IN_TIME, self.sock.recv(&mut buf)).await;
        let n = n.expect("a datagram in time").expect("receive");
        let (_, host, port, payload) = parse_socks5_udp_header(&buf[..n]).expect("header");
        let from = format!("{host}:{port}").parse().expect("IPv4 source");
        (from, payload.to_vec())
    }
}

/// A phone on the WireGuard listener of the proxy under test.
struct Device {
    ip: Ipv4Addr,
    tunn: Tunn,
    sock: UdpSocket,
}

impl Device {
    async fn join(client: &Client) -> Self {
        let config = WireGuardConfig {
            addr: "127.0.0.1:0".into(),
            ..WireGuardConfig::default()
        };
        let listener = client.traffic.start_wireguard(config).await;
        let listener = listener.expect("start WireGuard");
        let peer = client.traffic.add_wireguard_peer("phone");
        let config = client.traffic.wireguard_client_config("phone", &listener);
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
        let sock = udp_socket().await;
        sock.connect(&listener).await.expect("connect");
        Self {
            ip: peer.expect("add peer").address,
            tunn: Tunn::new(secret, public, None, None, 1, None),
            sock,
        }
    }

    async fn send(&mut self, port: u16, to: SocketAddrV4, payload: &[u8]) {
        let builder =
            PacketBuilder::ipv4(self.ip.octets(), to.ip().octets(), 64).udp(port, to.port());
        let mut packet = Vec::new();
        builder.write(&mut packet, payload).expect("UDP packet");
        let mut out = vec![0u8; packet.len() + 148];
        // The first packet waits in `tunn` while its handshake goes out.
        if let TunnResult::WriteToNetwork(b) = self.tunn.encapsulate(&packet, &mut out) {
            self.sock.send(b).await.expect("send");
        }
    }

    /// Source and payload of the next UDP datagram to `port`.
    async fn receive(&mut self, port: u16) -> (SocketAddrV4, Vec<u8>) {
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
            let TunnResult::WriteToTunnelV4(packet, _) = result else {
                continue;
            };
            let packet = SlicedPacket::from_ip(packet).expect("IP packet");
            if let (Some(NetSlice::Ipv4(ip)), Some(TransportSlice::Udp(udp))) =
                (&packet.net, &packet.transport)
                && udp.destination_port() == port
            {
                let from = SocketAddrV4::new(ip.header().source_addr(), udp.source_port());
                return (from, udp.payload().to_vec());
            }
        }
    }
}

/// An HTTP/3 connection to `to`, from a port of its own.
async fn open_quic(to: SocketAddr) -> quinn::Connection {
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let endpoint = quinn::Endpoint::client(any).expect("QUIC endpoint");
    let conn = kage_quic::testing::connect(&endpoint, to, "127.0.0.1", &[b"h3"]);
    let conn = timeout(IN_TIME, conn).await;
    conn.expect("handshake in time").expect("QUIC handshake")
}

/// The datagrams a QUIC client starts an HTTP/3 connection with.
async fn quic_hello() -> Vec<Bytes> {
    let (out, mut sent) = mpsc::unbounded_channel();
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let send = Arc::new(move |_, datagram| {
        let _ = out.send(datagram);
    });
    let (endpoint, _inbound) = kage_quic::testing::virtual_client(local, send);
    let _connecting = kage_quic::testing::connect(&endpoint, local, "127.0.0.1", &[b"h3"]);
    let mut parser = InitialParser::new();
    let mut hello = Vec::new();
    loop {
        let datagram = timeout(IN_TIME, sent.recv()).await.expect("in time");
        let datagram = datagram.expect("a datagram");
        let status = parser.feed(&datagram);
        hello.push(datagram);
        match status {
            InitialStatus::NeedMore => {}
            InitialStatus::Complete(_) => return hello,
            InitialStatus::NotQuic => panic!("not a QUIC hello"),
        }
    }
}

/// Sends `datagrams` to `to` from a new socket.
async fn send_from_new_socket(to: SocketAddr, datagrams: &[Bytes]) -> UdpSocket {
    let sock = udp_socket().await;
    for datagram in datagrams {
        sock.send_to(datagram, to).await.expect("send");
    }
    sock
}

/// The profile of a browser that speaks HTTP/3.
#[cfg(feature = "browser-fingerprint")]
fn quic_browser() -> String {
    let mut browsers = kage_engine::browser_profiles().into_iter();
    browsers.find(|b| b.has_quic).expect("a QUIC browser").id
}

#[tokio::test]
async fn http_goes_through_the_tunnel() {
    let vpn = Vpn::start(true).await;
    let origin = Origin::start().await;
    let client = Client::through(vec![vpn.tunnel("us")], "wireguard://us").await;
    assert_eq!(client.status("us").state, "idle", "not dialed before use");

    let url = origin.url(SITE, "/wg");
    assert_eq!(client.get(&url).await, (200, "ok:/wg".to_owned()));

    let rows = vpn.exchanges(1).await;
    assert_eq!((rows[0].url.as_str(), rows[0].tag.as_str()), (&*url, "us"));
    let status = client.status("us");
    assert_eq!((status.state, status.error.as_str()), ("up", ""));
    assert_eq!(status.endpoint, vpn.endpoint);
    assert!(status.last_handshake_secs.is_some(), "{status:?}");
    assert!(status.rx_bytes > 0 && status.tx_bytes > 0, "{status:?}");
}

#[tokio::test]
async fn names_are_resolved_inside_the_tunnel() {
    let vpn = Vpn::start(true).await;
    let origin = Origin::start().await;
    let client = Client::through(vec![vpn.tunnel("us")], "wireguard://us").await;

    let url = origin.url("inside.test", "/name");
    assert_eq!(client.get(&url).await, (200, "ok:/name".to_owned()));
    let asked = vpn.asked.lock().expect("names").clone();
    assert!(asked.iter().any(|name| name == "inside.test"), "{asked:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn large_bodies_arrive_whole_in_both_directions() {
    let vpn = Vpn::start(true).await;
    let origin = Origin::start().await;
    let client = Client::through(vec![vpn.tunnel("us")], "wireguard://us").await;

    let up = bulk(1);
    let sent = sha256(&up);
    let request = client.http.post(origin.url(SITE, "/bulk")).body(up);
    let answer = request.timeout(4 * IN_TIME).send().await.expect("answer");
    assert_eq!(answer.status(), 200);
    assert_eq!(answer.headers()["x-got"], sent.as_str());
    let down = answer.bytes().await.expect("body");
    assert_eq!((down.len(), sha256(&down)), (BULK, sha256(&bulk(2))));
}

#[tokio::test]
async fn a_dead_tunnel_is_skipped_for_the_next_one() {
    let vpn = Vpn::start(true).await;
    let origin = Origin::start().await;
    let client = Client::start().await;
    client.set_tunnels(vec![client.dead_tunnel().await, vpn.tunnel("us")]);
    client.set_upstream("wireguard://dead,us");

    let first = client.get(&origin.url(SITE, "/first")).await;
    assert_eq!(first, (200, "ok:/first".to_owned()));
    assert_eq!(client.status("dead").state, "down");

    // Another host needs a connection of its own. Trying the dead tunnel again would take
    // longer than this.
    let url = origin.url(OTHER_SITE, "/second");
    let second = timeout(Duration::from_secs(5), client.get(&url)).await;
    let second = second.expect("the dead tunnel is skipped");
    assert_eq!(second, (200, "ok:/second".to_owned()));
}

#[tokio::test]
async fn rotation_gives_each_host_one_tunnel() {
    let (us, jp) = (Vpn::start(true).await, Vpn::start(true).await);
    // A second port of the same host cannot reuse the connection to the first.
    let origins = [Origin::start().await, Origin::start().await];
    let tunnels = vec![us.tunnel("us"), jp.tunnel("jp")];
    let client = Client::through(tunnels, "wireguard://us,jp?mode=rotate").await;

    // Taking turns by request instead of by host would split both hosts.
    let requests = [(SITE, 0), (OTHER_SITE, 0), (OTHER_SITE, 1), (SITE, 1)];
    for (host, origin) in requests {
        let answer = client.get(&origins[origin].url(host, "/rotate")).await;
        assert_eq!(answer, (200, "ok:/rotate".to_owned()));
    }

    let (by_us, by_jp) = (us.hosts(2).await, jp.hosts(2).await);
    assert_eq!(by_us, [by_us[0]; 2], "one host stays on `us`");
    assert_eq!(by_jp, [by_jp[0]; 2], "one host stays on `jp`");
    assert_ne!(by_us, by_jp);
}

#[tokio::test]
async fn http_never_goes_around_a_dead_or_unknown_tunnel() {
    let client = Client::start().await;
    let origin = Origin::start().await;
    let get = async |path| client.get(&origin.url(Ipv4Addr::LOCALHOST, path)).await;
    assert_eq!(get("/direct").await, (200, "ok:/direct".to_owned()));

    client.set_upstream("wireguard://dead");
    assert_eq!(get("/no-tunnels-set").await.0, 502);

    client.set_tunnels(vec![client.dead_tunnel().await]);
    assert_eq!(get("/dead").await.0, 502);
    client.went_down("dead").await;

    client.set_upstream("wireguard://nosuch");
    assert_eq!(get("/unknown").await.0, 502);
    let err = client.traffic.check_upstream("wireguard://nosuch");
    let err = err.expect_err("unknown tunnel").to_string();
    assert!(err.contains("\"nosuch\""), "{err}");

    // Connections are accepted in order: a stray one would be counted before this.
    client.set_upstream("");
    assert_eq!(get("/direct-again").await.0, 200);
    assert_eq!(origin.connections(), 2, "only the direct requests");
}

#[tokio::test]
async fn the_bridge_wants_its_token() {
    let vpn = Vpn::start(false).await;
    let origin = Origin::start().await;
    let client = Client::through(vec![vpn.tunnel("us")], "wireguard://us").await;
    let bridge = client.bridge();
    let token = bridge.password().expect("token");

    let mut conn = log_in(&bridge, token).await;
    assert_eq!(read_array(&mut conn).await, [1, 0], "the token logs in");
    let site = SocketAddrV4::new(SITE, origin.port);
    let (code, _) = socks_request(&mut conn, CONNECT, site).await;
    assert_eq!(code, 0, "CONNECT");
    let request = format!("GET /bridge HTTP/1.1\r\nHost: {site}\r\n\r\n");
    conn.write_all(request.as_bytes()).await.expect("request");
    let answer = String::from_utf8(until_closed(&mut conn).await).expect("text");
    assert!(answer.ends_with("ok:/bridge"), "{answer}");

    let last = if token.ends_with('0') { "1" } else { "0" };
    let other = format!("{}{last}", &token[..token.len() - 1]);
    for wrong in [&other, &token[..token.len() - 1], "x"] {
        let mut conn = log_in(&bridge, wrong).await;
        let answer = until_closed(&mut conn).await;
        assert_ne!(answer.get(1), Some(&0), "{wrong:?} logs in: {answer:?}");
    }

    let addr = (Ipv4Addr::LOCALHOST, bridge.port().expect("port"));
    let mut conn = TcpStream::connect(addr).await.expect("connect");
    conn.write_all(&[5, 1, 0]).await.expect("greet");
    let answer = until_closed(&mut conn).await;
    assert_ne!(answer.get(1), Some(&0), "no login needed: {answer:?}");
}

#[tokio::test]
async fn the_bridge_relays_udp_for_the_port_that_asked_only() {
    let vpn = Vpn::start(false).await;
    let echo = Echo::start().await;
    let client = Client::through(vec![vpn.tunnel("us")], "wireguard://us").await;
    let bridge = client.bridge();
    let token = bridge.password().expect("token");
    let far = SocketAddrV4::new(UDP_SITE, echo.port);

    let mut control = log_in(&bridge, token).await;
    assert_eq!(read_array(&mut control).await, [1, 0]);
    let owner = Association::open(control).await;
    assert_eq!(*owner.relay.ip(), Ipv4Addr::LOCALHOST);
    let forged = build_socks5_udp_packet(*far.ip(), far.port(), b"forged").expect("packet");
    let relay = SocketAddr::V4(owner.relay);
    let stranger = send_from_new_socket(relay, &[forged.into()]).await;
    owner.send(far, b"mine").await;
    assert_eq!(owner.receive().await, (far, b"mine".to_vec()));
    assert_eq!(echo.settled().await, ["mine"]);
    let mut buf = [0u8; 64];
    let answer = timeout(QUIET, stranger.recv(&mut buf)).await;
    assert!(answer.is_err(), "the stranger got an answer");

    // Without a port anybody could send.
    let mut control = log_in(&bridge, token).await;
    assert_eq!(read_array(&mut control).await, [1, 0]);
    let unnamed = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    let (code, _) = socks_request(&mut control, UDP_ASSOCIATE, unnamed).await;
    assert_eq!(code, 1);
}

#[tokio::test]
async fn udp_of_apps_and_devices_goes_through_the_tunnel() {
    let vpn = Vpn::start(false).await;
    let echo = Echo::start().await;
    let client = Client::through(vec![vpn.tunnel("us")], "wireguard://us").await;
    let far = SocketAddrV4::new(UDP_SITE, echo.port);

    let app = client.udp_app().await;
    app.send(far, b"from an app").await;
    assert_eq!(app.receive().await, (far, b"from an app".to_vec()));

    let mut phone = Device::join(&client).await;
    phone.send(40_000, far, b"from a phone").await;
    let answer = phone.receive(40_000).await;
    assert_eq!(answer, (far, b"from a phone".to_vec()));
    assert_eq!(echo.seen(), ["from an app", "from a phone"]);
}

#[tokio::test]
async fn http3_replays_go_through_the_tunnel() {
    let vpn = Vpn::start(false).await;
    let origin = kage_quic::testing::spawn_origin(|req| {
        Response::new(Bytes::from(format!("h3:{}", req.uri.path())))
    });
    let client = Client::through(vec![vpn.tunnel("us")], "wireguard://us").await;

    let kinds = [
        (ReplayMode::Raw, None),
        #[cfg(feature = "browser-fingerprint")]
        (ReplayMode::Fingerprint, Some(quic_browser())),
    ];
    for (mode, profile) in kinds {
        let request = ReplayRequest {
            method: "GET".into(),
            url: format!("https://{SITE}:{}/replay", origin.port()),
            mode,
            http_version: Some(ReplayHttp::Http3),
            profile,
            ..ReplayRequest::default()
        };
        let answer = client.traffic.replay(request, None).await;
        let answer = answer.unwrap_or_else(|err| panic!("{mode:?}: {err}"));
        assert_eq!(answer.status, 200, "{mode:?}");
        assert_eq!(answer.http_version, ReplayHttp::Http3, "{mode:?}");
        assert_eq!(answer.body, b"h3:/replay", "{mode:?}");
    }
}

#[tokio::test]
async fn passed_through_quic_goes_through_the_tunnel() {
    let vpn = Vpn::start(false).await;
    let origin = kage_quic::testing::spawn_origin(|req| {
        Response::new(Bytes::from(format!("h3:{}", req.uri.path())))
    });
    let client = Client::through(vec![vpn.tunnel("us")], "wireguard://us").await;
    client.pass_through(SITE);
    let site = SocketAddrV4::new(SITE, origin.port());
    let reverse = client.quic_reverse(site).await;

    let conn = open_quic(reverse).await;
    let url = format!("https://{site}/opaque");
    let answer = timeout(IN_TIME, kage_quic::testing::h3_get(conn, &url)).await;
    let (status, body) = answer.expect("answer in time");
    assert_eq!((status, &body[..]), (200, &b"h3:/opaque"[..]));
    let recorded = client.traffic.count().expect("count");
    assert_eq!(recorded, 0, "relayed, not intercepted");
}

#[tokio::test]
async fn udp_never_goes_around_a_dead_tunnel() {
    let client = Client::start().await;
    let echo = Echo::start().await;
    let near = SocketAddrV4::new(Ipv4Addr::LOCALHOST, echo.port);
    let app = client.udp_app().await;
    app.send(near, b"direct").await;
    assert_eq!(app.receive().await, (near, b"direct".to_vec()));

    client.set_tunnels(vec![client.dead_tunnel().await]);
    client.set_upstream("wireguard://dead");
    app.send(near, b"leak").await;
    client.went_down("dead").await;

    client.set_upstream("");
    app.send(near, b"direct again").await;
    assert_eq!(app.receive().await, (near, b"direct again".to_vec()));
    assert_eq!(echo.settled().await, ["direct", "direct again"]);
}

#[tokio::test]
async fn passed_through_quic_never_goes_around_a_dead_tunnel() {
    let client = Client::start().await;
    let echo = Echo::start().await;
    client.pass_through(Ipv4Addr::LOCALHOST);
    let near = SocketAddrV4::new(Ipv4Addr::LOCALHOST, echo.port);
    let reverse = client.quic_reverse(near).await;

    // Relayed as it is, so the server sees the very datagrams of the client.
    let mut expected = quic_hello().await;
    let _direct = send_from_new_socket(reverse, &expected).await;
    let arrived = timeout(IN_TIME, async {
        while echo.seen().len() < expected.len() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    arrived.await.expect("the direct flow arrives");
    assert_eq!(echo.seen(), expected);

    client.set_tunnels(vec![client.dead_tunnel().await]);
    client.set_upstream("wireguard://dead");
    let _leak = send_from_new_socket(reverse, &quic_hello().await).await;
    client.went_down("dead").await;

    client.set_upstream("");
    let last = Bytes::from_static(b"direct again");
    let again = send_from_new_socket(reverse, std::slice::from_ref(&last)).await;
    let mut buf = [0u8; 64];
    let n = timeout(IN_TIME, again.recv(&mut buf)).await;
    assert_eq!(buf[..n.expect("in time").expect("receive")], last);
    expected.push(last);
    assert_eq!(echo.settled().await, expected);
}

#[tokio::test]
async fn intercepted_quic_does_not_fall_back_to_direct_tcp() {
    // A target that never answers QUIC, and on the same port one that hangs up on TLS.
    let (udp, tcp) = loop {
        let udp = udp_socket().await;
        let addr = udp.local_addr().expect("address");
        // Another process may hold the TCP port of that number.
        if let Ok(tcp) = TcpListener::bind(addr).await {
            break (udp, tcp);
        }
    };
    let client = Client::start().await;
    let target = v4(tcp.local_addr().expect("address"));
    let tcp = Origin::on(tcp);
    let reverse = client.quic_reverse(target).await;
    let mut datagram = [0u8; 2048];

    let flow = open_quic(reverse).await;
    let dialed = timeout(IN_TIME, udp.recv(&mut datagram)).await;
    dialed.expect("a QUIC dial").expect("receive");
    let ended = timeout(IN_TIME, flow.closed()).await;
    ended.expect("the flow ends");
    let direct = tcp.connections();
    assert!(direct > 0, "no TCP fallback");
    while timeout(QUIET, udp.recv(&mut datagram)).await.is_ok() {}

    client.set_tunnels(vec![client.dead_tunnel().await]);
    client.set_upstream("wireguard://dead");
    let flow = open_quic(reverse).await;
    let ended = timeout(IN_TIME, flow.closed()).await;
    ended.expect("the flow ends");
    client.went_down("dead").await;
    let leak = timeout(QUIET, udp.recv(&mut datagram)).await;
    assert!(leak.is_err(), "a QUIC dial past the tunnel");
    assert_eq!(tcp.connections(), direct, "a TCP fallback past the tunnel");
}

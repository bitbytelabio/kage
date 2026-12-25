//! Reverse QUIC listener: clients talk HTTP/3 to kage as if it were `target`; every flow goes
//! through the MITM proxy's [`kage_engine::Proxy::serve_quic`] (QUIC that is not interceptable
//! HTTP/3 is relayed to the target unchanged).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use kage_engine::{Headers, QuicClientIo, QuicOutcome, QuicResolveFn, UdpAssociation};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::socks5::normalize_bind_addr;
use crate::error::{Error, Result};
use crate::net::{DialError, Udp4ResolverFn};
use crate::store::Traffic;

/// A client session without datagrams for this long is dropped.
pub const DEFAULT_QUIC_REVERSE_IDLE: Duration = Duration::from_secs(60);
/// Maximum concurrent client UDP sessions tracked by a reverse QUIC listener.
const MAX_QUIC_REVERSE_SESSIONS: usize = 1024;
/// How long a flow whose tunnel did not open keeps dropping datagrams before it ends, so a
/// client that keeps sending does not dial the tunnel for each one.
pub(crate) const TUNNEL_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Settings of [`Traffic::start_quic_reverse`].
#[derive(Debug, Clone)]
pub struct QuicReverseConfig {
    /// UDP listen address, e.g. `127.0.0.1:4433`.
    pub listen: String,
    /// The origin clients reach through the listener (`https://host[:port]`).
    pub target: String,
}

pub(crate) struct QuicReverseServer {
    stop: CancellationToken,
    tasks: super::Tasks,
}

impl QuicReverseServer {
    pub(crate) fn close(&self) {
        self.stop.cancel();
    }
}

const FLOW_QUEUE_CAP: usize = 512;

struct Session {
    id: u64,
    tx: mpsc::Sender<Bytes>,
    last: Instant,
}

type Sessions = Arc<Mutex<HashMap<SocketAddr, Session>>>;

fn lock(s: &Sessions) -> std::sync::MutexGuard<'_, HashMap<SocketAddr, Session>> {
    s.lock().expect("QUIC reverse lock holders never panic")
}

/// `host:port` of an `https://` target URL.
fn target_authority(target: &str) -> Option<String> {
    let u = url::Url::parse(target.trim()).ok()?;
    if u.scheme() != "https" {
        return None;
    }
    let host = u.host_str()?;
    let port = u.port_or_known_default()?;
    Some(if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

impl Traffic {
    /// Starts the reverse QUIC listener; returns its bound address.
    pub async fn start_quic_reverse(self: &Arc<Self>, cfg: QuicReverseConfig) -> Result<String> {
        let listen_err = |source| Error::ListenQuicReverse {
            addr: cfg.listen.clone(),
            source,
        };
        let authority = target_authority(&cfg.target).ok_or_else(|| {
            listen_err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("target {:?} is not an https URL", cfg.target),
            ))
        })?;
        let sock = UdpSocket::bind(normalize_bind_addr(&cfg.listen))
            .await
            .map_err(listen_err)?;
        let local = sock.local_addr()?;
        let stop = CancellationToken::new();
        {
            let mut guard = self
                .quic_reverse
                .lock()
                .expect("QUIC reverse lock holders never panic");
            if guard.is_some() {
                return Err(Error::QuicReverseAlreadyRunning);
            }
            let srv = Arc::new(QuicReverseServer {
                stop: stop.clone(),
                tasks: super::Tasks::default(),
            });
            let sock = Arc::new(sock);
            srv.tasks.watch(&sock);
            srv.tasks.push(tokio::spawn(serve(
                Arc::clone(&self.proxy),
                Arc::downgrade(self),
                sock,
                local,
                authority,
                stop,
            )));
            *guard = Some(srv);
        }
        Ok(local.to_string())
    }

    /// Stops the QUIC reverse listener and waits until its address is free; `false` when none
    /// ran.
    pub async fn stop_quic_reverse(&self) -> bool {
        let Some(srv) = self
            .quic_reverse
            .lock()
            .expect("QUIC reverse lock holders never panic")
            .take()
        else {
            return false;
        };
        srv.close();
        srv.tasks.join().await;
        true
    }
}

async fn serve(
    proxy: Arc<kage_engine::Proxy>,
    t: std::sync::Weak<Traffic>,
    sock: Arc<UdpSocket>,
    local: SocketAddr,
    authority: String,
    stop: CancellationToken,
) {
    let sessions: Sessions = Arc::new(Mutex::new(HashMap::new()));
    let mut next_id = 1u64;
    let (out_tx, mut out_rx) = mpsc::channel::<(Bytes, SocketAddr)>(2048);
    let writer = Arc::clone(&sock);
    let writer_stop = stop.clone();
    tokio::spawn(async move {
        loop {
            let Some((b, to)) = (tokio::select! {
                biased;
                () = writer_stop.cancelled() => None,
                msg = out_rx.recv() => msg,
            }) else {
                return;
            };
            let _ = writer.send_to(&b, to).await;
        }
    });
    let mut buf = vec![0u8; 65_535];
    let mut sweep = tokio::time::interval(Duration::from_secs(5));
    loop {
        let (n, src) = tokio::select! {
            () = stop.cancelled() => {
                lock(&sessions).clear();
                return;
            }
            _ = sweep.tick() => {
                let now = Instant::now();
                lock(&sessions).retain(|_, s| now.duration_since(s.last) < DEFAULT_QUIC_REVERSE_IDLE);
                continue;
            }
            r = sock.recv_from(&mut buf) => match r {
                Ok(pair) => pair,
                Err(_) => continue,
            },
        };
        let d = Bytes::copy_from_slice(&buf[..n]);
        let mut map = lock(&sessions);
        if let Some(s) = map.get_mut(&src) {
            match s.tx.try_send(d.clone()) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {
                    s.last = Instant::now();
                    continue;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        if map.len() >= MAX_QUIC_REVERSE_SESSIONS {
            let now = Instant::now();
            map.retain(|_, s| now.duration_since(s.last) < DEFAULT_QUIC_REVERSE_IDLE);
            if map.len() >= MAX_QUIC_REVERSE_SESSIONS {
                continue;
            }
        }
        let (tx, rx) = mpsc::channel(FLOW_QUEUE_CAP);
        let _ = tx.try_send(d);
        let id = next_id;
        next_id = next_id.wrapping_add(1);
        map.insert(
            src,
            Session {
                id,
                tx,
                last: Instant::now(),
            },
        );
        drop(map);
        let out = out_tx.clone();
        let reply_sessions = Arc::clone(&sessions);
        let reply: Arc<dyn Fn(Bytes) + Send + Sync> = Arc::new(move |b| {
            if let Some(s) = lock(&reply_sessions).get_mut(&src).filter(|s| s.id == id) {
                s.last = Instant::now();
            }
            let _ = out.try_send((b, src));
        });
        let proxy = Arc::clone(&proxy);
        let authority = authority.clone();
        let sessions = Arc::clone(&sessions);
        let sess_stop = stop.clone();
        let t = t.clone();
        tokio::spawn(async move {
            let resolve = proxy.udp_resolver(authority.clone());
            let outcome = tokio::select! {
                biased;
                () = sess_stop.cancelled() => None,
                o = proxy.serve_quic(
                    src,
                    local,
                    authority.clone(),
                    Headers::new(),
                    Arc::clone(&resolve),
                    QuicClientIo {
                        rx,
                        tx: Arc::clone(&reply),
                    },
                ) => Some(o),
            };
            if let Some(QuicOutcome::Opaque { buffered, rx, sni }) = outcome {
                let resolved = tokio::select! {
                    biased;
                    () = sess_stop.cancelled() => None,
                    r = resolve() => r.ok(),
                };
                let via = t
                    .upgrade()
                    .map(|t| flow_upstream(&t, sni.as_deref(), &authority));
                if let (Some(addrs), Some(via)) = (resolved, via) {
                    let bind = |s: &UdpSocket| match t.upgrade() {
                        Some(t) => t.bind_upstream_udp(s),
                        None => Ok(()),
                    };
                    tokio::select! {
                        biased;
                        () = sess_stop.cancelled() => {}
                        () = relay_opaque(
                            &addrs,
                            buffered,
                            rx,
                            reply,
                            DEFAULT_QUIC_REVERSE_IDLE,
                            &bind,
                            via.as_ref(),
                        ) => {}
                    }
                }
            }
            let mut map = lock(&sessions);
            if map.get(&src).is_some_and(|s| s.id == id) {
                map.remove(&src);
            }
        });
    }
}

/// The tunnel a flow kage does not intercept goes through (`None`: direct), picked as for TCP:
/// by the client's TLS name when `authority` is an address, then by `authority`.
pub(crate) fn flow_upstream(t: &Traffic, sni: Option<&str>, authority: &str) -> Option<url::Url> {
    let name = sni
        .map(|s| s.trim_end_matches('.'))
        .filter(|s| !s.is_empty() && s.parse::<IpAddr>().is_err());
    match (name, authority.parse::<SocketAddr>()) {
        (Some(name), Ok(dst)) => {
            t.udp_upstream(&[format!("{name}:{}", dst.port()).as_str(), authority])
        }
        _ => t.udp_upstream(&[authority]),
    }
}

/// The upstream side of a flow to one address.
enum FlowUpstream {
    /// A connected socket and its receive buffer.
    Direct(UdpSocket, Vec<u8>),
    Tunnel(UdpAssociation, SocketAddr),
}

impl FlowUpstream {
    async fn send(&self, d: &[u8]) -> io::Result<()> {
        match self {
            Self::Direct(s, _) => s.send(d).await.map(drop),
            Self::Tunnel(a, target) => a.send_to(d, *target).await,
        }
    }

    /// The next datagram from the flow's address; an error ends the flow.
    async fn recv(&mut self) -> io::Result<Bytes> {
        match self {
            Self::Direct(s, buf) => {
                let n = s.recv(buf).await?;
                Ok(Bytes::copy_from_slice(&buf[..n]))
            }
            Self::Tunnel(a, target) => loop {
                let (d, from) = a.recv_from().await?;
                if from == *target {
                    return Ok(d);
                }
            },
        }
    }
}

/// Relays a flow kage does not intercept: `buffered` then `rx` to the first of `addrs`, and
/// replies back through `reply`, until neither side sent anything for `idle`. With `via` it goes
/// through that tunnel only: a tunnel that does not open or that dies ends the flow.
pub(crate) async fn relay_opaque(
    addrs: &[SocketAddr],
    buffered: Vec<Bytes>,
    mut rx: mpsc::Receiver<Bytes>,
    reply: Arc<dyn Fn(Bytes) + Send + Sync>,
    idle: Duration,
    bind: &(dyn Fn(&UdpSocket) -> std::io::Result<()> + Send + Sync),
    via: Option<&url::Url>,
) {
    let mut up = if let Some(url) = via {
        // A tunnel without an IPv6 address is common.
        let v4 = addrs.iter().find(|a| a.is_ipv4());
        let Some(target) = v4.or(addrs.first()).copied() else {
            return;
        };
        match UdpAssociation::open(url).await {
            Ok(a) => FlowUpstream::Tunnel(a, target),
            Err(err) => {
                tracing::debug!("[traffic] UDP flow to {target} dropped: {err}");
                tokio::time::sleep(TUNNEL_RETRY_DELAY).await;
                return;
            }
        }
    } else {
        let Some(target) = addrs.first().copied() else {
            return;
        };
        let local: SocketAddr = if target.is_ipv4() {
            ([0, 0, 0, 0], 0).into()
        } else {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let Ok(sock) = UdpSocket::bind(local).await else {
            return;
        };
        if crate::net_rules::binds_to_tun_if(target) && bind(&sock).is_err() {
            return;
        }
        if sock.connect(target).await.is_err() {
            return;
        }
        FlowUpstream::Direct(sock, vec![0u8; 65_535])
    };
    for d in buffered {
        let _ = up.send(&d).await;
    }
    loop {
        tokio::select! {
            d = rx.recv() => match d {
                Some(d) => { let _ = up.send(&d).await; }
                None => return,
            },
            r = up.recv() => match r {
                Ok(d) => reply(d),
                Err(_) => return,
            },
            () = tokio::time::sleep(idle) => return,
        }
    }
}

/// Where a UDP flow to `dst` may go: the configured resolver `dial` (its gate maps to
/// [`kage_engine::ProxyError::Blocked`]), else the proxy's UDP resolver.
pub(crate) fn flow_resolver(
    dial: Option<&Udp4ResolverFn>,
    proxy: &kage_engine::Proxy,
    dst: SocketAddrV4,
) -> QuicResolveFn {
    let Some(f) = dial.cloned() else {
        return proxy.udp_resolver(dst.to_string());
    };
    Arc::new(move || {
        let f = Arc::clone(&f);
        Box::pin(async move {
            match f(crate::net::CancellationToken::new(), dst.to_string()).await {
                Ok(addr) => Ok(vec![SocketAddr::V4(addr)]),
                Err(DialError::Blocked(code)) => Err(kage_engine::ProxyError::Blocked {
                    message: code.clone(),
                    code,
                }),
                Err(err) => Err(kage_engine::ProxyError::UpstreamDial(format!(
                    "dial udp {dst}: {err}"
                ))),
            }
        })
    })
}

/// A stand-in for the WireGuard upstream bridge.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use kage_engine::{decode_udp, encode_udp};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    use super::*;
    use crate::listener::socks5::{SOCKS5_REP_SUCCESS, write_socks5_reply};

    /// A documentation address (RFC 5737): only a tunnel ever answers from it.
    pub(crate) const FAR: &str = "198.51.100.7:9";

    pub(crate) struct FakeTunnel {
        pub(crate) url: url::Url,
        /// Associations opened so far.
        pub(crate) opened: Arc<AtomicUsize>,
        /// Ends the open associations.
        pub(crate) end: Arc<Notify>,
    }

    /// A SOCKS5 proxy that relays UDP and plays every destination itself: each datagram brings
    /// a stray from another address, then `answer`'s reply.
    pub(crate) async fn fake_tunnel(
        answer: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    ) -> FakeTunnel {
        let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = ln.local_addr().expect("addr");
        let tunnel = FakeTunnel {
            url: url::Url::parse(&format!("socks5h://{addr}#udp")).expect("url"),
            opened: Arc::default(),
            end: Arc::default(),
        };
        let (opened, end) = (Arc::clone(&tunnel.opened), Arc::clone(&tunnel.end));
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            while let Ok((mut ctl, _)) = ln.accept().await {
                let (opened, end) = (Arc::clone(&opened), Arc::clone(&end));
                let answer = Arc::clone(&answer);
                tokio::spawn(async move {
                    let mut greeting = [0u8; 4];
                    ctl.read_exact(&mut greeting).await.expect("greeting");
                    ctl.write_all(&[5, 0]).await.expect("no auth");
                    let mut request = [0u8; 10];
                    ctl.read_exact(&mut request).await.expect("request");
                    assert_eq!(request[1], 3, "UDP ASSOCIATE");
                    let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay");
                    let bound = relay.local_addr().expect("addr");
                    let ended = end.notified();
                    tokio::pin!(ended);
                    ended.as_mut().enable();
                    opened.fetch_add(1, Ordering::SeqCst);
                    write_socks5_reply(&mut ctl, SOCKS5_REP_SUCCESS, Some(bound))
                        .await
                        .expect("reply");
                    let serve = async {
                        let mut buf = vec![0u8; 65_535];
                        while let Ok((n, from)) = relay.recv_from(&mut buf).await {
                            let (dst, d) = decode_udp(&buf[..n]).expect("SOCKS5 UDP header");
                            let other = SocketAddr::new(dst.ip(), dst.port() ^ 1);
                            for reply in [encode_udp(other, b"stray"), encode_udp(dst, &answer(d))]
                            {
                                relay.send_to(&reply, from).await.expect("send");
                            }
                        }
                    };
                    tokio::select! {
                        () = serve => {}
                        () = ended => {}
                    }
                });
            }
        });
        tunnel
    }

    /// A tunnel that never opens.
    pub(crate) fn dead_tunnel() -> url::Url {
        url::Url::parse("socks5h://127.0.0.1:0#udp").expect("url")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::testing::{FAR, dead_tunnel, fake_tunnel};
    use super::*;

    const WAIT: Duration = Duration::from_secs(10);

    #[tokio::test]
    async fn opaque_flow_goes_through_its_tunnel() {
        let tunnel = fake_tunnel(<[u8]>::to_vec).await;
        let (tx, rx) = mpsc::channel(8);
        let (reply_tx, mut replies) = mpsc::unbounded_channel();
        let reply: Arc<dyn Fn(Bytes) + Send + Sync> = Arc::new(move |b| {
            let _ = reply_tx.send(b);
        });
        let url = tunnel.url.clone();
        let relay = tokio::spawn(async move {
            // The IPv4 address is used: a tunnel may have no IPv6 one.
            let addrs = ["[2001:db8::7]:9", FAR].map(|a| a.parse().expect("addr"));
            let buffered = vec![Bytes::from_static(b"one")];
            relay_opaque(&addrs, buffered, rx, reply, WAIT, &|_| Ok(()), Some(&url)).await;
        });
        for want in ["one", "two"] {
            let got = tokio::time::timeout(WAIT, replies.recv())
                .await
                .expect("in time");
            assert_eq!(got.as_deref(), Some(want.as_bytes()), "strays are ignored");
            tx.send(Bytes::from_static(b"two")).await.expect("flow");
        }
        tunnel.end.notify_waiters();
        tokio::time::timeout(WAIT, relay)
            .await
            .expect("the flow ends with its association")
            .expect("relay");
        assert_eq!(tunnel.opened.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn opaque_flow_with_a_dead_tunnel_is_dropped() {
        let target = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let addrs = [target.local_addr().expect("addr")];
        let (_tx, rx) = mpsc::channel(8);
        let buffered = vec![Bytes::from_static(b"secret")];
        let url = dead_tunnel();
        let relay = relay_opaque(
            &addrs,
            buffered,
            rx,
            Arc::new(|_| {}),
            WAIT,
            &|_| Ok(()),
            Some(&url),
        );
        tokio::time::timeout(WAIT, relay)
            .await
            .expect("the flow ends");
        let mut buf = [0u8; 16];
        assert!(
            target.try_recv(&mut buf).is_err(),
            "nothing went to the target directly"
        );
    }

    /// How a macOS TUN device runs: QUIC is relayed as is, but its TLS name still counts.
    #[tokio::test]
    async fn quic_that_may_not_be_intercepted_is_routed_by_its_tls_name() {
        let dir = std::env::temp_dir().join(format!("kage-quic-by-name-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        *tr.upstream.write().expect("upstream") = Some(dead_tunnel());
        tr.set_upstream_routes(&[crate::UpstreamRoute {
            hosts: "direct.test".to_owned(),
            proxy: "direct".to_owned(),
        }])
        .expect("routes");
        tr.proxy.set_allow_tunnel_h3(false);
        let target = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let bound = tr
            .start_quic_reverse(QuicReverseConfig {
                listen: "127.0.0.1:0".to_owned(),
                target: format!("https://{}", target.local_addr().expect("addr")),
            })
            .await
            .expect("start");
        let any = "127.0.0.1:0".parse().expect("addr");
        let endpoint = kage_quic::quinn::Endpoint::client(any).expect("endpoint");
        let to = bound.parse().expect("addr");
        let _flow = kage_quic::testing::connect(&endpoint, to, "direct.test", &[b"h3"]);
        let mut buf = [0u8; 2048];
        let n = tokio::time::timeout(WAIT, target.recv(&mut buf))
            .await
            .expect("the name's route is direct")
            .expect("recv");
        assert!(n >= 1200, "the client's hello as it is");
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn flows_pick_their_upstream_by_tls_name_then_address() {
        let dir = std::env::temp_dir().join(format!("kage-flow-upstream-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        assert_eq!(flow_upstream(&tr, None, FAR), None);
        *tr.upstream.write().expect("upstream") = Some(dead_tunnel());
        tr.set_upstream_routes(&["direct.test", "203.0.113.0/24"].map(|hosts| {
            crate::UpstreamRoute {
                hosts: hosts.to_owned(),
                proxy: "direct".to_owned(),
            }
        }))
        .expect("routes");
        for (sni, authority, tunneled) in [
            (None, FAR, true),
            (Some("direct.test."), FAR, false),
            (Some("other.test"), FAR, true),
            (None, "203.0.113.5:443", false),
            (Some("other.test"), "203.0.113.5:443", false),
            // A name kage dials itself is not overruled by the client's.
            (Some("direct.test"), "origin.test:443", true),
            // Nor is an address by another one.
            (Some("203.0.113.5"), FAR, true),
        ] {
            assert_eq!(
                flow_upstream(&tr, sni, authority).is_some(),
                tunneled,
                "{sni:?} {authority}"
            );
        }
        // An ordinary proxy carries no UDP.
        tr.set_upstream_proxy("socks5h://127.0.0.1:1080")
            .expect("upstream");
        assert_eq!(flow_upstream(&tr, None, FAR), None);
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

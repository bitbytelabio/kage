//! Dial and resolve hooks of the SOCKS5 and transparent listeners. An embedder injects its own
//! [`DialFn`] / [`Udp4ResolverFn`] (target gating, pinning); the defaults connect directly.

use std::future::Future as _;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use futures_util::future::BoxFuture;
use kage_scope::{AddrError, AddrProblem, GateError, Route, ScopeGate, split_host_port};
use tokio::net::TcpStream;
pub use tokio_util::sync::CancellationToken;

use crate::error::BoxError;

/// Bidirectional async stream returned by a [`DialFn`].
pub trait AsyncConn: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncConn for T {}

/// Boxed connection returned by a [`DialFn`].
pub type BoxConn = Box<dyn AsyncConn>;

/// Why a dial or resolve failed.
#[derive(Debug, thiserror::Error)]
pub enum DialError {
    /// The embedder's policy refused the target before dialing (SOCKS5 reply `0x02`).
    #[error("blocked by policy: {0}")]
    Blocked(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Other(BoxError),
}

/// Dial callback: `(cancel, network, "host:port")`.
pub type DialFn = Arc<
    dyn Fn(CancellationToken, String, String) -> BoxFuture<'static, Result<BoxConn, DialError>>
        + Send
        + Sync,
>;

/// Per-datagram IPv4 resolver callback: `(cancel, "host:port")`.
pub type Udp4ResolverFn = Arc<
    dyn Fn(CancellationToken, String) -> BoxFuture<'static, Result<SocketAddrV4, DialError>>
        + Send
        + Sync,
>;

/// Connect timeout of [`direct_dialer`] (`http.DefaultTransport`'s 30 s).
pub(crate) const DIRECT_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// The upstream proxy (and TLS policy for an `https://` proxy) a TCP target goes through.
pub type RouteFn =
    Arc<dyn Fn(&str) -> (Option<url::Url>, Arc<kage_engine::UpstreamTlsPolicy>) + Send + Sync>;

/// Adapts a [`DialFn`] into a `kage_engine::DirectTcpDialFn` so upstream proxy connects go
/// through custom transports (e.g. macOS `--tun` `IP_BOUND_IF` sockets).
fn as_direct_tcp(cancel: CancellationToken, direct: DialFn) -> kage_engine::DirectTcpDialFn {
    Arc::new(move |addr: String| {
        let cancel = cancel.clone();
        let direct = Arc::clone(&direct);
        Box::pin(async move {
            let conn = direct(cancel, "tcp".to_owned(), addr)
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok(Box::new(ConnIo(conn)) as kage_engine::BoxUpstreamIo)
        })
    })
}

/// A dialer honoring `--upstream`/`net.routes`: `direct` when `route` names no proxy, and uses
/// `direct` to reach the upstream proxy itself (preserving e.g. `IP_BOUND_IF` on macOS TUN).
pub fn routed_dialer(route: RouteFn, direct: DialFn) -> DialFn {
    Arc::new(
        move |cancel: CancellationToken, network: String, addr: String| {
            let (proxy, tls) = route(&addr);
            let Some(proxy) = proxy else {
                return direct(cancel, network, addr);
            };
            let direct_tcp = as_direct_tcp(cancel.clone(), Arc::clone(&direct));
            Box::pin(async move {
                tokio::select! {
                    () = cancel.cancelled() => Err(DialError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        format!("dial {addr}: cancelled"),
                    ))),
                    res = kage_engine::dial_upstream_with(Some(&proxy), &addr, &tls, Some(&direct_tcp)) => res
                        .map(|io| Box::new(io) as BoxConn)
                        .map_err(|e| DialError::Other(Box::new(e))),
                }
            })
        },
    )
}

/// Composes [`routed_dialer`] and [`gated_dialer`] safely: asks `gate` first (so pinned IPs
/// cannot be bypassed or re-resolved), then routes through `route` (sending pinned IPs to any
/// matching upstream proxy) or dials pinned IPs via `direct`, all under one deadline.
pub fn routed_gated_dialer(route: RouteFn, gate: Arc<dyn ScopeGate>, direct: DialFn) -> DialFn {
    Arc::new(
        move |cancel: CancellationToken, network: String, addr: String| {
            let route_fn = Arc::clone(&route);
            let gate = Arc::clone(&gate);
            let direct = Arc::clone(&direct);
            Box::pin(async move {
                let decision = tokio::select! {
                    () = cancel.cancelled() => return Err(DialError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        format!("dial {addr}: cancelled"),
                    ))),
                    res = gate.route(network.clone(), addr.clone()) => res.map_err(gate_dial_error)?,
                };
                let (proxy, tls) = route_fn(&addr);
                let direct_tcp = as_direct_tcp(cancel.clone(), Arc::clone(&direct));
                let deadline = tokio::time::Instant::now() + DIRECT_DIAL_TIMEOUT;
                match (decision, proxy) {
                    (Route::System, None) => direct(cancel, network, addr).await,
                    (Route::System, Some(proxy)) => tokio::select! {
                        () = cancel.cancelled() => Err(DialError::Io(io::Error::new(
                            io::ErrorKind::Interrupted,
                            format!("dial {addr}: cancelled"),
                        ))),
                        res = tokio::time::timeout_at(
                            deadline,
                            kage_engine::dial_upstream_with(Some(&proxy), &addr, &tls, Some(&direct_tcp)),
                        ) => match res {
                            Err(_) => Err(DialError::Io(io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("dial {addr}: timed out"),
                            ))),
                            Ok(Ok(io)) => Ok(Box::new(io) as BoxConn),
                            Ok(Err(e)) => Err(DialError::Other(Box::new(e))),
                        }
                    },
                    (Route::Pinned(ips), proxy) => {
                        let port = addr_port(&addr)?;
                        let mut last = None;
                        for &ip in &ips {
                            if (network == "tcp4" && !ip.is_ipv4())
                                || (network == "tcp6" && !ip.is_ipv6())
                            {
                                continue;
                            }
                            let target = SocketAddr::new(ip, port).to_string();
                            let fut = async {
                                if let Some(proxy) = &proxy {
                                    kage_engine::dial_upstream_with(
                                        Some(proxy),
                                        &target,
                                        &tls,
                                        Some(&direct_tcp),
                                    )
                                    .await
                                    .map(|io| Box::new(io) as BoxConn)
                                    .map_err(|e| DialError::Other(Box::new(e)))
                                } else {
                                    direct(cancel.clone(), network.clone(), target).await
                                }
                            };
                            match tokio::time::timeout_at(deadline, fut).await {
                                Err(_) => {
                                    return Err(DialError::Io(io::Error::new(
                                        io::ErrorKind::TimedOut,
                                        format!("dial {addr}: timed out"),
                                    )));
                                }
                                Ok(Ok(conn)) => return Ok(conn),
                                Ok(Err(err)) => last = Some(err),
                            }
                        }
                        Err(last.unwrap_or_else(|| {
                            DialError::Other(Box::new(AddrError {
                                problem: AddrProblem::NoSuitableAddress,
                                addr: joined_ips(&ips),
                            }))
                        }))
                    }
                }
            })
        },
    )
}

/// A dialer connecting straight to the target with a 30 s timeout.
pub fn direct_dialer() -> DialFn {
    Arc::new(
        |cancel: CancellationToken, _network: String, addr: String| {
            Box::pin(async move {
                let connect = tokio::time::timeout(DIRECT_DIAL_TIMEOUT, TcpStream::connect(&addr));
                tokio::select! {
                    () = cancel.cancelled() => Err(DialError::Io(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        format!("dial {addr}: cancelled"),
                    ))),
                    res = connect => match res {
                        Err(_) => Err(DialError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("dial {addr}: timed out"),
                        ))),
                        Ok(Ok(stream)) => Ok(Box::new(stream) as BoxConn),
                        Ok(Err(err)) => Err(DialError::Io(err)),
                    },
                }
            })
        },
    )
}

/// A resolver using the system resolver and taking the first IPv4 address.
pub fn system_udp4_resolver() -> Udp4ResolverFn {
    Arc::new(|cancel: CancellationToken, addr: String| {
        Box::pin(async move {
            let lookup = tokio::net::lookup_host(addr.clone());
            let addrs = tokio::select! {
                () = cancel.cancelled() => return Err(DialError::Io(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    format!("lookup {addr}: cancelled"),
                ))),
                res = lookup => res?,
            };
            for a in addrs {
                if let SocketAddr::V4(v4) = a {
                    return Ok(v4);
                }
                if let SocketAddr::V6(v6) = a
                    && let Some(ip4) = v6.ip().to_ipv4_mapped()
                {
                    return Ok(SocketAddrV4::new(ip4, v6.port()));
                }
            }
            Err(DialError::Other("no IPv4 address".into()))
        })
    })
}

fn gate_dial_error(err: GateError) -> DialError {
    match err {
        GateError::Blocked { code, .. } => DialError::Blocked(code),
        GateError::Other(e) => DialError::Other(e),
    }
}

/// The port of `addr` (`host:port` or `[v6]:port`).
fn addr_port(addr: &str) -> Result<u16, DialError> {
    let (_, port) = split_host_port(addr).map_err(|e| DialError::Other(Box::new(e)))?;
    port.parse::<u16>()
        .map_err(|e| DialError::Other(Box::new(e)))
}

fn joined_ips(ips: &[IpAddr]) -> String {
    ips.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// A dialer asking `gate` where each connection may go before dialing through `base`: a
/// refusal becomes [`DialError::Blocked`] with the gate's code; a pinned route dials only the
/// pinned addresses (of the family `tcp4`/`tcp6` asks for), in order, until one connects.
pub fn gated_dialer(gate: Arc<dyn ScopeGate>, base: DialFn) -> DialFn {
    Arc::new(
        move |cancel: CancellationToken, network: String, addr: String| {
            let gate = Arc::clone(&gate);
            let base = Arc::clone(&base);
            Box::pin(async move {
                let route = tokio::select! {
                    () = cancel.cancelled() => return Err(DialError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        format!("dial {addr}: cancelled"),
                    ))),
                    res = gate.route(network.clone(), addr.clone()) => res.map_err(gate_dial_error)?,
                };
                let ips = match route {
                    Route::System => return base(cancel, network, addr).await,
                    Route::Pinned(ips) => ips,
                };
                let port = addr_port(&addr)?;
                // Single deadline across all pinned IPs so multi-A/AAAA hosts cannot multiply timeout.
                let deadline = tokio::time::Instant::now() + DIRECT_DIAL_TIMEOUT;
                let mut last = None;
                for &ip in &ips {
                    if (network == "tcp4" && !ip.is_ipv4()) || (network == "tcp6" && !ip.is_ipv6())
                    {
                        continue;
                    }
                    let target = SocketAddr::new(ip, port).to_string();
                    match tokio::time::timeout_at(
                        deadline,
                        base(cancel.clone(), network.clone(), target),
                    )
                    .await
                    {
                        Err(_) => {
                            return Err(DialError::Io(io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("dial {addr}: timed out"),
                            )));
                        }
                        Ok(Ok(conn)) => return Ok(conn),
                        Ok(Err(err)) => last = Some(err),
                    }
                }
                Err(last.unwrap_or_else(|| {
                    DialError::Other(Box::new(AddrError {
                        problem: AddrProblem::NoSuitableAddress,
                        addr: joined_ips(&ips),
                    }))
                }))
            })
        },
    )
}

/// A UDP resolver asking `gate` where each datagram may go: a refusal becomes
/// [`DialError::Blocked`]; a pinned route yields its first IPv4 address; a system route uses
/// [`system_udp4_resolver`].
pub fn gated_udp4_resolver(gate: Arc<dyn ScopeGate>) -> Udp4ResolverFn {
    Arc::new(move |cancel: CancellationToken, addr: String| {
        let gate = Arc::clone(&gate);
        Box::pin(async move {
            let route = tokio::select! {
                () = cancel.cancelled() => return Err(DialError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    format!("lookup {addr}: cancelled"),
                ))),
                res = gate.route("udp4".to_owned(), addr.clone()) => res.map_err(gate_dial_error)?,
            };
            let ips = match route {
                Route::System => return system_udp4_resolver()(cancel, addr).await,
                Route::Pinned(ips) => ips,
            };
            let port = addr_port(&addr)?;
            ips.iter()
                .find_map(|ip| match ip {
                    IpAddr::V4(v4) => Some(SocketAddrV4::new(*v4, port)),
                    IpAddr::V6(_) => None,
                })
                .ok_or_else(|| {
                    DialError::Other(Box::new(AddrError {
                        problem: AddrProblem::NoIpv4Address,
                        addr: joined_ips(&ips),
                    }))
                })
        })
    })
}

/// A dialed connection as the upstream of a MITM-served tunnel.
pub(crate) struct ConnIo(pub(crate) BoxConn);

impl tokio::io::AsyncRead for ConnIo {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for ConnIo {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut *self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().0).poll_shutdown(cx)
    }
}

impl kage_engine::UpstreamIo for ConnIo {}

/// A tunnel's client stream that fails with `TimedOut` once no byte moved in either direction
/// for `idle`, so an idle keep-alive tunnel ends and frees its listener permit. Zero `idle`
/// never times out.
pub(crate) struct IdleIo<S> {
    inner: S,
    idle: Duration,
    last: tokio::time::Instant,
    /// One timer per direction ([`READ`], [`WRITE`]): split halves each register their own
    /// waker, so neither steals the other's wake-up.
    timers: Option<[Pin<Box<tokio::time::Sleep>>; 2]>,
}

const READ: usize = 0;
const WRITE: usize = 1;

impl<S> IdleIo<S> {
    pub(crate) fn new(inner: S, idle: Duration) -> Self {
        let last = tokio::time::Instant::now();
        let timers = (!idle.is_zero()).then(|| {
            [
                Box::pin(tokio::time::sleep_until(last + idle)),
                Box::pin(tokio::time::sleep_until(last + idle)),
            ]
        });
        Self {
            inner,
            idle,
            last,
            timers,
        }
    }

    /// Ready with the timeout error once the stream sat idle for `idle`, on `side`'s timer.
    /// The timer is re-armed lazily when it fires before the deadline, so I/O never resets it.
    fn poll_idle(&mut self, side: usize, cx: &mut Context<'_>) -> Poll<io::Error> {
        let (last, idle) = (self.last, self.idle);
        let Some(timers) = self.timers.as_mut() else {
            return Poll::Pending;
        };
        let timer = &mut timers[side];
        loop {
            ready!(timer.as_mut().poll(cx));
            let deadline = last + idle;
            if deadline <= tokio::time::Instant::now() {
                return Poll::Ready(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tunnel idle timeout",
                ));
            }
            timer.as_mut().reset(deadline);
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for IdleIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    this.last = tokio::time::Instant::now();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => this.poll_idle(READ, cx).map(Err),
        }
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for IdleIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.last = tokio::time::Instant::now();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => this.poll_idle(WRITE, cx).map(Err),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => this.poll_idle(WRITE, cx).map(Err),
            ready => ready,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Pending => this.poll_idle(WRITE, cx).map(Err),
            ready => ready,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn routed_dialer_uses_the_route_proxy() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let proxy_ln = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let proxy_addr = proxy_ln.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let (mut s, _) = proxy_ln.accept().await.expect("accept");
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).await.expect("read");
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .expect("reply");
            String::from_utf8_lossy(&got)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned()
        });
        let proxy = url::Url::parse(&format!("http://{proxy_addr}")).expect("url");
        let insecure = Arc::new(kage_engine::UpstreamTlsPolicy::insecure());
        let via = {
            let (p, t) = (proxy.clone(), Arc::clone(&insecure));
            routed_dialer(
                Arc::new(move |_: &str| (Some(p.clone()), Arc::clone(&t))),
                direct_dialer(),
            )
        };
        via(
            CancellationToken::new(),
            "tcp".into(),
            "example.test:443".into(),
        )
        .await
        .expect("dial through the route");
        assert_eq!(
            srv.await.expect("server"),
            "CONNECT example.test:443 HTTP/1.1"
        );
        // No route: straight to the target.
        let target = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let direct = routed_dialer(
            Arc::new(move |_: &str| (None, Arc::clone(&insecure))),
            direct_dialer(),
        );
        direct(
            CancellationToken::new(),
            "tcp".into(),
            target.local_addr().expect("addr").to_string(),
        )
        .await
        .expect("direct dial");
        target.accept().await.expect("accepted directly");
    }

    #[tokio::test]
    async fn split_idle_halves_each_time_out() {
        // The peer never reads nor writes: a read and a write both stay pending.
        let (a, _peer) = tokio::io::duplex(16);
        let io = IdleIo::new(a, Duration::from_millis(200));
        let (mut rd, mut wr) = tokio::io::split(io);
        let read = tokio::spawn(async move {
            let mut b = [0u8; 8];
            tokio::io::AsyncReadExt::read(&mut rd, &mut b).await
        });
        let write = tokio::spawn(async move {
            tokio::io::AsyncWriteExt::write_all(&mut wr, &[0u8; 1024]).await
        });
        let (r, w) = tokio::time::timeout(Duration::from_secs(1), async {
            (read.await.unwrap(), write.await.unwrap())
        })
        .await
        .expect("both halves time out");
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(w.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn system_udp4_resolver_returns_literal_ipv4() {
        let r = system_udp4_resolver();
        let got = r(CancellationToken::new(), "127.0.0.1:53".to_owned())
            .await
            .unwrap();
        assert_eq!(got, "127.0.0.1:53".parse::<SocketAddrV4>().unwrap());
    }

    #[tokio::test]
    async fn direct_dialer_reports_cancellation() {
        let d = direct_dialer();
        let cancel = CancellationToken::new();
        cancel.cancel();
        // 192.0.2.1 (TEST-NET-1) never answers, so only the cancel can end the dial.
        let res = d(cancel, "tcp".to_owned(), "192.0.2.1:9".to_owned()).await;
        assert!(res.is_err());
    }

    /// Answers every route with the same decision; `Err(code)` is a refusal.
    struct FixedGate(Result<Route, String>);

    impl ScopeGate for FixedGate {
        fn route(
            &self,
            _network: String,
            _addr: String,
        ) -> BoxFuture<'static, Result<Route, GateError>> {
            let res = self.0.clone().map_err(|code| GateError::Blocked {
                message: code.clone(),
                code,
            });
            Box::pin(async move { res })
        }
    }

    /// A base dialer recording each address it is asked to dial.
    fn recording_dialer(dialed: Arc<std::sync::Mutex<Vec<String>>>) -> DialFn {
        Arc::new(move |_cancel, _network, addr| {
            let dialed = Arc::clone(&dialed);
            Box::pin(async move {
                dialed.lock().expect("dialed lock").push(addr);
                Ok(Box::new(tokio::io::duplex(64).0) as BoxConn)
            })
        })
    }

    #[tokio::test]
    async fn gated_dialer_dials_only_pinned_addresses() {
        let dialed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let gate = Arc::new(FixedGate(Ok(Route::Pinned(vec![
            "203.0.113.7".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ]))));
        let d = gated_dialer(gate, recording_dialer(Arc::clone(&dialed)));
        let res = d(
            CancellationToken::new(),
            "tcp4".to_owned(),
            "app.example:443".to_owned(),
        )
        .await;
        assert!(res.is_ok());
        assert_eq!(*dialed.lock().unwrap(), vec!["203.0.113.7:443".to_owned()]);
    }

    #[tokio::test]
    async fn gated_dialer_maps_refusal_to_blocked() {
        let dialed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let gate = Arc::new(FixedGate(Err("TARGET_RULE_BLOCKED".to_owned())));
        let d = gated_dialer(gate, recording_dialer(Arc::clone(&dialed)));
        let res = d(
            CancellationToken::new(),
            "tcp".to_owned(),
            "blocked.example:443".to_owned(),
        )
        .await;
        assert!(
            matches!(&res, Err(DialError::Blocked(code)) if code == "TARGET_RULE_BLOCKED"),
            "{:?}",
            res.err()
        );
        assert!(dialed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn gated_udp4_resolver_returns_first_pinned_ipv4() {
        let gate = Arc::new(FixedGate(Ok(Route::Pinned(vec![
            "2001:db8::1".parse().unwrap(),
            "203.0.113.55".parse().unwrap(),
        ]))));
        let r = gated_udp4_resolver(gate);
        let got = r(CancellationToken::new(), "ok.example:5353".to_owned())
            .await
            .unwrap();
        assert_eq!(got, "203.0.113.55:5353".parse::<SocketAddrV4>().unwrap());
    }
}

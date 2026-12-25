//! The loopback SOCKS5 server in front of the tunnels: CONNECT and UDP ASSOCIATE.
//!
//! The username `MODE~HOSTHASH~NAMES` picks the tunnels, the password is a random token: only
//! this process knows it, so no other local user can send through the operator's VPN.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{debug, error};

use super::tunnel::{DialError, Health, Tunnel, WgStream};
use super::{Mode, Spec, Tunnels, no_route};
use crate::error::WireGuardError;
use crate::listener::socks5::{
    SOCKS5_AUTH_NO_ACCEPT, SOCKS5_AUTH_USER_PASS, SOCKS5_CMD_UDP_ASSOCIATE,
    SOCKS5_REP_CONNECTION_REFUSED, SOCKS5_REP_GENERAL_FAILURE, SOCKS5_REP_HOST_UNREACHABLE,
    SOCKS5_REP_NETWORK_UNREACHABLE, SOCKS5_REP_SUCCESS, SOCKS5_REP_TTL_EXPIRED,
    SOCKS5_USER_PASS_VER, SOCKS5_VERSION, read_socks5_request, write_socks5_reply,
};
use crate::store::host_only;

/// Connections served at once; more are refused.
const MAX_CONNECTIONS: usize = 512;
/// Connections that have not authenticated yet; more wait to be accepted. They have a limit of
/// their own, so that a local process without the token cannot use up [`MAX_CONNECTIONS`].
const MAX_UNAUTHENTICATED: usize = 512;
/// Clients are in this process and log in at once.
const AUTH_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a target may stay silent after the client closed its side.
const HALF_CLOSED_LIMIT: Duration = Duration::from_secs(120);
const RELAY_BUF: usize = 64 * 1024;
const MAX_DATAGRAM: usize = 65535;
/// Hosts whose tunnel is remembered in rotate mode; past this all are assigned anew.
const MAX_HOSTS: usize = 4096;

/// The running bridge; dropping it ends its listener and every connection.
pub(super) struct Bridge {
    port: u16,
    token: String,
    _stop: DropGuard,
}

impl Bridge {
    /// Binds a loopback port and serves it on the current Tokio runtime.
    pub(super) fn start(tunnels: Arc<Tunnels>) -> Result<Self, WireGuardError> {
        let rt = tokio::runtime::Handle::try_current()
            .map_err(|e| WireGuardError::Bridge(io::Error::other(e)))?;
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw)
            .map_err(|e| WireGuardError::Bridge(io::Error::other(e.to_string())))?;
        let token = hex::encode(raw);
        let (listener, port) = bind().map_err(WireGuardError::Bridge)?;
        let shared = Arc::new(Shared {
            token: token.clone(),
            tunnels,
            rotation: Mutex::default(),
            slots: Semaphore::new(MAX_CONNECTIONS),
        });
        let stop = CancellationToken::new();
        rt.spawn(serve(listener, shared, stop.clone()));
        Ok(Self {
            port,
            token,
            _stop: stop.drop_guard(),
        })
    }

    /// The proxy URL that reaches the tunnels of `spec` for `target`.
    pub(super) fn url(&self, spec: &Spec<'_>, target: &str) -> url::Url {
        let (mode, host) = match spec.mode {
            Mode::Failover => ("failover", String::new()),
            Mode::Rotate => ("rotate", host_hash(target)),
        };
        let raw = format!(
            "socks5h://{mode}~{host}~{}:{}@127.0.0.1:{}#udp",
            spec.names, self.token, self.port
        );
        url::Url::parse(&raw).unwrap_or_else(|_| no_route())
    }
}

fn bind() -> io::Result<(TcpListener, u16)> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    Ok((TcpListener::from_std(listener)?, port))
}

/// 8 hex digits standing for the host of `target` (`host:port` or a URL).
fn host_hash(target: &str) -> String {
    let url = url::Url::parse(target).ok();
    // `example.com:443` parses as a URL too, with the scheme `example.com` and no host.
    let host = match url.as_ref().and_then(url::Url::host_str) {
        Some(h) => h.trim_matches(['[', ']']).to_ascii_lowercase(),
        None => host_only(target),
    };
    hex::encode(&Sha256::digest(host)[..4])
}

struct Shared {
    token: String,
    tunnels: Arc<Tunnels>,
    rotation: Mutex<Rotation>,
    /// One permit per authenticated connection.
    slots: Semaphore,
}

async fn serve(listener: TcpListener, shared: Arc<Shared>, stop: CancellationToken) {
    let logins = Arc::new(Semaphore::new(MAX_UNAUTHENTICATED));
    loop {
        let accepted = tokio::select! {
            () = stop.cancelled() => return,
            res = async {
                let login = Arc::clone(&logins).acquire_owned().await;
                (login.expect("never closed"), listener.accept().await)
            } => res,
        };
        let (login, client) = match accepted {
            (login, Ok((client, _))) => (login, client),
            (_, Err(err)) => {
                error!(err = %err, "[traffic/wireguard] upstream bridge accept error");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let (shared, stop) = (Arc::clone(&shared), stop.clone());
        tokio::spawn(async move {
            tokio::select! {
                () = stop.cancelled() => {}
                () = handle(&shared, client, login) => {}
            }
        });
    }
}

/// `login` is held until the client has authenticated.
async fn handle(shared: &Shared, mut client: TcpStream, login: OwnedSemaphorePermit) {
    let _ = client.set_nodelay(true);
    let Ok(Some(choice)) =
        tokio::time::timeout(AUTH_TIMEOUT, authenticate(&mut client, &shared.token)).await
    else {
        return;
    };
    drop(login);
    let slot = shared.slots.try_acquire();
    let request = read_socks5_request(&mut client, true);
    let Ok((cmd, _, host, port, rep)) = tokio::time::timeout(REQUEST_TIMEOUT, request).await else {
        return;
    };
    let served = match u16::try_from(port) {
        _ if rep != SOCKS5_REP_SUCCESS => Err(rep),
        _ if slot.is_err() => {
            debug!("[traffic/wireguard] too many upstream connections, refused");
            Err(SOCKS5_REP_GENERAL_FAILURE)
        }
        // Without the client's port any local process could send through the association.
        Err(_) | Ok(0) => Err(SOCKS5_REP_GENERAL_FAILURE),
        Ok(port) if cmd == SOCKS5_CMD_UDP_ASSOCIATE => {
            relay_udp(shared, &choice, &mut client, port).await
        }
        Ok(port) => relay_tcp(shared, &choice, &mut client, &host, port).await,
    };
    if let Err(rep) = served {
        let _ = write_socks5_reply(&mut client, rep, None).await;
    }
}

/// Requires username/password authentication with the bridge's token. `None`: refused.
async fn authenticate<S>(conn: &mut S, token: &str) -> Option<Choice>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut hdr = [0u8; 2];
    conn.read_exact(&mut hdr).await.ok()?;
    if hdr[0] != SOCKS5_VERSION {
        return None;
    }
    let mut methods = vec![0u8; usize::from(hdr[1])];
    conn.read_exact(&mut methods).await.ok()?;
    if !methods.contains(&SOCKS5_AUTH_USER_PASS) {
        let _ = conn
            .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPT])
            .await;
        return None;
    }
    conn.write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_USER_PASS])
        .await
        .ok()?;

    let mut head = [0u8; 2];
    conn.read_exact(&mut head).await.ok()?;
    if head[0] != SOCKS5_USER_PASS_VER {
        return None;
    }
    let mut user = vec![0u8; usize::from(head[1])];
    conn.read_exact(&mut user).await.ok()?;
    let mut len = [0u8; 1];
    conn.read_exact(&mut len).await.ok()?;
    let mut pass = vec![0u8; usize::from(len[0])];
    conn.read_exact(&mut pass).await.ok()?;

    let choice = same_bytes(&pass, token.as_bytes())
        .then(|| Choice::parse(&user))
        .flatten();
    let status = u8::from(choice.is_none());
    conn.write_all(&[SOCKS5_USER_PASS_VER, status]).await.ok()?;
    choice
}

/// Equality in a time that does not tell where the first difference is.
fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// The tunnels a client asks for in its username, `MODE~HOSTHASH~NAMES`.
#[derive(Debug, PartialEq, Eq)]
struct Choice {
    /// Comma-joined, in order.
    names: String,
    /// The host hash in rotate mode; `None` is failover.
    host: Option<u32>,
}

impl Choice {
    fn parse(user: &[u8]) -> Option<Self> {
        let mut parts = std::str::from_utf8(user).ok()?.splitn(3, '~');
        let (mode, host, names) = (parts.next()?, parts.next()?, parts.next()?);
        let host = match mode {
            "failover" => None,
            "rotate" => Some(u32::from_str_radix(host, 16).ok()?),
            _ => return None,
        };
        Some(Self {
            names: names.to_owned(),
            host,
        })
    }
}

/// Which tunnel each host of a rotate group uses, by its index in the group.
#[derive(Default)]
struct Rotation {
    groups: HashMap<String, Group>,
}

#[derive(Default)]
struct Group {
    /// The index whose turn it is.
    next: usize,
    hosts: HashMap<u32, usize>,
}

impl Rotation {
    /// The tunnel of `host`: the one it has while that is ready or none is, else the next ready
    /// one in turn, which it keeps.
    fn assign(&mut self, names: &str, host: u32, health: &[Option<Health>]) -> usize {
        let ready = |i: usize| health[i] == Some(Health::Ready);
        let held = self
            .groups
            .get(names)
            .and_then(|g| g.hosts.get(&host))
            .copied();
        if let Some(i) = held
            && (ready(i) || !health.contains(&Some(Health::Ready)))
        {
            return i;
        }
        if held.is_none() && self.groups.values().map(|g| g.hosts.len()).sum::<usize>() >= MAX_HOSTS
        {
            self.groups.clear();
        }
        let group = self.groups.entry(names.to_owned()).or_default();
        let turn = group.next % health.len();
        let i = (turn..health.len())
            .chain(0..turn)
            .find(|&i| ready(i))
            .unwrap_or(turn);
        group.next = i + 1;
        group.hosts.insert(host, i);
        i
    }

    fn store(&mut self, names: &str, host: u32, tunnel: usize) {
        if let Some(group) = self.groups.get_mut(names) {
            group.hosts.insert(host, tunnel);
        }
    }
}

/// The indexes of a group in the order to try them: the ready tunnels from `start` on, wrapping
/// around, then the others the same way. `None` is a tunnel that is not configured.
fn order(health: &[Option<Health>], start: usize) -> Vec<usize> {
    let known = |ready: bool| {
        (start..health.len())
            .chain(0..start)
            .filter(move |&i| health[i].is_some_and(|h| (h == Health::Ready) == ready))
    };
    known(true).chain(known(false)).collect()
}

impl Shared {
    /// The tunnels to try for `choice`, in order, each with its index in the group, and the
    /// index the host is assigned to. While one of them is ready, broken ones that are due for
    /// it are probed in the background.
    fn candidates(&self, choice: &Choice) -> (usize, Vec<(usize, Arc<Tunnel>)>) {
        let group: Vec<Option<Arc<Tunnel>>> = {
            let tunnels = self.tunnels.read().unwrap_or_else(|e| e.into_inner());
            choice
                .names
                .split(',')
                .map(|name| tunnels.get(name).cloned())
                .collect()
        };
        let health: Vec<Option<Health>> = group
            .iter()
            .map(|t| t.as_ref().map(|t| t.health()))
            .collect();
        if health.contains(&Some(Health::Ready)) {
            for (tunnel, health) in group.iter().flatten().zip(health.iter().flatten()) {
                if *health == Health::Probe {
                    tunnel.probe();
                }
            }
        }
        let start = match choice.host {
            Some(host) => self
                .rotation
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .assign(&choice.names, host, &health),
            None => 0,
        };
        let tunnels = order(&health, start)
            .into_iter()
            .filter_map(|i| Some((i, group[i].clone()?)))
            .collect();
        (start, tunnels)
    }

    /// Runs `dial` on the tunnels of `choice` until one is not down; the error is the SOCKS5
    /// reply. A target that fails through a working tunnel is not tried through another one.
    async fn dial<T, F>(&self, choice: &Choice, dial: impl Fn(Arc<Tunnel>) -> F) -> Result<T, u8>
    where
        F: Future<Output = Result<T, DialError>>,
    {
        let (assigned, tunnels) = self.candidates(choice);
        let mut rep = SOCKS5_REP_GENERAL_FAILURE;
        for (i, tunnel) in tunnels {
            let err = match dial(tunnel).await {
                Ok(conn) => {
                    if let Some(host) = choice.host
                        && i != assigned
                    {
                        self.rotation
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .store(&choice.names, host, i);
                    }
                    return Ok(conn);
                }
                Err(err) => err,
            };
            let why;
            (rep, why) = refusal(&err);
            debug!(names = %choice.names, tried = i, why, "[traffic/wireguard] upstream dial failed");
            if !matches!(err, DialError::Down(_)) {
                break;
            }
        }
        Err(rep)
    }
}

/// The SOCKS5 reply and the reason of a failed dial.
fn refusal(err: &DialError) -> (u8, &str) {
    match err {
        DialError::Down(why) | DialError::NotResolved(why) => (SOCKS5_REP_HOST_UNREACHABLE, why),
        DialError::Unreachable(why) => (SOCKS5_REP_NETWORK_UNREACHABLE, why),
        DialError::Refused => (SOCKS5_REP_CONNECTION_REFUSED, "connection refused"),
        DialError::Timeout => (SOCKS5_REP_TTL_EXPIRED, "timed out"),
    }
}

/// Connects to `host` through `tunnel`, trying its next address when one refuses.
async fn connect(tunnel: Arc<Tunnel>, host: &str, port: u16) -> Result<WgStream, DialError> {
    let mut last = DialError::NotResolved("the name has no address".to_owned());
    for ip in tunnel.resolve(host).await? {
        match tunnel.connect(ip, port).await {
            Err(DialError::Refused) => last = DialError::Refused,
            res => return res,
        }
    }
    Err(last)
}

/// Serves a CONNECT until both directions end; `Err` is the reply that refuses it.
async fn relay_tcp(
    shared: &Shared,
    choice: &Choice,
    client: &mut TcpStream,
    host: &str,
    port: u16,
) -> Result<(), u8> {
    let upstream = shared
        .dial(choice, |tunnel| connect(tunnel, host, port))
        .await?;
    if write_socks5_reply(client, SOCKS5_REP_SUCCESS, None)
        .await
        .is_ok()
    {
        let mut upstream = TargetSide {
            io: upstream,
            limit: HALF_CLOSED_LIMIT,
            silence: None,
        };
        let relayed =
            tokio::io::copy_bidirectional_with_sizes(client, &mut upstream, RELAY_BUF, RELAY_BUF)
                .await;
        if relayed.is_err() {
            // A reset, not an end: a body without a length would pass as complete.
            let _ = client.set_zero_linger();
        }
    }
    Ok(())
}

/// The target's side of a relay. Once the client closed its own side it fails when the target
/// stays silent for `limit`: one that never closes would hold the relay forever.
struct TargetSide<S> {
    io: S,
    limit: Duration,
    /// Runs from the moment the client closed.
    silence: Option<Pin<Box<Sleep>>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for TargetSide<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        let limit = self.limit;
        if let Some(silence) = &mut self.silence {
            if read.is_ready() {
                silence.as_mut().reset(Instant::now() + limit);
            } else if silence.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
        }
        read
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TargetSide<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let limit = self.limit;
        self.silence
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Serves a UDP ASSOCIATE for the client's socket on `port` until its control connection closes
/// or the tunnel stops; `Err` is the reply that refuses it.
async fn relay_udp(
    shared: &Shared,
    choice: &Choice,
    client: &mut TcpStream,
    port: u16,
) -> Result<(), u8> {
    let udp = shared
        .dial(choice, |tunnel| async move { tunnel.udp().await })
        .await?;
    let failed = |err: io::Error| {
        error!(err = %err, "[traffic/wireguard] upstream UDP relay failed");
        SOCKS5_REP_GENERAL_FAILURE
    };
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(failed)?;
    let bound = relay.local_addr().map_err(failed)?;
    if write_socks5_reply(client, SOCKS5_REP_SUCCESS, Some(bound))
        .await
        .is_err()
    {
        return Ok(());
    }

    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let to_tunnel = async {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        while let Ok((n, from)) = relay.recv_from(&mut buf).await {
            if from == peer
                && let Some((dst, payload)) = kage_engine::decode_udp(&buf[..n])
            {
                udp.send_to(payload, dst);
            }
        }
    };
    let to_client = async {
        let mut buf = Vec::new();
        while let Ok(src) = udp.recv_from(&mut buf).await {
            // One that does not fit is lost, as UDP allows.
            let _ = relay
                .send_to(&kage_engine::encode_udp(src, &buf), peer)
                .await;
        }
    };
    let control = async {
        let mut buf = [0u8; 64];
        while client.read(&mut buf).await.is_ok_and(|n| n > 0) {}
    };
    tokio::select! {
        () = to_tunnel => {}
        () = to_client => {}
        () = control => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "00112233445566778899aabbccddeeff";
    const READY: Option<Health> = Some(Health::Ready);
    const DOWN: Option<Health> = Some(Health::Down);
    const PROBE: Option<Health> = Some(Health::Probe);

    /// Runs the handshake `sent` against the bridge: what it accepted and what it answered.
    async fn handshake(sent: &[u8]) -> (Option<Choice>, Vec<u8>) {
        let (mut client, mut server) = tokio::io::duplex(1024);
        client.write_all(sent).await.unwrap();
        client.shutdown().await.unwrap();
        let choice = authenticate(&mut server, TOKEN).await;
        drop(server);
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        (choice, answer)
    }

    fn login(user: &str, pass: &str) -> Vec<u8> {
        let mut out = vec![5, 2, 0, 2, 1, user.len() as u8];
        out.extend_from_slice(user.as_bytes());
        out.push(pass.len() as u8);
        out.extend_from_slice(pass.as_bytes());
        out
    }

    #[tokio::test]
    async fn only_the_token_authenticates() {
        let (choice, answer) = handshake(&login("rotate~0000002a~us,jp", TOKEN)).await;
        assert_eq!(
            choice,
            Some(Choice {
                names: "us,jp".into(),
                host: Some(42),
            })
        );
        assert_eq!(answer, [5, 2, 1, 0]);

        let wrong = TOKEN.replace("ff", "fe");
        for pass in [wrong.as_str(), "", &TOKEN[..31]] {
            let (choice, answer) = handshake(&login("failover~~us", pass)).await;
            assert_eq!(choice, None, "{pass:?}");
            assert_eq!(answer, [5, 2, 1, 1], "{pass:?}");
        }
        for user in ["us", "rotate~~us", "rotate~zz~us", "other~~us"] {
            let (choice, answer) = handshake(&login(user, TOKEN)).await;
            assert_eq!(choice, None, "{user:?}");
            assert_eq!(answer, [5, 2, 1, 1], "{user:?}");
        }
    }

    #[tokio::test]
    async fn a_client_without_a_login_is_refused() {
        assert_eq!(handshake(&[5, 1, 0]).await, (None, vec![5, 0xFF]));
        assert_eq!(handshake(b"GET / HTTP/1.1\r\n\r\n").await, (None, vec![]));
    }

    #[tokio::test]
    async fn a_target_may_be_silent_until_the_client_closes() {
        let (io, mut target) = tokio::io::duplex(64);
        let limit = Duration::from_millis(200);
        let mut side = TargetSide {
            io,
            limit,
            silence: None,
        };
        let mut buf = [0u8; 8];
        let open = tokio::time::timeout(limit * 2, side.read(&mut buf)).await;
        assert!(open.is_err(), "both sides are open: no limit");

        side.shutdown().await.unwrap();
        for _ in 0..3 {
            tokio::time::sleep(limit / 2).await;
            target.write_all(b"more").await.unwrap();
            assert_eq!(side.read(&mut buf).await.unwrap(), 4, "it still answers");
        }
        let end = side.read(&mut buf).await.unwrap_err();
        assert_eq!(end.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn ready_tunnels_are_tried_first_and_the_others_after() {
        assert_eq!(order(&[READY, READY], 0), [0, 1]);
        assert_eq!(order(&[DOWN, READY, PROBE, READY], 0), [1, 3, 0, 2]);
        assert_eq!(order(&[READY, DOWN, READY], 1), [2, 0, 1]);
        assert_eq!(order(&[DOWN, PROBE], 0), [0, 1], "all down: each in order");
        assert_eq!(order(&[None, DOWN, READY], 0), [2, 1]);
        assert!(order(&[None], 0).is_empty());
    }

    #[test]
    fn rotation_spreads_hosts_and_keeps_them() {
        let mut r = Rotation::default();
        let up = [READY, READY, READY];
        let first: Vec<usize> = (0..6).map(|h| r.assign("a,b,c", h, &up)).collect();
        assert_eq!(first, [0, 1, 2, 0, 1, 2]);
        let again: Vec<usize> = (0..6).map(|h| r.assign("a,b,c", h, &up)).collect();
        assert_eq!(again, first);
        assert_eq!(r.assign("b,a", 4, &up[..2]), 0, "a group of its own");
    }

    #[test]
    fn rotation_moves_the_hosts_of_a_broken_tunnel() {
        let mut r = Rotation::default();
        let up = [READY, READY, READY];
        for h in 0..6 {
            r.assign("a,b,c", h, &up);
        }
        let b_down = [READY, DOWN, READY];
        // Hosts 1 and 4 were on `b`: they spread over the others.
        assert_eq!(r.assign("a,b,c", 1, &b_down), 0);
        assert_eq!(r.assign("a,b,c", 4, &b_down), 2);
        assert_eq!(r.assign("a,b,c", 0, &b_down), 0);
        assert_eq!(r.assign("a,b,c", 4, &up), 2, "they stay when `b` is back");
        // Nothing to move to: the host keeps its tunnel.
        assert_eq!(r.assign("a,b,c", 4, &[DOWN, PROBE, DOWN]), 2);
        r.store("a,b,c", 4, 1);
        assert_eq!(r.assign("a,b,c", 4, &up), 1);
        // A tunnel that is not configured never gets a host while another is ready.
        assert_eq!(r.assign("x,y", 9, &[None, READY]), 1);
    }

    #[test]
    fn rotation_forgets_hosts_past_its_limit() {
        let mut r = Rotation::default();
        for h in 0..=MAX_HOSTS as u32 {
            r.assign("a,b", h, &[READY, READY]);
        }
        assert_eq!(r.groups["a,b"].hosts.len(), 1);
    }

    #[test]
    fn a_host_hashes_the_same_in_every_target_form() {
        let hash = host_hash("example.com:443");
        assert_eq!(hash.len(), 8);
        for same in [
            "EXAMPLE.com:8443",
            "example.com",
            "https://Example.com/a?b=c:1",
            "udp://EXAMPLE.com:53",
        ] {
            assert_eq!(host_hash(same), hash, "{same}");
        }
        assert_ne!(host_hash("example.org:443"), hash);
        assert_eq!(host_hash("[::1]:443"), host_hash("https://[::1]/"));
        assert_ne!(host_hash("192.0.2.1:443"), host_hash("192.0.2.2:443"));
    }
}

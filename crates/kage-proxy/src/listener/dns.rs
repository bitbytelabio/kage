//! DNS mode: a forwarding resolver (UDP and TCP on one address) that records every query as an
//! exchange (`QUERY dns://<name>/?type=<T>`, origin `dns`) with the answers as its response,
//! so clients pointed at kage for DNS show which names they resolve.

use std::fmt::Write as _;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::capture::external::RawExchange;
use crate::error::{Error, Result};
use crate::store::Traffic;

/// How long the upstream resolver gets per query.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest DNS message handled.
const MAX_MESSAGE: usize = 65_535;
/// UDP queries forwarded at once; more are dropped (the client retries).
const MAX_INFLIGHT_UDP: usize = 256;
/// TCP clients served at once; more are refused.
const MAX_TCP_CONNS: usize = 64;
/// Longest name on the wire, length octets and the root label included (RFC 1035 2.3.4).
const MAX_NAME_WIRE: usize = 255;

/// A running DNS listener; [`Self::close`] stops both loops.
pub(crate) struct DnsServer {
    stop: CancellationToken,
}

impl DnsServer {
    pub(crate) fn close(&self) {
        self.stop.cancel();
    }
}

/// Settings of [`Traffic::start_dns`].
#[derive(Debug, Clone)]
pub struct DnsConfig {
    /// UDP and TCP listen address, e.g. `127.0.0.1:5353`.
    pub listen: String,
    /// The resolver queries go to (default: the system's, see
    /// [`crate::system_dns_upstream`]).
    pub upstream: SocketAddr,
}

/// The parts of a DNS message kage shows.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DnsSummary {
    pub(crate) id: u16,
    pub(crate) rcode: u8,
    /// `(name, type)` of the first question.
    pub(crate) question: Option<(String, String)>,
    /// `name TTL TYPE data` lines.
    pub(crate) answers: Vec<String>,
}

fn rtype_name(t: u16) -> String {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => return format!("TYPE{t}"),
    }
    .to_owned()
}

fn rcode_name(r: u8) -> &'static str {
    match r {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "OTHER",
    }
}

/// The HTTP-like status an exchange records for an rcode.
fn rcode_status(r: u8) -> i32 {
    match r {
        0 => 200,
        3 => 404,
        5 => 403,
        2 => 502,
        _ => 500,
    }
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

/// Reads a (possibly compressed) name at `pos`; returns it and the position after it.
/// Reserved label types and names longer than [`MAX_NAME_WIRE`] are refused.
fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end = None;
    // The root label's octet.
    let mut wire = 1;
    for _ in 0..128 {
        let len = *msg.get(pos)?;
        match len {
            0 => {
                let after = end.unwrap_or(pos + 1);
                let name = if labels.is_empty() {
                    ".".to_owned()
                } else {
                    labels.join(".")
                };
                return Some((name, after));
            }
            l if l & 0xc0 == 0xc0 => {
                let ptr = usize::from(u16_at(msg, pos)? & 0x3fff);
                end.get_or_insert(pos + 2);
                pos = ptr;
            }
            // 0x40 and 0x80 are reserved (RFC 6891 obsoleted extended labels).
            l if l & 0xc0 != 0 => return None,
            l => {
                let l = usize::from(l);
                wire += 1 + l;
                if wire > MAX_NAME_WIRE {
                    return None;
                }
                let label = msg.get(pos + 1..pos + 1 + l)?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                pos += 1 + l;
            }
        }
    }
    None
}

fn rdata_text(msg: &[u8], rtype: u16, start: usize, rdata: &[u8]) -> String {
    match (rtype, rdata.len()) {
        (1, 4) => Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string(),
        (28, 16) => {
            let mut o = [0u8; 16];
            o.copy_from_slice(rdata);
            Ipv6Addr::from(o).to_string()
        }
        (2 | 5 | 12, _) => read_name(msg, start).map(|(n, _)| n).unwrap_or_default(),
        (15, _) if rdata.len() > 2 => {
            let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
            format!(
                "{pref} {}",
                read_name(msg, start + 2)
                    .map(|(n, _)| n)
                    .unwrap_or_default()
            )
        }
        (16, _) => {
            let mut out = String::new();
            let mut i = 0;
            while let Some(&l) = rdata.get(i) {
                let s = rdata.get(i + 1..i + 1 + usize::from(l)).unwrap_or_default();
                let _ = write!(out, "{:?} ", String::from_utf8_lossy(s));
                i += 1 + usize::from(l);
            }
            out.trim_end().to_owned()
        }
        _ => rdata.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        }),
    }
}

/// Parses the header, first question and answer records of a DNS message.
pub(crate) fn summarize(msg: &[u8]) -> Option<DnsSummary> {
    let id = u16_at(msg, 0)?;
    let rcode = msg.get(3)? & 0x0f;
    let qd = u16_at(msg, 4)?;
    let an = u16_at(msg, 6)?;
    let mut pos = 12;
    let mut question = None;
    for i in 0..qd {
        let (name, p) = read_name(msg, pos)?;
        let qtype = u16_at(msg, p)?;
        pos = p + 4;
        if i == 0 {
            question = Some((name, rtype_name(qtype)));
        }
    }
    let mut answers = Vec::new();
    for _ in 0..an.min(64) {
        let (name, p) = read_name(msg, pos)?;
        let rtype = u16_at(msg, p)?;
        let ttl = u32::from_be_bytes(msg.get(p + 4..p + 8)?.try_into().ok()?);
        let len = usize::from(u16_at(msg, p + 8)?);
        let start = p + 10;
        let rdata = msg.get(start..start + len)?;
        answers.push(format!(
            "{name} {ttl} {} {}",
            rtype_name(rtype),
            rdata_text(msg, rtype, start, rdata)
        ));
        pos = start + len;
    }
    Some(DnsSummary {
        id,
        rcode,
        question,
        answers,
    })
}

/// Binds UDP on `listen` and TCP on the UDP socket's address. With port 0 the kernel picks a UDP
/// port that may be taken for TCP, so a fresh pair is tried up to `BIND_ATTEMPTS` times.
async fn bind_udp_tcp(listen: &str) -> io::Result<(UdpSocket, TcpListener)> {
    const BIND_ATTEMPTS: usize = 16;
    let ephemeral = tokio::net::lookup_host(listen)
        .await?
        .all(|a| a.port() == 0);
    let mut attempt = 1;
    loop {
        let udp = UdpSocket::bind(listen).await?;
        match TcpListener::bind(udp.local_addr()?).await {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e)
                if ephemeral && e.kind() == io::ErrorKind::AddrInUse && attempt < BIND_ATTEMPTS =>
            {
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

impl Traffic {
    /// Starts DNS mode on `cfg.listen` (UDP and TCP); returns the bound address. One DNS
    /// listener runs at a time; [`Traffic::close`] stops it.
    pub async fn start_dns(self: &Arc<Self>, cfg: DnsConfig) -> Result<String> {
        let listen_err = |source| Error::ListenDns {
            addr: cfg.listen.clone(),
            source,
        };
        let running = || self.dns.lock().unwrap_or_else(|e| e.into_inner()).is_some();
        if running() {
            return Err(Error::DnsAlreadyRunning);
        }
        // Bound (and resolved) without the lock held; claimed under it.
        let (udp, tcp) = bind_udp_tcp(&cfg.listen).await.map_err(listen_err)?;
        let udp = Arc::new(udp);
        let bound = udp.local_addr().map_err(listen_err)?;
        let stop = CancellationToken::new();
        {
            let mut slot = self.dns.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_some() {
                return Err(Error::DnsAlreadyRunning);
            }
            *slot = Some(Arc::new(DnsServer { stop: stop.clone() }));
        }

        let upstream = cfg.upstream;
        let t = Arc::downgrade(self);
        let tw = t.clone();
        let udp_stop = stop.clone();
        tokio::spawn(async move {
            let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_UDP));
            let mut buf = vec![0u8; MAX_MESSAGE];
            loop {
                let got = tokio::select! {
                    biased;
                    () = udp_stop.cancelled() => return,
                    got = udp.recv_from(&mut buf) => got,
                };
                let Ok((n, client)) = got else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Some(tr) = tw.upgrade() else { return };
                let Ok(permit) = Arc::clone(&inflight).try_acquire_owned() else {
                    debug!(%client, "[traffic] DNS: too many queries in flight, dropped");
                    continue;
                };
                let query = buf[..n].to_vec();
                let sock = Arc::clone(&udp);
                let stop = udp_stop.clone();
                tokio::spawn(async move {
                    // A closed listener answers and records nothing more.
                    let bind = |s: &UdpSocket| tr.bind_upstream_udp(s);
                    let reply = tokio::select! {
                        biased;
                        () = stop.cancelled() => return,
                        reply = forward_udp(&bind, &query, upstream) => reply,
                    };
                    if let Some(r) = &reply {
                        let _ = sock.send_to(r, client).await;
                    }
                    // The permit is held until the record is written.
                    let _ = tokio::task::spawn_blocking(move || {
                        tr.record_dns(client, &query, reply.as_deref(), "udp");
                        drop(permit);
                    })
                    .await;
                });
            }
        });
        tokio::spawn(async move {
            let conns = Arc::new(Semaphore::new(MAX_TCP_CONNS));
            loop {
                let got = tokio::select! {
                    biased;
                    () = stop.cancelled() => return,
                    got = tcp.accept() => got,
                };
                let Ok((stream, client)) = got else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Some(tr) = t.upgrade() else { return };
                let Ok(permit) = Arc::clone(&conns).try_acquire_owned() else {
                    debug!(%client, "[traffic] DNS: too many TCP clients, refused");
                    continue;
                };
                let stop = stop.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = stop.cancelled() => {}
                        () = serve_tcp(tr, stream, client, upstream) => {}
                    }
                    drop(permit);
                });
            }
        });
        Ok(bound.to_string())
    }

    fn record_dns(&self, client: SocketAddr, query: &[u8], reply: Option<&[u8]>, transport: &str) {
        let Some(q) = summarize(query) else {
            debug!(%client, "[traffic] unparsable DNS query");
            return;
        };
        let (name, qtype) = q
            .question
            .unwrap_or_else(|| (".".to_owned(), "NONE".to_owned()));
        let r = reply.and_then(summarize);
        let (status, rcode, body) = match &r {
            Some(r) => (
                rcode_status(r.rcode),
                rcode_name(r.rcode),
                r.answers.join("\n"),
            ),
            None => (504, "TIMEOUT", String::new()),
        };
        let host = match name.trim_end_matches('.') {
            "" => ".",
            h => h,
        };
        let url = format!("dns://{host}/?type={qtype}");
        let res = self.record_raw(RawExchange {
            method: "QUERY".to_owned(),
            url,
            status,
            request_headers: vec![
                ("X-Dns-Client".to_owned(), client.to_string()),
                ("X-Dns-Transport".to_owned(), transport.to_owned()),
            ],
            request_body: format!("{name} {qtype}").into_bytes(),
            response_headers: vec![
                ("Content-Type".to_owned(), "text/plain".to_owned()),
                ("X-Dns-Rcode".to_owned(), rcode.to_owned()),
            ],
            response_body: body.into_bytes(),
            origin: crate::origin::DNS.to_owned(),
            tag: "dns".to_owned(),
            ..RawExchange::default()
        });
        if let Err(err) = res {
            debug!(err = %err, "[traffic] record DNS query");
        }
    }
}

async fn forward_udp(
    bind_upstream: &(dyn Fn(&UdpSocket) -> std::io::Result<()> + Send + Sync),
    query: &[u8],
    upstream: SocketAddr,
) -> Option<Vec<u8>> {
    // One deadline for the whole query: stray datagrams do not extend it.
    let deadline = tokio::time::Instant::now() + UPSTREAM_TIMEOUT;
    let bind: SocketAddr = if upstream.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    if crate::net_rules::binds_to_tun_if(upstream) {
        bind_upstream(&sock).ok()?;
    }
    sock.connect(upstream).await.ok()?;
    sock.send(query).await.ok()?;
    let mut buf = vec![0u8; MAX_MESSAGE];
    loop {
        let n = tokio::time::timeout_at(deadline, sock.recv(&mut buf))
            .await
            .ok()?
            .ok()?;
        // Only a response (QR set) with this query's id is ours.
        if n >= 12 && query.len() >= 2 && buf[..2] == query[..2] && buf[2] & 0x80 != 0 {
            buf.truncate(n);
            return Some(buf);
        }
    }
}

async fn read_framed<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Option<Vec<u8>> {
    let len = usize::from(s.read_u16().await.ok()?);
    let mut msg = vec![0u8; len];
    s.read_exact(&mut msg).await.ok()?;
    Some(msg)
}

async fn serve_tcp(tr: Arc<Traffic>, client: TcpStream, addr: SocketAddr, upstream: SocketAddr) {
    relay_tcp_dns(tr, client, addr, upstream).await;
}

/// Answers a client's DNS-over-TCP queries through `upstream` (a new upstream connection per
/// query), recording each; every read and write is bounded, so a client that stops reading
/// ends the connection.
pub(crate) async fn relay_tcp_dns<S>(
    tr: Arc<Traffic>,
    mut client: S,
    addr: SocketAddr,
    upstream: SocketAddr,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Dials go through the listener dialer (interface-bound under a macOS `--tun`).
    let dial = tr.direct_dialer();
    while let Ok(Some(query)) =
        tokio::time::timeout(Duration::from_secs(30), read_framed(&mut client)).await
    {
        let reply = async {
            let mut up = tokio::time::timeout(
                UPSTREAM_TIMEOUT,
                dial(
                    crate::net::CancellationToken::new(),
                    "tcp".to_owned(),
                    upstream.to_string(),
                ),
            )
            .await
            .ok()?
            .ok()?;
            let len = u16::try_from(query.len()).ok()?;
            tokio::time::timeout(UPSTREAM_TIMEOUT, async {
                up.write_all(&len.to_be_bytes()).await?;
                up.write_all(&query).await
            })
            .await
            .ok()?
            .ok()?;
            tokio::time::timeout(UPSTREAM_TIMEOUT, read_framed(&mut up))
                .await
                .ok()?
        }
        .await;
        if let Some(r) = &reply {
            let Ok(len) = u16::try_from(r.len()) else {
                break;
            };
            let wrote = tokio::time::timeout(UPSTREAM_TIMEOUT, async {
                client.write_all(&len.to_be_bytes()).await?;
                client.write_all(r).await
            })
            .await;
            if !matches!(wrote, Ok(Ok(()))) {
                break;
            }
        }
        let done = reply.is_none();
        let tr2 = Arc::clone(&tr);
        let _ = tokio::task::spawn_blocking(move || {
            tr2.record_dns(addr, &query, reply.as_deref(), "tcp");
        })
        .await;
        if done {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query for `example.com A` (id 0xbeef) and a reply with a CNAME and an A record using
    /// name compression.
    fn messages() -> (Vec<u8>, Vec<u8>) {
        let mut q = vec![0xbe, 0xef, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        let mut r = vec![0xbe, 0xef, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        r.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        // example.com CNAME www.example.com (pointer to offset 12)
        r.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6]);
        r.extend_from_slice(b"\x03www\xc0\x0c");
        // www.example.com A 93.184.215.14 (pointer to the www label)
        let www = 12 + 17 + 12;
        r.extend_from_slice(&[
            0xc0, www as u8, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 93, 184, 215, 14,
        ]);
        (q, r)
    }

    #[test]
    fn summarizes_queries_and_compressed_answers() {
        let (q, r) = messages();
        let qs = summarize(&q).expect("query");
        assert_eq!(qs.id, 0xbeef);
        assert_eq!(
            qs.question,
            Some(("example.com".to_owned(), "A".to_owned()))
        );
        let rs = summarize(&r).expect("reply");
        assert_eq!(rs.rcode, 0);
        assert_eq!(
            rs.answers,
            vec![
                "example.com 60 CNAME www.example.com",
                "www.example.com 256 A 93.184.215.14"
            ]
        );
        assert!(summarize(&q[..5]).is_none());
        let mut nx = r.clone();
        nx[3] = 0x83;
        assert_eq!(rcode_status(summarize(&nx).expect("nx").rcode), 404);
        // A pointer loop does not hang.
        let mut looped = q.clone();
        looped.truncate(12);
        looped.extend_from_slice(&[0xc0, 12]);
        assert!(summarize(&looped).is_none());
    }

    /// A name of `labels` labels of `len` bytes each, at offset 0.
    fn name(labels: usize, len: u8) -> Vec<u8> {
        let mut m = Vec::new();
        for _ in 0..labels {
            m.push(len);
            m.extend(std::iter::repeat_n(b'a', usize::from(len)));
        }
        m.push(0);
        m
    }

    #[test]
    fn names_refuse_reserved_labels_and_overlong_wire_forms() {
        assert!(read_name(b"\x40abc\x00", 0).is_none());
        assert!(read_name(b"\x80abc\x00", 0).is_none());
        // 3 x 64 + 62 + 1 = 255 octets: the longest name.
        let mut longest = name(3, 63);
        longest.pop();
        longest.push(61);
        longest.extend(std::iter::repeat_n(b'a', 61));
        longest.push(0);
        assert_eq!(longest.len(), 255);
        assert!(read_name(&longest, 0).is_some());
        assert!(read_name(&name(4, 63), 0).is_none());
        assert!(read_name(&name(5, 63), 0).is_none());
    }

    #[tokio::test]
    async fn only_a_response_with_the_query_id_is_accepted() {
        let (q, _) = messages();
        // One upstream echoes the query (QR clear), another answers with another id.
        let echo = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let echo_addr = echo.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            while let Ok((n, from)) = echo.recv_from(&mut b).await {
                let _ = echo.send_to(&b[..n], from).await;
            }
        });
        let other = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let other_addr = other.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            while let Ok((n, from)) = other.recv_from(&mut b).await {
                b[0] ^= 0xff;
                b[2] |= 0x80;
                let _ = other.send_to(&b[..n], from).await;
            }
        });
        let start = std::time::Instant::now();
        let (a, b) = tokio::join!(
            forward_udp(&|_| Ok(()), &q, echo_addr),
            forward_udp(&|_| Ok(()), &q, other_addr)
        );
        assert_eq!((a, b), (None, None));
        assert!(start.elapsed() < Duration::from_secs(6));
    }

    #[tokio::test]
    async fn forward_udp_skips_interface_bind_for_loopback() {
        let (q, r) = messages();
        let up = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let up_addr = up.local_addr().expect("addr");
        let reply = r.clone();
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            while let Ok((_, from)) = up.recv_from(&mut b).await {
                let _ = up.send_to(&reply, from).await;
            }
        });
        let got = forward_udp(&|_| Err(std::io::Error::other("bound")), &q, up_addr).await;
        assert_eq!(got, Some(r));
    }

    #[tokio::test]
    async fn forwards_udp_and_tcp_and_records() {
        let (q, r) = messages();
        // A fake upstream resolver answering `r` over UDP and TCP.
        let (up_udp, up_tcp) = bind_udp_tcp("127.0.0.1:0").await.expect("bind upstream");
        let up_addr = up_udp.local_addr().expect("addr");
        let r2 = r.clone();
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            while let Ok((_, from)) = up_udp.recv_from(&mut b).await {
                let _ = up_udp.send_to(&r2, from).await;
            }
        });
        let r3 = r.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = up_tcp.accept().await {
                let _ = read_framed(&mut s).await;
                let _ = s.write_all(&(r3.len() as u16).to_be_bytes()).await;
                let _ = s.write_all(&r3).await;
            }
        });

        let dir = std::env::temp_dir().join(format!("kage-dns-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("127.0.0.1:0")).expect("open");
        let bound = tr
            .start_dns(DnsConfig {
                listen: "127.0.0.1:0".to_owned(),
                upstream: up_addr,
            })
            .await
            .expect("start dns");

        let c = UdpSocket::bind("127.0.0.1:0").await.expect("client");
        c.send_to(&q, &bound).await.expect("send");
        let mut b = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(5), c.recv(&mut b))
            .await
            .expect("reply")
            .expect("recv");
        assert_eq!(&b[..n], &r[..]);

        let mut s = TcpStream::connect(&bound).await.expect("tcp");
        s.write_all(&(q.len() as u16).to_be_bytes())
            .await
            .expect("len");
        s.write_all(&q).await.expect("query");
        assert_eq!(read_framed(&mut s).await.as_deref(), Some(&r[..]));
        assert!(
            matches!(
                tr.start_dns(DnsConfig {
                    listen: "127.0.0.1:0".to_owned(),
                    upstream: up_addr,
                })
                .await,
                Err(Error::DnsAlreadyRunning)
            ),
            "one DNS listener at a time"
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let page = tr
                .list(&crate::PageQuery::default(), None, 10)
                .expect("list");
            let dns: Vec<_> = page
                .rows
                .iter()
                .filter(|m| m.url == "dns://example.com/?type=A")
                .collect();
            if dns.len() == 2 {
                assert!(dns.iter().all(|m| m.status == 200 && m.method == "QUERY"));
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "two DNS exchanges recorded: {:?}",
                page.rows
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tr.close().expect("close");
        // A closed listener answers nothing.
        c.send_to(&q, &bound).await.expect("send");
        assert!(
            tokio::time::timeout(Duration::from_millis(300), c.recv(&mut b))
                .await
                .is_err(),
            "no reply after close"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tcp_client_that_stops_reading_is_dropped() {
        let (q, _) = messages();
        let up = TcpListener::bind("127.0.0.1:0").await.expect("up");
        let up_addr = up.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = up.accept().await {
                let _ = read_framed(&mut s).await;
                let big = vec![0u8; 60_000];
                let _ = s.write_all(&60_000u16.to_be_bytes()).await;
                let _ = s.write_all(&big).await;
            }
        });
        let dir = std::env::temp_dir().join(format!("kage-dns-stall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let (mut client, server) = tokio::io::duplex(64);
        client
            .write_all(&u16::try_from(q.len()).expect("len").to_be_bytes())
            .await
            .expect("len");
        client.write_all(&q).await.expect("query");
        // The client never reads the reply: the relay gives up instead of hanging.
        tokio::time::timeout(
            UPSTREAM_TIMEOUT + Duration::from_secs(5),
            relay_tcp_dns(
                Arc::clone(&tr),
                server,
                "127.0.0.1:1".parse().expect("addr"),
                up_addr,
            ),
        )
        .await
        .expect("relay ended");
        drop(tr);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

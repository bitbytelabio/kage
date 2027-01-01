//! DNS mode: a forwarding resolver (UDP and TCP on one address) that records every query as an
//! exchange (`QUERY dns://<name>/?type=<T>`, origin `dns`) with the answers as its response,
//! so clients pointed at kage for DNS show which names they resolve.

use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use kage_engine::UdpAssociation;
use kage_scope::{DialPolicy, dns_name};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::capture::external::RawExchange;
use crate::error::{Error, Result};
use crate::store::Traffic;

/// How long the upstream resolver gets per query.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
/// Exchange tag of the DNS listener's queries.
pub(crate) const DNS_TAG: &str = "dns";
/// Largest DNS message handled.
const MAX_MESSAGE: usize = 65_535;
/// UDP queries forwarded at once; more are dropped (the client retries).
const MAX_INFLIGHT_UDP: usize = 256;
/// Concurrent UDP DNS queries allowed per netstack client port.
const MAX_INFLIGHT_UDP_FLOW: usize = 16;
/// TCP clients served at once; more are refused.
const MAX_TCP_CONNS: usize = 64;

/// A running DNS listener; [`Self::close`] stops both loops.
pub(crate) struct DnsServer {
    stop: CancellationToken,
    tasks: super::Tasks,
}

impl DnsServer {
    pub(crate) fn close(&self) {
        self.stop.cancel();
    }
}

/// One name DNS mode answers itself.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Override {
    /// Lowercase, without the trailing dot; for `*.suffix` the suffix.
    name: String,
    /// `*.suffix`: subdomains of `name`, not `name` itself.
    wildcard: bool,
    ip: IpAddr,
}

/// What DNS mode changes in answers ([`Traffic::set_dns_rules`]).
#[derive(Debug, Default)]
pub(crate) struct DnsRules {
    overrides: Vec<Override>,
    strip_ech: bool,
}

impl DnsRules {
    /// The address of the first override matching `name`.
    fn lookup(&self, name: &str) -> Option<IpAddr> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        self.overrides
            .iter()
            .find(|o| {
                if o.wildcard {
                    name.strip_suffix(o.name.as_str())
                        .is_some_and(|head| head.len() > 1 && head.ends_with('.'))
                } else {
                    name == o.name
                }
            })
            .map(|o| o.ip)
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

/// The (possibly compressed) name at `pos` as text; and the position after it.
fn read_name(msg: &[u8], pos: usize) -> Option<(String, usize)> {
    let (name, after) = dns_name::read(msg, pos)?;
    if name.labels().is_empty() {
        return Some((".".to_owned(), after));
    }
    let labels: Vec<_> = name
        .labels()
        .iter()
        .map(|l| String::from_utf8_lossy(&msg[l.at..l.at + l.len]))
        .collect();
    Some((labels.join("."), after))
}

/// The first question of `msg`: its name, its type and its bytes.
fn question(msg: &[u8]) -> Option<(String, u16, &[u8])> {
    if u16_at(msg, 4)? == 0 {
        return None;
    }
    let (name, p) = read_name(msg, 12)?;
    Some((name, u16_at(msg, p)?, msg.get(12..p + 4)?))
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

/// The answer DNS mode gives itself for `query` when its first question's name has an
/// override: the address when the type matches (A, AAAA or ANY), else NOERROR with no answers.
pub(crate) fn local_answer(query: &[u8], r: &DnsRules) -> Option<Vec<u8>> {
    if r.overrides.is_empty() || query.get(2)? & 0x80 != 0 {
        return None;
    }
    let (name, qtype, question) = question(query)?;
    let ip = r.lookup(&name)?;
    let rdata: Option<(u16, Vec<u8>)> = match (qtype, ip) {
        (1 | 255, IpAddr::V4(v4)) => Some((1, v4.octets().to_vec())),
        (28 | 255, IpAddr::V6(v6)) => Some((28, v6.octets().to_vec())),
        _ => None,
    };
    let rd = query[2] & 0x01;
    let mut out = Vec::with_capacity(12 + question.len() + 28);
    out.extend_from_slice(&query[..2]);
    out.extend_from_slice(&[
        0x80 | rd,
        0x80,
        0,
        1,
        0,
        u8::from(rdata.is_some()),
        0,
        0,
        0,
        0,
    ]);
    out.extend_from_slice(question);
    if let Some((t, data)) = rdata {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&t.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        out.extend_from_slice(&u16::try_from(data.len()).ok()?.to_be_bytes());
        out.extend_from_slice(&data);
    }
    Some(out)
}

/// The wire form of the (possibly compressed) name at `pos`, without pointers; and the
/// position after it.
fn expand_name(msg: &[u8], pos: usize) -> Option<(Vec<u8>, usize)> {
    let (name, after) = dns_name::read(msg, pos)?;
    let mut out = Vec::new();
    for l in name.labels() {
        // The octet before a label holds its length.
        out.extend_from_slice(&msg[l.at - 1..l.at + l.len]);
    }
    out.push(0);
    Some((out, after))
}

/// SVCB/HTTPS rdata (RFC 9460) with its target expanded, without the `ech` key (5) and with 5
/// removed from `mandatory` (key 0); and whether it held either. `None` when it does not parse.
fn strip_ech_rdata(msg: &[u8], start: usize, rdata: &[u8]) -> Option<(Vec<u8>, bool)> {
    let (target, after) = expand_name(msg, start + 2)?;
    let mut i = after - start;
    if i > rdata.len() {
        return None;
    }
    let mut params = Vec::new();
    let mut changed = false;
    while i < rdata.len() {
        let key = u16_at(rdata, i)?;
        let len = usize::from(u16_at(rdata, i + 2)?);
        let value = rdata.get(i + 4..i + 4 + len)?;
        i += 4 + len;
        match key {
            5 => changed = true,
            0 => {
                let keys: Vec<u16> = value
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes(*c))
                    .collect();
                let kept: Vec<u16> = keys.iter().copied().filter(|k| *k != 5).collect();
                if kept.len() != keys.len() {
                    changed = true;
                }
                if !kept.is_empty() {
                    params.extend_from_slice(&0u16.to_be_bytes());
                    params.extend_from_slice(&u16::try_from(kept.len() * 2).ok()?.to_be_bytes());
                    for k in kept {
                        params.extend_from_slice(&k.to_be_bytes());
                    }
                }
            }
            _ => {
                params.extend_from_slice(&key.to_be_bytes());
                params.extend_from_slice(&u16::try_from(len).ok()?.to_be_bytes());
                params.extend_from_slice(value);
            }
        }
    }
    let mut out = rdata[..2].to_vec();
    out.extend_from_slice(&target);
    out.extend_from_slice(&params);
    Some((out, changed))
}

/// Rdata with its names expanded, so the record can move within the message.
fn portable_rdata(msg: &[u8], rtype: u16, start: usize, rdata: &[u8]) -> Option<Vec<u8>> {
    Some(match rtype {
        2 | 5 | 12 => expand_name(msg, start)?.0,
        15 => {
            let mut out = rdata.get(..2)?.to_vec();
            out.extend_from_slice(&expand_name(msg, start + 2)?.0);
            out
        }
        6 => {
            let (mname, p) = expand_name(msg, start)?;
            let (rname, p) = expand_name(msg, p)?;
            let mut out = mname;
            out.extend_from_slice(&rname);
            out.extend_from_slice(msg.get(p..start + rdata.len())?);
            out
        }
        _ => rdata.to_vec(),
    })
}

/// One resource record of a reply, as received.
struct Record<'a> {
    rtype: u16,
    /// Type, class and TTL.
    fixed: &'a [u8],
    /// Where `rdata` starts in the reply.
    start: usize,
    rdata: &'a [u8],
    /// Where the next record starts.
    next: usize,
}

/// The record whose owner name ends at `pos`.
fn record_at(reply: &[u8], pos: usize) -> Option<Record<'_>> {
    let start = pos + 10;
    let next = start + usize::from(u16_at(reply, pos + 8)?);
    Some(Record {
        rtype: u16_at(reply, pos)?,
        fixed: reply.get(pos..pos + 8)?,
        start,
        rdata: reply.get(start..next)?,
        next,
    })
}

/// What [`strip_ech`] found in a reply.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Ech {
    /// No ECH config.
    Absent,
    /// The reply without the ECH configs it had.
    Stripped(Vec<u8>),
    /// The reply does not parse, so it may hold an ECH config.
    Unreadable,
}

/// Removes the ECH config from the HTTPS/SVCB answers of `reply`. The message is rebuilt:
/// question as received, answers with names expanded, the OPT record kept and the authority
/// section dropped.
pub(crate) fn strip_ech(reply: &[u8]) -> Ech {
    try_strip_ech(reply).unwrap_or(Ech::Unreadable)
}

fn try_strip_ech(reply: &[u8]) -> Option<Ech> {
    let qd = u16_at(reply, 4)?;
    let an = u16_at(reply, 6)?;
    let ns = u16_at(reply, 8)?;
    let ar = u16_at(reply, 10)?;
    let mut pos = 12;
    for _ in 0..qd {
        pos = dns_name::read(reply, pos)?.1 + 4;
    }
    let question = reply.get(12..pos)?;
    let mut answers = Vec::new();
    let mut changed = false;
    for _ in 0..an {
        let (name, p) = expand_name(reply, pos)?;
        let r = record_at(reply, p)?;
        let rdata = if matches!(r.rtype, 64 | 65) {
            let (rdata, had_ech) = strip_ech_rdata(reply, r.start, r.rdata)?;
            changed |= had_ech;
            rdata
        } else {
            portable_rdata(reply, r.rtype, r.start, r.rdata)?
        };
        answers.extend_from_slice(&name);
        answers.extend_from_slice(r.fixed);
        answers.extend_from_slice(&u16::try_from(rdata.len()).ok()?.to_be_bytes());
        answers.extend_from_slice(&rdata);
        pos = r.next;
    }
    let mut opt: Option<&[u8]> = None;
    for i in 0..u32::from(ns) + u32::from(ar) {
        let r = record_at(reply, dns_name::read(reply, pos)?.1)?;
        // Only the OPT record of these stays, so an HTTPS record that does not parse is dropped
        // like one with ECH.
        changed |= matches!(r.rtype, 64 | 65)
            && strip_ech_rdata(reply, r.start, r.rdata).is_none_or(|(_, had_ech)| had_ech);
        if r.rtype == 41 && i >= u32::from(ns) && opt.is_none() {
            opt = reply.get(pos..r.next);
        }
        pos = r.next;
    }
    if !changed {
        return Some(Ech::Absent);
    }
    let mut out = Vec::with_capacity(reply.len());
    out.extend_from_slice(reply.get(..6)?);
    out.extend_from_slice(&an.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, u8::from(opt.is_some())]);
    out.extend_from_slice(question);
    out.extend_from_slice(&answers);
    if let Some(o) = opt {
        out.extend_from_slice(o);
    }
    Some(Ech::Stripped(out))
}

/// What a client gets instead of a `reply` that [`strip_ech`] cannot read: the reply's id, flags
/// and rcode with the question of `query` and no records. `None` when `query` asks for a type
/// that clients take no ECH config from; the reply then goes on as it came.
///
/// The proxy blocks nothing (DR-1), so this is not a SERVFAIL. A client that finds no HTTPS
/// record connects without ECH, as it does after an override. After a SERVFAIL it may give up
/// (RFC 9460 §3.1) or ask its next resolver, which need not be kage. Without the A or AAAA
/// records it asked for it could not connect at all, so those pass.
fn without_records(query: &[u8], reply: &[u8]) -> Option<Vec<u8>> {
    let (_, 64 | 65 | 255, question) = question(query)? else {
        return None;
    };
    let mut out = reply.get(..4)?.to_vec();
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(question);
    Some(out)
}

/// The reply DNS mode gives for `query`: an override's local answer, else `forward`'s reply
/// (ECH stripped when set); and the `X-Kage-Dns` note it records.
async fn answer(
    tr: &Traffic,
    query: &[u8],
    forward: impl std::future::Future<Output = Option<Vec<u8>>>,
) -> (Option<Vec<u8>>, Option<&'static str>) {
    let rules = tr.dns_rules.load_full();
    if let Some(a) = local_answer(query, &rules) {
        return (Some(a), Some("override"));
    }
    let Some(reply) = forward.await else {
        return (None, None);
    };
    if !rules.strip_ech {
        return (Some(reply), None);
    }
    match strip_ech(&reply) {
        Ech::Absent => (Some(reply), None),
        Ech::Stripped(stripped) => (Some(stripped), Some("ech-stripped")),
        Ech::Unreadable => match without_records(query, &reply) {
            Some(empty) => (Some(empty), Some("ech-unreadable")),
            None => (Some(reply), None),
        },
    }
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
        let srv = Arc::new(DnsServer {
            stop: stop.clone(),
            tasks: super::Tasks::default(),
        });
        srv.tasks.watch(&udp);
        {
            let mut slot = self.dns.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_some() {
                return Err(Error::DnsAlreadyRunning);
            }
            *slot = Some(Arc::clone(&srv));
        }

        let upstream = cfg.upstream;
        let t = Arc::downgrade(self);
        let tw = t.clone();
        let udp_stop = stop.clone();
        srv.tasks.push(tokio::spawn(async move {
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
                    let (reply, note) = tokio::select! {
                        biased;
                        () = stop.cancelled() => return,
                        r = answer(
                            &tr,
                            &query,
                            forward_udp(&bind, &query, upstream, dns_route(&tr, upstream)),
                        ) => r,
                    };
                    if let Some(r) = &reply {
                        let _ = sock.send_to(r, client).await;
                    }
                    // The permit is held until the record is written.
                    let _ = tokio::task::spawn_blocking(move || {
                        let tag = DNS_TAG.to_owned();
                        tr.record_dns(client, &query, reply.as_deref(), "udp", note, tag);
                        drop(permit);
                    })
                    .await;
                });
            }
        }));
        srv.tasks.push(tokio::spawn(async move {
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
        }));
        Ok(bound.to_string())
    }

    /// Stops DNS mode and waits until its address is free; `false` when it was not running.
    pub async fn stop_dns(&self) -> bool {
        let Some(srv) = self.dns.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return false;
        };
        srv.close();
        srv.tasks.join().await;
        true
    }

    /// Sets the names DNS mode answers itself (`name` exact or `*.suffix`, first match wins)
    /// and whether it strips ECH keys from HTTPS/SVCB answers. Nothing changes on error.
    pub fn set_dns_rules(&self, overrides: &[(String, String)], strip_ech: bool) -> Result<()> {
        let overrides = overrides
            .iter()
            .map(|(name, ip)| {
                let ip = ip.trim().parse::<IpAddr>().map_err(|_| {
                    Error::NetRule(format!("dns override {name}: {ip:?} is not an IP"))
                })?;
                let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
                let (n, wildcard) = match n.strip_prefix("*.") {
                    Some(s) => (s.to_owned(), true),
                    None => (n, false),
                };
                if n.is_empty() || n.contains(['*', ' ', '/']) {
                    return Err(Error::NetRule(format!(
                        "dns override name {name:?} must be host.example or *.example"
                    )));
                }
                Ok(Override {
                    name: n,
                    wildcard,
                    ip,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        self.dns_rules.store(Arc::new(DnsRules {
            overrides,
            strip_ech,
        }));
        Ok(())
    }

    fn record_dns(
        &self,
        client: SocketAddr,
        query: &[u8],
        reply: Option<&[u8]>,
        transport: &str,
        note: Option<&'static str>,
        tag: String,
    ) {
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
        let host = dns_uri_host(&name);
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
            response_headers: [("Content-Type", "text/plain"), ("X-Dns-Rcode", rcode)]
                .into_iter()
                .chain(note.map(|n| ("X-Kage-Dns", n)))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            response_body: body.into_bytes(),
            origin: crate::origin::DNS.to_owned(),
            tag,
            ..RawExchange::default()
        });
        if let Err(err) = res {
            debug!(err = %err, "[traffic] record DNS query");
        }
    }
}

/// The tunnel queries to the resolver `upstream` go through (`None`: direct). One that is not
/// public (a router, systemd-resolved) is reachable only directly.
fn dns_route(tr: &Traffic, upstream: SocketAddr) -> Option<url::Url> {
    if kage_scope::is_dial_blocked(upstream.ip(), DialPolicy::default()) {
        return None;
    }
    tr.udp_upstream(&[upstream.to_string().as_str()])
}

/// Whether `msg` is a response (QR set) with `query`'s id.
fn answers_query(query: &[u8], msg: &[u8]) -> bool {
    msg.len() >= 12 && query.len() >= 2 && msg[..2] == query[..2] && msg[2] & 0x80 != 0
}

/// One query over UDP to `upstream`, through the tunnel `via` only when there is one.
async fn forward_udp(
    bind_upstream: &(dyn Fn(&UdpSocket) -> std::io::Result<()> + Send + Sync),
    query: &[u8],
    upstream: SocketAddr,
    via: Option<url::Url>,
) -> Option<Vec<u8>> {
    // One deadline for the whole query: stray datagrams do not extend it.
    let deadline = tokio::time::Instant::now() + UPSTREAM_TIMEOUT;
    if let Some(url) = via {
        let ask = async {
            let assoc = UdpAssociation::open(&url).await.ok()?;
            assoc.send_to(query, upstream).await.ok()?;
            loop {
                let (msg, from) = assoc.recv_from().await.ok()?;
                if from == upstream && answers_query(query, &msg) {
                    return Some(msg.into());
                }
            }
        };
        return tokio::time::timeout_at(deadline, ask).await.ok()?;
    }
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
        if answers_query(query, &buf[..n]) {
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
    let from = DnsClient {
        addr,
        tag: Arc::new(|| DNS_TAG.to_owned()),
    };
    relay_tcp_dns(tr, client, from, upstream).await;
}

/// Answers a client's DNS-over-TCP queries through `upstream` (a new upstream connection per
/// query), recording each; every read and write is bounded, so a client that stops reading
/// ends the connection.
pub(crate) async fn relay_tcp_dns<S>(
    tr: Arc<Traffic>,
    mut client: S,
    from: DnsClient,
    upstream: SocketAddr,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Dials go through the resolver's tunnel, else the listener dialer (interface-bound under a
    // macOS `--tun`).
    let route: crate::net::RouteFn = {
        let tr = Arc::clone(&tr);
        Arc::new(move |_: &str| (dns_route(&tr, upstream), tr.upstream_tls()))
    };
    let dial = crate::net::routed_dialer(route, tr.direct_dialer());
    while let Ok(Some(query)) =
        tokio::time::timeout(Duration::from_secs(30), read_framed(&mut client)).await
    {
        let tag = (from.tag)();
        let forward = async {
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
        };
        let (reply, note) = answer(&tr, &query, forward).await;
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
            tr2.record_dns(from.addr, &query, reply.as_deref(), "tcp", note, tag);
        })
        .await;
        if done {
            break;
        }
    }
}

/// Escapes bytes outside `A-Z a-z 0-9 - . _` as `~xx` so DNS-SD spaces, binary labels, and
/// URI delimiters always form a valid `dns://` URI host accepted by `http::Uri` (`http`'s
/// `Authority` parser rejects `%` in hostnames with `InvalidPercent`, while `~` is RFC 3986
/// unreserved and accepted verbatim).
fn dns_uri_host(name: &str) -> String {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        return ".".to_owned();
    }
    let mut out = String::with_capacity(trimmed.len());
    for b in trimmed.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "~{b:02x}");
        }
    }
    out
}

/// Callback preparing an upstream UDP socket (e.g. binding to the external interface under
/// macOS `--tun`).
pub(crate) type BindUdpFn = Arc<dyn Fn(&UdpSocket) -> io::Result<()> + Send + Sync>;

/// Who sends the queries of a flow.
pub(crate) struct DnsClient {
    pub(crate) addr: SocketAddr,
    /// Exchange tag of the next query, asked for each one: it may change during a flow.
    pub(crate) tag: Arc<dyn Fn() -> String + Send + Sync>,
}

/// Answers a netstack client's DNS-over-UDP queries through `upstream` (applying local
/// overrides, ECH stripping, and recording each query identically to [`relay_tcp_dns`] and
/// [`Traffic::start_dns`]), until `rx` closes or no activity occurs for `idle`.
pub(crate) async fn relay_udp_dns(
    tr: Arc<Traffic>,
    mut rx: mpsc::Receiver<Bytes>,
    reply: Arc<dyn Fn(Bytes) + Send + Sync>,
    from: DnsClient,
    upstream: SocketAddr,
    idle: Duration,
    bind_upstream: BindUdpFn,
) {
    let mut inflight = JoinSet::new();
    let deadline = tokio::time::sleep(idle);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            Some(_) = inflight.join_next(), if !inflight.is_empty() => {
                deadline.as_mut().reset(tokio::time::Instant::now() + idle);
            }
            msg = rx.recv(), if inflight.len() < MAX_INFLIGHT_UDP_FLOW => match msg {
                Some(d) => {
                    deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                    let query = d.to_vec();
                    let tr = Arc::clone(&tr);
                    let reply = Arc::clone(&reply);
                    let bind = Arc::clone(&bind_upstream);
                    let (addr, tag) = (from.addr, (from.tag)());
                    inflight.spawn(async move {
                        let (ans, note) = answer(
                            &tr,
                            &query,
                            forward_udp(
                                bind.as_ref(),
                                &query,
                                upstream,
                                dns_route(&tr, upstream),
                            ),
                        )
                        .await;
                        if let Some(r) = &ans {
                            reply(Bytes::copy_from_slice(r));
                        }
                        let _ = tokio::task::spawn_blocking(move || {
                            tr.record_dns(addr, &query, ans.as_deref(), "udp", note, tag);
                        })
                        .await;
                    });
                }
                None => break,
            },
            () = &mut deadline, if inflight.is_empty() => break,
        }
    }
    while inflight.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listener::quic_reverse::testing::{FAR, dead_tunnel, fake_tunnel};

    fn dns_client(addr: &str) -> DnsClient {
        DnsClient {
            addr: addr.parse().expect("addr"),
            tag: Arc::new(|| DNS_TAG.to_owned()),
        }
    }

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
    }

    /// A query (id 0x1234, RD set) for `name` of type `qtype`.
    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(u8::try_from(l.len()).expect("label"));
            q.extend_from_slice(l.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    fn rules(overrides: &[(&str, &str)]) -> DnsRules {
        let dir = std::env::temp_dir().join(format!("kage-dns-rules-{}", std::process::id()));
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let o: Vec<(String, String)> = overrides
            .iter()
            .map(|(n, i)| ((*n).to_owned(), (*i).to_owned()))
            .collect();
        tr.set_dns_rules(&o, false).expect("valid rules");
        let r = DnsRules {
            overrides: tr.dns_rules.load().overrides.clone(),
            strip_ech: false,
        };
        drop(tr);
        let _ = std::fs::remove_dir_all(&dir);
        r
    }

    #[test]
    fn overrides_answer_locally() {
        let r = rules(&[("a.test", "10.1.2.3"), ("*.b.test", "::1")]);
        let a = local_answer(&query("A.Test", 1), &r).expect("override");
        let s = summarize(&a).expect("parses");
        assert_eq!((s.id, s.rcode), (0x1234, 0));
        assert_eq!(s.answers, ["A.Test 60 A 10.1.2.3"]);
        assert_eq!(a[2] & 0x81, 0x81, "QR set and RD copied");
        // Wrong family and HTTPS: NOERROR, no answers.
        for (name, t) in [
            ("a.test", 28),
            ("a.test", 65),
            ("x.b.test", 1),
            ("x.b.test", 64),
        ] {
            let s = summarize(&local_answer(&query(name, t), &r).expect("hit")).expect("parses");
            assert!(s.rcode == 0 && s.answers.is_empty(), "{name} {t}: {s:?}");
        }
        let s =
            summarize(&local_answer(&query("deep.x.b.test", 28), &r).expect("hit")).expect("ok");
        assert_eq!(s.answers, ["deep.x.b.test 60 AAAA ::1"]);
        assert!(
            local_answer(&query("b.test", 1), &r).is_none(),
            "*.b.test is subdomains only"
        );
        assert!(local_answer(&query("c.test", 1), &r).is_none());
        let (_, reply) = messages();
        assert!(
            local_answer(&reply, &r).is_none(),
            "a response is not a query"
        );
    }

    #[test]
    fn bad_override_ips_are_refused() {
        let dir = std::env::temp_dir().join(format!("kage-dns-bad-{}", std::process::id()));
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let err = tr
            .set_dns_rules(&[("a.test".to_owned(), "nope".to_owned())], true)
            .expect_err("not an IP");
        assert!(err.to_string().contains("\"nope\" is not an IP"), "{err}");
        assert!(!tr.dns_rules.load().strip_ech, "nothing changed");
        drop(tr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An HTTPS reply for `name` whose record has alpn (1), ech (5), ipv6hint (6) and
    /// mandatory=[5, 1], plus an NS authority record and an OPT record.
    fn https_reply(name: &str) -> Vec<u8> {
        let mut r = query(name, 65);
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1; // AN
        r[9] = 1; // NS
        r[11] = 1; // AR
        let mut rdata = vec![0, 1, 0]; // priority 1, target "."
        let mut param = |key: u16, value: &[u8]| {
            rdata.extend_from_slice(&key.to_be_bytes());
            rdata.extend_from_slice(&u16::try_from(value.len()).expect("len").to_be_bytes());
            rdata.extend_from_slice(value);
        };
        param(0, &[0, 5, 0, 1]);
        param(1, b"\x02h2");
        param(5, b"ECHCONFIG");
        param(6, &[0; 16]);
        r.extend_from_slice(&[0xc0, 12, 0, 65, 0, 1, 0, 0, 1, 0]);
        r.extend_from_slice(&u16::try_from(rdata.len()).expect("len").to_be_bytes());
        r.extend_from_slice(&rdata);
        r.extend_from_slice(&[0xc0, 12, 0, 2, 0, 1, 0, 0, 1, 0, 0, 2, 0xc0, 12]);
        r.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        r
    }

    #[test]
    fn ech_is_stripped_from_https_answers() {
        let Ech::Stripped(out) = strip_ech(&https_reply("a.test")) else {
            panic!("not stripped");
        };
        assert_eq!(u16_at(&out, 6), Some(1), "one answer");
        assert_eq!(
            (u16_at(&out, 8), u16_at(&out, 10)),
            (Some(0), Some(1)),
            "NS dropped, OPT kept"
        );
        let s = summarize(&out).expect("parses");
        let rdata = s.answers[0].rsplit(' ').next().expect("rdata");
        assert!(!rdata.contains(&hex("ECHCONFIG")), "{rdata}");
        // mandatory now lists 1 only; alpn and ipv6hint stay.
        assert!(
            rdata.starts_with("000100000000020001000100030268320006"),
            "{rdata}"
        );
        assert_eq!(
            out[out.len() - 11..],
            [0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(strip_ech(&out), Ech::Absent, "nothing left to strip");
        let (_, plain) = messages();
        assert_eq!(strip_ech(&plain), Ech::Absent, "no HTTPS record");
    }

    /// The name with the most labels: 127 of one byte, 255 octets.
    fn most_labels() -> String {
        ["a"; 127].join(".")
    }

    #[test]
    fn ech_is_stripped_behind_a_pointer_to_127_labels() {
        let Ech::Stripped(out) = strip_ech(&https_reply(&most_labels())) else {
            panic!("not stripped");
        };
        let s = summarize(&out).expect("parses");
        assert!(s.answers[0].starts_with(&most_labels()), "{s:?}");
        assert!(!s.answers[0].contains(&hex("ECHCONFIG")), "{s:?}");
    }

    #[test]
    fn a_reply_that_does_not_parse_is_not_free_of_ech() {
        let good = https_reply("a.test");
        assert_eq!(strip_ech(&good[..good.len() - 1]), Ech::Unreadable);
        // The ech value claims to run past its record.
        let mut long = good.clone();
        let at = long
            .windows(9)
            .position(|w| w == b"ECHCONFIG")
            .expect("ech");
        long[at - 2] = 0xff;
        assert_eq!(strip_ech(&long), Ech::Unreadable);
    }

    #[tokio::test]
    async fn an_unreadable_reply_never_blocks_the_client() {
        let dir = std::env::temp_dir().join(format!("kage-dns-unread-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        tr.set_dns_rules(&[], true).expect("rules");
        let mut reply = https_reply("a.test");
        reply.pop();
        // No HTTPS record: the client connects without ECH.
        let (got, note) = answer(&tr, &query("a.test", 65), async { Some(reply.clone()) }).await;
        assert_eq!(note, Some("ech-unreadable"));
        let s = summarize(&got.expect("answered")).expect("parses");
        assert_eq!((s.id, s.rcode), (0x1234, 0));
        assert_eq!(s.question, Some(("a.test".to_owned(), "HTTPS".to_owned())));
        assert!(s.answers.is_empty(), "{s:?}");
        // Without its addresses the client could not connect.
        let (got, note) = answer(&tr, &query("a.test", 1), async { Some(reply.clone()) }).await;
        assert_eq!((got, note), (Some(reply), None));
        drop(tr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn hex(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn names_refuse_reserved_labels() {
        assert!(read_name(b"\x40abc\x00", 0).is_none());
        assert!(read_name(b"\x80abc\x00", 0).is_none());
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
            forward_udp(&|_| Ok(()), &q, echo_addr, None),
            forward_udp(&|_| Ok(()), &q, other_addr, None)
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
        let got = forward_udp(&|_| Err(std::io::Error::other("bound")), &q, up_addr, None).await;
        assert_eq!(got, Some(r));
    }

    #[tokio::test]
    async fn only_public_resolvers_follow_a_tunnel() {
        let dir = std::env::temp_dir().join(format!("kage-dns-route-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let route = |ip: &str| dns_route(&tr, SocketAddr::new(ip.parse().expect("ip"), 53));
        assert_eq!(route("1.1.1.1"), None);
        *tr.upstream.write().expect("upstream") = Some(dead_tunnel());
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(route(ip).is_some(), "{ip} follows the tunnel");
        }
        for ip in [
            "192.168.1.1",
            "10.0.0.1",
            "127.0.0.53",
            "169.254.1.1",
            "::1",
            "fd00::1",
            "fe80::1",
        ] {
            assert_eq!(route(ip), None, "{ip} stays direct");
        }
        tr.set_upstream_proxy("socks5h://127.0.0.1:1080")
            .expect("upstream");
        assert_eq!(route("1.1.1.1"), None, "an ordinary proxy carries no UDP");
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn forward_udp_asks_through_the_tunnel_only() {
        let (q, r) = messages();
        let resolver: SocketAddr = FAR.parse().expect("addr");
        let reply = r.clone();
        let tunnel = fake_tunnel(move |_| reply.clone()).await;
        let bind = |_: &UdpSocket| Err(io::Error::other("no direct socket"));
        let got = forward_udp(&bind, &q, resolver, Some(tunnel.url)).await;
        assert_eq!(got, Some(r));

        let direct = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let addr = direct.local_addr().expect("addr");
        let got = forward_udp(&|_| Ok(()), &q, addr, Some(dead_tunnel())).await;
        assert_eq!(got, None);
        assert!(direct.try_recv(&mut [0u8; 512]).is_err(), "not asked");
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

        tr.set_dns_rules(
            &[("override.test".to_owned(), "10.9.8.7".to_owned())],
            false,
        )
        .expect("rules");
        c.send_to(&query("override.test", 1), &bound)
            .await
            .expect("send");
        let n = tokio::time::timeout(Duration::from_secs(5), c.recv(&mut b))
            .await
            .expect("reply")
            .expect("recv");
        assert_eq!(
            summarize(&b[..n]).expect("parses").answers,
            ["override.test 60 A 10.9.8.7"]
        );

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
        assert!(tr.stop_dns().await, "stops the running listener");
        assert!(!tr.stop_dns().await, "nothing left to stop");
        let again = tr
            .start_dns(DnsConfig {
                listen: bound.clone(),
                upstream: up_addr,
            })
            .await
            .expect("the stopped listener's address is free again");
        assert_eq!(again, bound);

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
            let overridden = page
                .rows
                .iter()
                .any(|m| m.url == "dns://override.test/?type=A" && m.status == 200);
            if dns.len() == 2 && overridden {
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
    async fn the_listener_strips_ech_from_the_longest_name() {
        let up = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let upstream = up.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            while let Ok((_, from)) = up.recv_from(&mut b).await {
                let _ = up.send_to(&https_reply(&most_labels()), from).await;
            }
        });
        let dir = std::env::temp_dir().join(format!("kage-dns-ech-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        tr.set_dns_rules(&[], true).expect("rules");
        let bound = tr
            .start_dns(DnsConfig {
                listen: "127.0.0.1:0".to_owned(),
                upstream,
            })
            .await
            .expect("start dns");
        let c = UdpSocket::bind("127.0.0.1:0").await.expect("client");
        c.send_to(&query(&most_labels(), 65), &bound)
            .await
            .expect("send");
        let mut b = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(5), c.recv(&mut b))
            .await
            .expect("reply")
            .expect("recv");
        assert_eq!(u16_at(&b, 6), Some(1), "the record is still there");
        assert!(!b[..n].windows(9).any(|w| w == b"ECHCONFIG"));
        tr.close().expect("close");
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
            relay_tcp_dns(Arc::clone(&tr), server, dns_client("127.0.0.1:1"), up_addr),
        )
        .await
        .expect("relay ended");
        drop(tr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_dns_escapes_spaces_delimiters_and_binary_labels() {
        assert_eq!(dns_uri_host("example.com."), "example.com");
        assert_eq!(dns_uri_host("."), ".");
        assert_eq!(
            dns_uri_host("My Printer._ipp._tcp.local"),
            "My~20Printer._ipp._tcp.local"
        );
        assert_eq!(
            dns_uri_host("a@b/c:80?x#y%z~1.test"),
            "a~40b~2fc~3a80~3fx~23y~25z~7e1.test"
        );

        let dir = std::env::temp_dir().join(format!("kage-dns-uri-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let client: SocketAddr = "10.66.0.2:53000".parse().unwrap();

        let dnssd = query("My Printer._ipp._tcp.local", 12);
        tr.record_dns(client, &dnssd, None, "udp", None, DNS_TAG.to_owned());

        let delims = query("a@b/c:80?x#y.test", 1);
        tr.record_dns(client, &delims, None, "udp", None, DNS_TAG.to_owned());

        // Raw non-UTF8 label bytes (0xff 0xfe).
        let mut bin_q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        bin_q.extend_from_slice(&[2, 0xff, 0xfe, 4, b't', b'e', b's', b't', 0, 0, 1, 0, 1]);
        tr.record_dns(client, &bin_q, None, "udp", None, DNS_TAG.to_owned());

        let page = tr
            .list(&crate::PageQuery::default(), None, 20)
            .expect("list");
        assert_eq!(page.rows.len(), 3, "{:?}", page.rows);
        assert!(
            page.rows
                .iter()
                .any(|r| r.url == "dns://My~20Printer._ipp._tcp.local/?type=PTR")
        );
        assert!(
            page.rows
                .iter()
                .any(|r| r.url == "dns://a~40b~2fc~3a80~3fx~23y.test/?type=A")
        );
        assert!(
            page.rows
                .iter()
                .any(|r| r.url == "dns://~ef~bf~bd~ef~bf~bd.test/?type=A")
        );
        // Raw name is preserved verbatim in request_body.
        let dnssd_row = page
            .rows
            .iter()
            .find(|r| r.url.contains("My~20Printer"))
            .expect("dnssd row");
        let (req_raw, _) = tr.get(&dnssd_row.id).expect("get");
        assert!(
            req_raw.contains("My Printer._ipp._tcp.local PTR"),
            "{req_raw}"
        );

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn relay_udp_dns_applies_overrides_and_records_udp_exchange() {
        let dir = std::env::temp_dir().join(format!("kage-dns-udp-relay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        tr.set_dns_rules(
            &[("wg-override.test".to_owned(), "10.66.0.99".to_owned())],
            true,
        )
        .expect("rules");

        let (tx, rx) = mpsc::channel(8);
        let (reply_tx, mut reply_rx) = mpsc::channel(8);
        let reply: Arc<dyn Fn(Bytes) + Send + Sync> = Arc::new(move |b: Bytes| {
            let _ = reply_tx.try_send(b);
        });
        tx.send(Bytes::from(query("wg-override.test", 1)))
            .await
            .expect("send");
        drop(tx);

        // Unreachable upstream proves local override answered without forwarding.
        let bind: BindUdpFn = Arc::new(|_| Ok(()));
        relay_udp_dns(
            Arc::clone(&tr),
            rx,
            reply,
            dns_client("10.66.0.2:40000"),
            "127.0.0.1:1".parse().unwrap(),
            Duration::from_secs(2),
            bind,
        )
        .await;

        let ans = reply_rx.recv().await.expect("override reply");
        assert_eq!(
            summarize(&ans).expect("parses").answers,
            ["wg-override.test 60 A 10.66.0.99"]
        );
        let page = tr
            .list(&crate::PageQuery::default(), None, 10)
            .expect("list");
        let row = page
            .rows
            .iter()
            .find(|r| r.url == "dns://wg-override.test/?type=A")
            .expect("recorded udp dns exchange");
        let (req_raw, resp_raw) = tr.get(&row.id).expect("get");
        assert!(req_raw.contains("X-Dns-Transport: udp"), "{req_raw}");
        assert!(resp_raw.contains("X-Kage-Dns: override"), "{resp_raw}");

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

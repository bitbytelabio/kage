//! `kage fp serve`: a local fingerprint oracle. Browsers load its page over TCP (HTTPS/1.1 or
//! HTTP/2) and, steered by `Alt-Svc`, over QUIC (HTTP/3) on the same port; it captures each
//! side's ClientHello, HTTP/2 preface, QUIC transport parameters and HTTP/3 connection start,
//! merges them per `(client IP, User-Agent)` and writes a browser profile
//! (`<out>/<browser>-<major>-<os>.json`, the [`super::profiles`] schema) once both exist.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use kage_quic::h3::{self, ClientH3Capture, ClientSpec};
use kage_quic::quic::{self, InitialParser, InitialStatus};
use serde_json::{Value, json};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use super::h2tap::{H2Spec, tap_client_h2};
use super::hello::{EXT_PRE_SHARED_KEY, HelloSpec, read_client_hello};
use super::profiles::{Profile, QuicPart, TcpPart};
use super::quicspec::QuicSpec;
use crate::ca::SelfSignCa;
use crate::error::ProxyError;
use crate::quic::{CaResolver, quic_server_crypto};
use crate::upstream::PrefixedStream;

const PAGE: &str = r#"<!doctype html><meta charset="utf-8"><title>kage fp</title>
<pre id="out">capturing…</pre>
<script>
(async () => {
  for (let i = 0; i < 20; i++) {
    try {
      const r = await fetch('/fp.json?i=' + i, { cache: 'no-store' });
      const j = await r.json();
      document.getElementById('out').textContent = JSON.stringify(j, null, 2);
      if (j.protocol === 'h3') { document.title = 'KAGE-FP-DONE'; return; }
    } catch (e) {}
    await new Promise(r => setTimeout(r, 500));
  }
})();
</script>"#;

#[derive(Clone)]
struct TcpCapture {
    raw: Vec<u8>,
    hello: HelloSpec,
    h2: Option<H2Spec>,
}

#[derive(Clone)]
struct QuicCapture {
    raw: Vec<u8>,
    hello: HelloSpec,
    spec: QuicSpec,
    h3: Option<ClientSpec>,
}

/// A QUIC client's first flight: raw ClientHello, parsed hello and QUIC spec.
type QuicInitial = (Vec<u8>, HelloSpec, QuicSpec);

#[derive(Default)]
struct Entry {
    ua: String,
    tcp: Option<TcpCapture>,
    quic: Option<QuicCapture>,
    done: bool,
}

struct Oracle {
    port: u16,
    out: Option<PathBuf>,
    events: mpsc::UnboundedSender<String>,
    entries: Mutex<HashMap<(IpAddr, String), Entry>>,
    /// QUIC first flights by client address, waiting for their connection's request.
    initials: Mutex<HashMap<SocketAddr, QuicInitial>>,
}

/// `(browser, major, os)` from a User-Agent.
fn classify(ua: &str) -> (&'static str, String, &'static str) {
    let major = |token: &str| {
        ua.split(token)
            .nth(1)
            .map(|rest| {
                rest.chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "0".to_owned())
    };
    let (browser, version) = if ua.contains("Edg/") {
        ("edge", major("Edg/"))
    } else if ua.contains("Firefox/") {
        ("firefox", major("Firefox/"))
    } else if ua.contains("Chrome/") {
        ("chrome", major("Chrome/"))
    } else if ua.contains("Version/") && ua.contains("Safari/") {
        ("safari", major("Version/"))
    } else {
        ("unknown", "0".to_owned())
    };
    let os = if ua.contains("Android") {
        "android"
    } else if ua.contains("iPhone") || ua.contains("iPad") {
        "ios"
    } else if ua.contains("Macintosh") {
        "macos"
    } else if ua.contains("Windows") {
        "windows"
    } else {
        "linux"
    };
    (browser, version, os)
}

/// A full handshake's hello: resumed ones (pre_shared_key) are not the browser's canonical
/// fingerprint, so a later full one replaces them.
fn fresh(hello: &HelloSpec) -> bool {
    !hello.has_extension(EXT_PRE_SHARED_KEY)
}

/// Loopback (either family) and IPv4-mapped clients are one client: browsers reach
/// `localhost` over IPv6 or IPv4 per connection.
fn client_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) if v6.is_loopback() => IpAddr::from([127, 0, 0, 1]),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn profile_id(ua: &str) -> String {
    let (b, v, os) = classify(ua);
    format!("{b}-{v}-{os}")
}

impl Oracle {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(IpAddr, String), Entry>> {
        self.entries
            .lock()
            .expect("oracle lock holders never panic")
    }

    fn emit(&self, event: &str, ua: &str) {
        let _ = self.events.send(format!("{event} {}", profile_id(ua)));
    }

    fn profile(entry: &Entry) -> Option<Profile> {
        let tcp = entry.tcp.as_ref()?;
        let (browser, version, os) = classify(&entry.ua);
        // Helper processes (Safari's networking agent) send other User-Agents.
        if browser == "unknown" {
            return None;
        }
        Some(Profile {
            id: profile_id(&entry.ua),
            browser: browser.to_owned(),
            version,
            os: os.to_owned(),
            user_agent: entry.ua.clone(),
            tcp: TcpPart {
                hello: tcp.raw.clone(),
                h2: tcp.h2.clone(),
            },
            quic: entry.quic.as_ref().map(|q| QuicPart {
                hello: q.raw.clone(),
                spec: q.spec.clone(),
                h3: q.h3.clone(),
            }),
        })
    }

    fn write(&self, entry: &Entry) {
        let (Some(dir), Some(profile)) = (&self.out, Self::profile(entry)) else {
            return;
        };
        let path = dir.join(format!("{}.json", profile.id));
        let text = serde_json::to_string_pretty(&profile).unwrap_or_default();
        if let Err(err) = std::fs::create_dir_all(dir).and_then(|()| std::fs::write(&path, text)) {
            debug!("write {}: {err}", path.display());
        }
    }

    /// Stores what one request's connection captured; emits progress events.
    fn merge(&self, ip: IpAddr, ua: &str, tcp: Option<TcpCapture>, quic: Option<QuicCapture>) {
        let mut entries = self.lock();
        let entry = entries.entry((client_ip(ip), ua.to_owned())).or_default();
        entry.ua = ua.to_owned();
        // A browser's first connections may lack the application protocol (an HTTP/1.1
        // preconnect) or resume a session; keep the first full hello and the first h2/h3 spec.
        if let Some(mut t) = tcp {
            let changed = match &mut entry.tcp {
                None => {
                    entry.tcp = Some(t);
                    true
                }
                Some(old) => {
                    let gained = old.h2.is_none() && t.h2.is_some();
                    let better = fresh(&t.hello) && !fresh(&old.hello);
                    let h2 = old.h2.take().or(t.h2.take());
                    if better {
                        *old = t;
                    }
                    old.h2 = h2;
                    better || gained
                }
            };
            if changed {
                self.emit("tcp", ua);
            }
        }
        if let Some(mut q) = quic {
            let changed = match &mut entry.quic {
                None => {
                    entry.quic = Some(q);
                    true
                }
                Some(old) => {
                    let gained = old.h3.is_none() && q.h3.is_some();
                    let better = fresh(&q.hello) && !fresh(&old.hello);
                    let h3 = old.h3.take().or(q.h3.take());
                    if better {
                        *old = q;
                    }
                    old.h3 = h3;
                    better || gained
                }
            };
            if changed {
                self.emit("quic", ua);
            }
        }
        if entry.tcp.is_some() && entry.quic.as_ref().is_some_and(|q| q.h3.is_some()) {
            self.write(entry);
            if !entry.done {
                entry.done = true;
                self.emit("done", ua);
            }
        }
    }

    /// Writes profiles that only have their TCP part (the oracle is stopping).
    fn flush_tcp_only(&self) {
        let entries = self.lock();
        // The same browser reached over another address may already have a full profile.
        let done: std::collections::HashSet<String> = entries
            .values()
            .filter(|e| e.done)
            .map(|e| profile_id(&e.ua))
            .collect();
        for entry in entries.values() {
            if entry.tcp.is_some() && !entry.done && !done.contains(&profile_id(&entry.ua)) {
                self.write(entry);
                self.emit("tcp-only", &entry.ua);
            }
        }
    }

    fn report(&self, ip: IpAddr, ua: &str, protocol: &str) -> Value {
        let entries = self.lock();
        let entry = entries.get(&(client_ip(ip), ua.to_owned()));
        let tcp = entry.and_then(|e| e.tcp.as_ref());
        let quic = entry.and_then(|e| e.quic.as_ref());
        json!({
            "protocol": protocol,
            "user_agent": ua,
            "id": profile_id(ua),
            "ja4": tcp.map(|t| t.hello.ja4()),
            "identity": tcp.map(|t| t.hello.identity()),
            "akamai": tcp.and_then(|t| t.h2.as_ref()).map(H2Spec::akamai),
            "h2_spec": tcp.and_then(|t| t.h2.as_ref()),
            "quic_ja4": quic.map(|q| q.hello.ja4_quic()),
            "quic_identity": quic.map(|q| q.hello.identity()),
            "quic_spec": quic.map(|q| &q.spec),
            "h3_spec": quic.and_then(|q| q.h3.as_ref()),
        })
    }

    fn respond(&self, path: &str, ip: IpAddr, ua: &str, protocol: &str) -> Response<Full<Bytes>> {
        let alt_svc = format!("h3=\":{}\"; ma=86400", self.port);
        let builder = Response::builder()
            .header("alt-svc", alt_svc)
            .header("cache-control", "no-store");
        let resp = if path == "/fp.json" {
            builder
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(
                    self.report(ip, ua, protocol).to_string(),
                )))
        } else if path == "/" {
            builder
                .header("content-type", "text/html; charset=utf-8")
                .body(Full::new(Bytes::from_static(PAGE.as_bytes())))
        } else {
            builder
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
        };
        resp.unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
    }
}

/// Runs the oracle until `stop` is cancelled; `bound` receives the bound address (TCP and UDP
/// share its port). Progress lines (`tcp <id>`, `quic <id>`, `done <id>`, `tcp-only <id>`) go
/// to `captured`.
pub async fn serve_fingerprint_oracle(
    listen: SocketAddr,
    ca: Arc<SelfSignCa>,
    out: Option<PathBuf>,
    captured: mpsc::UnboundedSender<String>,
    bound: oneshot::Sender<SocketAddr>,
    stop: CancellationToken,
) -> Result<(), ProxyError> {
    let (tcp, udp) = bind_pair(listen).await?;
    let local = tcp.local_addr()?;
    let _ = bound.send(local);
    let oracle = Arc::new(Oracle {
        port: local.port(),
        out,
        events: captured,
        entries: Mutex::new(HashMap::new()),
        initials: Mutex::new(HashMap::new()),
    });
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ProxyError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(CaResolver::new(
            Arc::clone(&ca),
            "localhost".into(),
        )));
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // No session tickets: a browser's later connections (Edge preconnects before its first
    // request) would otherwise resume, and a resumed hello is not its canonical fingerprint.
    tls_cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    tls_cfg.send_tls13_tickets = 0;
    let tls_cfg = Arc::new(tls_cfg);

    let quic_task = tokio::spawn(serve_quic(
        Arc::clone(&oracle),
        Arc::new(udp),
        local,
        ca,
        stop.clone(),
    ));
    loop {
        tokio::select! {
            () = stop.cancelled() => break,
            r = tcp.accept() => {
                let Ok((stream, peer)) = r else { continue };
                tokio::spawn(serve_tcp(Arc::clone(&oracle), Arc::clone(&tls_cfg), stream, peer));
            }
        }
    }
    // serve_quic stops on `stop` too and aborts its datagram reader on the way out.
    let _ = quic_task.await;
    oracle.flush_tcp_only();
    Ok(())
}

/// TCP on `listen`, then UDP on the same port (a fresh port when `listen` asks for any).
async fn bind_pair(listen: SocketAddr) -> Result<(TcpListener, UdpSocket), ProxyError> {
    let mut last = None;
    for _ in 0..5 {
        let tcp = TcpListener::bind(listen).await?;
        let addr = tcp.local_addr()?;
        match UdpSocket::bind(addr).await {
            Ok(udp) => return Ok((tcp, udp)),
            Err(e) if listen.port() == 0 => last = Some(e),
            Err(e) => return Err(e.into()),
        }
    }
    Err(last.map_or_else(|| ProxyError::Other("bind oracle".into()), Into::into))
}

async fn serve_tcp(
    oracle: Arc<Oracle>,
    tls_cfg: Arc<rustls::ServerConfig>,
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
) {
    let Ok(Ok(raw)) =
        tokio::time::timeout(Duration::from_secs(10), read_client_hello(&mut stream)).await
    else {
        return;
    };
    let Some(hello) = HelloSpec::parse_records(&raw) else {
        return;
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);
    let Ok(mut tls) = acceptor
        .accept(PrefixedStream::new(raw.clone(), stream))
        .await
    else {
        return;
    };
    let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    let capture = Arc::new(Mutex::new(TcpCapture {
        raw,
        hello,
        h2: None,
    }));
    let service = {
        let oracle = Arc::clone(&oracle);
        let capture = Arc::clone(&capture);
        service_fn(move |req: Request<Incoming>| {
            let oracle = Arc::clone(&oracle);
            let capture = capture
                .lock()
                .expect("oracle lock holders never panic")
                .clone();
            async move {
                let ua = user_agent(req.headers());
                let protocol = if req.version() == http::Version::HTTP_2 {
                    "h2"
                } else {
                    "h1"
                };
                oracle.merge(peer.ip(), &ua, Some(capture), None);
                Ok::<_, Infallible>(oracle.respond(req.uri().path(), peer.ip(), &ua, protocol))
            }
        })
    };
    if h2 {
        let (spec, tapped) = tap_client_h2(&mut tls).await;
        capture.lock().expect("oracle lock holders never panic").h2 = spec;
        let io = PrefixedStream::new(tapped, tls);
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(io), service)
            .await;
    } else {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(tls), service)
            .await;
    }
}

fn user_agent(headers: &http::HeaderMap) -> String {
    headers
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

async fn serve_quic(
    oracle: Arc<Oracle>,
    udp: Arc<UdpSocket>,
    local: SocketAddr,
    ca: Arc<SelfSignCa>,
    stop: CancellationToken,
) {
    let out = Arc::clone(&udp);
    let (vsock, inbound) = quic::virtual_socket(
        local,
        Arc::new(move |to, b| {
            let _ = out.try_send_to(&b, to);
        }),
    );
    let Ok(crypto) = quic_server_crypto(ca, "localhost".into(), vec![b"h3".to_vec()]) else {
        return;
    };
    let Ok(ep) = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(quinn::ServerConfig::with_crypto(crypto)),
        vsock,
        Arc::new(quinn::TokioRuntime),
    ) else {
        return;
    };
    let reader = {
        let oracle = Arc::clone(&oracle);
        tokio::spawn(async move {
            const MAX_ORACLE_ENTRIES: usize = 1024;
            let mut parsers: HashMap<SocketAddr, (InitialParser, Vec<u8>, bool)> = HashMap::new();
            let mut buf = vec![0u8; 65_535];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                let d = Bytes::copy_from_slice(&buf[..n]);
                let dcid = parse_quic_dcid(&d);
                if parsers.len() >= MAX_ORACLE_ENTRIES && !parsers.contains_key(&from) {
                    parsers.clear();
                }
                let entry = parsers.entry(from).or_insert_with(|| {
                    (
                        InitialParser::new(),
                        dcid.clone().unwrap_or_default(),
                        false,
                    )
                });
                // If the same peer address starts a new QUIC connection (new DCID on a long header),
                // reset the parser so the fresh ClientHello is captured.
                if let Some(new_dcid) = dcid
                    && !new_dcid.is_empty()
                    && entry.1 != new_dcid
                {
                    *entry = (InitialParser::new(), new_dcid, false);
                }
                let (parser, _, done) = entry;
                if !*done {
                    match parser.feed(&d) {
                        InitialStatus::NeedMore => {}
                        InitialStatus::NotQuic => *done = true,
                        InitialStatus::Complete(ci) => {
                            *done = true;
                            if let Some(hello) = HelloSpec::parse(&ci.client_hello)
                                && let Some(spec) = QuicSpec::from_initial(&ci, &hello)
                            {
                                let mut initials = oracle
                                    .initials
                                    .lock()
                                    .expect("oracle lock holders never panic");
                                if initials.len() >= MAX_ORACLE_ENTRIES
                                    && !initials.contains_key(&from)
                                {
                                    initials.clear();
                                }
                                initials.insert(from, (ci.client_hello.clone(), hello, spec));
                            }
                        }
                    }
                }
                let _ = inbound.send((from, d));
            }
        })
    };
    loop {
        tokio::select! {
            () = stop.cancelled() => break,
            inc = ep.accept() => {
                let Some(inc) = inc else { break };
                tokio::spawn(serve_h3(Arc::clone(&oracle), inc));
            }
        }
    }
    reader.abort();
}

fn parse_quic_dcid(d: &[u8]) -> Option<Vec<u8>> {
    // QUIC long header: bit 7 set, 4-byte version, 1-byte DCID length, DCID bytes.
    if d.len() < 6 || d[0] & 0x80 == 0 {
        return None;
    }
    let dcid_len = usize::from(d[5]);
    if dcid_len > 20 || d.len() < 6 + dcid_len {
        return None;
    }
    Some(d[6..6 + dcid_len].to_vec())
}

async fn serve_h3(oracle: Arc<Oracle>, inc: quinn::Incoming) {
    let Ok(conn) = inc.await else { return };
    let peer = conn.remote_address();
    let Ok(mut server) = h3::accept(conn, h3::default_server_settings()).await else {
        return;
    };
    let capture = server.capture();
    while let Some(next) = server.next_request().await {
        let Ok((req, respond)) = next else {
            continue;
        };
        let oracle = Arc::clone(&oracle);
        let mut capture = capture.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(300),
                capture.wait_for(Option::is_some),
            )
            .await;
            let h3_capture: Option<ClientH3Capture> = capture.borrow().clone();
            let ua = user_agent(req.headers());
            let initial = oracle
                .initials
                .lock()
                .expect("oracle lock holders never panic")
                .get(&peer)
                .cloned();
            let quic = initial.map(|(raw, hello, spec)| QuicCapture {
                raw,
                hello,
                spec,
                h3: h3_spec(h3_capture.as_ref()),
            });
            let (parts, body) = req.into_parts();
            let _ = body.collect().await;
            oracle.merge(peer.ip(), &ua, None, quic);
            let resp = oracle.respond(parts.uri.path(), peer.ip(), &ua, "h3");
            let _ = respond.send(resp).await;
        });
    }
}

fn h3_spec(capture: Option<&ClientH3Capture>) -> Option<ClientSpec> {
    // A forced SETTINGS-only capture lacks request headers; from_capture would fill default
    // pseudo_order and huffman=false.
    capture
        .filter(|c| !c.first_fields.is_empty())
        .and_then(ClientSpec::from_capture)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::profiles;
    use crate::fingerprint::public::{
        connect_fingerprinted_tls, fingerprinted_h2_send, fingerprinted_h3_send,
    };
    use kage_quic::h3::SettingEntry;
    use kage_quic::quic::tp::is_grease_tp;

    #[test]
    fn classifies_user_agents() {
        let chrome = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
        let edge = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.3000.1";
        let firefox =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0";
        let safari = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15";
        assert_eq!(profile_id(chrome), "chrome-158-macos");
        assert_eq!(profile_id(edge), "edge-158-windows");
        assert_eq!(profile_id(firefox), "firefox-161-windows");
        assert_eq!(profile_id(safari), "safari-27-macos");
        let android = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Mobile Safari/537.36";
        let ios = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.6 Mobile/15E148 Safari/604.1";
        assert_eq!(profile_id(android), "chrome-160-android");
        assert_eq!(profile_id(ios), "safari-26-ios");
    }

    #[test]
    fn empty_h3_capture_is_ignored_until_complete_one_arrives() {
        let out = std::env::temp_dir().join(format!("kage-oracle-h3-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let oracle = Oracle {
            port: 4433,
            out: Some(out.clone()),
            events: tx,
            entries: Mutex::default(),
            initials: Mutex::default(),
        };
        let ip: IpAddr = "127.0.0.1".parse().expect("ip");
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";
        let control = vec![0x00, 0x04, 0x02, 0x01, 0x00];
        let incomplete = ClientH3Capture {
            control: control.clone(),
            uni_types: vec![0x00],
            first_fields: Vec::new(),
            literal_huffman: false,
        };
        let complete = ClientH3Capture {
            control,
            uni_types: vec![0x00],
            first_fields: vec![
                ":method".into(),
                ":authority".into(),
                ":scheme".into(),
                ":path".into(),
            ],
            literal_huffman: true,
        };
        assert!(
            h3_spec(Some(&incomplete)).is_none(),
            "SETTINGS-only capture without first_fields must not produce a default H3 spec"
        );
        let tcp = TcpCapture {
            raw: Vec::new(),
            hello: HelloSpec::default(),
            h2: None,
        };
        let spec = QuicSpec {
            version: 1,
            dcid_len: 8,
            scid_len: 0,
            initial_datagram_size: 1250,
            transport_params: Vec::new(),
        };
        oracle.merge(
            ip,
            ua,
            Some(tcp),
            Some(QuicCapture {
                raw: Vec::new(),
                hello: HelloSpec::default(),
                spec: spec.clone(),
                h3: h3_spec(Some(&incomplete)),
            }),
        );
        let profile_path = out.join("edge-159-windows.json");
        assert!(
            !profile_path.exists(),
            "incomplete H3 capture must not write {}",
            profile_path.display()
        );
        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        assert!(
            !events.iter().any(|ev| ev.starts_with("done ")),
            "incomplete H3 capture must not emit done, got {events:?}"
        );

        oracle.merge(
            ip,
            ua,
            None,
            Some(QuicCapture {
                raw: Vec::new(),
                hello: HelloSpec::default(),
                spec,
                h3: h3_spec(Some(&complete)),
            }),
        );
        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        assert!(
            events.iter().any(|ev| ev == "done edge-159-windows"),
            "complete H3 capture must emit done, got {events:?}"
        );
        let saved: Value =
            serde_json::from_slice(&std::fs::read(&profile_path).expect("profile written"))
                .expect("valid json");
        let _ = std::fs::remove_dir_all(&out);
        assert_eq!(
            saved["quic"]["h3"]["pseudo_order"],
            json!([":method", ":authority", ":scheme", ":path"])
        );
        assert_eq!(saved["quic"]["h3"]["huffman"], json!(true));
    }

    /// The `|`-separated identity segment starting with `tag`.
    fn segment<'a>(identity: &'a str, tag: &str) -> &'a str {
        identity
            .split('|')
            .find(|s| s.starts_with(tag) && !s[tag.len()..].starts_with(char::is_alphabetic))
            .unwrap_or("")
    }

    fn tp_ids(spec: &Value) -> Vec<u64> {
        spec["transport_params"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|e| e["id"].as_u64())
                    .map(|id| if is_grease_tp(id) { 27 } else { id })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn settings(spec: &ClientSpec) -> Vec<SettingEntry> {
        spec.settings
            .iter()
            .map(|s| match s {
                SettingEntry::Grease { .. } => SettingEntry::Grease { value: 0 },
                other => other.clone(),
            })
            .collect()
    }

    #[tokio::test]
    async fn oracle_roundtrip() {
        let ca = Arc::new(SelfSignCa::new_memory().expect("ca"));
        let (tx, _events) = mpsc::unbounded_channel();
        let (bound_tx, bound_rx) = oneshot::channel();
        let stop = CancellationToken::new();
        tokio::spawn(serve_fingerprint_oracle(
            "127.0.0.1:0".parse().expect("addr"),
            ca,
            None,
            tx,
            bound_tx,
            stop.clone(),
        ));
        let addr = bound_rx.await.expect("bound");
        for loaded in profiles::all() {
            let p = &loaded.profile;
            let fp = profiles::profile_fingerprint(&p.id).expect("profile fingerprint");
            let url = format!("https://localhost:{}/fp.json", addr.port());
            let req = || {
                http::Request::get(&url)
                    .header("user-agent", &p.user_agent)
                    .body(Bytes::new())
                    .expect("request")
            };
            // TCP (HTTP/2 when the profile has it).
            let tcp = tokio::net::TcpStream::connect(addr).await.expect("tcp");
            let (io, alpn) = connect_fingerprinted_tls(
                Box::new(tcp),
                &fp,
                "localhost",
                &crate::UpstreamTlsPolicy::insecure(),
            )
            .await
            .expect("mirrored tls");
            assert_eq!(alpn.as_deref(), Some(&b"h2"[..]), "{}", p.id);
            let (_, body, _) = fingerprinted_h2_send(io, &fp, req(), 1 << 20)
                .await
                .expect("h2 send");
            let tcp_report: Value = serde_json::from_slice(&body).expect("json");
            let chromium = matches!(p.browser.as_str(), "chrome" | "edge");
            let want_identity = loaded.tcp_hello.identity();
            let got_identity = tcp_report["identity"].as_str().unwrap_or("");
            if chromium {
                assert_eq!(got_identity, want_identity, "{} tcp identity", p.id);
                if let Some(h2) = &p.tcp.h2 {
                    assert_eq!(tcp_report["akamai"], h2.akamai(), "{} akamai", p.id);
                }
            } else {
                assert_eq!(
                    segment(got_identity, "c"),
                    segment(&want_identity, "c"),
                    "{}",
                    p.id
                );
                assert_eq!(
                    segment(got_identity, "a"),
                    segment(&want_identity, "a"),
                    "{}",
                    p.id
                );
                if got_identity != want_identity {
                    eprintln!(
                        "{} tcp identity differs:\n  want {want_identity}\n  got  {got_identity}",
                        p.id
                    );
                }
            }

            let (Some(q), Some(qhello)) = (&p.quic, &loaded.quic_hello) else {
                continue;
            };
            let (_, body, _, ja4) = fingerprinted_h3_send(
                &fp,
                vec![addr],
                "localhost",
                &addr.to_string(),
                req(),
                1 << 20,
                &crate::UpstreamTlsPolicy::insecure(),
                Duration::from_secs(10),
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("{} h3 send: {e}", p.id));
            assert!(ja4.starts_with('q'));
            let report: Value = serde_json::from_slice(&body).expect("json");
            assert_eq!(report["protocol"], "h3");
            let want_q = qhello.identity();
            let got_q = report["quic_identity"].as_str().unwrap_or("");
            let want_spec = serde_json::to_value(&q.spec).expect("spec json");
            assert_eq!(
                tp_ids(&report["quic_spec"]),
                tp_ids(&want_spec),
                "{} TP ids",
                p.id
            );
            let got_h3: Option<ClientSpec> = serde_json::from_value(report["h3_spec"].clone()).ok();
            let want_h3 = profiles::h3_spec_of(loaded);
            if chromium {
                assert_eq!(got_q, want_q, "{} quic identity", p.id);
                let got_h3 = got_h3.expect("h3 spec captured");
                assert_eq!(
                    settings(&got_h3),
                    settings(&want_h3),
                    "{} h3 settings",
                    p.id
                );
                assert_eq!(
                    got_h3.pseudo_order, want_h3.pseudo_order,
                    "{} pseudo order",
                    p.id
                );
            } else {
                assert_eq!(segment(got_q, "c"), segment(&want_q, "c"), "{}", p.id);
                assert_eq!(segment(got_q, "a"), segment(&want_q, "a"), "{}", p.id);
                if got_q != want_q {
                    eprintln!(
                        "{} quic identity differs:\n  want {want_q}\n  got  {got_q}",
                        p.id
                    );
                }
            }
        }
        stop.cancel();
    }
}

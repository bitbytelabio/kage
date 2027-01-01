//! Traffic store benchmark: capture writes through the proxy, WebSocket round trips and an event
//! stream while others write, responses a hook for another host leaves alone, `record_raw`, body
//! searches and metadata lists over synthetic exchanges with mixed body sizes, on a temp store
//! under `target/tmp`.
//!
//! `cargo bench -p kage-proxy --bench store` (`KAGE_BENCH_N` sets the exchange count).

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures_util::{SinkExt as _, StreamExt as _};
use kage_proxy::{
    HookDef, NoAnnotations, PageQuery, RawExchange, SearchView, Traffic, TrafficOptions,
    compile_hooks,
};
use kage_query::{Query, TextOpts};
use kage_rewrite::{Matchers, PHASE_RESPONSE};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

const CLIENTS: usize = 64;
const WRITERS: usize = 8;
const HOSTS: usize = 20;
/// One body in this many holds the needle the searches look for.
const NEEDLE_EVERY: usize = 500;

const WORDS: &[&str] = &[
    "account", "balance", "customer", "delivery", "endpoint", "function", "gateway", "history",
    "invoice", "journal", "keyword", "location", "message", "number", "object", "payment", "query",
    "response", "session", "transfer", "update", "version", "window", "yearly", "zone", "return",
    "const", "null", "true", "false", "données", "код",
];

/// xorshift64*: the same exchanges on every run.
struct Rng(u64);

impl Rng {
    fn new(i: usize) -> Self {
        Self((i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

struct Sample {
    path: String,
    status: i32,
    content_type: &'static str,
    gzip: bool,
    body: Vec<u8>,
}

/// 70% ~1 KB, 20% ~6 KB, 7% ~24 KB, 2.5% ~80 KB, 0.5% ~300 KB (spilled); 1 in 10 gzipped.
fn sample(i: usize) -> Sample {
    let mut rng = Rng::new(i);
    let size = match rng.next() % 1000 {
        0..700 => 600 + rng.next() % 800,
        700..900 => 4_000 + rng.next() % 4_000,
        900..970 => 16_000 + rng.next() % 16_000,
        970..995 => 60_000 + rng.next() % 40_000,
        _ => 280_000 + rng.next() % 40_000,
    };
    let size = usize::try_from(size).expect("body size");
    let mut text = format!("{{\"id\":{i},\"items\":[");
    while text.len() < size {
        let r = rng.next();
        text.push('"');
        text.push_str(WORDS[(r % WORDS.len() as u64) as usize]);
        text.push_str("\":\"");
        text.push_str(&format!("{:x}", r >> 40));
        text.push_str("\",");
    }
    if i.is_multiple_of(NEEDLE_EVERY) {
        text.push_str(&format!("\"benchneedle-{i}\""));
    }
    text.push_str("]}");
    let gzip = i % 10 == 3 || (i / NEEDLE_EVERY) % 2 == 1 && i.is_multiple_of(NEEDLE_EVERY);
    let body = if gzip {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(text.as_bytes()).expect("gzip");
        e.finish().expect("gzip")
    } else {
        text.into_bytes()
    };
    Sample {
        path: format!("/api/v1/{}/{i}?page={}", WORDS[i % 25], i % 7),
        status: [200, 200, 200, 200, 302, 404, 200, 500][i % 8],
        content_type: "application/json; charset=utf-8",
        gzip,
        body,
    }
}

const REQUEST_HEADERS: &[(&str, &str)] = &[
    (
        "User-Agent",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    ),
    ("Accept", "application/json, text/plain, */*"),
    ("Accept-Language", "en-US,en;q=0.9"),
    (
        "Cookie",
        "sid=5f2b9c0d7e8a4b1c9d3e6f7a8b9c0d1e; theme=dark; csrftoken=Zk3vQx81",
    ),
    (
        "Authorization",
        "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmN",
    ),
];

fn raw(i: usize) -> RawExchange {
    let s = sample(i);
    let mut response_headers = vec![
        ("Content-Type".to_owned(), s.content_type.to_owned()),
        ("Server".to_owned(), "nginx".to_owned()),
    ];
    if s.gzip {
        response_headers.push(("Content-Encoding".to_owned(), "gzip".to_owned()));
    }
    RawExchange {
        method: "GET".to_owned(),
        url: format!("https://h{}.bench.test{}", i % HOSTS, s.path),
        status: s.status,
        request_headers: REQUEST_HEADERS
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        response_headers,
        response_body: s.body,
        ..RawExchange::default()
    }
}

struct TempStore(PathBuf);

impl TempStore {
    fn new(name: &str) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("store-bench-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("bench dir");
        Self(dir)
    }
}

impl Drop for TempStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rate(label: &str, n: usize, took: Duration) {
    println!(
        "{label:<44} {:>9.0} exchanges/s  ({:.2} s)",
        n as f64 / took.as_secs_f64(),
        took.as_secs_f64()
    );
}

/// Runs `f` `runs` times and prints p50 and p95.
fn latency(label: &str, runs: usize, mut f: impl FnMut()) {
    f();
    let mut took: Vec<Duration> = (0..runs)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed()
        })
        .collect();
    percentiles(label, &mut took, 95);
}

/// Prints p50 and the `high` percentile of `took`.
fn percentiles(label: &str, took: &mut [Duration], high: usize) {
    took.sort_unstable();
    let at = |p: usize| took[(took.len() * p / 100).min(took.len() - 1)].as_secs_f64() * 1e3;
    println!(
        "{label:<44} p50 {:>9.3} ms  p{high} {:>9.3} ms",
        at(50),
        at(high)
    );
}

/// Waits until every committed exchange is in the full-text index.
fn wait_indexed(tr: &Traffic) {
    loop {
        let left: i64 = tr
            .db()
            .query_row("SELECT COUNT(*) FROM ex_fts_pending", [], |r| r.get(0))
            .expect("pending");
        if left == 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Answers `GET /…/<i>?…` with sample `i`.
async fn serve_origin(tcp: TcpStream, samples: Arc<Vec<Sample>>) -> std::io::Result<()> {
    let (r, mut w) = tcp.into_split();
    let mut r = BufReader::new(r);
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let i: usize = line
            .split([' ', '?'])
            .nth(1)
            .and_then(|p| p.rsplit('/').next())
            .and_then(|i| i.parse().ok())
            .expect("sample index");
        while line.trim_end() != "" {
            line.clear();
            r.read_line(&mut line).await?;
        }
        let s = &samples[i];
        let enc = if s.gzip {
            "Content-Encoding: gzip\r\n"
        } else {
            ""
        };
        let head = format!(
            "HTTP/1.1 {} X\r\nContent-Type: {}\r\nServer: nginx\r\n{enc}Content-Length: {}\r\n\r\n",
            s.status,
            s.content_type,
            s.body.len()
        );
        w.write_all(head.as_bytes()).await?;
        w.write_all(&s.body).await?;
    }
}

/// Sends samples through `proxy` until `next` runs out.
async fn client(proxy: SocketAddr, origin: SocketAddr, samples: &[Sample], next: &AtomicUsize) {
    let (r, mut w) = TcpStream::connect(proxy).await.expect("proxy").into_split();
    let mut r = BufReader::new(r);
    let mut line = String::new();
    let mut body = Vec::new();
    loop {
        let i = next.fetch_add(1, Ordering::Relaxed);
        let Some(s) = samples.get(i) else { return };
        let mut req = format!(
            "GET http://{origin}{} HTTP/1.1\r\nHost: {origin}\r\n",
            s.path
        );
        for (k, v) in REQUEST_HEADERS {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        w.write_all(req.as_bytes()).await.expect("send");
        let mut len = 0usize;
        loop {
            line.clear();
            r.read_line(&mut line).await.expect("head");
            let l = line.trim_end();
            if l.is_empty() {
                break;
            }
            if let Some((k, v)) = l.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                len = v.trim().parse().expect("length");
            }
        }
        body.resize(len, 0);
        r.read_exact(&mut body).await.expect("body");
    }
}

/// Serves `samples` on a local port.
async fn origin(samples: Arc<Vec<Sample>>) -> SocketAddr {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let addr = origin.local_addr().expect("origin addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = origin.accept().await {
            tokio::spawn(serve_origin(tcp, Arc::clone(&samples)));
        }
    });
    addr
}

/// A store at `store` recording the traffic of a proxy on a local port.
async fn proxied(store: &TempStore) -> (Arc<Traffic>, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy");
    let proxy = listener.local_addr().expect("proxy addr");
    let tr = Traffic::open(&store.0, TrafficOptions::new(proxy.to_string())).expect("open");
    let t = Arc::clone(&tr);
    tokio::spawn(async move { t.serve_listener(listener).await });
    (tr, proxy)
}

fn capture(n: usize) {
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let store = TempStore::new("capture");
    let samples: Arc<Vec<Sample>> = Arc::new((0..n).map(sample).collect());
    let tr = rt.block_on(async {
        let origin_addr = origin(Arc::clone(&samples)).await;
        let (tr, proxy) = proxied(&store).await;
        let next = Arc::new(AtomicUsize::new(0));
        let start = Instant::now();
        let clients: Vec<_> = (0..CLIENTS)
            .map(|_| {
                let (samples, next) = (Arc::clone(&samples), Arc::clone(&next));
                tokio::spawn(async move { client(proxy, origin_addr, &samples, &next).await })
            })
            .collect();
        for c in clients {
            c.await.expect("client");
        }
        tr.flush();
        rate("capture (proxied, committed)", n, start.elapsed());
        wait_indexed(&tr);
        rate(
            "capture (proxied, committed and indexed)",
            n,
            start.elapsed(),
        );
        tr
    });
    assert_eq!(tr.count().expect("count"), i32::try_from(n).expect("n"));
    tr.close().expect("close");
}

/// The messages stored of the only stream in `tr`, once its end is recorded.
async fn stored_messages(tr: &Traffic) -> i32 {
    loop {
        tr.flush();
        let open: i64 = tr
            .db()
            .query_row("SELECT COUNT(*) FROM open_streams", [], |r| r.get(0))
            .expect("open streams");
        if open == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let (rows, _) = tr
        .websocket_page("all", "", None, None, 1)
        .expect("streams");
    let page = tr
        .stream_message_page_by_direction(&rows[0].id, "", 0, 1)
        .expect("messages");
    page.message_total
}

/// Opens a tunnel to `origin` through `proxy`.
async fn tunnel(proxy: SocketAddr, origin: SocketAddr) -> TcpStream {
    let mut tcp = TcpStream::connect(proxy).await.expect("proxy");
    tcp.write_all(format!("CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n").as_bytes())
        .await
        .expect("connect");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await.expect("connect reply"));
    }
    tcp
}

/// Echoes `n` WebSocket messages one by one, then reads `n` events an origin sends at once, each
/// while 8 threads record exchanges.
fn streams(n: usize) {
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    for (name, busy) in [("idle store", false), ("8 writers", true)] {
        for kind in ["websocket", "sse"] {
            let store = TempStore::new(kind);
            let (tr, proxy) = rt.block_on(proxied(&store));
            let stop = AtomicBool::new(false);
            std::thread::scope(|s| {
                for w in 0..if busy { WRITERS } else { 0 } {
                    let (tr, stop) = (&tr, &stop);
                    s.spawn(move || {
                        let mut i = w;
                        while !stop.load(Ordering::Relaxed) {
                            tr.record_raw(raw(i)).expect("record");
                            i += WRITERS;
                        }
                    });
                }
                let label = format!("{kind} ({name})");
                if kind == "websocket" {
                    rt.block_on(echo(&label, n, &tr, proxy));
                } else {
                    rt.block_on(events(&label, n, &tr, proxy));
                }
                stop.store(true, Ordering::Relaxed);
            });
            tr.close().expect("close");
        }
    }
}

async fn echo(label: &str, n: usize, tr: &Traffic, proxy: SocketAddr) {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let addr = origin.local_addr().expect("origin addr");
    tokio::spawn(async move {
        let (tcp, _) = origin.accept().await.expect("accept");
        let mut ws = tokio_tungstenite::accept_async(tcp).await.expect("upgrade");
        while let Some(Ok(m)) = ws.next().await {
            if m.is_text() {
                ws.send(m).await.expect("echo");
            }
        }
    });
    let tcp = tunnel(proxy, addr).await;
    let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/chat"), tcp)
        .await
        .expect("handshake");
    let mut took = Vec::with_capacity(n);
    for i in 0..n {
        let t = Instant::now();
        ws.send(Message::text(format!("message {i}")))
            .await
            .expect("send");
        ws.next().await.expect("open").expect("echo");
        took.push(t.elapsed());
    }
    percentiles(&format!("{label}, round trip"), &mut took, 99);
    let _ = ws.close(None).await;
    while ws.next().await.is_some() {}
    let stored = stored_messages(tr).await;
    println!("{:<44} {stored} of {}", format!("{label}, stored"), 2 * n);
}

async fn events(label: &str, n: usize, tr: &Traffic, proxy: SocketAddr) {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let addr = origin.local_addr().expect("origin addr");
    tokio::spawn(async move {
        let (mut tcp, _) = origin.accept().await.expect("accept");
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(tcp.read_u8().await.expect("request"));
        }
        let mut answer = String::from(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        );
        for i in 0..n {
            answer.push_str(&format!("id: {i}\ndata: event {i}\n\n"));
        }
        tcp.write_all(answer.as_bytes()).await.expect("answer");
    });
    let mut tcp = TcpStream::connect(proxy).await.expect("proxy");
    tcp.write_all(
        format!("GET http://{addr}/feed HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .expect("send");
    let start = Instant::now();
    let mut answer = Vec::new();
    tcp.read_to_end(&mut answer).await.expect("answer");
    let took = start.elapsed();
    let stored = stored_messages(tr).await;
    println!(
        "{label:<44} read in {:.1} ms, {stored} of {n} stored after {:.1} ms",
        took.as_secs_f64() * 1e3,
        start.elapsed().as_secs_f64() * 1e3
    );
}

/// 1 MiB responses without a hook and with one for another host, the fastest of 5 passes.
fn foreign_hook() {
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let samples: Arc<Vec<Sample>> = Arc::new(
        (0..200)
            .map(|i| Sample {
                path: format!("/big/{i}"),
                status: 200,
                content_type: "text/plain",
                gzip: false,
                body: vec![b'a'; 1 << 20],
            })
            .collect(),
    );
    for hooked in [false, true] {
        let store = TempStore::new("hook");
        rt.block_on(async {
            let origin_addr = origin(Arc::clone(&samples)).await;
            let (tr, proxy) = proxied(&store).await;
            if hooked {
                let (hooks, errs) = compile_hooks(
                    &[HookDef {
                        id: 1,
                        name: "other host".to_owned(),
                        enabled: true,
                        phase: PHASE_RESPONSE.to_owned(),
                        matchers: Matchers {
                            host: "other.bench.test".to_owned(),
                            ..Matchers::default()
                        },
                        source: "fn on_response(req, resp) { resp.status = 201; }".to_owned(),
                        ..HookDef::default()
                    }],
                    b"k",
                );
                assert!(errs.is_empty(), "{errs:?}");
                tr.set_tamper_hooks(Some(Arc::new(hooks)));
            }
            let mut best = Duration::MAX;
            for _ in 0..5 {
                let start = Instant::now();
                client(proxy, origin_addr, &samples, &AtomicUsize::new(0)).await;
                best = best.min(start.elapsed());
            }
            let label = if hooked {
                "1 MiB bodies, hook for another host"
            } else {
                "1 MiB bodies, no hook"
            };
            rate(label, samples.len(), best);
            tr.close().expect("close");
        });
    }
}

fn record_parallel(n: usize) {
    let store = TempStore::new("raw-parallel");
    let tr = Traffic::open(&store.0, TrafficOptions::new("")).expect("open");
    let mut parts: Vec<Vec<RawExchange>> = (0..WRITERS).map(|_| Vec::new()).collect();
    for i in 0..n {
        parts[i % WRITERS].push(raw(i));
    }
    let start = Instant::now();
    std::thread::scope(|s| {
        for part in parts {
            s.spawn(|| {
                for e in part {
                    tr.record_raw(e).expect("record");
                }
            });
        }
    });
    rate("record_raw (8 threads)", n, start.elapsed());
    wait_indexed(&tr);
    rate("record_raw (8 threads, indexed)", n, start.elapsed());
    tr.close().expect("close");
}

fn reads(tr: &Traffic) {
    let view = SearchView {
        redact: true,
        mask: None,
    };
    let base = PageQuery::default();
    // The same page read from every row and from the rows the index leaves.
    let search = |label: &str, q: &str, runs: usize, hits: usize| {
        let query = Query::parse(q, TextOpts::default()).expect("query");
        latency(&format!("{label}, scan"), runs, || {
            let page = tr
                .query_scan(
                    &NoAnnotations,
                    &base,
                    &query,
                    None,
                    None,
                    50,
                    &mut |m, d| tr.deep_hit(m, d, true, None),
                )
                .expect("scan");
            assert_eq!(page.rows.len(), hits, "{q}");
        });
        latency(&format!("{label}, index"), runs, || {
            let page = tr
                .query_page(&NoAnnotations, &base, &query, None, None, 50, view)
                .expect("search");
            assert_eq!(page.rows.len(), hits, "{q}");
        });
    };
    let window = tr.count().expect("count").min(5_000);
    let rare = usize::try_from(window).expect("window") / NEEDLE_EVERY;
    search("body text, rare", "body:benchneedle", 20, rare);
    search("body regex, rare", "body:/benchneedle-[0-9]+/", 20, rare);
    search("body text, common", "body:customer", 20, 50);
    search("body regex, no literal", "body:/[0-9]{30}/", 5, 0);
    for (label, status) in [("list host + 2xx", "2xx"), ("list host + 404", "404")] {
        let q = PageQuery {
            host_exact: "h5.bench.test".to_owned(),
            status: status.to_owned(),
            ..PageQuery::default()
        };
        latency(label, 200, || {
            tr.list(&q, None, 50).expect("list");
        });
    }
}

fn main() {
    let n = std::env::var("KAGE_BENCH_N")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(10_000);
    println!("{n} exchanges");
    capture(n);
    streams(n);
    foreign_hook();
    record_parallel(n);

    let store = TempStore::new("raw");
    let tr = Traffic::open(&store.0, TrafficOptions::new("")).expect("open");
    let exchanges: Vec<RawExchange> = (0..n).map(raw).collect();
    let start = Instant::now();
    for e in exchanges {
        tr.record_raw(e).expect("record");
    }
    rate("record_raw (1 thread)", n, start.elapsed());
    wait_indexed(&tr);
    rate("record_raw (1 thread, indexed)", n, start.elapsed());
    reads(&tr);
    tr.close().expect("close");
}

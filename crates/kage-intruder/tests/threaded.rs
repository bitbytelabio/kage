//! The threaded engine against a raw HTTP/1.1 test server.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kage_intruder::{
    CancellationToken, CheckRequest, Error, Limits, LogSink, OnResponse, OpenFile, Redirects,
    Resolve, RunConfig, RunOutcome, RunPersona, run,
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const REQ: &str = "GET /%s HTTP/1.1\r\nHost: test\r\n\r\n";

#[derive(Clone, Copy, Default)]
struct Opts {
    /// Close the first connection after reading its first request, without answering.
    drop_first: bool,
    /// Answer 404 for odd numeric paths.
    odd_404: bool,
    tls: bool,
    /// Answer with `Set-Cookie: s=<path>`.
    set_cookie: bool,
    /// `/r` answers 302 to `/final`, `/off` 302 to another host.
    redirects: bool,
    /// `/away` answers 307 to this URL.
    away: Option<&'static str>,
}

#[derive(Default)]
struct Log {
    accepted: AtomicUsize,
    dropped: AtomicBool,
    /// When the first byte of any request arrived.
    first_byte: Mutex<Option<Instant>>,
    /// When each request's final byte arrived.
    completed: Mutex<Vec<Instant>>,
}

struct Server {
    addr: SocketAddr,
    log: Arc<Log>,
}

impl Server {
    fn endpoint(&self, scheme: &str) -> String {
        format!("{scheme}://{}", self.addr)
    }
}

fn tls_acceptor() -> TlsAcceptor {
    let ck =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("self-signed cert");
    let cert: CertificateDer<'static> = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server cert");
    TlsAcceptor::from(Arc::new(cfg))
}

async fn serve(opts: Opts) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let log = Arc::new(Log::default());
    let acceptor = opts.tls.then(tls_acceptor);
    let l = Arc::clone(&log);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            l.accepted.fetch_add(1, Ordering::SeqCst);
            let l = Arc::clone(&l);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                match acceptor {
                    Some(a) => {
                        if let Ok(tls) = a.accept(tcp).await {
                            conn(tls, opts, l).await;
                        }
                    }
                    None => conn(tcp, opts, l).await,
                }
            });
        }
    });
    Server { addr, log }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

async fn conn<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, opts: Opts, log: Arc<Log>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = match s.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        log.first_byte
            .lock()
            .unwrap()
            .get_or_insert_with(Instant::now);
        buf.extend_from_slice(&chunk[..n]);
        while let Some(end) = find(&buf, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let cl: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            if buf.len() < end + 4 + cl {
                break;
            }
            buf.drain(..end + 4 + cl);
            log.completed.lock().unwrap().push(Instant::now());
            if opts.drop_first && !log.dropped.swap(true, Ordering::SeqCst) {
                return;
            }
            let path = head.split(' ').nth(1).unwrap_or("/").to_owned();
            let odd = path
                .trim_start_matches('/')
                .parse::<u32>()
                .is_ok_and(|n| n % 2 == 1);
            let status = if opts.odd_404 && odd {
                "404 Not Found"
            } else {
                "200 OK"
            };
            let cookie = if opts.set_cookie {
                format!("Set-Cookie: s={path}\r\n")
            } else {
                String::new()
            };
            let location = match path.as_str() {
                "/r" if opts.redirects => Some("/final"),
                "/off" if opts.redirects => Some("http://elsewhere.invalid/x"),
                "/away" => opts.away,
                _ => None,
            };
            let resp = match location {
                Some(to) => {
                    format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n")
                }
                None => format!(
                    "HTTP/1.1 {status}\r\n{cookie}Content-Length: {}\r\n\r\n{path}",
                    path.len()
                ),
            };
            if s.write_all(resp.as_bytes()).await.is_err() {
                return;
            }
        }
    }
}

async fn run_script(script: &str, endpoint: String) -> Result<RunOutcome, Error> {
    run_with(script, endpoint, RunConfig::default()).await
}

async fn run_with(script: &str, endpoint: String, base: RunConfig) -> Result<RunOutcome, Error> {
    let cfg = RunConfig {
        script: script.to_owned(),
        request: REQ.as_bytes().to_vec(),
        endpoint,
        ..base
    };
    let rt = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || run(cfg, rt))
        .await
        .expect("script thread")
}

#[tokio::test(flavor = "multi_thread")]
async fn numbers_script() {
    let srv = serve(Opts::default()).await;
    let out = run_script(
        include_str!("../scripts/numbers.rhai"),
        srv.endpoint("http"),
    )
    .await
    .unwrap();
    assert_eq!(out.script_error, None);
    assert_eq!(out.rows.len(), 10);
    let mut bodies: Vec<String> = out
        .rows
        .iter()
        .map(|r| {
            assert_eq!(r.status, 200, "{r:?}");
            r.response
                .as_deref()
                .unwrap()
                .rsplit("\r\n")
                .next()
                .unwrap()
                .to_owned()
        })
        .collect();
    bodies.sort();
    let expected: Vec<String> = (10..20).map(|i| format!("/{i}")).collect();
    assert_eq!(bodies, expected);
}

#[tokio::test(flavor = "multi_thread")]
async fn pipelining_uses_one_connection() {
    let srv = serve(Opts::default()).await;
    let script = r#"
        fn queue_requests(target, wordlists) {
            let engine = request_engine(#{ endpoint: target.endpoint, pipeline: true,
                concurrent_connections: 1, requests_per_connection: 10 });
            for x in 0..10 { engine.queue(target.req, x); }
        }
        fn handle_response(req, interesting) { table.add(req); }
    "#;
    let out = run_script(script, srv.endpoint("http")).await.unwrap();
    assert_eq!(out.rows.len(), 10);
    assert!(out.rows.iter().all(|r| r.status == 200));
    assert_eq!(srv.log.accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn gate_releases_last_bytes_together() {
    let srv = serve(Opts::default()).await;
    let script = r#"
        fn queue_requests(target, wordlists) {
            let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 5 });
            for x in 0..5 { engine.queue(target.req, x, #{ gate: "g" }); }
            sleep(300);
            engine.open_gate("g");
        }
        fn handle_response(req, interesting) { table.add(req); }
    "#;
    let out = run_script(script, srv.endpoint("http")).await.unwrap();
    assert_eq!(out.rows.len(), 5);
    let first = srv.log.first_byte.lock().unwrap().expect("bytes arrived");
    let done = srv.log.completed.lock().unwrap().clone();
    assert_eq!(done.len(), 5);
    // The script sleeps 300ms after queueing, but `first` is stamped when the
    // server reads the first bytes, which lands slightly after `sleep` starts.
    for t in &done {
        assert!(
            t.duration_since(first) >= Duration::from_millis(250),
            "{:?}",
            t.duration_since(first)
        );
    }
    let (lo, hi) = (done.iter().min().unwrap(), done.iter().max().unwrap());
    assert!(
        hi.duration_since(*lo) <= Duration::from_millis(100),
        "spread {:?}",
        hi.duration_since(*lo)
    );
}

const RETRY: &str = r#"
    fn queue_requests(target, wordlists) {
        let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1,
            max_retries_per_request: MAXR });
        engine.queue(target.req, "a");
    }
    fn handle_response(req, interesting) {
        if type_of(req.error) == "string" && interesting { req.label = "error-interesting"; }
        table.add(req);
    }
"#;

#[tokio::test(flavor = "multi_thread")]
async fn retries_dropped_connection() {
    let srv = serve(Opts {
        drop_first: true,
        ..Opts::default()
    })
    .await;
    let out = run_script(&RETRY.replace("MAXR", "3"), srv.endpoint("http"))
        .await
        .unwrap();
    assert_eq!(out.rows.len(), 1);
    assert_eq!(out.rows[0].status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_retries_reports_error() {
    let srv = serve(Opts {
        drop_first: true,
        ..Opts::default()
    })
    .await;
    let out = run_script(&RETRY.replace("MAXR", "0"), srv.endpoint("http"))
        .await
        .unwrap();
    assert_eq!(out.rows.len(), 1);
    let row = &out.rows[0];
    assert_eq!(row.status, 0);
    assert!(row.error.is_some());
    assert_eq!(row.response, None);
    assert_eq!(row.label, "error-interesting");
}

#[tokio::test(flavor = "multi_thread")]
async fn decorators_filter_and_dedupe() {
    let srv = serve(Opts {
        odd_404: true,
        ..Opts::default()
    })
    .await;
    let out = run_script(
        include_str!("../scripts/decorators.rhai"),
        srv.endpoint("http"),
    )
    .await
    .unwrap();
    assert_eq!(out.rows.len(), 1, "{:?}", out.rows);
    assert_eq!(out.rows[0].status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn completed_and_closure_callback() {
    let srv = serve(Opts::default()).await;
    let script = r#"
        fn queue_requests(target, wordlists) {
            let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 2 });
            for x in 0..3 {
                engine.queue(target.req, x, #{ callback: |req, i| { req.engine.set_state("n", 1); table.add(req); } });
            }
        }
        fn handle_response(req, interesting) { throw "not called"; }
        fn completed(requests) {
            for r in requests { r.label = `${requests.len()}:${r.engine.state("n")}`; }
        }
    "#;
    let out = run_script(script, srv.endpoint("http")).await.unwrap();
    assert_eq!(out.callback_errors, 0);
    assert_eq!(out.rows.len(), 3);
    assert!(out.rows.iter().all(|r| r.label == "3:1"), "{:?}", out.rows);
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_queue_requests() {
    let err = run_script(
        "fn handle_response(req, interesting) {}",
        "http://127.0.0.1:1".to_owned(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, Error::MissingFunction(_)), "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_without_verification() {
    let srv = serve(Opts {
        tls: true,
        ..Opts::default()
    })
    .await;
    let out = run_script(
        include_str!("../scripts/numbers.rhai"),
        srv.endpoint("https"),
    )
    .await
    .unwrap();
    assert_eq!(out.rows.len(), 10);
    assert!(out.rows.iter().all(|r| r.status == 200), "{:?}", out.rows);
}

const THREE: &str = r#"
    fn queue_requests(target, wordlists) {
        let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1,
            max_retries_per_request: 1 });
        for x in 0..3 { engine.queue(target.req, x); }
    }
    fn handle_response(req, interesting) { table.add(req); }
"#;

#[tokio::test(flavor = "multi_thread")]
async fn resolve_pins_address() {
    let srv = serve(Opts::default()).await;
    let addr = srv.addr;
    let resolve: Resolve = Arc::new(move |_, _| Box::pin(async move { Ok(vec![addr]) }));
    let base = RunConfig {
        resolve: Some(resolve),
        ..RunConfig::default()
    };
    let endpoint = format!("http://gated.invalid:{}", addr.port());
    let out = run_with(THREE, endpoint, base).await.unwrap();
    assert_eq!(out.rows.len(), 3);
    assert!(out.rows.iter().all(|r| r.status == 200), "{:?}", out.rows);
}

#[tokio::test(flavor = "multi_thread")]
async fn resolve_refusal_fails_rows() {
    let srv = serve(Opts::default()).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&calls);
    let resolve: Resolve = Arc::new(move |_, _| {
        c.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err("refused".to_owned()) })
    });
    let base = RunConfig {
        resolve: Some(resolve),
        ..RunConfig::default()
    };
    let out = run_with(THREE, srv.endpoint("http"), base).await.unwrap();
    assert_eq!(out.rows.len(), 3);
    assert!(
        out.rows
            .iter()
            .all(|r| r.error.as_deref().is_some_and(|e| e.contains("refused"))),
        "{:?}",
        out.rows
    );
    assert_eq!(srv.log.accepted.load(Ordering::SeqCst), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_stops_run() {
    let srv = serve(Opts::default()).await;
    let script = r#"
        fn queue_requests(target, wordlists) {
            let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 2 });
            queue_forever(engine, target.req);
        }
        fn handle_response(req, interesting) { }
    "#;
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        c.cancel();
    });
    let base = RunConfig {
        cancel,
        ..RunConfig::default()
    };
    let began = Instant::now();
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        run_with(script, srv.endpoint("http"), base),
    )
    .await
    .expect("run stops within 5 s");
    assert!(began.elapsed() < Duration::from_secs(5));
    out.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn log_sink_captures_print() {
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let l = Arc::clone(&lines);
    let log: LogSink = Arc::new(move |s| l.lock().unwrap().push(s.to_owned()));
    let script = r#"
        print("hello");
        fn queue_requests(target, wordlists) { }
        fn handle_response(req, interesting) { }
    "#;
    let base = RunConfig {
        log: Some(log),
        ..RunConfig::default()
    };
    let out = run_with(script, "http://127.0.0.1:1".to_owned(), base)
        .await
        .unwrap();
    assert_eq!(out.script_error, None);
    assert!(lines.lock().unwrap().iter().any(|s| s == "hello"));
}

#[tokio::test(flavor = "multi_thread")]
async fn order_ranks_gate_answers() {
    let srv = serve(Opts::default()).await;
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let l = Arc::clone(&lines);
    let log: LogSink = Arc::new(move |s| l.lock().unwrap().push(s.to_owned()));
    let script = r#"
        fn queue_requests(target, wordlists) {
            let e = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 3 });
            e.queue(target.req, "1", #{ gate: "g" });
            e.queue(target.req, "2", #{ gate: "g" });
            e.open_gate("g");
            e.queue(target.req, "3");
        }
        fn handle_response(req, interesting) {
            if req.template != target.req { throw `template: ${req.template}`; }
            table.add(req);
        }
        fn completed(requests) {
            let orders = requests.filter(|r| r.gate == "g").map(|r| r.order);
            orders.sort();
            print(`gated ${orders}`);
            for r in requests.filter(|r| r.gate == ()) { print(`ungated ${r.order}`); }
        }
    "#;
    let base = RunConfig {
        log: Some(log),
        ..RunConfig::default()
    };
    let out = run_with(script, srv.endpoint("http"), base).await.unwrap();
    let lines = lines.lock().unwrap();
    assert_eq!(out.script_error, None);
    assert_eq!(out.callback_errors, 0, "{lines:#?}");
    assert_eq!(out.rows.len(), 3);
    assert!(lines.iter().any(|s| s == "gated [0, 1]"), "{lines:#?}");
    assert!(lines.iter().any(|s| s == "ungated 0"), "{lines:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn open_file_hook() {
    let open_file: OpenFile = Arc::new(|_| Err("denied".to_owned()));
    let script = r#"
        fn queue_requests(target, wordlists) { read_file("x"); }
        fn handle_response(req, interesting) { }
    "#;
    let base = RunConfig {
        open_file: Some(open_file),
        ..RunConfig::default()
    };
    let out = run_with(script, "http://127.0.0.1:1".to_owned(), base)
        .await
        .unwrap();
    let err = out.script_error.expect("script error");
    assert!(err.contains("read_file: x: denied"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn check_request_vets_each_queued_request() {
    let srv = serve(Opts::default()).await;
    let seen = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let s = Arc::clone(&seen);
    let check: CheckRequest = Arc::new(move |ep, req| {
        let method = String::from_utf8_lossy(req.split(|b| *b == b' ').next().unwrap_or_default())
            .into_owned();
        s.lock().unwrap().push((ep.host.clone(), method.clone()));
        if method == "POST" {
            Err("mutation lease required".to_owned())
        } else {
            Ok(())
        }
    });
    // The method arrives as a payload, so only the substituted bytes reveal it.
    let script = r#"
        fn queue_requests(target, wordlists) {
            let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1 });
            engine.queue("%s /x HTTP/1.1\r\nHost: test\r\n\r\n", "GET");
            engine.queue("%s /x HTTP/1.1\r\nHost: test\r\n\r\n", "POST");
        }
        fn handle_response(req, interesting) { table.add(req); }
    "#;
    let base = RunConfig {
        check_request: Some(check),
        ..RunConfig::default()
    };
    let out = run_with(script, srv.endpoint("http"), base).await.unwrap();
    let err = out.script_error.expect("POST refused");
    assert!(err.contains("queue: mutation lease required"), "{err}");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            ("127.0.0.1".to_owned(), "GET".to_owned()),
            ("127.0.0.1".to_owned(), "POST".to_owned())
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_goes_through_upstream() {
    // A CONNECT proxy that then answers the request itself.
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let proxy = ln.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(String::new()));
    let seen2 = Arc::clone(&seen);
    tokio::spawn(async move {
        let (mut s, _) = ln.accept().await.expect("accept");
        let mut got = Vec::new();
        let mut buf = [0u8; 2048];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut buf).await.expect("read");
            if n == 0 {
                return;
            }
            got.extend_from_slice(&buf[..n]);
        }
        *seen2.lock().unwrap() = String::from_utf8_lossy(&got)
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned();
        s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .expect("established");
        let mut req = Vec::new();
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut buf).await.expect("read");
            if n == 0 {
                return;
            }
            req.extend_from_slice(&buf[..n]);
        }
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await;
    });
    let script = r#"
        fn queue_requests(target, wordlists) {
            let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1 });
            engine.queue(target.req, "x");
        }
        fn handle_response(req, interesting) { table.add(req); }
    "#;
    let route = url::Url::parse(&format!("http://{proxy}")).expect("url");
    let base = RunConfig {
        upstream: Some(Arc::new(move |_: &str| Some(route.clone()))),
        ..RunConfig::default()
    };
    let out = run_with(script, "http://target.test:8080".to_owned(), base)
        .await
        .unwrap();
    assert_eq!(out.script_error, None);
    assert_eq!(out.rows.len(), 1);
    assert_eq!(out.rows[0].status, 200, "{:?}", out.rows[0]);
    assert_eq!(*seen.lock().unwrap(), "CONNECT target.test:8080 HTTP/1.1");
}

fn with_extra_wordlist(name: &str, text: &str) -> RunConfig {
    RunConfig {
        extra_wordlists: vec![(name.to_owned(), Arc::from(text))],
        ..RunConfig::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn extra_wordlist_iterates_lines() {
    let srv = serve(Opts::default()).await;
    let script = r#"
        fn queue_requests(target, wordlists) {
            let engine = request_engine(#{ endpoint: target.endpoint });
            for w in wordlists.xtra { engine.queue(target.req, w); }
        }
        fn handle_response(req, interesting) { table.add(req); }
    "#;
    let base = with_extra_wordlist("xtra", "a\r\nb\nc");
    let out = run_with(script, srv.endpoint("http"), base).await.unwrap();
    assert_eq!(out.script_error, None);
    let mut bodies: Vec<String> = out
        .rows
        .iter()
        .map(|r| {
            let resp = r.response.as_deref().unwrap();
            resp.rsplit("\r\n").next().unwrap().to_owned()
        })
        .collect();
    bodies.sort();
    assert_eq!(bodies, ["/a", "/b", "/c"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn extra_wordlist_reserved_name_fails() {
    for name in ["common", "bruteforce"] {
        let base = with_extra_wordlist(name, "x");
        let err = run_with(THREE, "http://127.0.0.1:1".to_owned(), base)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Wordlist(m) if m.contains(name)),
            "{err:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn extra_wordlist_invalid_name_fails() {
    let base = with_extra_wordlist("Bad-Name", "x");
    let err = run_with(THREE, "http://127.0.0.1:1".to_owned(), base)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Wordlist(_)), "{err:?}");
}

fn with_limits(limits: Limits) -> RunConfig {
    RunConfig {
        limits,
        ..RunConfig::default()
    }
}

const THREE_REQUESTS: &str = r#"
    fn queue_requests(target, wordlists) {
        let engine = request_engine(#{ endpoint: target.endpoint, max_retries_per_request: 1 });
        for x in 0..3 { engine.queue(target.req, x); }
    }
    fn handle_response(req, interesting) { table.add(req); }
"#;

#[tokio::test(flavor = "multi_thread")]
async fn limits_default_connections_to_cap() {
    let srv = serve(Opts::default()).await;
    let limits = Limits {
        max_concurrent_connections: 2,
        ..Limits::default()
    };
    let out = run_with(THREE_REQUESTS, srv.endpoint("http"), with_limits(limits))
        .await
        .unwrap();
    assert_eq!(out.script_error, None);
    assert_eq!(out.rows.len(), 3);
    assert!(out.rows.iter().all(|r| r.status == 200), "{:?}", out.rows);
    let accepted = srv.log.accepted.load(Ordering::SeqCst);
    assert!(accepted <= 2, "accepted {accepted} connections");
}

#[tokio::test(flavor = "multi_thread")]
async fn limits_reject_connections_above_cap() {
    let srv = serve(Opts::default()).await;
    let script = THREE_REQUESTS.replace(
        "max_retries_per_request: 1",
        "max_retries_per_request: 1, concurrent_connections: 3",
    );
    let limits = Limits {
        max_concurrent_connections: 2,
        ..Limits::default()
    };
    let out = run_with(&script, srv.endpoint("http"), with_limits(limits))
        .await
        .unwrap();
    let err = out.script_error.expect("request_engine refused");
    assert!(
        err.contains("request_engine: option 'concurrent_connections' must be <= 2"),
        "{err}"
    );
    assert_eq!(srv.log.accepted.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn limits_cap_rhai_operations() {
    let srv = serve(Opts::default()).await;
    let script = r#"
        fn queue_requests(target, wordlists) { let i = 0; loop { i += 1; } }
        fn handle_response(req, interesting) {}
    "#;
    let limits = Limits {
        max_operations: 10_000,
        ..Limits::default()
    };
    let out = tokio::time::timeout(
        Duration::from_secs(10),
        run_with(script, srv.endpoint("http"), with_limits(limits)),
    )
    .await
    .expect("operation limit stops the loop")
    .unwrap();
    let err = out.script_error.expect("operation limit exceeded");
    assert!(err.contains("Too many operations"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn limits_stop_a_run_past_its_time_limit() {
    let srv = serve(Opts::default()).await;
    let script = r#"
        fn queue_requests(target, wordlists) { sleep(100000000); }
        fn handle_response(req, interesting) {}
    "#;
    let limits = Limits {
        max_duration: Some(Duration::from_millis(300)),
        ..Limits::default()
    };
    tokio::time::timeout(
        Duration::from_secs(10),
        run_with(script, srv.endpoint("http"), with_limits(limits)),
    )
    .await
    .expect("the time limit ends the run")
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn script_resources_are_bounded() {
    let srv = serve(Opts::default()).await;
    let file = std::env::temp_dir().join(format!("kage-lines-{}.txt", std::process::id()));
    std::fs::write(&file, "a\nb\n").unwrap();
    let path = file.display().to_string().replace('\\', "/");
    let run_body = |body: String| {
        let script = format!(
            "fn queue_requests(target, wordlists) {{ {body} }}
             fn handle_response(req, interesting) {{}}"
        );
        let endpoint = srv.endpoint("http");
        async move {
            run_with(&script, endpoint, RunConfig::default())
                .await
                .unwrap()
        }
    };
    // Open files are capped; closed ones free their slot.
    let out = run_body(format!(
        "let open = []; for i in 0..17 {{ open.push(read_lines(\"{path}\")); }}"
    ))
    .await;
    let err = out.script_error.expect("the 17th file is refused");
    assert!(err.contains("files already open"), "{err}");
    let out = run_body(format!(
        "for i in 0..40 {{ for l in read_lines(\"{path}\") {{}} }}"
    ))
    .await;
    assert_eq!(out.script_error, None);
    // bruteforce.generate stays within the array size.
    let out = run_body("wordlists.bruteforce.generate(0, 1048576);".to_owned()).await;
    assert!(out.script_error.is_some_and(|e| e.contains("at most")));
    // set_state refuses a value over the data size.
    let out = run_body(
        "let e = request_engine(#{ endpoint: target.endpoint });
         let s = \"a\"; for i in 0..16 { s += s; }
         let a = []; for i in 0..32 { a.push(s); }
         e.set_state(\"k\", a);"
            .to_owned(),
    )
    .await;
    assert!(out.script_error.is_some(), "a 2 MiB state value is refused");
    let _ = std::fs::remove_file(&file);
}

#[tokio::test(flavor = "multi_thread")]
async fn limits_cap_expression_depth() {
    let srv = serve(Opts::default()).await;
    let nested = format!("{}1{}", "(".repeat(20), ")".repeat(20));
    let script = format!(
        "fn queue_requests(target, wordlists) {{ let x = {nested}; }}
         fn handle_response(req, interesting) {{}}"
    );
    let limits = Limits {
        max_expr_depth: 10,
        max_function_expr_depth: 10,
        ..Limits::default()
    };
    let err = run_with(&script, srv.endpoint("http"), with_limits(limits))
        .await
        .expect_err("nesting limit exceeded");
    assert!(matches!(err, Error::Compile { .. }), "{err:?}");

    let out = run_with(&script, srv.endpoint("http"), RunConfig::default())
        .await
        .unwrap();
    assert_eq!(out.script_error, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn limits_cap_randstr_len() {
    let srv = serve(Opts::default()).await;
    let limits = Limits {
        max_randstr_len: 8,
        ..Limits::default()
    };
    let script = |body: &str| {
        format!(
            "fn queue_requests(target, wordlists) {{ {body} }}
             fn handle_response(req, interesting) {{}}"
        )
    };
    let out = run_with(
        &script("randstr(9);"),
        srv.endpoint("http"),
        with_limits(limits),
    )
    .await
    .unwrap();
    let err = out.script_error.expect("randstr refused");
    assert!(
        err.contains("randstr: len 9 exceeds the limit of 8"),
        "{err}"
    );

    let out = run_with(
        &script("randstr(8); randstr(8, false);"),
        srv.endpoint("http"),
        with_limits(limits),
    )
    .await
    .unwrap();
    assert_eq!(out.script_error, None);
}

/// Appends `X-Persona: admin`, records what scripts learn and counts refreshes.
#[derive(Default)]
struct TestPersona {
    learned: Mutex<Vec<String>>,
    refreshes: AtomicUsize,
}

impl RunPersona for TestPersona {
    fn apply(&self, to: &url::Url, req: Vec<u8>) -> Result<Vec<u8>, String> {
        assert_eq!(to.scheme(), "http");
        let at = find(&req, b"\r\n\r\n").ok_or("no head")?;
        let mut out = req[..at + 2].to_vec();
        out.extend_from_slice(b"X-Persona: admin\r\n");
        out.extend_from_slice(&req[at + 2..]);
        Ok(out)
    }

    fn learn(&self, to: &url::Url, request: &[u8], set_cookies: &[&str]) {
        assert_eq!(to.scheme(), "http");
        assert!(find(request, b"X-Persona: admin").is_some());
        self.learned
            .lock()
            .expect("learned")
            .extend(set_cookies.iter().map(|s| (*s).to_owned()));
    }

    fn refresh(&self) -> Result<(), String> {
        self.refreshes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn persona_applies_before_check_and_scripts_learn_and_refresh() {
    let srv = serve(Opts {
        set_cookie: true,
        ..Opts::default()
    })
    .await;
    let checked = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let seen = Arc::clone(&checked);
    let check: CheckRequest = Arc::new(move |_, req| {
        seen.lock().expect("check log").push(req.to_vec());
        Ok(())
    });
    let persona = Arc::new(TestPersona::default());
    let base = RunConfig {
        check_request: Some(check),
        persona: Some(Arc::clone(&persona) as Arc<dyn RunPersona>),
        ..RunConfig::default()
    };
    let script = r#"
        fn queue_requests(target, wordlists) {
            let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1 });
            for x in ["a", "b", "c"] { engine.queue(target.req, x); }
        }
        fn handle_response(req, interesting) {
            if persona_learn(req) != 1 { throw "persona_learn count"; }
            table.add(req);
        }
        fn completed(rows) { persona_refresh(); }
    "#;
    let out = run_with(script, srv.endpoint("http"), base).await.unwrap();
    assert_eq!(out.script_error, None);
    assert_eq!(out.callback_errors, 0);
    assert_eq!(out.rows.len(), 3);
    assert!(
        out.rows
            .iter()
            .all(|r| r.request.contains("X-Persona: admin\r\n\r\n")),
        "{:?}",
        out.rows
    );
    let checked = checked.lock().expect("check log").clone();
    assert_eq!(checked.len(), 3);
    assert!(checked.iter().all(|r| find(r, b"X-Persona").is_some()));
    let mut learned = persona.learned.lock().expect("learned").clone();
    learned.sort();
    assert_eq!(learned, ["s=/a", "s=/b", "s=/c"]);
    assert_eq!(persona.refreshes.load(Ordering::SeqCst), 1);

    let script = r#"
        fn queue_requests(target, wordlists) { persona_refresh(); }
        fn handle_response(req, interesting) {}
    "#;
    let out = run_script(script, srv.endpoint("http")).await.unwrap();
    let err = out.script_error.expect("no persona");
    assert!(err.contains("persona_refresh: no persona"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn send_returns_answered_request() {
    let srv = serve(Opts::default()).await;
    let script = r#"
        fn queue_requests(t, w) {
            let e = request_engine(#{ endpoint: t.endpoint, concurrent_connections: 2 });
            let r = e.send(t.req, "7");
            if r.status != 200 { throw "status " + r.status; }
            table.add(r);
            e.queue(t.req, "8");
        }
        fn handle_response(req, i) {
            if req.words[0] == "8" {
                let r = req.engine.send(req.template, "9", #{ label: "inner" });
                table.add(r);
            }
            table.add(req);
        }
    "#;
    let out = run_script(script, srv.endpoint("http")).await.unwrap();
    assert_eq!(out.script_error, None);
    assert_eq!(out.callback_errors, 0);
    let bodies: Vec<&str> = out
        .rows
        .iter()
        .map(|r| {
            let resp = r.response.as_deref().unwrap_or_default();
            resp.rsplit("\r\n\r\n").next().unwrap_or_default()
        })
        .collect();
    assert_eq!(bodies, ["/7", "/9", "/8"]);
    assert_eq!(out.rows[1].label, "inner");
}

#[tokio::test(flavor = "multi_thread")]
async fn send_refuses_gate_options_and_unopened_gates() {
    let srv = serve(Opts::default()).await;
    let run_body = |body: &'static str| {
        let endpoint = srv.endpoint("http");
        async move {
            let script = format!(
                "fn queue_requests(t, w) {{ let e = request_engine(#{{ endpoint: t.endpoint }}); {body} }}
                 fn handle_response(req, i) {{}}"
            );
            run_script(&script, endpoint)
                .await
                .unwrap()
                .script_error
                .expect("script error")
        }
    };
    let err = run_body(r#"e.send(t.req, "1", #{ gate: "g" });"#).await;
    assert!(err.contains("send: option 'gate' is not allowed"), "{err}");
    let err = run_body(r#"e.queue(t.req, "1", #{ gate: "g" }); e.send(t.req, "2");"#).await;
    assert!(err.contains("send: engine has an unopened gate"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn reentrant_complete_in_handle_response_does_not_deadlock() {
    let srv = serve(Opts::default()).await;
    let script = r#"
        fn queue_requests(t, w) {
            let e = request_engine(#{ endpoint: t.endpoint, concurrent_connections: 1 });
            e.queue(t.req, "first");
        }
        fn handle_response(req, i) {
            table.add(req);
            if req.words[0] == "first" {
                req.engine.queue(req.template, "second");
                req.engine.complete();
            }
        }
    "#;
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        run_script(script, srv.endpoint("http")),
    )
    .await
    .expect("re-entrant complete() must not deadlock")
    .unwrap();
    assert_eq!(out.script_error, None);
    assert_eq!(out.callback_errors, 0);
    assert_eq!(out.rows.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn unopened_gate_and_pipeline_gate_and_large_learn_bucket_are_safe() {
    let srv = serve(Opts::default()).await;

    // H30: forgetting open_gate must not hang complete().
    let script = r#"
        fn queue_requests(t, w) {
            let e = request_engine(#{ endpoint: t.endpoint, concurrent_connections: 2 });
            e.queue(t.req, "a", #{ gate: "never" });
            e.complete();
        }
        fn handle_response(req, i) { table.add(req); }
    "#;
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        run_script(script, srv.endpoint("http")),
    )
    .await
    .expect("unopened gate must not hang complete()")
    .unwrap();
    assert_eq!(out.script_error, None);
    assert!(
        out.rows.is_empty(),
        "cancelled unopened-gate request must not hang or dispatch"
    );

    // H29: pipeline: true with a gate must not deadlock (pipelining disabled for gated jobs).
    let script = r#"
        fn queue_requests(t, w) {
            let e = request_engine(#{
                endpoint: t.endpoint,
                concurrent_connections: 2,
                requests_per_connection: 4,
                pipeline: true,
            });
            e.queue(t.req, "p1", #{ gate: "g" });
            e.queue(t.req, "p2", #{ gate: "g" });
            e.open_gate("g");
        }
        fn handle_response(req, i) { table.add(req); }
    "#;
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        run_script(script, srv.endpoint("http")),
    )
    .await
    .expect("pipeline + gate must not deadlock")
    .unwrap();
    assert_eq!(out.script_error, None);
    assert_eq!(out.rows.len(), 2);

    // H31: huge sparse learn bucket id must not OOM.
    let script = r#"
        fn queue_requests(t, w) {
            let e = request_engine(#{ endpoint: t.endpoint, concurrent_connections: 1 });
            e.queue(t.req, "x", #{ learn: 1000000000 });
        }
        fn handle_response(req, i) { table.add(req); }
    "#;
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        run_script(script, srv.endpoint("http")),
    )
    .await
    .expect("large learn bucket id must succeed")
    .unwrap();
    assert_eq!(out.script_error, None);
    assert_eq!(out.rows.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn on_response_sees_every_completion() {
    let srv = serve(Opts {
        odd_404: true,
        ..Opts::default()
    })
    .await;
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let s2 = Arc::clone(&seen);
    let hook: OnResponse = Arc::new(move |host: &str, head: &[u8]| {
        let line = String::from_utf8_lossy(head)
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned();
        s2.lock().unwrap().push((host.to_owned(), line));
    });
    let out = run_with(
        include_str!("../scripts/numbers.rhai"),
        srv.endpoint("http"),
        RunConfig {
            on_response: Some(hook),
            ..RunConfig::default()
        },
    )
    .await
    .expect("run");
    assert_eq!(out.rows.len(), 10);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 10, "one observation per response: {seen:?}");
    assert!(seen.iter().all(|(h, _)| h == "127.0.0.1"), "{seen:?}");
    let not_found = seen.iter().filter(|(_, l)| l.contains(" 404")).count();
    assert_eq!(not_found, 5, "{seen:?}");
}

const ONE: &str = r#"
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{endpoint: target.endpoint, concurrent_connections: 1});
    for w in wordlists.payloads { engine.queue(target.req, w); }
}
fn handle_response(req, interesting) { table.add(req); }
"#;

async fn redirect_run(srv: &Server, path: &str, follow: Option<Redirects>) -> RunOutcome {
    run_with(
        ONE,
        srv.endpoint("http"),
        RunConfig {
            redirects: follow,
            extra_wordlists: vec![("payloads".to_owned(), Arc::from(path))],
            ..RunConfig::default()
        },
    )
    .await
    .expect("run")
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects_follow_on_site_only_when_asked() {
    let srv = serve(Opts {
        redirects: true,
        ..Opts::default()
    })
    .await;
    let origin = srv.endpoint("http");
    let on_site = move || {
        let origin = origin.clone();
        Some(Redirects {
            max: 10,
            allow: Arc::new(move |u: &str| u.starts_with(&format!("{origin}/"))),
        })
    };
    let out = redirect_run(&srv, "r", on_site()).await;
    assert_eq!(
        out.rows.len(),
        1,
        "one row per queued request: {:?}",
        out.rows
    );
    let row = &out.rows[0];
    assert_eq!(row.status, 200, "the row shows the final response");
    assert!(
        row.response
            .as_deref()
            .unwrap_or_default()
            .ends_with("/final")
    );
    assert_eq!(row.hops.len(), 1);
    assert_eq!(row.hops[0].status, 302);
    assert!(
        row.request.starts_with("GET /final HTTP/1.1\r\n"),
        "{}",
        row.request
    );

    let out = redirect_run(&srv, "r", None).await;
    assert_eq!(
        (out.rows[0].status, out.rows[0].hops.len()),
        (302, 0),
        "never follows"
    );

    // To another endpoint: the run waits for the hop on its own engine.
    let other = serve(Opts::default()).await;
    let to: &'static str = Box::leak(format!("{}/landed", other.endpoint("http")).into_boxed_str());
    let srv2 = serve(Opts {
        away: Some(to),
        ..Opts::default()
    })
    .await;
    let always = Some(Redirects {
        max: 10,
        allow: Arc::new(|_: &str| true),
    });
    let out = redirect_run(&srv2, "away", always).await;
    assert_eq!(out.rows.len(), 1, "{:?}", out.rows);
    assert_eq!((out.rows[0].status, out.rows[0].hops.len()), (200, 1));
    assert_eq!(out.rows[0].endpoint, other.endpoint("http"));

    let out = redirect_run(&srv, "off", on_site()).await;
    assert_eq!(
        (out.rows[0].status, out.rows[0].hops.len()),
        (302, 0),
        "an off-site Location is delivered as is"
    );
}

/// The script error of a run whose `queue_requests` body is `body`.
async fn script_error(body: &str) -> Option<String> {
    let srv = serve(Opts::default()).await;
    let script = format!(
        "fn queue_requests(target, wordlists) {{ {body} }}\nfn handle_response(req, interesting) {{ table.add(req); }}"
    );
    run_with(&script, srv.endpoint("http"), RunConfig::default())
        .await
        .unwrap()
        .script_error
}

#[tokio::test(flavor = "multi_thread")]
async fn request_engine_rejects_oversized_options() {
    let err = script_error("request_engine(#{ endpoint: target.endpoint, read_size: 1048577 });")
        .await
        .expect("read_size refused");
    assert!(
        err.contains("request_engine: option 'read_size' must be <= 1048576"),
        "{err}"
    );
    let err = script_error("request_engine(#{ endpoint: target.endpoint, timeout: 86401 });")
        .await
        .expect("timeout refused");
    assert!(
        err.contains("request_engine: option 'timeout' must be <= 86400"),
        "{err}"
    );
    assert_eq!(
        script_error(
            "request_engine(#{ endpoint: target.endpoint, read_size: 1048576, timeout: 86400 });"
        )
        .await,
        None
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn queue_rejects_delay_over_an_hour() {
    let err = script_error(
        "let e = request_engine(#{ endpoint: target.endpoint, engine: \"http2\" }); e.queue(target.req, \"x\", #{ delay: 3600001 });",
    )
    .await
    .expect("delay refused");
    assert!(
        err.contains("option 'delay' must be an int from 0 to 3600000"),
        "{err}"
    );
}

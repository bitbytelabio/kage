//! The HTTP2 engine against a hyper h2c (prior knowledge) server.

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use kage_intruder::{RunConfig, run};
use tokio::net::TcpListener;

async fn h2c_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let path = req.uri().path().to_owned();
                    Ok::<_, !>(Response::new(Full::new(Bytes::from(path))))
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test(flavor = "multi_thread")]
async fn thirty_requests_over_two_connections() {
    let endpoint = h2c_server().await;
    let script = r#"
        fn queue_requests(target, wordlists) {
            let engine = request_engine(#{ endpoint: target.endpoint, engine: "http2", concurrent_connections: 2 });
            for x in 0..30 { engine.queue(target.req, x); }
        }
        fn handle_response(req, interesting) { table.add(req); }
    "#;
    let cfg = RunConfig {
        script: script.to_owned(),
        request: b"GET /%s HTTP/1.1\r\nHost: test\r\nConnection: keep-alive\r\n\r\n".to_vec(),
        endpoint,
        ..RunConfig::default()
    };
    let rt = tokio::runtime::Handle::current();
    let out = tokio::task::spawn_blocking(move || run(cfg, rt))
        .await
        .expect("script thread")
        .expect("run");
    assert_eq!(out.script_error, None);
    assert_eq!(out.rows.len(), 30);
    for row in &out.rows {
        assert_eq!(row.status, 200, "{row:?}");
        let resp = row.response.as_deref().expect("response");
        assert!(resp.starts_with("HTTP/2 200\r\n"), "{resp}");
        assert!(resp.ends_with(&format!("/{}", row.words[0])), "{resp}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn target_reqs_go_out_behind_one_gate() {
    let endpoint = h2c_server().await;
    // The daemon's single-packet group script: every request of target.reqs, literal, gated.
    let script = r#"
        fn queue_requests(t, w) {
            let e = request_engine(#{endpoint: t.endpoint, engine: "http2", concurrent_connections: 1});
            let i = 0;
            for r in t.reqs { e.queue(r, [], #{gate: "g", literal: true, label: `${i}`}); i += 1; }
            e.open_gate("g");
        }
        fn handle_response(req, interesting) { table.add(req); }
    "#;
    let reqs: Vec<Vec<u8>> = ["/a", "/b%s", "/c"]
        .iter()
        .map(|p| format!("GET {p} HTTP/1.1\r\nHost: test\r\n\r\n").into_bytes())
        .collect();
    let cfg = RunConfig {
        script: script.to_owned(),
        requests: reqs,
        endpoint,
        ..RunConfig::default()
    };
    let rt = tokio::runtime::Handle::current();
    let out = tokio::task::spawn_blocking(move || run(cfg, rt))
        .await
        .expect("script thread")
        .expect("run");
    assert_eq!(out.script_error, None);
    let mut got: Vec<(String, String)> = out
        .rows
        .iter()
        .map(|r| {
            let resp = r.response.as_deref().expect("response");
            (
                r.label.clone(),
                resp.rsplit("\r\n").next().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        [("0", "/a"), ("1", "/b%s"), ("2", "/c")].map(|(l, p)| (l.to_owned(), p.to_owned())),
        "each request sent as written (literal %s), labelled by its index"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn kettled_escape_error_fails_queue() {
    let endpoint = h2c_server().await;
    let script = r#"
        fn queue_requests(target, wordlists) {
            let engine = request_engine(#{ endpoint: target.endpoint, engine: "http2" });
            engine.queue(target.req, 1, #{ kettled: true });
        }
        fn handle_response(req, interesting) { table.add(req); }
    "#;
    let cfg = RunConfig {
        script: script.to_owned(),
        request: b"GET /%s HTTP/1.1\r\nHost: test\r\nFoo: a^q\r\n\r\n".to_vec(),
        endpoint,
        ..RunConfig::default()
    };
    let rt = tokio::runtime::Handle::current();
    let out = tokio::task::spawn_blocking(move || run(cfg, rt))
        .await
        .expect("script thread")
        .expect("run");
    let err = out.script_error.expect("script error");
    assert!(
        err.contains("queue: kettle escape ^q at offset 1: not a recognised escape"),
        "{err}"
    );
    assert!(out.rows.is_empty());
}

/// The h2c server answers every request alike, as an idempotent write does.
#[tokio::test(flavor = "multi_thread")]
async fn a_single_packet_race_repeats_the_request_once() {
    let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let l = std::sync::Arc::clone(&lines);
    let cfg = RunConfig {
        script: kage_intruder::example("race-single-packet-attack")
            .expect("bundled example")
            .to_owned(),
        request: b"POST /pay HTTP/1.1\r\nHost: test\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        endpoint: h2c_server().await,
        log: Some(std::sync::Arc::new(move |s: &str| {
            l.lock().expect("log lock").push(s.to_owned());
        })),
        ..RunConfig::default()
    };
    let rt = tokio::runtime::Handle::current();
    let out = tokio::task::spawn_blocking(move || run(cfg, rt))
        .await
        .expect("script thread")
        .expect("run");
    assert_eq!(out.script_error, None);
    assert_eq!(out.callback_errors, 0);
    let copies: Vec<u32> = out
        .rows
        .iter()
        .map(|r| r.release.as_ref().expect("release").copies)
        .collect();
    assert_eq!(copies, [vec![20; 20], vec![0]].concat());
    let lines = lines.lock().expect("log lock");
    let line = lines.iter().find(|l| l.starts_with('{')).expect("verdict");
    assert!(
        line.ends_with(
            r#""accepted":20,"refused":0,"unclear":0,"repeat":"accepted","verdict":"not_shown"}"#
        ),
        "{line}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repeat_needs_an_answered_gate() {
    let endpoint = h2c_server().await;
    for (call, want) in [
        (
            r#"e.send(t.req, (), #{ repeat_of: "g" })"#,
            "send: unknown gate 'g'",
        ),
        (
            r#"e.queue(t.req, (), #{ repeat_of: "g" })"#,
            "queue: option 'repeat_of' needs send",
        ),
        (
            r#"e.queue(t.req, (), #{ gate: "g" }); e.open_gate("g"); e.send(t.req, (), #{ repeat_of: "g" })"#,
            "send: gate 'g' still has unanswered requests",
        ),
    ] {
        let cfg = RunConfig {
            script: format!(
                "fn queue_requests(t, w) {{ let e = request_engine(#{{ endpoint: t.endpoint, engine: \"http2\" }}); {call}; }}\nfn handle_response(req, interesting) {{}}"
            ),
            request: b"POST / HTTP/1.1\r\nHost: test\r\n\r\n".to_vec(),
            endpoint: endpoint.clone(),
            ..RunConfig::default()
        };
        let rt = tokio::runtime::Handle::current();
        let out = tokio::task::spawn_blocking(move || run(cfg, rt))
            .await
            .expect("script thread")
            .expect("run");
        let err = out.script_error.expect("script error");
        assert!(err.contains(want), "{err}");
    }
}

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

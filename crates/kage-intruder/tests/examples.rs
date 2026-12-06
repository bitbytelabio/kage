//! The bundled example scripts against a small HTTP/1.1 target.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kage_intruder::{LogSink, RunConfig, RunOutcome, TableRow, example, run};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Status, extra headers and body for one request-target.
async fn answer(target: &str) -> (u16, &'static str, String) {
    match target {
        "/login?u=admin&p=password" => return (200, "", "welcome".to_owned()),
        "/?debug=1" => return (200, "", "debug on".to_owned()),
        "/user?name=admin" => {
            tokio::time::sleep(Duration::from_millis(50)).await;
            return (200, "", "ok".to_owned());
        }
        _ => {}
    }
    let path = target.split('?').next().unwrap_or_default();
    match path {
        "/admin" | "/admin/login" | "/ab" | "/secret-area" => (200, "", path.to_owned()),
        "/robots.txt" => (
            200,
            "Content-Type: text/plain\r\n",
            "Disallow: /secret-area\n".to_owned(),
        ),
        _ => (404, "", "not found".to_owned()),
    }
}

/// A keep-alive HTTP/1.1 server answering by request-target; returns its endpoint.
async fn serve() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = match tcp.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                        buf.drain(..end + 4);
                        let target = head.split(' ').nth(1).unwrap_or("/");
                        let (status, headers, body) = answer(target).await;
                        let reason = if status == 200 { "OK" } else { "Not Found" };
                        let resp = format!(
                            "HTTP/1.1 {status} {reason}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        if tcp.write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    format!("http://{addr}")
}

/// Runs the bundled example `name`; returns the outcome and the log lines.
async fn run_example(name: &str, request: &str, base_input: &str) -> (RunOutcome, Vec<String>) {
    let endpoint = serve().await;
    let lines = Arc::new(Mutex::new(Vec::new()));
    let l = Arc::clone(&lines);
    let log: LogSink = Arc::new(move |s| l.lock().expect("log lock").push(s.to_owned()));
    let cfg = RunConfig {
        script: example(name).expect("bundled example").to_owned(),
        request: request.as_bytes().to_vec(),
        endpoint,
        base_input: base_input.to_owned(),
        log: Some(log),
        ..RunConfig::default()
    };
    let rt = tokio::runtime::Handle::current();
    let out = tokio::task::spawn_blocking(move || run(cfg, rt))
        .await
        .expect("script thread")
        .expect("run");
    let lines = lines.lock().expect("log lock").clone();
    assert_eq!(out.script_error, None, "log: {lines:#?}");
    assert_eq!(out.callback_errors, 0, "log: {lines:#?}");
    (out, lines)
}

fn words(rows: &[TableRow]) -> Vec<Vec<String>> {
    rows.iter().map(|r| r.words.clone()).collect()
}

fn has_words(rows: &[TableRow], expected: &[&str]) -> bool {
    rows.iter().any(|r| r.words == expected)
}

const PATH_REQ: &str = "GET /%s HTTP/1.1\r\nHost: t\r\n\r\n";
const ADMIN_REQ: &str = "GET /admin HTTP/1.1\r\nHost: t\r\n\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn basic() {
    let (out, _) = run_example("basic", PATH_REQ, "").await;
    assert!(has_words(&out.rows, &["admin"]), "{:?}", words(&out.rows));
    assert!(
        has_words(&out.rows, &["robots.txt"]),
        "{:?}",
        words(&out.rows)
    );
    assert!(out.rows.iter().all(|r| r.status != 404));
}

#[tokio::test(flavor = "multi_thread")]
async fn recursive() {
    let (out, _) = run_example("recursive", PATH_REQ, "").await;
    assert!(has_words(&out.rows, &["admin"]), "{:?}", words(&out.rows));
    assert!(
        has_words(&out.rows, &["admin/login"]),
        "{:?}",
        words(&out.rows)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn bruteforce() {
    let (out, _) = run_example("bruteforce", PATH_REQ, "").await;
    assert_eq!(words(&out.rows), [["ab"]]);
}

#[tokio::test(flavor = "multi_thread")]
async fn param_discovery() {
    let (out, _) = run_example(
        "param-discovery",
        "GET /?%s=1 HTTP/1.1\r\nHost: t\r\n\r\n",
        "",
    )
    .await;
    assert_eq!(words(&out.rows), [["debug"]]);
}

#[tokio::test(flavor = "multi_thread")]
async fn multiple_parameters() {
    let req = "GET /login?u=%s&p=%s HTTP/1.1\r\nHost: t\r\n\r\n";
    let (out, _) = run_example("multiple-parameters", req, "").await;
    assert_eq!(words(&out.rows), [["admin", "password"]]);
}

#[tokio::test(flavor = "multi_thread")]
async fn timing_state() {
    let req = "GET /user?name=%s HTTP/1.1\r\nHost: t\r\n\r\n";
    let (out, _) = run_example("timing-state", req, "").await;
    assert_eq!(words(&out.rows), [["admin"]]);
}

#[tokio::test(flavor = "multi_thread")]
async fn timing() {
    let req = "GET /t?x=%s HTTP/1.1\r\nHost: t\r\n\r\n";
    let (out, log) = run_example("timing", req, "admin").await;
    assert_eq!(out.rows.len(), 40);
    assert!(log.iter().any(|l| l.starts_with("Confidence:")), "{log:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn race_threaded() {
    let (out, _) = run_example("race-threaded", ADMIN_REQ, "").await;
    assert_eq!(out.rows.len(), 20);
    assert!(out.rows.iter().all(|r| r.status == 200));
}

#[tokio::test(flavor = "multi_thread")]
async fn debug() {
    let (out, _) = run_example("debug", ADMIN_REQ, "").await;
    assert_eq!(out.rows.len(), 3);
    assert!(out.rows.iter().all(|r| r.status == 200));
}

#[tokio::test(flavor = "multi_thread")]
async fn micro_crawl() {
    let req = "GET / HTTP/1.1\r\nHost: t\r\nUser-Agent: x\r\n\r\n";
    let (out, _) = run_example("micro-crawl", req, "").await;
    let labels: Vec<&str> = out.rows.iter().map(|r| r.label.as_str()).collect();
    assert!(labels.contains(&"/robots.txt"), "{labels:?}");
    assert!(labels.contains(&"/secret-area"), "{labels:?}");
}

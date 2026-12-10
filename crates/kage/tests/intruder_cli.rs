//! End-to-end checks of `kage intruder`.

use std::path::PathBuf;
use std::process::Output;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;

/// A keep-alive HTTP/1.1 server answering 200 with the request path as body.
async fn h1_server() -> String {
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
                        let path = head.split(' ').nth(1).unwrap_or("/").to_owned();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{path}",
                            path.len()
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

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kage-intruder-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Writes `numbers.rhai` and a `\n`-terminated request file into `dir`.
fn inputs(dir: &std::path::Path, script: &str) -> (PathBuf, PathBuf) {
    let script_path = dir.join("script.rhai");
    std::fs::write(&script_path, script).expect("write script");
    let req = dir.join("req.txt");
    std::fs::write(&req, "GET /%s HTTP/1.1\nHost: 127.0.0.1\n\n").expect("write request");
    (script_path, req)
}

/// Runs `kage` with the per-user state (the shared CA) under `dir`.
async fn kage(dir: &std::path::Path, args: &[&std::ffi::OsStr]) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_kage"))
        .env("XDG_STATE_HOME", dir.join("state"))
        .args(args)
        .kill_on_drop(true)
        .output();
    tokio::time::timeout(Duration::from_secs(60), out)
        .await
        .expect("kage exits")
        .expect("run kage")
}

const NUMBERS: &str = include_str!("../../kage-intruder/scripts/numbers.rhai");

#[tokio::test(flavor = "multi_thread")]
async fn prints_table() {
    let endpoint = h1_server().await;
    let dir = temp_dir("table");
    let (script, req) = inputs(&dir, NUMBERS);
    let out = kage(
        &dir,
        &[
            "intruder".as_ref(),
            script.as_os_str(),
            req.as_os_str(),
            endpoint.as_ref(),
        ],
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 11, "{stdout}");
    assert_eq!(
        lines[0],
        "ID | Word | Status | Wordcount | Length | TTFB | TTLB"
    );
    assert!(
        lines[1..]
            .iter()
            .all(|l| l.split(" | ").nth(2) == Some("200")),
        "{stdout}"
    );
    assert!(stderr.contains("TURBO NOTICE"), "{stderr}");
    assert!(stderr.contains("Completed run on"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn records_into_history() {
    let endpoint = h1_server().await;
    let dir = temp_dir("record");
    let (script, req) = inputs(&dir, NUMBERS);
    let data = dir.join("data");
    let out = kage(
        &dir,
        &[
            "--data".as_ref(),
            data.as_os_str(),
            "intruder".as_ref(),
            "--record".as_ref(),
            script.as_os_str(),
            req.as_os_str(),
            endpoint.as_ref(),
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // `history` reads through kaged (spawned on demand, stopped afterwards).
    let status = std::process::Command::new(env!("CARGO"))
        .args(["build", "-q", "-p", "kage-daemon", "--bin", "kaged"])
        .status()
        .expect("cargo build kaged");
    assert!(status.success(), "building kaged failed");
    let kaged = PathBuf::from(env!("CARGO_BIN_EXE_kage")).with_file_name("kaged");
    let daemon = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_kage"));
        c.env("KAGED", &kaged)
            .env("XDG_RUNTIME_DIR", dir.join("run"))
            .env("XDG_STATE_HOME", dir.join("state"))
            .env("PI_SESSION_ID", "intruder-test")
            .arg("--data")
            .arg(&data)
            .args(args)
            .kill_on_drop(true);
        c
    };
    let out = daemon(&["history", "--scope", "all"])
        .output()
        .await
        .expect("run kage");
    let _ = daemon(&["daemon", "stop", "--force"]).output().await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let rows: Vec<serde_json::Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("JSON line"))
        .filter(|v: &serde_json::Value| v.get("meta").is_none())
        .collect();
    assert_eq!(rows.len(), 10, "{stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn runs_bundled_example() {
    let endpoint = h1_server().await;
    let dir = temp_dir("example");
    let (_, req) = inputs(&dir, "");
    let out = kage(
        &dir,
        &[
            "intruder".as_ref(),
            "--example".as_ref(),
            "numbers".as_ref(),
            req.as_os_str(),
            endpoint.as_ref(),
        ],
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 11, "{stdout}");
    assert!(
        lines[1..]
            .iter()
            .all(|l| l.split(" | ").nth(2) == Some("200")),
        "{stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_example_fails() {
    let dir = temp_dir("unknown");
    let out = kage(
        &dir,
        &["intruder".as_ref(), "--example".as_ref(), "nope".as_ref()],
    )
    .await;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("available:") && stderr.contains("basic"),
        "{stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn syntax_error_fails() {
    let dir = temp_dir("syntax");
    let (script, _) = inputs(&dir, "fn queue_requests(target, wordlists) { let = ; }");
    let out = kage(&dir, &["intruder".as_ref(), script.as_os_str()]).await;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("compile error"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

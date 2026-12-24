//! `kage oast listen` (the standalone listener) connection policy, checks, payloads and
//! end-to-end polling against the mock server.

use std::process::Stdio;
use std::time::Duration;

use kage_oast::mock::{MockConfig, MockServer};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

fn kage() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kage"));
    cmd.args(["oast", "listen"])
        .env_remove("INTERACTSH_SERVER")
        .env_remove("INTERACTSH_TOKEN")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .kill_on_drop(true);
    cmd
}

async fn refused(cmd: &mut Command) -> String {
    let out = tokio::time::timeout(Duration::from_secs(20), cmd.output())
        .await
        .expect("kage oast exits")
        .expect("run kage");
    assert!(!out.status.success(), "kage oast must refuse");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

async fn run_output(cmd: &mut Command) -> std::process::Output {
    tokio::time::timeout(Duration::from_secs(30), cmd.output())
        .await
        .expect("kage oast exits")
        .expect("run kage")
}

struct Running {
    child: tokio::process::Child,
    lines: tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    stderr: tokio::task::JoinHandle<String>,
}

impl Running {
    fn spawn(cmd: &mut Command) -> Self {
        let mut child = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kage");
        let lines = BufReader::new(child.stdout.take().expect("piped stdout")).lines();
        let mut stderr_pipe = child.stderr.take().expect("piped stderr");
        let stderr = tokio::spawn(async move {
            let mut out = String::new();
            let _ = stderr_pipe.read_to_string(&mut out).await;
            out
        });
        Self {
            child,
            lines,
            stderr,
        }
    }

    async fn next_line(&mut self) -> Option<String> {
        tokio::time::timeout(Duration::from_secs(20), self.lines.next_line())
            .await
            .expect("line before exit")
            .expect("read stdout")
    }

    async fn finish(mut self) -> (std::process::ExitStatus, Vec<String>, String) {
        let mut rest = Vec::new();
        while let Some(line) = self.next_line().await {
            rest.push(line);
        }
        let status = self.child.wait().await.expect("wait kage");
        let stderr = self.stderr.await.unwrap_or_default();
        (status, rest, stderr)
    }
}

async fn http_get(server: &MockServer, host: &str, path: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(server.addr())
        .await
        .expect("connect mock");
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .expect("write request");
    let mut out = String::new();
    stream
        .read_to_string(&mut out)
        .await
        .expect("read response");
    out
}

#[tokio::test]
async fn no_server_means_no_connection() {
    let err = refused(&mut kage()).await;
    assert!(
        err.contains("no --server: pass a self-hosted server, or --allow-public-server"),
        "{err}"
    );
}

#[tokio::test]
async fn public_server_needs_the_per_run_flag() {
    let server = MockServer::start(None).await.expect("start mock");
    let err = refused(kage().args(["--server", &server.url(), "--deployment", "public"])).await;
    assert!(err.contains("--allow-public-server"), "{err}");

    // The environment can name the server but never grants the opt-in.
    let err = refused(
        kage()
            .env("INTERACTSH_SERVER", server.url())
            .args(["--deployment", "public"]),
    )
    .await;
    assert!(err.contains("--allow-public-server"), "{err}");
    assert_eq!(server.request_count(), 0, "refusal happens before any I/O");

    // Known public services are public whatever is declared.
    let err = refused(kage().args(["--server", "oast.pro"])).await;
    assert!(err.contains("oast.pro is a public"), "{err}");
}

#[tokio::test]
async fn self_hosted_server_measures_polls_and_deregisters() {
    let server = MockServer::start(Some("tok")).await.expect("start mock");
    run_and_collect(
        &server,
        kage()
            .env("INTERACTSH_SERVER", server.url())
            .env("INTERACTSH_TOKEN", "tok"),
    )
    .await;
}

#[tokio::test]
async fn public_server_with_flag_connects_without_measuring() {
    let server = MockServer::start(None).await.expect("start mock");
    let mut cmd = kage();
    cmd.args([
        "--server",
        &server.url(),
        "--deployment",
        "public",
        "--allow-public-server",
        "--json",
        "--poll-interval",
        "1",
        "--duration",
        "2",
    ]);
    let mut run = Running::spawn(&mut cmd);
    let first = run.next_line().await.expect("registered line");
    let ev: serde_json::Value = serde_json::from_str(&first).expect("json line");
    assert_eq!(ev["event"], "registered", "{first}");
    let cid = ev["correlation_id"].as_str().expect("cid").to_owned();
    let (status, _, stderr) = run.finish().await;
    assert!(status.success(), "{stderr}");
    assert_eq!(
        server.deregistered(),
        vec![cid],
        "public servers skip measurement, so only the session is deregistered"
    );
}

async fn run_and_collect(server: &MockServer, cmd: &mut Command) {
    let mut child = cmd
        .args(["--json", "--poll-interval", "1", "--duration", "3"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kage");
    let mut lines = BufReader::new(child.stdout.take().expect("piped stdout")).lines();
    let first = tokio::time::timeout(Duration::from_secs(20), lines.next_line())
        .await
        .expect("registered line")
        .expect("read stdout")
        .expect("one line");
    let ev: serde_json::Value = serde_json::from_str(&first).expect("json line");
    assert_eq!(ev["event"], "registered", "{first}");
    let domain = ev["domain"].as_str().expect("domain").to_owned();
    let unique = domain.split('.').next().expect("label").to_owned();
    assert!(server.push_interaction(&unique, "http", "GET /x HTTP/1.1"));

    let mut seen = Vec::new();
    while let Some(line) = tokio::time::timeout(Duration::from_secs(20), lines.next_line())
        .await
        .expect("output before exit")
        .expect("read stdout")
    {
        seen.push(serde_json::from_str::<serde_json::Value>(&line).expect("json line"));
    }
    let status = child.wait().await.expect("wait kage");
    assert!(status.success(), "kage oast exits cleanly");
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0]["protocol"], "http");
    assert_eq!(seen[0]["unique-id"], unique);
    let cid = ev["correlation_id"].as_str().expect("cid").to_owned();
    assert_eq!(
        server.deregistered().last().map(String::as_str),
        Some(cid.as_str())
    );
    assert!(server.registered().is_empty());
}

#[tokio::test]
async fn check_prints_text_and_json() {
    let server = MockServer::start_with(MockConfig {
        dynamic_response: true,
        wildcard: true,
        upload: true,
        ftp: true,
        capabilities: Some(kage_oast::Capabilities {
            upload: true,
            upload_max_file_size: 1024,
            upload_max_files: 5,
            ftp: true,
        }),
        ..Default::default()
    })
    .await
    .expect("start mock");
    let out = run_output(kage().args([
        "--server",
        &server.url(),
        "--domain",
        "oast-a.test",
        "--check",
    ]))
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("lengths: correlation=20 nonce=13"), "{text}");
    assert!(
        text.contains(
            "capabilities: upload=true upload_max_file_size=1024 upload_max_files=5 ftp=true"
        ),
        "{text}"
    );
    assert!(text.contains("dynamic_response: true"), "{text}");
    assert!(text.contains("wildcard: true"), "{text}");
    assert!(text.contains("oast-a.test: http=yes dns=no"), "{text}");

    let out = run_output(kage().args([
        "--server",
        &server.url(),
        "--domain",
        "oast-a.test",
        "--check",
        "--json",
    ]))
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).expect("server check JSON");
    assert_eq!(value["lengths"]["correlation"], 20);
    assert_eq!(value["lengths"]["nonce"], 13);
    assert_eq!(value["dynamic_response"], true);
    assert_eq!(value["wildcard"], true);
    assert_eq!(value["capabilities"]["upload"], true);
    assert_eq!(value["domains"][1]["domain"], "oast-a.test");
    assert_eq!(value["domains"][1]["http"], true);
    assert_eq!(value["domains"][1]["dns"], false);
}

#[tokio::test]
async fn check_failure_exits_with_code_1() {
    let server = MockServer::start(Some("right")).await.expect("start mock");
    let out =
        run_output(kage().args(["--server", &server.url(), "--token", "wrong", "--check"])).await;
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("token"), "{stderr}");
}

#[tokio::test]
async fn domains_repeat_comma_and_number_spread_with_explicit_lengths() {
    let server = MockServer::start_with(MockConfig {
        lengths: kage_oast::IdLengths::new(10, 8).expect("lengths"),
        ..Default::default()
    })
    .await
    .expect("start mock");
    let mut cmd = kage();
    cmd.args([
        "--server",
        &server.url(),
        "--cidl",
        "10",
        "--cidn",
        "8",
        "--domain",
        "oast-a.test",
        "--domain",
        "oast-b.test,oast-c.test",
        "--number",
        "4",
        "--json",
        "--poll-interval",
        "1",
        "--duration",
        "1",
    ]);
    let mut run = Running::spawn(&mut cmd);
    let mut domains = Vec::new();
    let mut cid = String::new();
    for _ in 0..4 {
        let line = run.next_line().await.expect("registered line");
        let ev: serde_json::Value = serde_json::from_str(&line).expect("json");
        assert_eq!(ev["event"], "registered", "{line}");
        cid = ev["correlation_id"].as_str().expect("cid").to_owned();
        domains.push(ev["domain"].as_str().expect("domain").to_owned());
    }
    assert_eq!(cid.len(), 10);
    let suffixes: Vec<String> = domains
        .iter()
        .map(|d| d.split_once('.').expect("host.domain").1.to_owned())
        .collect();
    assert_eq!(
        suffixes,
        ["127.0.0.1", "oast-a.test", "oast-b.test", "oast-c.test"]
    );
    let (status, _, stderr) = run.finish().await;
    assert!(status.success(), "{stderr}");
    assert_eq!(
        server.deregistered(),
        vec![cid],
        "explicit lengths skip measurement"
    );
}

#[tokio::test]
async fn one_length_alone_is_a_usage_error() {
    let out = run_output(kage().args([
        "--server",
        "http://127.0.0.1:9",
        "--cidl",
        "10",
        "--duration",
        "1",
    ]))
    .await;
    assert!(!out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--correlation-id-nonce-length"), "{stderr}");
}

#[tokio::test]
async fn failed_measurement_warns_and_uses_defaults() {
    let server = MockServer::start_with(MockConfig {
        default_http_response: Some("fixed answer".into()),
        ..Default::default()
    })
    .await
    .expect("start mock");
    let mut cmd = kage();
    cmd.args([
        "--server",
        &server.url(),
        "--json",
        "--poll-interval",
        "1",
        "--duration",
        "1",
    ]);
    let mut run = Running::spawn(&mut cmd);
    let first = run.next_line().await.expect("registered line");
    let ev: serde_json::Value = serde_json::from_str(&first).expect("json");
    let cid = ev["correlation_id"].as_str().expect("cid").to_owned();
    assert_eq!(cid.len(), 20);
    let (status, _, stderr) = run.finish().await;
    assert!(status.success(), "{stderr}");
    assert!(stderr.contains("could not measure id lengths"), "{stderr}");
    assert!(stderr.contains("using defaults 20/13"), "{stderr}");
    assert_eq!(
        server.deregistered().last().map(String::as_str),
        Some(cid.as_str())
    );
}

#[tokio::test]
async fn host_file_uploads_prints_urls_and_fetch_becomes_a_hit() {
    let server = MockServer::start_with(MockConfig {
        capabilities: Some(kage_oast::Capabilities {
            upload: true,
            upload_max_file_size: 1024,
            upload_max_files: 5,
            ftp: true,
        }),
        upload: true,
        upload_max_file_size: 1024,
        upload_max_files: 5,
        ftp: true,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let dir = std::env::temp_dir().join(format!("kage-oast-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("payload.txt");
    std::fs::write(&path, b"hosted payload").expect("write file");

    let mut cmd = kage();
    cmd.args([
        "--server",
        &server.url(),
        "--cidl",
        "20",
        "--cidn",
        "13",
        "--host-file",
        path.to_str().expect("path"),
        "--json",
        "--poll-interval",
        "1",
        "--duration",
        "4",
    ]);
    let mut run = Running::spawn(&mut cmd);
    let registered = run.next_line().await.expect("registered line");
    let ev: serde_json::Value = serde_json::from_str(&registered).expect("json");
    let domain = ev["domain"].as_str().expect("domain").to_owned();
    let cid = ev["correlation_id"].as_str().expect("cid").to_owned();
    let hosted_line = run.next_line().await.expect("hosted line");
    let hosted: serde_json::Value = serde_json::from_str(&hosted_line).expect("json");
    assert_eq!(hosted["event"], "hosted", "{hosted_line}");
    assert_eq!(hosted["name"], "payload.txt");
    let url = hosted["url"].as_str().expect("url");
    assert_eq!(url, format!("http://{domain}/f/payload.txt"));
    assert!(
        hosted["ftp_url"]
            .as_str()
            .is_some_and(|u| u.starts_with("ftp://"))
    );

    let response = http_get(&server, &domain, "/f/payload.txt").await;
    assert!(response.contains("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with("hosted payload"), "{response}");

    let nonce = domain
        .split('.')
        .next()
        .expect("label")
        .strip_prefix(&cid)
        .expect("id starts with correlation id")
        .to_owned();
    let mut hit = None;
    while let Some(line) = run.next_line().await {
        let value: serde_json::Value = serde_json::from_str(&line).expect("json");
        if value.get("protocol").is_some() {
            hit = Some(value);
            break;
        }
    }
    let hit = hit.expect("hosted fetch hit printed");
    assert_eq!(hit["protocol"], "http");
    assert_eq!(hit["nonce"], nonce);
    assert!(
        hit["raw-request"]
            .as_str()
            .is_some_and(|r| r.contains("GET /f/payload.txt")),
        "{hit}"
    );
    let (status, _, stderr) = run.finish().await;
    assert!(status.success(), "{stderr}");
    assert!(server.deregistered().contains(&cid));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn interactions_without_a_payload_are_counted_and_printed_on_request() {
    for all in [false, true] {
        shared_and_wildcard_entries(all).await;
    }
}

async fn shared_and_wildcard_entries(all: bool) {
    let server = MockServer::start_with(MockConfig {
        wildcard: true,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let mut cmd = kage();
    cmd.args([
        "--server",
        &server.url(),
        "--cidl",
        "20",
        "--cidn",
        "13",
        "--json",
        "--poll-interval",
        "1",
        "--duration",
        "3",
    ]);
    if all {
        cmd.arg("--all");
    }
    let mut run = Running::spawn(&mut cmd);
    let first = run.next_line().await.expect("registered line");
    let ev: serde_json::Value = serde_json::from_str(&first).expect("json");
    let cid = ev["correlation_id"].as_str().expect("cid").to_owned();

    assert!(server.push_raw_entry(&cid, b"not json"));
    let now = jiff::Timestamp::now();
    let old = serde_json::json!({
        "protocol": "smb",
        "unique-id": "",
        "full-id": "",
        "raw-request": "user::domain:1122334455667788:aa:bb",
        "remote-address": "203.0.113.9:4450",
        "timestamp": "2026-01-02T03:04:05Z",
    });
    assert!(server.push_shared_entry(old.to_string().as_bytes()));
    let stranger = serde_json::json!({
        "protocol": "http",
        "unique-id": "b23456789abcdefghijkybndrfg8ejkmc.oast-a.test",
        "full-id": "b23456789abcdefghijkybndrfg8ejkmc.oast-a.test",
        "raw-request": "GET / HTTP/1.1",
        "raw-response": "HTTP/1.1 200 OK",
        "remote-address": "203.0.113.7",
        "timestamp": now,
    });
    assert!(server.push_wildcard_entry(stranger.to_string().as_bytes()));
    let short = serde_json::json!({
        "protocol": "http",
        "unique-id": "abcd.oast-a.test",
        "full-id": "abcd.oast-a.test",
        "raw-request": "GET / HTTP/1.1\r\nHost: abcd.oast-a.test\r\n\r\n",
        "raw-response": "HTTP/1.1 200 OK",
        "remote-address": "203.0.113.7",
        "timestamp": now,
    });
    assert!(server.push_wildcard_entry(short.to_string().as_bytes()));
    let shared = serde_json::json!({
        "protocol": "ldap",
        "unique-id": "",
        "full-id": "",
        "raw-request": "Type=Bind\nAuthenticationChoice=simple\nUser=cn=x\nPass=y\n",
        "raw-response": "",
        "remote-address": "203.0.113.7:38901",
        "timestamp": now,
    });
    assert!(server.push_shared_entry(shared.to_string().as_bytes()));

    let mut interactions = Vec::new();
    while let Some(line) = run.next_line().await {
        let value: serde_json::Value = serde_json::from_str(&line).expect("json");
        if value.get("protocol").is_some() {
            interactions.push(value);
        }
    }
    let (status, _, stderr) = run.finish().await;
    assert!(status.success(), "{stderr}");
    assert!(stderr.contains("skipped 1"), "{stderr}");
    assert!(stderr.contains("1 of other clients"), "{stderr}");
    assert!(stderr.contains("1 from before this session"), "{stderr}");
    assert_eq!(stderr.contains("2 naming no payload"), !all, "{stderr}");
    let sources: Vec<_> = interactions.iter().map(|v| v["source"].clone()).collect();
    if all {
        assert_eq!(sources, ["shared", "wildcard"], "{interactions:?}");
    } else {
        assert!(interactions.is_empty(), "{interactions:?}");
    }
}

#[tokio::test]
async fn poll_failure_is_reported_and_listener_continues() {
    let server = MockServer::start_with(MockConfig {
        poll_failures: 1,
        ..Default::default()
    })
    .await
    .expect("start mock");
    let mut cmd = kage();
    cmd.args([
        "--server",
        &server.url(),
        "--cidl",
        "20",
        "--cidn",
        "13",
        "--json",
        "--poll-interval",
        "1",
        "--duration",
        "3",
    ]);
    let mut run = Running::spawn(&mut cmd);
    let first = run.next_line().await.expect("registered line");
    let ev: serde_json::Value = serde_json::from_str(&first).expect("json");
    let domain = ev["domain"].as_str().expect("domain").to_owned();
    let unique = domain.split('.').next().expect("label").to_owned();
    assert!(server.push_interaction(&unique, "http", "GET /ok HTTP/1.1"));
    let mut seen = Vec::new();
    while let Some(line) = run.next_line().await {
        let value: serde_json::Value = serde_json::from_str(&line).expect("json");
        if value.get("protocol").is_some() {
            seen.push(value);
        }
    }
    let (status, _, stderr) = run.finish().await;
    assert!(status.success(), "{stderr}");
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(stderr.contains("poll failed"), "{stderr}");
}

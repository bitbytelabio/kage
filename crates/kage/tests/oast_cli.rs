//! `kage oast listen` (the standalone listener) connection policy and end-to-end polling against the mock server.

use std::process::Stdio;
use std::time::Duration;

use kage_oast::mock::MockServer;
use tokio::io::{AsyncBufReadExt, BufReader};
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
async fn self_hosted_server_polls_and_deregisters() {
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
async fn public_server_with_flag_connects() {
    let server = MockServer::start(None).await.expect("start mock");
    run_and_collect(
        &server,
        kage().args([
            "--server",
            &server.url(),
            "--deployment",
            "public",
            "--allow-public-server",
        ]),
    )
    .await;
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
    assert_eq!(
        server.deregistered(),
        vec![ev["correlation_id"].as_str().expect("cid").to_owned()]
    );
}

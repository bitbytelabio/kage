//! End-to-end checks of `kage` with `kaged`: spawn and attach, sessions, persisted proxy
//! port, protocol skew, paging, scope hiding and event resume.

mod common;

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use serde_json::Value;

#[test]
fn spawn_attach_sessions_and_port() {
    let p = Project::new("spawn");
    // A bare `kage ls` spawns kaged and opens the session implicitly.
    let rows = lines(&p.ok("omp-a", &["ls"]));
    assert_eq!(rows.last().unwrap()["meta"]["total"], 0);
    let info = p.json("omp-a", &["session", "info"]);
    assert_eq!(info["key"], "omp:omp-a");
    let pid = p.pid();
    let status = p.json("x", &["daemon", "status"]);
    assert_eq!(status["mode"], "managed");

    // A subdirectory finds the same project and daemon.
    let deeper = p.root.join("proj/sub/deeper");
    let out = p
        .cmd("omp-b", Some(&deeper))
        .args(["daemon", "status"])
        .output()
        .unwrap();
    let st: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(st["pid"].as_u64(), Some(pid));

    // Two omp sessions share it.
    p.ok("omp-b", &["ls"]);
    let sessions = lines(&p.ok("omp-b", &["session", "ls"]));
    let keys: Vec<&str> = sessions.iter().filter_map(|s| s["key"].as_str()).collect();
    assert!(
        keys.contains(&"omp:omp-a") && keys.contains(&"omp:omp-b"),
        "{keys:?}"
    );

    // A respawned kaged keeps its proxy port (and the session keeps its tag).
    let proxy = p.proxy();
    let tag = info["tag"].as_str().unwrap().to_owned();
    p.stop();
    p.ok("omp-a", &["ls"]);
    assert_ne!(p.pid(), pid);
    assert_eq!(p.proxy(), proxy);
    assert_eq!(p.json("omp-a", &["session", "info"])["tag"], tag);
}

#[test]
fn projects_share_the_user_ca() {
    let p = Project::new("shared-ca");
    // `ls` spawns kaged; `daemon status` only reads it.
    p.ok("t", &["ls"]);
    let a = p.json("t", &["daemon", "status"])["ca"].clone();

    let proj2 = p.root.join("proj2");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    std::fs::create_dir_all(proj2.join("kage-data/_kaged")).unwrap();
    std::fs::write(
        proj2.join("kage-data/_kaged/proxy.addr"),
        format!("127.0.0.1:{port}"),
    )
    .unwrap();
    let run2 = |args: &[&str]| p.cmd("t", Some(&proj2)).args(args).output().unwrap();
    let _ = run2(&["ls"]);
    let out = run2(&["daemon", "status"]);
    let _ = run2(&["daemon", "stop", "--force"]);
    let b: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));

    let want = p.root.join("state/kage/ca/kage-ca-cert.pem");
    assert_eq!(a.as_str().map(std::path::Path::new), Some(want.as_path()));
    assert_eq!(b["ca"], a, "both projects use the per-user CA");
    assert!(!p.data.join("_ca").exists(), "no per-project CA");
    assert!(!proj2.join("kage-data/_ca").exists(), "no per-project CA");
}

#[test]
fn user_run_daemon_is_attached_not_replaced() {
    let p = Project::new("userrun");
    let mut child: Child = Command::new(kaged())
        .arg("--data")
        .arg(&p.data)
        .env("XDG_RUNTIME_DIR", p.root.join("run"))
        .env("XDG_STATE_HOME", p.root.join("state"))
        .env("KAGE_CONFIG_DIR", p.root.join("config"))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    while !line.starts_with("KAGED-READY") {
        line.clear();
        assert!(err.read_line(&mut line).unwrap() > 0, "kaged exited");
    }
    let st = p.json("u", &["daemon", "status"]);
    assert_eq!(st["mode"], "user");
    assert_eq!(st["pid"].as_u64(), Some(u64::from(child.id())));
    // A second daemon (or `kage proxy`) refuses with exit 4.
    let out = p.kage("u", &["proxy"]);
    assert_eq!(
        out.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    p.stop();
    let _ = child.wait();
}

#[test]
fn protocol_skew_never_kills_other_sessions_work() {
    let p = Project::new("skew");
    let mut child = Command::new(kaged())
        .arg("--data")
        .arg(&p.data)
        .arg("--managed")
        .env("KAGED_PROTOCOL_OVERRIDE", "999")
        .env("XDG_RUNTIME_DIR", p.root.join("run"))
        .env("XDG_STATE_HOME", p.root.join("state"))
        .env("KAGE_CONFIG_DIR", p.root.join("config"))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    while !line.starts_with("KAGED-READY") {
        line.clear();
        assert!(err.read_line(&mut line).unwrap() > 0, "kaged exited");
    }
    // Another session holds a lease on the mismatched daemon.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let sock = kage_rpc::paths::DaemonPaths::new(&p.data);
    let rec = kage_rpc::paths::Record::read(&sock.record).unwrap();
    let mut api = rt.block_on(async {
        kage_rpc::v1::kage_client::KageClient::new(
            kage_rpc::uds::connect(&rec.socket).await.unwrap(),
        )
    });
    rt.block_on(api.open_session(kage_rpc::v1::OpenSessionReq {
        key: "other:job".into(),
        reuse: true,
        ..Default::default()
    }))
    .unwrap();
    let out = p.kage("mine", &["ls"]);
    assert_eq!(out.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("key=other:job"), "{stderr}");
    assert!(
        child.try_wait().unwrap().is_none(),
        "the busy daemon was killed"
    );

    // Once the other session is gone, the idle mismatched daemon is replaced.
    rt.block_on(api.close_session(kage_rpc::v1::SessionRef {
        session: "other:job".into(),
    }))
    .unwrap();
    p.ok("mine", &["ls"]);
    let _ = child.wait();
    assert_ne!(p.pid(), u64::from(child.id()));
}

#[test]
fn paging_scope_hidden_and_big_bodies() {
    let p = Project::new("views");
    let small = http_server(b"hello".to_vec());
    let big_body: Vec<u8> = (0..5_000_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    let big = http_server(big_body);
    p.ok("v", &["ls"]);
    let tag = p.json("v", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    let proxy = p.proxy();
    for i in 0..12 {
        curl(&proxy, &tag, &format!("http://127.0.0.1:{small}/item/{i}"));
    }
    curl(&proxy, "human", &format!("http://localhost:{small}/other"));

    // Keyset pages by tag, stable while new traffic arrives.
    let p1 = lines(&p.ok(
        "v",
        &["ls", "--tag", &tag, "--limit", "5", "--since", "10m"],
    ));
    let next = p1.last().unwrap()["meta"]["next"]
        .as_str()
        .unwrap()
        .to_owned();
    for i in 0..3 {
        curl(&proxy, &tag, &format!("http://127.0.0.1:{small}/late/{i}"));
    }
    let p2 = lines(&p.ok(
        "v",
        &["ls", "--tag", &tag, "--limit", "5", "--cursor", &next],
    ));
    let ids1: Vec<&str> = p1.iter().filter_map(|r| r["id"].as_str()).collect();
    let ids2: Vec<&str> = p2.iter().filter_map(|r| r["id"].as_str()).collect();
    assert_eq!(ids2.len(), 5);
    assert!(ids2.iter().all(|i| !ids1.contains(i)));
    assert!(
        p2.iter()
            .filter_map(|r| r["url"].as_str())
            .all(|u| u.contains("/item/"))
    );

    // The scope view hides and counts.
    p.ok("v", &["scope", "add", "localhost"]);
    let rows = lines(&p.ok("v", &["ls", "--limit", "50"]));
    let meta = &rows.last().unwrap()["meta"];
    assert_eq!(meta["total"], 1);
    assert_eq!(meta["hidden"], 15);
    assert_eq!(meta["hidden_hosts"][0], "127.0.0.1");
    // Fetching by id is never hidden.
    let hidden_id = ids1[0];
    let view = p.ok("v", &["show", hidden_id]);
    assert!(view.contains("scope=out"), "{view}");

    // A 5 MB body shows in ≤ 5 KB.
    curl(&proxy, &tag, &format!("http://127.0.0.1:{big}/big"));
    let rows = lines(&p.ok("v", &["ls", "--path", "/big", "--scope", "all"]));
    let id = rows[0]["id"].as_str().unwrap().to_owned();
    let t = Instant::now();
    let view = p.ok("v", &["show", &id]);
    eprintln!("show 5 MB: {:?}", t.elapsed());
    assert!(view.len() <= 5 * 1024, "{}", view.len());
    assert!(view.contains("next: --part resp --range 2048:"));
    // The raw body streams back intact.
    let out = p
        .cmd("v", None)
        .args(["show", &id, "--raw", "--range", "4999990:"])
        .output()
        .unwrap();
    assert_eq!(out.stdout.len(), 10);
}

#[test]
fn watch_resumes_after_respawn() {
    let p = Project::new("watch");
    let a = p.json(
        "w",
        &["call", "session.emit", r#"{"kind":"note","text":"first"}"#],
    )["seq"]
        .as_i64()
        .unwrap();
    p.stop();
    // Any verb respawns kaged; the sequence continues.
    let b = p.json(
        "w",
        &["call", "session.emit", r#"{"kind":"note","text":"second"}"#],
    )["seq"]
        .as_i64()
        .unwrap();
    assert!(b > a);
    let mut child = p
        .cmd("w", None)
        .args(["watch", "--lines", "--since", &a.to_string()])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut seen = Vec::new();
    while Instant::now() < deadline {
        let mut line = String::new();
        if out.read_line(&mut line).unwrap() == 0 {
            break;
        }
        seen.push(line.clone());
        if line.contains("second") {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let mut rest = String::new();
    let _ = out.read_to_string(&mut rest);
    assert!(seen[0].starts_with("KAGE-READY"), "{seen:?}");
    assert!(
        seen.iter().any(|l| l.starts_with("KAGE-EVENT note second")
            && l.trim_end().ends_with(&format!("seq={b}"))),
        "{seen:?}"
    );
    assert!(!seen.iter().any(|l| l.contains("first")), "{seen:?}");
}

#[test]
fn organizer_keeps_recorded_exchanges() {
    let p = Project::new("organizer");
    let port = http_server(b"hello".to_vec());
    p.ok("o", &["ls"]);
    let url = format!("http://127.0.0.1:{port}/kept");
    curl(&p.proxy(), "t", &url);
    // `call` prints the result as one JSON value.
    let id = p.json("o", &["call", "history.ls", "{}"])["items"][0]["id"]
        .as_str()
        .expect("one recorded exchange")
        .to_owned();

    let added = p.json(
        "o",
        &[
            "call",
            "organizer.add",
            &format!(r#"{{"exchange":"{id}"}}"#),
        ],
    );
    let ls = p.json("o", &["call", "organizer.ls", "{}"]);
    let row = &ls["items"][0];
    assert_eq!(row["id"], added["id"], "{ls}");
    assert_eq!(row["x"], id.as_str());
    assert_eq!(row["url"], url.as_str());
    assert_eq!(row["status"], "new");
    assert_eq!(ls["meta"]["total"], 1);
    // Ids are numbers out and numbers or strings in.
    p.ok(
        "o",
        &[
            "call",
            "organizer.set",
            &format!(r#"{{"id":"{}","status":"done"}}"#, added["id"]),
        ],
    );
    let ls = p.json("o", &["call", "organizer.ls", r#"{"status":"done"}"#]);
    assert_eq!(ls["items"][0]["id"], added["id"], "{ls}");

    let missing = p.kage("o", &["call", "organizer.add", r#"{"exchange":"nope"}"#]);
    assert_eq!(missing.status.code(), Some(3), "not found: {missing:?}");
}

#[test]
fn compare_text_by_word() {
    let p = Project::new("compare");
    let d = p.json(
        "c",
        &[
            "call",
            "compare.text",
            r#"{"a":"a b c","b":"a x c","unit":"word"}"#,
        ],
    );
    assert_eq!(d["equal"], false);
    assert!(
        d["hunks"][0].as_str().unwrap().contains("[-b-]{+x+}"),
        "{d}"
    );
    assert_eq!(d["a_len"], 5);
}

#[test]
fn history_message_reveal_needs_a_writing_session() {
    let p = Project::new("reveal");
    let port = http_server(b"hello".to_vec());
    let id = p.json(
        "r",
        &[
            "send",
            "--url",
            &format!("http://127.0.0.1:{port}/secret"),
            "--set-header",
            "Authorization: Bearer s3cret-token",
        ],
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let plain = format!(r#"{{"id":"{id}","part":"req"}}"#);
    let args = format!(r#"{{"id":"{id}","part":"req","reveal":true}}"#);

    let m = p.json("r", &["call", "history.message", &plain]);
    assert!(!m["head"].as_str().unwrap().contains("s3cret-token"), "{m}");
    let m = p.json("r", &["call", "history.message", &args]);
    assert!(m["head"].as_str().unwrap().contains("s3cret-token"), "{m}");
    assert!(
        m["headers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h[0] == "Authorization" && h[1] == "Bearer s3cret-token"),
        "{m}"
    );

    let ro = p
        .ok("r", &["session", "open", "--ro", "--quiet"])
        .trim()
        .to_owned();
    let denied = p.kage("r", &["--session", &ro, "call", "history.message", &args]);
    assert!(!denied.status.success(), "{denied:?}");
    assert!(
        denied.stdout.is_empty(),
        "errors go to stderr without explicit --json: {denied:?}"
    );
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("read_only"),
        "{denied:?}"
    );
    // Without reveal the read-only session reads it.
    p.ok("r", &["--session", &ro, "call", "history.message", &plain]);
}

#[test]
fn project_serve_starts_finds_and_creates() {
    let p = Project::new("serve");
    let home = std::fs::canonicalize(&p.root).unwrap();
    let serve = |args: &[&str]| {
        p.cmd("s", Some(&home))
            .env("HOME", &home)
            .args(["--json", "project", "serve"])
            .args(args)
            .output()
            .unwrap()
    };
    let served = |args: &[&str]| -> kage_rpc::projects::Served {
        let out = serve(args);
        serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{args:?}: {e}: {}", String::from_utf8_lossy(&out.stderr)))
    };
    // Quoted on its way through ssh, `~/` reaches kage as it is.
    let first = served(&["--", "~/proj"]);
    assert_eq!(first.name, "proj");
    assert_eq!(first.data, p.data);
    assert_eq!(first.protocol, kage_rpc::PROTOCOL);
    assert!(first.socket.exists(), "{first:?}");
    assert_eq!(u64::from(first.pid), p.pid());
    assert_eq!(served(&["@proj"]), first, "the running daemon is found");

    let none = serve(&["~/new"]);
    assert_eq!(none.status.code(), Some(3), "{none:?}");
    assert!(!home.join("new").exists(), "only --create makes a project");
    let bare = serve(&["--create"]);
    assert_eq!(bare.status.code(), Some(2), "{bare:?}");
    let made = serve(&["--create", "--", "~/new"]);
    let data = home.join("new/kage-data");
    let stopped = p
        .cmd("s", Some(&home))
        .arg("--data")
        .arg(&data)
        .args(["daemon", "stop", "--force"])
        .output()
        .unwrap();
    let made: kage_rpc::projects::Served = serde_json::from_slice(&made.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&made.stderr)));
    assert_eq!(made.data, data);
    assert_ne!(made.pid, first.pid);
    assert!(stopped.status.success(), "{stopped:?}");
}

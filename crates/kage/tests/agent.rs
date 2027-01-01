//! End-to-end checks of the agent surface on a real kaged: exec state and budgets, the vault
//! with send-time templating and masking, Repeater diffs and OAST correlation, jobs, issues and
//! the authz matrix, packs/links/read-only projects, the MCP adapter, the control port, captcha
//! and fumi mail.

mod common;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use serde_json::{Value, json};

fn code(p: &Project, args: &[&str]) -> i32 {
    p.kage("t", args).status.code().unwrap_or(-1)
}

/// Polls `f` until it returns Some (≤ `secs`).
fn eventually<T>(secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < end, "timed out");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn exec_state_reference_and_budgets() {
    let p = Project::new("exec");
    p.ok("t", &["exec", "-e", "fn dbl(x) { x * 2 } let base = 21;"]);
    assert_eq!(
        p.ok("t", &["exec", "-e", "dbl(base)"]).trim(),
        "42",
        "fns and variables persist per session"
    );
    assert_ne!(
        code(&p, &["--session", "other", "exec", "-e", "dbl(1)"]),
        0,
        "and only in that session"
    );
    let r = p.ok("t", &["ref", "send", "as", "persona"]);
    assert!(
        r.lines().next().unwrap_or_default().contains("http.send"),
        "{r}"
    );
    let out = p.kage("t", &["exec", "-e", "loop { }", "--timeout", "5"]);
    assert_eq!(
        out.status.code(),
        Some(7),
        "an endless loop is a budget exit: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = p.kage("t", &["call", "history.lss"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("history.ls"),
        "did-you-mean"
    );
    let out = p.kage("t", &["account", "nw", "x"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("account new"));
    // Options inside the request map are checked too: a misspelled persona sends nothing.
    let out = p.kage(
        "t",
        &["exec", "-e", r#"http.send(#{from: "x1", perona: "b"})"#],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "{err}");
    assert!(err.contains("unknown argument `perona`"), "{err}");
    assert!(err.contains("persona"), "did-you-mean: {err}");
}

#[test]
fn vault_templates_expand_at_send_time_and_stay_masked() {
    let p = Project::new("vault");
    let app = Target::start(|_| (200, "text/plain", "ok".into()));
    let a = p.json(
        "t",
        &[
            "account",
            "new",
            "alice",
            "--password",
            "hunter2-secret",
            "--role",
            "admin",
        ],
    );
    assert!(!a.to_string().contains("hunter2"), "{a}");
    p.ok(
        "t",
        &[
            "account",
            "otp",
            "add",
            "alice",
            "--secret",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            "--digits",
            "8",
        ],
    );
    // RFC 6238 appendix B, SHA-1, T = 59.
    assert_eq!(
        p.json("t", &["account", "totp", "alice", "--at", "59"])["code"],
        "94287082"
    );

    let sent = p.json(
        "t",
        &[
            "send",
            "--url",
            &app.url("/login"),
            "--set-header",
            "X-Pw: {{acct:alice.password}}",
            "--set-header",
            "X-Otp: {{acct:alice.totp}}",
        ],
    );
    let id = sent["id"].as_str().unwrap().to_owned();
    let now_code = p.json("t", &["account", "totp", "alice"])["code"]
        .as_str()
        .unwrap()
        .to_owned();
    let prev_code = p.json("t", &["account", "totp", "alice", "--window", "-1"])["code"]
        .as_str()
        .unwrap()
        .to_owned();
    let req = app.requests().pop().unwrap();
    assert_eq!(req.header("x-pw"), Some("hunter2-secret"));
    let otp = req.header("x-otp").unwrap().to_owned();
    assert!(
        otp == now_code || otp == prev_code,
        "{otp} vs {now_code}/{prev_code}"
    );

    let shown = p.ok("t", &["show", &id, "--part", "req"]);
    assert!(
        !shown.contains("hunter2-secret") && shown.contains("‹password"),
        "{shown}"
    );
    let revealed = p.json("t", &["account", "reveal", "alice", "password"]);
    assert_eq!(revealed["value"], "hunter2-secret");
    let audit = p.ok("t", &["vault", "audit"]);
    assert!(audit.contains("reveal"), "{audit}");
}

#[test]
fn repeater_diffs_and_correlates_oast_hits() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mock = rt
        .block_on(kage_oast::mock::MockServer::start(None))
        .unwrap();
    let p = Project::new("oast");
    let n = Arc::new(Mutex::new(0));
    let n2 = Arc::clone(&n);
    let app = Target::start(move |_| {
        let mut g = n2.lock().unwrap();
        *g += 1;
        (
            200,
            "text/html",
            format!("<title>Item</title> view number {}", *g),
        )
    });
    p.ok("t", &["config", "set", "oast.server", &mock.url()]);
    let first = p.json("t", &["send", "--url", &app.url("/item")]);
    let base = first["id"].as_str().unwrap().to_owned();
    let second = p.json(
        "t",
        &["send", &base, "--set-header", "X-Cb: http://{{oast}}/x"],
    );
    assert_eq!(second["fp"]["title"], "Item");
    assert!(
        second["diff"]["similarity"]
            .as_f64()
            .is_some_and(|x| x > 0.5),
        "{second}"
    );
    let probe = second["oast"][0].clone();
    let domain = probe["domain"].as_str().unwrap().to_owned();
    let cb = app.requests().pop().unwrap();
    assert_eq!(
        cb.header("x-cb"),
        Some(format!("http://{domain}/x").as_str())
    );

    let unique = domain.split('.').next().unwrap();
    assert!(
        mock.push_interaction(unique, "dns", "A? x"),
        "mock knows the session"
    );
    let hits = lines(&p.ok("t", &["oast", "poll", "--wait", "10"]));
    assert_eq!(
        hits[0]["exchange"],
        format!("kage://ex/{}", second["id"].as_str().unwrap()),
        "the hit names the exchange that carried the nonce: {hits:?}"
    );
    assert_eq!(hits[0]["protocol"], "dns");
    assert_eq!(code(&p, &["oast", "poll", "--wait", "1"]), 0);
    drop(mock);
}

#[test]
fn a_send_that_gets_no_answer_says_why() {
    let p = Project::new("no-answer");
    let app = Target::start(|r| {
        if r.line.starts_with("GET /gone ") {
            return (502, "text/plain", String::new());
        }
        (200, "text/plain", "ok".into())
    });
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap();
    let plain = app.url("/").replacen("http://", "https://", 1);
    for (url, why, next) in [
        (format!("http://{closed}/"), "refused", closed.to_string()),
        (format!("https://{closed}/"), "refused", closed.to_string()),
        ("http://a.invalid/".into(), "lookup", "a.invalid".into()),
        ("https://a.invalid/".into(), "lookup", "a.invalid".into()),
        (plain, "tls", "http://".into()),
    ] {
        let out = p.kage("t", &["send", "--url", &url]);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{url}: {err}");
        let (said, hint) = err.split_once("(hint: ").unwrap_or((&err, ""));
        assert!(said.contains("error[runtime]"), "{url}: {err}");
        assert!(said.contains(why) && hint.contains(&next), "{url}: {err}");
    }
    let answer = p.json("t", &["send", "--url", &app.url("/gone")]);
    assert_eq!(answer["s"], 502, "{answer}");
    assert!(answer["id"].as_str().is_some_and(|id| !id.is_empty()));
    assert!(answer.get("note").is_none(), "{answer}");
}

#[test]
fn repeater_follows_redirects() {
    let p = Project::new("redirects");
    let app = Target::start_full(|r| {
        if r.line.starts_with("GET /redir ") {
            return (
                302,
                "text/plain",
                vec![("Location".to_owned(), "/item".to_owned())],
                "moved".into(),
            );
        }
        (200, "text/html", Vec::new(), "<title>Item</title>".into())
    });
    let out = p.json(
        "t",
        &[
            "send",
            "--url",
            &app.url("/redir"),
            "--follow-redirects",
            "always",
        ],
    );
    let hops = out["redirects"].as_array().expect("redirects listed");
    assert_eq!(hops.len(), 2, "{out}");
    assert_eq!(
        (hops[0]["s"].as_i64(), hops[1]["s"].as_i64()),
        (Some(302), Some(200))
    );
    assert_eq!(out["s"], 200, "the final hop's response: {out}");
    assert_eq!(out["fp"]["title"], "Item");
    let plain = p.json("t", &["send", "--url", &app.url("/redir")]);
    assert_eq!(plain["s"], 302, "never follows by default");
    assert!(plain.get("redirects").is_none(), "{plain}");
}

#[test]
fn jobs_issues_and_the_authz_matrix() {
    let p = Project::new("jobs");
    // /item/1 needs a cookie but never checks whose it is; /n/<k> exists for k ≤ 3.
    let app = Target::start(|r| {
        let path = r.line.split(' ').nth(1).unwrap_or_default().to_owned();
        if path.starts_with("/item/") {
            return match r.header("cookie") {
                Some(_) => (
                    200,
                    "application/json",
                    r#"{"id":1,"owner":"alice","card":"4111"}"#.into(),
                ),
                None => (401, "text/plain", "login".into()),
            };
        }
        match path.trim_start_matches("/n/").parse::<u32>() {
            Ok(k) if k <= 3 => (200, "text/plain", format!("entry {k}")),
            _ => (
                404,
                "text/html",
                "<h1>not found</h1><p>nothing at this address, try another one</p>".into(),
            ),
        }
    });

    let base = p.json("t", &["send", "--url", &app.url("/n/1")])["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "intruder",
            "--from",
            &base,
            "--marker",
            "/n/1",
            "--payloads",
            "/n/1,/n/2,/n/3,/n/9,/n/x",
        ],
    );
    let id = job["job"].as_str().unwrap().to_owned();
    let done = p.json("t", &["job", "wait", &id, "--timeout", "30"]);
    assert_eq!(done["state"], "done", "{done}");
    let rows = lines(&p.ok(
        "t",
        &["job", "rows", &id, "--sort", "anomaly", "--limit", "2"],
    ));
    assert_eq!(rows[0]["status"], 404, "{rows:?}");
    assert!(rows[0]["anomaly"].as_f64().unwrap() >= 1.0);

    // A slow script job: wait says pending (exit 5), cancel stops it.
    let slow = p.json(
        "t",
        &[
            "job",
            "start",
            "script",
            "--source",
            "let x = 0; while x < 200000000 { x += 1; } x",
        ],
    );
    let sid = slow["job"].as_str().unwrap().to_owned();
    assert_eq!(code(&p, &["job", "wait", &sid, "--timeout", "0"]), 5);
    assert_eq!(p.json("t", &["job", "cancel", &sid])["state"], "cancelled");

    // Live passive scan: the Server banner is a finding.
    let passive = eventually(15, || {
        let v = lines(&p.ok("t", &["issue", "ls", "--source", "passive"]));
        v.iter()
            .any(|i| {
                i["title"]
                    .as_str()
                    .is_some_and(|t| t.contains("TestApp/1.2.3"))
            })
            .then_some(v)
    });
    let iss = passive
        .iter()
        .find(|i| i["title"].as_str().is_some_and(|t| t.contains("TestApp")))
        .unwrap()["h"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        p.json("t", &["issue", "set", &iss, "--state", "confirmed"])["state"],
        "confirmed"
    );

    // Authz: bob's cookie reads alice's item.
    let owner = p.json(
        "t",
        &[
            "send",
            "--url",
            &app.url("/item/1"),
            "--set-header",
            "Cookie: sid=alice",
        ],
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    p.ok(
        "t",
        &["persona", "set", "bob", "--headers", "Cookie: sid=bob"],
    );
    let m = p.json(
        "t",
        &["authz", "matrix", "--from", &owner, "--personas", "bob"],
    );
    let verdict = |who: &str| {
        m["matrix"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["identity"] == who)
            .unwrap()["verdict"]
            .clone()
    };
    assert_eq!(verdict("none"), "denied", "{m}");
    assert_eq!(verdict("bob"), "same", "{m}");
    let authz = lines(&p.ok("t", &["issue", "ls", "--source", "authz"]));
    assert!(
        authz
            .iter()
            .any(|i| i["sev"] == "high" && i["title"].as_str().unwrap_or_default().contains("bob")),
        "{authz:?}"
    );
    // Alice, as whom it was recorded, gets her own item: no finding.
    p.ok(
        "t",
        &["persona", "set", "alice", "--headers", "Cookie: sid=alice"],
    );
    let m = p.json(
        "t",
        &[
            "authz",
            "matrix",
            "--from",
            &owner,
            "--personas",
            "alice,bob",
        ],
    );
    assert_eq!(m["result"]["recorded_as"], json!(["alice"]), "{m}");
    let noted = |who: &str| {
        let rows = m["matrix"].as_array().unwrap();
        let row = rows.iter().find(|r| r["identity"] == who).unwrap();
        (row["verdict"].clone(), row["note"].is_string())
    };
    assert_eq!(noted("alice"), (json!("same"), true), "{m}");
    assert_eq!(noted("bob"), (json!("same"), false), "{m}");
    let authz = p.ok("t", &["issue", "ls", "--source", "authz"]);
    assert!(!authz.contains("alice"), "{authz}");
    let bob_req = app
        .requests()
        .into_iter()
        .rev()
        .find(|r| r.header("cookie") == Some("sid=bob"));
    assert!(bob_req.is_some(), "bob's probe carried only bob's cookie");
}

#[test]
fn packs_links_share_and_read_only_projects() {
    let a = Project::new("packa");
    let b = Project::new("packb");
    let app = Target::start(|_| (200, "text/plain", "hello".into()));
    a.ok("t", &["send", "--url", &app.url("/a")]);
    a.ok(
        "t",
        &["account", "new", "carol", "--password", "pw-carol-1"],
    );
    let pass = a.root.join("pass.txt");
    std::fs::write(&pass, "correct horse").unwrap();
    let pack = a.root.join("proj/x.kpack");
    let at = format!("@{}", pass.display());
    a.ok(
        "t",
        &[
            "pack",
            "export",
            pack.to_str().unwrap(),
            "--hosts",
            "127.0.0.1",
            "--accounts",
            "carol",
            "--include-secrets",
            "--passphrase",
            &at,
        ],
    );
    // DR-3: each daemon reads files only inside its own project.
    let theirs = b.root.join("proj/x.kpack");
    std::fs::copy(&pack, &theirs).unwrap();
    let pack = theirs;
    assert_ne!(
        code(
            &b,
            &[
                "pack",
                "import",
                pack.to_str().unwrap(),
                "--passphrase",
                "wrong"
            ]
        ),
        0,
        "a wrong passphrase imports nothing secret"
    );
    let r = b.json(
        "t",
        &[
            "pack",
            "import",
            pack.to_str().unwrap(),
            "--passphrase",
            &at,
        ],
    );
    assert_eq!(r["exchanges"], 1, "{r}");
    assert_eq!(
        b.json("t", &["account", "reveal", "carol", "password"])["value"],
        "pw-carol-1"
    );

    a.ok("t", &["link", "add", b.data.to_str().unwrap(), "--as", "b"]);
    let rows = lines(&a.ok("t", &["--project", "b", "ls", "--scope", "all"]));
    assert_eq!(rows.last().unwrap()["meta"]["total"], 1);
    assert_eq!(
        code(&a, &["--project", "b", "account", "new", "zed"]),
        4,
        "linked projects are read-only"
    );
    assert_eq!(
        code(
            &a,
            &["--project", "b", "account", "reveal", "carol", "password"]
        ),
        4,
        "no plaintext across links"
    );
    assert_eq!(
        code(&a, &["--project", "b", "daemon", "stop"]),
        4,
        "no daemon control across links"
    );
    assert_eq!(
        code(
            &a,
            &[
                "--project",
                "b",
                "call",
                "history.show",
                r#"{"id":"1-1","reveal":"true"}"#
            ]
        ),
        4,
        "a string reveal flag is still a reveal"
    );
    assert_eq!(
        code(
            &a,
            &[
                "--project",
                "b",
                "call",
                "passkey.forge",
                r#"{"rp_id":"a.t"}"#
            ]
        ),
        4,
        "signing is not a read"
    );
    a.ok("t", &["account", "new", "dave", "--password", "pw-dave"]);
    a.ok(
        "t",
        &[
            "account",
            "share",
            "dave",
            "--to",
            "b",
            "--include-secrets",
            "--passphrase",
            &at,
        ],
    );
    assert_eq!(
        b.json("t", &["account", "reveal", "dave", "password"])["value"],
        "pw-dave"
    );
}

#[test]
fn mcp_adapter_speaks_the_ida_shape() {
    let p = Project::new("mcp");
    let mut child = p
        .cmd("t", None)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut ask = |v: Value| -> Value {
        writeln!(stdin, "{v}").unwrap();
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    let init = ask(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "kage");
    let tools = ask(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        names[..6],
        [
            "session_open",
            "session_list",
            "session_close",
            "exec",
            "ref",
            "call"
        ]
    );
    assert!(
        names.contains(&"history_ls")
            && names.contains(&"issue_add")
            && !names.contains(&"vault_reveal"),
        "{names:?}"
    );
    let r = ask(
        json!({"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": "issue_add", "arguments": {"title": "typed tool finding"}}}),
    );
    assert_eq!(r["result"]["isError"], false, "{r}");
    let r = ask(
        json!({"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": "issue_add", "arguments": {"title": "x", "bogus": 1}}}),
    );
    assert_eq!(
        r["result"]["isError"], true,
        "unknown arguments are refused: {r}"
    );
    let res = ask(json!({"jsonrpc": "2.0", "id": 22, "method": "resources/list"}));
    assert!(
        res["result"]["resources"]
            .to_string()
            .contains("kage://issues"),
        "{res}"
    );
    let read = ask(
        json!({"jsonrpc": "2.0", "id": 23, "method": "resources/read", "params": {"uri": "kage://issues"}}),
    );
    assert!(
        read["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("typed tool finding"),
        "{read}"
    );
    let r = ask(
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "exec", "arguments": {"code": "fn sq(x) { x * x } sq(7)"}}}),
    );
    assert_eq!(r["result"]["content"][0]["text"], "49");
    let r = ask(
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "exec", "arguments": {"code": "sq(9)"}}}),
    );
    assert_eq!(r["result"]["content"][0]["text"], "81");
    let r = ask(
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "exec", "arguments": {"code": "nope("}}}),
    );
    assert_eq!(r["result"]["isError"], true);
    drop(stdin);
    let _ = child.wait();
}

#[test]
fn watch_ends_with_its_reader_and_stays_json() {
    let p = Project::new("watch-pipe");
    p.ok("t", &["ls"]);
    let mut child = p
        .cmd("t", None)
        .args(["watch", "--json"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    let ready: Value = serde_json::from_str(&line).expect("the first line is JSON too");
    assert_eq!(ready["kind"], "ready", "{ready}");
    // `kage watch | grep -m1 …`: no further event comes, the command still ends.
    drop(out);
    let status = eventually(10, || child.try_wait().unwrap());
    assert_eq!(status.code(), Some(0));
}

#[test]
fn control_port_needs_the_token() {
    let p = Project::new("ctl");
    let mut child = Command::new(kaged())
        .args([
            "--data",
            p.data.to_str().unwrap(),
            "--control-tcp",
            "127.0.0.1:0",
        ])
        .env("XDG_RUNTIME_DIR", p.root.join("run"))
        .env("XDG_STATE_HOME", p.root.join("state"))
        .env("KAGE_CONFIG_DIR", p.root.join("config"))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let addr = loop {
        let mut l = String::new();
        assert!(err.read_line(&mut l).unwrap() > 0, "kaged exited");
        if let Some(rest) = l.strip_prefix("KAGED-CONTROL addr=") {
            break rest.split_whitespace().next().unwrap().to_owned();
        }
    };
    let token = std::fs::read_to_string(p.data.join("_kaged/control.token")).unwrap();
    let call = |auth: Option<&str>| -> String {
        let mut s = std::net::TcpStream::connect(&addr).unwrap();
        let auth = auth
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        write!(s, "POST /kage.v1.Kage/Status HTTP/1.1\r\nHost: x\r\nContent-Type: application/grpc-web+proto\r\n{auth}Content-Length: 5\r\nConnection: close\r\n\r\n").unwrap();
        s.write_all(&[0, 0, 0, 0, 0]).unwrap();
        let mut b = Vec::new();
        let _ = s.read_to_end(&mut b);
        String::from_utf8_lossy(&b).into_owned()
    };
    assert!(call(None).to_ascii_lowercase().contains("grpc-status: 16"));
    let ok = call(Some(token.trim()));
    assert!(
        ok.contains("\"control\"") && ok.contains("grpc-status:0"),
        "{ok}"
    );
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn remote_flag_uses_the_control_port() {
    let p = Project::new("remote");
    let mut child = Command::new(kaged())
        .args([
            "--data",
            p.data.to_str().unwrap(),
            "--control-tcp",
            "127.0.0.1:0",
        ])
        .env("XDG_RUNTIME_DIR", p.root.join("run"))
        .env("XDG_STATE_HOME", p.root.join("state"))
        .env("KAGE_CONFIG_DIR", p.root.join("config"))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let addr = loop {
        let mut l = String::new();
        assert!(err.read_line(&mut l).unwrap() > 0, "kaged exited");
        if let Some(rest) = l.strip_prefix("KAGED-CONTROL addr=") {
            break rest.split_whitespace().next().unwrap().to_owned();
        }
    };
    let token_file = p.data.join("_kaged/control.token");
    let token_file = token_file.to_str().unwrap();
    // A data dir of its own that --remote never touches.
    let elsewhere = p.root.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let remote = |args: &[&str], token: &str| {
        p.cmd("remote", Some(&elsewhere))
            .args(["--remote", &addr, "--token-file", token, "--data"])
            .arg(&elsewhere)
            .args(args)
            .output()
            .expect("run kage")
    };
    let out = remote(&["daemon", "status", "--json"], token_file);
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let status: Value = serde_json::from_slice(&out.stdout).expect("status JSON");
    assert!(status["pid"].as_u64().is_some(), "{status}");
    let out = remote(&["call", "history.ls", "{}"], token_file);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_dir(&elsewhere).unwrap().count(),
        0,
        "--remote created files in the local data dir"
    );
    let wrong = p.root.join("wrong.token");
    std::fs::write(&wrong, "0".repeat(64)).unwrap();
    let out = remote(&["daemon", "status"], wrong.to_str().unwrap());
    assert_eq!(out.status.code(), Some(4));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("unauthenticated"), "{text}");
    let out = remote(&["proxy"], token_file);
    assert_eq!(out.status.code(), Some(2));
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn captcha_and_fumi_mail_against_fakes() {
    let p = Project::new("assist");
    let address = Arc::new(Mutex::new(String::new()));
    let acked = Arc::new(Mutex::new(false));
    let (a2, acked2) = (Arc::clone(&address), Arc::clone(&acked));
    let fake = Target::start(move |r| {
        let path = r.line.split(' ').nth(1).unwrap_or_default();
        let body = match path {
            "/createTask" => json!({"errorId": 0, "taskId": 42}),
            "/getTaskResult" => {
                json!({"errorId": 0, "status": "ready", "solution": {"token": "TOKEN-1"}, "cost": "0.00145"})
            }
            "/v1/health" => {
                json!({"ok": true, "service": "fumi", "api": 3, "features": ["mailboxes"], "domains": ["mail.test"], "timestamp": 1, "consumer": "kage", "consumer_pending": 1})
            }
            "/v1/mailboxes" => {
                let req: serde_json::Value = serde_json::from_str(&r.body).unwrap_or_default();
                let addr = match req["address"].as_str() {
                    Some(a) => a.to_owned(),
                    None => format!(
                        "{}@mail.test",
                        req["local_part"].as_str().unwrap_or_default()
                    ),
                };
                *a2.lock().unwrap() = addr.clone();
                return (
                    201,
                    "application/json",
                    json!({"address": addr, "sink": false, "created_at": 1}).to_string(),
                );
            }
            "/v1/ack" => {
                *acked2.lock().unwrap() = true;
                json!({"cursor": 5})
            }
            p if p.starts_with("/v1/messages") => {
                let messages = if *acked2.lock().unwrap() {
                    json!([])
                } else {
                    json!([{"id": 5, "mailbox": *a2.lock().unwrap(), "flow": "catchall", "envelope_to": *a2.lock().unwrap(), "from_addr": "no-reply@app.test", "subject": "Verify your account", "text_body": "Your code is 482913 https://app.test/v?t=1", "otps": ["482913"], "links": []}])
                };
                json!({"messages": messages, "next_cursor": 5, "has_more": false})
            }
            _ => json!({"errorId": 1, "errorCode": "ERROR_UNKNOWN"}),
        };
        (200, "application/json", body.to_string())
    });
    p.ok("t", &["config", "set", "captcha.api", &fake.url("")]);
    p.ok(
        "t",
        &[
            "secret",
            "set",
            "2captcha.api_key",
            "k2-secret",
            "--kind",
            "api_key",
        ],
    );
    let s = p.json(
        "t",
        &[
            "captcha",
            "solve",
            "--type",
            "turnstile",
            "--sitekey",
            "0x4AAA",
            "--url",
            "https://app.test/",
        ],
    );
    assert_eq!(
        (s["token"].as_str(), s["today"].as_i64()),
        (Some("TOKEN-1"), Some(1)),
        "{s}"
    );
    p.ok("t", &["session", "set", "captcha.max_solves=1"]);
    assert_eq!(
        code(
            &p,
            &[
                "captcha",
                "solve",
                "--type",
                "turnstile",
                "--sitekey",
                "0x4AAA",
                "--url",
                "https://app.test/"
            ]
        ),
        7,
        "the session's captcha budget is spent"
    );
    let create = fake
        .requests()
        .into_iter()
        .find(|r| r.line.contains("/createTask"));
    assert!(create.is_some());

    p.ok(
        "t",
        &[
            "config",
            "set",
            "fumi.url",
            &fake.url(""),
            "--layer",
            "global",
        ],
    );
    p.ok(
        "t",
        &["secret", "set", "fumi.token", "fumi-tok", "--kind", "tool"],
    );
    let b = p.json("t", &["mail", "new", "--provider", "fumi"]);
    assert_eq!(
        b["address"].as_str(),
        Some(address.lock().unwrap().as_str())
    );
    let m = p.json(
        "t",
        &[
            "mail",
            "wait",
            b["box"].as_str().unwrap(),
            "--subject",
            "verify",
            "--timeout",
            "10",
        ],
    );
    assert_eq!(m["codes"], json!(["482913"]), "{m}");
    let again = b["box"].as_str().unwrap().to_owned();
    assert_eq!(
        code(&p, &["mail", "wait", &again, "--timeout", "1"]),
        5,
        "a wait returns each message once"
    );
    let reqs = fake.requests();
    assert!(
        reqs.iter()
            .filter(|r| r.line.contains("/v1/"))
            .all(|r| r.header("authorization") == Some("Bearer fumi-tok"))
    );
    assert!(*acked.lock().unwrap(), "stored mail is acknowledged");
}

#[test]
fn intercept_holds_the_sessions_traffic_and_forwards_edits() {
    let p = Project::new("icpt");
    let app = Target::start(|r| {
        (
            200,
            "text/plain",
            format!("seen {}", r.header("x-edit").unwrap_or("-")),
        )
    });
    let tag = p.json("t", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    p.ok("t", &["icpt", "on", "--scope", "all", "--timeout", "60"]);
    let proxy = p.proxy().replace("http://", &format!("http://k:{tag}@"));
    let curl = Command::new("curl")
        .args(["-s", "-x", &proxy, &app.url("/held")])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let item = eventually(15, || {
        let rows = lines(&p.ok("t", &["icpt", "ls"]));
        rows.iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.ends_with("/held")))
            .cloned()
    });
    assert!(app.requests().is_empty(), "held, not sent");
    let id = item["h"]
        .as_str()
        .or(item["id"].as_str())
        .unwrap()
        .to_owned();
    p.ok(
        "t",
        &[
            "icpt",
            "fwd",
            &id,
            "--headers",
            r#"[["Host","x"],["X-Edit","yes"]]"#,
        ],
    );
    let out = curl.wait_with_output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "seen yes");
    p.ok("t", &["icpt", "off"]);

    // A persona's headers ride on sends made as it.
    p.ok(
        "t",
        &[
            "persona",
            "set",
            "eve",
            "--headers",
            "Authorization: Bearer eve-token",
        ],
    );
    p.ok(
        "t",
        &["send", "--url", &app.url("/as-eve"), "--persona", "eve"],
    );
    let last = app.requests().pop().unwrap();
    assert_eq!(last.header("authorization"), Some("Bearer eve-token"));
    let shown = p.json("t", &["persona", "show", "eve"]);
    assert!(
        !shown.to_string().contains("eve-token"),
        "persona values are masked: {shown}"
    );
}

#[test]
fn mcp_asks_before_sending() {
    let p = Project::new("mcp-approve");
    let spawn = |approve: &str| {
        p.cmd("t", None)
            .args(["mcp", "--approve", approve, "--no-events"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let read = |out: &mut BufReader<std::process::ChildStdout>| -> Value {
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    // A client that cannot prompt is refused under an explicit policy.
    let mut child = spawn("sends");
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})
    )
    .unwrap();
    read(&mut out);
    writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "exec", "arguments": {"code": "1"}}})).unwrap();
    let r = read(&mut out);
    assert_eq!(r["result"]["isError"], true);
    assert!(
        r["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("approval required"),
        "{r}"
    );
    // Reads pass without a prompt.
    writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "issue_ls", "arguments": {}}})).unwrap();
    assert_eq!(read(&mut out)["result"]["isError"], false);
    drop(stdin);
    let _ = child.wait();

    // With elicitation, `auto` prompts: a decline refuses, an accept runs.
    let mut child = spawn("auto");
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {"elicitation": {}}, "clientInfo": {"name": "t", "version": "1"}}})).unwrap();
    read(&mut out);
    for (id, action, error) in [(2, "decline", true), (3, "accept", false)] {
        writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "exec", "arguments": {"code": "6 * 7"}}})).unwrap();
        let ask = read(&mut out);
        assert_eq!(ask["method"], "elicitation/create", "{ask}");
        writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "id": ask["id"], "result": {"action": action, "content": {"approve": true}}})).unwrap();
        let r = read(&mut out);
        assert_eq!(r["id"], id);
        assert_eq!(r["result"]["isError"], error, "{r}");
        if !error {
            assert_eq!(r["result"]["content"][0]["text"], "42");
        }
    }
    drop(stdin);
    let _ = child.wait();

    // Watch events arrive as log notifications.
    let mut child = p
        .cmd("t", None)
        .args(["mcp", "--approve", "none"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})
    )
    .unwrap();
    read(&mut out);
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(2));
    writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "issue_add", "arguments": {"title": "notify me Authorization: Bearer sekret123"}}})).unwrap();
    let mut seen = None;
    for _ in 0..20 {
        let m = read(&mut out);
        if m["method"] == "notifications/message"
            && m["params"]["data"]["line"]
                .as_str()
                .is_some_and(|l| l.contains("notify me"))
        {
            seen = Some(m);
            break;
        }
    }
    let m = seen.expect("the issue event was forwarded");
    let text = m.to_string();
    assert!(
        !text.contains("sekret123") && text.contains("[redacted]"),
        "credentials are redacted from notifications: {text}"
    );
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn mcp_2026_needs_no_handshake_and_approves_by_mrtr() {
    let p = Project::new("mcp-2026");
    let mut child = p
        .cmd("t", None)
        .args(["mcp", "--approve", "auto", "--no-events"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut ask = |v: Value| -> Value {
        writeln!(stdin, "{v}").unwrap();
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}},
    });
    // No initialize: the first request carries its metadata and is gated by an
    // input_required round trip instead of a server request.
    let first = ask(
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "_meta": meta, "name": "exec", "arguments": {"code": "6 * 7"}}}),
    );
    let r = &first["result"];
    assert_eq!(r["resultType"], "input_required", "{first}");
    assert_eq!(
        r["inputRequests"]["approval"]["method"], "elicitation/create",
        "{first}"
    );
    let state = r["requestState"].as_str().expect("requestState").to_owned();
    let declined = ask(
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "_meta": meta, "name": "exec", "arguments": {"code": "6 * 7"}, "requestState": state,
        "inputResponses": {"approval": {"action": "decline"}}}}),
    );
    assert_eq!(declined["result"]["isError"], true, "{declined}");
    // A used prompt cannot be replayed: the next try is asked again.
    let again = ask(
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "_meta": meta, "name": "exec", "arguments": {"code": "6 * 7"}}}),
    );
    let state = again["result"]["requestState"]
        .as_str()
        .expect("asked again")
        .to_owned();
    let done = ask(
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
        "_meta": meta, "name": "exec", "arguments": {"code": "6 * 7"}, "requestState": state,
        "inputResponses": {"approval": {"action": "accept", "content": {"approve": true}}}}}),
    );
    assert_eq!(done["result"]["content"][0]["text"], "42", "{done}");

    let disc = ask(
        json!({"jsonrpc": "2.0", "id": 5, "method": "server/discover", "params": {"_meta": meta}}),
    );
    assert!(
        disc["result"]["supportedVersions"]
            .as_array()
            .is_some_and(|v| v.contains(&json!("2026-07-28"))),
        "{disc}"
    );
    let tools =
        ask(json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {"_meta": meta}}));
    assert!(tools["result"]["ttlMs"].as_u64().is_some(), "{tools}");
    let send = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "http_send")
        .expect("http_send");
    assert_eq!(send["annotations"]["openWorldHint"], true, "{send}");
    assert_eq!(send["annotations"]["readOnlyHint"], false, "{send}");
    let events = ask(
        json!({"jsonrpc": "2.0", "id": 7, "method": "resources/read", "params": {
        "_meta": meta, "uri": "kage://events"}}),
    );
    let body: Value = serde_json::from_str(
        events["result"]["contents"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("JSON");
    assert!(body["events"].is_array() && body["next"].is_i64(), "{body}");
    drop(stdin);
    let _ = child.wait();
}

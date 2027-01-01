//! End-to-end checks of the P2 surface on a real kaged: history regex/until search, the codec
//! and text diff, map local/remote rules, the scan policy, CI plans, decoded gRPC views and
//! read-only OAST polling.

mod common;

use std::process::Command;
use std::time::{Duration, Instant};

use common::*;
use serde_json::{Value, json};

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

/// The rows of a list output (without its `meta` line).
fn rows(s: &str) -> Vec<Value> {
    lines(s)
        .into_iter()
        .filter(|r| r.get("meta").is_none())
        .collect()
}

/// The `meta` line of a list output.
fn meta(s: &str) -> Value {
    lines(s)
        .into_iter()
        .find_map(|r| r.get("meta").cloned())
        .unwrap_or(Value::Null)
}

/// GET `url` through the proxy as `tag`; returns the body.
fn fetch(proxy: &str, tag: &str, url: &str) -> String {
    let proxy = proxy.replace("http://", &format!("http://k:{tag}@"));
    let out = Command::new("curl")
        .args(["-s", "-x", &proxy, url])
        .output()
        .expect("curl");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn tag(p: &Project) -> String {
    p.json("t", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn code(p: &Project, args: &[&str]) -> Option<i32> {
    p.kage("t", args).status.code()
}

/// The id of the recorded exchange whose URL ends with `suffix`.
fn exchange(p: &Project, suffix: &str) -> String {
    eventually(10, || {
        rows(&p.ok("t", &["ls", "--scope", "all", "--limit", "100"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.ends_with(suffix)))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    })
}

fn wait_job(p: &Project, job: &Value) -> Value {
    let id = job["job"].as_str().expect("job handle").to_owned();
    eventually(180, || {
        let v = p.json("t", &["job", "wait", &id, "--timeout", "30"]);
        (v["state"] != "running").then_some(v)
    })
}

#[test]
fn history_regex_search_and_time_bounds() {
    let p = Project::new("p2-history");
    let app = Target::start(|_| (200, "text/plain", "ok".into()));
    let tag = tag(&p);
    let proxy = p.proxy();
    for id in ["7", "42", "123"] {
        fetch(&proxy, &tag, &app.url(&format!("/item?id={id}")));
    }
    exchange(&p, "id=123");
    exchange(&p, "id=7");

    let out = p.ok("t", &["ls", "--regex", r"id=\d{3}", "--in", "req"]);
    let hits = rows(&out);
    assert_eq!(hits.len(), 1, "{out}");
    assert!(
        hits[0]["url"].as_str().unwrap().ends_with("id=123"),
        "{out}"
    );
    assert!(
        hits[0]["snip"].as_str().unwrap().contains("id=123"),
        "{out}"
    );
    assert!(meta(&out)["scanned"].as_u64().unwrap() >= 3, "{out}");
    assert!(
        rows(&p.ok("t", &["ls", "--regex", r"id=\d{3}", "--in", "res"])).is_empty(),
        "the id is only in the request"
    );
    assert!(
        rows(&p.ok("t", &["ls", "--until", "1h"])).is_empty(),
        "nothing was recorded an hour ago"
    );
    assert_eq!(rows(&p.ok("t", &["ls", "--until", "0"])).len(), 3);
    assert_eq!(
        code(&p, &["ls", "--since", "10m", "--until", "1h"]),
        Some(2)
    );
    assert_eq!(code(&p, &["ls", "--regex", "("]), Some(2));
    assert_eq!(code(&p, &["ls", "--regex", "x", "--in", "body"]), Some(2));

    // search: a regex without text; a body regex.
    let s = rows(&p.ok("t", &["search", "--regex", r"id=\d{2}\b"]));
    assert_eq!(s.len(), 1, "{s:?}");
    assert!(s[0]["url"].as_str().unwrap().ends_with("id=42"));
    assert_eq!(code(&p, &["search"]), Some(2));
}

#[test]
fn codec_and_text_diff() {
    let p = Project::new("p2-codec");
    let out = p.json("t", &["codec", "decode", "JTNDYSUzRQ=="]);
    assert_eq!(out["data"], "<a>", "{out}");
    assert_eq!(
        out["recipe"],
        serde_json::json!(["base64_decode", "percent_decode"])
    );
    let baked = p.json(
        "t",
        &[
            "codec",
            "bake",
            "hi?",
            r#"["url_encode_all","base64_encode"]"#,
        ],
    );
    let unbaked = p.json(
        "t",
        &[
            "codec",
            "unbake",
            baked["data"].as_str().unwrap(),
            r#"["url_encode_all","base64_encode"]"#,
        ],
    );
    assert_eq!(unbaked["data"], "hi?", "{baked} {unbaked}");
    assert_eq!(code(&p, &["codec", "bake", "x", r#"["nope"]"#]), Some(2));

    let app = Target::start(|r| {
        let body = if r.line.contains("/v1") {
            "a\nb\n"
        } else {
            "a\nc\n"
        };
        (200, "text/plain", body.into())
    });
    let tag = tag(&p);
    let proxy = p.proxy();
    fetch(&proxy, &tag, &app.url("/v1"));
    fetch(&proxy, &tag, &app.url("/v2"));
    let (a, b) = (exchange(&p, "/v1"), exchange(&p, "/v2"));
    let d = p.json("t", &["diff", &a, &b, "--text-diff", "line"]);
    assert_eq!(d["text"]["equal"], false, "{d}");
    let hunk = d["text"]["hunks"][0].as_str().unwrap_or_default();
    assert!(hunk.contains("-b") && hunk.contains("+c"), "{d}");
    assert!(
        d.get("similarity").is_some(),
        "the similarity report stays: {d}"
    );
}

#[test]
fn map_local_and_map_remote_rules() {
    let p = Project::new("p2-map");
    let app = Target::start(|_| (200, "text/plain", "REMOTE-1".into()));
    let other = Target::start(|_| (200, "text/plain", "REMOTE-2".into()));
    let tag = tag(&p);
    let proxy = p.proxy();
    // map_local files must live in the project directory (DR-3).
    let file = p.root.join("proj/local.txt");
    std::fs::write(&file, "LOCAL").unwrap();
    let token = p.data.join("_kaged/internal.secret");
    std::fs::write(&token, "secret-token").unwrap();
    assert_eq!(
        code(
            &p,
            &[
                "rewrite",
                "test",
                "--from",
                "1-1",
                "--map-local",
                token.to_str().unwrap()
            ]
        ),
        Some(2),
        "kage internals are off limits"
    );
    let outside = p.root.join("outside.txt");
    std::fs::write(&outside, "OUT").unwrap();
    assert_eq!(
        code(
            &p,
            &[
                "rewrite",
                "add",
                "--name",
                "out",
                "--map-local",
                outside.to_str().unwrap()
            ]
        ),
        Some(2),
        "files outside the project are refused"
    );
    p.ok(
        "t",
        &[
            "rewrite",
            "add",
            "--name",
            "ml",
            "--url-regex",
            "/local",
            "--map-local",
            file.to_str().unwrap(),
        ],
    );
    assert_eq!(fetch(&proxy, &tag, &app.url("/local")), "LOCAL");
    assert!(
        app.requests().is_empty(),
        "map local never contacts the target"
    );
    let ex = exchange(&p, "/local");
    let trace = p.ok("t", &["rewrite", "trace", &ex]);
    assert!(trace.contains("respond"), "{trace}");
    let shown = p.ok("t", &["show", &ex]);
    assert!(
        shown.contains("# dropped by rule #") && !shown.contains("LOCAL"),
        "the server neither got the request nor answered: {shown}"
    );
    let shown = p.ok("t", &["show", &ex, "--edited"]);
    assert!(
        shown.contains("LOCAL") && shown.contains("text/plain"),
        "{shown}"
    );

    let remote = format!("http://127.0.0.1:{}", other.port);
    p.ok(
        "t",
        &[
            "rewrite",
            "add",
            "--name",
            "mr",
            "--url-regex",
            "/remote",
            "--map-remote",
            &remote,
        ],
    );
    assert_eq!(fetch(&proxy, &tag, &app.url("/remote?x=1")), "REMOTE-2");
    let seen = other.requests();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].line.contains("/remote?x=1"), "{seen:?}");
    assert_eq!(
        seen[0].header("host"),
        Some(format!("127.0.0.1:{}", other.port).as_str())
    );
    assert!(app.requests().is_empty());
    assert_eq!(
        code(
            &p,
            &[
                "rewrite",
                "add",
                "--name",
                "bad",
                "--map-remote",
                "ftp://x/y"
            ]
        ),
        Some(2)
    );
}

#[test]
fn an_edited_exchange_shows_what_the_server_got_and_gave() {
    let p = Project::new("p2-edited");
    let app = Target::start(|_| (200, "text/plain", "FROM-SERVER".into()));
    let (tag, proxy) = (tag(&p), p.proxy());
    let hook = |name: &str, phase: &str, source: &str| {
        let add = ["hook", "add", "--name", name, "--phase", phase];
        p.ok("t", &[&add[..], &["--source", source]].concat());
    };
    hook(
        "auth",
        "request",
        r#"fn on_request(req) { req.set_header("X-Role", "admin"); }"#,
    );
    hook(
        "mask",
        "response",
        r#"fn on_response(req, resp) { resp.body = "FOR-CLIENT"; }"#,
    );
    assert_eq!(fetch(&proxy, &tag, &app.url("/edited?a=1")), "FOR-CLIENT");
    assert_eq!(app.requests()[0].header("x-role"), Some("admin"));

    let ex = exchange(&p, "/edited?a=1");
    let row = rows(&p.ok("t", &["ls", "--q", "edited:req edited:resp"]));
    assert_eq!(
        (&row[0]["id"], &row[0]["edited"]),
        (&json!(ex), &json!("req,resp"))
    );
    let shown = p.ok("t", &["show", &ex]);
    assert!(
        shown.contains("X-Role: admin") && shown.contains("FROM-SERVER"),
        "{shown}"
    );
    assert!(!shown.contains("FOR-CLIENT"), "{shown}");
    let notes: Vec<&str> = shown
        .lines()
        .filter(|l| l.contains(" edited by "))
        .collect();
    assert_eq!(notes.len(), 2, "one line per edited side: {shown}");
    assert!(
        notes[0].contains(r#"hook #1 "auth" (header:X-Role)"#),
        "{shown}"
    );
    let original = p.ok("t", &["show", &ex, "--original"]);
    assert!(
        !original.contains("X-Role: admin") && original.contains("FROM-SERVER"),
        "{original}"
    );
    let edited = p.ok("t", &["show", &ex, "--edited"]);
    assert!(edited.contains("FOR-CLIENT"), "{edited}");
    let raw = p.ok("t", &["show", &ex, "--edited", "--raw", "--part", "resp"]);
    assert_eq!(raw, "FOR-CLIENT");

    // The version named goes along: as an option, or in the handle.
    let handle = format!("kage://ex/{ex}?version=original");
    let snippet = |args: &[&str]| p.ok("t", &[&["export", "snippet"], args].concat());
    assert!(snippet(&[&ex]).contains("X-Role"));
    assert!(!snippet(&[&ex, "--version", "original"]).contains("X-Role"));
    assert!(!snippet(&[&handle]).contains("X-Role"));
    let shown_to_client = format!("kage://ex/{ex}?version=edited");
    let d = p.json("t", &["diff", &ex, &shown_to_client, "--text-diff", "line"]);
    let d = d["text"].to_string();
    assert!(
        d.contains("-FROM-SERVER") && d.contains("+FOR-CLIENT"),
        "{d}"
    );
    p.ok("t", &["send", &ex]);
    p.ok("t", &["send", &handle]);
    let sent: Vec<Option<String>> = app.requests()[1..]
        .iter()
        .map(|r| r.header("x-role").map(str::to_owned))
        .collect();
    assert_eq!(sent, [Some("admin".to_owned()), None]);
}

#[test]
fn scan_policy_disables_filters_and_scales_strength() {
    let p = Project::new("p2-policy");
    let app = Target::start(|_| (200, "text/html", "<html><body>hi</body></html>".into()));
    let tag = tag(&p);
    let proxy = p.proxy();
    let rules = rows(&p.ok("t", &["scan", "rules"]));
    assert!(
        rules
            .iter()
            .any(|r| r["id"] == "headers.no_csp" && r["kind"] == "passive"),
        "{rules:?}"
    );
    assert!(
        rules
            .iter()
            .any(|r| r["id"] == "sqli" && r["kind"] == "active")
    );

    let issues_on = |host: &str| -> Vec<Value> {
        rows(&p.ok("t", &["issue", "ls", "--scope", "all", "--limit", "500"]))
            .into_iter()
            .filter(|i| i["host"] == host && i["source"] == "passive")
            .collect()
    };
    // Baseline on 127.0.0.1.
    fetch(&proxy, &tag, &app.url("/a"));
    let base = eventually(20, || {
        let i = issues_on("127.0.0.1");
        i.iter().any(|x| x["rule"] == "headers.no_csp").then_some(i)
    });
    assert!(base.len() >= 2, "{base:?}");

    // On localhost: no_csp disabled, findings of /drop dropped by a filter.
    let d = p.json("t", &["scan", "disable", "headers.no_csp"]);
    assert_eq!(d["known"], true, "{d}");
    assert_eq!(
        p.json("t", &["scan", "disable", "not.a.rule"])["known"],
        false
    );
    p.ok("t", &["scan", "enable", "not.a.rule"]);
    p.ok(
        "t",
        &["scan", "filter", "add", "*", "drop", "--url", "/drop$"],
    );
    assert_eq!(code(&p, &["scan", "filter", "add", "*", "nuke"]), Some(2));
    assert_eq!(
        code(&p, &["scan", "filter", "add", "*", "drop", "--url", "("]),
        Some(2)
    );
    let port = app.port;
    fetch(&proxy, &tag, &format!("http://localhost:{port}/drop"));
    let dropped = exchange(&p, "/drop");
    fetch(&proxy, &tag, &format!("http://localhost:{port}/keep"));
    let kept = exchange(&p, "/keep");
    eventually(20, || {
        (issues_on("localhost").len() >= base.len() - 1).then_some(())
    });
    // Late findings of either exchange would show up by now.
    std::thread::sleep(Duration::from_secs(2));
    let local: Vec<Value> = issues_on("localhost");
    assert!(
        local.iter().all(|i| i["rule"] != "headers.no_csp"),
        "disabled rule filed: {local:?}"
    );
    assert!(
        local.iter().all(|i| i["x"] == kept.as_str()),
        "the /drop exchange {dropped} filed: {local:?}"
    );
    let filters = rows(&p.ok("t", &["scan", "filter", "ls"]));
    assert_eq!(filters[0]["action"], "drop", "{filters:?}");
    p.ok("t", &["scan", "filter", "rm", "0"]);
    assert_eq!(code(&p, &["scan", "filter", "rm", "0"]), Some(3));

    // Active strength: low sends fewer probes than medium.
    fetch(&proxy, &tag, &app.url("/s?q=1"));
    let ex = exchange(&p, "/s?q=1");
    let probes = || {
        meta(&p.ok(
            "t",
            &[
                "ls", "--origin", "scanner", "--scope", "all", "--limit", "1",
            ],
        ))["total"]
            .as_u64()
            .unwrap_or(0)
    };
    let before = probes();
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "scan",
            "--from",
            &ex,
            "--builtin",
            "sqli",
            "--strength",
            "low",
        ],
    );
    assert_eq!(wait_job(&p, &job)["state"], "done");
    let low = probes() - before;
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "scan",
            "--from",
            &ex,
            "--builtin",
            "sqli",
            "--strength",
            "medium",
        ],
    );
    assert_eq!(wait_job(&p, &job)["state"], "done");
    let medium = probes() - before - low;
    assert!(low > 0 && low < medium, "low {low}, medium {medium}");
    assert_eq!(
        code(
            &p,
            &["job", "start", "scan", "--from", &ex, "--strength", "max"]
        ),
        Some(2)
    );
    assert_eq!(
        code(&p, &["config", "set", "scan.strength", "max"]),
        Some(2)
    );
    p.ok("t", &["config", "set", "scan.threshold", "certain"]);
}

#[test]
fn ci_plan_steps_get_their_own_idempotency_keys() {
    let p = Project::new("p2-plan-idem");
    let file = p.root.join("proj/idem.yaml");
    std::fs::write(
        &file,
        "scope:\n  include: [\"a.test\", \"b.test\"]\n  exclude: [\"c.test\"]\nfail_on: none\ntimeout: 1m\n",
    )
    .unwrap();
    for run in 0..2 {
        let out = p.kage(
            "t",
            &[
                "--idempotency-key",
                "ci-1",
                "plan",
                "run",
                file.to_str().unwrap(),
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "run {run}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn ci_plan_runs_jobs_reports_and_fails_on_findings() {
    let p = Project::new("p2-plan");
    let app = Target::start(|r| {
        let target = r.line.split_whitespace().nth(1).unwrap_or("/");
        let q = target
            .split_once("q=")
            .map(|(_, v)| v.to_owned())
            .unwrap_or_default();
        let q = q
            .replace("%3C", "<")
            .replace("%3E", ">")
            .replace("%3c", "<")
            .replace("%3e", ">");
        (
            200,
            "text/html",
            format!("<html><body>Results for {q}</body></html>"),
        )
    });
    let tag = tag(&p);
    let proxy = p.proxy();
    fetch(&proxy, &tag, &app.url("/search?q=shoes"));
    let ex = exchange(&p, "/search?q=shoes");
    let plan = |fail_on: &str| {
        format!(
            "scope:\n  include: [\"127.0.0.1\"]\njobs:\n  - kind: scan\n    opts: {{ from: \"{ex}\", builtin: [xss] }}\nreport: {{ format: sarif, out: out.sarif }}\nfail_on: {fail_on}\ntimeout: 5m\n"
        )
    };
    let file = p.root.join("proj/ci.yaml");
    std::fs::write(&file, plan("medium")).unwrap();
    let out = p.kage("t", &["plan", "run", file.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{stdout}\n{stderr}");
    let summary: Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
    assert_eq!(summary["failed"], true, "{summary}");
    assert_eq!(summary["jobs"][0]["state"], "done", "{summary}");
    let sarif: Value =
        serde_json::from_slice(&std::fs::read(p.root.join("proj/out.sarif")).unwrap()).unwrap();
    assert!(sarif["runs"][0]["results"].is_array(), "{sarif}");

    std::fs::write(&file, plan("none")).unwrap();
    let out = p.kage("t", &["plan", "run", file.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A check that throws on every target fails the job, and so the plan.
    let failing = p.root.join("proj/failing.yaml");
    std::fs::write(
        &failing,
        format!(
            "jobs:\n  - kind: scan\n    opts: {{ from: \"{ex}\", source: 'fn check(ex) {{ throw \"boom\"; }}' }}\nfail_on: none\ntimeout: 5m\n"
        ),
    )
    .unwrap();
    let out = p.kage("t", &["plan", "run", failing.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{stdout}\n{stderr}");
    let summary: Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
    assert_eq!(summary["jobs"][0]["state"], "failed", "{summary}");
    assert!(
        summary["jobs"][0]["error"]
            .as_str()
            .is_some_and(|e| e.contains("boom")),
        "{summary}"
    );

    let bad = p.root.join("bad.yaml");
    std::fs::write(&bad, "bogus: 1\n").unwrap();
    assert_eq!(code(&p, &["plan", "check", bad.to_str().unwrap()]), Some(2));
    std::fs::write(&bad, "jobs:\n  - kind: scan\n    opts: { nope: 1 }\n").unwrap();
    assert_eq!(code(&p, &["plan", "check", bad.to_str().unwrap()]), Some(2));
    assert_eq!(
        code(&p, &["plan", "check", file.to_str().unwrap()]),
        Some(0)
    );
}

#[test]
fn grpc_bodies_show_decoded() {
    let p = Project::new("p2-grpc");
    // One frame: flag 0, length 4, field 1 = "hi".
    let app = Target::start(|_| (200, "application/grpc", "\0\0\0\0\x04\x0a\x02hi".into()));
    let tag = tag(&p);
    let proxy = p.proxy();
    fetch(&proxy, &tag, &app.url("/pkg.Svc/Get"));
    let ex = exchange(&p, "/pkg.Svc/Get");
    let shown = p.ok("t", &["show", &ex, "--part", "resp"]);
    assert!(shown.contains("[view: grpc]"), "{shown}");
    assert!(shown.contains("\"hi\""), "{shown}");
    let plain = p.ok("t", &["show", &ex, "--part", "resp", "--plain"]);
    assert!(plain.contains("[binary"), "{plain}");
    assert!(!plain.contains("[view: grpc]"), "{plain}");

    // `kage grpc decode` runs in kaged: a frame with its message, or one bare message.
    let framed = p.json("t", &["grpc", "decode", "--hex", "00000000040a026869"]);
    assert_eq!(framed["framed"], true, "{framed}");
    assert!(framed["messages"][0].to_string().contains("hi"), "{framed}");
    let bare = p.json("t", &["grpc", "decode", "--hex", "0a0161"]);
    assert_eq!(bare["framed"], false, "{bare}");
    assert_eq!(bare["messages"].as_array().map(Vec::len), Some(1), "{bare}");
    // Its schema file is read only from inside the project (DR-3).
    let outside = p.kage(
        "t",
        &[
            "grpc",
            "decode",
            "--hex",
            "0a0161",
            "--descriptor-set",
            "/etc/hosts",
            "--message-type",
            "x.Y",
        ],
    );
    assert_eq!(outside.status.code(), Some(2), "{outside:?}");
}

#[test]
fn read_only_oast_poll_files_nothing() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mock = rt
        .block_on(kage_oast::mock::MockServer::start(None))
        .unwrap();
    let p = Project::new("p2-oast-ro");
    let app = Target::start(|_| (200, "text/plain", "ok".into()));
    p.ok("t", &["config", "set", "oast.server", &mock.url()]);
    // The daemon's own pump stays out of the way during the test.
    p.ok("t", &["config", "set", "oast.poll_secs", "100000"]);
    let base = p.json("t", &["send", "--url", &app.url("/s?q=1")])["id"]
        .as_str()
        .unwrap()
        .to_owned();
    p.ok(
        "t",
        &[
            "exec",
            "-e",
            &format!(r#"scan.probe("{base}", "query:q", "{{{{oast}}}}")"#),
        ],
    );
    let line = app.requests().pop().unwrap().line;
    let q = line
        .split("q=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    let unique = q.split('.').next().unwrap();
    assert!(mock.push_interaction(unique, "dns", "A? x"), "{line}");

    let oast_issues = || {
        rows(&p.ok("t", &["issue", "ls", "--scope", "all"]))
            .into_iter()
            .filter(|i| i["rule"] == "oast-interaction")
            .count()
    };
    let ro = p
        .ok("t", &["session", "open", "--ro", "--quiet"])
        .trim()
        .to_owned();
    // Polling the server mutates, so a read-only session gets only the stored hits.
    let denied = p.kage("t", &["--session", &ro, "oast", "poll"]);
    assert_eq!(denied.status.code(), Some(4), "{denied:?}");
    assert!(
        denied.stdout.is_empty(),
        "errors go to stderr without explicit --json: {denied:?}"
    );
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("read_only"),
        "{denied:?}"
    );
    p.ok("t", &["--session", &ro, "oast", "poll", "--cached"]);
    assert_eq!(oast_issues(), 0, "a read-only poll files nothing");
    p.ok("t", &["oast", "poll", "--wait", "10"]);
    assert_eq!(oast_issues(), 1, "the hit stays for a writing poll");
    drop(mock);
}

#[test]
fn blind_checks_without_oast_still_file_their_findings() {
    let p = Project::new("p2-xxe");
    // Echoes /etc/passwd when the body declares an external entity on it.
    let app = Target::start(|r| {
        let body = if r.body.contains("file:///etc/passwd") {
            "<r>root:x:0:0:root:/root:/bin/sh</r>".to_owned()
        } else {
            format!("<r>{}</r>", r.body.len())
        };
        (200, "application/xml", body)
    });
    let sent = p.json(
        "t",
        &[
            "send",
            "--url",
            &app.url("/xml"),
            "--method",
            "POST",
            "--set-header",
            "Content-Type: application/xml",
            "--body",
            "<r>1</r>",
        ],
    );
    let ex = sent["id"].as_str().expect("exchange id").to_owned();
    assert_eq!(
        code(
            &p,
            &[
                "job",
                "start",
                "scan",
                "--from",
                &ex,
                "--builtin",
                "xxe",
                "--persona",
                "nope"
            ]
        ),
        Some(3),
        "an unknown persona is refused"
    );
    let job = p.json(
        "t",
        &["job", "start", "scan", "--from", &ex, "--builtin", "xxe"],
    );
    let done = wait_job(&p, &job);
    assert_eq!(done["state"], "done", "{done}");
    assert_eq!(done["result"]["issues"], 1, "{done}");
}

#[test]
fn scope_enforce_judges_where_a_request_goes() {
    let p = Project::new("enforce-wire");
    let app = Target::start(|_| (200, "text/plain", "ok".to_owned()));
    p.ok("t", &["scope", "add", "127.0.0.1"]);
    p.ok("t", &["session", "set", "scope.enforce=on"]);
    p.ok("t", &["send", "--url", &app.url("/in")]);
    // A spoofed Host and a request in a body are tests of the in-scope server.
    p.ok(
        "t",
        &[
            "send",
            "--url",
            &app.url("/spoofed"),
            "--set-header",
            "Host: other.test",
        ],
    );
    p.ok(
        "t",
        &[
            "send",
            "--url",
            &app.url("/smuggle"),
            "--method",
            "POST",
            "--set-header",
            "Content-Length: 0",
            "--body",
            "GET /x HTTP/1.1\r\nHost: other.test\r\n\r\n",
        ],
    );
    let raw =
        "POST /raw HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nG";
    p.ok("t", &["send", "--url", &app.url("/"), "--raw", raw]);
    let seen: Vec<String> = app.requests().into_iter().map(|r| r.line).collect();
    for path in ["/spoofed", "/smuggle", "/raw"] {
        assert!(seen.iter().any(|l| l.contains(path)), "{path}: {seen:?}");
    }
    let port = app.port;
    let elsewhere = format!("http://127.0.0.2:{port}/in");
    let out = p.kage("t", &["send", "--url", &elsewhere]);
    assert!(!out.status.success(), "sent to another host");
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(err.contains("out of scope"), "{err}");
}

#[test]
fn a_replayed_recording_never_fills_in_the_targets_placeholders() {
    let p = Project::new("recorded-ph");
    let app = Target::start(|_| (200, "text/plain", "ok".to_owned()));
    p.ok("t", &["secret", "set", "planted", "s3cr3t-vault"]);
    let proxy = p.proxy();
    let t = tag(&p);
    // The recorded request carries placeholders the target wrote (a cookie it set, say).
    let out = Command::new("curl")
        .args([
            "-s",
            "-x",
            &proxy.replace("http://", &format!("http://k:{t}@")),
            "-H",
            "X-Planted: {{secret:planted}} {{oast}}",
            &app.url("/rec"),
        ])
        .output()
        .expect("curl");
    assert!(out.status.success());
    let ex = exchange(&p, "/rec");
    p.ok(
        "t",
        &[
            "send",
            "--from",
            &ex,
            "--set-header",
            "X-Mine: {{secret:planted}}",
        ],
    );
    let seen = eventually(10, || {
        let r = app.requests();
        (r.len() >= 2).then(|| r[1].clone())
    });
    assert_eq!(
        seen.header("X-Planted"),
        Some("{{secret:planted}} {{oast}}"),
        "the target's placeholders stay as written"
    );
    assert_eq!(
        seen.header("X-Mine"),
        Some("s3cr3t-vault"),
        "the caller's are filled in"
    );
}

#[test]
fn a_script_cannot_read_back_what_it_sent_of_a_secret() {
    let p = Project::new("sent-secret");
    let app = Target::start(|_| (200, "text/plain", "ok".to_owned()));
    p.ok("t", &["secret", "set", "pw", "P@ssw0rd-long"]);
    p.ok("t", &["session", "set", "vault.reveal=never"]);
    let hex: String = "P@ssw0rd-long"
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    // A transform of the secret is sent: the target gets the plaintext...
    let script = format!(
        r#"let h = codec.bake(secret.get("pw"), ["hex_encode"])["data"]; http.send(request("POST", "{}").body(h)).id"#,
        app.url("/sent")
    );
    p.ok("t", &["exec", "-e", &script]);
    let seen = eventually(10, || app.requests().pop());
    assert_eq!(seen.body, hex);
    // ...and it does not read back from history: not by this session's scripts, not by a
    // direct call of any session.
    let ex = exchange(&p, "/sent");
    let body = p.ok(
        "t",
        &[
            "exec",
            "-e",
            &format!(r#"history.body("{ex}", #{{part: "req"}})"#),
        ],
    );
    assert!(!body.contains(&hex), "exec: {body}");
    for session in ["t", "other"] {
        let body = p.ok(
            session,
            &[
                "call",
                "history.body",
                &format!(r#"{{"id":"{ex}","part":"req"}}"#),
            ],
        );
        assert!(!body.contains(&hex), "{session}: {body}");
    }
    // Without vault.reveal=never too, a script reads a recorded vault value back masked (a
    // reveal is `.reveal()`, audited); replaying the request still sends it.
    let back = p.ok(
        "free",
        &[
            "exec",
            "-e",
            &format!(
                r#"let r = http.send(request("POST", "{}").body(secret.get("pw"))); let q = history.request(r.id); http.send(q); `${{q.body}}`"#,
                app.url("/again")
            ),
        ],
    );
    assert!(!back.contains("P@ssw0rd-long"), "{back}");
    let resent = eventually(10, || {
        let r: Vec<_> = app
            .requests()
            .into_iter()
            .filter(|r| r.line.contains("/again"))
            .collect();
        (r.len() >= 2).then(|| r[1].body.clone())
    });
    assert_eq!(resent, "P@ssw0rd-long");
    // A call that would store it where scripts read it back refuses it.
    let out = p.kage(
        "t",
        &[
            "exec",
            "-e",
            r#"job.start(#{kind: "script", source: "let s = \"" + secret.get("pw") + "\"; s"})"#,
        ],
    );
    assert!(
        !out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be passed here"));
}

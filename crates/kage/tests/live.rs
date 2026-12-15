//! End-to-end checks of live traffic control on a real kaged: match/replace rules and Rhai
//! hooks applied to proxied traffic with their trace, Rhai intercept filters, live taps, the
//! sequencer, network settings and the WebSocket surface.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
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

/// GET `url` through the proxy as `tag`; returns the body.
fn fetch(proxy: &str, tag: &str, url: &str) -> String {
    let proxy = proxy.replace("http://", &format!("http://k:{tag}@"));
    let out = Command::new("curl")
        .args(["-s", "-x", &proxy, url])
        .output()
        .expect("curl");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn splitmix(s: &AtomicU64) -> u64 {
    let mut z = s
        .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
        .wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[test]
fn live_rules_hooks_filters_taps_and_sequencer() {
    let p = Project::new("live");
    let seed = AtomicU64::new(7);
    let app = Target::start(move |r| {
        if r.line.contains("/token") {
            return (
                200,
                "application/json",
                format!(
                    "{{\"token\":\"{:016x}{:016x}\"}}",
                    splitmix(&seed),
                    splitmix(&seed)
                ),
            );
        }
        let h = |n: &str| r.header(n).unwrap_or("-").to_owned();
        (
            200,
            "text/plain",
            format!("hello world added={} hook={}", h("x-added"), h("x-hook")),
        )
    });
    let tag = p.json("t", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    let proxy = p.proxy();

    // Match/replace rules and a Rhai hook rewrite live traffic.
    let r1 = p.json(
        "t",
        &[
            "rewrite",
            "add",
            "--name",
            "add-hdr",
            "--set-header",
            "X-Added: yes",
        ],
    );
    let rule_id = r1["id"].as_i64().expect("rule id");
    p.ok(
        "t",
        &[
            "rewrite",
            "add",
            "--name",
            "resp",
            "--phase",
            "response",
            "--replace",
            "world",
            "--with",
            "kage",
        ],
    );
    p.ok(
        "t",
        &[
            "hook",
            "add",
            "--name",
            "h",
            "--source",
            r#"fn on_request(req) { req.set_header("X-Hook", "1"); }"#,
        ],
    );
    let out = p.kage(
        "t",
        &["hook", "add", "--name", "bad", "--source", "fn nope() {}"],
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "a hook without its entry function is refused"
    );
    assert_eq!(
        fetch(&proxy, &tag, &app.url("/a")),
        "hello kage added=yes hook=1"
    );
    assert_eq!(rows(&p.ok("t", &["rewrite", "ls"])).len(), 2);

    // The trace and a dry run on the recorded exchange.
    let ex = eventually(10, || {
        lines(&p.ok("t", &["ls"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.ends_with("/a")))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    });
    let trace = lines(&p.ok("t", &["rewrite", "trace", &ex]));
    assert!(
        trace
            .iter()
            .any(|l| l["outcome"] == "applied" && l["rule_id"] == rule_id),
        "{trace:?}"
    );
    assert!(
        trace
            .iter()
            .any(|l| l["source_kind"] == "hook" && l["outcome"] == "applied"),
        "{trace:?}"
    );
    let dry = p.json(
        "t",
        &[
            "rewrite",
            "test",
            &ex,
            "--name",
            "x",
            "--set-header",
            "X-Dry: 1",
        ],
    );
    assert_eq!(dry["changed"], true, "{dry}");
    p.ok(
        "t",
        &["rewrite", "set", &rule_id.to_string(), "--enabled", "false"],
    );
    assert_eq!(
        fetch(&proxy, &tag, &app.url("/b")),
        "hello kage added=- hook=1"
    );

    // A live tap sees matching traffic only.
    let t = p.json(
        "t",
        &[
            "tap",
            "add",
            r#"f.path == "/tapme" && f.status == 200"#,
            "--name",
            "t1",
        ],
    );
    fetch(&proxy, &tag, &app.url("/other"));
    fetch(&proxy, &tag, &app.url("/tapme"));
    eventually(15, || {
        let rows = lines(&p.ok("t", &["tap", "ls"]));
        rows.iter()
            .find(|r| r["id"] == t["id"] && r["matched"] == 1)
            .cloned()
    });

    // history.match runs a Rhai filter over recorded exchanges.
    let id_of = |suffix: &str| {
        eventually(10, || {
            lines(&p.ok("t", &["ls"]))
                .into_iter()
                .find(|r| r["url"].as_str().is_some_and(|u| u.ends_with(suffix)))
                .and_then(|r| r["id"].as_str().map(str::to_owned))
        })
    };
    let (tapme, other) = (id_of("/tapme"), id_of("/other"));
    let matched = p.json(
        "t",
        &[
            "call",
            "history.match",
            &json!({"filter": r#"f.path == "/tapme""#, "ids": [tapme, other]}).to_string(),
        ],
    );
    assert_eq!(matched["items"], json!([tapme]), "{matched}");
    assert_eq!(matched["meta"]["checked"], 2, "{matched}");
    let out = p.kage(
        "t",
        &[
            "call",
            "history.match",
            r#"{"filter":"f.method ==","ids":[]}"#,
        ],
    );
    assert_eq!(out.status.code(), Some(2), "a bad filter is a usage error");

    // The intercept holds only what its Rhai filter selects.
    p.ok(
        "t",
        &[
            "icpt",
            "on",
            "--scope",
            "all",
            "--timeout",
            "60",
            "--filter",
            r#"f.path.starts_with("/hold")"#,
        ],
    );
    assert!(
        fetch(&proxy, &tag, &app.url("/free")).starts_with("hello"),
        "not held"
    );
    let held_proxy = proxy.clone();
    let held_tag = tag.clone();
    let held_url = app.url("/hold/1");
    let curl = std::thread::spawn(move || fetch(&held_proxy, &held_tag, &held_url));
    let item = eventually(15, || {
        lines(&p.ok("t", &["icpt", "ls"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.ends_with("/hold/1")))
    });
    p.ok("t", &["icpt", "fwd", item["h"].as_str().unwrap()]);
    assert!(curl.join().unwrap().starts_with("hello"));
    p.ok("t", &["icpt", "off"]);
    let out = p.kage("t", &["icpt", "on", "--filter", "f.method =="]);
    assert_eq!(out.status.code(), Some(2), "a bad filter is a usage error");

    // skip_host never holds that host.
    p.ok(
        "t",
        &[
            "call",
            "icpt.on",
            r#"{"scope":"all","timeout":60,"skip_host":["127.0.0.1"]}"#,
        ],
    );
    assert!(
        fetch(&proxy, &tag, &app.url("/hold/2")).starts_with("hello"),
        "a skipped host is not held"
    );
    p.ok("t", &["icpt", "off"]);

    // Forward a request and hold its response, though responses are not held.
    p.ok(
        "t",
        &[
            "icpt",
            "on",
            "--scope",
            "all",
            "--timeout",
            "60",
            "--filter",
            r#"f.path.starts_with("/hold")"#,
        ],
    );
    let held_proxy = proxy.clone();
    let held_tag = tag.clone();
    let held_url = app.url("/hold/3");
    let curl = std::thread::spawn(move || fetch(&held_proxy, &held_tag, &held_url));
    let held = |phase: &'static str| {
        eventually(15, || {
            lines(&p.ok("t", &["icpt", "ls"])).into_iter().find(|r| {
                r["phase"] == phase && r["url"].as_str().is_some_and(|u| u.ends_with("/hold/3"))
            })
        })
    };
    let request = held("request");
    p.ok(
        "t",
        &[
            "call",
            "icpt.fwd",
            &json!({"id": request["h"], "intercept_response": true}).to_string(),
        ],
    );
    let response = held("response");
    p.ok("t", &["icpt", "fwd", response["h"].as_str().unwrap()]);
    assert!(curl.join().unwrap().starts_with("hello"));
    let all = p.json("t", &["call", "icpt.fwd_all", "{}"]);
    assert_eq!(all["forwarded"], 0, "{all}");
    p.ok("t", &["icpt", "off"]);

    // Sequencer: replay /token and analyse the tokens.
    fetch(&proxy, &tag, &app.url("/token"));
    let tok_ex = eventually(10, || {
        lines(&p.ok("t", &["ls"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.ends_with("/token")))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    });
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "sequencer",
            "--from",
            &tok_ex,
            "--pointer",
            "token",
            "--count",
            "120",
            "--rps",
            "0",
        ],
    );
    let done: Value = eventually(60, || {
        let v = p.json(
            "t",
            &[
                "job",
                "wait",
                job["job"].as_str().unwrap(),
                "--timeout",
                "20",
            ],
        );
        (v["state"] == "done").then_some(v)
    });
    assert_eq!(done["result"]["tokens"], 120, "{done}");
    assert_eq!(done["result"]["report"]["encoding"], "hex");
    assert!(
        done["result"]["entropy_bits"].as_f64().unwrap() >= 100.0,
        "{done}"
    );
    let weak = p.json(
        "t",
        &[
            "seq",
            "analyze",
            "--tokens",
            "1001,1002,1003,1004,1005,1006",
        ],
    );
    assert_eq!(weak["rating"], "extremely poor", "{weak}");
    let from_history = p.json(
        "t",
        &[
            "seq",
            "analyze",
            "--host",
            "127.0.0.1",
            "--pointer",
            "/token",
            "--limit",
            "500",
        ],
    );
    assert!(
        from_history["samples"].as_u64().unwrap() >= 2,
        "{from_history}"
    );

    // Network settings persist in kage.toml and reject bad input.
    p.ok("t", &["net", "pass", "add", "*.pinned.test"]);
    p.ok(
        "t",
        &[
            "net",
            "route",
            "add",
            "*.corp.test",
            "socks5h://127.0.0.1:1",
        ],
    );
    let net = p.json("t", &["net", "show"]);
    assert_eq!(net["passthrough"][0], "*.pinned.test", "{net}");
    assert_eq!(net["routes"][0]["proxy"], "socks5h://127.0.0.1:1", "{net}");
    assert_eq!(
        p.kage("t", &["net", "route", "add", "*.x.test", "gopher://h"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        p.kage("t", &["net", "cert", "add", "api.test", "missing.pem"])
            .status
            .code(),
        Some(2)
    );
    let toml = std::fs::read_to_string(p.data.join("kage.toml")).unwrap_or_default();
    assert!(toml.contains("*.pinned.test"), "{toml}");
    assert!(
        fetch(&proxy, &tag, &app.url("/still")).starts_with("hello"),
        "proxying unaffected"
    );

    // No live WebSockets; injecting into one that is not live is not-found.
    assert!(rows(&p.ok("t", &["ws", "ls"])).is_empty());
    assert_eq!(
        p.kage("t", &["ws", "send", &ex, "hi"]).status.code(),
        Some(3)
    );
}

/// Percent-decodes a query value (`+` is a space).
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz");
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `X*Y` of the first `{{X*Y}}` in `q` (decimal digits only), as a template engine would.
fn template_product(q: &str) -> Option<u64> {
    let start = q.find("{{")? + 2;
    let end = start + q[start..].find("}}")?;
    let (x, y) = q[start..end].split_once('*')?;
    Some(x.parse::<u64>().ok()? * y.parse::<u64>().ok()?)
}

#[test]
fn builtin_active_checks_find_injections_with_cwe() {
    let p = Project::new("active");
    // A deliberately vulnerable app: `q` is reflected raw, breaks "SQL", is evaluated as a
    // template and used as a file name.
    let app = Target::start(|r| {
        let target = r.line.split_whitespace().nth(1).unwrap_or("/");
        let q = target
            .split_once("q=")
            .map(|(_, v)| unescape(v.split('&').next().unwrap_or("")))
            .unwrap_or_default();
        let mut body = format!("<html><body>Results for {q}</body></html>");
        if q.contains('\'') {
            body = "You have an error in your SQL syntax; check the manual".to_owned();
        }
        if let Some(n) = template_product(&q) {
            body = format!("<p>{n}</p>");
        }
        if q.contains("etc/passwd") {
            body = "root:x:0:0:root:/root:/bin/bash".to_owned();
        }
        (200, "text/html", body)
    });
    let tag = p.json("t", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    fetch(&p.proxy(), &tag, &app.url("/search?q=shoes"));
    let ex = eventually(10, || {
        lines(&p.ok("t", &["ls"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.contains("/search")))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    });
    let pts = rows(&p.ok("t", &["scan", "points", &ex]));
    assert!(pts.iter().any(|r| r["id"] == "query:q"), "{pts:?}");

    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "scan",
            "--from",
            &ex,
            "--builtin",
            "xss,sqli,ssti,traversal",
        ],
    );
    let done: Value = eventually(120, || {
        let v = p.json(
            "t",
            &[
                "job",
                "wait",
                job["job"].as_str().unwrap(),
                "--timeout",
                "30",
            ],
        );
        (v["state"] != "running").then_some(v)
    });
    assert_eq!(done["state"], "done", "{done}");
    let issues = rows(&p.ok("t", &["issue", "ls", "--limit", "50"]));
    for (rule, cwe) in [
        ("xss-reflected", "79"),
        ("sqli-error", "89"),
        ("ssti", "1336"),
        ("path-traversal", "22"),
    ] {
        let i = issues
            .iter()
            .find(|i| i["rule"] == rule)
            .unwrap_or_else(|| {
                panic!(
                    "{rule} not filed: {issues:?}\njob: {done}\nrows: {}",
                    p.ok("t", &["job", "rows", job["job"].as_str().unwrap()])
                )
            });
        let shown = p.json("t", &["issue", "show", &i["id"].to_string()]);
        assert_eq!(shown["cwe"], cwe, "{shown}");
        assert!(
            !shown["remediation"].as_str().unwrap_or_default().is_empty(),
            "{shown}"
        );
    }
    assert_eq!(
        p.kage(
            "t",
            &["job", "start", "scan", "--from", &ex, "--builtin", "nope"]
        )
        .status
        .code(),
        Some(2)
    );
    // Probes stay out of the site map's normal traffic.
    let probes = rows(&p.ok("t", &["ls", "--origin", "scanner", "--limit", "500"]));
    assert!(probes.len() > 5, "probes are recorded as origin scanner");

    // Each check row lists the requests it sent: recorded scanner exchanges.
    let jid = job["job"].as_str().unwrap();
    let all = p.json("t", &["call", "job.rows", &json!({"job": jid}).to_string()]);
    let sqli = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["words"].as_str().is_some_and(|w| w.starts_with("sqli ")))
        .unwrap_or_else(|| panic!("no sqli row: {all}"));
    let listed = p.json(
        "t",
        &[
            "call",
            "job.sent",
            &json!({"job": jid, "n": sqli["n"]}).to_string(),
        ],
    );
    let sent = listed["items"].as_array().expect("job.sent items");
    assert!(!sent.is_empty(), "{sqli}");
    // Raw probes show the URL of their request line, payload included.
    let base = app.url("/search?q=shoes");
    assert!(sent.iter().any(|s| s["url"] != base), "{sqli}");
    assert!(
        sqli["extra"]["sent_total"].as_u64().unwrap() >= sent.len() as u64,
        "{sqli}"
    );
    for s in sent {
        assert!(!s["m"].as_str().unwrap_or_default().is_empty(), "{s}");
        assert!(
            s["url"].as_str().is_some_and(|u| u.contains("/search")),
            "{s}"
        );
        let x = s["x"].as_str().unwrap();
        assert!(
            probes.iter().any(|r| r["id"] == x),
            "{x} is a scanner exchange"
        );
    }

    // Paging job rows by cursor visits every row once.
    let first = p.json(
        "t",
        &[
            "call",
            "job.rows",
            &format!(r#"{{"job":"{jid}","limit":3}}"#),
        ],
    );
    let next = first["meta"]["next"]
        .as_i64()
        .expect("more rows: meta.next");
    let rest = p.json(
        "t",
        &[
            "call",
            "job.rows",
            &format!(r#"{{"job":"{jid}","limit":3,"after":{next}}}"#),
        ],
    );
    let ns: Vec<i64> = first["items"]
        .as_array()
        .unwrap()
        .iter()
        .chain(rest["items"].as_array().unwrap())
        .map(|r| r["n"].as_i64().unwrap())
        .collect();
    assert_eq!(ns, vec![1, 2, 3, 4], "{first} {rest}");
    assert!(rest["meta"].get("next").is_none(), "{rest}");

    // Calls that send are audited, script calls included; reads are not.
    let audit = rows(&p.ok("t", &["audit", "ls", "--fn", "scan.", "--limit", "5"]));
    assert!(
        audit
            .iter()
            .all(|r| r["fn"] == "scan.probe" && r["exec"] == true && r["effect"] == "sends"),
        "{audit:?}"
    );
    assert_eq!(audit.len(), 5, "{audit:?}");
    assert!(rows(&p.ok("t", &["audit", "ls", "--fn", "issue.ls"])).is_empty());

    // The findings export as SARIF with CWE tags.
    let out = p.root.join("proj/findings.sarif");
    let rep = p.json(
        "t",
        &[
            "issue",
            "report",
            "--source",
            "active",
            "--format",
            "sarif",
            "--out",
            out.to_str().unwrap(),
        ],
    );
    assert_eq!(rep["issues"], 4, "{rep}");
    let sarif: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    let tags = sarif["runs"][0]["tool"]["driver"]["rules"].to_string();
    assert!(
        tags.contains("external/cwe/cwe-89") && tags.contains("external/cwe/cwe-79"),
        "{tags}"
    );
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 4);
}

#[test]
fn har_spec_and_snippets_through_the_registry() {
    let p = Project::new("porting");
    let app = Target::start(|_| (200, "application/json", r#"{"ok":true}"#.to_owned()));
    let tag = p.json("t", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    fetch(&p.proxy(), &tag, &app.url("/v1/items?id=7"));
    let ex = eventually(10, || {
        lines(&p.ok("t", &["ls"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.contains("/v1/items")))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    });
    let curl = p.json("t", &["export", "snippet", &ex, "--format", "curl"]);
    assert!(
        curl["text"].as_str().unwrap().starts_with("curl "),
        "{curl}"
    );
    assert!(
        curl["text"].as_str().unwrap().contains("/v1/items?id=7"),
        "{curl}"
    );
    assert_eq!(
        p.kage("t", &["export", "snippet", &ex, "--format", "ruby"])
            .status
            .code(),
        Some(2)
    );

    let har = p.root.join("proj/out.har");
    let e = p.json(
        "t",
        &[
            "export",
            "har",
            har.to_str().unwrap(),
            "--path",
            "/v1/items",
        ],
    );
    assert_eq!(e["exported"], 1, "{e}");
    let doc: Value = serde_json::from_slice(&std::fs::read(&har).unwrap()).unwrap();
    assert!(
        doc["log"]["entries"][0]["request"]["url"]
            .as_str()
            .unwrap()
            .contains("/v1/items")
    );
    assert!(doc["log"]["entries"][0]["time"].as_f64().unwrap() > 0.0);

    let spec = p.root.join("proj/api.json");
    std::fs::write(
        &spec,
        format!(
            r#"{{"openapi":"3.0.0","info":{{"title":"t","version":"1"}},"servers":[{{"url":"{}"}}],
               "paths":{{"/users/{{id}}":{{"get":{{"parameters":[{{"name":"id","in":"path","required":true,"schema":{{"type":"integer"}}}}]}}}},
                         "/users":{{"post":{{"requestBody":{{"content":{{"application/json":{{"schema":{{"type":"object","properties":{{"name":{{"type":"string"}}}}}}}}}}}}}}}}}}}}"#,
            app.url("")
        ),
    )
    .unwrap();
    let imp = p.json("t", &["import", "spec", spec.to_str().unwrap()]);
    assert_eq!(imp["format"], "openapi3", "{imp}");
    assert_eq!(imp["imported"], 2, "{imp}");
    let points = rows(&p.ok("t", &["scan", "points", imp["ids"][0].as_str().unwrap()]));
    assert!(
        !points.is_empty(),
        "imported operations have insertion points"
    );
}

#[test]
fn intruder_cluster_bomb_with_generators_and_extraction() {
    let p = Project::new("attack");
    let app = Target::start(|r| {
        let ok = r.line.contains("u=admin&p=0042");
        if ok {
            (200, "text/plain", "welcome admin".to_owned())
        } else {
            (401, "text/plain", "denied".to_owned())
        }
    });
    let tag = p.json("t", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    fetch(&p.proxy(), &tag, &app.url("/login?u=guest&p=nope"));
    let ex = eventually(10, || {
        lines(&p.ok("t", &["ls"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.contains("/login")))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    });
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "intruder",
            "--from",
            &ex,
            "--markers",
            r#"["nope","guest"]"#,
            "--attack",
            "cluster_bomb",
            "--sets",
            r#"["num:40..43:1:4",["guest","admin"]]"#,
            "--extract",
            r#"["welcome (\\w+)"]"#,
        ],
    );
    assert_eq!(job["planned"], 8, "{job}");
    let jid = job["job"].as_str().unwrap();
    let done: Value = eventually(60, || {
        let v = p.json("t", &["job", "wait", jid, "--timeout", "30"]);
        (v["state"] != "running").then_some(v)
    });
    assert_eq!(done["state"], "done", "{done}");
    let got = rows(&p.ok("t", &["job", "rows", jid, "--limit", "20"]));
    assert_eq!(got.len(), 8, "{got:?}");
    let hit: Vec<&Value> = got.iter().filter(|r| r["status"] == 200).collect();
    assert_eq!(hit.len(), 1, "{got:?}");
    assert_eq!(hit[0]["extra"]["extract"], json!(["admin"]), "{hit:?}");
    // The request order is u then p: words list the payloads in that order.
    assert_eq!(hit[0]["words"], "admin/0042", "{hit:?}");
    assert_eq!(
        p.kage(
            "t",
            &[
                "job",
                "start",
                "intruder",
                "--from",
                &ex,
                "--markers",
                r#"["nope","guest"]"#,
                "--attack",
                "pitchfork",
                "--sets",
                r#"["num:1..2"]"#
            ]
        )
        .status
        .code(),
        Some(2)
    );
}

#[test]
fn idempotent_calls_shared_durable_budgets_and_job_restart() {
    let p = Project::new("durable");
    // A retried mutating call with the same key acts once.
    let a = p.json("t", &["--idempotency-key", "k1", "issue", "add", "first"]);
    let b = p.json("t", &["--idempotency-key", "k1", "issue", "add", "first"]);
    assert_eq!(a, b, "the retry returns the first result");
    assert_eq!(
        rows(&p.ok("t", &["issue", "ls", "--scope", "all"])).len(),
        1
    );
    assert_eq!(
        p.kage("t", &["--idempotency-key", "k1", "issue", "add", "second"])
            .status
            .code(),
        Some(2)
    );

    let app = Target::start(|_| (200, "text/plain", "ok".to_owned()));
    let tag = p.json("t", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    fetch(&p.proxy(), &tag, &app.url("/b"));
    let ex = eventually(10, || {
        lines(&p.ok("t", &["ls"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.ends_with("/b")))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    });

    // A job restarts from its recorded arguments.
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "intruder",
            "--from",
            &ex,
            "--marker",
            "/b",
            "--payloads",
            r#"["/x","/y"]"#,
        ],
    );
    let jid = job["job"].as_str().unwrap().to_owned();
    let wait = |j: &str| -> Value {
        eventually(60, || {
            let v = p.json("t", &["job", "wait", j, "--timeout", "30"]);
            (v["state"] != "running").then_some(v)
        })
    };
    assert_eq!(wait(&jid)["state"], "done");
    let again = p.json("t", &["job", "restart", &jid]);
    assert_eq!(again["restarted"], jid.as_str(), "{again}");
    let j2 = again["job"].as_str().unwrap().to_owned();
    assert_ne!(j2, jid);
    let done = wait(&j2);
    assert_eq!(
        (done["state"].as_str(), done["done"].as_i64()),
        (Some("done"), Some(2)),
        "{done}"
    );

    // A child's requests count against its parent's cap, and the count survives a restart.
    p.ok("t", &["session", "set", "budget.requests=6"]);
    let child = p
        .ok(
            "t",
            &[
                "session",
                "open",
                "--parent",
                &tag.replace("agent-", ""),
                "-q",
            ],
        )
        .trim()
        .to_owned();
    let probe = format!(r#"{{"ex":"{ex}"}}"#);
    p.ok("t", &["--session", &child, "call", "scan.probe", &probe]);
    p.ok("t", &["--session", &child, "call", "scan.probe", &probe]);
    assert_eq!(
        p.kage("t", &["call", "scan.probe", &probe]).status.code(),
        Some(7),
        "parent cap 6 = 4 job + 2 child"
    );
    p.stop();
    assert_eq!(
        p.kage("t", &["call", "scan.probe", &probe]).status.code(),
        Some(7),
        "the count survives a daemon restart"
    );
}

#[test]
fn graphql_through_the_daemon_and_schema_imports() {
    let p = Project::new("gql");
    let app = Target::start(|r| {
        if r.body.contains("__schema") {
            let schema = r#"{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":null,"subscriptionType":null,"types":[
                {"kind":"OBJECT","name":"Query","fields":[{"name":"me","args":[],"type":{"kind":"OBJECT","name":"User"}}]},
                {"kind":"OBJECT","name":"User","fields":[{"name":"id","args":[],"type":{"kind":"SCALAR","name":"ID"}}]},
                {"kind":"SCALAR","name":"ID"}]}}}"#;
            (200, "application/json", schema.to_owned())
        } else {
            (
                200,
                "application/json",
                r#"{"data":{"me":{"id":"1"}}}"#.to_owned(),
            )
        }
    });
    let url = app.url("/graphql");
    let q = p.json(
        "t",
        &[
            "call",
            "graphql.query",
            &json!({"url": url, "query": "{ me { id } }"}).to_string(),
        ],
    );
    assert_eq!(q["data"]["me"]["id"], "1", "{q}");
    let i = p.json(
        "t",
        &[
            "call",
            "graphql.introspect",
            &json!({"url": url, "import": true}).to_string(),
        ],
    );
    assert!(i["sdl"].as_str().unwrap().contains("type User"), "{i}");
    assert_eq!(i["imported"]["imported"], 1, "{i}");
    // The queries were recorded as origin api, under this session's tag.
    let api = rows(&p.ok("t", &["ls", "--origin", "api", "--limit", "50"]));
    assert!(api.len() >= 2, "{api:?}");

    let sdl = p.root.join("proj/schema.graphql");
    std::fs::write(
        &sdl,
        "type Query { user(id: ID!): User }\ntype User { id: ID! name: String }\n",
    )
    .unwrap();
    let imp = p.json(
        "t",
        &["import", "spec", sdl.to_str().unwrap(), "--base-url", &url],
    );
    assert_eq!(
        (imp["format"].as_str(), imp["imported"].as_i64()),
        (Some("graphql"), Some(1)),
        "{imp}"
    );
    let wsdl = p.root.join("proj/svc.wsdl");
    std::fs::write(
        &wsdl,
        format!(
            r#"<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" targetNamespace="urn:t">
<message name="In"><part name="p" element="tns:Op"/></message>
<portType name="P"><operation name="Op"><input message="tns:In"/></operation></portType>
<binding name="B" type="tns:P"><soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/><operation name="Op"><soap:operation soapAction="urn:t/Op"/></operation></binding>
<service name="S"><port name="x" binding="tns:B"><soap:address location="{}"/></port></service></definitions>"#,
            app.url("/soap")
        ),
    )
    .unwrap();
    let imp = p.json("t", &["import", "spec", wsdl.to_str().unwrap()]);
    assert_eq!(
        (imp["format"].as_str(), imp["imported"].as_i64()),
        (Some("wsdl"), Some(1)),
        "{imp}"
    );
}

#[test]
fn multi_step_login_macro_refreshes_on_logged_out_indicator() {
    let p = Project::new("macro");
    // GET /login sets a pre-session cookie and a CSRF token; POST /login needs both and sets
    // the session; /account says "Please sign in" (status 200) without it.
    let app = Target::start(|r| {
        let cookie = r.header("cookie").unwrap_or_default().to_owned();
        if r.line.starts_with("GET /login") {
            return (
                200,
                "text/html",
                "<form><input name=\"csrf\" value=\"tok123\"></form>".to_owned(),
            );
        }
        if r.line.starts_with("POST /login") {
            return if r.body.contains("csrf=tok123") && cookie.contains("pre=abc") {
                (200, "text/plain", "ok".to_owned())
            } else {
                (403, "text/plain", "bad csrf".to_owned())
            };
        }
        if cookie.contains("sid=good") {
            (200, "text/html", "Welcome back".to_owned())
        } else {
            (200, "text/html", "Please sign in".to_owned())
        }
    });
    // Target cannot set headers, so the cookies come from extraction rules instead.
    let tag = p.json("t", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    fetch(&p.proxy(), &tag, &app.url("/login"));
    let get = eventually(10, || {
        lines(&p.ok("t", &["ls"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.ends_with("/login")))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    });
    let post = p.json(
        "t",
        &[
            "call",
            "http.send",
            &json!({"url": app.url("/login"), "method": "POST", "body": "csrf=stale"}).to_string(),
        ],
    );
    let post = post["id"].as_str().unwrap().to_owned();
    let steps = json!([
        {"from": get, "capture": [{"name": "csrf", "from": {"kind": "body_regex", "pattern": "name=\"csrf\" value=\"([^\"]+)\""}}],
         "extract": [{"from": {"kind": "body_regex", "pattern": "(abc|tok)"}, "to": {"kind": "header", "name": "Cookie", "template": "pre=abc"}}]},
        {"from": post, "body": "csrf={{var:csrf}}&u=alice",
         "extract": [{"from": {"kind": "body_regex", "pattern": "^(ok)$"}, "to": {"kind": "header", "name": "Cookie", "template": "pre=abc; sid=good"}}]},
    ]);
    let set = json!({"key": "alice", "steps": steps, "logged_out": {"body": "Please sign in"}});
    let shown = p.json("t", &["call", "persona.set", &set.to_string()]);
    assert_eq!(shown["refresh_steps"], 2, "{shown}");
    let r = p.json(
        "t",
        &[
            "call",
            "http.send",
            &json!({"url": app.url("/account"), "persona": "alice"}).to_string(),
        ],
    );
    let id = r["id"].as_str().unwrap();
    let body = p.ok("t", &["show", id]);
    assert!(
        body.contains("Welcome back"),
        "the logged-out page triggered the two-step login: {body}"
    );
    let p2 = p.json("t", &["call", "persona.show", r#"{"key":"alice"}"#]);
    assert_eq!(p2["generation"], 1, "{p2}");
    // The second step got the captured token.
    assert!(
        app.requests()
            .iter()
            .any(|s| s.line.starts_with("POST /login") && s.body == "csrf=tok123&u=alice")
    );
}

#[test]
fn crawl_job_spiders_links_forms_and_robots() {
    let p = Project::new("crawl");
    let app = Target::start(|r| {
        let path = r.line.split_whitespace().nth(1).unwrap_or("/").to_owned();
        let body = match path.split('?').next().unwrap_or("/") {
            "/" => {
                r#"<a href="/a">a</a> <a href="/b?id=1">b</a> <a href="http://other.invalid/x">ext</a> <script src="/app.js"></script>"#
            }
            "/a" => r#"<form action="/search"><input name="q" value="shoes"></form>"#,
            "/b" => r#"<a href="/b?id=2">same shape</a>"#,
            "/app.js" => r#"fetch("/api/items")"#,
            "/robots.txt" => "User-agent: *\nDisallow: /secret\n",
            _ => "leaf",
        };
        let ct = if path.ends_with(".js") {
            "application/javascript"
        } else if path.ends_with(".txt") {
            "text/plain"
        } else {
            "text/html"
        };
        (200, ct, body.to_owned())
    });
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "crawl",
            "--url",
            &app.url("/"),
            "--max-pages",
            "50",
        ],
    );
    let jid = job["job"].as_str().unwrap();
    let done: Value = eventually(60, || {
        let v = p.json("t", &["job", "wait", jid, "--timeout", "30"]);
        (v["state"] != "running").then_some(v)
    });
    assert_eq!(done["state"], "done", "{done}");
    let fetched: Vec<String> = app
        .requests()
        .iter()
        .map(|s| {
            s.line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned()
        })
        .collect();
    for want in [
        "/",
        "/a",
        "/b?id=1",
        "/app.js",
        "/api/items",
        "/robots.txt",
        "/secret",
        "/search?q=shoes",
    ] {
        assert!(
            fetched.iter().any(|f| f == want),
            "{want} not fetched: {fetched:?}"
        );
    }
    assert!(
        !fetched.iter().any(|f| f == "/b?id=2"),
        "same shape fetched twice: {fetched:?}"
    );
    // Spider pages are part of the site map's traffic.
    let spider = rows(&p.ok("t", &["ls", "--origin", "spider", "--limit", "100"]));
    assert!(spider.len() >= 8, "{spider:?}");
    let show = p.json("t", &["job", "show", jid]);
    assert!(
        show["result"]["out_of_scope_links"].as_i64().unwrap() >= 1,
        "{show}"
    );
}

#[test]
fn job_pause_resume_survives_a_daemon_restart() {
    let p = Project::new("pause");
    let app = Target::start(|_| {
        std::thread::sleep(Duration::from_millis(200));
        (200, "text/plain", "ok".to_owned())
    });
    let payloads: Vec<String> = (0..40).map(|i| format!("pay{i:02}")).collect();
    std::fs::write(p.root.join("proj/40.txt"), payloads.join("\n")).unwrap();
    let url = app.url("/x?p=AAA");
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "intruder",
            "--url",
            &url,
            "--marker",
            "AAA",
            "--payloads",
            "@40.txt",
            "--concurrency",
            "1",
        ],
    );
    let jid = job["job"].as_str().unwrap().to_owned();
    let count = || {
        p.json("t", &["job", "show", &jid])["done"]
            .as_i64()
            .unwrap()
    };
    eventually(30, || (count() >= 5).then_some(()));
    let paused = p.json("t", &["job", "pause", &jid]);
    assert_eq!(paused["state"], "paused", "{paused}");
    // The request in flight may still land; after that nothing moves.
    std::thread::sleep(Duration::from_millis(600));
    let held = count();
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(count(), held, "a paused job sends nothing");
    assert!(held < 40, "paused before the end: {held}");

    // A paused job does not hold a plain stop back, and stays paused across it.
    p.ok("t", &["daemon", "stop"]);
    let shown = p.json("t", &["job", "show", &jid]);
    assert_eq!(shown["state"], "paused", "{shown}");

    let resumed = p.json("t", &["job", "resume", &jid]);
    assert_eq!(resumed["state"], "running", "{resumed}");
    assert_eq!(resumed["resumed_from"], held, "{resumed}");
    let done: Value = eventually(120, || {
        let v = p.json("t", &["job", "wait", &jid, "--timeout", "55"]);
        v.get("pending").is_none().then_some(v)
    });
    assert_eq!(done["state"], "done", "{done}");

    let got = rows(&p.ok("t", &["job", "rows", &jid, "--limit", "100"]));
    assert_eq!(got.len(), 40, "{got:?}");
    let mut labels: Vec<i64> = got
        .iter()
        .map(|r| r["label"].as_str().unwrap().parse().unwrap())
        .collect();
    labels.sort_unstable();
    assert_eq!(labels, (0..40).collect::<Vec<i64>>());
    let mut sent: Vec<String> = app
        .requests()
        .iter()
        .filter_map(|r| {
            r.line
                .split_once("p=")
                .map(|(_, rest)| rest.split(' ').next().unwrap_or_default().to_owned())
        })
        .collect();
    sent.sort();
    assert_eq!(sent, payloads, "the target saw each payload once");
}

#[test]
fn pool_backs_off_on_429_and_jobs_share_it() {
    let p = Project::new("pool");
    let n = std::sync::Arc::new(AtomicU64::new(0));
    let n2 = std::sync::Arc::clone(&n);
    let app = Target::start_full(move |_| {
        // The first request seeds the history; the job's first two are throttled.
        let i = n2.fetch_add(1, Ordering::SeqCst);
        let tok = vec![("X-Token".to_owned(), format!("t{i:04}"))];
        if (1..=2).contains(&i) {
            let mut h = tok;
            h.push(("Retry-After".to_owned(), "1".to_owned()));
            (429, "text/plain", h, "slow down".to_owned())
        } else {
            (200, "text/plain", tok, "ok".to_owned())
        }
    });
    let tag = p.json("t", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    fetch(&p.proxy(), &tag, &app.url("/tok"));
    let ex = eventually(10, || {
        lines(&p.ok("t", &["ls"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.ends_with("/tok")))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    });
    let set = p.json(
        "t",
        &[
            "pool",
            "set",
            "slow",
            "--max-concurrent",
            "1",
            "--delay-ms",
            "100",
        ],
    );
    assert_eq!(set["max_concurrent"], 1, "{set}");
    // `watch --since N` replays the events after N.
    let mark = p.json(
        "t",
        &[
            "call",
            "session.emit",
            r#"{"kind":"note","text":"pool test"}"#,
        ],
    )["seq"]
        .as_i64()
        .unwrap();
    let started = Instant::now();
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "sequencer",
            "--from",
            &ex,
            "--count",
            "6",
            "--header",
            "X-Token",
            "--pool",
            "slow",
        ],
    );
    let jid = job["job"].as_str().unwrap().to_owned();
    let done: Value = eventually(60, || {
        let v = p.json("t", &["job", "wait", &jid, "--timeout", "30"]);
        v.get("pending").is_none().then_some(v)
    });
    assert_eq!(done["state"], "done", "{done}");
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "the 429s held the job back: {:?}",
        started.elapsed()
    );
    assert_eq!(n.load(Ordering::SeqCst), 7, "seed + 6 samples");

    let mut child = p
        .cmd("t", None)
        .args(["watch", "--lines", "--since", &mark.to_string()])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Read on a thread: `watch` streams forever, so a missing event must not block the test.
    let out = std::io::BufReader::new(child.stdout.take().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead as _;
        for line in out.lines().map_while(Result::ok) {
            if line.contains("pool-backoff") {
                let _ = tx.send(line);
                return;
            }
        }
    });
    let backoff = rx.recv_timeout(Duration::from_secs(20));
    let _ = child.kill();
    let _ = child.wait();
    let line = backoff.expect("a pool-backoff event");
    assert!(line.contains("pool slow") && line.contains("429"), "{line}");

    let pools = rows(&p.ok("t", &["pool", "ls"]));
    let names: Vec<&str> = pools.iter().filter_map(|p| p["name"].as_str()).collect();
    assert_eq!(names, ["default", "slow"], "{pools:?}");
    assert_eq!(
        p.kage("t", &["pool", "rm", "default"]).status.code(),
        Some(2)
    );
}

/// `kage run` (Linux, unprivileged user namespaces, curl): the command's plain HTTP to a LAN
/// address goes through kaged and is recorded under the session tag.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs Linux user + network namespaces, /dev/net/tun and curl"]
fn run_captures_a_process_in_its_own_netns() {
    use std::io::{BufRead as _, BufReader, Write as _};
    let p = Project::new("netns-run");
    let l = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut r = BufReader::new(s.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
            }
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nnetns-ok",
            );
        }
    });
    // A routable address of this host (connecting a UDP socket sends nothing).
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect("192.0.2.1:9").unwrap();
    let ip = probe.local_addr().unwrap().ip();
    let url = format!("http://{ip}:{port}/from-netns");

    let out = p.ok("t", &["run", "--", "curl", "-sS", "--max-time", "10", &url]);
    assert_eq!(out, "netns-ok");
    let tag = p.json("t", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    let rows = eventually(10, || {
        let rows = lines(&p.ok("t", &["ls", "--scope", "all"]));
        rows.iter()
            .any(|r| r.to_string().contains("/from-netns"))
            .then_some(rows)
    });
    let row = rows
        .iter()
        .find(|r| r.to_string().contains("/from-netns"))
        .unwrap();
    assert!(row.to_string().contains(&tag), "{row}");
}

/// A login app: `/login` form, `POST /login` sets `sid` for alice and redirects to `/home`,
/// `/private` answers 401 without the session.
fn login_app() -> Target {
    Target::start_full(|r| {
        let cookie = r.header("cookie").unwrap_or_default().to_owned();
        let path = r.line.split_whitespace().nth(1).unwrap_or("/").to_owned();
        if r.line.starts_with("POST /login") {
            return if r.body == "u=alice&p=pw-alice-1" {
                (
                    303,
                    "text/plain",
                    vec![
                        ("Set-Cookie".to_owned(), "sid=good; Path=/".to_owned()),
                        ("Location".to_owned(), "/home".to_owned()),
                    ],
                    String::new(),
                )
            } else {
                (403, "text/plain", Vec::new(), "bad login".to_owned())
            };
        }
        match path.as_str() {
            "/login" => (
                200,
                "text/html",
                Vec::new(),
                r#"<form method="post" action="/login"><input id="u" name="u"><input id="p" name="p" type="password"><button id="go">Go</button></form>"#.to_owned(),
            ),
            "/home" => (200, "text/html", Vec::new(), "<h1 id=\"hi\">home</h1>".to_owned()),
            _ if cookie.contains("sid=good") => (200, "text/plain", Vec::new(), "secret".to_owned()),
            _ => (401, "text/plain", Vec::new(), "login first".to_owned()),
        }
    })
}

#[test]
#[ignore = "needs the browser engine (kage browser engine check)"]
fn dom_xss_check_traces_in_the_scan_browser() {
    let p = Project::new("dom-xss");
    let app = Target::start(|_| {
        (
            200,
            "text/html",
            "<html><body><div id=o></div><script>document.getElementById('o').innerHTML = new URLSearchParams(location.search).get('q');</script></body></html>".to_owned(),
        )
    });
    let tag = p.json("t", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    fetch(&p.proxy(), &tag, &app.url("/p?q=1"));
    let ex = eventually(10, || {
        lines(&p.ok("t", &["ls"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.contains("/p?q=1")))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    });
    p.ok("t", &["browser", "new", "t"]);
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "scan",
            "--from",
            &ex,
            "--builtin",
            "dom-xss",
            "--browser",
            "t",
        ],
    );
    let done: Value = eventually(180, || {
        let v = p.json(
            "t",
            &[
                "job",
                "wait",
                job["job"].as_str().unwrap(),
                "--timeout",
                "30",
            ],
        );
        (v["state"] != "running").then_some(v)
    });
    assert_eq!(done["state"], "done", "{done}");
    let issues = rows(&p.ok("t", &["issue", "ls", "--limit", "50"]));
    let dom: Vec<&Value> = issues.iter().filter(|i| i["rule"] == "dom-xss").collect();
    assert_eq!(dom.len(), 1, "{issues:?}");
    let shown = p.json("t", &["issue", "show", &dom[0]["id"].to_string()]);
    assert_eq!(shown["cwe"], "79", "{shown}");
}

#[test]
#[ignore = "needs the browser engine (kage browser engine check)"]
fn browser_login_refreshes_persona() {
    let p = Project::new("browser-login");
    let app = login_app();
    p.ok(
        "t",
        &[
            "account",
            "new",
            "alice",
            "--user",
            "alice",
            "--password",
            "pw-alice-1",
        ],
    );
    p.ok("t", &["browser", "new", "p1"]);
    let login = json!({
        "profile": "p1",
        "steps": [
            {"action": "goto", "url": app.url("/login")},
            {"action": "fill", "selector": "#u", "value": "{{acct:alice.username}}"},
            {"action": "fill", "selector": "#p", "value": "{{acct:alice.password}}"},
            {"action": "click", "selector": "#go"}
        ],
        "success_url": "/home"
    });
    let set = json!({"key": "alice", "browser_login": login, "refresh_on": [401]});
    let shown = p.json("t", &["call", "persona.set", &set.to_string()]);
    assert_eq!(shown["browser_login"]["steps"], 4, "{shown}");
    let r = p.json(
        "t",
        &[
            "call",
            "http.send",
            &json!({"url": app.url("/private"), "persona": "alice"}).to_string(),
        ],
    );
    assert_eq!(
        r["s"], 200,
        "the 401 refreshed the persona in the browser: {r}"
    );
    let persona = p.json(
        "t",
        &["call", "persona.show", r#"{"key":"alice","reveal":true}"#],
    );
    assert!(persona.to_string().contains("good"), "{persona}");
    assert!(
        app.requests()
            .iter()
            .any(|s| s.line.starts_with("POST /login") && s.body == "u=alice&p=pw-alice-1")
    );
}

#[test]
#[ignore = "needs the browser engine (kage browser engine check)"]
fn browser_record_captures_cdp_driven_login() {
    let p = Project::new("browser-record");
    let app = login_app();
    p.ok(
        "t",
        &[
            "account",
            "new",
            "alice",
            "--user",
            "alice",
            "--password",
            "pw-alice-1",
        ],
    );
    p.ok("t", &["browser", "new", "p1"]);
    let start =
        json!({"name": "p1", "url": app.url("/login"), "account": "alice", "headed": false});
    p.json("t", &["call", "browser.record_start", &start.to_string()]);
    let cdp = |method: &str, params: Value| {
        let args = json!({"name": "p1", "method": method, "params": params, "recording": true});
        p.json("t", &["call", "browser.cdp", &args.to_string()])
    };
    let eval = |js: &str| {
        cdp(
            "Runtime.evaluate",
            json!({"expression": js, "returnByValue": true}),
        )["result"]["value"]
            .clone()
    };
    eventually(15, || {
        (eval("!!document.querySelector('#go')") == json!(true)).then_some(())
    });
    eval("document.querySelector('#u').focus()");
    cdp("Input.insertText", json!({"text": "alice"}));
    eval("document.querySelector('#p').focus()");
    cdp("Input.insertText", json!({"text": "pw-alice-1"}));
    let at = eval(
        "(() => { const r = document.querySelector('#go').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()",
    );
    for kind in ["mousePressed", "mouseReleased"] {
        cdp(
            "Input.dispatchMouseEvent",
            json!({"type": kind, "x": at[0], "y": at[1], "button": "left", "clickCount": 1}),
        );
    }
    eventually(15, || {
        let shown = p.json("t", &["call", "browser.record_show", r#"{"name":"p1"}"#]);
        shown["url"]
            .as_str()
            .is_some_and(|u| u.ends_with("/home"))
            .then_some(())
    });
    let stop = p.json(
        "t",
        &[
            "call",
            "browser.record_stop",
            r#"{"name":"p1","persona":"alice"}"#,
        ],
    );
    let text = stop.to_string();
    assert!(text.contains("{{acct:alice.password}}"), "{text}");
    assert!(text.contains("{{acct:alice.username}}"), "{text}");
    assert!(!text.contains("pw-alice-1"), "{text}");
    assert_eq!(stop["login"]["success_url"], "/home", "{text}");
    let steps = stop["login"]["steps"].as_array().unwrap();
    assert_eq!(steps[0]["action"], "goto", "{text}");
    assert!(
        steps
            .iter()
            .any(|s| s["action"] == "click" && s["selector"] == "#go"),
        "{text}"
    );
    let persona = p.json("t", &["call", "persona.show", r#"{"key":"alice"}"#]);
    assert_eq!(persona["browser_login"]["profile"], "p1", "{persona}");
}

#[test]
#[ignore = "needs the browser engine (kage browser engine check)"]
fn spa_crawl_clicks_into_client_routes() {
    const SPA: &str = r#"<div id="app"></div><script>
function render() {
  const app = document.getElementById('app');
  if (location.pathname === '/items') {
    app.innerHTML = '<button id="details">Details</button> <button id="del">Delete</button>';
    document.getElementById('details').onclick = () => fetch('/api/items/1').then((r) => r.text()).then((t) => { app.insertAdjacentHTML('beforeend', '<p class="item">' + t + '</p>'); });
    document.getElementById('del').onclick = () => fetch('/api/delete');
  } else {
    app.innerHTML = '<button id="load">Load items</button>';
    document.getElementById('load').onclick = () => fetch('/api/items').then((r) => r.json()).then(() => { history.pushState({}, '', '/items'); render(); });
  }
}
render();
</script>"#;
    let p = Project::new("spa-crawl");
    let app = Target::start(|r| {
        let path = r.line.split_whitespace().nth(1).unwrap_or("/").to_owned();
        match path.as_str() {
            "/" | "/items" => (200, "text/html", SPA.to_owned()),
            "/api/items" => (200, "application/json", "[1]".to_owned()),
            "/api/items/1" => (200, "application/json", r#"{"id":1}"#.to_owned()),
            "/api/delete" => (200, "application/json", "{}".to_owned()),
            _ => (404, "text/plain", "nope".to_owned()),
        }
    });
    p.ok("t", &["browser", "new", "p1"]);
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "crawl",
            "--url",
            &app.url("/"),
            "--browser",
            "p1",
            "--spa",
            "--max-pages",
            "20",
        ],
    );
    let jid = job["job"].as_str().unwrap();
    let done: Value = eventually(170, || {
        let v = p.json("t", &["job", "wait", jid, "--timeout", "30"]);
        (v["state"] != "running").then_some(v)
    });
    assert_eq!(done["state"], "done", "{done}");
    let rows = lines(&p.ok("t", &["job", "rows", jid, "--limit", "100"]));
    let endpoints: Vec<String> = rows
        .iter()
        .filter_map(|r| {
            let extra: Value = match &r["extra"] {
                Value::String(s) => serde_json::from_str(s).ok()?,
                v => v.clone(),
            };
            (extra["via"] == "spa").then_some(extra["endpoints"].clone())
        })
        .flat_map(|e| e.as_array().cloned().unwrap_or_default())
        .filter_map(|e| e.as_str().map(str::to_owned))
        .collect();
    for want in [
        format!("GET {}", app.url("/api/items")),
        format!("GET {}", app.url("/api/items/1")),
    ] {
        assert!(
            endpoints.contains(&want),
            "{want} in {endpoints:?}\n{rows:?}"
        );
    }
    assert!(
        !app.requests()
            .iter()
            .any(|s| s.line.contains("/api/delete")),
        "the Delete button is avoided"
    );
}

#[test]
fn hook_rpc_bridges_live_hooks_to_a_helper() {
    static HELPER_CALLS: AtomicU64 = AtomicU64::new(0);
    let p = Project::new("hookrpc");
    let sock = p.root.join("rpc.sock");
    let helper = UnixListener::bind(&sock).expect("bind the helper socket");
    std::thread::spawn(move || {
        for conn in helper.incoming() {
            let Ok(mut conn) = conn else { continue };
            HELPER_CALLS.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut line = String::new();
                if BufReader::new(&conn).read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let req: Value = serde_json::from_str(&line).expect("a JSON-RPC request line");
                // Longer than the default 25 ms hook budget: only the --hook-rpc budget fits it.
                std::thread::sleep(Duration::from_millis(200));
                let result = format!(
                    "{}:{}",
                    req["method"].as_str().unwrap_or_default(),
                    req["params"]["path"].as_str().unwrap_or_default()
                );
                let reply = json!({"jsonrpc": "2.0", "id": req["id"], "result": result});
                let _ = writeln!(conn, "{reply}");
            });
        }
    });
    let mut child = Command::new(kaged())
        .arg("--data")
        .arg(&p.data)
        .arg("--hook-rpc")
        .arg(format!("unix://{}", sock.display()))
        .env("XDG_RUNTIME_DIR", p.root.join("run"))
        .env("XDG_STATE_HOME", p.root.join("state"))
        .env("KAGE_CONFIG_DIR", p.root.join("config"))
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kaged");
    let mut err = BufReader::new(child.stderr.take().expect("piped stderr"));
    let mut line = String::new();
    let mut announced = false;
    while !line.starts_with("KAGED-READY") {
        announced |= line.starts_with("KAGED-HOOK-RPC socket=");
        line.clear();
        assert!(
            err.read_line(&mut line).expect("kaged stderr") > 0,
            "kaged exited"
        );
    }
    assert!(announced, "kaged announces the bridge before it is ready");

    let app = Target::start(|r| {
        (
            200,
            "text/plain",
            format!("sig={}", r.header("x-sig").unwrap_or("-")),
        )
    });
    let tag = p.json("t", &["session", "info"])["tag"]
        .as_str()
        .expect("session tag")
        .to_owned();
    let hook = p.json(
        "t",
        &[
            "hook",
            "add",
            "--name",
            "rpc",
            "--source",
            r#"fn on_request(req) { req.set_header("X-Sig", local_rpc("sign", #{ path: req.path })); }"#,
        ],
    );
    assert_eq!(fetch(&p.proxy(), &tag, &app.url("/pay")), "sig=sign:/pay");
    assert_eq!(HELPER_CALLS.load(Ordering::SeqCst), 1);

    // A dry run (a read-only function) never reaches the helper.
    let ex = eventually(10, || {
        lines(&p.ok("t", &["ls"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.ends_with("/pay")))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    });
    let id = hook["id"].as_i64().expect("hook id").to_string();
    let dry = p.json("t", &["hook", "test", &ex, "--id", &id]);
    assert_eq!(dry["changed"], false, "{dry}");
    assert_eq!(HELPER_CALLS.load(Ordering::SeqCst), 1);
    p.stop();
    let _ = child.wait();
}

#[test]
fn capture_pause_skips_proxied_traffic_only() {
    let p = Project::new("capture");
    let port = http_server(b"ok".to_vec());
    let url = |path: &str| format!("http://127.0.0.1:{port}{path}");
    let urls = || -> Vec<String> {
        rows(&p.ok("cap", &["ls", "--json", "--scope", "all", "--limit", "50"]))
            .iter()
            .filter_map(|r| r["url"].as_str().map(str::to_owned))
            .collect()
    };
    p.ok("cap", &["config", "set", "proxy.capture", "false"]);
    let proxy = p.proxy();
    curl(&proxy, "cap", &url("/paused"));
    let req = json!({"method": "GET", "url": url("/tool")}).to_string();
    p.ok(
        "cap",
        &[
            "call",
            "http.send",
            &json!({"req": serde_json::from_str::<Value>(&req).unwrap()}).to_string(),
        ],
    );
    p.ok("cap", &["config", "set", "proxy.capture", "true"]);
    curl(&proxy, "cap", &url("/resumed"));
    let seen = eventually(10, || {
        let u = urls();
        u.iter().any(|x| x.ends_with("/resumed")).then_some(u)
    });
    assert!(seen.iter().any(|x| x.ends_with("/tool")), "{seen:?}");
    assert!(!seen.iter().any(|x| x.ends_with("/paused")), "{seen:?}");
    let shown = p.json("cap", &["config", "show"]);
    assert_eq!(shown["effective"]["proxy"]["capture"], true);
    assert_eq!(shown["effective"]["scan"]["passive"], true);
    assert_eq!(shown["effective"]["scan"]["passive_scope"], "all");
    let bad = p.kage("cap", &["config", "set", "scan.passive_scope", "nope"]);
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn environments_fill_sends_and_hosted_files_feed_intruder() {
    let p = Project::new("envfiles");
    let app = Target::start(|_| (200, "text/plain", "ok".to_owned()));
    let tag = p.json("e", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    fetch(&p.proxy(), &tag, &app.url("/login?u=guest"));
    let ex = eventually(10, || {
        lines(&p.ok("e", &["ls"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.contains("/login")))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    });
    // No active environment: a usage error, nothing sent.
    let sent_before = app.requests().len();
    let out = p.kage("e", &["send", &ex, "--set-header", "X-T: {{env:token}}"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no active environment"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(app.requests().len(), sent_before, "refused before sending");
    p.ok("e", &["environment", "set", "dev", "token", "abc"]);
    p.ok("e", &["environment", "use", "dev"]);
    p.ok("e", &["send", &ex, "--set-header", "X-T: {{env:token}}"]);
    let last = app.requests().pop().expect("the send reached the target");
    assert_eq!(last.header("X-T"), Some("abc"), "{last:?}");
    let envs = lines(&p.ok("e", &["environment", "ls"]));
    let meta = envs.last().expect("meta line");
    assert_eq!(meta["meta"]["active"], "dev", "{envs:?}");

    let local = p.root.join("users.txt");
    std::fs::write(&local, "admin\nroot\nguest\n").unwrap();
    let put = p.json(
        "e",
        &["file", "put", "users.txt", &format!("@{}", local.display())],
    );
    let path = put["path"].as_str().expect("absolute path").to_owned();
    let listed = rows(&p.ok("e", &["file", "ls"]));
    assert_eq!(listed[0]["lines"], 3, "{listed:?}");
    let job = p.json(
        "e",
        &[
            "job",
            "start",
            "intruder",
            "--from",
            &ex,
            "--markers",
            r#"["guest"]"#,
            "--sets",
            &json!([format!("file:{path}")]).to_string(),
        ],
    );
    assert_eq!(job["planned"], 3, "{job}");
    let bad = p.kage("e", &["file", "put", "../x", "y"]);
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn intruder_set_processing_and_redirects() {
    let p = Project::new("intruder-opts");
    let app = Target::start_full(|r| {
        if r.line.starts_with("GET /d/") {
            (200, "text/plain", Vec::new(), "landed\nhere".to_owned())
        } else if r.line.starts_with("GET /d") {
            let to = vec![("Location".to_owned(), "/d/".to_owned())];
            (301, "text/plain", to, String::new())
        } else {
            (200, "text/plain", Vec::new(), r.line.clone())
        }
    });
    let tag = p.json("i", &["session", "info"])["tag"]
        .as_str()
        .unwrap()
        .to_owned();
    let proxy = p.proxy();
    fetch(&proxy, &tag, &app.url("/q?a=AAA&b=BBB"));
    fetch(&proxy, &tag, &app.url("/d?x=111"));
    let id_of = |needle: &str| {
        eventually(10, || {
            lines(&p.ok("i", &["ls"]))
                .into_iter()
                .find(|r| r["url"].as_str().is_some_and(|u| u.contains(needle)))
                .and_then(|r| r["id"].as_str().map(str::to_owned))
        })
    };
    let (q, d) = (id_of("/q?"), id_of("/d?"));
    let wait = |job: &Value| -> Vec<Value> {
        let jid = job["job"].as_str().unwrap().to_owned();
        let done: Value = eventually(60, || {
            let v = p.json("i", &["job", "wait", &jid, "--timeout", "30"]);
            (v["state"] != "running").then_some(v)
        });
        assert_eq!(done["state"], "done", "{done}");
        rows(&p.ok("i", &["job", "rows", &jid, "--limit", "20"]))
    };
    let start = |extra: &[&str]| {
        let mut args = vec![
            "job",
            "start",
            "intruder",
            "--from",
            &q,
            "--markers",
            r#"["AAA","BBB"]"#,
            "--attack",
            "pitchfork",
            "--sets",
            r#"["list:a1,b1",["c","d"]]"#,
        ];
        args.extend_from_slice(extra);
        p.kage("i", &args)
    };
    let out = start(&[
        "--process",
        "skip:^a",
        "--set-process",
        r#"[["upper"],["prefix:x"]]"#,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let job: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        job["planned"], 1,
        "a1 skipped: one pitchfork pair left: {job}"
    );
    let got = wait(&job);
    assert_eq!(got[0]["words"], "B1/xc", "{got:?}");
    assert!(
        got[0]["lc"].as_i64().is_some_and(|n| n > 0),
        "rows carry lc: {got:?}"
    );
    let bad = start(&["--set-process", r#"[["upper"],["lower"],["reverse"]]"#]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("set_process has 3 lists for 2 sets"));

    let follow = |mode: &str| {
        let job = p.json(
            "i",
            &[
                "job",
                "start",
                "intruder",
                "--from",
                &d,
                "--markers",
                r#"["111"]"#,
                "--sets",
                r#"[["222"]]"#,
                "--follow-redirects",
                mode,
            ],
        );
        wait(&job)
    };
    let got = follow("on_site");
    assert_eq!(got[0]["status"], 200, "{got:?}");
    assert_eq!(got[0]["extra"]["redirects"], 1, "{got:?}");
    let got = follow("never");
    assert_eq!(got[0]["status"], 301, "{got:?}");
}

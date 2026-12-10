//! End-to-end checks of live traffic control on a real kaged: match/replace rules and Rhai
//! hooks applied to proxied traffic with their trace, Rhai intercept filters, live taps, the
//! sequencer, network settings and the WebSocket surface.

mod common;

use std::process::Command;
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
        if q.contains("{{7*191}}") {
            body = "<p>1337</p>".to_owned();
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

    // Paging job rows by cursor visits every row once.
    let jid = job["job"].as_str().unwrap();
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

    let har = p.root.join("out.har");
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

    let spec = p.root.join("api.json");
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

    let sdl = p.root.join("schema.graphql");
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
    let wsdl = p.root.join("svc.wsdl");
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

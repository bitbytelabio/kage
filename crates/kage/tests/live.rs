//! End-to-end checks of live traffic control on a real kaged: match/replace rules and Rhai
//! hooks applied to proxied traffic with their trace, Rhai intercept filters, live taps, the
//! sequencer, network settings and the WebSocket surface.

mod common;

use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::*;
use serde_json::Value;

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

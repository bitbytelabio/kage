//! `local_rpc` against a real helper on a Unix socket. Its own test binary: enabling the
//! bridge is process-wide.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Barrier, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use kage_hook::{
    Filter, FilterInput, LocalRpc, MAX_IN_FLIGHT, Program, Request, RunError, codec_api,
};
use serde_json::{Value, json};

/// The helper's socket; first use starts the helper and enables the bridge with a 500 ms
/// timeout. The socket file stays in the build's scratch directory.
static HELPER: LazyLock<PathBuf> = LazyLock::new(|| {
    let socket = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("kage-hook-rpc-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).expect("bind the helper socket");
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { continue };
            std::thread::spawn(move || serve(conn));
        }
    });
    kage_hook::enable_local_rpc(LocalRpc {
        socket: socket.clone(),
        timeout: Duration::from_millis(500),
    })
    .expect("the first enable wins");
    socket
});

/// Held by every test: the in-flight cap is process-wide, so tests take turns.
static SERIAL: Mutex<()> = Mutex::new(());

fn bridge() -> MutexGuard<'static, ()> {
    LazyLock::force(&HELPER);
    SERIAL
        .lock()
        .expect("no earlier local_rpc test panicked while holding the bridge")
}

/// Answers one request line with one reply line.
fn serve(mut conn: UnixStream) {
    let mut line = String::new();
    let read = BufReader::new(&conn).read_line(&mut line);
    if read.unwrap_or(0) == 0 {
        return;
    }
    let req: Value = serde_json::from_str(&line).expect("a JSON-RPC request line");
    let id = req["id"].clone();
    let reply = match req["method"].as_str() {
        Some("echo") => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": req.get("params").cloned().unwrap_or_else(|| json!("no params")),
        }),
        Some("fail") => {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": "boom"}})
        }
        Some("slow") => {
            std::thread::sleep(Duration::from_secs(3));
            json!({"jsonrpc": "2.0", "id": id, "result": "late"})
        }
        Some("big") => json!({"jsonrpc": "2.0", "id": id, "result": "x".repeat((1 << 20) + 10)}),
        _ => {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "no such method"}})
        }
    };
    // The caller of `slow` and `big` has hung up by now.
    let _ = writeln!(conn, "{reply}");
}

fn request() -> Request {
    Request {
        scheme: "https".to_owned(),
        host: "example.test".to_owned(),
        port: "443".to_owned(),
        method: "GET".to_owned(),
        path: "/api".to_owned(),
        raw_query: String::new(),
        headers: BTreeMap::new(),
        body: Vec::new(),
    }
}

/// Runs request hook `src`; returns the outcome and the request after it.
fn run(src: &str, deadline: Option<Instant>) -> (Result<(), RunError>, Request) {
    let prog = Program::compile("request", src.as_bytes()).expect("compiles");
    let mut req = request();
    let out = prog.run_request(&mut req, deadline);
    (out, req)
}

/// A hook that stores what `local_rpc(<args>)` throws in `X-Err`.
fn catching(args: &str) -> String {
    format!(
        "fn on_request(req) {{ let e = \"\"; try {{ local_rpc({args}); }} catch (err) {{ e = err; }} req.set_header(\"X-Err\", e); }}"
    )
}

/// The error `local_rpc(<args>)` throws, as a hook catches it.
fn caught(args: &str) -> String {
    let (out, req) = run(&catching(args), None);
    out.expect("runs");
    req.headers["X-Err"][0].clone()
}

#[test]
fn echo_returns_the_result() {
    let _bridge = bridge();
    let (out, req) = run(
        r#"
        fn on_request(req) {
            req.set_header("X-Params", json_encode(local_rpc("echo", #{ a: 1, s: "x", l: [1, 2] })));
            req.set_header("X-None", local_rpc("echo"));
        }
        "#,
        None,
    );
    out.expect("runs");
    assert_eq!(req.headers["X-Params"][0], r#"{"a":1,"l":[1,2],"s":"x"}"#);
    assert_eq!(req.headers["X-None"][0], "no params");
}

#[test]
fn error_reply_throws_its_message() {
    let _bridge = bridge();
    assert_eq!(caught("\"fail\""), "local_rpc: fail: boom");
}

#[test]
fn slow_helper_times_out() {
    let _bridge = bridge();
    let start = Instant::now();
    assert_eq!(
        caught("\"slow\""),
        "local_rpc: slow: no reply within 500 ms"
    );
    let took = start.elapsed();
    assert!(
        (Duration::from_millis(500)..Duration::from_millis(1500)).contains(&took),
        "{took:?}"
    );

    // The hook's own deadline cuts the call short and fails the run, caught or not.
    let start = Instant::now();
    let (out, req) = run(
        r#"
        fn on_request(req) {
            try { local_rpc("slow"); } catch (err) {}
            req.method = "PUT";
        }
        "#,
        Some(Instant::now() + Duration::from_millis(100)),
    );
    assert_eq!(out, Err(RunError::Timeout));
    assert_eq!(req.method, "GET");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn oversized_reply_fails() {
    let _bridge = bridge();
    let msg = caught("\"big\"");
    assert!(msg.starts_with("local_rpc: big: reply exceeds"), "{msg}");
}

#[test]
fn calls_beyond_the_in_flight_cap_fail_fast() {
    let _bridge = bridge();
    let extra = 8;
    let src = catching("\"slow\"");
    // Every hook calls at once, so the first MAX_IN_FLIGHT hold their slots for the 500 ms
    // timeout while the rest arrive.
    let start = Barrier::new(MAX_IN_FLIGHT + extra);
    let errors: Vec<String> = std::thread::scope(|s| {
        let hooks: Vec<_> = (0..MAX_IN_FLIGHT + extra)
            .map(|_| {
                s.spawn(|| {
                    let prog = Program::compile("request", src.as_bytes()).expect("compiles");
                    let mut req = request();
                    start.wait();
                    prog.run_request(&mut req, None).expect("runs");
                    req.headers["X-Err"][0].clone()
                })
            })
            .collect();
        hooks
            .into_iter()
            .map(|h| h.join().expect("hook thread"))
            .collect()
    });
    let busy = format!("local_rpc: slow: {MAX_IN_FLIGHT} calls already wait on the helper");
    let timed_out = "local_rpc: slow: no reply within 500 ms";
    assert_eq!(
        errors.iter().filter(|e| **e == busy).count(),
        extra,
        "{errors:?}"
    );
    assert!(
        errors.iter().all(|e| *e == busy || e == timed_out),
        "{errors:?}"
    );
    // Finished calls give their slots back.
    assert_eq!(caught("\"fail\""), "local_rpc: fail: boom");
}

#[test]
fn dry_runs_never_call_the_helper() {
    let _bridge = bridge();
    assert_eq!(
        kage_hook::without_local_rpc(|| caught("\"echo\"")),
        "local_rpc: dry runs never call the helper; try the hook on live traffic"
    );
    assert_eq!(caught("\"fail\""), "local_rpc: fail: boom");
}

#[test]
fn filters_and_recipes_cannot_call_it() {
    let _bridge = bridge();
    let filter = Filter::compile("local_rpc(\"echo\", 1) == 1").expect("compiles");
    match filter.matches(&FilterInput::default(), None) {
        Err(RunError::Hook(m)) => assert!(m.contains("only tamper hooks"), "{m}"),
        other => panic!("filter ran local_rpc: {other:?}"),
    }
    let err = codec_api::run_recipe(b"x", &json!([["local_rpc", "echo"]]), false)
        .expect_err("recipes cannot call local_rpc");
    assert!(err.contains("local_rpc is not a recipe operation"), "{err}");
}

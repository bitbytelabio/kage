use std::sync::atomic::AtomicUsize;

use serde_json::json;

use super::*;
use crate::registry::{Effect, FnDesc};

fn registry() -> Arc<Registry<Arc<AtomicUsize>>> {
    let mut r: Registry<Arc<AtomicUsize>> = Registry::new();
    r.register(
        FnDesc::new("history.ls", Effect::Reads)
            .doc("List recorded exchanges, newest first.")
            .returns("Page")
            .opts(&[("host", "string", "host substring"), ("limit", "int", "rows")]),
        |_, _| async { Ok(json!({"items": [{"id": "1-a", "m": "GET", "url": "https://a.t/api/me", "s": 200}], "meta": {"total": 1}})) },
    );
    r.register(
        FnDesc::new("history.request", Effect::Reads).arg("id", "string", "exchange id").returns("Request"),
        |_, v| async move { Ok(json!({"method": "GET", "url": "https://a.t/api/me", "headers": [["Accept", "*/*"]], "body": "", "parent": v["id"]})) },
    );
    r.register(
        FnDesc::new("http.send", Effect::Sends)
            .doc("Send a request (Repeater) and record the exchange; optionally as a persona, with a fingerprint and diff against a base.")
            .arg("req", "Request", "the request")
            .opts(&[("persona", "string", "send as this persona")])
            .returns("Exchange"),
        |n: Arc<AtomicUsize>, v| async move {
            let k = n.fetch_add(1, Ordering::Relaxed);
            Ok(json!({"id": format!("2-{k}"), "url": v["req"]["url"], "s": 200, "len": 10, "persona": v["persona"], "auth": v["req"]["headers"]}))
        },
    );
    r.register(
        FnDesc::new("vault.secret", Effect::Reads).arg("label", "string", "label").returns("any"),
        |_, _| async { Ok(json!({"$secret": {"masked": "‹token len=6 sha256:abcdef›", "value": "s3cr3t", "ref": "secret:t"}})) },
    );
    r.register(FnDesc::new("budget.burn", Effect::Sends), |_, _| async {
        Err(CallError::budget("request budget exhausted"))
    });
    Arc::new(r)
}

fn run(
    e: &Engine<Arc<AtomicUsize>>,
    st: &mut SessionState,
    src: &str,
    opts: &ExecOptions,
) -> Result<Value, CallError> {
    let n = Arc::new(AtomicUsize::new(0));
    e.exec(st, n, src, opts, Arc::new(|_| {}))
}

fn engine() -> (tokio::runtime::Runtime, Engine<Arc<AtomicUsize>>) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    let e = Engine::new(registry(), rt.handle().clone());
    (rt, e)
}

#[test]
fn functions_and_variables_persist_without_rerunning_statements() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let o = ExecOptions::default();
    run(
        &e,
        &mut st,
        "let hits = 0; fn twice(x) { x * 2 } hits += 1;",
        &o,
    )
    .unwrap();
    assert_eq!(
        run(&e, &mut st, "hits += 1; twice(21)", &o).unwrap(),
        json!(42)
    );
    assert_eq!(run(&e, &mut st, "hits", &o).unwrap(), json!(2));
    assert!(st.functions().contains(&"twice".to_owned()));
}

#[test]
fn namespaces_dispatch_and_types_chain() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let base = history.ls(#{host: "a.t", limit: 1}).items[0];
        let r = http.send(base.to_req().path(`/api/users/7`).set_header("X-T", "1"), #{persona: "alice"});
        #{id: r.id, s: r.status, url: r.url, persona: r["persona"], parent: base.to_req().parent}
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    assert_eq!(v["url"], "https://a.t/api/users/7");
    assert_eq!(v["persona"], "alice");
    assert_eq!(v["s"], 200);
    assert_eq!(v["parent"], "1-a");
}

#[test]
fn history_is_reserved() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let v = run(
        &e,
        &mut st,
        "let history = 5; history.ls().items.len()",
        &ExecOptions::default(),
    )
    .unwrap();
    assert_eq!(v, json!(1));
}

#[test]
fn infinite_loop_hits_the_operation_budget() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let err = run(
        &e,
        &mut st,
        "loop { }",
        &ExecOptions {
            max_ops: 10_000,
            ..ExecOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!((err.code.as_str(), err.exit), ("budget", 7));
    let err = run(
        &e,
        &mut st,
        "loop { }",
        &ExecOptions {
            max_ops: 0,
            timeout: Some(Duration::from_millis(50)),
            ..ExecOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.exit, 7);
    assert!(err.message.contains("deadline"));
}

#[test]
fn budget_errors_cannot_be_swallowed() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let err = run(
        &e,
        &mut st,
        "try { budget.burn() } catch (x) { } 1",
        &ExecOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.exit, 7);
    assert!(err.message.contains("request budget"));
}

#[test]
fn errors_carry_exit_codes_and_suggestions() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let err = run(&e, &mut st, "history.lss()", &ExecOptions::default()).unwrap_err();
    assert_eq!(err.exit, 6);
    assert!(err.hint.contains("history.ls"), "{err:?}");
    let err = run(&e, &mut st, "histroy.ls()", &ExecOptions::default()).unwrap_err();
    assert!(err.hint.contains("history"), "{err:?}");
    let err = run(&e, &mut st, "let x = ;", &ExecOptions::default()).unwrap_err();
    assert_eq!(err.exit, 6);
}

#[test]
fn secrets_are_masked_in_output_but_sent_in_plaintext() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let t = vault.secret("t");
        let r = http.send(request("GET", "https://a.t/").set_header("Authorization", "Bearer " + t));
        #{shown: t, sent: r["auth"], interp: `${t}`}
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    assert_eq!(v["shown"], "‹token len=6 sha256:abcdef›");
    assert_eq!(v["interp"], "‹token len=6 sha256:abcdef›");
    assert_eq!(v["sent"][0][1], "Bearer s3cr3t");
}

#[test]
fn reference_ranks_send_for_persona_queries() {
    let (_rt, e) = engine();
    let out = e.reference("send as persona", 5);
    assert!(out.starts_with("fn http.send("), "{out}");
    assert!(e.dump().contains("## history"));
    assert!(e.definitions().contains("Namespace"));
}

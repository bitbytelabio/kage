use std::sync::atomic::AtomicUsize;

use serde_json::json;

use super::*;
use crate::registry::{Effect, FnDesc};

/// Calls that reached `browser.cdp` / `browser.set_cookies` of the test registry.
static BROWSER_CALLS: AtomicUsize = AtomicUsize::new(0);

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
            .returns("Exchange")
            .takes_secrets(),
        |n: Arc<AtomicUsize>, v| async move {
            let k = n.fetch_add(1, Ordering::Relaxed);
            Ok(json!({"id": format!("2-{k}"), "url": v["req"]["url"], "s": 200, "len": 10, "persona": v["persona"], "auth": v["req"]["headers"]}))
        },
    );
    r.register(
        FnDesc::new("vault.secret", Effect::Reads).arg("label", "string", "label").returns("any"),
        |_, _| async { Ok(json!({"$secret": {"masked": "‹token len=6 sha256:abcdef›", "value": "s3cr3t", "ref": "secret:t"}})) },
    );
    r.register(
        FnDesc::new("vault.odd", Effect::Reads).returns("any"),
        |_, _| async {
            Ok(json!({"$secret": {"masked": "‹odd›", "value": "P@ss w\"d/1", "ref": "secret:odd"}}))
        },
    );
    r.register(
        FnDesc::new("secret.set", Effect::Mutates)
            .arg("label", "string", "label")
            .arg("value", "string", "value")
            .vaults_secrets(),
        |_, _| async { Ok(json!({"ok": true})) },
    );
    r.register(
        FnDesc::new("codec.recipe", Effect::Reads)
            .arg("data", "string", "input")
            .arg("recipe", "array", "steps"),
        |_, v| async move { Ok(v["data"].clone()) },
    );
    r.register(
        FnDesc::new("stats.len", Effect::Reads)
            .arg("data", "string", "input")
            .returns("int"),
        |_, v| async move { Ok(json!(v["data"].as_str().unwrap_or_default().len())) },
    );
    r.register(
        FnDesc::new("stats.fail", Effect::Reads).arg("data", "string", "input"),
        |_, v| async move { Err(CallError::usage(format!("bad input {}", v["data"]))) },
    );
    r.register(
        FnDesc::new("job.start", Effect::Sends).arg("source", "string", "code"),
        |_, v| async move { Ok(v) },
    );
    r.register(
        FnDesc::new("codec.bake", Effect::Reads)
            .arg("data", "string", "input")
            .returns("string"),
        |_, v| async move { Ok(json!(hex::encode(v["data"].as_str().unwrap_or_default()))) },
    );
    r.register(FnDesc::new("budget.burn", Effect::Sends), |_, _| async {
        Err(CallError::budget("request budget exhausted"))
    });
    r.register(
        FnDesc::new("browser.profile", Effect::Reads)
            .arg("name", "string", "profile")
            .returns("Profile"),
        |_, v| async move { Ok(json!({"name": v["name"]})) },
    );
    for (name, effect) in [
        ("browser.cdp", Effect::Sends),
        ("browser.set_cookies", Effect::Mutates),
    ] {
        let desc = FnDesc::new(name, effect).opts(&[
            ("name", "string", "profile"),
            ("method", "string", "CDP method"),
            ("params", "map", "CDP params"),
            ("page", "bool", "page session"),
            ("cookies", "array", "cookies"),
        ]);
        r.register(desc, |_, _| async {
            BROWSER_CALLS.fetch_add(1, Ordering::Relaxed);
            Ok(json!({}))
        });
    }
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
fn a_secret_cannot_be_read_back_through_a_request_or_a_transform() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let t = vault.secret("t");
        let r = request("POST", "https://a.t/").body(t).set_header("X-T", t);
        let r2 = request(#{method: "GET", url: "https://a.t/", body: t});
        let h = codec.bake(t);
        let sent = http.send(request("GET", "https://a.t/").set_header("X-H", h));
        #{body: r.body, header: r.header("X-T"), raw: r.raw(), map: r.to_map().body,
          body2: r2.body, hex: h, hex_text: `${h}`, sent: sent["auth"]}
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    let text = v.to_string();
    assert!(!text.contains("s3cr3t\""), "{text}");
    assert!(!text.contains("\"body\":\"s3cr3t"), "{text}");
    for k in ["body", "header", "map", "body2"] {
        assert_eq!(v[k], "‹token len=6 sha256:abcdef›", "{k}: {text}");
    }
    assert!(
        !v["raw"].as_str().unwrap_or_default().contains("s3cr3t"),
        "{text}"
    );
    let hex = hex::encode("s3cr3t");
    assert_ne!(v["hex"], json!(hex), "a transform of a secret stays secret");
    assert_ne!(v["hex_text"], json!(hex));
    // ...and is still sent in plaintext.
    assert_eq!(v["sent"][0][1], json!(hex));
}

#[test]
fn a_recorded_request_fills_in_only_the_scripts_placeholders() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let r = request(#{method: "GET", url: "https://a.t/", body: "x={{secret:planted}}", recorded: true});
        let r = r.set_header("X-Probe", "{{oast:mine}}").set_header("X-Copied", "{{secret:copied}}");
        let m = r.to_map();
        let raw_err = "";
        try { r.raw(); } catch (err) { raw_err = `${err}`; }
        #{placeholders: m.placeholders, recorded: m.recorded, raw_err: raw_err}
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    // A vault placeholder in a script's edit may have been copied from a response: never ours.
    assert_eq!(v["placeholders"], json!(["{{oast:mine}}"]));
    assert_eq!(v["recorded"], json!(true));
    assert!(
        v["raw_err"]
            .as_str()
            .unwrap_or_default()
            .contains("{{secret:"),
        "{v}"
    );
}

#[test]
fn a_secret_stays_masked_in_the_encodings_setters_write() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let s = vault.odd();
        let f = request("POST", "https://a.t/").form_set("p", s);
        let q = request("GET", "https://a.t/x").query_set("p", s);
        let j = request("POST", "https://a.t/").json_set("/p", s);
        #{form: f.body, query: q.url, json: j.body, json_map: j.to_map().body}
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    let text = v.to_string();
    for leak in ["P@ss", "P%40ss", "w%5C%22d", "w\\\"d", "w%22d"] {
        assert!(!text.contains(leak), "{leak}: {text}");
    }
    assert!(text.contains("‹odd›"), "{text}");
}

#[test]
fn a_secret_is_not_stored_or_run_by_a_call_that_does_not_send_it() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let err = run(
        &e,
        &mut st,
        r#"job.start("let s = \"" + vault.secret("t") + "\"; s")"#,
        &ExecOptions::default(),
    )
    .unwrap_err();
    assert!(err.message.contains("cannot be passed here"), "{err:?}");
}

#[test]
fn editing_a_target_placeholder_along_does_not_make_it_the_scripts() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let r = request(#{method: "GET", url: "https://a.t/", headers: [["Cookie", "a={{secret:aws}}"]], recorded: true});
        let r = r.set_header("Cookie", r.header("Cookie") + "; x={{oast:mine}}");
        r.to_map().placeholders
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    assert_eq!(v, json!(["{{oast:mine}}"]));
}

#[test]
fn what_a_call_computes_from_a_secret_is_secret_numbers_and_errors_included() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let t = vault.secret("t");
        let n = stats.len(t);
        let threw = false;
        let failed = ();
        try { failed = stats.fail(codec.bake(t)); } catch (x) { threw = true; }
        let len_err = "";
        try { codec.bake(t).len(); } catch (x) { len_err = `${x}`; }
        #{n: n, threw: threw, failed: `${failed}`, len_err: len_err}
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    assert_ne!(v["n"], json!(6), "{v}");
    // A failure on secret input is not observable: it comes back as a derived Secret.
    assert_eq!(v["threw"], json!(false), "{v}");
    assert_eq!(v["failed"], json!("‹derived›"), "{v}");
    assert!(!v.to_string().contains(&hex::encode("s3cr3t")), "{v}");
    assert!(
        v["len_err"]
            .as_str()
            .unwrap_or_default()
            .contains("withheld"),
        "{v}"
    );
}

#[test]
fn the_vault_keeps_vault_values_not_values_derived_from_them() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let copy = run(
        &e,
        &mut st,
        r#"secret.set("copy", vault.secret("t"))"#,
        &ExecOptions::default(),
    );
    assert!(copy.is_ok(), "{copy:?}");
    let err = run(
        &e,
        &mut st,
        r#"secret.set("hex", codec.bake(vault.secret("t")))"#,
        &ExecOptions::default(),
    )
    .unwrap_err();
    assert!(
        err.message.contains("cannot be stored in the vault"),
        "{err:?}"
    );
}

#[test]
fn a_field_re_encoded_with_a_secret_inside_reads_back_opaque() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let s = vault.odd();
        let r = request(#{method: "POST", url: "https://a.t/", body: "pass=" + s}).form_set("x", "1");
        let shown = `${r.body}`;
        let sent = http.send(r);
        #{shown: shown, map: r.to_map().body}
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    let text = v.to_string();
    assert!(!text.contains("P%40ss") && !text.contains("P@ss"), "{text}");
}

#[test]
fn reference_ranks_send_for_persona_queries() {
    let (_rt, e) = engine();
    let out = e.reference("send as persona", 5);
    assert!(out.starts_with("fn http.send("), "{out}");
    assert!(e.dump().contains("## history"));
    assert!(e.definitions().contains("Namespace"));
}

#[test]
fn a_secret_is_not_compressed() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let err = run(
        &e,
        &mut st,
        r#"codec.recipe(vault.secret("t") + "guess", ["deflate_compress"])"#,
        &ExecOptions::default(),
    )
    .unwrap_err();
    assert!(err.message.contains("not compressed"), "{err:?}");
    // `unbake` runs a decompress step as its inverse: a compression too.
    let err = run(
        &e,
        &mut st,
        r#"codec.recipe(vault.secret("t") + "guess", ["gzip_decompress"])"#,
        &ExecOptions::default(),
    )
    .unwrap_err();
    assert!(err.message.contains("not compressed"), "{err:?}");
    // Without a secret, compression is fine.
    let ok = run(
        &e,
        &mut st,
        r#"codec.recipe("plain", ["deflate_compress"])"#,
        &ExecOptions::default(),
    );
    assert!(ok.is_ok(), "{ok:?}");
}

#[test]
fn profile_methods_refuse_secrets() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let o = ExecOptions::default();
    let before = BROWSER_CALLS.load(Ordering::Relaxed);
    let err = run(
        &e,
        &mut st,
        r#"browser.profile("p").cdp("Runtime.evaluate", #{expression: vault.secret("t")})"#,
        &o,
    )
    .expect_err("a Secret in CDP params");
    assert!(
        err.message
            .contains("browser.cdp: a Secret cannot be passed here"),
        "{}",
        err.message
    );
    let err = run(
        &e,
        &mut st,
        r#"browser.profile("p").set_cookies([#{name: "sid", value: vault.secret("t")}])"#,
        &o,
    )
    .expect_err("a Secret in a cookie");
    assert!(
        err.message
            .contains("browser.set_cookies: a Secret cannot be passed here"),
        "{}",
        err.message
    );
    assert_eq!(
        BROWSER_CALLS.load(Ordering::Relaxed),
        before,
        "no call reached the browser"
    );
    run(
        &e,
        &mut st,
        r#"browser.profile("p").cdp("Runtime.evaluate", #{expression: "1"})"#,
        &o,
    )
    .expect("plain params go through");
    assert_eq!(BROWSER_CALLS.load(Ordering::Relaxed), before + 1);
}

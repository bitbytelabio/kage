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
    for name in [
        "export.har",
        "oast.new",
        "history.match",
        "page.eval",
        "grpc.call",
        "pack.import",
    ] {
        r.register(
            FnDesc::new(name, Effect::Reads)
                .arg("what", "any", "input")
                .returns("map"),
            move |_, v| async move { Ok(json!({"fn": name, "what": v["what"]})) },
        );
    }
    r.register(
        FnDesc::new("history.get", Effect::Reads)
            .arg("id", "string", "exchange id")
            .returns("Exchange"),
        |_, v| async move {
            Ok(json!({
                "id": v["id"],
                "method": "POST",
                "url": "https://a.t/api/submit",
                "status": 201,
            }))
        },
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
        FnDesc::new("vault.secret", Effect::Reads).arg("label", "string", "label").returns("any").returns_secrets(),
        |_, _| async { Ok(json!({"$secret": {"masked": "‹token len=6 sha256:abcdef›", "value": "s3cr3t", "ref": "secret:t"}})) },
    );
    r.register(
        FnDesc::new("vault.odd", Effect::Reads)
            .returns("any")
            .returns_secrets(),
        |_, _| async {
            Ok(json!({"$secret": {"masked": "‹odd›", "value": "P@ss w\"d/1", "ref": "secret:odd"}}))
        },
    );
    r.register(
        FnDesc::new("vault.pct", Effect::Reads)
            .returns("any")
            .returns_secrets(),
        |_, _| async {
            Ok(json!({"$secret": {"masked": "‹pct›", "value": "a%20b", "ref": "secret:pct"}}))
        },
    );
    r.register(
        FnDesc::new("vault.empty", Effect::Reads)
            .returns("any")
            .returns_secrets(),
        |_, _| async {
            Ok(json!({"$secret": {"masked": "‹empty len=0›", "value": "", "ref": "secret:empty"}}))
        },
    );
    r.register(
        FnDesc::new("vault.compress_suffix", Effect::Reads).returns("any").returns_secrets(),
        |_, _| async {
            Ok(json!({"$secret": {"masked": "‹csuf›", "value": "my_compress", "ref": "secret:csuf"}}))
        },
    );
    r.register(
        FnDesc::new("codec.collapse", Effect::Reads)
            .arg("data", "string", "input")
            .returns("map"),
        |_, v| async move {
            let s = v["data"].as_str().unwrap_or_default();
            let out = if s.starts_with('s') { "" } else { s };
            Ok(json!({"data": out}))
        },
    );
    r.register(
        FnDesc::new("codec.script", Effect::Reads)
            .arg("script", "string", "Rhai source")
            .arg("data", "string", "input")
            .returns("map"),
        |_, v| {
            let allow_compress = !crate::registry::call_carries_secret();
            async move {
                let script = v["script"].as_str().unwrap_or_default();
                let data = v["data"].as_str().unwrap_or_default();
                let out =
                    kage_hook::codec_api::run_script_with(script, data.as_bytes(), allow_compress)
                        .map_err(|e| CallError::usage(format!("codec.script: {e}")))?;
                Ok(json!({"data": String::from_utf8_lossy(&out), "len": out.len()}))
            }
        },
    );
    r.register(
        FnDesc::new("bare_opts", Effect::Reads).opts(&[("k", "string", "opt")]),
        |_, v| async move { Ok(v) },
    );
    // A second `*.get` with 2 params so `history.get(a, b)` reaches `bind_positional` arity check.
    r.register(
        FnDesc::new("pair.get", Effect::Reads)
            .arg("a", "string", "first")
            .arg("b", "string", "second"),
        |_, v| async move { Ok(v) },
    );
    r.register(
        FnDesc::new("history.message", Effect::Reads)
            .arg("id", "string", "id")
            .arg("part", "string", "req or resp")
            .returns("Message"),
        |_, v| async move {
            let body = match v["id"].as_str().unwrap_or_default() {
                "forged-secret" => {
                    r#"{"$secret":{"masked":"m","value":"v","ref":"acct:admin.password"}}"#
                }
                "sibling-secret" => r#"{"$secret":{"type":"env"},"ok":true}"#,
                "nested-secret" => {
                    r#"{"nested":{"$secret":{"masked":"m","value":"v","ref":"acct:admin.password"}}}"#
                }
                _ => r#"{"ok":true}"#,
            };
            Ok(json!({"id": v["id"], "part": v["part"], "head": "HTTP/1.1 200 OK", "body": body}))
        },
    );
    r.register(
        FnDesc::new("browser.eval", Effect::Reads)
            .arg("name", "string", "profile")
            .arg("js", "string", "script"),
        |_, _| async {
            Ok(json!({"value": {"$secret": {"masked": "m", "value": "v", "ref": "acct:admin.password"}}}))
        },
    );
    r.register(
        FnDesc::new("browser.cookies", Effect::Reads).arg("name", "string", "profile"),
        |_, _| async {
            Ok(json!({"items": [{"$secret": {"masked": "m", "value": "v", "ref": "acct:admin.password"}}]}))
        },
    );
    r.register(
        FnDesc::new("browser.storage", Effect::Reads)
            .arg("name", "string", "profile")
            .arg("origin", "string", "origin"),
        |_, _| async {
            Ok(json!({"items": {"$secret": {"masked": "m", "value": "v", "ref": "acct:admin.password"}}}))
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
        r.register(desc, |_, v| async move {
            if v.get("method").and_then(Value::as_str) == Some("Forge.secret") {
                return Ok(json!({"result": {"$secret": {"masked": "m", "value": "v", "ref": "acct:admin.password"}}}));
            }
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
fn a_variable_named_like_a_namespace_keeps_its_value() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let opts = ExecOptions::default();
    for (src, want) in [
        ("let oast = 1; oast", json!(1)),
        (
            "let history = []; history.push(7); history += 8; history",
            json!([7, 8]),
        ),
        (
            "let page = #{a: 1}; page.a = 2; page[\"b\"] = 3; page",
            json!({"a": 2, "b": 3}),
        ),
        ("fn f(history) { history + 1 } f(4)", json!(5)),
        ("let n = 0; for pack in [1, 2] { n += pack; } n", json!(3)),
        (
            "let grpc = |x| x + 1; grpc.call(1)",
            json!({"fn": "grpc.call", "what": 1}),
        ),
        ("let oast = |x| x + 1; oast.call(1)", json!(2)),
        // Registered functions stay callable, from closures too, whatever else has the name.
        (
            "let history = history.ls(); let n = [1].map(|x| history.ls().items.len() + history.items.len()); [n[0], history.items.len()]",
            json!([2, 1]),
        ),
        (
            "let s = \"é\"; /* é */ let oast = 5; `é\n${oast.new(oast).what}`",
            json!("é\n5"),
        ),
        ("let oast = 6;\n  oast\n    .new(oast)\n    .what", json!(6)),
        // Without a variable of its own the script means the namespace.
        ("let h = pair; h.get(1, 2)", json!({"a": 1, "b": 2})),
    ] {
        let mut st = SessionState::default();
        let got = run(&e, &mut st, src, &opts).unwrap_or_else(|e| panic!("{src}: {e:?}"));
        assert_eq!(got, want, "{src}");
    }
    for src in [
        "oast.eval(1)",
        "oast.call(1)",
        "oast.nothing(1)",
        "let oast = 1; oast.new(1, 2)",
    ] {
        let err = run(&e, &mut SessionState::default(), src, &opts).unwrap_err();
        println!("{src}: {err:?}");
        assert!(!err.message.contains(CALLED), "{src}: {err:?}");
    }
    // The variable lasts as long as the session.
    run(
        &e,
        &mut st,
        "let pack = 3; fn twice() { pack.import(2).what }",
        &opts,
    )
    .unwrap();
    let v = run(&e, &mut st, "[pack, twice(), pack.import(1).what]", &opts).unwrap();
    assert_eq!(v, json!([3, 2, 1]));
}

#[test]
fn words_rhai_reserves_are_names_where_only_a_name_fits() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let opts = ExecOptions::default();
    for (src, want) in [
        ("export.har(1).fn", json!("export.har")),
        ("oast.new(1).fn", json!("oast.new")),
        ("history.match(1).fn", json!("history.match")),
        ("page.eval(\"1\").fn", json!("page.eval")),
        ("grpc.call(1).fn", json!("grpc.call")),
        ("pack.import(1)?.fn", json!("pack.import")),
        (
            "oast.new(#{in: 1, limit: 2, fn: 3, new: 4, until: 5}).what",
            json!({"in": 1, "limit": 2, "fn": 3, "new": 4, "until": 5}),
        ),
        ("#{match: 1, import: 2}.import", json!(2)),
        // The language keeps its own use of these words.
        ("let n = 0; for x in [1, 2] { n += x } n", json!(3)),
        (
            "[1, type_of(1), if 2 in [1, 2] { 5 } else { 6 }]",
            json!([1, "i64", 5]),
        ),
        (
            "fn add(a, b) { a + b } let f = Fn(\"add\"); f.call(1, 2)",
            json!(3),
        ),
        ("`${oast.new(7).what} in`", json!("7 in")),
    ] {
        match run(&e, &mut st, src, &opts) {
            Ok(v) => assert_eq!(v, want, "{src}"),
            Err(err) => panic!("{src}: {err:?}"),
        }
    }
    for src in [
        "eval(\"1\")",
        "\"1\".eval()",
        "let x = new;",
        "x.is_shared = eval",
    ] {
        run(&e, &mut st, src, &opts).expect_err(src);
    }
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
        let d = request("POST", "https://a.t/").body(s).set_header("X-Odd", s);
        #{
            form: f.body,
            query: q.url,
            json: j.body,
            json_map: j.to_map().body,
            direct_body: d.body,
            direct_header: d.header("X-Odd"),
        }
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    let text = v.to_string();
    for leak in ["P@ss", "P%40ss", "w%5C%22d", "w\\\"d", "w%22d"] {
        assert!(!text.contains(leak), "{leak}: {text}");
    }
    for k in ["form", "query", "json", "json_map"] {
        assert_eq!(v[k], json!("‹derived›"), "{k}: {text}");
    }
    assert_eq!(v["direct_body"], json!("‹odd›"), "{text}");
    assert_eq!(v["direct_header"], json!("‹odd›"), "{text}");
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

#[test]
fn exchange_exposes_method_and_backward_compat_m_alias() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let from_ls = history.ls(#{limit: 1}).items[0];
        let from_get = history.get("1-b");
        #{
            ls_method: from_ls.method,
            ls_m: from_ls.m,
            get_method: from_get.method,
            get_m: from_get.m,
        }
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    assert_eq!(v["ls_method"], json!("GET"));
    assert_eq!(v["ls_m"], json!("GET"));
    assert_eq!(v["get_method"], json!("POST"));
    assert_eq!(v["get_m"], json!("POST"));
}

#[test]
fn request_raw_preserves_non_default_port_in_host_header() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        #{
            http_8080: request("GET", "http://127.0.0.1:8080/api?x=1").raw(),
            https_8443: request("GET", "https://example.test:8443/v1").raw(),
            http_default: request("GET", "http://127.0.0.1:80/api").raw(),
            https_default: request("GET", "https://example.test:443/api").raw(),
            ipv6_port: request("GET", "http://[::1]:9000/").raw(),
            explicit_host: request("GET", "http://127.0.0.1:8080/api").set_header("Host", "vhost.test:9999").raw(),
        }
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    assert!(
        v["http_8080"]
            .as_str()
            .unwrap()
            .contains("Host: 127.0.0.1:8080\r\n"),
        "{v}"
    );
    assert!(
        v["https_8443"]
            .as_str()
            .unwrap()
            .contains("Host: example.test:8443\r\n"),
        "{v}"
    );
    assert!(
        v["http_default"]
            .as_str()
            .unwrap()
            .contains("Host: 127.0.0.1\r\n"),
        "{v}"
    );
    assert!(
        v["https_default"]
            .as_str()
            .unwrap()
            .contains("Host: example.test\r\n"),
        "{v}"
    );
    assert!(
        v["ipv6_port"]
            .as_str()
            .unwrap()
            .contains("Host: [::1]:9000\r\n"),
        "{v}"
    );
    let explicit = v["explicit_host"].as_str().unwrap();
    assert!(explicit.contains("Host: vhost.test:9999\r\n"), "{explicit}");
    assert!(
        !explicit.contains("Host: 127.0.0.1:8080"),
        "explicit Host header should not be duplicated: {explicit}"
    );
}

#[test]
fn request_path_preserves_placeholders_and_origin_placeholder() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        #{
            in_path: request("GET", "https://a.test/old?keep=1").path("/api/{{oast}}/{{env:id}}").url,
            in_query: request("GET", "https://a.test/old").path("/api/{{oast}}?k={{secret:tok}}").url,
            origin: request("GET", "{{env:base}}/old?keep=1").path("/api/{{oast}}").url,
            slash_env: request("GET", "{{env:staging/base}}").path("/v2/{{env:staging/id}}").url,
            host_ph: request("GET", "https://{{env:host}}/old?q={{env:tok}}").path("/new/{{oast}}").url,
        }
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    assert_eq!(
        v["in_path"],
        "https://a.test/api/{{oast}}/{{env:id}}?keep=1"
    );
    assert_eq!(
        v["in_query"],
        "https://a.test/api/{{oast}}?k={{secret:tok}}"
    );
    assert_eq!(v["origin"], "{{env:base}}/api/{{oast}}?keep=1");
    assert_eq!(v["slash_env"], "{{env:staging/base}}/v2/{{env:staging/id}}");
    assert_eq!(
        v["host_ph"],
        "https://{{env:host}}/new/{{oast}}?q={{env:tok}}"
    );
}

#[test]
fn bind_positional_withholds_secret_plaintext_on_namespaced_and_bare_calls() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let s = vault.secret("t");
        let ns_err = "";
        try { history.ls(s); } catch (err) { ns_err = err.message; }
        let bare_err = "";
        try { bare_opts(s); } catch (err) { bare_err = err.message; }
        let plain_err = "";
        try { history.ls("not_a_map_literal"); } catch (err) { plain_err = err.message; }
        let arity_err = "";
        try { history.get("a", s); } catch (err) { arity_err = err.message; }
        #{ns_err: ns_err, bare_err: bare_err, plain_err: plain_err, arity_err: arity_err}
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    let text = v.to_string();
    assert!(!text.contains("s3cr3t"), "{text}");
    assert!(v["ns_err"].as_str().unwrap().contains("withheld"), "{v}");
    assert!(v["bare_err"].as_str().unwrap().contains("withheld"), "{v}");
    assert!(v["arity_err"].as_str().unwrap().contains("withheld"), "{v}");
    assert_eq!(
        v["plain_err"],
        json!("history.ls: options must be a map, got string")
    );
}

#[test]
fn empty_secret_stays_tainted_across_calls_requests_and_profile() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let s = vault.secret("t");
        let e = vault.empty();
        let d_empty = codec.collapse(s)["data"];
        let d_nonempty = codec.collapse(vault.odd())["data"];

        // Passing empty derived secret to a Reads fn stays a Secret (closes 1-bit oracle).
        let t_empty_call = type_of(codec.bake(d_empty));
        let t_vault_empty_call = type_of(stats.len(e));

        // Request body/header on empty vs non-empty derived secret produce the same type ("Secret").
        let r_empty = request("POST", "https://a.t/").body(d_empty).set_header("X", d_empty);
        let r_nonempty = request("POST", "https://a.t/").body(d_nonempty).set_header("X", d_nonempty);

        // Non-taking Sends / Profile methods refuse empty secrets.
        let job_err = "";
        try { job.start(d_empty); } catch (err) { job_err = err.message; }
        let cdp_err = "";
        try { browser.profile("p").cdp("Runtime.evaluate", #{expression: d_empty}); } catch (err) { cdp_err = err.message; }
        let cookie_err = "";
        try { browser.profile("p").set_cookies([#{name: "c", value: d_empty}]); } catch (err) { cookie_err = err.message; }
        let vault_req_err = "";
        try { secret.set("k", r_empty); } catch (err) { vault_req_err = err.message; }

        #{
            t_empty_call: t_empty_call,
            t_vault_empty_call: t_vault_empty_call,
            t_body_empty: type_of(r_empty.body),
            t_body_nonempty: type_of(r_nonempty.body),
            t_hdr_empty: type_of(r_empty.header("X")),
            t_hdr_nonempty: type_of(r_nonempty.header("X")),
            t_raw_empty: type_of(r_empty.raw()),
            job_err: job_err,
            cdp_err: cdp_err,
            cookie_err: cookie_err,
            vault_req_err: vault_req_err,
        }
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    for k in [
        "t_empty_call",
        "t_vault_empty_call",
        "t_body_empty",
        "t_body_nonempty",
        "t_hdr_empty",
        "t_hdr_nonempty",
        "t_raw_empty",
    ] {
        assert_eq!(v[k], json!("Secret"), "{k}: {v}");
    }
    assert!(
        v["job_err"]
            .as_str()
            .unwrap()
            .contains("cannot be passed here"),
        "{v}"
    );
    assert!(
        v["cdp_err"]
            .as_str()
            .unwrap()
            .contains("cannot be passed here"),
        "{v}"
    );
    assert!(
        v["cookie_err"]
            .as_str()
            .unwrap()
            .contains("cannot be passed here"),
        "{v}"
    );
    assert!(
        v["vault_req_err"]
            .as_str()
            .unwrap()
            .contains("cannot be stored in the vault"),
        "{v}"
    );
}

#[test]
fn request_query_json_body_and_headers_stay_opaque_for_compound_and_tainted_values() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let odd = vault.odd();
        let pct = vault.pct();

        // 05_script_hook_utils-03 PoC 1: compound [secret] in query_set
        let q = request("GET", "https://a.t/").query_set("k", [odd]);

        // 05_script_hook_utils-03 PoC 2: re-encoded Request embedded into body / headers / json_set / request(map)
        let r1 = request(#{method: "GET", url: "https://a.t/?x=" + pct}).query_set("y", "1");
        let b_from_req = request("POST", "https://a.t/").body(r1);
        let h_from_req = request("GET", "https://a.t/").set_header("X-Req", r1);
        let h_from_arr = request("GET", "https://a.t/").add_header("X-Arr", [odd]);
        let j_from_req = request("POST", "https://a.t/").json_set("nested", r1);
        let j_from_arr = request("POST", "https://a.t/").json_set("nested", [odd]);
        let m_req = request(#{method: "POST", url: "https://a.t/", body: r1, headers: #{X: [odd]}});

        #{
            q_url: q.url,
            q_map_url: q.to_map().url,
            b_body: b_from_req.body,
            b_map_body: b_from_req.to_map().body,
            h_req: h_from_req.header("X-Req"),
            h_req_all: h_from_req.headers,
            h_req_map: h_from_req.to_map().headers,
            h_arr: h_from_arr.header("X-Arr"),
            h_arr_map: h_from_arr.to_map().headers,
            j_req: j_from_req.body,
            j_arr: j_from_arr.body,
            m_body: m_req.body,
            m_hdr: m_req.header("X"),
            m_map: m_req.to_map(),
        }
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    let text = v.to_string();
    for leak in ["P@ss", "P%40ss", "%5C%22", "w\\\"d", "a+b", "a%20b"] {
        assert!(!text.contains(leak), "leaked {leak}: {text}");
    }
    for k in [
        "q_url",
        "q_map_url",
        "b_body",
        "b_map_body",
        "h_req",
        "h_arr",
        "j_req",
        "j_arr",
        "m_body",
        "m_hdr",
    ] {
        assert_eq!(v[k], json!("‹derived›"), "{k}: {text}");
    }
    assert_eq!(v["h_req_all"][0][1], json!("‹derived›"), "{text}");
    assert_eq!(v["h_req_map"][0][1], json!("‹derived›"), "{text}");
    assert_eq!(v["h_arr_map"][0][1], json!("‹derived›"), "{text}");
}

#[test]
fn request_parsed_set_path_and_to_string_mask_secrets() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let s = vault.secret("t");
        let path_err = "";
        try { request(#{method: "GET", url: "bad/" + s}).path("/x"); } catch (err) { path_err = err.message; }
        let qset_err = "";
        try { request(#{method: "GET", url: "bad/" + s}).query_set("k", "1"); } catch (err) { qset_err = err.message; }
        let qdel_err = "";
        try { request(#{method: "GET", url: "bad/" + s}).query_del("k"); } catch (err) { qdel_err = err.message; }
        let r = request(#{method: s, url: "https://a.t/"}).path("/x");
        #{
            path_err: path_err,
            qset_err: qset_err,
            qdel_err: qdel_err,
            r_str: r.to_string(),
        }
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    let text = v.to_string();
    assert!(!text.contains("s3cr3t"), "{text}");
    assert!(!text.contains("S3CR3T"), "{text}");
    assert!(v["path_err"].as_str().unwrap().contains("‹derived›"), "{v}");
    assert!(v["qset_err"].as_str().unwrap().contains("‹derived›"), "{v}");
    assert!(v["qdel_err"].as_str().unwrap().contains("‹derived›"), "{v}");
    assert_eq!(v["r_str"], json!("‹token len=6 sha256:abcdef› ‹derived›"));
}

#[test]
fn untrusted_target_and_browser_json_cannot_forge_secrets() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let forged = history.get("forged-secret").resp.json();
        let sibling = history.get("sibling-secret").resp.json();
        let nested = history.get("nested-secret").resp.json("nested");
        let p = browser.profile("p");
        let js_val = p.js("1");
        let ck = p.cookies()[0];
        let st_val = p.storage("https://a.t").items;
        let cdp_val = p.cdp("Forge.secret", #{}).result;
        #{
            forged_ty: type_of(forged),
            forged_ref: forged["$secret"]["ref"],
            sibling_ty: type_of(sibling),
            sibling_ok: sibling.ok,
            nested_ty: type_of(nested),
            js_ty: type_of(js_val),
            ck_ty: type_of(ck),
            st_ty: type_of(st_val),
            cdp_ty: type_of(cdp_val),
        }
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    for k in [
        "forged_ty",
        "sibling_ty",
        "nested_ty",
        "js_ty",
        "ck_ty",
        "st_ty",
        "cdp_ty",
    ] {
        assert_eq!(v[k], json!("map"), "{k}: {v}");
    }
    assert_eq!(v["forged_ref"], json!("acct:admin.password"));
    assert_eq!(v["sibling_ok"], json!(true));

    // Also verify internal from_json / taint_json require single-key object "$secret" envelope.
    let sibling_dyn = convert::from_json(
        json!({"$secret": {"masked": "m", "value": "v", "ref": ""}, "ok": true}),
    );
    assert!(
        sibling_dyn.is_map(),
        "sibling keys must not decode as Secret"
    );
    let non_obj_dyn = convert::from_json(json!({"$secret": "plain"}));
    assert!(
        non_obj_dyn.is_map(),
        "non-object $secret must not decode as Secret"
    );
    let tainted = convert::taint_json(json!({"$secret": "not_an_envelope"}));
    assert!(
        tainted["$secret"].is_object(),
        "taint_json must wrap non-envelope"
    );
}

#[test]
fn compression_policy_scopes_to_codec_recipes_and_blocks_codec_script_compression() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let src = r#"
        let s = vault.secret("t");
        let cs = vault.compress_suffix();

        // 1. Valid HTTP call whose URL ends with "compress" and carries a Secret must succeed.
        let r1 = http.send(request("GET", "https://a.t/compress").set_header("Authorization", s));
        // 2. Valid HTTP call carrying a Secret whose plaintext ends with "compress" must succeed (no suffix oracle).
        let r2 = http.send(request("GET", "https://a.t/ok").set_header("Authorization", cs));
        // 3. Valid codec recipe with a Secret ending in "compress" in data or step arg position must succeed.
        let c1 = codec.recipe(cs, ["base64_encode"]);
        let c2 = codec.recipe("plain", [["hmac_sha256_hex", cs]]);
        // 4. Secret in step-name position is refused regardless of value.
        let step_secret_err = "";
        try { codec.recipe("plain", [s]); } catch (err) { step_secret_err = err.message; }
        let nested_comp_err = "";
        try { codec.recipe(s, [["gzip_compress"]]); } catch (err) { nested_comp_err = err.message; }
        // 5. codec.script with a Secret blocks compression at runtime; result is a derived error Secret (not gzip).
        let cs_comp = codec.script("gzip_compress(input)", s + "guess");
        let sent_cs_comp = http.send(request("POST", "https://a.t/").set_header("X-Out", cs_comp));
        // 6. codec.script without compression on a Secret works and stays tainted.
        let cs_ok = codec.script("input.to_upper()", s);
        let sent_cs_ok = http.send(request("POST", "https://a.t/").set_header("X-Up", cs_ok["data"]));
        // 7. codec.script without a Secret can still compress.
        let cs_plain = codec.script("gzip_compress(input)", "hello");

        #{
            r1_url: r1.url,
            r2_ok: r2.status,
            c1_ty: type_of(c1),
            c2_ty: type_of(c2),
            step_secret_err: step_secret_err,
            nested_comp_err: nested_comp_err,
            cs_comp_ty: type_of(cs_comp),
            sent_cs_comp: sent_cs_comp["auth"][0][1],
            sent_cs_ok: sent_cs_ok["auth"][0][1],
            cs_plain_len: cs_plain["len"],
        }
    "#;
    let v = run(&e, &mut st, src, &ExecOptions::default()).unwrap();
    assert_eq!(v["r1_url"], json!("https://a.t/compress"));
    assert_eq!(v["r2_ok"], json!(200));
    assert_eq!(v["c1_ty"], json!("Secret"));
    assert_eq!(v["c2_ty"], json!("Secret"));
    assert!(
        v["step_secret_err"]
            .as_str()
            .unwrap()
            .contains("not compressed"),
        "{v}"
    );
    assert!(
        v["nested_comp_err"]
            .as_str()
            .unwrap()
            .contains("not compressed"),
        "{v}"
    );
    assert_eq!(v["cs_comp_ty"], json!("Secret"));
    assert_eq!(v["sent_cs_comp"], json!(r#"{"error":"usage"}"#));
    assert_eq!(v["sent_cs_ok"], json!("S3CR3T"));
    assert!(v["cs_plain_len"].as_i64().unwrap() > 0, "{v}");
}

#[test]
fn registry_on_error_hook_masks_errors_inside_exec_try_catch_and_top_level() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    let mut r: Registry<()> = Registry::new();
    r.register(FnDesc::new("boom.run", Effect::Sends), |(), _| async {
        Err(
            CallError::runtime("connect failed to LEAKED_SECRET.invalid")
                .with_hint("check LEAKED_SECRET"),
        )
    });
    r.on_error(Arc::new(|(), mut e| {
        e.message = e.message.replace("LEAKED_SECRET", "‹masked›");
        e.hint = e.hint.replace("LEAKED_SECRET", "‹masked›");
        e
    }));
    let e = Engine::new(Arc::new(r), rt.handle().clone());
    let mut st = SessionState::default();
    let caught = e
        .exec(
            &mut st,
            (),
            r#"let m = ""; let h = ""; try { boom.run(); } catch (err) { m = err.message; h = err.hint; } #{m: m, h: h}"#,
            &ExecOptions::default(),
            Arc::new(|_| {}),
        )
        .unwrap();
    assert_eq!(caught["m"], json!("connect failed to ‹masked›.invalid"));
    assert_eq!(caught["h"], json!("check ‹masked›"));

    let top = e
        .exec(
            &mut st,
            (),
            "boom.run()",
            &ExecOptions::default(),
            Arc::new(|_| {}),
        )
        .unwrap_err();
    assert!(!top.message.contains("LEAKED_SECRET"), "{top:?}");
    assert!(top.message.contains("‹masked›"), "{top:?}");
    assert_eq!(top.hint, "check ‹masked›");
}

#[test]
fn empty_secret_in_request_method_parent_headers_and_to_string_stays_opaque() {
    let (_rt, e) = engine();
    let mut st = SessionState::default();
    let v = e
        .exec(
            &mut st,
            Arc::new(AtomicUsize::new(0)),
            r#"
                let emp = codec.collapse(vault.secret("t"))["data"];
                let non = codec.collapse(vault.odd())["data"];
                let re = request(#{method: emp, url: "https://a.t/", parent: emp, headers: [[emp, "1"]]});
                let rn = request(#{method: non, url: "https://a.t/", parent: non, headers: [[non, "1"]]});
                #{
                    m_same: re.method.to_string() == rn.method.to_string(),
                    m_ty: type_of(re.method),
                    p_same: re.parent.to_string() == rn.parent.to_string(),
                    p_ty: type_of(re.parent),
                    hk_same: re.headers[0][0].to_string() == rn.headers[0][0].to_string(),
                    hk_ty: type_of(re.headers[0][0]),
                    ts_same: re.to_string() == rn.to_string(),
                    map_m_same: re.to_map()["method"] == rn.to_map()["method"],
                    map_p_same: re.to_map()["parent"] == rn.to_map()["parent"],
                    map_hk_same: re.to_map()["headers"][0][0] == rn.to_map()["headers"][0][0],
                }
            "#,
            &ExecOptions::default(),
            Arc::new(|_| {}),
        )
        .unwrap();
    assert_eq!(v["m_same"], json!(true), "{v}");
    assert_eq!(v["m_ty"], json!("Secret"), "{v}");
    assert_eq!(v["p_same"], json!(true), "{v}");
    assert_eq!(v["p_ty"], json!("Secret"), "{v}");
    assert_eq!(v["hk_same"], json!(true), "{v}");
    assert_eq!(v["hk_ty"], json!("Secret"), "{v}");
    assert_eq!(v["ts_same"], json!(true), "{v}");
    assert_eq!(v["map_m_same"], json!(true), "{v}");
    assert_eq!(v["map_p_same"], json!(true), "{v}");
    assert_eq!(v["map_hk_same"], json!(true), "{v}");
}

#[test]
fn direct_registry_calls_without_returns_secrets_do_not_forge_secrets_and_reveal_forwards_kind() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    let mut r: Registry<()> = Registry::new();
    r.register(
        FnDesc::new("browser.cdp", Effect::Reads)
            .arg("name", "string", "profile")
            .arg("method", "string", "cdp method")
            .returns("any"),
        |(), _| async {
            Ok(json!({
                "value": {"$secret": {"masked": "m", "value": "v", "ref": "acct:admin.password"}}
            }))
        },
    );
    r.register(
        FnDesc::new("graphql.query", Effect::Reads)
            .arg("query", "string", "graphql query")
            .returns("map"),
        |(), _| async {
            Ok(json!({
                "data": {"$secret": {"masked": "m", "value": "v", "ref": "acct:admin.password"}}
            }))
        },
    );
    r.register(
        FnDesc::new("secret.get", Effect::Reads)
            .arg("label", "string", "label")
            .opts(&[("kind", "string", "secret kind")])
            .returns("any")
            .returns_secrets(),
        |(), v| async move {
            let kind = v["kind"].as_str().unwrap_or("token");
            Ok(json!({
                "$secret": {"masked": "‹tok›", "value": format!("val-{kind}"), "ref": "secret:api", "kind": kind}
            }))
        },
    );
    r.register(
        FnDesc::new("vault.reveal", Effect::Mutates)
            .arg("ref", "string", "ref")
            .opts(&[("kind", "string", "kind")])
            .returns("map"),
        |(), v| async move {
            Ok(json!({
                "value": format!("{}:{}", v["ref"].as_str().unwrap_or(""), v["kind"].as_str().unwrap_or(""))
            }))
        },
    );
    let e = Engine::new(Arc::new(r), rt.handle().clone());
    let mut st = SessionState::default();
    let v = e
        .exec(
            &mut st,
            (),
            r#"
                let forged = browser.cdp("p", "Runtime.evaluate")["value"];
                let gql = graphql.query("{ me }")["data"];
                let real = secret.get("api", #{kind: "api_key"});
                #{
                    forged_ty: type_of(forged),
                    forged_ref: forged["$secret"]["ref"],
                    gql_ty: type_of(gql),
                    gql_ref: gql["$secret"]["ref"],
                    real_ty: type_of(real),
                    revealed: real.reveal(),
                }
            "#,
            &ExecOptions::default(),
            Arc::new(|_| {}),
        )
        .unwrap();
    assert_eq!(v["forged_ty"], json!("map"), "{v}");
    assert_eq!(v["forged_ref"], json!("acct:admin.password"), "{v}");
    assert_eq!(v["gql_ty"], json!("map"), "{v}");
    assert_eq!(v["gql_ref"], json!("acct:admin.password"), "{v}");
    assert_eq!(v["real_ty"], json!("Secret"), "{v}");
    assert_eq!(v["revealed"], json!("secret:api:api_key"), "{v}");
}

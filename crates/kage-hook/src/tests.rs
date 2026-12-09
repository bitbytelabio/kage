use std::assert_matches;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::{CompileError, Program, Request, Response, RunError, WsMessage};

fn request() -> Request {
    Request {
        scheme: "https".to_owned(),
        host: "example.test".to_owned(),
        port: "443".to_owned(),
        method: "GET".to_owned(),
        path: "/api".to_owned(),
        raw_query: "a=1".to_owned(),
        headers: BTreeMap::from([("Content-Type".to_owned(), vec!["text/plain".to_owned()])]),
        body: b"original".to_vec(),
    }
}

fn response() -> Response {
    Response {
        status: 200,
        headers: BTreeMap::from([("Server".to_owned(), vec!["origin".to_owned()])]),
        body: b"{\"ok\":true}".to_vec(),
    }
}

fn run_req(src: &str) -> (Result<(), RunError>, Request) {
    let prog = Program::compile("request", src.as_bytes()).expect("compiles");
    let mut req = request();
    let out = prog.run_request(&mut req, None);
    (out, req)
}

#[test]
fn request_hook_sets_header_and_replaces_body() {
    let (out, req) = run_req(
        r#"
        fn on_request(req) {
            req.set_header("x-hook", "applied");
            req.add_header("X-HOOK", "twice");
            req.del_header("content-type");
            req.method = "POST";
            req.body_text = req.body_text + "+tail";
        }
        "#,
    );
    out.expect("runs");
    assert_eq!(req.method, "POST");
    assert_eq!(req.body, b"original+tail");
    assert_eq!(
        req.headers,
        BTreeMap::from([(
            "X-Hook".to_owned(),
            vec!["applied".to_owned(), "twice".to_owned()]
        )])
    );
}

#[test]
fn response_hook_sets_status_and_reads_request() {
    let prog = Program::compile(
        "response",
        br#"
        fn on_response(req, resp) {
            if req.get_header("Content-Type") == "text/plain" && resp.get_header("x-none") == () {
                resp.status = 418;
                resp.body = json_encode(#{ host: req.host, ok: json_decode(resp.body_text).ok });
            }
        }
        "#,
    )
    .expect("compiles");
    let mut resp = response();
    prog.run_response(&request(), &mut resp, None)
        .expect("runs");
    assert_eq!(resp.status, 418);
    assert_eq!(resp.body, br#"{"host":"example.test","ok":true}"#);
}

#[test]
fn target_write_is_forbidden_even_when_caught() {
    for src in [
        "fn on_request(req) { req.host = \"evil.test\"; }",
        "fn on_request(req) { try { req.port = \"1\"; } catch { } req.set_header(\"X\", \"1\"); }",
    ] {
        let (out, req) = run_req(src);
        assert_matches!(out, Err(RunError::ForbiddenMutation(_)), "{src}");
        assert_eq!(req, request(), "a failed run leaves the request unchanged");
    }
}

#[test]
fn request_is_read_only_in_response_phase() {
    let prog = Program::compile(
        "response",
        b"fn on_response(req, resp) { resp.status = 201; req.set_header(\"X\", \"1\"); }",
    )
    .expect("compiles");
    let mut resp = response();
    let out = prog.run_response(&request(), &mut resp, None);
    assert_matches!(out, Err(RunError::ForbiddenMutation(_)));
    assert_eq!(resp, response());
}

#[test]
fn thrown_error_fails_open() {
    let (out, req) = run_req(r#"fn on_request(req) { req.method = "PUT"; throw "nope"; }"#);
    let err = out.expect_err("throws");
    assert_eq!(err.class(), "hook_error");
    assert!(err.to_string().contains("nope"), "{err}");
    assert_eq!(req, request());
}

#[test]
fn limits_map_to_run_errors() {
    let cases = [
        ("fn on_request(req) { loop {} }", RunError::StepLimit),
        (
            "fn spin() { loop {} } fn on_request(req) { try { spin(); } catch { } }",
            RunError::StepLimit,
        ),
        (
            "fn down(n) { down(n + 1) } fn on_request(req) { down(0); }",
            RunError::CallDepth,
        ),
        (
            r#"fn on_request(req) { let s = "x"; loop { s += s; } }"#,
            RunError::MemoryLimit,
        ),
    ];
    for (src, want) in cases {
        let (out, _) = run_req(src);
        assert_eq!(out, Err(want), "{src}");
    }
}

#[test]
fn passed_deadline_times_out() {
    let prog = Program::compile("request", b"fn on_request(req) { loop {} }").expect("compiles");
    let deadline = Instant::now().checked_sub(Duration::from_millis(1));
    let out = prog.run_request(&mut request(), deadline);
    assert_eq!(out, Err(RunError::Timeout));
}

#[test]
fn compile_errors() {
    let cases: [(&str, &[u8], CompileError); 4] = [
        (
            "connect",
            b"fn on_request(req) {}",
            CompileError::InvalidPhase("connect".to_owned()),
        ),
        ("request", b"", CompileError::SourceLength),
        (
            "request",
            b"fn on_response(req, resp) {}",
            CompileError::MissingEntry {
                phase: "request",
                entry: "on_request",
            },
        ),
        (
            "response",
            b"fn on_response(resp) {}",
            CompileError::EntryArity {
                entry: "on_response",
                params: 2,
            },
        ),
    ];
    for (phase, src, want) in cases {
        assert_eq!(Program::compile(phase, src).map(drop), Err(want));
    }
    let eval = Program::compile("request", b"fn on_request(req) { eval(\"1\") }");
    assert_matches!(eval, Err(CompileError::Syntax { .. }));
}

#[test]
fn syntax_error_reports_position() {
    let err = Program::compile("request", b"fn on_request(req) {\n    let x = ;\n}")
        .expect_err("syntax error");
    let CompileError::Syntax { line, column, .. } = err else {
        panic!("{err:?}");
    };
    assert_eq!((line, column), (2, 13));
    assert!(err.to_string().ends_with("(line 2, column 13)"), "{err}");
}

#[test]
fn stdlib_functions() {
    let (out, req) = run_req(
        r#"
        fn on_request(req) {
            let q = query_parse(req.raw_query + "&b=x+y&a=2");
            req.raw_query = query_encode(#{ a: q.a, b: q.b, c: () });
            req.path = regex_replace_all("/(\\w+)", req.path, "/v2/$1");
            req.set_header("X-Find", regex_find("\\d+", "ab123c"));
            req.set_header("X-All", regex_find_all("\\d+", "a1b22c333").len().to_string());
            req.set_header("X-Match", `${regex_is_match("^GET$", req.method)}`);
            req.set_header("X-B64", base64_encode("hi?"));
            req.set_header("X-B64url", base64url_encode(base64_decode("aGk/")));
            req.set_header("X-Hex", hex_encode(hex_decode("ff00")));
            req.set_header("X-Url", url_encode("a b&c") + "|" + url_decode("a+b%26c"));
            req.set_header("X-Sha", sha256_hex(""));
            req.set_header("X-Hmac", hmac_sha256_hex("key", "The quick brown fox jumps over the lazy dog"));
            let bad = "";
            try { url_decode("%zz"); } catch (e) { bad = "threw"; }
            req.set_header("X-Bad", bad);
        }
        "#,
    );
    out.expect("runs");
    let header = |name: &str| req.headers[name][0].clone();
    assert_eq!(req.raw_query, "a=1&a=2&b=x+y");
    assert_eq!(req.path, "/v2/api");
    assert_eq!(header("X-Find"), "123");
    assert_eq!(header("X-All"), "3");
    assert_eq!(header("X-Match"), "true");
    assert_eq!(header("X-B64"), "aGk/");
    assert_eq!(header("X-B64url"), "aGk_");
    assert_eq!(header("X-Hex"), "ff00");
    assert_eq!(header("X-Url"), "a+b%26c|a b&c");
    assert_eq!(
        header("X-Sha"),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        header("X-Hmac"),
        "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
    );
    assert_eq!(header("X-Bad"), "threw");
}

#[test]
fn crypto_functions() {
    let (out, req) = run_req(
        r#"
        fn on_request(req) {
            req.set_header("X-Md5", md5_hex(""));
            req.set_header("X-Sha1", sha1_hex(""));
            req.set_header("X-Hmac1", hmac_sha1_hex("key", "The quick brown fox jumps over the lazy dog"));
            req.set_header("X-Totp", totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", #{ time: 59, digits: 8 }));
            let key = hex_decode("2b7e151628aed2a6abf7158809cf4f3c");
            let iv = hex_decode("000102030405060708090a0b0c0d0e0f");
            let pt = hex_decode("6bc1bee22e409f96e93d7e117393172a");
            let ct = aes_cbc_encrypt(key, iv, pt);
            req.set_header("X-Cbc", hex_encode(ct));
            req.set_header("X-Cbc-Back", hex_encode(aes_cbc_decrypt(key, iv, ct)));
            let nonce = random_bytes(12);
            let sealed = aes_gcm_encrypt(key, nonce, "secret", "aad");
            req.set_header("X-Gcm", aes_gcm_decrypt(key, nonce, sealed, "aad").as_string());
            sealed[0] = sealed[0] ^ 1;
            let gcm_bad = "";
            try { aes_gcm_decrypt(key, nonce, sealed, "aad"); } catch (e) { gcm_bad = e; }
            req.set_header("X-Gcm-Bad", gcm_bad);
            let t = jwt_sign(#{ alg: "HS256", typ: "JWT" }, #{ sub: "1" }, "k");
            let d = jwt_decode(t);
            req.set_header("X-Jwt-Sub", d.payload.sub);
            req.set_header("X-Jwt-Sig", `${d.signature == hmac_sha256("k", d.signing_input)}`);
            req.set_header("X-Jwt-None", `${jwt_sign(#{ alg: "none" }, #{ sub: "1" }, "").ends_with(".")}`);
            let rs = "";
            try { jwt_sign(#{ alg: "RS256" }, #{}, "k"); } catch (e) { rs = e; }
            req.set_header("X-Jwt-Rs", rs);
            req.set_header("X-B32", base32_decode(base32_encode("hello")).as_string());
            req.set_header("X-Rand", random_bytes(16).len().to_string());
        }
        "#,
    );
    out.expect("runs");
    let header = |name: &str| req.headers[name][0].clone();
    assert_eq!(header("X-Md5"), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(header("X-Sha1"), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(header("X-Hmac1"), "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9");
    assert_eq!(header("X-Totp"), "94287082");
    assert!(header("X-Cbc").starts_with("7649abac8119b246cee98e9b12e9197d"));
    assert_eq!(header("X-Cbc-Back"), "6bc1bee22e409f96e93d7e117393172a");
    assert_eq!(header("X-Gcm"), "secret");
    assert_eq!(header("X-Gcm-Bad"), "aes_gcm_decrypt: authentication failed");
    assert_eq!(header("X-Jwt-Sub"), "1");
    assert_eq!(header("X-Jwt-Sig"), "true");
    assert_eq!(header("X-Jwt-None"), "true");
    assert!(header("X-Jwt-Rs").starts_with("jwt_sign: unsupported alg RS256"));
    assert_eq!(header("X-B32"), "hello");
    assert_eq!(header("X-Rand"), "16");
}

#[test]
fn top_level_statements_never_run() {
    let (out, req) = run_req("throw \"at load\"; fn on_request(req) { req.method = \"HEAD\"; }");
    out.expect("runs");
    assert_eq!(req.method, "HEAD");
}

#[test]
fn native_stdlib_and_headers_enforce_memory_limits() {
    // 1. regex_replace_all expansion bomb must throw instead of OOMing.
    let (res, _) = run_req(
        r#"
        fn on_request(req) {
            let s = "a";
            for i in 0..16 { s += s; } // 64 KiB
            let rep = "$0";
            for i in 0..10 { rep += rep; } // 1024x "$0" -> 64 MiB
            regex_replace_all(".+", s, rep);
        }
        "#,
    );
    assert!(res.is_err(), "regex_replace_all bomb must fail");

    // 2. regex_captures_all huge capture count must throw.
    let (res, _) = run_req(
        r#"
        fn on_request(req) {
            let s = "a";
            for i in 0..15 { s += s; } // 32 KiB
            regex_captures_all("(a)", s);
        }
        "#,
    );
    assert!(res.is_err(), "regex_captures_all bomb must fail");

    // 3. json_encode refcounted array bomb must throw.
    let (res, _) = run_req(
        r#"
        fn on_request(req) {
            let s = "a";
            for i in 0..16 { s += s; } // 64 KiB
            let a = [];
            for i in 0..32 { a.push(s); } // 2 MiB JSON
            json_encode(a);
        }
        "#,
    );
    assert!(res.is_err(), "json_encode bomb must fail");

    // 4. query_encode bomb must throw.
    let (res, _) = run_req(
        r#"
        fn on_request(req) {
            let s = "a";
            for i in 0..16 { s += s; } // 64 KiB
            let a = [];
            for i in 0..32 { a.push(s); }
            query_encode(#{ k: a });
        }
        "#,
    );
    assert!(res.is_err(), "query_encode bomb must fail");

    // 5. add_header memory bomb must throw.
    let (res, _) = run_req(
        r#"
        fn on_request(req) {
            let s = "a";
            for i in 0..16 { s += s; } // 64 KiB
            for i in 0..32 { req.add_header("X-Pad", s); }
        }
        "#,
    );
    assert!(res.is_err(), "add_header bomb must fail");
}

#[test]
fn ws_message_hook() {
    let run = |src: &str, from_client: bool, body: &[u8]| {
        let prog = Program::compile("ws_message", src.as_bytes()).expect("compiles");
        let mut msg = WsMessage {
            from_client,
            binary: false,
            body: body.to_vec(),
            dropped: false,
        };
        let out = prog.run_ws_message(&request(), &mut msg, None);
        (out, msg)
    };
    // Rhai's `replace` edits the string in place and returns `()`.
    let rewrite = r#"fn on_ws_message(req, msg) { let t = msg.body_text; t.replace("ping", "pong"); msg.body_text = t; }"#;
    let (out, msg) = run(rewrite, true, b"ping!");
    out.expect("runs");
    assert_eq!(msg.body, b"pong!");
    assert!(!msg.dropped);

    let drop_s2c = r#"fn on_ws_message(req, msg) { if msg.direction == "s2c" && msg.kind == "text" { msg.drop(); } }"#;
    let (out, msg) = run(drop_s2c, false, b"x");
    out.expect("runs");
    assert!(msg.dropped);
    let (out, msg) = run(drop_s2c, true, b"x");
    out.expect("runs");
    assert!(!msg.dropped);

    let (out, msg) = run(
        r#"fn on_ws_message(req, msg) { msg.body_text = "changed"; req.method = "POST"; }"#,
        true,
        b"x",
    );
    assert_matches!(out, Err(RunError::ForbiddenMutation(ref d)) if d.contains("ws_message phase"));
    assert_eq!(msg.body, b"x", "a failed run leaves the message unchanged");

    assert_matches!(
        Program::compile("ws_message", b"fn on_request(req) {}"),
        Err(CompileError::MissingEntry { .. })
    );
}

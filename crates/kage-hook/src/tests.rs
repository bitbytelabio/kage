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
    assert_eq!(
        header("X-Hmac1"),
        "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9"
    );
    assert_eq!(header("X-Totp"), "94287082");
    assert!(header("X-Cbc").starts_with("7649abac8119b246cee98e9b12e9197d"));
    assert_eq!(header("X-Cbc-Back"), "6bc1bee22e409f96e93d7e117393172a");
    assert_eq!(header("X-Gcm"), "secret");
    assert_eq!(
        header("X-Gcm-Bad"),
        "aes_gcm_decrypt: authentication failed"
    );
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

#[test]
fn codec_functions() {
    let (out, req) = run_req(
        r#"
        fn on_request(req) {
            req.set_header("X-Hex-Sep", hex_encode("AB", ":"));
            req.set_header("X-Hex-Lenient", hex_decode("0x41, 0x42").as_string() + "|" + hex_decode("\\x41\\x42").as_string());
            req.set_header("X-Bin", binary_encode("A") + "|" + binary_decode("01000001 01000010").as_string());
            req.set_header("X-Oct", octal_encode("AB") + "|" + decimal_encode("AB", ","));
            req.set_header("X-Oct-Dec", octal_decode("\\101\\102").as_string() + "|" + decimal_decode("65,66").as_string());
            req.set_header("X-B32hex", base32hex_encode("hello"));
            req.set_header("X-B58", base58_encode("Hello World!") + "|" + base58_encode(hex_decode("0000287fb4cd")) + "|" + base58_decode("11233QC4").hex_encode());
            let b62 = base62_encode("Hello World!");
            req.set_header("X-B62", b62 + "|" + base62_decode(b62).as_string());
            req.set_header("X-B85", base85_encode("Hello World!") + "|" + base85_decode("<~87cURD]i,\"Ebo80~>").as_string() + "|" + base85_encode(hex_decode("000000006162")));
            req.set_header("X-Pct", url_encode_all("a b") + "|" + percent_encode("a b&c~") + "|" + percent_decode("a+b%26").as_string());
            req.set_header("X-Html", html_encode("<a href='x'>&\""));
            req.set_header("X-Html-All", html_encode_all("<a") + "|" + html_encode_all("<a", "dec"));
            req.set_header("X-Html-Dec", `${html_decode("&lt;b&gt;&#x41;&#66;&copy;") == "<b>AB©"}`);
            req.set_header("X-Uni", unicode_escape("é<") + "|" + unicode_escape_all("<😀", "%u"));
            req.set_header("X-Uni-Dec", `${unicode_unescape("\\u003cb\\u003e %u003c \\ud83d\\ude00 \\u{1F600}") == "<b> < 😀 😀"}`);
            req.set_header("X-Str-Esc", string_escape("a\n\"b\""));
            req.set_header("X-Str-Unesc", `${string_unescape("a\\x41\\n\\u0042\\q") == "aA\nBq"}`);
            let s = "t\tq'\\ \x01";
            req.set_header("X-Str-Rt", `${string_unescape(string_escape(s)) == s}`);
            req.set_header("X-Puny", punycode_encode("bücher.example") + "|" + `${punycode_decode("xn--bcher-kva.example") == "bücher.example"}`);
            req.set_header("X-Utf16", base64_encode(text_encode("whoami", "utf-16le")));
            req.set_header("X-Sjis", text_encode("テスト", "shift_jis").hex_encode() + "|" + `${text_decode(hex_decode("836583588367"), "shift_jis") == "テスト"}`);
            req.set_header("X-Latin", text_encode("é", "latin1").hex_encode() + "|" + text_encode("€", "windows-1252").hex_encode());
            let threw = 0;
            try { text_encode("€", "latin1"); } catch { threw += 1; }
            try { text_encode("x", "nope"); } catch { threw += 1; }
            try { base58_decode("0"); } catch { threw += 1; }
            try { binary_decode("0101"); } catch { threw += 1; }
            req.set_header("X-Threw", `${threw}`);
            req.set_header("X-Rot", rot13("Hello, World!") + "|" + rot47("Hello, World!"));
            req.set_header("X-B64-Lenient", base64_decode("aGk").as_string() + base64_decode("aG\nk=").as_string() + base64_decode(to_blob("aGk=")).as_string());
            req.set_header("X-Json-Blob", `${json_decode(to_blob("{\"a\":1}")).a}`);
        }
        "#,
    );
    out.expect("runs");
    let header = |name: &str| req.headers[name][0].clone();
    assert_eq!(header("X-Hex-Sep"), "41:42");
    assert_eq!(header("X-Hex-Lenient"), "AB|AB");
    assert_eq!(header("X-Bin"), "01000001|AB");
    assert_eq!(header("X-Oct"), "101 102|65,66");
    assert_eq!(header("X-Oct-Dec"), "AB|AB");
    assert_eq!(header("X-B32hex"), "D1IMOR3F");
    assert_eq!(header("X-B58"), "2NEpo7TZRRrLZSi2U|11233QC4|0000287fb4cd");
    assert_eq!(header("X-B62"), "T8dgcjRGkZ3aysdN|Hello World!");
    assert_eq!(header("X-B85"), "87cURD]i,\"Ebo80|Hello World!|z@:B");
    assert_eq!(header("X-Pct"), "%61%20%62|a%20b%26c~|a+b&");
    assert_eq!(header("X-Html"), "&lt;a href=&#x27;x&#x27;&gt;&amp;&quot;");
    assert_eq!(header("X-Html-All"), "&#x3c;&#x61;|&#60;&#97;");
    assert_eq!(header("X-Html-Dec"), "true");
    assert_eq!(header("X-Uni"), "\\u00e9<|%u003c%ud83d%ude00");
    assert_eq!(header("X-Uni-Dec"), "true");
    assert_eq!(header("X-Str-Esc"), "a\\n\\\"b\\\"");
    assert_eq!(header("X-Str-Unesc"), "true");
    assert_eq!(header("X-Str-Rt"), "true");
    assert_eq!(header("X-Puny"), "xn--bcher-kva.example|true");
    assert_eq!(header("X-Utf16"), "dwBoAG8AYQBtAGkA");
    assert_eq!(header("X-Sjis"), "836583588367|true");
    assert_eq!(header("X-Latin"), "e9|80");
    assert_eq!(header("X-Threw"), "4");
    assert_eq!(header("X-Rot"), "Uryyb, Jbeyq!|w6==@[ (@C=5P");
    assert_eq!(header("X-B64-Lenient"), "hihihi");
    assert_eq!(header("X-Json-Blob"), "1");
}

#[test]
fn compress_functions() {
    let (out, req) = run_req(
        r#"
        fn on_request(req) {
            req.set_header("X-Zlib", zlib_decompress(base64_decode("eJzLSM3JyQcABiwCFQ==")).as_string());
            req.set_header("X-Deflate", deflate_decompress(base64_decode("y0jNyckHAA==")).as_string());
            req.set_header("X-Gzip", gzip_decompress(base64_decode("H4sIAAAAAAAA/8tIzcnJBwCGphA2BQAAAA==")).as_string());
            req.set_header("X-Brotli", brotli_decompress(hex_decode("0f028068656c6c6f03")).as_string());
            req.set_header("X-Zstd", zstd_decompress(hex_decode("28b52ffd045829000068656c6c6fa36d9f88")).as_string());
            let s = "hello hello hello";
            req.set_header("X-Round", `${gzip_decompress(gzip_compress(s)).as_string() == s && zlib_decompress(zlib_compress(s)).as_string() == s && deflate_decompress(deflate_compress(s)).as_string() == s && zstd_decompress(zstd_compress(s)).as_string() == s}`);
            let bad = "";
            try { zlib_decompress("not zlib"); } catch (e) { bad = "threw"; }
            req.set_header("X-Bad", bad);
        }
        "#,
    );
    out.expect("runs");
    let header = |name: &str| req.headers[name][0].clone();
    for name in ["X-Zlib", "X-Deflate", "X-Gzip", "X-Brotli", "X-Zstd"] {
        assert_eq!(header(name), "hello", "{name}");
    }
    assert_eq!(header("X-Round"), "true");
    assert_eq!(header("X-Bad"), "threw");

    use std::io::Write as _;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&vec![0u8; 2 << 20]).expect("compresses");
    let prog = Program::compile(
        "request",
        b"fn on_request(req) { gzip_decompress(req.body); }",
    )
    .expect("compiles");
    let mut req = request();
    req.body = enc.finish().expect("compresses");
    let out = prog.run_request(&mut req, None);
    assert_matches!(
        out,
        Err(RunError::Hook(ref msg)) if msg.contains("gzip_decompress: output exceeds 1048576 bytes")
    );
}

#[test]
fn hash_and_cipher_additions() {
    let (out, req) = run_req(
        r#"
        fn on_request(req) {
            req.set_header("X-Md4", hash("abc", "md4").hex_encode());
            req.set_header("X-Sha224", hash("abc", "SHA-224").hex_encode());
            req.set_header("X-Sha512-256", hash("abc", "sha512/256").hex_encode());
            req.set_header("X-Sha3", hash("abc", "sha3-256").hex_encode());
            req.set_header("X-Keccak", hash("", "keccak256").hex_encode());
            req.set_header("X-Ripemd", hash("abc", "ripemd160").hex_encode());
            req.set_header("X-Blake2s", hash("abc", "blake2s").hex_encode());
            req.set_header("X-Crc", hash("123456789", "crc32").hex_encode() + "|" + hash("Wikipedia", "adler32").hex_encode());
            req.set_header("X-Same", `${hash("abc", "sha256") == sha256("abc")}`);
            let fox = "The quick brown fox jumps over the lazy dog";
            req.set_header("X-Hmac-Md5", hmac("key", fox, "md5").hex_encode());
            req.set_header("X-Hmac-384", hmac("key", fox, "sha384").hex_encode());
            let bad_alg = "";
            try { hash("x", "nope"); } catch (e) { bad_alg = e; }
            req.set_header("X-Bad-Alg", bad_alg);
            let k = hex_decode("2b7e151628aed2a6abf7158809cf4f3c");
            let pt = hex_decode("6bc1bee22e409f96e93d7e117393172a");
            let ct = aes_ecb_encrypt(k, pt);
            req.set_header("X-Ecb", ct.hex_encode() + "|" + aes_ecb_decrypt(k, ct).hex_encode());
            let ctr_iv = hex_decode("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
            let ct = aes_ctr_encrypt(k, ctr_iv, pt);
            req.set_header("X-Ctr", ct.hex_encode() + "|" + aes_ctr_decrypt(k, ctr_iv, ct).hex_encode());
            let cfb_iv = hex_decode("000102030405060708090a0b0c0d0e0f");
            let ct = aes_cfb_encrypt(k, cfb_iv, pt);
            req.set_header("X-Cfb", ct.hex_encode() + "|" + aes_cfb_decrypt(k, cfb_iv, ct).hex_encode());
            let dk = hex_decode("133457799bbcdff1");
            let dpt = hex_decode("0123456789abcdef");
            let ct = des_ecb_encrypt(dk, dpt);
            req.set_header("X-Des-Ecb", ct.hex_encode() + "|" + des_ecb_decrypt(dk, ct).hex_encode());
            let k24 = "0123456789abcdefghijklmn";
            let iv8 = "12345678";
            req.set_header("X-3des", des_cbc_decrypt(k24, iv8, des_cbc_encrypt(k24, iv8, "secret")).as_string());
            req.set_header("X-Rc4", rc4("Key", "Plaintext").hex_encode());
            req.set_header("X-Xor", xor("key", "hello").hex_encode() + "|" + xor("key", xor("key", "hello")).as_string());
            let threw = 0;
            try { xor("", "a"); } catch { threw += 1; }
            try { aes_ecb_encrypt("short", "a"); } catch { threw += 1; }
            req.set_header("X-Threw", `${threw}`);
        }
        "#,
    );
    out.expect("runs");
    let header = |name: &str| req.headers[name][0].clone();
    assert_eq!(header("X-Md4"), "a448017aaf21d8525fc10ae87aa6729d");
    assert_eq!(
        header("X-Sha224"),
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
    );
    assert_eq!(
        header("X-Sha512-256"),
        "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"
    );
    assert_eq!(
        header("X-Sha3"),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    assert_eq!(
        header("X-Keccak"),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        header("X-Ripemd"),
        "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    );
    assert_eq!(
        header("X-Blake2s"),
        "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
    );
    assert_eq!(header("X-Crc"), "cbf43926|11e60398");
    assert_eq!(header("X-Same"), "true");
    assert_eq!(header("X-Hmac-Md5"), "80070713463e7749b90c2dc24911e275");
    assert_eq!(
        header("X-Hmac-384"),
        "d7f4727e2c0b39ae0f1e40cc96f60242d5b7801841cea6fc592c5d3e1ae50700582a96cf35e1e554995fe4e03381c237"
    );
    assert_eq!(header("X-Bad-Alg"), "hash: unsupported algorithm nope");
    let pt = "6bc1bee22e409f96e93d7e117393172a";
    let (ecb, ecb_back) = header("X-Ecb")
        .split_once('|')
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .expect("pair");
    assert!(ecb.starts_with("3ad77bb40d7a3660a89ecaf32466ef97"), "{ecb}");
    assert_eq!(ecb_back, pt);
    assert_eq!(
        header("X-Ctr"),
        format!("874d6191b620e3261bef6864990db6ce|{pt}")
    );
    assert_eq!(
        header("X-Cfb"),
        format!("3b3fd92eb72dad20333449f8e83cfb4a|{pt}")
    );
    let des = header("X-Des-Ecb");
    assert!(des.starts_with("85e813540f0ab405"), "{des}");
    assert!(des.ends_with("|0123456789abcdef"), "{des}");
    assert_eq!(header("X-3des"), "secret");
    assert_eq!(header("X-Rc4"), "bbf316e8d940af0ad3");
    assert_eq!(header("X-Xor"), "030015070a|hello");
    assert_eq!(header("X-Threw"), "2");
}

#[test]
fn bake_and_unbake() {
    let (out, req) = run_req(
        r##"
        fn shout(s) { s.to_upper() }
        fn on_request(req) {
            let r = ["base64_decode", "zlib_decompress", "as_string"];
            req.set_header("X-Bake", bake("eJzLSM3JyQcABiwCFQ==", r));
            req.set_header("X-Unbake", bake(unbake("hello", r), r));
            let r = [["xor", "k3y"], "base64_encode"];
            req.set_header("X-Xor", unbake(bake("secret", r), r).as_string());
            let key = hex_decode("2b7e151628aed2a6abf7158809cf4f3c");
            let iv = hex_decode("000102030405060708090a0b0c0d0e0f");
            let r = ["base64_decode", ["aes_cbc_decrypt", key, iv], "gzip_decompress", "as_string"];
            req.set_header("X-Cbc", bake(unbake("payload", r), r));
            req.set_header("X-Hash", `${bake("abc", [["hash", "sha256"], "hex_encode"]) == sha256_hex("abc")}`);
            req.set_header("X-Regex", bake("a1b22", [["regex_replace_all", "\\d+", "#"]]));
            req.set_header("X-Hmac", `${bake("k", [["hmac", "key", "sha256"], "hex_encode"]) == hmac_sha256_hex("key", "k")}`);
            req.set_header("X-Script", bake("hi", ["shout"]));
            req.set_header("X-Empty", bake("x", []));
            req.set_header("X-Ident", bake("hi", ["as_string"]) + "|" + bake(to_blob("hi"), ["to_blob", "as_string"]));
            let e1 = ""; let e2 = ""; let e3 = ""; let e4 = ""; let e5 = "";
            try { bake("x", ["nope"]); } catch (e) { e1 = e; }
            try { bake("!!", ["to_blob", "base64_decode"]); } catch (e) { e2 = e; }
            try { bake("x", [1]); } catch (e) { e3 = e; }
            try { unbake("x", ["sha256"]); } catch (e) { e4 = e; }
            try { bake("x", [["aes_cbc_decrypt", "k"]]); } catch (e) { e5 = e; }
            req.set_header("X-E1", e1);
            req.set_header("X-E2", e2);
            req.set_header("X-E3", e3);
            req.set_header("X-E4", e4);
            req.set_header("X-E5", e5);
        }
        "##,
    );
    out.expect("runs");
    let header = |name: &str| req.headers[name][0].clone();
    assert_eq!(header("X-Bake"), "hello");
    assert_eq!(header("X-Unbake"), "hello");
    assert_eq!(header("X-Xor"), "secret");
    assert_eq!(header("X-Cbc"), "payload");
    assert_eq!(header("X-Hash"), "true");
    assert_eq!(header("X-Regex"), "a#b#");
    assert_eq!(header("X-Hmac"), "true");
    assert_eq!(header("X-Script"), "HI");
    assert_eq!(header("X-Empty"), "x");
    assert_eq!(header("X-Ident"), "hi|hi");
    let e1 = header("X-E1");
    assert!(e1.starts_with("bake: step 1: unknown operation"), "{e1}");
    let e2 = header("X-E2");
    assert!(e2.starts_with("bake: step 2 (base64_decode):"), "{e2}");
    let e3 = header("X-E3");
    assert!(e3.starts_with("bake: step 1: expected"), "{e3}");
    assert_eq!(header("X-E4"), "unbake: step 1 (sha256) has no inverse");
    let e5 = header("X-E5");
    assert!(e5.contains("expected at least 2 argument(s)"), "{e5}");

    // A step that runs a recipe would nest without bound.
    let (out, req) = run_req(
        r#"
        fn nest(s) { bake(s, ["nest"]) }
        fn on_request(req) {
            let e = "";
            try { bake("x", ["nest"]); } catch (err) { e = err; }
            req.set_header("X-Nest", e);
            req.set_header("X-After", bake("x", ["base64_encode"]));
        }
        "#,
    );
    out.expect("runs");
    let nest = req.headers["X-Nest"][0].clone();
    assert!(nest.contains("bake: recipes cannot nest"), "{nest}");
    assert_eq!(
        req.headers["X-After"][0], "eA==",
        "an error clears the guard"
    );

    // Expanding steps hit the per-value size limit instead of growing without end.
    let (out, _) = run_req(
        r#"fn on_request(req) { bake("<", ["html_encode_all", "html_encode_all", "html_encode_all", "html_encode_all", "html_encode_all", "html_encode_all", "html_encode_all", "html_encode_all", "html_encode_all", "html_encode_all", "html_encode_all", "html_encode_all"]); }"#,
    );
    assert!(out.is_err(), "12 expanding steps must fail: {out:?}");

    let (out, _) = run_req(
        r#"fn on_request(req) { let s = "a"; for i in 0..17 { s += s; } bake(s, ["binary_encode"]); }"#,
    );
    assert_eq!(out, Err(RunError::MemoryLimit));

    // A long separator multiplies the output; it must fail before allocating it.
    let (out, _) = run_req(
        r#"fn on_request(req) { let s = "aaaaaaaaaaaaaaaa"; for i in 0..16 { s += s; } hex_encode(s, s); }"#,
    );
    assert_eq!(out, Err(RunError::MemoryLimit));
}

#[test]
fn smart_decode_layers() {
    let (out, req) = run_req(
        r#"
        fn on_request(req) {
            let src = "eyJ1c2VyIjoiYWRtaW4ifQ%3D%3D";
            let m = smart_decode(src);
            req.set_header("X-Url-B64", m.data + "|" + json_encode(m.recipe) + "|" + `${unbake(m.data, m.recipe) == src}`);
            let m = smart_decode("H4sIAAAAAAAA/6tWKi1OLVKyUkpMyc3MU6oFAN8xiy8QAAAA");
            req.set_header("X-Gzip", m.data + "|" + json_encode(m.recipe));
            let m = smart_decode("7b2275736572223a2261646d696e227d");
            req.set_header("X-Hex", m.data + "|" + json_encode(m.recipe));
            let m = smart_decode("&lt;b&gt;");
            req.set_header("X-Html", m.data + "|" + json_encode(m.recipe));
            let m = smart_decode("\\u003cb\\u003e");
            req.set_header("X-Uni", m.data + "|" + json_encode(m.recipe));
            let kept = [];
            for s in ["password", "d41d8cd98f00b204e9800998ecf8427e", "original", ""] {
                let m = smart_decode(s);
                if m.data == s && m.recipe.len() == 0 { kept.push(s); }
            }
            req.set_header("X-Kept", `${kept.len()}`);
        }
        "#,
    );
    out.expect("runs");
    let header = |name: &str| req.headers[name][0].clone();
    assert_eq!(
        header("X-Url-B64"),
        r#"{"user":"admin"}|["percent_decode","base64_decode"]|true"#
    );
    assert_eq!(
        header("X-Gzip"),
        r#"{"user":"admin"}|["base64_decode","gzip_decompress"]"#
    );
    assert_eq!(header("X-Hex"), r#"{"user":"admin"}|["hex_decode"]"#);
    assert_eq!(header("X-Html"), r#"<b>|["html_decode"]"#);
    assert_eq!(header("X-Uni"), r#"<b>|["unicode_unescape"]"#);
    assert_eq!(header("X-Kept"), "4");
}

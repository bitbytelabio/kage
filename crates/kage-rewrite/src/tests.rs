//! Unit tests of rule validation, matching and the engine.

use std::sync::Arc;

use regex::bytes::Regex;

use super::*;
use crate::matcher::{has_port, parse_status};
use crate::rule::SNAPSHOT_VALUE_MAX;

fn rule(id: i64, phase: &str, priority: i64, m: Matchers, actions: Vec<Action>) -> RewriteRule {
    RewriteRule {
        id,
        name: format!("r{id}"),
        enabled: true,
        phase: phase.to_owned(),
        priority,
        matchers: m,
        actions: Some(actions),
        note: String::new(),
    }
}

fn set_header(name: &str, value: &str) -> Action {
    Action {
        typ: ACTION_SET_HEADER.to_owned(),
        name: name.to_owned(),
        value: value.to_owned(),
        ..Action::default()
    }
}

fn request(method: &str, raw_url: &str, body: &str) -> Request {
    Request {
        method: method.to_owned(),
        url: raw_url.parse().unwrap_or_default(),
        header: Header::new(),
        body: body.as_bytes().to_vec(),
    }
}

fn input(req: Request) -> Input<'static> {
    Input {
        request: req,
        ..Input::default()
    }
}

#[test]
fn has_port_tells_ipv6_from_a_port() {
    for (hp, ok) in [
        ("example.com:8080", true),
        ("example.com:", true),
        ("10.0.0.1:80", true),
        ("[::1]:80", true),
        ("example.com", false),
        ("10.0.0.1", false),
        ("::1", false),
        ("2001:db8::1", false),
        ("[::1]", false),
        ("a:b:c", false),
    ] {
        assert_eq!(has_port(hp), ok, "{hp}");
    }
}

#[test]
fn path_query_rewrite_keeps_target_bytes() {
    let s = Set::compile(
        &[rule(
            1,
            PHASE_REQUEST,
            0,
            Matchers {
                host: "*.example".to_owned(),
                ..Matchers::default()
            },
            vec![Action {
                typ: ACTION_REPLACE_URL.to_owned(),
                regex: "^/v1/".to_owned(),
                value: "/v2/".to_owned(),
                ..Action::default()
            }],
        )],
        Options::default(),
    );
    let res = s.apply(
        PHASE_REQUEST,
        input(request(
            "GET",
            "http://H.Example:8080/v1/a%2Fb/../c?q=%41",
            "",
        )),
    );
    assert!(res.changed, "the glob matches the host case-insensitively");
    assert_eq!(
        res.request.url.to_string(),
        "http://H.Example:8080/v2/a%2Fb/../c?q=%41"
    );
    // An IPv6 literal matches without its brackets.
    let s = Set::compile(
        &[rule(
            1,
            PHASE_REQUEST,
            0,
            Matchers {
                host: "::1".to_owned(),
                ..Matchers::default()
            },
            vec![set_header("X-A", "1")],
        )],
        Options::default(),
    );
    let res = s.apply(PHASE_REQUEST, input(request("GET", "http://[::1]:80/", "")));
    assert!(res.changed, "host ::1 must match the target [::1]: {res:?}");
}

#[test]
fn parse_status_codes_and_classes() {
    let range = |s: &str| parse_status(s).map(|r| (r.lo, r.hi));
    assert_eq!(range("404"), Some((404, 405)));
    assert_eq!(range(" 4XX "), Some((400, 500)));
    assert_eq!(range("6xx"), None);
    assert_eq!(range("0xx"), None);
    assert_eq!(range("4ab"), None);
    assert_eq!(range("99"), None);
    assert_eq!(range("1234"), None);
}

#[test]
fn validate_reports_action_and_field() {
    let r = rule(
        1,
        PHASE_REQUEST,
        0,
        Matchers::default(),
        vec![set_header("x", "v"), set_header("content-length", "v")],
    );
    let err = validate(&r).expect_err("Content-Length is not rewritable");
    assert_eq!(
        err.to_string(),
        "action 2 (set_header): header Content-Length cannot be rewritten"
    );
    assert!(matches!(
        err,
        Error::Action {
            index: 2,
            source: ActionError::HeaderNotRewritable { ref name },
            ..
        } if name == "Content-Length"
    ));
    let m = Matchers {
        status: vec!["4ab".to_owned()],
        ..Matchers::default()
    };
    let r = rule(1, PHASE_RESPONSE, 0, m, vec![set_header("X-A", "v")]);
    let err = validate(&r).expect_err("4ab is no status");
    assert_eq!(
        err.to_string(),
        r#"status: "4ab" is neither a code (404) nor a class (4xx)"#
    );
    let m = Matchers {
        url_regex: "(".to_owned(),
        ..Matchers::default()
    };
    let r = rule(1, PHASE_REQUEST, 0, m, vec![set_header("X-A", "v")]);
    assert!(matches!(
        validate(&r),
        Err(Error::Pattern(PatternError::InvalidRegex {
            field: "url_regex",
            ..
        }))
    ));
    validate(&rule(
        1,
        PHASE_REQUEST,
        0,
        Matchers::default(),
        vec![set_header("host", "bar.test")],
    ))
    .expect("Host is rewritable");
}

#[test]
fn compile_matchers_rejects_bad_phase() {
    assert!(matches!(
        compile_matchers("both", &Matchers::default()),
        Err(Error::InvalidPhase)
    ));
}

#[test]
fn error_log_counts_and_forgets() {
    let log = Arc::new(ErrorLog::default());
    let s = Set::compile(
        &[rule(
            1,
            PHASE_REQUEST,
            0,
            Matchers::default(),
            vec![set_header("X-A", "v")],
        )],
        Options {
            errors: Some(Arc::clone(&log)),
            ..Options::default()
        },
    );
    assert!(log.get(1).is_none());
    s.note_error(1, ERR_CLASS_TRANSPORT);
    s.note_error(1, ERR_CLASS_EXPANSION);
    let e = log.get(1).expect("entry");
    assert_eq!((e.class.as_str(), e.count), (ERR_CLASS_EXPANSION, 2));
    assert!(e.at <= jiff::Timestamp::now());
    log.forget(1);
    assert!(log.get(1).is_none());
    // A set compiled without a log drops errors.
    Set::compile(&[], Options::default()).note_error(1, ERR_CLASS_PANIC);
}

#[test]
fn panic_in_rule_fails_open() {
    let log = Arc::new(ErrorLog::default());
    let s = Set::compile(
        &[
            rule(
                1,
                PHASE_REQUEST,
                0,
                Matchers::default(),
                vec![
                    set_header("X-A", "1"),
                    Action {
                        typ: ACTION_SET_BODY.to_owned(),
                        value: "new".to_owned(),
                        ..Action::default()
                    },
                ],
            ),
            rule(
                2,
                PHASE_REQUEST,
                1,
                Matchers::default(),
                vec![set_header("X-B", "2")],
            ),
        ],
        Options {
            errors: Some(Arc::clone(&log)),
            ..Options::default()
        },
    );
    let boom = |_: &[u8], _: &[u8]| -> bool { panic!("boom") };
    let res = s.apply(
        PHASE_REQUEST,
        Input {
            request: request("POST", "http://h.example/", "old"),
            is_binary: Some(&boom),
            ..Input::default()
        },
    );
    let outcomes: Vec<_> = res
        .lines
        .iter()
        .map(|l| (l.rule_id, l.outcome.as_str(), l.reason.as_str()))
        .collect();
    assert_eq!(
        outcomes,
        [
            (1, OUTCOME_ERROR, ERR_CLASS_PANIC),
            (2, OUTCOME_APPLIED, "")
        ]
    );
    assert_eq!(res.request.body, b"old");
    assert!(header_values(&res.request.header, "X-A").is_empty());
    assert_eq!(header_get(&res.request.header, "x-b"), b"2");
    assert_eq!(
        log.get(1).map(|e| e.class),
        Some(ERR_CLASS_PANIC.to_owned())
    );
}

#[test]
fn unchanged_result_is_the_input() {
    let s = Set::compile(
        &[rule(
            1,
            PHASE_REQUEST,
            0,
            Matchers::default(),
            vec![set_header("X-A", "1")],
        )],
        Options::default(),
    );
    let mut req = request("GET", "http://h.example/a?x=1", "abc");
    req.header.insert("X-A".to_owned(), vec![b"1".to_vec()]);
    let res = s.apply(PHASE_REQUEST, input(req.clone()));
    assert!(!res.changed && res.lines.is_empty() && res.tainted.is_none());
    assert_eq!(res.request, req);
    // No rule for the phase: the input comes back as is.
    let res = s.apply(PHASE_RESPONSE, input(req.clone()));
    assert_eq!(res.request, req);
}

#[test]
fn snapshot_json() {
    let mut a = set_header("X-A", "<v&>");
    a.regex = String::new();
    let m = Matchers {
        host: "h.example".to_owned(),
        headers: vec![HeaderMatcher {
            name: "X-A".to_owned(),
            value_regex: "^a&b$".to_owned(),
        }],
        ..Matchers::default()
    };
    let secret = Action {
        sensitive: true,
        ..set_header("X-S", "secret")
    };
    let r = rule(7, PHASE_REQUEST, 3, m, vec![a, secret]);
    assert_eq!(
        trace::rule_snapshot(&r),
        r#"{"id":7,"name":"r7","phase":"request","priority":3,"matchers":{"host":"h.example","headers":[{"name":"X-A","value_regex":"^a&b$"}]},"actions":[{"type":"set_header","name":"X-A","value":"<v&>"},{"type":"set_header","name":"X-S","sensitive":true}]}"#
    );
}

#[test]
fn snapshot_summarizes_long_values() {
    let long = "v".repeat(SNAPSHOT_VALUE_MAX + 1);
    let r = rule(
        1,
        PHASE_REQUEST,
        0,
        Matchers::default(),
        vec![set_header("X-L", &long), set_header("X-E", "")],
    );
    let snap = trace::rule_snapshot(&r);
    assert!(snap.contains(&format!(
        r#""value_len":{},"value_sha256":"{}""#,
        long.len(),
        trace::sha256_hex(long.as_bytes())
    )));
    assert!(snap.contains(r#"{"type":"set_header","name":"X-E","value":""}"#));
}

#[test]
fn fingerprint_is_keyed_and_truncated() {
    assert_eq!(trace::fingerprint(b"", b"hello"), "");
    let fp = trace::fingerprint(b"0123456789abcdef0123456789abcdef", b"hello");
    assert_eq!(fp.len(), 32);
    assert_ne!(fp, trace::sha256_hex(b"hello")[..32]);
    assert_eq!(
        trace::sha256_hex(b"hello"),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
}

#[test]
fn has_connection_header_trims_ows() {
    let mut h = Header::new();
    h.insert(
        "Connection".to_owned(),
        vec![b"X-A".to_vec(), b"\t x-tab \t, X-C".to_vec()],
    );
    assert!(has_connection_header(&h, "X-Tab"));
    assert!(has_connection_header(&h, "X-C"));
    assert!(!has_connection_header(&h, "X-Other"));
}

#[test]
fn replace_is_bounded_by_max_expansion() {
    let re = Regex::new("a").expect("valid literal regex");
    let src = vec![b'a'; 1024];
    // 1024 matches × 1024 bytes is exactly MAX_EXPANSION: allowed; one byte more is not.
    assert_eq!(
        engine_expand(&re, &src, &"b".repeat(1024)).map(|b| b.len()),
        Some(MAX_EXPANSION)
    );
    assert!(engine_expand(&re, &src, &"b".repeat(1025)).is_none());
    // Single-match massive $0 repetition must abort immediately before allocating beyond cap.
    let re_all = Regex::new("(?s).+").unwrap();
    let big_src = vec![b'x'; 64 * 1024];
    let bomb = "$0".repeat(32_768);
    assert!(engine_expand(&re_all, &big_src, &bomb).is_none());
    assert_eq!(
        engine_expand(&re, b"xax", "[$0]").as_deref(),
        Some(&b"x[a]x"[..])
    );
    assert_eq!(
        engine_expand(&re, b"xyz", "b").as_deref(),
        Some(&b"xyz"[..])
    );
}

fn engine_expand(re: &Regex, src: &[u8], template: &str) -> Option<Vec<u8>> {
    let s = Set::compile(
        &[rule(
            1,
            PHASE_REQUEST,
            0,
            Matchers::default(),
            vec![Action {
                typ: ACTION_REPLACE_BODY.to_owned(),
                regex: re.as_str().to_owned(),
                value: template.to_owned(),
                ..Action::default()
            }],
        )],
        Options::default(),
    );
    let res = s.apply(
        PHASE_REQUEST,
        input(request("POST", "http://h.example/", "")),
    );
    assert!(!res.changed);
    let mut req = request("POST", "http://h.example/", "");
    req.body = src.to_vec();
    let res = s.apply(PHASE_REQUEST, input(req));
    match res.lines.first().map(|l| l.outcome.as_str()) {
        Some(OUTCOME_ERROR) => None,
        _ => Some(res.request.body),
    }
}

#[test]
fn rule_actions_distinguish_null_from_empty() {
    const ZERO_RULE: &str = r#"{"id":0,"name":"","enabled":false,"phase":"","priority":0,"matchers":{},"actions":null,"note":""}"#;
    let zero = serde_json::to_vec(&RewriteRule::default()).expect("marshal");
    assert_eq!(String::from_utf8_lossy(&zero), ZERO_RULE);
    for (input, actions) in [
        (r#"{"name":"r","phase":"request","actions":null}"#, None),
        (r#"{"name":"r","phase":"request"}"#, None),
        (
            r#"{"name":"r","phase":"request","actions":[]}"#,
            Some(Vec::new()),
        ),
    ] {
        let r: RewriteRule = serde_json::from_str(input).expect("decode");
        assert_eq!(r.actions, actions, "{input}");
        assert_eq!(validate(&r).expect_err(input), Error::NoActions);
    }
    let empty = RewriteRule {
        actions: Some(Vec::new()),
        ..RewriteRule::default()
    };
    let empty = serde_json::to_vec(&empty).expect("marshal");
    assert!(String::from_utf8_lossy(&empty).contains(r#""actions":[],"#));
}

fn action(typ: &str, value: &str) -> Action {
    Action {
        typ: typ.to_owned(),
        value: value.to_owned(),
        ..Action::default()
    }
}

#[test]
fn respond_and_set_target_are_request_phase_only() {
    let canned =
        r#"{"status":200,"headers":[["Content-Type","text/plain"]],"body_b64":"TE9DQUw="}"#;
    for (typ, value) in [
        (ACTION_RESPOND, canned),
        (ACTION_SET_TARGET, "http://127.0.0.1:9"),
    ] {
        let ok = rule(
            1,
            PHASE_REQUEST,
            0,
            Matchers::default(),
            vec![action(typ, value)],
        );
        assert_eq!(validate(&ok), Ok(()), "{typ}");
        let bad = rule(
            1,
            PHASE_RESPONSE,
            0,
            Matchers::default(),
            vec![action(typ, value)],
        );
        assert!(
            matches!(
                validate(&bad),
                Err(Error::Action {
                    source: ActionError::RequestPhaseOnly,
                    ..
                })
            ),
            "{typ} in the response phase: {:?}",
            validate(&bad)
        );
    }
}

#[test]
fn malformed_respond_and_target_values_are_refused() {
    for value in [
        "not json",
        r#"{"status":99}"#,
        r#"{"status":200,"body_b64":"!!"}"#,
        r#"{"status":200,"headers":[["Bad Name","x"]]}"#,
        r#"{"status":200,"extra":1}"#,
    ] {
        let r = rule(
            1,
            PHASE_REQUEST,
            0,
            Matchers::default(),
            vec![action(ACTION_RESPOND, value)],
        );
        assert!(validate(&r).is_err(), "respond {value:?} must be refused");
    }
    for value in [
        "ftp://h",
        "http://h/path",
        "http://h?q=1",
        "http://u@h",
        "h:80",
        "/x",
        "http://h/",
    ] {
        let r = rule(
            1,
            PHASE_REQUEST,
            0,
            Matchers::default(),
            vec![action(ACTION_SET_TARGET, value)],
        );
        assert!(
            validate(&r).is_err(),
            "set_target {value:?} must be refused"
        );
    }
}

#[test]
fn respond_answers_and_stops_later_rules() {
    let canned =
        r#"{"status":201,"headers":[["content-type","text/plain"]],"body_b64":"TE9DQUw="}"#;
    let s = Set::compile(
        &[
            rule(
                1,
                PHASE_REQUEST,
                0,
                Matchers::default(),
                vec![action(ACTION_RESPOND, canned)],
            ),
            rule(
                2,
                PHASE_REQUEST,
                1,
                Matchers::default(),
                vec![set_header("X-Late", "1")],
            ),
        ],
        Options::default(),
    );
    let res = s.apply(PHASE_REQUEST, input(request("GET", "http://a.test/x", "")));
    let r = res.respond.expect("respond action answers the request");
    assert_eq!(r.status, 201);
    assert_eq!(r.body, b"LOCAL");
    assert_eq!(header_get(&r.header, "Content-Type"), b"text/plain");
    assert!(
        header_values(&res.request.header, "X-Late").is_empty(),
        "a rule after the answering one must not run"
    );
    assert!(res.lines.iter().any(|l| l.action == ACTION_RESPOND));
}

#[test]
fn set_target_rewrites_authority_and_host() {
    let s = Set::compile(
        &[rule(
            1,
            PHASE_REQUEST,
            0,
            Matchers::default(),
            vec![action(ACTION_SET_TARGET, "https://other.test:8443")],
        )],
        Options::default(),
    );
    let mut req = request("POST", "http://a.test/p/q?x=1", "b");
    req.header
        .insert("Host".to_owned(), vec![b"a.test".to_vec()]);
    let res = s.apply(PHASE_REQUEST, input(req));
    assert!(res.changed);
    assert_eq!(
        res.request.url.to_string(),
        "https://other.test:8443/p/q?x=1"
    );
    assert_eq!(header_get(&res.request.header, "Host"), b"other.test:8443");
    assert!(res.respond.is_none());
}

fn replace(typ: &str, regex: &str, value: &str, literal: bool) -> Action {
    Action {
        typ: typ.to_owned(),
        regex: regex.to_owned(),
        value: value.to_owned(),
        literal,
        ..Action::default()
    }
}

fn response(status: i64, body: &str) -> Response {
    Response {
        status,
        header: Header::new(),
        body: body.as_bytes().to_vec(),
    }
}

fn one(phase: &str, m: Matchers, a: Action) -> Set {
    Set::compile(&[rule(1, phase, 0, m, vec![a])], Options::default())
}

#[test]
fn literal_replace_matches_and_inserts_plain_text() {
    let s = one(
        PHASE_REQUEST,
        Matchers::default(),
        replace(ACTION_REPLACE_BODY, "a.b", "$1 X", true),
    );
    let res = s.apply(
        PHASE_REQUEST,
        input(request("POST", "http://a.test/", "axb")),
    );
    assert!(!res.changed, "a literal dot matches only a dot");
    let res = s.apply(
        PHASE_REQUEST,
        input(request("POST", "http://a.test/", "a.b axb")),
    );
    assert_eq!(
        res.request.body, b"$1 X axb",
        "the replacement is not a template"
    );
    let s = one(
        PHASE_REQUEST,
        Matchers::default(),
        replace(ACTION_REPLACE_BODY, "a.b", "X", false),
    );
    let res = s.apply(
        PHASE_REQUEST,
        input(request("POST", "http://a.test/", "axb")),
    );
    assert_eq!(res.request.body, b"X", "without literal the dot is a regex");
    let snap = trace::rule_snapshot(&rule(
        1,
        PHASE_REQUEST,
        0,
        Matchers::default(),
        vec![replace(ACTION_REPLACE_BODY, "a.b", "X", true)],
    ));
    assert!(snap.contains(r#""literal":true"#), "{snap}");
    // The size limit counts the text as written, not its escaped form.
    let dots = ".".repeat(MAX_PATTERN_SIZE);
    let s = one(
        PHASE_REQUEST,
        Matchers::default(),
        replace(ACTION_REPLACE_BODY, &dots, "X", true),
    );
    let res = s.apply(
        PHASE_REQUEST,
        input(request("POST", "http://a.test/", &dots)),
    );
    assert_eq!(res.request.body, b"X", "a literal at the limit compiles");
    let long = rule(
        1,
        PHASE_REQUEST,
        0,
        Matchers::default(),
        vec![replace(ACTION_REPLACE_BODY, &format!("{dots}."), "X", true)],
    );
    assert!(
        validate(&long).is_err(),
        "a literal past the limit is refused"
    );
}

#[test]
fn add_header_keeps_the_existing_values() {
    let s = one(
        PHASE_REQUEST,
        Matchers::default(),
        Action {
            typ: ACTION_ADD_HEADER.to_owned(),
            name: "x-a".to_owned(),
            value: "2".to_owned(),
            ..Action::default()
        },
    );
    let mut req = request("GET", "http://a.test/", "");
    req.header.insert("X-A".to_owned(), vec![b"1".to_vec()]);
    let res = s.apply(PHASE_REQUEST, input(req));
    assert!(res.changed);
    assert_eq!(
        header_values(&res.request.header, "X-A"),
        [b"1".to_vec(), b"2".to_vec()]
    );
    let res = s.apply(PHASE_REQUEST, input(request("GET", "http://a.test/", "")));
    assert_eq!(header_values(&res.request.header, "X-A"), [b"2".to_vec()]);
}

#[test]
fn replace_first_line_rewrites_method_and_target() {
    let s = one(
        PHASE_REQUEST,
        Matchers::default(),
        replace(ACTION_REPLACE_FIRST_LINE, "^GET /a", "POST /b", false),
    );
    let res = s.apply(
        PHASE_REQUEST,
        input(request("GET", "http://a.test/a?q=1", "")),
    );
    assert!(res.changed, "{res:?}");
    assert_eq!(res.request.method, "POST");
    assert_eq!(res.request.url.to_string(), "http://a.test/b?q=1");
    let line = &res.lines[0];
    assert_eq!(line.after, b"POST /b?q=1 HTTP/1.1");
    let res = s.apply(PHASE_REQUEST, input(request("PUT", "http://a.test/a", "")));
    assert!(!res.changed && res.lines.is_empty(), "no match, no line");
}

#[test]
fn a_broken_first_line_is_an_error() {
    let log = Arc::new(ErrorLog::default());
    for (re, value) in [
        ("^GET /a HTTP/1.1$", "GET"),
        ("^GET", "CONNECT"),
        ("^GET /a", "GET a"),
        ("^GET", "G(T"),
        ("/a", "/x y"),
        ("/a", "/a b"),
        ("HTTP/1.1", "HTTP/1.1 extra"),
        ("HTTP/1.1", "HTTP/"),
        ("HTTP/1.1", "BOGUS"),
        ("HTTP/1.1", "HTTP/1.1\r\nX-Injected: 1"),
    ] {
        let s = Set::compile(
            &[rule(
                1,
                PHASE_REQUEST,
                0,
                Matchers::default(),
                vec![replace(ACTION_REPLACE_FIRST_LINE, re, value, false)],
            )],
            Options {
                errors: Some(Arc::clone(&log)),
                ..Options::default()
            },
        );
        let res = s.apply(PHASE_REQUEST, input(request("GET", "http://a.test/a", "")));
        assert!(!res.changed, "{re} -> {value}");
        assert_eq!(res.lines[0].outcome, OUTCOME_ERROR, "{re} -> {value}");
        assert_eq!(
            res.lines[0].reason, ERR_CLASS_INVALID_URL,
            "{re} -> {value}"
        );
    }
    assert_eq!(log.get(1).map(|e| e.count), Some(10));
}

#[test]
fn replace_status_line_sets_the_status() {
    let s = one(
        PHASE_RESPONSE,
        Matchers::default(),
        replace(ACTION_REPLACE_STATUS_LINE, "200 OK", "404 Not Found", false),
    );
    let res = s.apply(
        PHASE_RESPONSE,
        Input {
            request: request("GET", "http://a.test/", ""),
            response: response(200, "hi"),
            ..Input::default()
        },
    );
    assert!(res.changed);
    assert_eq!(res.response.status, 404);
    let s = one(
        PHASE_RESPONSE,
        Matchers::default(),
        replace(ACTION_REPLACE_STATUS_LINE, "200", "204", false),
    );
    let res = s.apply(
        PHASE_RESPONSE,
        Input {
            request: request("GET", "http://a.test/", ""),
            response: response(200, "hi"),
            ..Input::default()
        },
    );
    assert!(!res.changed, "204 allows no body");
    assert_eq!(res.lines[0].reason, ERR_CLASS_INVALID_STATUS);
}

#[test]
fn response_body_action_drops_every_body_dependent_header() {
    let s = one(
        PHASE_RESPONSE,
        Matchers::default(),
        replace(ACTION_REPLACE_BODY, "hi", "bye", true),
    );
    let stale = [
        "Content-Length",
        "Etag",
        "Digest",
        "Content-Digest",
        "Repr-Digest",
    ];
    let mut resp = response(200, "hi");
    for name in stale {
        resp.header.insert(name.to_owned(), vec![b"x".to_vec()]);
    }
    let res = s.apply(
        PHASE_RESPONSE,
        Input {
            request: request("GET", "http://a.test/", ""),
            response: resp,
            ..Input::default()
        },
    );
    assert_eq!(res.response.body, b"bye");
    for name in stale {
        assert!(!res.response.header.contains_key(name), "{name} kept");
    }
}

#[test]
fn apply_ws_respects_direction_and_skips_binary() {
    let s = one(
        PHASE_WS_MESSAGE,
        Matchers {
            direction: "c2s".to_owned(),
            host: "a.test".to_owned(),
            ..Matchers::default()
        },
        replace(ACTION_REPLACE_BODY, "secret", "XXX", true),
    );
    let hs = request("GET", "http://a.test/ws", "");
    assert_eq!(
        s.apply_ws(&hs, true, false, b"a secret", None)
            .map(|r| r.body)
            .as_deref(),
        Some(&b"a XXX"[..])
    );
    assert_eq!(
        s.apply_ws(&hs, false, false, b"a secret", None),
        None,
        "s2c"
    );
    assert_eq!(
        s.apply_ws(&hs, true, true, b"a secret", None),
        None,
        "binary"
    );
    let other = request("GET", "http://b.test/ws", "");
    assert_eq!(
        s.apply_ws(&other, true, false, b"a secret", None),
        None,
        "host"
    );
    assert_eq!(
        s.apply_ws(&hs, true, false, b"nothing", None),
        None,
        "unchanged"
    );
    assert_eq!(s.len(PHASE_WS_MESSAGE), 1);
    assert!(s.is_empty(PHASE_REQUEST) && s.is_empty(PHASE_RESPONSE));
    let both = Set::compile(
        &[
            rule(
                1,
                PHASE_WS_MESSAGE,
                0,
                Matchers::default(),
                vec![replace(ACTION_REPLACE_BODY, "a", "b", false)],
            ),
            rule(
                2,
                PHASE_WS_MESSAGE,
                1,
                Matchers::default(),
                vec![action(ACTION_SET_BODY, "set")],
            ),
        ],
        Options::default(),
    );
    let r = both
        .apply_ws(&hs, false, false, b"a", None)
        .expect("changed");
    assert_eq!(r.body, b"set", "the higher priority rule applies last");
    assert_eq!(r.rules.iter().map(|r| r.id).collect::<Vec<_>>(), [1, 2]);
}

#[test]
fn scope_matchers_need_an_active_scope() {
    let scoped = |scope: &str| {
        one(
            PHASE_REQUEST,
            Matchers {
                scope: scope.to_owned(),
                ..Matchers::default()
            },
            set_header("X-A", "1"),
        )
    };
    let run = |s: &Set, in_scope: Option<bool>| {
        s.apply(
            PHASE_REQUEST,
            Input {
                in_scope,
                ..input(request("GET", "http://a.test/", ""))
            },
        )
        .changed
    };
    let inside = scoped("in");
    assert!(run(&inside, Some(true)));
    assert!(!run(&inside, Some(false)));
    assert!(!run(&inside, None), "no active scope");
    let outside = scoped("out");
    assert!(run(&outside, Some(false)));
    assert!(!run(&outside, Some(true)));
    assert!(!run(&outside, None), "no active scope");
    assert!(run(&scoped(""), None), "no scope matcher");
    let ws = one(
        PHASE_WS_MESSAGE,
        Matchers {
            scope: "in".to_owned(),
            ..Matchers::default()
        },
        action(ACTION_SET_BODY, "x"),
    );
    let hs = request("GET", "http://a.test/ws", "");
    assert_eq!(ws.apply_ws(&hs, true, false, b"a", None), None);
    assert_eq!(ws.apply_ws(&hs, true, false, b"a", Some(false)), None);
    assert!(ws.apply_ws(&hs, true, false, b"a", Some(true)).is_some());
}

#[test]
fn ws_and_scope_validation_errors() {
    let with = |phase: &str, m: Matchers, a: Action| validate(&rule(1, phase, 0, m, vec![a]));
    let direction = Matchers {
        direction: "c2s".to_owned(),
        ..Matchers::default()
    };
    let err = with(PHASE_REQUEST, direction, set_header("X-A", "1")).expect_err("direction");
    assert_eq!(err, Error::DirectionOutsideWs);
    assert_eq!(
        err.to_string(),
        "direction applies to ws_message rules only"
    );
    let bad_direction = Matchers {
        direction: "both".to_owned(),
        ..Matchers::default()
    };
    assert_eq!(
        with(
            PHASE_WS_MESSAGE,
            bad_direction,
            action(ACTION_SET_BODY, "x")
        ),
        Err(Error::InvalidDirection)
    );
    let err = with(
        PHASE_WS_MESSAGE,
        Matchers::default(),
        set_header("X-A", "1"),
    )
    .expect_err("set_header in ws");
    assert!(
        matches!(
            err,
            Error::Action {
                source: ActionError::NotInWsPhase,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "action 1 (set_header): only replace_body and set_body apply to ws_message rules"
    );
    let scope = Matchers {
        scope: "all".to_owned(),
        ..Matchers::default()
    };
    let err = with(PHASE_REQUEST, scope, set_header("X-A", "1")).expect_err("scope");
    assert_eq!(err.to_string(), "scope must be in or out");
    let status = Matchers {
        status: vec!["200".to_owned()],
        ..Matchers::default()
    };
    assert_eq!(
        with(PHASE_WS_MESSAGE, status, action(ACTION_SET_BODY, "x")),
        Err(Error::WsMatchers)
    );
    assert_eq!(
        with("both", Matchers::default(), action(ACTION_SET_BODY, "x"))
            .expect_err("phase")
            .to_string(),
        "phase must be request, response or ws_message"
    );
    assert!(matches!(
        with(
            PHASE_RESPONSE,
            Matchers::default(),
            replace(ACTION_REPLACE_FIRST_LINE, "a", "b", false)
        ),
        Err(Error::Action {
            source: ActionError::RequestPhaseOnly,
            ..
        })
    ));
    assert!(matches!(
        with(
            PHASE_REQUEST,
            Matchers::default(),
            replace(ACTION_REPLACE_STATUS_LINE, "a", "b", false)
        ),
        Err(Error::Action {
            source: ActionError::ResponsePhaseOnly,
            ..
        })
    ));
    assert!(
        with(
            PHASE_WS_MESSAGE,
            Matchers {
                headers: vec![HeaderMatcher {
                    name: "Origin".to_owned(),
                    value_regex: String::new(),
                }],
                ..Matchers::default()
            },
            replace(ACTION_REPLACE_BODY, "a", "b", false)
        )
        .is_ok()
    );
}

use super::*;

#[derive(Default)]
struct X {
    id: &'static str,
    url: &'static str,
    method: &'static str,
    status: i32,
    ct: &'static str,
    len: i64,
    origin: &'static str,
    tag: &'static str,
    parent: &'static str,
    hl: &'static str,
    note: &'static str,
    edited: Sides,
    dropped: Sides,
    proto: &'static str,
    ip: &'static str,
}

impl Exchange for X {
    fn id(&self) -> &str {
        self.id
    }
    fn url(&self) -> &str {
        self.url
    }
    fn method(&self) -> &str {
        self.method
    }
    fn status(&self) -> i32 {
        self.status
    }
    fn content_type(&self) -> &str {
        self.ct
    }
    fn resp_len(&self) -> i64 {
        self.len
    }
    fn origin(&self) -> &str {
        self.origin
    }
    fn tag(&self) -> &str {
        self.tag
    }
    fn parent(&self) -> &str {
        self.parent
    }
    fn hl(&self) -> &str {
        self.hl
    }
    fn note(&self) -> &str {
        self.note
    }
    fn edited(&self) -> Sides {
        self.edited
    }
    fn dropped(&self) -> Sides {
        self.dropped
    }
    fn proto(&self) -> &str {
        self.proto
    }
    fn ip(&self) -> &str {
        self.ip
    }
}

fn get(method: &'static str, url: &'static str, status: i32) -> X {
    X {
        method,
        url,
        status,
        ..X::default()
    }
}

fn q(input: &str) -> Query {
    Query::parse(input, TextOpts::default()).expect("query parses")
}

fn local(query: &str, x: &X) -> Tri {
    q(query).eval(x, &mut |_| None)
}

fn keeps(query: &str, x: &X) -> bool {
    local(query, x) == Tri::Yes
}

fn err(input: &str) -> String {
    Query::parse(input, TextOpts::default()).expect_err("query fails")
}

#[test]
fn or_binds_looser_than_and() {
    // a OR (b AND c)
    let x = get("GET", "https://a.test/", 200);
    assert!(keeps("host:a.test OR host:b status:500", &x));
    assert!(!keeps("(host:a.test OR host:b) status:500", &x));
    assert!(keeps("host:b status:500 OR host:a.test", &x));
    assert!(keeps("host:b | method:GET", &x));
    assert!(keeps("host:a.test && method:GET", &x));
    assert!(!keeps("host:a.test AND method:POST", &x));
}

#[test]
fn not_and_parentheses() {
    let x = get("POST", "https://api.x/a", 404);
    assert!(keeps("status:4xx -method:GET host:api", &x));
    assert!(!keeps("NOT method:POST", &x));
    assert!(!keeps("! method:POST", &x));
    assert!(keeps("-(host:b OR method:GET)", &x));
    assert!(!keeps("NOT (host:api OR method:GET)", &x));
    assert!(keeps("NOT NOT host:api", &x));
    assert!(keeps("-x", &get("GET", "https://a/", 200)));
}

#[test]
fn commas_or_values_unless_quoted() {
    let x = get("GET", "https://a/", 500);
    assert!(keeps("status:200-299,500", &x));
    assert!(keeps("method:post,get", &x));
    let p = X {
        url: "https://h/a,b",
        ..X::default()
    };
    assert!(keeps(r#"path:"/a,b""#, &p));
    assert!(!keeps(r#"path:"/a,c""#, &p));
    assert!(keeps(r#"path:"/a b""#, &get("GET", "https://h/a b", 200)));
}

#[test]
fn urls_and_words_are_text() {
    let x = get("GET", "https://x.test/p", 200);
    assert!(keeps("https://x.test", &x));
    assert!(!keeps("https://y.test", &x));
    assert!(keeps(
        "x.test:8080 \"tls:1.3\"",
        &get("GET", "https://x.test:8080/tls:1.3", 200)
    ));
    assert!(keeps("x.test /p", &x), "bare words are ANDed");
    assert!(!keeps("x.test /q", &x));
    assert!(keeps(
        "a|b",
        &X {
            url: "https://a|b/",
            ..X::default()
        }
    ));
}

#[test]
fn unknown_deep_leaves_stay_unknown() {
    let x = get("GET", "https://a/", 200);
    assert_eq!(local("host:a OR body:x", &x), Tri::Yes);
    assert_eq!(local("host:b OR body:x", &x), Tri::Unknown);
    assert_eq!(local("host:b body:x", &x), Tri::No);
    assert_eq!(local("host:a -body:x", &x), Tri::Unknown);
    let query = q("host:a resp:needle");
    assert_eq!(query.eval(&x, &mut |_| Some(true)), Tri::Yes);
    assert_eq!(query.eval(&x, &mut |_| Some(false)), Tri::No);
    // A metadata miss decides without asking about bodies.
    let mut asked = false;
    let miss = q("resp:needle host:b").eval(&x, &mut |_| {
        asked = true;
        Some(true)
    });
    assert_eq!(miss, Tri::No);
    assert!(!asked, "body leaves are asked last");
}

#[test]
fn deep_keys_choose_fields_and_patterns() {
    let query = q(r#"req:"a.b" respheader:/x-[0-9]+/"#);
    let d = query.deep();
    assert_eq!(d.len(), 2);
    assert!(d[0].fields.has(Fields::URL) && d[0].fields.has(Fields::REQ_BODY));
    assert!(!d[0].fields.has(Fields::RESP_BODY));
    assert!(d[0].regex.is_match("A.B"), "case-insensitive by default");
    assert!(!d[0].regex.is_match("axb"), "a literal escapes dots");
    assert!(d[1].regex.is_match("X-12"));
    assert_eq!(d[1].fields, Fields::RESP_HEAD);
    let case = Query::parse(
        "any:Token",
        TextOpts {
            case: true,
            ..TextOpts::default()
        },
    )
    .expect("parses");
    assert!(!case.deep()[0].regex.is_match("token"));
}

#[test]
fn annotations() {
    let red = X {
        hl: "red",
        note: "check this",
        ..X::default()
    };
    let plain = X::default();
    assert!(keeps("hl:red", &red));
    assert!(keeps("hl:Red,blue", &red));
    assert!(keeps("hl:any", &red));
    assert!(!keeps("hl:any", &plain));
    assert!(keeps("hl:none", &plain));
    assert!(keeps("note:any", &red));
    assert!(keeps("note:none", &plain));
    assert!(keeps("note:CHECK", &red));
    assert!(keeps("check", &red), "bare words read notes");
    assert!(q("hl:red").uses_annotations());
    assert!(q("word").uses_annotations());
    assert!(!q("host:a status:200").uses_annotations());
}

#[test]
fn class_params_edited() {
    let css = X {
        ct: "text/css",
        ..X::default()
    };
    let img = X {
        url: "https://a/x.PNG",
        ..X::default()
    };
    assert!(keeps("class:css", &css));
    assert!(keeps("class:images", &img));
    assert!(!keeps("-class:css,image,font", &img));
    assert!(keeps(
        "-class:css,image,font",
        &get("GET", "https://a/api", 0)
    ));
    assert!(keeps("params:yes", &get("POST", "https://a/", 200)));
    assert!(keeps("params:yes", &get("GET", "https://a/?x=1", 200)));
    assert!(keeps("params:no", &get("GET", "https://a/?", 200)));
    let edited = X {
        edited: Sides::REQ,
        dropped: Sides::RESP,
        ..X::default()
    };
    assert!(keeps("edited:yes edited:req -edited:resp", &edited));
    assert!(!keeps("edited:no", &edited));
    assert!(keeps("dropped:yes dropped:resp -dropped:req", &edited));
    assert!(keeps("edited:no dropped:no", &X::default()));
    assert_eq!(q("original:secret").deep()[0].fields, Fields::ORIGINAL);
}

#[test]
fn len_ranges() {
    let x = X {
        len: 200,
        ..X::default()
    };
    assert!(keeps("len:>100", &x));
    assert!(!keeps("len:<100", &x));
    assert!(keeps("len:>=200", &x));
    assert!(keeps("len:<=200", &x));
    assert!(keeps("len:100-300", &x));
    assert!(keeps("len:200", &x));
    assert!(!keeps("len:201", &x));
}

#[test]
fn ids_and_misc_keys() {
    let x = X {
        id: "abc",
        parent: "p1",
        url: "https://h.test/a/b.php?x=1",
        tag: "Login",
        origin: "proxy",
        ct: "text/html",
        ..X::default()
    };
    assert!(keeps("id:abc parent:p1", &x));
    assert!(!keeps("id:ab", &x));
    assert!(keeps(
        "ext:.PHP query:x=1 path:/a tag:log tool:Proxy mime:html url:h.test",
        &x
    ));
}

#[test]
fn errors_are_sentences() {
    assert_eq!(err(r#"resp:"/(/""#), "Invalid regex: unclosed group.");
    assert_eq!(err("(host:a"), "Missing ) in the filter.");
    assert_eq!(err("host:a)"), "Unexpected ) in the filter.");
    assert_eq!(err("a OR"), "Nothing after OR.");
    assert_eq!(err("a OR OR b"), "Nothing after OR.");
    assert_eq!(err("OR a"), "Nothing before OR.");
    assert_eq!(err("a NOT"), "Nothing after NOT.");
    assert_eq!(err("a AND"), "Nothing after AND.");
    assert_eq!(err("()"), "Empty ( ) in the filter.");
    let regex = TextOpts {
        regex: true,
        ..TextOpts::default()
    };
    assert_eq!(
        Query::parse("[", regex).expect_err("bad regex"),
        "Invalid regex: unclosed character class."
    );
}

#[test]
fn hints_take_top_level_positive_single_values() {
    let h = q("method:post status:4xx origin:Proxy id:a,b hl:red note:any").hints();
    assert_eq!(
        h,
        Hints {
            method: Some("POST".into()),
            status: Some("4xx".into()),
            origin: Some("proxy".into()),
            hosts: Vec::new(),
            ids: vec!["a".into(), "b".into()],
            hl: Some("red".into()),
            note_any: true,
        }
    );
    assert_eq!(q("status:404").hints().status.as_deref(), Some("404"));
    assert_eq!(q("status:400-450").hints().status, None);
    assert_eq!(q("method:GET,POST").hints().method, None);
    assert_eq!(q("-method:GET").hints().method, None);
    assert_eq!(q("method:GET OR host:a").hints(), Hints::default());
    assert_eq!(q("hl:none").hints().hl, None);
    assert!(q("").is_empty());
    assert_eq!(local("", &X::default()), Tri::Yes);
}

/// The host limits a scan only when every branch of the query has it.
#[test]
fn host_hints_hold_for_every_branch() {
    for (query, hosts) in [
        ("host:a.test", &["a.test"][..]),
        ("host:a.test,B.test status:200", &["a.test", "B.test"]),
        ("host:a respbody:x", &["a"]),
        ("host:a (respbody:x OR respbody:y)", &["a"]),
        // AND binds tighter: the second branch takes any host.
        ("host:a respbody:x OR respbody:y", &[]),
        ("host:a x OR host:b y OR host:a z", &["a", "b"]),
        ("(host:a OR host:b) (host:c OR path:/x)", &["a", "b"]),
        ("host:a,b host:c", &["c"]),
        ("-host:a", &[]),
        ("NOT (host:a OR host:b)", &[]),
        ("-host:a host:b", &["b"]),
        ("host:a.test:8080", &["a.test"]),
        ("host:10.0.0.1", &["10.0.0.1"]),
        // May be a port, an IPv6 address or a Punycode name in history.
        ("host:8080", &[]),
        ("host::8080", &[]),
        ("host:[::1]", &[]),
        ("host:bücher.test", &[]),
        ("host:a,8080", &[]),
        ("path:/x", &[]),
        ("", &[]),
    ] {
        assert_eq!(q(query).hints().hosts, hosts, "{query}");
    }
}

#[test]
fn host_terms_limit_the_branches_they_stand_in() {
    for (query, want) in [
        (
            "host:a path:/x respbody:y OR respbody:z",
            HostTerms::SomeBranches,
        ),
        ("path:/p (host:a OR status:404)", HostTerms::SomeBranches),
        (
            "host:a path:/x (respbody:y OR respbody:z)",
            HostTerms::EveryBranch,
        ),
        ("host:a (host:b OR path:/x)", HostTerms::EveryBranch),
        ("host:a x OR host:8080 y", HostTerms::EveryBranch),
        ("-host:a OR path:/x", HostTerms::Absent),
        ("path:/x", HostTerms::Absent),
        ("", HostTerms::Absent),
    ] {
        assert_eq!(q(query).host_terms(), want, "{query}");
    }
}

#[test]
fn host_terms_read_host_and_port_only() {
    let x = X {
        url: "https://user:pw@a.test:8080/b.test",
        ..X::default()
    };
    for (query, want) in [
        ("host:A.test", Tri::Yes),
        ("host:a.test:8080", Tri::Yes),
        ("host:8080", Tri::Yes),
        ("host:user", Tri::No),
        ("host:b.test", Tri::No),
    ] {
        assert_eq!(local(query, &x), want, "{query}");
    }
}

#[test]
fn free_text_flags() {
    let x = get("GET", "https://a/Login", 200);
    assert!(keeps("login", &x));
    let opts = |regex, case, negative, deep| TextOpts {
        regex,
        case,
        negative,
        deep,
    };
    let run = |s: &str, o: TextOpts| Query::parse(s, o).expect("parses").eval(&x, &mut |_| None);
    assert_eq!(run("login", opts(false, true, false, false)), Tri::No);
    assert_eq!(run("L.g+in$", opts(true, true, false, false)), Tri::Yes);
    assert_eq!(
        run("^HTTPS://A/LOGIN$", opts(true, false, false, false)),
        Tri::Yes
    );
    assert_eq!(run("login", opts(false, false, true, false)), Tri::No);
    assert_eq!(run("logout", opts(false, false, true, false)), Tri::Yes);
    assert_eq!(
        run("", opts(false, false, true, false)),
        Tri::Yes,
        "negative needs text"
    );
    // Deep: the metadata hit decides; a miss waits for the body check.
    assert_eq!(run("login", opts(false, false, false, true)), Tri::Yes);
    assert_eq!(run("secret", opts(false, false, false, true)), Tri::Unknown);
    let deep = Query::parse("se.cret", opts(false, false, false, true)).expect("parses");
    assert_eq!(deep.deep()[0].fields, Fields::ALL);
    assert!(deep.deep()[0].regex.is_match("SE.CRET"));
    assert!(!deep.deep()[0].regex.is_match("sexcret"));
}

#[test]
fn proto_ip_and_tls_terms() {
    let h2 = X {
        url: "https://a.test/",
        proto: "HTTP/2.0",
        ip: "10.0.3.4",
        ..X::default()
    };
    let h1 = X {
        url: "http://a.test/",
        proto: "HTTP/1.1",
        ip: "192.168.1.2",
        ..X::default()
    };
    assert!(keeps("proto:2", &h2));
    assert!(!keeps("proto:2", &h1));
    assert!(keeps("protocol:1.1", &h1));
    assert!(keeps("ip:10.0.", &h2));
    assert!(!keeps("ip:10.0.", &h1));
    assert!(keeps("tls:yes", &h2));
    assert!(!keeps("tls:yes", &h1));
    assert!(keeps("tls:no", &h1));
    assert!(keeps(
        "tls:yes",
        &X {
            url: "wss://a/",
            ..X::default()
        }
    ));
}

/// Whether the history filter of `settings` and typed `user` text keeps `x`.
fn filter_keeps(settings: &filter::FilterSettings, user: &str, x: &X) -> bool {
    let text = filter::combine(&settings.query(), user);
    let query = Query::parse(&text, settings.text_opts()).expect("filter parses");
    query.eval(x, &mut |_| None) == Tri::Yes
}

fn row(method: &'static str, url: &'static str, status: i32, ct: &'static str, len: i64) -> X {
    X {
        method,
        url,
        status,
        ct,
        len,
        ..X::default()
    }
}

#[test]
fn filter_defaults_hide_css_and_keep_html() {
    let d = filter::FilterSettings::default();
    assert!(!filter_keeps(
        &d,
        "",
        &row("GET", "https://a/s", 200, "text/css", 1)
    ));
    assert!(filter_keeps(
        &d,
        "",
        &row("GET", "https://a/", 200, "text/html", 1)
    ));
    assert!(
        filter_keeps(&d, "", &row("GET", "https://a/api", 0, "", 0)),
        "Unknown always passes"
    );
    assert!(
        filter_keeps(
            &d,
            "host:a OR x",
            &row("GET", "https://a/", 200, "text/html", 1)
        ),
        "the user's OR stays inside its parentheses"
    );
    assert!(!filter_keeps(
        &d,
        "host:a OR x",
        &row("GET", "https://a/s", 200, "text/css", 1)
    ));
    assert_eq!(d.summary(), "Hiding CSS, Images, Fonts");
}

#[test]
fn filter_extension_lists() {
    let mut s = filter::FilterSettings {
        show_only: true,
        ..filter::FilterSettings::default()
    };
    assert!(filter_keeps(
        &s,
        "",
        &row("GET", "https://a/x.php", 200, "text/html", 0)
    ));
    assert!(!filter_keeps(
        &s,
        "",
        &row("GET", "https://a/x", 200, "text/html", 0)
    ));
    s.show_only = false;
    s.hide = true;
    s.hide_ext = ".JS, png".into();
    assert!(!filter_keeps(
        &s,
        "",
        &row("GET", "https://a/x.js", 200, "", 0)
    ));
    assert!(filter_keeps(
        &s,
        "",
        &row("GET", "https://a/x.php", 200, "text/html", 0)
    ));
    assert!(s.summary().ends_with("Hiding .js, .png"));
}

#[test]
fn a_regex_keeps_its_quotes_and_parentheses() {
    let query = q(r#"path:/a respbody:/"handle":"[^"]+"/ (reqbody:/f\(id/ OR any:/x|(y)/)"#);
    let patterns: Vec<&str> = query.deep().iter().map(|d| d.regex.as_str()).collect();
    assert_eq!(patterns.len(), 3);
    for p in [r#""handle":"[^"]+""#, r"f\(id", "x|(y)"] {
        assert!(patterns.iter().any(|q| q.ends_with(p)), "{p}: {patterns:?}");
    }
    // Paths are no regexes.
    assert_eq!(q("respbody:/etc/passwd path:/x/").deep().len(), 1);
}

#[test]
fn tool_parameter_names_are_keys() {
    let x = get("GET", "http://a.test/api/users", 200);
    assert!(keeps("contains:api/us", &x) && !keeps("contains:nope", &x));
    assert_eq!(q("body_contains:tok").deep()[0].fields, Fields::ALL);
}

/// Whether the first header or body term of `query` matches `text`.
fn finds(query: &str, text: &str) -> bool {
    q(query).deep()[0].regex.is_match(text)
}

#[test]
fn regex_flags() {
    assert!(finds("respbody:/cache|hit/i", "a HIT"));
    assert!(finds(r#"respbody:"/a b/i""#, "A B"));
    let case = TextOpts {
        case: true,
        ..TextOpts::default()
    };
    for (query, want) in [("any:/token/", false), ("any:/token/i", true)] {
        let query = Query::parse(query, case).expect("parses");
        assert_eq!(query.deep()[0].regex.is_match("TOKEN"), want);
    }
    assert!(!finds("body:/a.b/", "a\nb") && finds("body:/a.b/s", "a\nb"));
    assert!(!finds("body:/^b$/", "a\r\nb\r\nc") && finds("body:/^b$/m", "a\r\nb\r\nc"));
    assert!(finds("body:/^b.c$/ism", "a\nB\nC\n"));
    // A flag ends the regex as the bare slash does: quotes and parentheses in it stay its own.
    let query = q(r#"(respbody:/"(id|sub)":"[^"]+"/i OR status:404)"#);
    assert!(query.deep()[0].regex.is_match(r#"{"ID":"7"}"#));
    // The index narrows by the pattern's text, flags included.
    let query = q("body:/needle.*pin/is");
    assert_eq!(
        literal::required(query.deep()[0].regex.as_str(), 3, |c| c.is_alphanumeric()),
        [["needle"], ["pin"]]
    );
    for bad in ["respbody:/x/g", "respbody:/x/ix", "any:\"/x y/u\""] {
        assert!(err(bad).starts_with("Unknown regex flag "), "{bad}");
    }
    // Paths are text.
    for path in ["/etc/passwd", "/api/session", "/admin/sms", "/a/I"] {
        let query = format!("respbody:{path}");
        assert!(finds(&query, path), "{path}");
        assert!(!finds(&query, "/"), "{path}");
    }
}

#[test]
fn a_head_is_a_list_of_lines() {
    let head = "HTTP/1.1 200 OK\r\nServer: a\r\nX-Cache: HIT\r\n\r\n";
    for query in ["respheader:/^x-cache: hit$/", "header:/^server:/i"] {
        assert!(finds(query, head), "{query}");
    }
    assert!(!finds("resp:/^server:/", head), "a body is one text");
}

#[test]
fn a_regex_may_hold_blanks() {
    assert!(finds(
        "respbody:/used or has expired/",
        "It was USED or has expired."
    ));
    assert!(finds(
        "status:200 respbody:/[1-9] found/i path:/x",
        "3 found"
    ));
    assert!(finds(r"body:/a [^/]+ b\/c/", "a x b/c"));
    assert!(finds(r#"(body:/say "(hi|ho) x"/)"#, r#"say "ho x""#));
    // Other terms end it.
    assert_eq!(
        q("respbody:/internal OR respbody:/localhost").deep().len(),
        2
    );
    assert!(finds("respbody:/webhook OR path:/", "/webhook"));
    assert!(finds("respbody:/webhook -path:/assets/", "/webhook"));
}

#[test]
fn a_blank_after_the_colon() {
    let x = get("GET", "https://a.test/api", 404);
    assert!(keeps("status: 404 path: /api method: \"get\"", &x));
    assert!(!keeps("status: 500", &x));
    assert!(finds("respbody: /a b/i", "A B"));
    for (query, key) in [
        ("query: status:404", "query"),
        ("path:/a query:", "query"),
        ("status: OR path:/a", "status"),
        ("status: (404)", "status"),
        ("tag:\"\"", "tag"),
        ("host:! path:/", "host"),
    ] {
        let e = err(query);
        assert!(e.starts_with(&format!("Nothing after {key}: ")), "{e}");
    }
}

#[test]
fn unknown_keys_are_errors_that_list_the_keys() {
    for bad in [
        "content:review",
        "-near:next",
        "str:\"/docs\"",
        "Location:",
        "search: String",
        "resp.body:x",
    ] {
        let e = err(bad);
        assert!(
            e.starts_with("Unknown key ") && e.contains(" respbody,"),
            "{e}"
        );
    }
    assert!(err("a:b").contains("any:\"a:b\" for headers and bodies"));
    let x = get("GET", "http://10.0.0.1:8080/", 200);
    for text in ["10.0.0.1:8080", "http://10.0.0.1", "\"p://1\""] {
        assert!(keeps(text, &x), "{text}");
    }
    assert!(keeps(
        "localhost:3000/a",
        &get("GET", "http://localhost:3000/a", 200)
    ));
    // The search box of a desktop filter over bodies, or for a regex.
    let deep = TextOpts {
        deep: true,
        ..TextOpts::default()
    };
    assert!(Query::parse("platform:admin", deep).is_ok());
}

#[test]
fn every_key_is_a_key_of_the_grammar() {
    for key in KEYS.iter().chain([&BODY_CONTAINS]) {
        let value = match *key {
            "status" | "len" => "200",
            "class" => "html",
            "hl" => "red",
            "params" | "edited" | "dropped" | "tls" => "yes",
            _ => "x",
        };
        for query in [format!("{key}: {value}"), format!("not {key}:{value}")] {
            let query = Query::parse(&query, TextOpts::default()).expect("a term");
            assert_eq!(query.note(), None, "{key}");
        }
    }
}

#[test]
fn quotes_have_to_close() {
    for bad in ["respbody:\"a b", "\"a", "path:/x \"", r#"any:"c:\""#] {
        assert!(err(bad).starts_with("Missing closing \" "), "{bad}");
    }
    assert!(finds(
        r#"respbody:"\"role\": \"admin\"""#,
        r#"{"role": "admin"}"#
    ));
    assert!(
        finds(r#"respbody:"c:\\dir\\""#, r"c:\\dir\\"),
        "other escapes stay"
    );
    assert!(finds("respbody:/\"/", "a\"b"));
}

#[test]
fn operators_in_lower_case_and_glued() {
    let x = get("GET", "https://a.test/x", 404);
    assert!(keeps("status:500 or status:404", &x));
    assert!(keeps("status:404 and path:/x", &x));
    assert!(!keeps("not status:404", &x) && !keeps("!status:404", &x));
    assert!(!keeps("not (status:404)", &x) && !keeps("!(status:404)", &x));
    assert!(!keeps("not granted", &x), "text");
}

#[test]
fn comparisons_and_negated_values() {
    let x = get("GET", "https://a.test/graphql", 404);
    for yes in [
        "status:>=400",
        "status>=400 status<500",
        "status:<=404",
        "status:!=500",
        "status!=500",
        "status:!500,503",
        "status:40x",
        "status:4XX",
        "status:499-400",
        "status:500|404",
        "method!=POST",
        "path:!/api",
        "contains=/graph",
    ] {
        assert!(keeps(yes, &x), "{yes}");
    }
    for no in [
        "status:>404",
        "status:<404",
        "status:!404",
        "status:41x",
        "path:!/graphql",
    ] {
        assert!(!keeps(no, &x), "{no}");
    }
    assert!(
        !keeps("status:<400", &get("GET", "https://a/", 0)),
        "no response"
    );
    assert_eq!(q("body_contains=tok").deep()[0].fields, Fields::ALL);
    assert!(finds("respbody:!important", "a !important"));
    assert!(keeps(
        "len>100",
        &X {
            len: 200,
            ..X::default()
        }
    ));
}

#[test]
fn values_as_people_write_them() {
    let x = get("GET", "https://id.a.test:8443/api/search?q=1&x=2", 200);
    for yes in [
        "host:*.a.test",
        "host:https://id.a.test:8443/",
        "host:id.a.test:8443|b.test",
        "path:/api/*",
        "path:/search?q",
        "url:*/api/search*",
        "query:?q=1",
        "ext:*.php OR path:/api",
    ] {
        assert!(keeps(yes, &x), "{yes}");
    }
    assert!(!keeps("path:/search?z", &x) && !keeps("path:q=1", &x));
    assert_eq!(q("host:https://a.test/").hints().hosts, ["a.test"]);
    for grey in ["hl:gray", "hl:grey"] {
        let query = q(grey);
        assert_eq!(query.hints().hl.as_deref(), Some("any"));
        for hl in ["gray", "grey"] {
            assert!(keeps(grey, &X { hl, ..X::default() }));
        }
    }
    assert!(finds("respbody:alert(1)", "<x onerror=alert(1)>"));
    assert!(finds("respbody:f(g(1),2)", "f(g(1),2)"));
}

#[test]
fn terms_that_run_together_are_errors() {
    for (bad, start) in [
        (
            "status:200 respbody:f(a, b)",
            "The ( right after respbody:f ",
        ),
        ("respbody:f(\"a\")", "The ( right after "),
        ("req:/a|req:/b", "Write OR with blanks "),
        ("method:GET|status:404", "Write OR with blanks "),
        ("method:GET, POST", "Nothing after the last comma "),
        ("host:a.test/api", "host takes part of a host name"),
        ("host:a.*b", "host takes part of a host name"),
    ] {
        let e = err(bad);
        assert!(e.starts_with(start), "{bad}: {e}");
    }
    assert!(err(&"(".repeat(100_000)).starts_with("Too many nested"));
    assert!(err(&format!("a{}", "(".repeat(100_000))).starts_with("Too many nested"));
}

#[test]
fn a_value_that_a_key_does_not_take_is_an_error() {
    for (bad, want) in [
        ("tls:1.3", "tls takes yes or no, not 1.3."),
        (
            "len:big",
            "len takes 1000, >1000, <=1000 or 10-20, not big.",
        ),
        (
            "status:ok",
            "status takes 404, 4xx, >=400 or 400-403, not ok.",
        ),
    ] {
        assert_eq!(err(bad), want);
    }
    assert!(err("class:nope").starts_with("class takes html,"));
    assert!(err("hl:mauve").starts_with("hl takes red,"));
}

#[test]
fn the_note_names_what_was_read_as_text() {
    let note = |s: &str| q(s).note();
    assert_eq!(
        note("path:/a|/b").as_deref(),
        Some("Searched as text: path:/a|/b (separate alternatives with commas: path:/a,/b).")
    );
    for doubtful in [
        "path:/^/api.*/",
        r"url:/v\d+/i",
        "respbody:a|b",
        "respbody:'a",
        "status=404",
    ] {
        let n = note(doubtful).expect("a note");
        assert!(n.starts_with("Searched as text: "), "{n}");
    }
    let n = note("createWebhook \"address internal\"").expect("a note");
    assert!(
        n.starts_with("Bare words (createWebhook, address internal) "),
        "{n}"
    );
    for fine in [
        "tls:yes status:4xx,500 -ext:js",
        "https://a.test/x POST next= format=pdf",
        "path:\"/a|/b\" respbody:/a|b/ respbody:\"a|b\" any:x",
        r"path:..\..\windows",
        "",
    ] {
        assert_eq!(note(fine), None, "{fine}");
    }
}

#[test]
fn a_tag_is_matched_by_a_part_or_by_its_start() {
    let of = |tag: &'static str| X {
        tag,
        ..get("GET", "http://h.test/", 200)
    };
    for (query, tags) in [
        ("tag:t1-", &["t1-i1", "ct1-i1", "x-t1-y"][..]),
        ("tag:^t1-", &["t1-i1"][..]),
        ("tag:^T1-,^c-", &["t1-i1", "c-conv-1"][..]),
        ("-tag:^t1-", &["ct1-i1", "x-t1-y", "c-conv-1", ""][..]),
        ("tag:^", &["t1-i1", "ct1-i1", "x-t1-y", "c-conv-1"][..]),
        ("-(-tag:^) tag:^c", &["ct1-i1", "c-conv-1"][..]),
        ("(-tag:^) OR tag:^c-", &["c-conv-1", ""][..]),
    ] {
        let all = ["t1-i1", "ct1-i1", "x-t1-y", "c-conv-1", ""];
        let found: Vec<&str> = all.into_iter().filter(|t| keeps(query, &of(t))).collect();
        assert_eq!(found, tags, "{query}");
        assert_eq!(q(query).note(), None, "{query}");
    }
}

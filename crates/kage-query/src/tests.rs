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
fn urls_and_unknown_keys_stay_text() {
    let x = get("GET", "https://x.test/p", 200);
    assert!(keeps("https://x.test", &x));
    assert!(!keeps("https://y.test", &x));
    assert!(keeps(
        "len:big",
        &X {
            url: "https://a/len:big",
            ..X::default()
        }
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
    assert!(
        keeps(
            "class:nope",
            &X {
                url: "https://a/class:nope",
                ..X::default()
            }
        ),
        "an unknown class is text"
    );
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

#[test]
fn a_value_that_a_key_does_not_take_is_named() {
    let note = |q: &str| Query::parse(q, TextOpts::default()).unwrap().note();
    assert_eq!(
        note("host:a.test tls:1.3 len:big").as_deref(),
        Some(
            "Searched as text: tls:1.3 (tls takes yes or no); len:big (len takes 1000, >1000, <=1000 or 10-20)."
        )
    );
    for fine in [
        "tls:yes status:4xx,500",
        "https://a.test/x foo:bar",
        "\"tls:1.3\"",
        "",
    ] {
        assert_eq!(note(fine), None, "{fine}");
    }
}

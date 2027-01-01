//! End-to-end checks of the built-in active scanner: XML/SOAP insertion points, stored XSS,
//! the per-point injection checks, the request- and host-level checks, labelled blind hits and
//! a clean run of the whole library.

mod common;

use std::collections::HashMap;
use std::process::Command;
use std::sync::{Arc, Mutex};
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

fn tag(p: &Project) -> String {
    p.json("t", &["session", "info"])["tag"]
        .as_str()
        .expect("session tag")
        .to_owned()
}

fn wait_job(p: &Project, job: &Value) -> Value {
    let id = job["job"].as_str().expect("job handle").to_owned();
    eventually(300, || {
        let v = p.json("t", &["job", "wait", &id, "--timeout", "30"]);
        (v["state"] != "running").then_some(v)
    })
}

/// The id of the recorded exchange whose URL ends with `suffix`.
fn exchange(p: &Project, suffix: &str) -> String {
    eventually(10, || {
        rows(&p.ok("t", &["ls", "--scope", "all", "--limit", "100"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.ends_with(suffix)))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    })
}

/// Every filed issue (`issue ls`), plus each one's URL resolved through its exchange.
fn issues_with_url(p: &Project) -> Vec<(Value, String)> {
    let mut seen: HashMap<String, String> = HashMap::new();
    let all = rows(&p.ok("t", &["issue", "ls", "--scope", "all", "--limit", "500"]));
    all.into_iter()
        .map(|i| {
            let x = i["x"].as_str().unwrap_or_default().to_owned();
            let url = seen.entry(x.clone()).or_insert_with(|| {
                p.json("t", &["call", "history.get", &format!(r#"{{"id":"{x}"}}"#)])["url"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            });
            (i, url.clone())
        })
        .collect()
}

/// Percent-decodes a query value (`+` is a space).
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz");
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `s` with the HTML special characters encoded.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// `X*Y` of the first `{{X*Y}}` in `v` (decimal digits only).
fn template_product(v: &str) -> Option<String> {
    let start = v.find("{{")? + 2;
    let end = start + v[start..].find("}}")?;
    let (x, y) = v[start..end].split_once('*')?;
    Some((x.parse::<u64>().ok()? * y.parse::<u64>().ok()?).to_string())
}

/// `X*Y` of `marker(X*Y)` in `v` (decimal digits only).
fn call_product(v: &str, marker: &str) -> Option<String> {
    let at = v.find(marker)? + marker.len();
    let rest = &v[at..];
    let (x, y) = rest[..rest.find(')')?].split_once('*')?;
    Some((x.parse::<u64>().ok()? * y.parse::<u64>().ok()?).to_string())
}

/// The word and product of an `echo WORD$((X*Y))` in `v`, printed as `WORD<X*Y>` by a shell.
fn echo_word(v: &str) -> Option<String> {
    let at = v.find("$((")?;
    let before = &v[..at];
    let expr_rest = &v[at + 3..];
    let expr_end = expr_rest.find("))")?;
    let (x, y) = expr_rest[..expr_end].split_once('*')?;
    let product = x.trim().parse::<u64>().ok()? * y.trim().parse::<u64>().ok()?;
    let start = before.rfind("echo ")? + 5;
    let word = before[start..].split_whitespace().next()?;
    (!word.is_empty()).then(|| format!("{word}{product}"))
}

/// Whether `body` declares a general external entity for `file:///etc/passwd` in its DOCTYPE
/// and references that entity after the DOCTYPE ends.
fn xml_resolves_passwd(body: &str) -> bool {
    let Some(dtd_start) = body.find("<!DOCTYPE") else {
        return false;
    };
    let Some(dtd_end_rel) = body[dtd_start..].find("]>") else {
        return false;
    };
    let dtd = &body[dtd_start..dtd_start + dtd_end_rel];
    let doc = &body[dtd_start + dtd_end_rel + 2..];
    let mut rest = dtd;
    while let Some(pos) = rest.find("<!ENTITY") {
        let after = &rest[pos + "<!ENTITY".len()..];
        let Some(decl_end) = after.find('>') else {
            return false;
        };
        let mut parts = after[..decl_end].split_whitespace();
        let (Some(name), Some(kind), Some(uri)) = (parts.next(), parts.next(), parts.next()) else {
            rest = &after[decl_end + 1..];
            continue;
        };
        let uri = uri
            .strip_prefix('"')
            .and_then(|u| u.strip_suffix('"'))
            .or_else(|| uri.strip_prefix('\'').and_then(|u| u.strip_suffix('\'')));
        if name != "%"
            && kind == "SYSTEM"
            && uri == Some("file:///etc/passwd")
            && doc.contains(&format!("&{name};"))
        {
            return true;
        }
        rest = &after[decl_end + 1..];
    }
    false
}

/// One `key="value"` attribute of an SSI directive's arguments.
fn attr(args: &str, name: &str) -> String {
    let needle = format!("{name}=\"");
    args.find(&needle)
        .and_then(|i| {
            let after = &args[i + needle.len()..];
            after.find('"').map(|e| after[..e].to_owned())
        })
        .unwrap_or_default()
}

/// Server-side-includes emulation: `set` stores a variable, `echo` prints it, directives vanish.
fn ssi(v: &str) -> String {
    let mut vars: Vec<(String, String)> = Vec::new();
    let mut out = String::new();
    let mut rest = v;
    while let Some(i) = rest.find("<!--#") {
        out.push_str(&rest[..i]);
        rest = &rest[i + 5..];
        let Some(end) = rest.find("-->") else { break };
        let dir = rest[..end].trim();
        if let Some(args) = dir.strip_prefix("set ") {
            vars.push((attr(args, "var"), attr(args, "value")));
        } else if let Some(args) = dir.strip_prefix("echo ") {
            let k = attr(args, "var");
            if let Some((_, val)) = vars.iter().rev().find(|(n, _)| *n == k) {
                out.push_str(val);
            }
        }
        rest = &rest[end + 3..];
    }
    out.push_str(rest);
    out
}

const SOAP: &str = "<?xml version=\"1.0\"?><soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><m:GetUser xmlns:m=\"urn:u\" lang=\"en\"><m:id>42</m:id><m:name><![CDATA[a<b]]></m:name><m:tag>x</m:tag><m:tag>y &amp; z</m:tag><m:empty/></m:GetUser></soap:Body></soap:Envelope>";

#[test]
fn soap_xml_points_xxe_and_xml_injection() {
    let p = Project::new("active-soap");
    p.ok("t", &["config", "set", "pacer.rps", "1000"]);
    let app = Target::start(|r| {
        if r.body.contains("<soap:Body>") && xml_resolves_passwd(&r.body) {
            return (
                200,
                "text/xml",
                "<r>root:x:0:0:root:/root:/bin/sh</r>".to_owned(),
            );
        }
        // The CDATA of the recorded body ends in `]]>`; only the injected `>]]>` is broken markup.
        if r.body.contains(">]]>") {
            return (
                500,
                "text/xml",
                "<faultstring>org.xml.sax.SAXParseException: The element type \"m:id\" must be terminated</faultstring>".to_owned(),
            );
        }
        (200, "text/xml", "<ok/>".to_owned())
    });
    let ex = p.json(
        "t",
        &[
            "send",
            "--url",
            &app.url("/ws"),
            "--method",
            "POST",
            "--set-header",
            "Content-Type: text/xml",
            "--body",
            SOAP,
        ],
    )["id"]
        .as_str()
        .expect("exchange id")
        .to_owned();

    let id = "xml:/soap:Envelope/soap:Body/m:GetUser/m:id";
    let pts = rows(&p.ok("t", &["scan", "points", &ex]));
    assert!(
        pts.iter().any(|r| r["id"] == id),
        "XML points missing: {pts:?}"
    );
    p.ok(
        "t",
        &[
            "exec",
            "-e",
            &format!(r#"scan.probe("{ex}", "{id}", "1<2")"#),
        ],
    );
    let body = app.requests().pop().expect("the probe").body;
    assert!(
        body.contains("<m:id>1&lt;2</m:id>"),
        "the escaped value was not written: {body}"
    );

    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "scan",
            "--from",
            &ex,
            "--builtin",
            "xxe,xml-injection",
        ],
    );
    let done = wait_job(&p, &job);
    assert_eq!(done["state"], "done", "{done}");
    let found = issues_with_url(&p);
    let title = found
        .iter()
        .find(|(i, _)| i["rule"] == "xxe")
        .map(|(i, _)| i["title"].as_str().unwrap_or_default().to_owned());
    assert!(
        title
            .as_deref()
            .is_some_and(|t| t.contains("xml /soap:Envelope/soap:Body/m:GetUser/m:id")),
        "no in-document XXE finding: {found:?}"
    );
    assert!(
        found.iter().any(|(i, _)| i["rule"] == "xml-injection"),
        "no XML injection finding: {found:?}"
    );
}

#[test]
fn stored_xss_found_in_another_page() {
    let p = Project::new("active-stored");
    p.ok("t", &["config", "set", "pacer.rps", "1000"]);
    let comments: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let names = Arc::new(Mutex::new(Vec::new()));
    let (c2, n2) = (Arc::clone(&comments), Arc::clone(&names));
    let app = Target::start(move |r| {
        let mut words = r.line.split_whitespace();
        let method = words.next().unwrap_or("GET");
        let target = words.next().unwrap_or("/");
        let path = target.split('?').next().unwrap_or("/");
        let form = |key: &str| {
            r.body.split('&').find_map(|kv| {
                let (k, v) = kv.split_once('=')?;
                (unescape(k) == key).then(|| unescape(v))
            })
        };
        match (method, path) {
            ("POST", "/comment") => {
                c2.lock()
                    .expect("comments lock")
                    .push(form("text").unwrap_or_default());
                (200, "text/plain", "ok".to_owned())
            }
            ("POST", "/profile") => {
                n2.lock()
                    .expect("names lock")
                    .push(form("name").unwrap_or_default());
                (200, "text/plain", "ok".to_owned())
            }
            ("GET", "/board") => {
                let items: String = c2
                    .lock()
                    .expect("comments lock")
                    .iter()
                    .map(|c| format!("<li>{c}</li>"))
                    .collect();
                (
                    200,
                    "text/html",
                    format!("<html><body><ul>{items}</ul></body></html>"),
                )
            }
            ("GET", "/me") => {
                let items: String = n2
                    .lock()
                    .expect("names lock")
                    .iter()
                    .map(|n| format!("<p>{}</p>", html_escape(n)))
                    .collect();
                (
                    200,
                    "text/html",
                    format!("<html><body>{items}</body></html>"),
                )
            }
            _ => (404, "text/plain", "nope".to_owned()),
        }
    });
    let (tag, proxy) = (tag(&p), p.proxy());
    fetch(&proxy, &tag, &app.url("/board"));
    fetch(&proxy, &tag, &app.url("/me"));
    let comment = p.json(
        "t",
        &[
            "send",
            "--url",
            &app.url("/comment"),
            "--method",
            "POST",
            "--set-header",
            "Content-Type: application/x-www-form-urlencoded",
            "--body",
            "text=hello",
        ],
    )["id"]
        .as_str()
        .expect("comment exchange")
        .to_owned();
    let profile = p.json(
        "t",
        &[
            "send",
            "--url",
            &app.url("/profile"),
            "--method",
            "POST",
            "--set-header",
            "Content-Type: application/x-www-form-urlencoded",
            "--body",
            "name=bob",
        ],
    )["id"]
        .as_str()
        .expect("profile exchange")
        .to_owned();

    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "scan",
            "--from",
            &format!("{comment},{profile}"),
            "--builtin",
            "xss-stored",
        ],
    );
    let done = wait_job(&p, &job);
    assert_eq!(done["state"], "done", "{done}");
    let found = issues_with_url(&p);
    let stored = found
        .iter()
        .find(|(i, _)| {
            i["rule"] == "xss-stored"
                && i["title"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("form text")
        })
        .unwrap_or_else(|| panic!("no stored XSS for form text: {found:?}"));
    assert!(
        stored.1.ends_with("/board"),
        "the finding is not about the page that shows the value: {stored:?}"
    );
    assert!(
        found.iter().any(|(i, _)| {
            i["rule"] == "input-stored"
                && i["title"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("form name")
        }),
        "no information finding for the encoded page: {found:?}"
    );
    assert!(
        !found.iter().any(|(i, _)| {
            i["rule"] == "xss-stored"
                && i["title"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("form name")
        }),
        "an encoded page was reported as stored XSS: {found:?}"
    );
}

#[test]
fn injection_checks_file_their_rules() {
    let p = Project::new("active-inject");
    p.ok("t", &["config", "set", "pacer.rps", "1000"]);
    let app = Target::start(|r| {
        let target = r.line.split_whitespace().nth(1).unwrap_or("/");
        let path = target.split('?').next().unwrap_or("/");
        let query = target.split_once('?').map_or("", |(_, q)| q);
        let v = query
            .split('&')
            .find_map(|kv| {
                let (k, val) = kv.split_once('=')?;
                (unescape(k) == "v").then(|| unescape(val))
            })
            .unwrap_or_default();
        match path {
            "/nosql" if v.contains('\'') => (
                500,
                "text/plain",
                "MongoServerError: unterminated string literal".to_owned(),
            ),
            "/nosql" => (200, "text/plain", v),
            "/ldap" if v.contains(')') || v.contains('*') => (
                500,
                "text/plain",
                "javax.naming.directory.InvalidSearchFilterException: Bad search filter".to_owned(),
            ),
            "/ldap" => (200, "text/plain", v),
            "/xpath" if v.contains('\'') => (
                500,
                "text/plain",
                "XPathException: Expected ')' in expression".to_owned(),
            ),
            "/xpath" => (200, "text/plain", v),
            "/code" => (
                200,
                "text/html",
                call_product(&v, "print(").unwrap_or_else(|| "no".to_owned()),
            ),
            "/tpl" => (
                200,
                "text/html",
                template_product(&v).unwrap_or_else(|| "no".to_owned()),
            ),
            "/ssi" => (200, "text/html", ssi(&v)),
            "/xslt" if v.contains("system-property('xsl:vendor')") => {
                (200, "text/html", "Apache Software Foundation".to_owned())
            }
            "/xslt" => (200, "text/html", "no".to_owned()),
            "/csti" => (
                200,
                "text/html",
                format!("<html ng-app><body>Hi {}</body></html>", html_escape(&v)),
            ),
            "/hpp" => (200, "text/html", format!("<a href=\"/next?v={v}\">n</a>")),
            "/tamper" if v.is_empty() || v == "@" => (
                500,
                "text/html",
                "javax.servlet.ServletException\n\tat com.app.Foo.invoke(Foo.java:12)\n".to_owned(),
            ),
            "/tamper" => (200, "text/html", v),
            "/transform" => (200, "text/html", v.replace("''", "'")),
            "/cmd" => (
                200,
                "text/html",
                echo_word(&v).unwrap_or_else(|| "no".to_owned()),
            ),
            "/plain" => (200, "text/html", format!("<p>{}</p>", html_escape(&v))),
            _ => (404, "text/plain", "nope".to_owned()),
        }
    });
    let (tag, proxy) = (tag(&p), p.proxy());
    let paths = [
        "nosql",
        "ldap",
        "xpath",
        "code",
        "tpl",
        "ssi",
        "xslt",
        "csti",
        "hpp",
        "tamper",
        "transform",
        "cmd",
        "plain",
    ];
    let mut ids = Vec::new();
    for path in paths {
        fetch(&proxy, &tag, &app.url(&format!("/{path}?v=a")));
        ids.push(eventually(10, || {
            rows(&p.ok("t", &["ls", "--scope", "all", "--limit", "100"]))
                .into_iter()
                .find(|r| {
                    r["url"]
                        .as_str()
                        .is_some_and(|u| u.contains(&format!("/{path}?")))
                })
                .and_then(|r| r["id"].as_str().map(str::to_owned))
        }));
    }
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "scan",
            "--from",
            &ids.join(","),
            "--builtin",
            "nosqli,ldap,xpath,code-injection,ssti,ssi,xslt,csti,hpp,param-tamper,suspect-transform,cmdi",
            "--strength",
            "medium",
        ],
    );
    let done = wait_job(&p, &job);
    assert_eq!(done["state"], "done", "{done}");
    let found = issues_with_url(&p);
    for (path, rule) in [
        ("/nosql", "nosqli-error"),
        ("/ldap", "ldap-injection"),
        ("/xpath", "xpath-injection"),
        ("/code", "code-injection"),
        ("/tpl", "ssti"),
        ("/ssi", "ssi"),
        ("/xslt", "xslt-injection"),
        ("/csti", "csti"),
        ("/hpp", "hpp"),
        ("/tamper", "param-tamper"),
        ("/transform", "suspect-transform"),
        ("/cmd", "cmdi-output"),
    ] {
        assert!(
            found
                .iter()
                .any(|(i, url)| i["rule"] == rule && url.contains(path)),
            "no {rule} finding for {path}: {found:?}\nrows: {}",
            p.ok(
                "t",
                &[
                    "job",
                    "rows",
                    job["job"].as_str().expect("job handle"),
                    "--limit",
                    "500"
                ]
            )
        );
    }
    assert!(
        !found.iter().any(|(_, url)| url.contains("/plain")),
        "the benign page got findings: {found:?}"
    );
}

#[test]
fn reflected_payloads_get_no_injection_findings() {
    let p = Project::new("active-reflect-safe");
    p.ok("t", &["config", "set", "pacer.rps", "1000"]);
    let app = Target::start(|r| {
        let target = r.line.split_whitespace().nth(1).unwrap_or("/");
        let path = target.split('?').next().unwrap_or("/");
        let query = target.split_once('?').map_or("", |(_, q)| q);
        let raw_v = query
            .split('&')
            .find_map(|kv| {
                let (k, val) = kv.split_once('=')?;
                (unescape(k) == "v").then_some(val)
            })
            .unwrap_or_default();
        let decoded_v = unescape(raw_v);
        match path {
            "/verbatim" => (200, "text/plain", raw_v.to_owned()),
            "/decoded" => (200, "text/plain", decoded_v),
            "/escaped" => (
                200,
                "text/html",
                format!("<p>{}</p>", html_escape(&decoded_v)),
            ),
            "/echo.php" => {
                let body = format!(
                    "raw={raw_v}\ndecoded={decoded_v}\nescaped={}\nbody={}",
                    html_escape(&decoded_v),
                    r.body
                );
                (200, "text/plain", body)
            }
            "/cgi-bin/echo.cgi" => {
                let ua = r.header("user-agent").unwrap_or_default();
                let referer = r.header("referer").unwrap_or_default();
                let body = format!(
                    "raw={raw_v}\ndecoded={decoded_v}\nescaped={}\nua={ua}\nreferer={referer}\n",
                    html_escape(&decoded_v)
                );
                (200, "text/plain", body)
            }
            _ => (404, "text/plain", "nope".to_owned()),
        }
    });
    let (tag, proxy) = (tag(&p), p.proxy());
    let paths = [
        "/verbatim?v=a",
        "/decoded?v=a",
        "/escaped?v=a",
        "/echo.php?v=a",
        "/cgi-bin/echo.cgi?v=a",
    ];
    let mut ids = Vec::new();
    for path in paths {
        fetch(&proxy, &tag, &app.url(path));
        ids.push(exchange(&p, path));
    }
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "scan",
            "--from",
            &ids.join(","),
            "--builtin",
            "nosqli,ldap,xpath,code-injection,ssti,ssi,xslt,cmdi,shellshock,php-cgi,xxe,xml-injection,param-tamper,suspect-transform",
            "--strength",
            "medium",
        ],
    );
    let done = wait_job(&p, &job);
    assert_eq!(done["state"], "done", "{done}");
    let mut found = issues_with_url(&p);
    // The pages lack security headers: passive findings are right.
    found.retain(|(i, _)| i["source"] == "active");
    assert!(
        found.is_empty(),
        "reflecting payloads produced false injection findings: {found:?}"
    );
}

/// `s` with every `<` dropped unless it opens or closes an `img` tag (any case).
fn img_only(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, c) in s.char_indices() {
        if c == '<' {
            let rest = &s[i + 1..];
            let rest = rest.strip_prefix('/').unwrap_or(rest);
            if !rest.get(..3).is_some_and(|t| t.eq_ignore_ascii_case("img")) {
                continue;
            }
        }
        out.push(c);
    }
    out
}

#[test]
fn xss_cheatsheet_vectors_file_their_rules() {
    let p = Project::new("active-xss-cheatsheet");
    p.ok("t", &["config", "set", "pacer.rps", "1000"]);
    let app = Target::start(|r| {
        let target = r.line.split_whitespace().nth(1).unwrap_or("/");
        let path = target.split('?').next().unwrap_or("/");
        let query = target.split_once('?').map_or("", |(_, q)| q);
        let v = query
            .split('&')
            .find_map(|kv| {
                let (k, val) = kv.split_once('=')?;
                (unescape(k) == "v").then(|| unescape(val))
            })
            .unwrap_or_default();
        let body = match path {
            "/imgonly" => format!("<html><body>{}</body></html>", img_only(&v)),
            "/jsstr" => format!(
                "<html><body><script>var s = '{}';</script></body></html>",
                v.replace('<', "\\x3c")
                    .replace('>', "\\x3e")
                    .replace('"', "\\\"")
            ),
            "/attr" => format!(
                "<html><body><input value=\"{}\"></body></html>",
                v.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            ),
            "/href" => format!(
                "<html><body><a href=\"{}\">x</a></body></html>",
                html_escape(&v.replace("javascript:", ""))
            ),
            "/ng" => format!(
                "<html ng-app><head><script src=\"/js/angular/1.4.7/angular.min.js\"></script></head><body>Hi {}</body></html>",
                html_escape(&v)
            ),
            "/vue" => format!(
                "<html><head><script src=\"https://unpkg.com/vue@2.6.14/dist/vue.js\"></script></head><body><div id=app>{}</div></body></html>",
                v.replace("{{", "").replace("}}", "")
            ),
            // HTML-escaped but not URL-encoded in a link's query: not a javascript: URL.
            "/qhref" => format!(
                "<html><body><a href=\"?p=2&amp;q={}\">next</a></body></html>",
                html_escape(&v)
            ),
            "/plain" => format!("<p>{}</p>", html_escape(&v)),
            _ => return (404, "text/plain", "nope".to_owned()),
        };
        (200, "text/html", body)
    });
    let (tag, proxy) = (tag(&p), p.proxy());
    let paths = [
        "imgonly", "jsstr", "attr", "href", "ng", "vue", "qhref", "plain",
    ];
    let mut ids = Vec::new();
    for path in paths {
        fetch(&proxy, &tag, &app.url(&format!("/{path}?v=a")));
        ids.push(exchange(&p, &format!("/{path}?v=a")));
    }
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "scan",
            "--from",
            &ids.join(","),
            "--builtin",
            "xss,csti,dangling-markup",
            "--strength",
            "medium",
        ],
    );
    let done = wait_job(&p, &job);
    assert_eq!(done["state"], "done", "{done}");
    let found = issues_with_url(&p);
    let find = |path: &str, rule: &str, title: &str| {
        found
            .iter()
            .find(|(i, url)| {
                i["rule"] == rule
                    && url.contains(path)
                    && i["title"].as_str().is_some_and(|t| t.contains(title))
            })
            .unwrap_or_else(|| panic!("no {rule} {title:?} finding for {path}: {found:?}"))
    };
    find("/imgonly", "xss-reflected", "(filter bypass)");
    find("/imgonly", "dangling-markup", "Dangling markup");
    find("/jsstr", "xss-script", "(JavaScript string breakout)");
    find("/attr", "xss-attribute", "(attribute breakout)");
    find("/href", "xss-url", "(javascript: URL filter bypass)");
    find("/vue", "csti", "(Vue directive)");
    let ng = find("/ng", "csti", "Client-side template injection");
    let shown = p.json("t", &["issue", "show", &ng.0["id"].to_string()]);
    assert!(
        shown["detail"]
            .as_str()
            .is_some_and(|d| d.contains("Sandbox escape for AngularJS 1.4.7")),
        "{shown}"
    );
    assert!(
        !found
            .iter()
            .any(|(_, url)| url.contains("/plain") || url.contains("/qhref")),
        "a benign page got findings: {found:?}"
    );
}

#[test]
fn request_checks_file_their_rules() {
    let p = Project::new("active-request");
    p.ok("t", &["config", "set", "pacer.rps", "1000"]);
    let cache: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let status = Arc::new(Mutex::new(0u16));
    let (c2, s2) = (Arc::clone(&cache), Arc::clone(&status));
    let app = Target::start_full(move |r| {
        let mut parts = r.line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("/");
        let path = target.split('?').next().unwrap_or("/");
        let query = target.split_once('?').map_or("", |(_, q)| q);
        let host = r
            .header("x-forwarded-host")
            .or_else(|| r.header("host"))
            .unwrap_or("h")
            .to_owned();
        let json = |body: String| (200, "application/json", Vec::new(), body);
        match (method, path) {
            ("TRACE", _) => {
                let echo: String = r
                    .headers
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}\n"))
                    .collect();
                (200, "text/plain", Vec::new(), echo)
            }
            ("OPTIONS", _) => (
                200,
                "text/plain",
                vec![("Allow".to_owned(), "GET, POST, PUT, DELETE".to_owned())],
                String::new(),
            ),
            ("GET", "/cors") => (
                200,
                "text/plain",
                vec![
                    (
                        "Access-Control-Allow-Origin".to_owned(),
                        r.header("origin").unwrap_or("*").to_owned(),
                    ),
                    (
                        "Access-Control-Allow-Credentials".to_owned(),
                        "true".to_owned(),
                    ),
                ],
                "cors".to_owned(),
            ),
            ("GET", "/reset") => (
                200,
                "text/html",
                Vec::new(),
                format!("<a href=\"http://{host}/reset/confirm\">reset</a>"),
            ),
            ("GET", "/cached") => {
                let mut c = c2.lock().expect("comments lock");
                let body = c
                    .entry(target.to_owned())
                    .or_insert_with(|| format!("<script src=\"//{host}/app.js\"></script>"))
                    .clone();
                (200, "text/html", Vec::new(), body)
            }
            ("GET", "/admin") => (403, "text/plain", Vec::new(), "forbidden".to_owned()),
            ("GET", "/admin/.") => (200, "text/plain", Vec::new(), "admin panel".to_owned()),
            ("POST", "/form") | ("GET", "/form") => {
                (200, "text/html", Vec::new(), "<p>saved</p>".to_owned())
            }
            ("GET", "/.git/config") => (
                200,
                "text/plain",
                Vec::new(),
                "[core]\n\trepositoryformatversion = 0\n".to_owned(),
            ),
            ("GET", "/static/") => (
                200,
                "text/html",
                Vec::new(),
                "<title>Index of /static</title>".to_owned(),
            ),
            ("GET", "/static/app.css") => (200, "text/css", Vec::new(), "body{}".to_owned()),
            ("GET", "/index.php") => (200, "text/html", Vec::new(), "<p>home</p>".to_owned()),
            ("GET", "/index.php.bak") => {
                (200, "text/plain", Vec::new(), "<?php echo 1; ?>".to_owned())
            }
            ("POST", "/graphql") if r.body.contains("__schema") => {
                json("{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"}}}}".to_owned())
            }
            ("GET", "/graphql") if query.contains("__typename") => {
                json("{\"data\":{\"__typename\":\"Query\"}}".to_owned())
            }
            ("GET", "/api/me") => {
                if r.header("authorization")
                    .is_some_and(|a| a.split('.').count() == 3)
                {
                    json("{\"user\":\"john\"}".to_owned())
                } else {
                    (401, "text/plain", Vec::new(), "no".to_owned())
                }
            }
            ("GET", "/spring") if query.contains("class.module.classLoader") => {
                (400, "text/plain", Vec::new(), "bad".to_owned())
            }
            ("POST", "/proto") => {
                let mut s = s2.lock().expect("status lock");
                if r.body.contains("\"__proto__\":{\"status\":510") {
                    *s = 510;
                } else if r.body.contains("\"status\":0}") {
                    *s = 0;
                } else if r.body == "{,}" && *s == 0 {
                    return (400, "text/plain", Vec::new(), "bad".to_owned());
                }
                let status = *s;
                json(format!("{{\"statusCode\":{status}}}"))
            }
            _ => (404, "text/plain", Vec::new(), "nope".to_owned()),
        }
    });
    let (tag, proxy) = (tag(&p), p.proxy());
    let mut targets = Vec::new();
    for path in [
        "/cors",
        "/reset",
        "/cached",
        "/admin",
        "/static/app.css",
        "/index.php",
        "/spring?x=1",
    ] {
        fetch(&proxy, &tag, &app.url(path));
        targets.push(exchange(&p, path));
    }
    let send = |args: &[&str]| {
        p.json("t", args)["id"]
            .as_str()
            .expect("exchange id")
            .to_owned()
    };
    let form = send(&[
        "send",
        "--url",
        &app.url("/form"),
        "--method",
        "POST",
        "--set-header",
        "Content-Type: application/x-www-form-urlencoded",
        "--body",
        "a=1",
    ]);
    let graphql = send(&[
        "send",
        "--url",
        &app.url("/graphql"),
        "--method",
        "POST",
        "--set-header",
        "Content-Type: application/json",
        "--body",
        "{\"query\":\"{a}\"}",
    ]);
    let jwt = send(&[
        "send",
        "--url",
        &app.url("/api/me"),
        "--set-header",
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    ]);
    let proto = send(&[
        "send",
        "--url",
        &app.url("/proto"),
        "--method",
        "POST",
        "--set-header",
        "Content-Type: application/json",
        "--body",
        "{\"a\":1}",
    ]);
    targets.extend([form, graphql, jwt, proto]);
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "scan",
            "--from",
            &targets.join(","),
            "--builtin",
            "cors,host-header,cache-poisoning,forbidden-bypass,get-for-post,http-methods,hidden-files,dir-listing,backup-files,graphql,jwt,spring4shell,proto-pollution",
        ],
    );
    let done = wait_job(&p, &job);
    assert_eq!(done["state"], "done", "{done}");
    let found = issues_with_url(&p);
    for rule in [
        "cors-arbitrary-origin",
        "host-header-injection",
        "cache-poisoning",
        "forbidden-bypass",
        "get-for-post",
        "trace-enabled",
        "risky-methods",
        "exposed-vcs",
        "directory-listing",
        "backup-file",
        "graphql-introspection",
        "graphql-get",
        "jwt-weak-secret",
        "jwt-signature-not-verified",
        "spring4shell",
        "proto-pollution",
    ] {
        assert!(
            found.iter().any(|(i, _)| i["rule"] == rule),
            "no {rule} finding: {found:?}\nrows: {}",
            p.ok(
                "t",
                &[
                    "job",
                    "rows",
                    job["job"].as_str().expect("job handle"),
                    "--limit",
                    "500"
                ]
            )
        );
    }
    let cors = found
        .iter()
        .find(|(i, _)| i["rule"] == "cors-arbitrary-origin")
        .expect("cors finding");
    assert_eq!(cors.0["sev"], "high", "{cors:?}");
    // A host check runs once per origin, whatever the number of targets.
    let job_rows = rows(&p.ok(
        "t",
        &[
            "job",
            "rows",
            job["job"].as_str().expect("job handle"),
            "--limit",
            "500",
        ],
    ));
    let host_runs = job_rows
        .iter()
        .filter(|r| {
            r["words"]
                .as_str()
                .is_some_and(|w| w.starts_with("hidden-files "))
        })
        .count();
    assert_eq!(
        host_runs, 1,
        "hidden-files ran {host_runs} times: {job_rows:?}"
    );
}

#[test]
fn labelled_blind_hit_files_its_rule() {
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let mock = rt
        .block_on(kage_oast::mock::MockServer::start(None))
        .expect("mock OAST server");
    let p = Project::new("active-blind");
    p.ok("t", &["config", "set", "pacer.rps", "1000"]);
    let app = Target::start(|_| (200, "text/plain", "ok".to_owned()));
    p.ok("t", &["config", "set", "oast.server", &mock.url()]);
    // The daemon's own pump stays out of the way during the test.
    p.ok("t", &["config", "set", "oast.poll_secs", "100000"]);
    let ex = p.json("t", &["send", "--url", &app.url("/s?q=1")])["id"]
        .as_str()
        .expect("exchange id")
        .to_owned();
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "scan",
            "--from",
            &ex,
            "--builtin",
            "log4shell",
            "--strength",
            "low",
        ],
    );
    let done = wait_job(&p, &job);
    assert_eq!(done["state"], "done", "{done}");
    let line = app
        .requests()
        .into_iter()
        .find(|r| {
            r.header("user-agent")
                .is_some_and(|ua| ua.contains("${jndi:ldap://"))
        })
        .expect("a JNDI payload in a header")
        .header("user-agent")
        .unwrap_or_default()
        .to_owned();
    let domain = line
        .split("ldap://")
        .nth(1)
        .and_then(|d| d.split('/').next())
        .expect("the probe domain")
        .to_owned();
    let unique = domain.split('.').next().expect("first label").to_owned();
    assert!(mock.push_interaction(&unique, "dns", "A? x"), "{line}");
    p.ok("t", &["oast", "poll", "--wait", "10"]);
    let found = issues_with_url(&p);
    let issue = found
        .iter()
        .find(|(i, _)| i["rule"] == "log4shell")
        .unwrap_or_else(|| panic!("the labelled hit filed no log4shell issue: {found:?}"));
    let shown = p.json("t", &["issue", "show", &issue.0["id"].to_string()]);
    assert_eq!(shown["cwe"], "917", "{shown}");
}

#[test]
fn every_builtin_check_runs_clean() {
    let p = Project::new("active-all");
    p.ok("t", &["config", "set", "pacer.rps", "1000"]);
    let app = Target::start(|r| {
        let target = r.line.split_whitespace().nth(1).unwrap_or("/");
        let path = target.split('?').next().unwrap_or("/");
        let query = target.split_once('?').map_or("", |(_, q)| q);
        let v = query
            .split('&')
            .find_map(|kv| {
                let (k, val) = kv.split_once('=')?;
                (unescape(k) == "q").then(|| unescape(val))
            })
            .unwrap_or_default();
        match (r.line.split_whitespace().next().unwrap_or(""), path) {
            ("GET", "/page") => (
                200,
                "text/html",
                format!("<html><body>{}</body></html>", html_escape(&v)),
            ),
            ("POST", "/form") => (200, "text/plain", "ok".to_owned()),
            ("POST", "/api") => (200, "application/json", "{\"ok\":true}".to_owned()),
            ("POST", "/ws") => (200, "text/xml", "<ok/>".to_owned()),
            ("GET", "/forbidden") => (403, "text/plain", "no".to_owned()),
            _ => (404, "text/plain", "nope".to_owned()),
        }
    });
    let (tag, proxy) = (tag(&p), p.proxy());
    fetch(&proxy, &tag, &app.url("/page?q=shoes"));
    fetch(&proxy, &tag, &app.url("/forbidden"));
    let send = |args: &[&str]| {
        p.json("t", args)["id"]
            .as_str()
            .expect("exchange id")
            .to_owned()
    };
    let form = send(&[
        "send",
        "--url",
        &app.url("/form"),
        "--method",
        "POST",
        "--set-header",
        "Content-Type: application/x-www-form-urlencoded",
        "--body",
        "a=1",
    ]);
    let api = send(&[
        "send",
        "--url",
        &app.url("/api"),
        "--method",
        "POST",
        "--set-header",
        "Content-Type: application/json",
        "--body",
        "{\"a\":\"b\",\"n\":1}",
    ]);
    let ws = send(&[
        "send",
        "--url",
        &app.url("/ws"),
        "--method",
        "POST",
        "--set-header",
        "Content-Type: text/xml",
        "--body",
        SOAP,
    ]);
    let page = eventually(10, || {
        rows(&p.ok("t", &["ls", "--scope", "all", "--limit", "100"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.contains("/page?")))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    });
    let forbidden = eventually(10, || {
        rows(&p.ok("t", &["ls", "--scope", "all", "--limit", "100"]))
            .into_iter()
            .find(|r| r["url"].as_str().is_some_and(|u| u.ends_with("/forbidden")))
            .and_then(|r| r["id"].as_str().map(str::to_owned))
    });
    let job = p.json(
        "t",
        &[
            "job",
            "start",
            "scan",
            "--from",
            &[page, forbidden, form, api, ws].join(","),
            "--strength",
            "medium",
        ],
    );
    let done = wait_job(&p, &job);
    let rows = rows(&p.ok(
        "t",
        &[
            "job",
            "rows",
            job["job"].as_str().expect("job handle"),
            "--limit",
            "500",
        ],
    ));
    assert_eq!(done["state"], "done", "{done}\nrows: {rows:?}");
    assert_eq!(done["result"]["errors"], 0, "{done}\nrows: {rows:?}");
    let failed: Vec<_> = rows
        .iter()
        .filter(|r| !r["error"].as_str().unwrap_or_default().is_empty())
        .collect();
    assert!(failed.is_empty(), "checks failed: {failed:?}");
}

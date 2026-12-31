//! Exchanges edited or dropped on their way through the proxy, against what a local origin
//! recorded on its socket and a raw client sent and got.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use kage_proxy::{
    BodySide, ExchangeMeta, HarExportOptions, HookDef, InterceptConfig, InterceptEdit,
    InterceptItem, MASK, NoAnnotations, PageQuery, ReplayMode, ReplayRequest, SearchView, Sides,
    SnippetFormat, Traffic, TrafficOptions, Version, compile_hooks,
};
use kage_rewrite::{Action, Options, RewriteRule, Set};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(10);
const ANSWER: &str = "the server's answer";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("kage-edits-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&p).expect("temp dir");
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A message as read off a socket: its start line, fields (names in lower case) and body.
#[derive(Debug, Clone, Default, PartialEq)]
struct Message {
    line: String,
    fields: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Message {
    fn of(head: &str, body: Vec<u8>) -> Self {
        let mut lines = head.lines();
        Self {
            line: lines.next().unwrap_or_default().to_owned(),
            fields: lines
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_owned()))
                .collect(),
            body,
        }
    }

    fn field(&self, name: &str) -> &str {
        self.fields
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v)
    }

    /// Reads one message whose length its `Content-Length` tells (none: no body).
    async fn read(s: &mut (impl AsyncRead + Unpin)) -> Option<Self> {
        let mut buf = Vec::new();
        let end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
            if s.read_buf(&mut buf).await.ok()? == 0 {
                return None;
            }
        };
        let body = buf.split_off(end + 4);
        let mut m = Self::of(&String::from_utf8_lossy(&buf[..end]), body);
        let len = m.field("content-length").parse().unwrap_or(0);
        while m.body.len() < len {
            if s.read_buf(&mut m.body).await.ok()? == 0 {
                return None;
            }
        }
        Some(m)
    }
}

type Seen = Arc<Mutex<Vec<Message>>>;

/// An HTTP/1.1 origin that keeps every request it reads and answers [`ANSWER`].
async fn origin() -> (String, Seen) {
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr").to_string();
    let seen = Seen::default();
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = ln.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                while let Some(m) = Message::read(&mut s).await {
                    log.lock().expect("seen").push(m);
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Origin: yes\r\nContent-Length: {}\r\n\r\n{ANSWER}",
                        ANSWER.len()
                    );
                    if s.write_all(r.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, seen)
}

/// A TLS origin speaking HTTP/2 only that keeps every request.
async fn origin_h2() -> (String, Seen) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
    let key = rustls_pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key.into())
        .expect("server cert");
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = ln.local_addr().expect("addr").port();
    let seen = Seen::default();
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            let (acceptor, log) = (acceptor.clone(), Arc::clone(&log));
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(move |req: Request<Incoming>| {
                    let log = Arc::clone(&log);
                    async move {
                        let (p, body) = req.into_parts();
                        let mut fields = vec![(
                            "host".to_owned(),
                            p.uri.authority().map_or("", |a| a.as_str()).to_owned(),
                        )];
                        fields.extend(p.headers.iter().map(|(k, v)| {
                            (
                                k.as_str().to_owned(),
                                String::from_utf8_lossy(v.as_bytes()).into_owned(),
                            )
                        }));
                        let body = body.collect().await.expect("body").to_bytes().to_vec();
                        let target = p.uri.path_and_query().map_or("/", |t| t.as_str());
                        log.lock().expect("seen").push(Message {
                            line: format!("{} {target} {:?}", p.method, p.version),
                            fields,
                            body,
                        });
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .header("X-Origin", "yes")
                                .body(Full::new(Bytes::from_static(ANSWER.as_bytes())))
                                .expect("response"),
                        )
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (format!("localhost:{port}"), seen)
}

async fn proxy(dir: &Path) -> Arc<Traffic> {
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let addr = ln.local_addr().expect("proxy addr").to_string();
    let tr = Traffic::open(dir, TrafficOptions::new(addr)).expect("open traffic");
    let bg = Arc::clone(&tr);
    tokio::spawn(async move {
        let _ = bg.serve_listener(ln).await;
    });
    tr
}

/// Sends `POST http://{origin}/path?a=1` through the proxy; returns it as sent and the answer.
async fn post(tr: &Traffic, origin: &str, path: &str) -> (Message, Message) {
    post_as(tr, origin, path, "").await
}

/// [`post`] by a client whose source tag is `tag`.
async fn post_as(tr: &Traffic, origin: &str, path: &str, tag: &str) -> (Message, Message) {
    let addr = tr.proxy_addr();
    let mut s = TcpStream::connect(addr.trim_start_matches("http://"))
        .await
        .expect("connect proxy");
    let body = "user=alice";
    let fields = format!(
        "Host: {origin}\r\nX-Client: first\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nX-Last: z",
        body.len()
    );
    let auth = if tag.is_empty() {
        String::new()
    } else {
        let user = base64::engine::general_purpose::STANDARD.encode(format!("agent:{tag}"));
        format!("Proxy-Authorization: Basic {user}\r\n")
    };
    s.write_all(
        format!("POST http://{origin}{path}?a=1 HTTP/1.1\r\n{auth}{fields}\r\n\r\n{body}")
            .as_bytes(),
    )
    .await
    .expect("send");
    let answer = timeout(WAIT, Message::read(&mut s))
        .await
        .expect("answer in time")
        .expect("answer");
    let sent = Message::of(
        &format!("POST {path}?a=1 HTTP/1.1\r\n{fields}"),
        body.as_bytes().to_vec(),
    );
    (sent, answer)
}

fn stored(tr: &Traffic, id: &str, side: BodySide, version: Version) -> Message {
    let p = tr.exchange_parts_at(id, version).expect("parts");
    let body = tr
        .read_body_at(id, side, version, false, 0, 0)
        .expect("body")
        .data;
    let head = match side {
        BodySide::Req => p.req_head,
        BodySide::Resp => p.resp_head,
    };
    Message::of(&head, body)
}

/// The `n` recorded exchanges, newest first.
async fn rows(tr: &Traffic, n: usize) -> Vec<ExchangeMeta> {
    timeout(WAIT, async {
        loop {
            tr.flush();
            let page = tr.list(&PageQuery::default(), None, 50).expect("list");
            if page.rows.len() >= n {
                assert_eq!(page.rows.len(), n);
                return page.rows;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("recorded")
}

async fn held(tr: &Traffic) -> Arc<InterceptItem> {
    timeout(WAIT, async {
        loop {
            if let Some(i) = tr.intercept().items().first() {
                return Arc::clone(i);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("held")
}

fn intercept(tr: &Traffic, responses: bool, websocket: bool) {
    tr.intercept().set_config(InterceptConfig {
        sources: [String::new()].into_iter().collect(),
        responses,
        websocket,
        timeout_secs: 0,
    });
}

fn action(typ: &str, name: &str, value: &str) -> Action {
    Action {
        typ: typ.to_owned(),
        name: name.to_owned(),
        value: value.to_owned(),
        ..Action::default()
    }
}

fn set_rule(tr: &Traffic, phase: &str, actions: Vec<Action>) {
    let set = Set::compile(
        &[RewriteRule {
            id: 7,
            name: "the rule".to_owned(),
            enabled: true,
            phase: phase.to_owned(),
            actions: Some(actions),
            ..RewriteRule::default()
        }],
        Options::default(),
    );
    assert!(set.load_errors().is_empty(), "{:?}", set.load_errors());
    tr.set_rewrite_rules(Some(Arc::new(set)));
}

fn set_hook(tr: &Traffic, phase: &str, source: &str) {
    let def = HookDef {
        id: 9,
        name: "the hook".to_owned(),
        enabled: true,
        phase: phase.to_owned(),
        source: source.to_owned(),
        version: 1,
        ..HookDef::default()
    };
    let (set, errs) = compile_hooks(&[def], b"k");
    assert!(errs.is_empty(), "{errs:?}");
    tr.set_tamper_hooks(Some(Arc::new(set)));
}

/// Forwards the held item with `field` added and its body set to `body`.
fn forward_edited(tr: &Traffic, item: &InterceptItem, field: &str, body: &str) {
    let mut headers = item.headers.clone();
    headers.push((field.to_owned(), "hand".to_owned()));
    let edit = InterceptEdit {
        headers: Some(headers),
        body: Some(body.to_owned()),
        ..InterceptEdit::default()
    };
    tr.intercept()
        .forward(item.id, Some(edit))
        .expect("forward");
}

fn hits(tr: &Traffic, q: &str) -> usize {
    let q = kage_query::Query::parse(q, kage_query::TextOpts::default()).expect("query");
    let (base, view) = (PageQuery::default(), SearchView::default());
    tr.query_page(&NoAnnotations, &base, &q, None, None, 50, view)
        .expect("query")
        .rows
        .len()
}

fn editors(by: &[kage_proxy::EditedBy]) -> Vec<(&str, i64, &str)> {
    by.iter()
        .map(|e| (e.kind.as_str(), e.id, e.name.as_str()))
        .collect()
}

/// A sensitive action.
fn secret(typ: &str, name: &str, value: &str) -> Action {
    Action {
        sensitive: true,
        ..action(typ, name, value)
    }
}

/// The files under `dir` that hold `needle`, compressed blobs decompressed.
fn files_with(dir: &Path, needle: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).expect("read dir") {
        let path = e.expect("entry").path();
        if path.is_dir() {
            out.extend(files_with(&path, needle));
            continue;
        }
        let mut raw = std::fs::read(&path).expect("read file");
        if path.extension().is_some_and(|e| e == "zst") {
            raw = zstd::decode_all(&raw[..]).expect("zstd");
        }
        if raw.windows(needle.len()).any(|w| w == needle.as_bytes()) {
            out.push(path);
        }
    }
    out
}

/// Opens the index of the store in `dir` beside it.
fn index(dir: &Path) -> rusqlite::Connection {
    let c = rusqlite::Connection::open(dir.join("_index/index.sqlite")).expect("index");
    c.busy_timeout(WAIT).expect("timeout");
    c
}

const RULE: (&str, i64, &str) = ("rule", 7, "the rule");
const HOOK: (&str, i64, &str) = ("hook", 9, "the hook");
const HAND: (&str, i64, &str) = ("intercept", 0, "");

#[tokio::test]
async fn unedited_traffic_has_one_version() {
    let dir = TempDir::new("plain");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin().await;
    let (_, got) = post(&tr, &addr, "/plain").await;
    let m = rows(&tr, 1).await.remove(0);
    let sent = seen.lock().unwrap()[0].clone();
    for v in [Version::Wire, Version::Original, Version::Edited] {
        assert_eq!(stored(&tr, &m.id, BodySide::Req, v), sent);
        assert_eq!(stored(&tr, &m.id, BodySide::Resp, v).body, got.body);
    }
    assert_eq!(m.ip, "127.0.0.1");
    assert!(m.edited.is_empty() && m.dropped.is_empty());
    assert_eq!(hits(&tr, "edited:no"), 1);
    assert_eq!(
        serde_json::to_value(tr.edits(&m.id).unwrap()).unwrap()["request_by"],
        serde_json::json!([])
    );
    tr.close().unwrap();
}

#[tokio::test]
async fn an_edited_request_is_stored_as_the_origin_got_it() {
    for who in [vec![RULE], vec![HOOK], vec![HAND], vec![RULE, HOOK, HAND]] {
        let dir = TempDir::new("request");
        let tr = proxy(&dir.0).await;
        let (addr, seen) = origin().await;
        if who.contains(&RULE) {
            set_rule(
                &tr,
                "request",
                vec![
                    action("set_header", "X-Rule", "rule-value"),
                    action("set_path_query", "", "/ruled?b=2"),
                ],
            );
        }
        if who.contains(&HOOK) {
            set_hook(
                &tr,
                "request",
                r#"fn on_request(req) { req.set_header("X-Hook", "hook-value"); req.body = "role=hooked-admin"; }"#,
            );
        }
        let (sent, _) = if who.contains(&HAND) {
            intercept(&tr, false, false);
            let (tr2, addr2) = (Arc::clone(&tr), addr.clone());
            let run = tokio::spawn(async move { post(&tr2, &addr2, "/start").await });
            forward_edited(&tr, &*held(&tr).await, "X-Hand", "role=handmade");
            run.await.expect("client")
        } else {
            post(&tr, &addr, "/start").await
        };

        let m = rows(&tr, 1).await.remove(0);
        let wire = seen.lock().unwrap()[0].clone();
        assert_ne!(wire, sent, "{who:?}");
        for v in [Version::Wire, Version::Edited] {
            assert_eq!(stored(&tr, &m.id, BodySide::Req, v), wire, "{who:?} {v:?}");
        }
        assert_eq!(
            stored(&tr, &m.id, BodySide::Req, Version::Original),
            sent,
            "{who:?}"
        );
        assert_eq!((m.edited, m.dropped), (Sides::REQ, Sides::NONE), "{who:?}");
        let edits = tr.edits(&m.id).unwrap();
        let mut by = editors(&edits.request_by);
        by.sort_unstable();
        let mut want = who.clone();
        want.sort_unstable();
        assert_eq!(by, want);
        assert!(edits.response_by.is_empty() && edits.original_only.is_empty());

        // Lists, filters, exports and evidence read the request the origin got.
        let path = wire.line.split(' ').nth(1).unwrap();
        assert_eq!(m.url, format!("http://{addr}{path}"));
        assert_eq!(hits(&tr, "edited:req"), 1);
        assert_eq!(hits(&tr, "edited:resp") + hits(&tr, "edited:no"), 0);
        let body = String::from_utf8(wire.body.clone()).unwrap();
        assert_eq!(hits(&tr, &format!("reqbody:{body}")), 1, "{who:?}");
        if wire.body != sent.body {
            assert_eq!(hits(&tr, "reqbody:alice"), 0);
            assert_eq!(hits(&tr, "original:alice"), 1);
        }
        let curl = |v| {
            tr.export_snippet_at(&m.id, v, SnippetFormat::Curl)
                .unwrap()
                .unwrap()
        };
        assert!(curl(Version::Wire).contains(&body));
        assert!(curl(Version::Original).contains("user=alice"));
        assert!(curl(Version::Original).contains("/start?a=1"));
        let (har, _) = tr
            .export_har(&PageQuery::default(), HarExportOptions::default())
            .expect("har");
        let har = serde_json::to_value(&har).unwrap();
        let entry = &har["log"]["entries"][0];
        assert_eq!(entry["request"]["postData"]["text"], body);
        assert_eq!(entry["_edited"], "req");

        // Sending the recorded request again sends the same one.
        tr.set_rewrite_rules(None);
        tr.set_tamper_hooks(None);
        tr.intercept().set_config(InterceptConfig::default());
        let http = tr
            .export_snippet(&m.id, SnippetFormat::Http)
            .unwrap()
            .unwrap();
        tr.replay(
            ReplayRequest {
                method: m.method.clone(),
                url: m.url.clone(),
                raw: Some(http.into_bytes()),
                mode: ReplayMode::Raw,
                ..ReplayRequest::default()
            },
            None,
        )
        .await
        .expect("replay");
        let again = seen.lock().unwrap()[1].clone();
        assert_eq!((again.line, again.body), (wire.line, wire.body));
        tr.close().unwrap();
    }
}

#[tokio::test]
async fn an_edited_response_never_replaces_the_servers() {
    for who in [vec![RULE], vec![HOOK], vec![HAND], vec![RULE, HOOK, HAND]] {
        let dir = TempDir::new("response");
        let tr = proxy(&dir.0).await;
        let (addr, seen) = origin().await;
        if who.contains(&RULE) {
            set_rule(
                &tr,
                "response",
                vec![
                    action("set_header", "X-Rule", "rule-value"),
                    action("set_status", "", "418"),
                ],
            );
        }
        if who.contains(&HOOK) {
            set_hook(
                &tr,
                "response",
                r#"fn on_response(req, resp) { resp.set_header("X-Hook", "hook-value"); resp.body = "a hooked answer"; }"#,
            );
        }
        let (sent, got) = if who.contains(&HAND) {
            intercept(&tr, true, false);
            let (tr2, addr2) = (Arc::clone(&tr), addr.clone());
            let run = tokio::spawn(async move { post(&tr2, &addr2, "/start").await });
            let req = held(&tr).await;
            tr.intercept().forward(req.id, None).expect("forward");
            let resp = loop {
                let i = held(&tr).await;
                if i.id != req.id {
                    break i;
                }
                tokio::task::yield_now().await;
            };
            forward_edited(&tr, &resp, "X-Hand", "a handmade answer");
            run.await.expect("client")
        } else {
            post(&tr, &addr, "/start").await
        };

        let m = rows(&tr, 1).await.remove(0);
        assert_eq!((m.status, m.edited), (200, Sides::RESP), "{who:?}");
        assert_eq!(
            stored(&tr, &m.id, BodySide::Req, Version::Wire),
            seen.lock().unwrap()[0]
        );
        assert_eq!(
            stored(&tr, &m.id, BodySide::Req, Version::Original).body,
            sent.body
        );
        for v in [Version::Wire, Version::Original] {
            let r = stored(&tr, &m.id, BodySide::Resp, v);
            assert_eq!(r.body, ANSWER.as_bytes(), "{who:?}");
            assert_eq!(r.field("x-origin"), "yes");
            for h in ["x-rule", "x-hook", "x-hand"] {
                assert_eq!(r.field(h), "", "{who:?}: {h}");
            }
        }
        let edited = stored(&tr, &m.id, BodySide::Resp, Version::Edited);
        assert_eq!(edited.body, got.body, "{who:?}");
        for h in ["x-rule", "x-hook", "x-hand", "x-origin", "content-type"] {
            assert_eq!(edited.field(h), got.field(h), "{who:?}: {h}");
        }
        let server = stored(&tr, &m.id, BodySide::Resp, Version::Wire);
        let names = |m: &Message| -> Vec<String> {
            let names = m.fields.iter().map(|(k, _)| k.clone());
            names
                .filter(|k| server.fields.iter().any(|f| f.0 == *k))
                .collect()
        };
        assert_eq!(names(&edited), names(&server), "comparable line by line");
        let status = tr
            .exchange_parts_at(&m.id, Version::Edited)
            .unwrap()
            .meta
            .status;
        assert!(got.line.contains(&status.to_string()), "{}", got.line);
        let mut by = tr.edits(&m.id).unwrap().response_by;
        by.sort_by(|a, b| a.kind.cmp(&b.kind));
        let mut want = who.clone();
        want.sort_unstable();
        assert_eq!(editors(&by), want);

        // The passive scan, searches and evidence get the server's response.
        let scan = tr.scan_view(&m.id, 4096).unwrap().unwrap();
        assert_eq!((scan.status, &scan.resp_body[..]), (200, ANSWER.as_bytes()));
        assert_eq!(hits(&tr, "respbody:server"), 1);
        assert_eq!(
            hits(&tr, "respbody:handmade") + hits(&tr, "respbody:hooked"),
            0
        );
        tr.read_evidence(std::slice::from_ref(&m.id), |mut ex| {
            let mut body = String::new();
            std::io::Read::read_to_string(&mut ex.response, &mut body)?;
            assert_eq!(body, ANSWER);
            assert_eq!(ex.edits.edited, Sides::RESP);
            Ok(())
        })
        .expect("evidence");
        tr.close().unwrap();
    }
}

#[tokio::test]
async fn an_edit_that_moves_the_request_shows_where_it_went() {
    let dir = TempDir::new("target");
    let tr = proxy(&dir.0).await;
    let (first, seen_first) = origin().await;
    let (second, seen_second) = origin().await;
    intercept(&tr, false, false);
    let (tr2, addr) = (Arc::clone(&tr), first.clone());
    let run = tokio::spawn(async move { post(&tr2, &addr, "/start").await });
    let edit = InterceptEdit {
        method: Some("PUT".to_owned()),
        url: Some(format!("http://{second}/moved?c=3")),
        body: Some("a much longer body than the client's".to_owned()),
        ..InterceptEdit::default()
    };
    let item = held(&tr).await;
    tr.intercept()
        .forward(item.id, Some(edit))
        .expect("forward");
    let (sent, _) = run.await.expect("client");

    let m = rows(&tr, 1).await.remove(0);
    assert!(seen_first.lock().unwrap().is_empty());
    let wire = seen_second.lock().unwrap()[0].clone();
    assert_eq!(wire.line, "PUT /moved?c=3 HTTP/1.1");
    assert_eq!(wire.field("content-length"), wire.body.len().to_string());
    assert_eq!(stored(&tr, &m.id, BodySide::Req, Version::Wire), wire);
    assert_eq!(
        (m.method.as_str(), m.url.as_str()),
        ("PUT", format!("http://{second}/moved?c=3").as_str())
    );
    assert_eq!(m.ip, "127.0.0.1");
    let original = tr.exchange_parts_at(&m.id, Version::Original).unwrap().meta;
    assert_eq!(
        (original.method.as_str(), original.url.as_str()),
        ("POST", format!("http://{first}/start?a=1").as_str())
    );
    assert_eq!(stored(&tr, &m.id, BodySide::Req, Version::Original), sent);
    assert_eq!(hits(&tr, "method:PUT"), 1);
    assert_eq!(hits(&tr, "method:POST"), 0);
    tr.close().unwrap();
}

#[tokio::test]
async fn http2_edits_are_stored_as_the_origin_got_them() {
    let dir = TempDir::new("h2");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin_h2().await;
    set_rule(
        &tr,
        "request",
        vec![
            action("set_header", "X-Rule", "rule-value"),
            action("set_body", "", "role=admin&long=1"),
        ],
    );
    set_hook(
        &tr,
        "response",
        r#"fn on_response(req, resp) { resp.body = "a hooked answer"; }"#,
    );
    let ca = std::fs::read(tr.ca_cert_path()).expect("ca");
    let client = reqwest::Client::builder()
        .timeout(WAIT)
        .proxy(reqwest::Proxy::all(tr.proxy_addr()).expect("proxy"))
        .tls_certs_merge([reqwest::Certificate::from_pem(&ca).expect("ca pem")])
        .build()
        .expect("client");
    let resp = client
        .post(format!("https://{addr}/start?a=1"))
        .header("x-client", "first")
        .body("user=alice")
        .send()
        .await
        .expect("send");
    assert_eq!(resp.version(), http::Version::HTTP_2);
    assert_eq!(resp.text().await.expect("text"), "a hooked answer");

    let m = rows(&tr, 1).await.remove(0);
    let wire = seen.lock().unwrap()[0].clone();
    assert_eq!(wire.body, b"role=admin&long=1");
    assert_eq!(stored(&tr, &m.id, BodySide::Req, Version::Wire), wire);
    let original = stored(&tr, &m.id, BodySide::Req, Version::Original);
    assert_eq!(original.body, b"user=alice");
    assert_eq!(original.field("x-client"), "first");
    assert_eq!(original.field("x-rule"), "");
    assert_eq!(m.edited, Sides::REQ.or(Sides::RESP));
    assert_eq!(
        stored(&tr, &m.id, BodySide::Resp, Version::Wire).body,
        ANSWER.as_bytes()
    );
    assert_eq!(
        stored(&tr, &m.id, BodySide::Resp, Version::Edited).body,
        b"a hooked answer"
    );
    tr.close().unwrap();
}

#[tokio::test]
async fn a_dropped_message_is_kept_and_marked() {
    let dir = TempDir::new("drop");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin().await;
    intercept(&tr, true, false);
    let send = |path: &'static str| {
        let (tr, addr) = (Arc::clone(&tr), addr.clone());
        tokio::spawn(async move { post(&tr, &addr, path).await })
    };
    let run = send("/dropped-request");
    let item = held(&tr).await;
    tr.intercept().drop_item(item.id).expect("drop");
    let (sent, got) = run.await.expect("client");
    assert!(got.line.contains("502") && got.body.is_empty());
    assert!(seen.lock().unwrap().is_empty());
    let m = rows(&tr, 1).await.remove(0);
    assert_eq!((m.dropped, m.edited), (Sides::REQ, Sides::NONE));
    assert_eq!(
        (m.status, m.resp_len),
        (0, 0),
        "the 502 is kage's, not the server's"
    );
    assert_eq!(stored(&tr, &m.id, BodySide::Req, Version::Wire), sent);
    assert_eq!(editors(&tr.edits(&m.id).unwrap().request_by), [HAND]);

    let run = send("/dropped-response");
    let item = held(&tr).await;
    tr.intercept().forward(item.id, None).expect("forward");
    let resp = loop {
        let i = held(&tr).await;
        if i.id != item.id {
            break i;
        }
        tokio::task::yield_now().await;
    };
    tr.intercept().drop_item(resp.id).expect("drop");
    let (_, got) = run.await.expect("client");
    assert!(got.body.is_empty());
    let m = rows(&tr, 2)
        .await
        .into_iter()
        .find(|m| m.url.contains("/dropped-response"))
        .expect("row");
    assert_eq!((m.dropped, m.status), (Sides::RESP, 200));
    assert_eq!(
        stored(&tr, &m.id, BodySide::Resp, Version::Wire).body,
        ANSWER.as_bytes()
    );
    assert_eq!(hits(&tr, "dropped:req"), 1);
    assert_eq!(hits(&tr, "dropped:yes"), 2);
    tr.close().unwrap();
}

#[tokio::test]
async fn versions_survive_an_archive() {
    let (dir, copy) = (TempDir::new("archive"), TempDir::new("archive-copy"));
    let tr = proxy(&dir.0).await;
    let (addr, _) = origin().await;
    set_rule(
        &tr,
        "request",
        vec![action("set_body", "", "role=admin&long=1")],
    );
    set_hook(
        &tr,
        "response",
        r#"fn on_response(req, resp) { resp.body = "a hooked answer"; }"#,
    );
    post(&tr, &addr, "/start").await;
    let m = rows(&tr, 1).await.remove(0);
    let other = Traffic::open(&copy.0, TrafficOptions::new("")).expect("open copy");
    let files = TempDir::new("archive-files");
    tr.export_ids(std::slice::from_ref(&m.id), &files.0)
        .expect("export");
    assert_eq!(other.import_archive(&files.0).expect("import"), 1);
    for side in [BodySide::Req, BodySide::Resp] {
        for v in [Version::Wire, Version::Original, Version::Edited] {
            assert_eq!(stored(&other, &m.id, side, v), stored(&tr, &m.id, side, v));
        }
    }
    let (a, b) = (tr.edits(&m.id).unwrap(), other.edits(&m.id).unwrap());
    assert_eq!(
        (b.edited, &b.request_by),
        (Sides::REQ.or(Sides::RESP), &a.request_by)
    );
    tr.close().unwrap();
    other.close().unwrap();
}

#[tokio::test]
async fn a_rule_that_answers_is_not_the_server() {
    let dir = TempDir::new("answer");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin().await;
    let answer =
        r#"{"status": 201, "headers": [["X-Local", "yes"]], "body_b64": "YSBsb2NhbCBhbnN3ZXI="}"#;
    set_rule(&tr, "request", vec![action("respond", "", answer)]);
    let (sent, got) = post(&tr, &addr, "/start").await;
    assert_eq!(got.body, b"a local answer");
    assert!(seen.lock().unwrap().is_empty());
    let m = rows(&tr, 1).await.remove(0);
    assert_eq!((m.status, m.dropped), (0, Sides::REQ));
    assert_eq!(stored(&tr, &m.id, BodySide::Req, Version::Wire), sent);
    assert!(
        stored(&tr, &m.id, BodySide::Resp, Version::Wire)
            .body
            .is_empty()
    );
    let shown = stored(&tr, &m.id, BodySide::Resp, Version::Edited);
    assert_eq!((shown.field("x-local"), &shown.body), ("yes", &got.body));
    let edits = tr.edits(&m.id).unwrap();
    assert_eq!(editors(&edits.request_by), [RULE]);
    assert!(edits.request_by[0].fields.is_empty());
    tr.close().unwrap();
}

#[tokio::test]
async fn websocket_messages_have_the_versions_of_both_ends() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as Ws;

    let dir = TempDir::new("ws");
    let tr = proxy(&dir.0).await;
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr").to_string();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        let (tcp, _) = ln.accept().await.expect("accept");
        let mut ws = tokio_tungstenite::accept_async(tcp).await.expect("ws");
        while let Some(Ok(m)) = ws.next().await {
            if let Ok(t) = m.to_text()
                && m.is_text()
            {
                log.lock().expect("seen").push(t.to_owned());
                ws.send(Ws::Text(format!("echo {t}").into()))
                    .await
                    .expect("echo");
            }
        }
    });
    set_hook(
        &tr,
        "ws_message",
        r#"fn on_ws_message(req, msg) {
            if msg.body_text == "drop me" { msg.drop(); return; }
            let t = msg.body_text;
            if msg.direction == "c2s" { t.replace("ping", "edited ping"); }
            else { t.replace("echo", "shown"); }
            msg.body_text = t;
        }"#,
    );
    let mut tunnel = TcpStream::connect(tr.proxy_addr().trim_start_matches("http://"))
        .await
        .expect("connect");
    tunnel
        .write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
        .await
        .expect("connect request");
    Message::read(&mut tunnel).await.expect("connect answer");
    let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/chat"), tunnel)
        .await
        .expect("handshake");
    for m in ["ping", "drop me", "plain"] {
        ws.send(Ws::Text(m.into())).await.expect("send");
    }
    for want in ["shown edited ping", "shown plain"] {
        let got = timeout(WAIT, ws.next()).await.expect("in time");
        assert_eq!(got.expect("open").expect("frame"), Ws::Text(want.into()));
    }
    assert_eq!(*seen.lock().unwrap(), ["edited ping", "plain"]);

    let m = rows(&tr, 1).await.remove(0);
    let messages = |dir, version| -> Vec<(String, bool, bool)> {
        tr.stream_message_page_at(&m.id, dir, version, 0, 50)
            .expect("messages")
            .items
            .into_iter()
            .filter(|m| m.direction != "meta")
            .map(|m| (m.payload, m.edited, m.dropped))
            .collect()
    };
    timeout(WAIT, async {
        while messages("", Version::Wire).len() < 5 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("recorded");
    let list = |l: [(&str, bool, bool); 3]| l.map(|(p, e, d)| (p.to_owned(), e, d)).to_vec();
    assert_eq!(
        messages("c2s", Version::Wire),
        list([
            ("edited ping", true, false),
            ("drop me", false, true),
            ("plain", false, false)
        ])
    );
    assert_eq!(messages("c2s", Version::Original)[0].0, "ping");
    assert_eq!(messages("s2c", Version::Wire)[0].0, "echo edited ping");
    assert_eq!(messages("s2c", Version::Edited)[0].0, "shown edited ping");
    tr.close().unwrap();
}

#[tokio::test]
async fn the_guard_rules_on_a_tagged_request_as_it_comes_and_as_it_goes() {
    let dir = TempDir::new("guard");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin().await;
    set_hook(
        &tr,
        "request",
        r#"fn on_request(req) { if req.path == "/hooked" { req.body = "role=hooked"; } }"#,
    );
    type Asked = (String, String, Option<Vec<u8>>);
    let asked: Arc<Mutex<Vec<Asked>>> = Arc::default();
    let log = Arc::clone(&asked);
    tr.set_request_guard(Some(Arc::new(move |r| {
        assert_eq!(r.headers.get("Proxy-Authorization"), "");
        let body = r.body.map(<[u8]>::to_vec);
        log.lock()
            .expect("log")
            .push((r.tag.to_owned(), r.url.clone(), body.clone()));
        assert!(!r.url.contains("/panic"), "this guard fails");
        if r.url.contains("refused") || body.is_some_and(|b| b == b"role=hooked") {
            return Err("not in the plan".to_owned());
        }
        Ok(())
    })));

    let (_, got) = post_as(&tr, &addr, "/ok", "t1").await;
    assert_eq!(got.body, ANSWER.as_bytes());
    let url = format!("http://{addr}/ok?a=1");
    let ask = |body: Option<&[u8]>| ("t1".to_owned(), url.clone(), body.map(<[u8]>::to_vec));
    assert_eq!(
        *asked.lock().unwrap(),
        [ask(None), ask(Some(b"user=alice"))],
        "when the head came and before it went out"
    );
    for path in ["/refused", "/panic"] {
        let (_, got) = post_as(&tr, &addr, path, "t1").await;
        assert!(got.line.contains("403"), "{path}: {}", got.line);
    }
    let (sent, got) = post_as(&tr, &addr, "/hooked", "t1").await;
    assert!(got.line.contains("502") && got.body.is_empty());
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "no refused request reached the origin"
    );
    let m = rows(&tr, 2)
        .await
        .into_iter()
        .find(|m| m.url.contains("/hooked"))
        .expect("kept in history");
    assert_eq!((m.edited, m.dropped), (Sides::REQ, Sides::REQ));
    assert_eq!(
        stored(&tr, &m.id, BodySide::Req, Version::Original).body,
        sent.body
    );
    let by = tr.edits(&m.id).unwrap().request_by;
    assert_eq!(editors(&by), [HOOK, ("guard", 0, "")]);

    // A tunnel is asked about by its target.
    let mut s = TcpStream::connect(tr.proxy_addr().trim_start_matches("http://"))
        .await
        .expect("connect");
    s.write_all(
        b"CONNECT refused.test:443 HTTP/1.1\r\nProxy-Authorization: Basic YTp0MQ==\r\n\r\n",
    )
    .await
    .expect("send");
    let answer = timeout(WAIT, Message::read(&mut s)).await.expect("in time");
    assert!(answer.expect("answer").line.contains("403"));
    let last = asked.lock().unwrap().last().cloned().expect("asked");
    assert_eq!(last, ("t1".to_owned(), "refused.test:443".to_owned(), None));

    // Clients without a tag are nobody's to rule on.
    let n = asked.lock().unwrap().len();
    let (_, got) = post(&tr, &addr, "/refused").await;
    assert_eq!(got.body, ANSWER.as_bytes());
    assert_eq!(asked.lock().unwrap().len(), n);
    assert!(tr.inspects(&addr));
    tr.set_tls_passthrough(std::slice::from_ref(&addr), &[])
        .expect("rules");
    assert!(!tr.inspects(&addr));
    tr.close().unwrap();
}

/// A store written by the version that recorded the client's request of an edited exchange and
/// a trace of the changes: one plain exchange, then one edited by a rule, a rule with a
/// sensitive value, a request hook and a response hook.
#[tokio::test]
async fn a_store_of_the_previous_version_is_brought_up_to_date() {
    const V1: &[u8] = include_bytes!("fixtures/edited_v1.sqlite.zst");
    let dir = TempDir::new("legacy");
    let index = dir.0.join("_index");
    std::fs::create_dir_all(&index).expect("index dir");
    let db = index.join("index.sqlite");
    std::fs::write(&db, zstd::decode_all(V1).expect("zstd")).expect("write store");

    for round in ["converted", "reopened"] {
        let tr = Traffic::open(&dir.0, TrafficOptions::new("")).expect("open");
        // Readable at once, whether or not the background conversion is through.
        assert_eq!(rows(&tr, 5).await.len(), 5);
        timeout(WAIT, async {
            let c = rusqlite::Connection::open(&db).expect("sqlite");
            loop {
                let left: i64 = c
                    .query_row(
                        "SELECT COUNT(*) FROM exchanges WHERE edited IS NULL",
                        [],
                        |r| r.get(0),
                    )
                    .expect("count");
                if left == 0 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("converted");

        let all = rows(&tr, 5).await;
        let row = |original: &str| {
            all.iter()
                .find(|m| {
                    let p = tr.exchange_parts_at(&m.id, Version::Original).unwrap();
                    p.meta.url.contains(original)
                })
                .unwrap_or_else(|| panic!("{round}: no row for {original}"))
        };
        let message = |m: &ExchangeMeta, side, v| stored(&tr, &m.id, side, v);
        let marks = |m: &ExchangeMeta| {
            let e = tr.edits(&m.id).unwrap();
            assert_eq!((e.edited, e.original_only), (m.edited, m.original_only));
            (m.edited, m.original_only)
        };

        assert_eq!(marks(row("/plain")), (Sides::NONE, Sides::NONE));

        let m = row("/by-rule");
        assert_eq!(marks(m), (Sides::REQ, Sides::NONE), "{round}");
        assert!(m.url.ends_with("/ruled?b=2"), "{}", m.url);
        let wire = message(m, BodySide::Req, Version::Wire);
        assert_eq!(wire.line, "POST /ruled?b=2 HTTP/1.1");
        assert_eq!(wire.body, b"role=admin&long=1");
        assert_eq!(wire.field("x-rule"), "rule-value");
        assert_eq!(wire.field("content-length"), "17");
        assert_eq!(wire.field("x-client"), "first");
        let original = message(m, BodySide::Req, Version::Original);
        assert_eq!(original.line, "POST /by-rule?a=1 HTTP/1.1");
        assert_eq!(original.body, b"user=alice");
        assert_eq!(original.field("content-length"), "10");
        assert_eq!(editors(&tr.edits(&m.id).unwrap().request_by), [RULE]);

        let m = row("/by-hook");
        assert_eq!(marks(m), (Sides::REQ, Sides::NONE));
        let wire = message(m, BodySide::Req, Version::Wire);
        assert_eq!(
            (wire.field("x-hook"), &wire.body[..]),
            ("hook-value", &b"role=hooked"[..])
        );

        // The value was never stored: the row says it holds the original only.
        let m = row("/by-sensitive-rule");
        assert_eq!(marks(m), (Sides::REQ, Sides::REQ));
        assert_eq!(message(m, BodySide::Req, Version::Wire).body, b"user=alice");

        let m = row("/response-by-hook");
        assert_eq!(marks(m), (Sides::RESP, Sides::NONE));
        assert_eq!(
            message(m, BodySide::Resp, Version::Wire).body,
            ANSWER.as_bytes()
        );
        let edited = message(m, BodySide::Resp, Version::Edited);
        assert_eq!(edited.body, b"a hooked answer");
        assert_eq!(edited.field("x-hook"), "hook-value");

        assert_eq!(hits(&tr, "reqbody:hooked"), 1, "{round}: the index follows");
        assert_eq!(hits(&tr, "reqheader:rule-value"), 1);
        assert_eq!(hits(&tr, "path:/ruled"), 1);
        assert_eq!(hits(&tr, "edited:yes"), 4);
        tr.close().unwrap();
    }
}

/// A rule's trace line for `old_exchange`: action, field, new value (`None`: sensitive).
type OldLine<'l> = (&'l str, &'l str, Option<&'l str>);

/// Adds an exchange as the version before `exchange_versions` recorded it: the request the
/// client sent, and the trace of rule 7.
fn old_exchange(c: &rusqlite::Connection, id: &str, url: &str, lines: &[OldLine<'_>]) {
    let uri: http::Uri = url.parse().expect("url");
    let host = uri.host().expect("host");
    c.execute(
        "INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?1,1700000000,?2,'POST',?3,?4,200,'text/plain',10,19,'')",
        [id, host, uri.path(), url],
    )
    .expect("exchange");
    c.execute(
        "INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?1,?2,X'757365723d616c696365',?3,?4)",
        rusqlite::params![
            id,
            format!("POST {} HTTP/1.1\nHost: {host}\nX-Client: first\nContent-Length: 10\n", uri.path()),
            format!("HTTP 200\nContent-Type: text/plain\nX-Of: {id}\n"),
            ANSWER.as_bytes(),
        ],
    )
    .expect("bodies");
    for (seq, (typ, field, after)) in lines.iter().enumerate() {
        let hash = after.map_or("keyed".to_owned(), |a| {
            kage_rewrite::sha256_hex(a.as_bytes())
        });
        c.execute(
            "INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,rule_snapshot,action,field,outcome,before_hash,after_hash,after_inline) VALUES(?,?,'request',7,'{\"name\":\"the rule\"}',?,?,'applied','',?,?)",
            rusqlite::params![id, seq as i64, typ, field, hash, after.map(str::as_bytes)],
        )
        .expect("trace");
    }
}

/// A store with `n` exchanges of an older version to `a.test`; a rule sent two of three to
/// `b.test`.
fn old_store(dir: &Path, n: usize) -> Vec<String> {
    Traffic::open(dir, TrafficOptions::new(""))
        .expect("create")
        .close()
        .expect("close");
    let c = index(dir);
    c.execute_batch("BEGIN").expect("begin");
    let ids: Vec<String> = (0..n).map(|i| format!("1700000000-{i:08x}")).collect();
    for (i, id) in ids.iter().enumerate() {
        let url = format!("http://a.test/old/{i}");
        if i.is_multiple_of(3) {
            old_exchange(&c, id, &url, &[("set_header", "header:X-Rule", Some(id))]);
        } else {
            let to = ("set_target", "url", Some("http://b.test"));
            old_exchange(
                &c,
                id,
                &url,
                &[to, ("set_header", "header:X-Rule", Some(id))],
            );
        }
    }
    c.execute_batch("COMMIT").expect("commit");
    ids
}

/// What is wrong with exchange `i` of [`old_store`] as archived or stored; empty when nothing.
fn old_exchange_wrong(
    i: usize,
    id: &str,
    host: &str,
    url: &str,
    req_head: &str,
    resp_head: &str,
) -> bool {
    let sent_to = if i.is_multiple_of(3) {
        "a.test"
    } else {
        "b.test"
    };
    let head = Message::of(req_head, Vec::new());
    host != sent_to
        || url != format!("http://{sent_to}/old/{i}")
        || head.line != format!("POST /old/{i} HTTP/1.1")
        || head.field("host") != sent_to
        || head.field("x-rule") != id
        || Message::of(resp_head, Vec::new()).field("x-of") != id
}

#[test]
fn archiving_or_deleting_a_host_during_the_conversion_takes_only_its_exchanges() {
    let dir = TempDir::new("archive-race");
    let ids = old_store(&dir.0, 600);
    let tr = Traffic::open(&dir.0, TrafficOptions::new("")).expect("open");
    let hosts = ["b.test".to_owned()];
    let files = TempDir::new("archive-race-files");
    let (count, mark) = tr.export_hosts_to_delete(&hosts, &files.0).expect("export");
    assert_eq!(count, 400, "with those still under their old host");
    let raw = std::fs::read(files.0.join("traffic.json")).expect("snapshot");
    let archive: kage_proxy::ArchiveSnapshot = serde_json::from_slice(&raw).expect("json");
    for e in archive.exchanges.expect("exchanges") {
        let i = ids.iter().position(|id| *id == e.id).expect("known");
        assert!(
            !old_exchange_wrong(i, &e.id, &e.host, &e.url, &e.req_head, &e.resp_head),
            "{e:?}"
        );
        let edits = e.edits.expect("edited");
        assert_eq!(
            (edits.edited, edits.original_only),
            (Sides::REQ, Sides::NONE)
        );
        assert_eq!(e.versions[0].url, format!("http://a.test/old/{i}"));
    }

    // Recorded after the export, and not in it.
    tr.record_raw(kage_proxy::RawExchange {
        method: "GET".into(),
        url: "http://b.test/new".into(),
        status: 200,
        ..kage_proxy::RawExchange::default()
    })
    .expect("record");
    let deleted = tr
        .prepare_archive_host_delete(&hosts, 7, 9, mark)
        .expect("prepare")
        .finish(&tr)
        .expect("finish");
    assert_eq!(deleted, 400);
    let left = |tr: &Traffic| {
        tr.hosts()
            .expect("hosts")
            .iter()
            .map(|h| (h.host.clone(), h.count))
            .collect::<Vec<_>>()
    };
    let mut now = left(&tr);
    now.sort();
    assert_eq!(now, [("a.test".to_owned(), 200), ("b.test".to_owned(), 1)]);
    tr.close().unwrap();

    // Deleting by the host of the target takes them too, and leaves those that never went there.
    type Delete = fn(&Traffic) -> kage_proxy::Result<i64>;
    let ways: [Delete; 2] = [
        |tr| tr.delete_hosts_exact(&["a.test".to_owned()]),
        |tr| tr.delete_host("a.te"),
    ];
    for delete in ways {
        let dir = TempDir::new("delete-race");
        old_store(&dir.0, 300);
        let tr = Traffic::open(&dir.0, TrafficOptions::new("")).expect("open");
        assert_eq!(delete(&tr).expect("delete"), 100);
        assert_eq!(left(&tr), [("b.test".to_owned(), 200)]);
        tr.close().unwrap();
    }
}

#[test]
fn a_scope_set_during_the_conversion_is_judged_once_and_right() {
    let dir = TempDir::new("scope-race");
    old_store(&dir.0, 3000);
    let tr = Traffic::open(&dir.0, TrafficOptions::new("")).expect("open");
    let rules = kage_scope::ScopeRules::parse(&kage_scope::ScopeFile {
        include: vec!["http://b.test/old/1".into()],
        exclude: Vec::new(),
        locked: false,
        enforce: false,
    })
    .expect("scope");
    let converting = || -> i64 {
        index(&dir.0)
            .query_row(
                "SELECT COUNT(*) FROM exchanges WHERE edited IS NULL",
                [],
                |r| r.get(0),
            )
            .expect("count")
    };
    tr.set_scope(Some(rules)).expect("scope");
    assert!(
        converting() > 0,
        "set_scope did not wait for the conversion"
    );
    let start = std::time::Instant::now();
    while converting() > 0 {
        assert!(start.elapsed() < WAIT * 6, "converted");
        std::thread::sleep(Duration::from_millis(20));
    }
    let page = tr
        .list(
            &PageQuery {
                scope: kage_proxy::ScopeFilter::In,
                ..PageQuery::default()
            },
            None,
            1,
        )
        .expect("list");
    let want = (0..3000_usize)
        .filter(|i| !i.is_multiple_of(3) && i.to_string().starts_with('1'))
        .count();
    assert_eq!(page.total, want as i64);
    tr.close().unwrap();
}

#[test]
fn what_an_older_version_does_to_the_store_is_made_good_at_the_next_open() {
    let dir = TempDir::new("back-and-forth");
    let converted = |tr: &Traffic| {
        let start = std::time::Instant::now();
        while index(&dir.0)
            .query_row(
                "SELECT COUNT(*) FROM exchanges WHERE edited IS NULL",
                [],
                |r| r.get::<_, i64>(0),
            )
            .expect("count")
            > 0
        {
            assert!(start.elapsed() < WAIT, "converted");
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = tr;
    };
    let ids = old_store(&dir.0, 4);
    let tr = Traffic::open(&dir.0, TrafficOptions::new("")).expect("open");
    converted(&tr);
    tr.close().unwrap();

    // It knows neither `edited` nor `exchange_versions`.
    let c = index(&dir.0);
    old_exchange(
        &c,
        "1700000001-1",
        "http://a.test/late",
        &[("set_header", "header:X-Rule", Some(""))],
    );
    for table in ["exchanges", "exchange_bodies"] {
        c.execute(&format!("DELETE FROM {table} WHERE id=?"), [&ids[0]])
            .expect("delete");
    }
    c.execute(
        "DELETE FROM exchange_rewrites WHERE exchange_id=?",
        [&ids[0]],
    )
    .expect("delete");
    let versions = |c: &rusqlite::Connection| -> i64 {
        c.query_row("SELECT COUNT(*) FROM exchange_versions", [], |r| r.get(0))
            .expect("count")
    };
    assert_eq!(versions(&c), 4);

    let tr = Traffic::open(&dir.0, TrafficOptions::new("")).expect("reopen");
    assert_eq!(
        files_with(&dir.0, &format!("x-rule: {}", ids[0])),
        Vec::<PathBuf>::new()
    );
    converted(&tr);
    let m = tr.meta("1700000001-1").expect("late row");
    assert_eq!(
        (m.edited, m.original_only),
        (Sides::REQ, Sides::NONE),
        "an empty header is an edit"
    );
    let head = tr.exchange_parts(&m.id).expect("parts").req_head;
    assert!(head.lines().any(|l| l.trim_end() == "X-Rule:"), "{head}");
    assert_eq!(versions(&c), 4, "three of the first, one of the late");
    let gone: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM exchange_versions WHERE exchange_id=?",
            [&ids[0]],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(gone, 0);
    tr.close().unwrap();
}

#[tokio::test]
async fn a_websocket_message_of_a_sensitive_rule_is_sent_and_not_stored() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as Ws;

    let dir = TempDir::new("ws-sensitive");
    let tr = proxy(&dir.0).await;
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr").to_string();
    let origin = tokio::spawn(async move {
        let (tcp, _) = ln.accept().await.expect("accept");
        let mut ws = tokio_tungstenite::accept_async(tcp).await.expect("ws");
        let got = ws.next().await.expect("open").expect("frame");
        ws.send(Ws::Text("token please".into()))
            .await
            .expect("send");
        got
    });
    let mut rule = secret("replace_body", "", "s3cr3t");
    rule.regex = "token".to_owned();
    set_rule(&tr, "ws_message", vec![rule]);
    let s = tunnel(&tr, &addr, "t1").await;
    let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/chat"), s)
        .await
        .expect("handshake");
    ws.send(Ws::Text("my token".into())).await.expect("send");
    let got = timeout(WAIT, ws.next())
        .await
        .expect("in time")
        .expect("open");
    assert_eq!(got.expect("frame"), Ws::Text("s3cr3t please".into()));
    assert_eq!(origin.await.expect("origin"), Ws::Text("my s3cr3t".into()));

    let m = rows(&tr, 1).await.remove(0);
    let message = |seq, v| tr.stream_message_at(&m.id, seq, v).expect("read");
    timeout(WAIT, async {
        while message(2, Version::Wire).is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("recorded");
    let shown = |seq, v| {
        let m = message(seq, v).expect("message");
        (m.payload, m.masked)
    };
    assert_eq!(shown(1, Version::Wire), (MASK.to_owned(), true));
    assert_eq!(shown(1, Version::Original), ("my token".to_owned(), true));
    assert_eq!(shown(2, Version::Wire), ("token please".to_owned(), true));
    assert_eq!(shown(2, Version::Edited), (MASK.to_owned(), true));
    let t = tr.stream_transcript(&m.id, 4096).unwrap().unwrap();
    let client = t.client.expect("a client side");
    assert!(
        client.ends_with(&format!("#1 bytes=11 edited masked\n{MASK}\n")),
        "{client}"
    );
    tr.close().unwrap();
    assert_eq!(files_with(&dir.0, "s3cr3t"), Vec::<PathBuf>::new());
}

/// The secret goes out, and stays out of the store: heads, bodies, versions, index, trace,
/// blobs, archives and snapshots.
#[tokio::test]
async fn what_a_sensitive_rule_writes_is_sent_and_not_stored() {
    const SECRET: &str = "s3cr3t-value";
    let dir = TempDir::new("sensitive");
    let tr = proxy(&dir.0).await;
    let (first, _) = origin().await;
    let (addr, seen) = origin().await;
    // Over the inline limit: it would be a blob.
    let long = format!("{SECRET}{}", "x".repeat(300 << 10));
    let answer = {
        let body = base64::engine::general_purpose::STANDARD.encode(SECRET);
        format!(r#"{{"status": 203, "headers": [["X-Key", "{SECRET}"]], "body_b64": "{body}"}}"#)
    };
    type Case = (&'static str, &'static str, Vec<Action>, Sides);
    let cases: Vec<Case> = vec![
        (
            "header",
            "request",
            vec![
                secret("set_header", "Authorization", SECRET),
                action("set_header", "X-Open", "open-value"),
            ],
            Sides::REQ,
        ),
        (
            "added",
            "request",
            vec![secret("add_header", "X-Client", SECRET)],
            Sides::REQ,
        ),
        (
            "body",
            "request",
            vec![secret("set_body", "", &long)],
            Sides::REQ,
        ),
        (
            "path",
            "request",
            vec![secret(
                "set_path_query",
                "",
                &format!("/{SECRET}?k={SECRET}"),
            )],
            Sides::REQ,
        ),
        (
            "method",
            "request",
            vec![secret("set_method", "", "S3CR3T-VALUE")],
            Sides::REQ,
        ),
        (
            "target",
            "request",
            vec![secret("set_target", "", &format!("http://{addr}"))],
            Sides::REQ,
        ),
        (
            "answer",
            "request",
            vec![secret("respond", "", &answer)],
            Sides::RESP,
        ),
        (
            "response",
            "response",
            vec![
                secret("set_header", "X-Key", SECRET),
                secret("replace_body", "", SECRET),
            ],
            Sides::RESP,
        ),
    ];
    let n = cases.len();
    for (i, (name, phase, mut actions, masked)) in cases.into_iter().enumerate() {
        if let Some(a) = actions.iter_mut().find(|a| a.typ == "replace_body") {
            a.regex = "answer".to_owned();
        }
        set_rule(&tr, phase, actions);
        let to = if name == "target" { &first } else { &addr };
        let before = seen.lock().unwrap().len();
        let (sent, got) = post(&tr, to, &format!("/{name}")).await;
        let m = rows(&tr, i + 1).await.into_iter().find(|m| {
            let original = tr.exchange_parts_at(&m.id, Version::Original).unwrap();
            original.meta.url.contains(&format!("/{name}?"))
        });
        let m = m.unwrap_or_else(|| panic!("{name}: recorded"));
        assert_eq!((m.masked, m.edited), (masked, masked), "{name}");
        assert_eq!(tr.edits(&m.id).unwrap().masked, masked, "{name}");
        assert_eq!(
            stored(&tr, &m.id, BodySide::Req, Version::Original),
            sent,
            "{name}"
        );
        let wire = stored(&tr, &m.id, BodySide::Req, Version::Wire);
        let shown = stored(&tr, &m.id, BodySide::Resp, Version::Edited);
        let reached = seen.lock().unwrap().get(before).cloned();
        match name {
            "header" => {
                let reached = reached.expect("sent");
                assert_eq!(reached.field("authorization"), SECRET);
                assert_eq!(wire.field("authorization"), MASK);
                assert_eq!(wire.field("x-open"), "open-value", "the rest is as sent");
                assert_eq!(wire.body, reached.body);
            }
            "added" => {
                assert_eq!(
                    reached
                        .expect("sent")
                        .fields
                        .iter()
                        .filter(|f| f.1 == SECRET)
                        .count(),
                    1
                );
                assert_eq!(wire.fields.iter().filter(|f| f.1 == MASK).count(), 2);
            }
            "body" => {
                assert_eq!(reached.expect("sent").body, long.as_bytes());
                assert_eq!(wire.body, MASK.as_bytes());
            }
            "path" => {
                assert!(reached.expect("sent").line.contains(SECRET));
                assert_eq!(m.url, format!("http://{addr}/%3Csensitive%3E"));
                assert_eq!(wire.line, "POST /%3Csensitive%3E HTTP/1.1");
            }
            "method" => {
                assert!(reached.expect("sent").line.starts_with("S3CR3T-VALUE "));
                assert_eq!(
                    (m.method.as_str(), wire.line.split(' ').next()),
                    (MASK, Some(MASK))
                );
            }
            "target" => {
                assert_eq!(reached.expect("sent").field("host"), addr);
                assert_eq!(
                    (m.url.as_str(), m.ip.as_str()),
                    ("http://sensitive.invalid/target?a=1", "")
                );
                assert_eq!(wire.field("host"), "sensitive.invalid");
            }
            "answer" => {
                assert_eq!(
                    (got.field("x-key"), &got.body[..]),
                    (SECRET, SECRET.as_bytes())
                );
                assert_eq!(
                    (shown.line.as_str(), &shown.body[..]),
                    ("HTTP <sensitive>", MASK.as_bytes())
                );
            }
            _ => {
                assert_eq!(got.field("x-key"), SECRET);
                assert!(got.body.ends_with(SECRET.as_bytes()));
                assert_eq!(
                    (shown.field("x-key"), &shown.body[..]),
                    (MASK, MASK.as_bytes())
                );
                assert_eq!(
                    stored(&tr, &m.id, BodySide::Resp, Version::Wire).body,
                    ANSWER.as_bytes()
                );
            }
        }
        let trace = serde_json::to_string(&tr.rewrite_trace(&m.id).unwrap()).unwrap();
        assert!(
            !trace.to_ascii_lowercase().contains(SECRET),
            "{name}: {trace}"
        );
    }
    let files = TempDir::new("sensitive-files");
    assert_eq!(tr.export_all(&files.0).expect("archive"), n as i64);
    let copy = TempDir::new("sensitive-copy");
    let other = Traffic::open(&copy.0, TrafficOptions::new("")).expect("copy");
    other.import_archive(&files.0).expect("import");
    let marks = |tr: &Traffic| {
        let mut l: Vec<_> = tr
            .list(&PageQuery::default(), None, 50)
            .unwrap()
            .rows
            .into_iter()
            .map(|m| (m.id, m.masked))
            .collect();
        l.sort_by(|a, b| a.0.cmp(&b.0));
        l
    };
    assert_eq!(marks(&other), marks(&tr));
    let (har, _) = tr
        .export_har(&PageQuery::default(), HarExportOptions::default())
        .expect("har");
    let har = serde_json::to_string(&har).unwrap();
    assert!(har.contains(r#""_masked":"req""#));
    std::fs::write(files.0.join("export.har"), har).expect("har");
    tr.close().unwrap();
    other.close().unwrap();
    for needle in [SECRET, "S3CR3T-VALUE"] {
        for d in [&dir, &files, &copy] {
            assert_eq!(files_with(&d.0, needle), Vec::<PathBuf>::new(), "{needle}");
        }
    }
}

#[tokio::test]
async fn a_masked_request_is_sent_again_without_its_placeholder() {
    let dir = TempDir::new("sensitive-replay");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin().await;
    let mut body = secret("replace_body", "", "bob");
    body.regex = "alice".to_owned();
    set_rule(
        &tr,
        "request",
        vec![secret("set_header", "X-Client", "s3cr3t"), body],
    );
    post(&tr, &addr, "/start").await;
    let m = rows(&tr, 1).await.remove(0);
    let p = tr.exchange_parts(&m.id).unwrap();
    let again = |apply_rules, mode| ReplayRequest {
        method: m.method.clone(),
        url: m.url.clone(),
        headers: p
            .req_head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(": "))
            .map(|(n, v)| kage_proxy::ReplayHeader {
                name: n.to_owned(),
                value: v.to_owned(),
            })
            .collect(),
        body: tr
            .read_body(&m.id, BodySide::Req, false, 0, 0)
            .unwrap()
            .data,
        parent_id: m.id.clone(),
        apply_rules,
        mode,
        ..ReplayRequest::default()
    };
    tr.replay(again(true, ReplayMode::Proxy), None)
        .await
        .expect("replay");
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        for m in seen.iter() {
            assert_eq!(
                (m.field("x-client"), &m.body[..]),
                ("s3cr3t", &b"user=bob"[..])
            );
        }
    }
    // Without the rules: what the client sent, never the placeholder.
    for mode in [ReplayMode::Proxy, ReplayMode::Raw] {
        tr.replay(again(false, mode), None).await.expect("replay");
        let m = seen.lock().unwrap().last().cloned().expect("sent");
        assert_eq!(
            (m.field("x-client"), &m.body[..]),
            ("first", &b"user=alice"[..])
        );
    }
    tr.close().unwrap();
}

/// A development version stored those values; such a store is masked when it opens.
#[tokio::test]
async fn a_store_that_holds_sensitive_values_is_masked_when_it_opens() {
    const SECRET: &str = "s3cr3t-value";
    let dir = TempDir::new("sensitive-old");
    let tr = proxy(&dir.0).await;
    let (addr, _) = origin().await;
    set_rule(
        &tr,
        "request",
        vec![
            secret("set_header", "Authorization", SECRET),
            secret("set_body", "", SECRET),
        ],
    );
    post(&tr, &addr, "/one").await;
    set_rule(&tr, "response", vec![secret("set_body", "", SECRET)]);
    post(&tr, &addr, "/two").await;
    let body = base64::engine::general_purpose::STANDARD.encode(SECRET);
    let answer = format!(r#"{{"status": 200, "headers": [], "body_b64": "{body}"}}"#);
    set_rule(&tr, "request", vec![secret("respond", "", &answer)]);
    post(&tr, &addr, "/three").await;
    rows(&tr, 3).await;
    tr.close().unwrap();
    let c = index(&dir.0);
    let text = format!("role {SECRET} blob");
    c.execute_batch(&format!(
        "UPDATE exchange_bodies SET req_head=replace(req_head,'{MASK}','{SECRET}'),req_body=CASE WHEN req_body=CAST('{MASK}' AS BLOB) THEN CAST('{SECRET}' AS BLOB) ELSE req_body END;
         UPDATE exchange_versions SET body=CAST('{SECRET}' AS BLOB) WHERE side='resp';
         UPDATE exchanges SET edited=edited&63;
         INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) SELECT id,1,0,'c2s',1,9,CAST('{text}' AS BLOB) FROM exchanges;
         INSERT INTO stream_message_edits(exchange_id,seq,edited_by,size,payload) SELECT id,1,'[{{\"kind\":\"rule\",\"id\":7,\"name\":\"r\"}}]',4,CAST('sent' AS BLOB) FROM exchanges;
         INSERT INTO ex_fts(rowid,content) SELECT 100+rowid,'{SECRET}' FROM exchanges;
         DELETE FROM ex_fts WHERE rowid>100;
         PRAGMA user_version=2;"
    ))
    .expect("as before");
    drop(c);
    assert!(!files_with(&dir.0, SECRET).is_empty());

    let tr = Traffic::open(&dir.0, TrafficOptions::new("")).expect("open");
    let all = rows(&tr, 3).await;
    assert!(all.iter().all(|m| !m.masked.is_empty()));
    let one = all.iter().find(|m| m.edited == Sides::REQ).expect("one");
    let two = all
        .iter()
        .find(|m| m.edited == Sides::RESP && m.dropped.is_empty())
        .expect("two");
    assert_eq!((one.masked, two.masked), (Sides::REQ, Sides::RESP));
    let wire = stored(&tr, &one.id, BodySide::Req, Version::Wire);
    assert_eq!(
        (wire.field("authorization"), &wire.body[..]),
        (MASK, MASK.as_bytes())
    );
    assert_eq!(
        stored(&tr, &one.id, BodySide::Req, Version::Original).body,
        b"user=alice"
    );
    assert_eq!(
        stored(&tr, &two.id, BodySide::Resp, Version::Edited).body,
        MASK.as_bytes()
    );
    let msg = |v| {
        tr.stream_message_at(&one.id, 1, v)
            .unwrap()
            .expect("message")
    };
    assert_eq!(
        (
            msg(Version::Wire).payload.as_str(),
            msg(Version::Wire).masked
        ),
        (MASK, true)
    );
    assert_eq!(msg(Version::Original).payload, "sent");
    assert_eq!(
        hits(&tr, "reqheader:s3cr3t") + hits(&tr, "reqbody:s3cr3t"),
        0
    );
    tr.close().unwrap();
    index(&dir.0)
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .expect("checkpoint");
    assert_eq!(files_with(&dir.0, SECRET), Vec::<PathBuf>::new());
}

/// Opens a tunnel to `target` as `tag`.
async fn tunnel(tr: &Traffic, target: &str, tag: &str) -> TcpStream {
    let mut s = TcpStream::connect(tr.proxy_addr().trim_start_matches("http://"))
        .await
        .expect("connect");
    let user = base64::engine::general_purpose::STANDARD.encode(format!("agent:{tag}"));
    s.write_all(
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {user}\r\n\r\n").as_bytes(),
    )
    .await
    .expect("connect request");
    let answer = timeout(WAIT, Message::read(&mut s)).await.expect("in time");
    assert!(answer.expect("answer").line.contains("200"));
    s
}

/// What comes back until the connection ends.
async fn rest(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let _ = timeout(WAIT, s.read_to_end(&mut out)).await.expect("ends");
    String::from_utf8_lossy(&out).into_owned()
}

/// A guard that lets reads pass and refuses what the proxy cannot read, for `t1` only.
fn read_only(tr: &Traffic) -> Arc<Mutex<Vec<String>>> {
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = Arc::clone(&asked);
    tr.set_request_guard(Some(Arc::new(move |r| {
        if r.tag != "t1" {
            return Ok(());
        }
        log.lock()
            .expect("log")
            .push(format!("{} {}", r.method, r.url));
        match r.method {
            "CONNECT" if r.url.contains("://") => Err("cannot be read".to_owned()),
            "GET" | "CONNECT" => Ok(()),
            _ => Err("not a read".to_owned()),
        }
    })));
    asked
}

#[tokio::test]
async fn nothing_passes_a_guarded_tunnel_unread() {
    use tokio_tungstenite::tungstenite::Message as Ws;

    let dir = TempDir::new("guard-tunnel");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin().await;
    let asked = read_only(&tr);

    let mut s = tunnel(&tr, &addr, "t1").await;
    for (line, status) in [("GET /read", "200"), ("POST /write", "403")] {
        s.write_all(
            format!("{line} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        )
        .await
        .expect("send");
        let got = timeout(WAIT, Message::read(&mut s))
            .await
            .expect("in time")
            .expect("answer");
        assert!(got.line.contains(status), "{line}: {}", got.line);
    }
    let lines: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|m| m.line.clone())
        .collect();
    assert_eq!(lines, ["GET /read HTTP/1.1"]);
    assert!(
        asked
            .lock()
            .unwrap()
            .contains(&format!("POST http://{addr}/write"))
    );

    // Neither HTTP nor TLS, whoever speaks first.
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let raw = ln.local_addr().expect("addr").to_string();
    let got: Arc<Mutex<Vec<u8>>> = Arc::default();
    let log = Arc::clone(&got);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = ln.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok(n @ 1..) = s.read(&mut buf).await {
                    log.lock().expect("log").extend_from_slice(&buf[..n]);
                    let _ = s.write_all(b"+OK\r\n").await;
                }
            });
        }
    });
    for bytes in [
        "SET key value\r\n",
        "PO",
        "\0\x01\x02\x03",
        "POST /x RTSP/1.0\r\n\r\n",
    ] {
        let mut s = tunnel(&tr, &raw, "t1").await;
        s.write_all(bytes.as_bytes()).await.expect("send");
        let _ = s.shutdown().await;
        let back = rest(&mut s).await;
        assert!(!back.contains("+OK"), "{bytes:?}: {back}");
    }
    assert!(got.lock().unwrap().is_empty(), "{:?}", got.lock().unwrap());
    // The guard has nothing against it for others.
    let mut s = tunnel(&tr, &raw, "t2").await;
    s.write_all(b"SET key value\r\n").await.expect("send");
    let mut ok = [0u8; 5];
    timeout(WAIT, s.read_exact(&mut ok))
        .await
        .expect("in time")
        .expect("relayed");

    // A host in passthrough is not tunneled either.
    tr.set_tls_passthrough(std::slice::from_ref(&raw), &[])
        .expect("rules");
    let mut s = tunnel(&tr, &raw, "t1").await;
    s.write_all(b"SET key value\r\n").await.expect("send");
    let _ = s.shutdown().await;
    assert!(!rest(&mut s).await.contains("+OK"));

    // SOCKS5 carries the tag in its credentials.
    let socks = tr
        .start_socks5(kage_proxy::Socks5Config {
            addr: "127.0.0.1:0".to_owned(),
            ..kage_proxy::Socks5Config::default()
        })
        .await
        .expect("socks5");
    let port = raw.rsplit(':').next().unwrap().parse::<u16>().unwrap();
    for (tag, relayed) in [(b"t1", false), (b"t2", true)] {
        tr.set_tls_passthrough(&[], &[]).expect("rules");
        let mut s = TcpStream::connect(socks.to_string())
            .await
            .expect("connect");
        let mut hello = b"\x05\x01\x02\x01\x01a\x02".to_vec();
        hello.extend_from_slice(tag);
        hello.extend_from_slice(b"\x05\x01\x00\x01\x7f\x00\x00\x01");
        hello.extend_from_slice(&port.to_be_bytes());
        s.write_all(&hello).await.expect("send");
        let mut replies = [0u8; 2 + 2 + 10];
        timeout(WAIT, s.read_exact(&mut replies))
            .await
            .expect("in time")
            .expect("replies");
        assert_eq!(replies[5], 0, "connected");
        s.write_all(b"SET key value\r\n").await.expect("send");
        let back = timeout(WAIT, s.read(&mut replies)).await.expect("in time");
        assert_eq!(back.is_ok_and(|n| n > 0), relayed, "{tag:?}");
    }

    // The handshake of a plain WebSocket is a request like any other.
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let ws_addr = ln.local_addr().expect("addr").to_string();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                let _ = futures_util::SinkExt::send(&mut ws, Ws::Text("hello".into())).await;
            });
        }
    });
    let s = tunnel(&tr, &ws_addr, "t1").await;
    let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{ws_addr}/chat"), s)
        .await
        .expect("handshake");
    let hello = timeout(WAIT, futures_util::StreamExt::next(&mut ws))
        .await
        .expect("in time");
    assert_eq!(
        hello.expect("open").expect("frame"),
        Ws::Text("hello".into())
    );
    let want = format!("GET http://{ws_addr}/chat");
    assert!(
        asked.lock().unwrap().contains(&want),
        "{:?}",
        asked.lock().unwrap()
    );
    tr.set_request_guard(Some(Arc::new(|r| match r.method {
        "CONNECT" if !r.url.contains("://") => Ok(()),
        _ => Err("no".to_owned()),
    })));
    let s = tunnel(&tr, &ws_addr, "t1").await;
    let refused = tokio_tungstenite::client_async(format!("ws://{ws_addr}/chat"), s).await;
    assert!(refused.expect_err("refused").to_string().contains("403"));
    tr.close().unwrap();
}

#[tokio::test]
async fn the_guard_rules_on_what_kage_sends_itself() {
    let dir = TempDir::new("guard-direct");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin().await;
    let asked = read_only(&tr);
    let raw = |line: &str, tag: &str| ReplayRequest {
        url: format!("http://{addr}/shown"),
        raw: Some(
            format!("{line} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\n\r\n").into_bytes(),
        ),
        mode: ReplayMode::Raw,
        tag: tag.to_owned(),
        ..ReplayRequest::default()
    };
    tr.replay(raw("GET /read", "t1"), None)
        .await
        .expect("a read");
    let err = tr
        .replay(raw("DELETE /write", "t1"), None)
        .await
        .expect_err("not a read");
    assert!(
        matches!(&err, kage_proxy::ReplayError::Blocked { reason } if reason == "not a read"),
        "{err}"
    );
    assert_eq!(
        asked.lock().unwrap().last(),
        Some(&format!("DELETE http://{addr}/write"))
    );
    tr.replay(raw("DELETE /write", ""), None)
        .await
        .expect("nobody's to rule on");
    let lines: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|m| m.line.clone())
        .collect();
    assert_eq!(lines, ["GET /read HTTP/1.1", "DELETE /write HTTP/1.1"]);

    tr.set_request_guard(Some(Arc::new(|r| Err(format!("{} {}", r.method, r.url)))));
    let want = format!("GET http://{addr}/ws");
    let open = kage_proxy::WsOpenRequest {
        url: format!("ws://{addr}/ws"),
        tag: "t1".into(),
        ..Default::default()
    };
    let err = tr.ws_open(open).await.expect_err("refused");
    assert!(
        matches!(&err, kage_proxy::ReplayError::Blocked { reason } if *reason == want),
        "{err}"
    );
    let replay = kage_proxy::WsReplayRequest {
        url: format!("ws://{addr}/ws"),
        tag: "t1".into(),
        ..Default::default()
    };
    let err = tr.replay_ws(replay, None).await.expect_err("refused");
    assert!(
        matches!(&err, kage_proxy::ReplayError::Blocked { reason } if *reason == want),
        "{err}"
    );
    assert_eq!(seen.lock().unwrap().len(), 2);
    tr.close().unwrap();
}

/// Regression: a URL in the query of a request line was taken for where the request goes, so that a
/// login with `?next=` was refused, and a request to a foreign host passed with a known one in it.
#[tokio::test]
async fn a_replay_is_judged_by_where_it_connects() {
    let dir = TempDir::new("guard-origin-form");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin().await;
    let asked = Arc::new(Mutex::new(Vec::new()));
    let noted = Arc::clone(&asked);
    tr.set_request_guard(Some(Arc::new(move |r| {
        noted.lock().unwrap().push(r.url.clone());
        match r.url.starts_with("http://known.test") {
            true => Ok(()),
            false => Err("elsewhere".to_owned()),
        }
    })));
    for (line, want) in [
        (
            "/login?next=http://known.test:80",
            "/login?next=http://known.test:80",
        ),
        ("http://known.test/", "/"),
        ("@known.test/", "/"),
    ] {
        let replay = ReplayRequest {
            url: format!("http://{addr}/shown"),
            raw: Some(format!("GET {line} HTTP/1.1\r\nHost: known.test\r\n\r\n").into_bytes()),
            mode: ReplayMode::Raw,
            tag: "t1".to_owned(),
            ..ReplayRequest::default()
        };
        let refused = tr.replay(replay, None).await.expect_err("another host");
        assert!(
            matches!(refused, kage_proxy::ReplayError::Blocked { .. }),
            "{refused}"
        );
        let judged = asked.lock().unwrap().pop();
        assert_eq!(judged, Some(format!("http://{addr}{want}")), "{line}");
    }
    assert!(seen.lock().unwrap().is_empty());

    // The connection is allowed, and what an absolute request line asks a proxy there for is not.
    let there = format!("http://{addr}/");
    tr.set_request_guard(Some(Arc::new(move |r| match r.url == there {
        true => Ok(()),
        false => Err(r.url.clone()),
    })));
    for start in [
        "GET http://foreign.test/ HTTP/1.1",
        "GET  http://foreign.test/ HTTP/1.1",
        "GET\thttp://foreign.test/\tHTTP/1.1",
    ] {
        let replay = ReplayRequest {
            url: format!("http://{addr}/"),
            raw: Some(format!("{start}\r\nHost: foreign.test\r\n\r\n").into_bytes()),
            mode: ReplayMode::Raw,
            tag: "t1".to_owned(),
            ..ReplayRequest::default()
        };
        let refused = tr.replay(replay, None).await.expect_err("a foreign host");
        assert!(
            matches!(&refused, kage_proxy::ReplayError::Blocked { reason } if reason == "http://foreign.test/"),
            "{start:?}: {refused}"
        );
    }
    assert!(seen.lock().unwrap().is_empty());
    tr.close().unwrap();
}

#[tokio::test]
async fn a_typed_length_cuts_the_recorded_body_like_the_sent_one() {
    let dir = TempDir::new("typed-length");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin().await;
    intercept(&tr, false, false);
    let (tr2, addr2) = (Arc::clone(&tr), addr.clone());
    let run = tokio::spawn(async move { post(&tr2, &addr2, "/start").await });
    let item = held(&tr).await;
    let mut headers = item.headers.clone();
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
    headers.push(("Content-Length".to_owned(), "4".to_owned()));
    let edit = InterceptEdit {
        headers: Some(headers),
        keep_length: true,
        ..InterceptEdit::default()
    };
    tr.intercept()
        .forward(item.id, Some(edit))
        .expect("forward");
    let (sent, _) = run.await.expect("client");
    let m = rows(&tr, 1).await.remove(0);
    let wire = seen.lock().unwrap()[0].clone();
    assert_eq!(wire.body, b"user");
    assert_eq!(stored(&tr, &m.id, BodySide::Req, Version::Wire), wire);
    assert_eq!(stored(&tr, &m.id, BodySide::Req, Version::Original), sent);
    tr.close().unwrap();
}

#[tokio::test]
async fn the_trace_redacts_credential_headers() {
    let dir = TempDir::new("trace");
    let tr = proxy(&dir.0).await;
    let (addr, _) = origin().await;
    set_rule(
        &tr,
        "request",
        vec![
            action("set_header", "Authorization", "Bearer abcdefghijklmnop"),
            action("set_header", "X-Rule", "rule-value"),
        ],
    );
    post(&tr, &addr, "/start").await;
    let m = rows(&tr, 1).await.remove(0);
    let trace = tr.rewrite_trace(&m.id).unwrap();
    let after: Vec<&str> = trace.iter().map(|l| l.after.as_str()).collect();
    assert_eq!(after, ["Bearer…", "rule-value"]);
    tr.close().unwrap();
}

/// Two processes on one store: SQLite is their only lock.
#[test]
fn a_second_opener_loses_no_recording() {
    let dir = TempDir::new("two-openers");
    old_store(&dir.0, 1500);
    let a = Traffic::open(&dir.0, TrafficOptions::new("")).expect("open");
    let b = Traffic::open(&dir.0, TrafficOptions::new("")).expect("open again");
    let write = |tr: Arc<Traffic>, name: &'static str| {
        std::thread::spawn(move || {
            for i in 0..300 {
                tr.record_raw(kage_proxy::RawExchange {
                    method: "GET".into(),
                    url: format!("http://{name}.test/{i}"),
                    status: 200,
                    ..kage_proxy::RawExchange::default()
                })
                .expect("recorded");
            }
        })
    };
    let (ta, tb) = (write(Arc::clone(&a), "one"), write(Arc::clone(&b), "two"));
    ta.join().expect("one");
    tb.join().expect("two");
    let count = |host: &str| {
        a.hosts()
            .unwrap()
            .iter()
            .find(|h| h.host == host)
            .map_or(0, |h| h.count)
    };
    assert_eq!((count("one.test"), count("two.test")), (300, 300));
    a.close().unwrap();
    b.close().unwrap();
}

fn headers_of(head: &str) -> Vec<kage_proxy::ReplayHeader> {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(": "))
        .map(|(n, v)| kage_proxy::ReplayHeader {
            name: n.to_owned(),
            value: v.to_owned(),
        })
        .collect()
}

#[tokio::test]
async fn the_callers_path_and_values_are_sent_as_written() {
    let dir = TempDir::new("replay-caller");
    let tr = proxy(&dir.0).await;
    let (client_host, _) = origin().await;
    let (target, seen) = origin().await;
    // Unmasked: whatever it reads like, it is the caller's.
    post(&tr, &target, "/plain").await;
    let plain = rows(&tr, 1).await.remove(0);
    for mode in [ReplayMode::Proxy, ReplayMode::Raw] {
        let sent = ReplayRequest {
            method: "POST".to_owned(),
            url: format!("http://{target}/%3Csensitive%3E?x=1"),
            headers: headers_of(&format!("\nX-Client: {MASK}")),
            body: MASK.as_bytes().to_vec(),
            parent_id: plain.id.clone(),
            mode,
            ..ReplayRequest::default()
        };
        let r = tr.replay(sent, None).await.expect("replay");
        assert!(r.put_back.is_empty());
        let m = seen.lock().unwrap().last().cloned().unwrap();
        assert_eq!(m.line, "POST /%3Csensitive%3E?x=1 HTTP/1.1");
        assert_eq!((m.field("x-client"), &m.body[..]), (MASK, MASK.as_bytes()));
    }

    // Masked target and path.
    let rule = secret("set_target", "", &format!("http://{target}"));
    let path = secret("set_path_query", "", "/hidden/path?k=1");
    set_rule(&tr, "request", vec![rule.clone(), path]);
    post(&tr, &client_host, "/start").await;
    let m = rows(&tr, 4).await.remove(0);
    assert_eq!(m.url, "http://sensitive.invalid/%3Csensitive%3E");
    let mut req = ReplayRequest {
        url: "http://sensitive.invalid/%3Csensitive%3E/more?q=2".to_owned(),
        parent_id: m.id.clone(),
        ..ReplayRequest::default()
    };
    tr.put_back(&mut req).expect("put back");
    assert_eq!(req.url, format!("http://{client_host}/start/more?q=2"));
    assert_eq!(req.put_back, ["url host", "url path"]);

    // Masked target only: the table of the review.
    set_rule(&tr, "request", vec![rule]);
    let (client_host, client_seen) = origin().await;
    post(&tr, &client_host, "/start").await;
    let m = rows(&tr, 5).await.remove(0);
    let head = tr.exchange_parts(&m.id).unwrap().req_head;
    assert_eq!(m.host, "sensitive.invalid");
    for (apply_rules, mode, at) in [
        (true, ReplayMode::Proxy, &seen),
        (false, ReplayMode::Proxy, &client_seen),
        (false, ReplayMode::Raw, &client_seen),
    ] {
        let r = tr
            .replay(
                ReplayRequest {
                    method: "GET".to_owned(),
                    url: "http://sensitive.invalid/admin?inject=PAYLOAD".to_owned(),
                    headers: headers_of(&head)
                        .into_iter()
                        .filter(|h| h.name == "Host" || h.name == "X-Client")
                        .collect(),
                    parent_id: m.id.clone(),
                    apply_rules,
                    mode,
                    ..ReplayRequest::default()
                },
                None,
            )
            .await
            .expect("replay");
        assert_eq!(r.put_back, ["url host", "header Host"]);
        let got = at.lock().unwrap().last().cloned().expect("sent");
        assert_eq!(got.line, "GET /admin?inject=PAYLOAD HTTP/1.1", "{mode:?}");
        assert!(!got.field("host").contains("invalid"));
    }
    tr.close().unwrap();
}

/// What a scan, an intruder run and a raw replay send of an exchange a sensitive rule wrote to.
#[tokio::test]
async fn a_raw_request_from_a_masked_exchange_carries_what_the_rule_writes() {
    const SECRET: &str = "Bearer s3cr3t-value";
    let dir = TempDir::new("raw-masked");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin().await;
    let rules = || {
        vec![
            secret("set_header", "Authorization", SECRET),
            secret("set_header", "X-Client", "ab"),
        ]
    };
    set_rule(&tr, "request", rules());
    post(&tr, &addr, "/start").await;
    let m = rows(&tr, 1).await.remove(0);
    let base = tr.masked_request(&m.id, true).unwrap().expect("masked");
    let text = base.raw_h1().unwrap();
    assert!(text.contains("Authorization: <sensitive>\r\n") && text.contains("user=alice"));
    assert_eq!(base.url(), format!("http://{addr}/start?a=1"));
    for format in [
        SnippetFormat::Curl,
        SnippetFormat::Python,
        SnippetFormat::Http,
    ] {
        let copy = tr.export_snippet(&m.id, format).unwrap().unwrap();
        assert!(copy.contains("first") && !copy.contains(MASK), "{copy}");
    }
    let view = tr.base_view(&m.id, 100).unwrap().unwrap();
    assert!(view.req_head.contains("X-Client: first"));

    let shown = format!(
        "{}\r\n\r\nuser=alice",
        tr.exchange_parts(&m.id)
            .unwrap()
            .req_head
            .trim_end()
            .replace('\n', "\r\n")
    );
    let mut parent = m.id.clone();
    for on in [true, false] {
        if !on {
            tr.set_rewrite_rules(None);
        }
        let (auth, client) = if on { (SECRET, "ab") } else { ("", "first") };
        for raw in [&text, &shown] {
            for tail in ["", "'\"probe"] {
                // A scan writes its payload behind the value.
                let raw = raw.replace(
                    "X-Client: <sensitive>",
                    &format!("X-Client: <sensitive>{tail}"),
                );
                let r = tr
                    .replay(
                        ReplayRequest {
                            url: base.url().to_owned(),
                            raw: Some(raw.into_bytes()),
                            mode: ReplayMode::Raw,
                            parent_id: parent.clone(),
                            ..ReplayRequest::default()
                        },
                        None,
                    )
                    .await
                    .expect("replay");
                assert_eq!(r.put_back, ["header X-Client", "header Authorization"]);
                let got = seen.lock().unwrap().last().cloned().unwrap();
                assert_eq!(got.field("authorization"), auth);
                assert_eq!(got.field("x-client"), format!("{client}{tail}"));
                assert_eq!(got.body, b"user=alice");
                let sent = stored(&tr, &r.exchange_id, BodySide::Req, Version::Wire);
                if !on {
                    assert_eq!(sent.field("x-client"), got.field("x-client"));
                    continue;
                }
                // Recorded like one that went through the rule, to start from again.
                assert_eq!(sent.field("authorization"), MASK);
                assert_eq!(sent.field("x-client"), format!("{MASK}{tail}"));
                let own = stored(&tr, &r.exchange_id, BodySide::Req, Version::Original);
                assert_eq!(own.field("authorization"), "");
                assert_eq!(own.field("x-client"), format!("first{tail}"));
                let e = tr.edits(&r.exchange_id).unwrap();
                assert_eq!((e.masked, editors(&e.request_by).len()), (Sides::REQ, 1));
                if tail.is_empty() {
                    parent = r.exchange_id;
                }
            }
        }
    }
    // What the caller wrote or left out stays so.
    set_rule(&tr, "request", rules());
    let own = "GET / HTTP/1.1\r\nHost: h\r\nX-Client: mine\r\nX-Other: <sensitive>\r\n\r\n";
    let filled = base.fill(own.as_bytes().to_vec(), base.url());
    assert_eq!(filled.unwrap(), own.as_bytes());
    // A smuggled request too, its length counted again.
    let two = "POST / HTTP/1.1\r\nContent-Length: 48\r\n\r\nGET /x HTTP/1.1\r\nAuthorization: <sensitive>\r\n\r\n!";
    let two = base.fill(two.as_bytes().to_vec(), base.url()).unwrap();
    let two = String::from_utf8(two).unwrap();
    let body = two.split_once("\r\n\r\n").unwrap().1;
    assert!(body.contains(SECRET), "{two}");
    // An intruder row.
    let id = tr
        .record_raw(kage_proxy::RawExchange {
            method: "GET".to_owned(),
            url: base.url().to_owned(),
            status: 200,
            request_headers: vec![("Authorization".to_owned(), SECRET.to_owned())],
            response_body: format!("you sent {SECRET}").into_bytes(),
            parent_id: m.id.clone(),
            written: Some(Arc::clone(&base)),
            ..kage_proxy::RawExchange::default()
        })
        .expect("record");
    assert_eq!(tr.meta(&id).unwrap().masked, Sides::REQ.or(Sides::RESP));
    tr.close().unwrap();
    assert_eq!(files_with(&dir.0, "s3cr3t-value"), Vec::<PathBuf>::new());
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .all(|m| !format!("{m:?}").contains("sensitive")),
        "a placeholder was sent"
    );
}

#[tokio::test]
async fn a_sensitive_value_is_hidden_wherever_the_exchange_repeats_it() {
    const SECRET: &str = "s3cr3t-value";
    let dir = TempDir::new("sensitive-copies");
    let tr = proxy(&dir.0).await;
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr").to_string();
    tokio::spawn(async move {
        // Answers with what it got: as is, compressed, and (over 5 MiB) streamed.
        while let Ok((mut s, _)) = ln.accept().await {
            tokio::spawn(async move {
                while let Some(m) = Message::read(&mut s).await {
                    let mut body = format!("key {} end", m.field("x-key")).into_bytes();
                    let mut coding = "";
                    if m.line.contains("/gzip") {
                        use std::io::Write as _;
                        let mut z = flate2::write::GzEncoder::new(Vec::new(), Default::default());
                        z.write_all(&body).unwrap();
                        body = z.finish().unwrap();
                        coding = "Content-Encoding: gzip\r\n";
                    }
                    if m.line.contains("/big") {
                        let mut big = vec![b'x'; 6 << 20];
                        big.extend_from_slice(&body);
                        body = big;
                    }
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nX-Echo: {}\r\n{coding}Content-Length: {}\r\n\r\n",
                        m.field("x-key"),
                        body.len()
                    );
                    if s.write_all(head.as_bytes()).await.is_err()
                        || s.write_all(&body).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    set_rule(&tr, "request", vec![secret("set_header", "X-Key", SECRET)]);
    set_hook(
        &tr,
        "request",
        r#"fn on_request(req) { req.set_header("X-Copy", "k=" + req.get_header("X-Key")); }"#,
    );
    for (i, path) in ["/echo", "/gzip", "/big"].into_iter().enumerate() {
        // A streamed answer comes chunked: read to the end of the connection.
        let mut s = TcpStream::connect(tr.proxy_addr().trim_start_matches("http://"))
            .await
            .expect("connect proxy");
        s.write_all(
            format!(
                "GET http://{addr}{path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("send");
        let mut answer = Vec::new();
        let _ = timeout(WAIT, s.read_to_end(&mut answer))
            .await
            .expect("ends");
        let echoed = |b: &[u8]| b.windows(SECRET.len()).any(|w| w == SECRET.as_bytes());
        assert!(echoed(&answer), "the client gets it all");
        let m = rows(&tr, i + 1).await.remove(0);
        assert_eq!(m.masked, Sides::REQ.or(Sides::RESP), "{path}");
        let sent = stored(&tr, &m.id, BodySide::Req, Version::Wire);
        assert_eq!(sent.field("x-copy"), format!("k={MASK}"));
        let got = stored(&tr, &m.id, BodySide::Resp, Version::Wire);
        assert_eq!(got.field("x-echo"), MASK);
        let tail = &got.body[got.body.len().saturating_sub(60)..];
        let tail = String::from_utf8_lossy(tail);
        assert!(
            tail.ends_with("key <sensitive> end"),
            "{path}: {} {tail}",
            got.body.len()
        );
        // Its copy is not the client's either.
        let base = tr.base_view(&m.id, 100).unwrap().unwrap();
        assert!(!base.req_head.contains("X-Copy") && !base.req_head.contains("X-Key"));
    }
    tr.close().unwrap();
    assert_eq!(files_with(&dir.0, SECRET), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn a_tunneled_request_is_told_by_where_it_goes() {
    let dir = TempDir::new("guard-host");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin().await;
    let asked = read_only(&tr);
    let mut s = tunnel(&tr, &addr, "t1").await;
    s.write_all(b"GET /x HTTP/1.1\r\nHost: other.test\r\nContent-Length: 0\r\n\r\n")
        .await
        .expect("send");
    let got = timeout(WAIT, Message::read(&mut s)).await.expect("in time");
    assert!(got.expect("answer").line.contains("200"));
    let url = format!("http://{addr}/x");
    assert!(asked.lock().unwrap().contains(&format!("GET {url}")));
    let m = rows(&tr, 1).await.remove(0);
    assert_eq!(m.url, url);
    let sent = seen.lock().unwrap()[0].clone();
    assert_eq!(
        (sent.line.as_str(), sent.field("host")),
        ("GET /x HTTP/1.1", "other.test")
    );
    assert_eq!(
        stored(&tr, &m.id, BodySide::Req, Version::Wire).field("host"),
        "other.test"
    );
    tr.close().unwrap();
}

#[tokio::test]
async fn a_replay_tells_how_far_it_got() {
    use kage_proxy::{ReplayProgress, ReplayStage};
    let dir = TempDir::new("progress");
    let tr = proxy(&dir.0).await;
    // Accepts and never answers.
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr");
    for (scheme, stage) in [
        ("http", ReplayStage::Sent),
        ("https", ReplayStage::Connecting),
    ] {
        let progress = Arc::new(ReplayProgress::default());
        assert_eq!(progress.stage(), ReplayStage::Waiting);
        let req = ReplayRequest {
            method: "GET".to_owned(),
            url: format!("{scheme}://{addr}/"),
            mode: ReplayMode::Raw,
            progress: Some(Arc::clone(&progress)),
            ..ReplayRequest::default()
        };
        let gave_up = timeout(Duration::from_millis(300), tr.replay(req, None)).await;
        assert!(gave_up.is_err());
        assert_eq!(progress.stage(), stage, "{scheme}");
    }
    tr.close().unwrap();
}

#[tokio::test]
async fn a_mistyped_id_is_found_by_its_counter() {
    let dir = TempDir::new("near-id");
    let tr = proxy(&dir.0).await;
    let (addr, _) = origin().await;
    for path in ["/a", "/b"] {
        post(&tr, &addr, path).await;
    }
    let m = rows(&tr, 2).await.pop().expect("the older");
    let (at, counter) = m.id.split_once('-').unwrap();
    let typed = format!("{}-{counter}", at.parse::<i64>().unwrap() + 3);
    let near = tr.near_id(&typed, 5).unwrap();
    assert_eq!((near.len(), &near[0].id), (2, &m.id));
    assert!(tr.near_id("1000000000-00000001", 5).unwrap().is_empty());
    assert!(tr.near_id("the login request", 5).unwrap().is_empty());
    tr.close().unwrap();
}

/// An HTTP/1.1 origin that keeps what it reads and answers what `answer` makes of it.
async fn answering(answer: impl Fn(&Message) -> Vec<u8> + Send + Sync + 'static) -> (String, Seen) {
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr").to_string();
    let seen = Seen::default();
    let (log, answer) = (Arc::clone(&seen), Arc::new(answer));
    tokio::spawn(async move {
        while let Ok((mut s, _)) = ln.accept().await {
            let (log, answer) = (Arc::clone(&log), Arc::clone(&answer));
            tokio::spawn(async move {
                while let Some(m) = Message::read(&mut s).await {
                    let out = answer(&m);
                    log.lock().expect("seen").push(m);
                    if s.write_all(&out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, seen)
}

fn ok(fields: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\n{fields}Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn raw_to(addr: &str, parent: &str, text: String) -> ReplayRequest {
    ReplayRequest {
        url: format!("http://{addr}/r"),
        raw: Some(text.into_bytes()),
        mode: ReplayMode::Raw,
        parent_id: parent.to_owned(),
        ..ReplayRequest::default()
    }
}

#[tokio::test]
async fn a_secret_goes_only_where_the_rule_sends_it() {
    const SECRET: &str = "s3cr3t-value";
    let dir = TempDir::new("secret-origin");
    let tr = proxy(&dir.0).await;
    let (a, seen_a) = origin().await;
    let (b, seen_b) = origin().await;
    let last = |seen: &Seen| seen.lock().unwrap().last().cloned().expect("sent");
    let raw = |field: &str| format!("GET /r HTTP/1.1\r\nHost: h\r\n{field}: {MASK}\r\n\r\n");
    set_rule(
        &tr,
        "request",
        vec![secret("set_header", "X-Client", SECRET)],
    );
    post(&tr, &a, "/start").await;
    let m = rows(&tr, 1).await.remove(0);
    let send = |to: &str, field: &str| raw_to(to, &m.id, raw(field));
    tr.replay(send(&b, "X-Client"), None).await.expect("replay");
    assert_eq!(last(&seen_b).field("x-client"), "first");
    tr.replay(send(&a, "X-Client"), None).await.expect("replay");
    assert_eq!(last(&seen_a).field("x-client"), SECRET);

    // The rule moves it to B: A never gets what is meant for B.
    let moved = secret("set_target", "", &format!("http://{b}"));
    let token = secret("set_header", "X-Token", SECRET);
    set_rule(&tr, "request", vec![moved, token]);
    post(&tr, &a, "/start").await;
    let m = rows(&tr, 4).await.remove(0);
    let send = |to: &str, field: &str| raw_to(to, &m.id, raw(field));
    tr.replay(send(&a, "X-Token"), None).await.expect("replay");
    assert_eq!(last(&seen_a).field("x-token"), "");
    tr.replay(send(&b, "X-Token"), None).await.expect("replay");
    assert_eq!(last(&seen_b).field("x-token"), SECRET);
    tr.close().unwrap();
}

#[tokio::test]
async fn a_replay_shows_no_secret_the_target_repeats() {
    const SECRET: &str = "s3cr3t-value";
    let dir = TempDir::new("replay-echo");
    let tr = proxy(&dir.0).await;
    let (addr, _) = answering(|m| {
        let key = m.field("x-key");
        ok(
            &format!("Location: /cb?t={key}\r\n"),
            format!("key {key}").as_bytes(),
        )
    })
    .await;
    set_rule(&tr, "request", vec![secret("set_header", "X-Key", SECRET)]);
    post(&tr, &addr, "/start").await;
    let m = rows(&tr, 1).await.remove(0);
    let raw = raw_to(
        &addr,
        &m.id,
        format!("GET /r HTTP/1.1\r\nHost: h\r\nX-Key: {MASK}\r\n\r\n"),
    );
    let ruled = ReplayRequest {
        method: "GET".to_owned(),
        url: format!("http://{addr}/r"),
        parent_id: m.id.clone(),
        apply_rules: true,
        ..ReplayRequest::default()
    };
    for req in [raw, ruled] {
        let r = tr.replay(req, None).await.expect("replay");
        let raw = String::from_utf8_lossy(&r.raw_bytes);
        let shown = format!(
            "{:?} {} {} {raw}",
            r.headers,
            r.raw,
            String::from_utf8_lossy(&r.body)
        );
        assert!(
            shown.contains("key <sensitive>") && !shown.contains(SECRET),
            "{shown}"
        );
        assert!(!serde_json::to_string(&r).unwrap().contains(SECRET));
    }
    tr.close().unwrap();
}

/// A value inside what a rule writes tells as much as the whole.
#[tokio::test]
async fn the_parts_of_what_a_rule_writes_are_hidden_too() {
    let dir = TempDir::new("secret-parts");
    let tr = proxy(&dir.0).await;
    let said =
        r#"{"u":"abc\/d3f-Q","q":"q-1234-x","b":"b0dy-value","l":"li$teral9","lang":"english"}"#;
    let (addr, seen) =
        answering(move |_| ok("Set-Cookie: sid=c00kie-value; Path=/\r\n", said.as_bytes())).await;
    let literal = Action {
        regex: "first".to_owned(),
        literal: true,
        ..secret("replace_header", "X-Client", "li$teral9")
    };
    set_rule(
        &tr,
        "request",
        vec![
            secret("set_header", "Cookie", "lang=english; sid=c00kie-value"),
            secret("set_header", "X-Path", "abc/d3f-Q"),
            secret("set_path_query", "", "/p?key=q-1234-x"),
            secret(
                "set_body",
                "",
                r#"{"a":{"secret":"b0dy-value"},"lang":"english"}"#,
            ),
            literal,
        ],
    );
    post(&tr, &addr, "/start").await;
    assert_eq!(seen.lock().unwrap()[0].field("x-client"), "li$teral9");
    let m = rows(&tr, 1).await.remove(0);
    assert_eq!(m.masked, Sides::REQ.or(Sides::RESP));
    let got = stored(&tr, &m.id, BodySide::Resp, Version::Wire);
    assert_eq!(got.field("set-cookie"), "sid=<sensitive>; Path=/");
    assert_eq!(
        String::from_utf8_lossy(&got.body),
        r#"{"u":"<sensitive>","q":"<sensitive>","b":"<sensitive>","l":"<sensitive>","lang":"english"}"#
    );
    tr.close().unwrap();
}

#[tokio::test]
async fn a_websocket_answer_that_repeats_a_secret_is_hidden() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as Ws;

    let dir = TempDir::new("ws-echo");
    let tr = proxy(&dir.0).await;
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = ln.local_addr().expect("addr").to_string();
    tokio::spawn(async move {
        let (tcp, _) = ln.accept().await.expect("accept");
        let mut ws = tokio_tungstenite::accept_async(tcp).await.expect("ws");
        while let Some(Ok(Ws::Text(m))) = ws.next().await {
            ws.send(Ws::Text(format!("hello {m}").into()))
                .await
                .expect("send");
        }
    });
    let mut rule = secret("replace_body", "", "s3cr3t-ws-token");
    rule.regex = "TOKEN".to_owned();
    set_rule(&tr, "ws_message", vec![rule]);
    let s = tunnel(&tr, &addr, "").await;
    let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/chat"), s)
        .await
        .expect("handshake");
    ws.send(Ws::Text("auth:TOKEN".into())).await.expect("send");
    let got = timeout(WAIT, ws.next())
        .await
        .expect("in time")
        .expect("open");
    assert_eq!(
        got.expect("frame"),
        Ws::Text("hello auth:s3cr3t-ws-token".into())
    );
    let m = rows(&tr, 1).await.remove(0);
    let read = |seq| {
        tr.stream_message_at(&m.id, seq, Version::Wire)
            .expect("read")
    };
    timeout(WAIT, async {
        while read(2).is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("recorded");
    let answer = read(2).unwrap();
    assert!(
        answer.payload.contains(MASK) && !answer.payload.contains("s3cr3t"),
        "{answer:?}"
    );
    assert!(answer.masked && !answer.edited && answer.edited_by.is_empty());
    let t = tr.stream_transcript(&m.id, 4096).unwrap().unwrap();
    assert!(
        t.server.ends_with(&format!(" masked\nhello {MASK}\n")),
        "{}",
        t.server
    );

    // Held, the next one shows no more than the store.
    intercept(&tr, true, true);
    ws.send(Ws::Text("again TOKEN".into())).await.expect("send");
    let item = held(&tr).await;
    tr.intercept().forward(item.id, None).expect("forward");
    let item = timeout(WAIT, async {
        loop {
            let i = held(&tr).await;
            if i.direction == "s2c" {
                return i;
            }
        }
    })
    .await
    .expect("answer held");
    assert_eq!(item.body, "hello <sensitive>");
    let edit = InterceptEdit {
        body: Some(format!("{} ok", item.body)),
        ..InterceptEdit::default()
    };
    tr.intercept()
        .forward(item.id, Some(edit))
        .expect("forward");
    let got = timeout(WAIT, ws.next())
        .await
        .expect("in time")
        .expect("open");
    assert_eq!(
        got.expect("frame"),
        Ws::Text("hello again s3cr3t-ws-token ok".into())
    );
    tr.close().unwrap();
    assert_eq!(files_with(&dir.0, "s3cr3t"), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn the_answer_to_a_smuggled_request_is_hidden() {
    const SECRET: &str = "s3cr3t-value";
    let dir = TempDir::new("smuggled");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = answering(|m| ok("", &m.body)).await;
    set_rule(&tr, "request", vec![secret("set_header", "X-Key", SECRET)]);
    post(&tr, &addr, "/start").await;
    let m = rows(&tr, 1).await.remove(0);
    let inner = format!("GET /in HTTP/1.1\r\nX-Key: {MASK}\r\n\r\n");
    let text = format!(
        "POST /r HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n{inner}",
        inner.len()
    );
    let r = tr
        .replay(raw_to(&addr, &m.id, text), None)
        .await
        .expect("replay");
    let sent = String::from_utf8(seen.lock().unwrap().last().unwrap().body.clone()).unwrap();
    assert!(sent.contains(SECRET));
    assert_eq!(
        tr.meta(&r.exchange_id).unwrap().masked,
        Sides::REQ.or(Sides::RESP)
    );
    tr.close().unwrap();
    assert_eq!(files_with(&dir.0, SECRET), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn a_held_message_shows_no_secret_and_is_sent_with_it() {
    const SECRET: &str = "s3cr3t-value";
    let dir = TempDir::new("held-secret");
    let tr = proxy(&dir.0).await;
    let echo = |m: &Message| ok(&format!("X-Echo: {}\r\n", m.field("x-key")), b"done");
    let (addr, seen) = answering(echo).await;
    let (other, other_seen) = answering(echo).await;
    set_rule(
        &tr,
        "request",
        vec![
            secret("set_header", "X-Key", SECRET),
            secret("set_header", "X-Client", "ab"),
        ],
    );
    intercept(&tr, true, false);
    let value = |i: &InterceptItem, name: &str| {
        let h = i.headers.iter().find(|(n, _)| n == name);
        h.map(|(_, v)| v.clone()).unwrap_or_default()
    };
    // As the app does it: every field comes back, one of them edited.
    let all = |i: &InterceptItem| InterceptEdit {
        method: Some(i.method.clone()),
        url: Some(i.url.clone()),
        headers: Some(i.headers.clone()),
        body: Some(format!("{}&n=1", i.body)),
        ..InterceptEdit::default()
    };
    for (n, case) in ["kept", "typed", "moved", "renamed"]
        .into_iter()
        .enumerate()
    {
        let (t, to) = (Arc::clone(&tr), addr.clone());
        let client = tokio::spawn(async move { post(&t, &to, "/start").await });
        let item = held(&tr).await;
        assert_eq!(
            (value(&item, "X-Key"), value(&item, "X-Client")),
            (MASK.into(), MASK.into())
        );
        let mut edit = all(&item);
        match case {
            "typed" => {
                for (n, v) in edit.headers.iter_mut().flatten() {
                    if n == "X-Key" {
                        *v = "typed".to_owned();
                    }
                }
            }
            "moved" => edit.url = Some(format!("http://{other}/moved")),
            "renamed" => {
                // One that stands for nothing is not sent.
                let mut wrong = all(&item);
                let headers = wrong.headers.as_mut().unwrap();
                headers.push(("X-New".to_owned(), MASK.to_owned()));
                let e = tr.intercept().forward(item.id, Some(wrong));
                let e = e.expect_err("refused").to_string();
                assert!(
                    e.contains("header X-New") && e.contains("still held"),
                    "{e}"
                );
                for (n, _) in edit.headers.iter_mut().flatten() {
                    if n == "X-Key" {
                        *n = "X-Renamed".to_owned();
                    }
                }
            }
            _ => {}
        }
        tr.intercept()
            .forward(item.id, Some(edit))
            .expect("forward");
        let (at, want) = match case {
            "kept" => (&seen, (SECRET, "ab")),
            "typed" => (&seen, ("typed", "ab")),
            "renamed" => (&seen, ("", "ab")),
            _ => (&other_seen, ("", "first")),
        };
        let answer = held(&tr).await;
        let got = at.lock().unwrap().last().cloned().unwrap();
        assert_eq!((got.field("x-key"), got.field("x-client")), want, "{case}");
        assert_eq!(got.body, b"user=alice&n=1");
        let renamed = if case == "renamed" { SECRET } else { "" };
        assert_eq!(got.field("x-renamed"), renamed);
        let mut edit = all(&answer);
        (edit.method, edit.url) = (None, None);
        if case == "kept" {
            assert_eq!(value(&answer, "X-Echo"), MASK);
        }
        tr.intercept()
            .forward(answer.id, Some(edit))
            .expect("forward");
        let (_, answer) = client.await.expect("client");
        assert_eq!(answer.field("x-echo"), want.0);
        rows(&tr, n + 1).await;
    }
    tr.close().unwrap();
    assert_eq!(files_with(&dir.0, SECRET), Vec::<PathBuf>::new());
}

/// Compressed answers past every buffer: all of it is kept, without the secret.
#[tokio::test]
async fn a_large_compressed_answer_is_kept_whole_without_the_secret() {
    use std::io::Write as _;
    const SECRET: &str = "s3cr3t-value";
    let dir = TempDir::new("large-gzip");
    let tr = proxy(&dir.0).await;
    let gzip = |b: &[u8]| {
        let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(b).unwrap();
        z.finish().unwrap()
    };
    let (addr, _) = answering(move |m| {
        let mut body = vec![b'x'; 6 << 20];
        if m.line.contains("/streamed") {
            // Does not compress: over the limit of a buffered body on the wire.
            let mut n = 7u32;
            for b in &mut body {
                n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *b = (n >> 24) as u8;
            }
        }
        if !m.line.contains("/clean") {
            body.extend_from_slice(m.field("x-key").as_bytes());
            body.extend_from_slice(b" end");
        }
        ok("Content-Encoding: gzip\r\n", &gzip(&body))
    })
    .await;
    set_rule(&tr, "request", vec![secret("set_header", "X-Key", SECRET)]);
    for (i, path) in ["/buffered", "/streamed", "/clean"].into_iter().enumerate() {
        // A streamed answer comes chunked: read to the end of the connection.
        let proxy = tr.proxy_addr();
        let mut s = TcpStream::connect(proxy.trim_start_matches("http://"))
            .await
            .unwrap();
        let get =
            format!("GET http://{addr}{path} HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
        s.write_all(get.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        let _ = timeout(WAIT, s.read_to_end(&mut answer))
            .await
            .expect("ends");
        let m = rows(&tr, i + 1).await.remove(0);
        let head = tr.exchange_parts(&m.id).unwrap().resp_head;
        let clean = path == "/clean";
        assert_eq!(head.contains("Content-Encoding"), clean, "{path}");
        assert_eq!(m.masked.has(Sides::RESP), !clean);
        let body = tr
            .read_body(&m.id, BodySide::Resp, true, 0, 0)
            .unwrap()
            .data;
        let tail = if clean { "" } else { "<sensitive> end" };
        assert_eq!(body.len(), (6 << 20) + tail.len(), "{path}");
        assert!(body.ends_with(tail.as_bytes()));
    }
    tr.close().unwrap();
    assert_eq!(files_with(&dir.0, SECRET), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn a_placeholder_in_an_edited_body_is_put_back_or_refused() {
    let dir = TempDir::new("body-back");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin().await;
    set_rule(
        &tr,
        "request",
        vec![secret("set_header", "X-Key", "alice-1")],
    );
    // The client sends the same value itself, and a hook copies it to a field of its own.
    set_hook(
        &tr,
        "request",
        r#"fn on_request(req) { req.body_text = "user=" + req.get_header("X-Key") + "&n=1"; }"#,
    );
    let url = format!("http://{addr}/start");
    let mut s = TcpStream::connect(tr.proxy_addr().trim_start_matches("http://"))
        .await
        .unwrap();
    s.write_all(
        format!("POST {url} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 12\r\n\r\nuser=bob&n=1")
            .as_bytes(),
    )
    .await
    .unwrap();
    Message::read(&mut s).await.expect("answer");
    let m = rows(&tr, 1).await.remove(0);
    let body = stored(&tr, &m.id, BodySide::Req, Version::Wire).body;
    assert_eq!(body, b"user=<sensitive>&n=1");
    let send = |body: &str, raw: bool| {
        let text = format!(
            "POST /r HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        ReplayRequest {
            method: "POST".to_owned(),
            body: body.as_bytes().to_vec(),
            raw: raw.then(|| text.into_bytes()),
            ..raw_to(&addr, &m.id, String::new())
        }
    };
    for raw in [false, true] {
        let r = tr
            .replay(send("user=<sensitive>&n=2", raw), None)
            .await
            .expect("replay");
        assert_eq!(r.put_back, ["body"]);
        assert_eq!(seen.lock().unwrap().last().unwrap().body, b"user=bob&n=2");
    }
    // The hook's own field: the client has no value for it.
    set_hook(
        &tr,
        "request",
        r#"fn on_request(req) { req.body_text = "k=" + req.get_header("X-Key"); }"#,
    );
    post(&tr, &addr, "/start").await;
    let m = rows(&tr, 4).await.remove(0);
    let before = seen.lock().unwrap().len();
    for raw in [false, true] {
        let mut req = send("k=<sensitive>&n=2", raw);
        req.parent_id = m.id.clone();
        let e = tr.replay(req, None).await.expect_err("refused").to_string();
        assert!(e.contains("Nothing was sent"), "{e}");
    }
    assert_eq!(seen.lock().unwrap().len(), before);
    tr.close().unwrap();
}

/// All of a body a rule sets is hidden: a placeholder within a new one stands for nothing that
/// can be told, and is not sent.
#[tokio::test]
async fn a_placeholder_within_a_body_hidden_whole_is_refused() {
    let dir = TempDir::new("whole-body");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = origin().await;
    const BODY: &str = r#"{"token":"B0dy-value","n":1}"#;
    set_rule(&tr, "request", vec![secret("set_body", "", BODY)]);
    intercept(&tr, false, false);
    let (t, to) = (Arc::clone(&tr), addr.clone());
    let client = tokio::spawn(async move { post(&t, &to, "/start").await });
    let item = held(&tr).await;
    assert_eq!(item.body, MASK);
    let edit = |body: &str| InterceptEdit {
        body: Some(body.to_owned()),
        ..InterceptEdit::default()
    };
    let e = tr
        .intercept()
        .forward(item.id, Some(edit(r#"{"token":"<sensitive>","n":2}"#)))
        .expect_err("refused")
        .to_string();
    assert!(
        e.contains("the body") && e.contains("type the value itself"),
        "{e}"
    );
    tr.intercept()
        .forward(item.id, Some(edit(MASK)))
        .expect("forward");
    client.await.expect("client");
    assert_eq!(seen.lock().unwrap()[0].body, BODY.as_bytes());
    let m = rows(&tr, 1).await.remove(0);
    for (body, want) in [
        (r#"{"x":"<sensitive>"}"#, None),
        ("a=<sensitive>&b=<sensitive>", None),
        ("<sensitive>", Some([BODY, "user=alice"])),
        (
            "<sensitive> ",
            Some([r#"{"token":"B0dy-value","n":1} "#, "user=alice "]),
        ),
    ] {
        for raw in [true, false] {
            let text = format!(
                "POST /r HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let req = ReplayRequest {
                method: "POST".to_owned(),
                body: body.as_bytes().to_vec(),
                raw: raw.then(|| text.into_bytes()),
                ..raw_to(&addr, &m.id, String::new())
            };
            let before = seen.lock().unwrap().len();
            let r = tr.replay(req, None).await;
            let Some([ruled, client]) = want else {
                let e = r.expect_err("refused").to_string();
                assert!(
                    e.contains("Nothing was sent: write the value yourself"),
                    "{e}"
                );
                assert_eq!(seen.lock().unwrap().len(), before);
                continue;
            };
            r.expect("sent");
            let got = seen.lock().unwrap().last().cloned().unwrap();
            let want = if raw { ruled } else { client };
            assert_eq!(String::from_utf8_lossy(&got.body), want);
        }
    }
    tr.close().unwrap();
}

/// A redirect kage follows may repeat the value: the request goes there, the store and the reply
/// do not show it.
#[tokio::test]
async fn a_redirect_that_repeats_a_secret_is_stored_without_it() {
    const SECRET: &str = "s3cr3t/value";
    let dir = TempDir::new("redirect-secret");
    let tr = proxy(&dir.0).await;
    let (addr, seen) = answering(|m| {
        let key = m.field("x-key");
        ok(
            &format!("Location: /two?k={key}&id=ord-1002\r\n"),
            m.line.as_bytes(),
        )
    })
    .await;
    set_rule(&tr, "request", vec![secret("set_header", "X-Key", SECRET)]);
    post(&tr, &addr, "/start").await;
    let m = rows(&tr, 1).await.remove(0);
    let raw = |path: &str| {
        let text = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nX-Key: {MASK}\r\n\r\n");
        ReplayRequest {
            url: format!("http://{addr}{path}"),
            ..raw_to(&addr, &m.id, text)
        }
    };
    let ruled = |path: &str| ReplayRequest {
        method: "GET".to_owned(),
        raw: None,
        apply_rules: true,
        mode: ReplayMode::Auto,
        ..raw(path)
    };
    let shown = "/two?k=%3Csensitive%3E&id=ord-1002";
    let bypassing = |path: &str| ReplayRequest {
        apply_rules: false,
        mode: ReplayMode::Proxy,
        ..ruled(path)
    };
    for (first, next) in [
        (raw("/one"), &raw as &dyn Fn(&str) -> ReplayRequest),
        (ruled("/one"), &ruled),
        (ruled("/one"), &bypassing),
    ] {
        let r = tr.replay(first, None).await.expect("first");
        let to = r.received_headers().iter().find(|h| h.name == "Location");
        let to = to.expect("location").value.clone();
        assert!(to.contains(SECRET));
        let mut next = next(&to);
        next.known = r.secrets.clone();
        assert_eq!(
            r.secrets.shown_url(&next.url),
            format!("http://{addr}{shown}")
        );
        let r = tr.replay(next, None).await.expect("next");
        let got = seen.lock().unwrap().last().cloned().unwrap();
        assert_eq!(got.line, format!("GET {to} HTTP/1.1"));
        assert!(!format!("{} {:?}", r.raw, r.headers).contains(SECRET));
        let id = r.exchange_id.clone();
        let stored = tr.exchange_parts(&id).expect("stored");
        assert_eq!(stored.meta.url, format!("http://{addr}{shown}"));
        assert!(
            stored
                .req_head
                .starts_with(&format!("GET {shown} HTTP/1.1\n")),
            "{}",
            stored.req_head
        );
        assert!(stored.meta.masked.has(Sides::REQ));
        // Nobody can fill that in.
        let again = ReplayRequest {
            method: "GET".to_owned(),
            url: stored.meta.url,
            parent_id: id.clone(),
            ..ReplayRequest::default()
        };
        let e = tr
            .replay(again, None)
            .await
            .expect_err("refused")
            .to_string();
        assert!(e.contains("write the URL without it"), "{e}");
        let other = ReplayRequest {
            method: "GET".to_owned(),
            url: format!("http://{addr}/two?id=ord-1002"),
            parent_id: id,
            ..ReplayRequest::default()
        };
        tr.replay(other, None).await.expect("sent");
    }
    tr.close().unwrap();
    assert_eq!(files_with(&dir.0, SECRET), Vec::<PathBuf>::new());
}

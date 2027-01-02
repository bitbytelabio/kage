//! Active scanning primitives and the built-in checks: `scan.points` lists a recorded
//! request's insertion points, `scan.probe` sends it with a payload written into one point (or
//! with a replaced body) and returns the response; the built-in checks (`job start scan
//! --builtin`) are Rhai scripts over those two, shipped in `kage-scan`.

use std::time::Duration;

use kage_intruder::shape::{
    Shape, origin_of, raw_head_headers, shape, shape_after_persona, shape_request_line,
};
use kage_proxy::ReplayMode;
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use super::http::{SendOpts, draft_for, send_draft};
use crate::daemon::Cx;

/// Response body bytes a probe returns to the check.
const MAX_PROBE_BODY: usize = 256 * 1024;

/// The raw HTTP/1 request of exchange `ex` and its draft.
fn base(cx: &Cx, ex: &str) -> Result<(super::http::Draft, String), CallError> {
    let v = json!({"from": ex});
    let d = draft_for(cx, &Args::new("scan.probe", &v), true)?;
    let (raw, _) = super::redirects::raw_request(&d)?;
    Ok((d, raw))
}

/// The [`Shape`] `scan.probe`'s arguments ask for; `body: ""` empties the body.
fn shape_args(a: &Args<'_>) -> Result<Shape, CallError> {
    Ok(Shape {
        body: a.text("body"),
        content_type: a.str("content_type"),
        point: a.str_or("point", ""),
        payload: a.str_or("payload", ""),
        raw: a.bool("raw")?,
        method: a.str("method"),
        path: a.str("path"),
        del_headers: a.strings("del_header"),
        set_headers: super::http::header_list(a, "set_header"),
        // The probe goes out as `String::into_bytes` (`fns/http.rs`, `raw_verbatim`).
        utf8: true,
    })
}

fn require_persona(
    sessions: &kage_session::Registry,
    persona: Option<&str>,
) -> Result<(), CallError> {
    if let Some(p) = persona {
        sessions.snapshot(p).ok_or_else(|| {
            CallError::not_found(format!("persona {p}"))
                .with_hint("list personas with `kage persona ls`")
        })?;
    }
    Ok(())
}

fn point_item(
    p: kage_intruder::InsertionPoint,
    persona_set: &[String],
    redact: bool,
    mask: &impl Fn(&str) -> String,
) -> Value {
    // Nested points (`cookie:sid>b64>json:/token`) keep the credential
    // of the cookie or header they sit in.
    let in_header =
        p.id.strip_prefix("header:")
            .map(|h| h.split(['>', '#']).next().unwrap_or(h).to_ascii_lowercase());
    let credential = matches!(p.kind, "cookie" | "header")
        || p.id.starts_with("cookie:")
        || in_header
            .is_some_and(|h| persona_set.contains(&h) || kage_view::is_credential_header(&h));
    let value: String = if redact && credential {
        kage_view::redact_value(&p.value)
    } else if redact {
        // Masked whole, then cut: a cut through a vault value would not
        // match it.
        mask(&p.value).chars().take(200).collect::<String>()
    } else {
        // Scripts get whole values (a long JWT, a padding-oracle token).
        p.value
    };
    let mut item = json!({"id": p.id, "kind": p.kind, "name": p.name, "value": value});
    if let Some(s) = p.json_string {
        item["json_string"] = json!(s);
    }
    item
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("scan.points", Effect::Reads)
            .doc("Lists insertion points of a recorded request (path ids, query, headers, cookies, form, JSON/XML/multipart and nested values). Returns {items: [{id, kind, name, value, json_string?}], headers, meta: {total}}; feed an id to scan.probe.")
            .example(r#"scan.points(ex.id, #{persona: "alice"}).items.map(|p| p.id)"#)
            .arg("ex", "string", "exchange id or handle")
            .opts(&[("persona", "string", "apply this persona before extracting points and headers")])
            .returns("map"),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("scan.points", &v);
                let ex = a.req_str("ex")?;
                let persona = a
                    .str("persona")
                    .or_else(|| cx.persona.as_deref().map(str::to_owned));
                require_persona(cx.d.traffic.sessions(), persona.as_deref())?;
                let (draft, mut raw) = base(&cx, &ex)?;
                let recorded_headers = raw_head_headers(&raw, false);
                if let (Some(key), Ok(to)) = (&persona, url::Url::parse(&draft.url))
                    && let Some(applied) =
                        cx.d.traffic
                            .sessions()
                            .apply_raw_h1(key, &to, raw.as_bytes())
                {
                    raw = String::from_utf8_lossy(&applied).into_owned();
                }
                let redact = !cx.exec || cx.s.reveal_never();
                // Headers the persona set carry its credentials, whatever their names.
                let persona_set: Vec<String> = raw_head_headers(&raw, false)
                    .into_iter()
                    .filter(|h| !recorded_headers.contains(h))
                    .map(|[k, _]| k.to_ascii_lowercase())
                    .collect();
                let pairs = (redact && !cx.s.reveal_always()).then(|| cx.d.mask_pairs(&cx.s));
                let mask = |v: &str| match &pairs {
                    Some(p) => crate::daemon::mask_text(v, p),
                    None => v.to_owned(),
                };
                let headers: Vec<[String; 2]> = raw_head_headers(&raw, redact)
                    .into_iter()
                    .map(|[k, v]| {
                        let v = if redact && persona_set.contains(&k.to_ascii_lowercase()) {
                            kage_view::redact_value(&v)
                        } else {
                            mask(&v)
                        };
                        [k, v]
                    })
                    .collect();
                let items: Vec<Value> = kage_intruder::insertion_points(&raw)
                    .into_iter()
                    .map(|p| point_item(p, &persona_set, redact, &mask))
                    .collect();
                Ok(json!({"items": items, "headers": headers, "meta": {"total": items.len()}}))
            })
            .await
        },
    );
    r.register(
        FnDesc::new("scan.probe", Effect::Sends)
            .takes_secrets()
            .doc("Re-sends a recorded request with payload injected into point (encoded unless raw=true; empty point sends unchanged) or body replaced. Recorded as origin scanner; {{oast}} and {{mail:*}} expand, and shapes apply in order: body, point, method/path, del_header, set_header. Returns {status, ms, len, headers, body (≤ 256 KiB), x, url}.")
            .example("let r = scan.probe(ex.id, \"query:id\", \"'\"); r.status")
            .arg("ex", "string", "exchange id or handle")
            .opt_arg("point", "string", "insertion point id from scan.points (empty: none)")
            .opt_arg("payload", "string", "payload text")
            .returns("map")
            .opts(&[
                ("raw", "bool", "write payload unencoded (default false)"),
                ("body", "string", "replace the whole request body (\"\" empties it)"),
                ("content_type", "string", "with body: new Content-Type header"),
                ("method", "string", "replace HTTP method"),
                ("path", "string", "replace request target (path and query, as written)"),
                ("set_header", "array", "array of \"Name: value\" headers to set (Host allowed)"),
                ("del_header", "array", "header names to remove"),
                ("persona", "string", "send as this persona"),
                ("timeout", "int", "seconds (default 30, range 1-300)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("scan.probe", &v);
            let ex = a.req_str("ex")?;
            let mut s = shape_args(&a)?;
            let refresh = !s.tampers_credentials();
            let persona = a.str("persona").or_else(|| cx.persona.as_deref().map(str::to_owned));
            let timeout = Duration::from_secs(u64::try_from(a.i64_or("timeout", 30)?.clamp(1, 300)).unwrap_or(30));
            let cx2 = cx.clone();
            let (mut draft, raw) = tokio::task::spawn_blocking(move || base(&cx2, &ex))
                .await
                .map_err(|e| CallError::runtime(e.to_string()))??;
            // Placeholders ({{oast}}, {{mail:…}}) in what the probe writes expand first: before
            // the payload is encoded into its place (or `{` `}` would be percent-encoded and
            // never recognised) and before `Content-Length` is counted. The recorded request
            // itself is sent verbatim (its `{{…}}` text is the target's, not ours). Payloads
            // are built from recorded values, so vault placeholders are never filled in: the
            // target could otherwise name a secret and receive it.
            let probes = {
                let mut texts: Vec<&str> = vec![&s.payload];
                texts.extend(s.body.as_deref());
                texts.extend(s.path.as_deref());
                texts.extend(s.set_headers.iter().map(|(_, v)| v.as_str()));
                super::expand::oast_probes(&cx, &texts).await?
            };
            // Offload placeholder expansion (may read SQLite mailboxes) off Tokio workers.
            let (cx_exp, probes_exp) = (cx.clone(), probes);
            let s = tokio::task::spawn_blocking(move || -> Result<Shape, CallError> {
                s.expand_with(|t| -> Result<String, CallError> {
                    let e = super::expand::expand_kinds(
                        &cx_exp,
                        t,
                        &probes_exp,
                        super::expand::Kinds::NoVault,
                    )?;
                    cx_exp.s.remember_secrets(&e.secrets);
                    Ok(e.text)
                })?;
                Ok(s)
            })
            .await
            .map_err(|e| CallError::runtime(e.to_string()))??;
            if let Some(p) = &s.path {
                draft.url = format!("{}{p}", origin_of(&draft.url));
            }
            // Pre-apply method/path before persona so `apply_raw_h1` attaches path-scoped
            // cookies for the shaped target path.
            let raw_for_persona = shape_request_line(&raw, &s).map_err(CallError::usage)?;
            let shaped = if let Some(key) = &persona {
                let to = url::Url::parse(&draft.url).map_err(|e| CallError::usage(e.to_string()))?;
                let preview = cx
                    .d
                    .traffic
                    .sessions()
                    .apply_raw_h1(key, &to, raw_for_persona.as_bytes())
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_else(|| raw_for_persona.clone());
                shape_after_persona(&preview, &s).map_err(CallError::usage)?
            } else {
                shape(&raw, &s).map_err(CallError::usage)?
            };
            // With a persona the shape goes on again after the persona's headers and cookies,
            // so what the probe set or removed wins (with cookie fallback if persona replaced
            // recorded cookies).
            let after_persona: Option<kage_proxy::RawEdit> = match &persona {
                Some(_) => {
                    draft.raw = Some(raw_for_persona);
                    Some(std::sync::Arc::new(move |b: &[u8]| {
                        shape_after_persona(&String::from_utf8_lossy(b), &s).map(String::into_bytes)
                    }))
                }
                None => {
                    draft.raw = Some(shaped);
                    None
                }
            };
            let (r, _, url) = send_draft(
                &cx,
                draft,
                SendOpts {
                    persona,
                    mode: ReplayMode::Raw,
                    http: None,
                    hooks: false,
                    origin: kage_proxy::origin::SCANNER.to_owned(),
                    timeout,
                    rps: None,
                    after_persona,
                    raw_verbatim: true,
                    refresh,
                    profile: None,
                },
            )
            .await?;
            let content_type = r
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                .map_or("", |h| h.value.as_str());
            let body =
                kage_charset::decode(content_type, &r.body[..r.body.len().min(MAX_PROBE_BODY)]).into_owned();
            let headers: Vec<Value> = r.headers.iter().take(100).map(|h| json!([h.name, h.value])).collect();
            Ok(json!({
                "status": r.status,
                "ms": r.duration_ms,
                "len": r.body.len(),
                "headers": headers,
                "body": body,
                "x": r.exchange_id,
                "url": url,
            }))
        },
    );
    r.register(
        FnDesc::new("scan.url_bypass", Effect::Reads)
            .doc("Returns URL validation bypass payloads from PortSwigger's URL cheat sheet with <attacker> and <allowed> substituted. Returns {items: [{id, list, payload, description, tags}], lists, meta: {total}} (total counts matches before max).")
            .example("scan.url_bypass(\"domain-allow-list-bypass\", #{tag: \"URL\", attacker: \"evil.example\", allowed: \"shop.example\", scheme: \"https://\", max: 10}).items")
            .opt_arg("list", "string", "list name from `lists`, or all (default)")
            .returns("map")
            .opts(&[
                ("tag", "string", "URL, HOST, CORS or any (default any): only payloads carrying it"),
                ("attacker", "string", "replaces <attacker>"),
                ("allowed", "string", "replaces <allowed>"),
                ("scheme", "string", "prepended when a payload has no prefix (e.g. https://)"),
                ("max", "int", "max payloads in list order (default unlimited, ≥ 1)"),
            ])
            .enum_values("tag", &["URL", "HOST", "CORS", "any"]),
        |_cx: Cx, v| async move {
            use kage_scan::url_bypass;
            let a = Args::new("scan.url_bypass", &v);
            let list = a.str_or("list", "all");
            let tag = url_bypass::tag(&a.str_or("tag", "")).ok_or_else(|| {
                CallError::usage("tag is URL, HOST or CORS")
                    .with_hint("pass tag: \"URL\", \"HOST\" or \"CORS\" (or omit)")
            })?;
            let attacker = a.str("attacker");
            let allowed = a.str("allowed");
            let scheme = a.str_or("scheme", "");
            let max = a.i64_or("max", i64::MAX)?;
            if max < 1 {
                return Err(CallError::usage("max must be at least 1")
                    .with_hint("pass max >= 1 (or omit for all)"));
            }
            let matches: Vec<_> = url_bypass::select(&list, tag)
                .map_err(|e| {
                    CallError::usage(e).with_hint("pass \"all\" or omit list to inspect `lists`")
                })?
                .collect();
            let items: Vec<Value> = matches
                .iter()
                .take(usize::try_from(max).unwrap_or(usize::MAX))
                .map(|p| {
                    json!({
                        "id": p.id,
                        "list": p.list,
                        "payload": p.render(attacker.as_deref(), allowed.as_deref(), &scheme),
                        "description": p.description,
                        "tags": p.tag_names(),
                    })
                })
                .collect();
            Ok(json!({
                "items": items,
                "lists": url_bypass::LISTS,
                "meta": cheatsheet_meta(matches.len(), url_bypass::PAYLOADS.is_empty()),
            }))
        },
    );
    r.register(
        FnDesc::new("scan.xss_cheatsheet", Effect::Reads)
            .doc("Returns XSS vectors from PortSwigger's cheat sheet filtered by browser, element, event or context. Returns {items: [{category, description, code, browsers, interaction, tag, event, context, hash, url, content_type, version, type, csp, setup}], categories, tags, meta: {total}} (total counts matches before max).")
            .example("scan.xss_cheatsheet(\"events\", #{browser: \"chrome\", interaction: false, tag: \"svg\", max: 5}).items")
            .opt_arg("category", "string", "category from `categories`, or all (default)")
            .returns("map")
            .opts(&[
                ("browser", "string", "chrome, firefox, safari, edge or any (default any)"),
                ("interaction", "bool", "false: only vectors needing no user interaction"),
                ("hash", "bool", "false: only vectors needing no URL fragment"),
                ("tag", "string", "events: only vectors on this element"),
                ("event", "string", "events: only this handler (e.g. onerror)"),
                ("context", "string", "injection context (e.g. js_string_single, attribute_double)"),
                ("version", "string", "AngularJS/Vue version (e.g. 1.4.7 or 2)"),
                ("type", "string", "AngularJS/Vue: reflected or dom"),
                ("csp", "bool", "AngularJS/Vue: whether the vector works under CSP"),
                ("max", "int", "max vectors in category order (default unlimited, ≥ 1)"),
            ])
            .enum_values("browser", &["chrome", "firefox", "safari", "edge", "any"])
            .enum_values("type", &["reflected", "dom"]),
        |_cx: Cx, v| async move {
            use kage_scan::xss_cheatsheet::{self, Filter};
            let a = Args::new("scan.xss_cheatsheet", &v);
            let category = a.str_or("category", "all");
            // Absent → no filter; present → its value.
            let opt_bool = |k: &str| a.get(k).is_some().then(|| a.bool(k)).transpose();
            let browsers = xss_cheatsheet::browser(&a.str_or("browser", "")).ok_or_else(|| {
                CallError::usage("browser is chrome, firefox, safari, edge or any")
                    .with_hint("pass chrome, firefox, safari, edge or any")
            })?;
            let version = match a.str("version") {
                Some(s) => Some(xss_cheatsheet::version(&s).ok_or_else(|| {
                    CallError::usage("version is like 1.4.7 or 2")
                        .with_hint("pass a dotted version like \"1.4.7\" or major like \"2\"")
                })?),
                None => None,
            };
            let (tag, event, context, kind) =
                (a.str("tag"), a.str("event"), a.str("context"), a.str("type"));
            let filter = Filter {
                browsers,
                no_interaction: opt_bool("interaction")? == Some(false),
                no_hash: opt_bool("hash")? == Some(false),
                tag: tag.as_deref(),
                event: event.as_deref(),
                context: context.as_deref(),
                version,
                kind: kind.as_deref(),
                csp: opt_bool("csp")?,
            };
            let max = a.i64_or("max", i64::MAX)?;
            if max < 1 {
                return Err(CallError::usage("max must be at least 1")
                    .with_hint("pass max >= 1 (or omit for all)"));
            }
            let matches: Vec<_> = xss_cheatsheet::select(&category, filter)
                .map_err(|e| {
                    CallError::usage(e)
                        .with_hint("pass \"all\" or omit category to inspect `categories`")
                })?
                .collect();
            let items: Vec<Value> = matches
                .iter()
                .take(usize::try_from(max).unwrap_or(usize::MAX))
                .map(|v| {
                    json!({
                        "category": v.category,
                        "description": v.description,
                        "code": v.code,
                        "browsers": v.browser_names(),
                        "interaction": v.interaction,
                        "tag": v.tag,
                        "event": v.event,
                        "context": v.context,
                        "hash": v.hash,
                        "url": v.url,
                        "content_type": v.content_type,
                        "version": v.version,
                        "type": v.kind,
                        "csp": v.csp,
                        "setup": v.setup,
                    })
                })
                .collect();
            Ok(json!({
                "items": items,
                "categories": xss_cheatsheet::CATEGORIES,
                "tags": xss_cheatsheet::ranked_tags(&matches),
                "meta": cheatsheet_meta(matches.len(), xss_cheatsheet::VECTORS.is_empty()),
            }))
        },
    );
}

/// `meta` of the cheat sheet functions: `{total}`, and a `note` when the build has no cheat sheets.
fn cheatsheet_meta(total: usize, missing: bool) -> Value {
    let mut meta = json!({"total": total});
    if missing {
        meta["note"] = json!(kage_scan::NO_CHEATSHEETS);
    }
    meta
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_bypass_accepts_any_tag() {
        let mut r = Registry::new();
        register(&mut r);
        let d = r.get("scan.url_bypass").expect("scan.url_bypass");
        assert!(d.check_args(&json!({"tag": "any"})).is_ok());
        assert!(d.check_args(&json!({"tag": "ANY"})).is_ok());
        let normalized = d.normalize_enums(json!({"tag": "ANY"}));
        assert_eq!(normalized["tag"], "any");
        assert_eq!(kage_scan::url_bypass::tag("any"), Some(0));
        let err = d
            .check_args(&json!({"tag": "INVALID"}))
            .expect_err("unknown tag rejected");
        assert_eq!(err.code, "usage");
    }

    #[test]
    fn empty_body_arg_drops_the_post_body_on_get() {
        let post = "POST /a?x=1 HTTP/1.1\r\nHost: h\r\nCookie: a=1\r\nX-T: 1\r\nCookie: b=2\r\nContent-Type: application/xml\r\nContent-Length: 16\r\n\r\n<r><a>1</a></r>!";
        let v = json!({"ex": "1", "method": "GET", "path": "/x", "body": "", "del_header": ["Content-Type"]});
        let s = shape_args(&Args::new("scan.probe", &v)).expect("args");
        assert_eq!(
            shape(post, &s).expect("shape"),
            "GET /x HTTP/1.1\r\nHost: h\r\nCookie: a=1\r\nX-T: 1\r\nCookie: b=2\r\n\r\n"
        );
    }

    #[test]
    fn scan_points_validates_persona_and_emits_json_string() {
        let reg = kage_session::Registry::new();
        assert!(require_persona(&reg, None).is_ok());
        let err = require_persona(&reg, Some("typo")).expect_err("unknown persona");
        assert_eq!(err.code, "not_found");
        assert_eq!(err.message, "persona typo");
        reg.upsert(kage_session::Persona {
            key: "bob".to_owned(),
            ..kage_session::Persona::default()
        });
        assert!(require_persona(&reg, Some("bob")).is_ok());

        let body = r#"{"zip":"01234","count":42,"ok":true}"#;
        let raw = format!(
            "POST /api?q=1 HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let id = |v: &str| v.to_owned();
        let items: Vec<Value> = kage_intruder::insertion_points(&raw)
            .into_iter()
            .map(|p| point_item(p, &[], false, &id))
            .collect();
        let find = |pid: &str| items.iter().find(|i| i["id"] == pid).expect(pid);
        assert_eq!(find("json:/zip").get("json_string"), Some(&json!(true)));
        assert_eq!(find("json:/count").get("json_string"), Some(&json!(false)));
        assert_eq!(find("json:/ok").get("json_string"), Some(&json!(false)));
        assert!(find("query:q").get("json_string").is_none());
    }

    /// Scans, Intruder jobs, raw and structured sends of an exchange a sensitive rule wrote to.
    #[tokio::test(flavor = "multi_thread")]
    async fn sends_from_a_masked_exchange_carry_no_placeholder() {
        use kage_rewrite::{Options, RewriteRule, Set};
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let td = super::super::http::test_support::TestDaemon::new("masked-sends");
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let origin = ln.local_addr().expect("addr");
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = ln.accept().await {
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    while s.read_buf(&mut buf).await.is_ok_and(|n| n > 0) {
                        if buf.ends_with(b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf).into_owned();
                            log.lock().expect("log").push(head);
                            buf.clear();
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let proxy = ln.local_addr().expect("addr");
        let traffic = Arc::clone(&td.cx.d.traffic);
        tokio::spawn(async move { traffic.serve_listener(ln).await });
        let rule: RewriteRule = serde_json::from_value(json!({
            "id": 1, "name": "key", "enabled": true, "phase": "request",
            "actions": [{"type": "set_header", "name": "X-Key", "value": "s3cr3t-value", "sensitive": true}],
        }))
        .expect("rule");
        let set = Arc::new(Set::compile(&[rule], Options::default()));
        td.cx.d.traffic.set_rewrite_rules(Some(Arc::clone(&set)));
        let mut c = tokio::net::TcpStream::connect(proxy)
            .await
            .expect("connect");
        c.write_all(
            format!("GET http://{origin}/a?q=1 HTTP/1.1\r\nHost: {origin}\r\nX-Key: mine\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .expect("send");
        let mut answer = Vec::new();
        let _ = c.read_to_end(&mut answer).await;
        td.cx.d.traffic.flush();
        let near = td
            .cx
            .d
            .traffic
            .near_id(&format!("{}-0", crate::util::now()), 1);
        let ex = near.expect("rows").remove(0).id;

        let raw = format!("GET /raw HTTP/1.1\r\nHost: {origin}\r\nX-Key: <sensitive>\r\n\r\n");
        for (on, ruled) in [(true, "s3cr3t-value"), (false, "mine")] {
            td.cx
                .d
                .traffic
                .set_rewrite_rules(on.then(|| Arc::clone(&set)));
            let calls = [
                (
                    "scan.probe",
                    json!({"ex": ex, "point": "query:q", "payload": "x"}),
                    ruled,
                ),
                (
                    "http.send",
                    json!({"from": ex, "mode": "raw", "raw": raw}),
                    ruled,
                ),
                (
                    "http.send",
                    json!({"from": ex, "mode": "raw", "set_header": ["X-Key: <sensitive>"]}),
                    "mine",
                ),
                ("http.send", json!({"from": ex, "mode": "raw"}), "mine"),
            ];
            for (name, args, want) in calls {
                td.call(name, args.clone()).await.expect(name);
                let got = seen.lock().expect("log").last().cloned().expect("sent");
                assert!(
                    got.contains(&format!("X-Key: {want}\r\n")),
                    "{name} {args}: {got}"
                );
            }
            let v = json!({"kind": "intruder", "from": ex, "script":
                "fn queue_requests(t, w) { let e = request_engine(#{endpoint: t.endpoint}); e.queue(t.req, ()); } fn handle_response(r, i) { table.add(r); }"});
            let before = seen.lock().expect("log").len();
            td.call("job.start", v).await.expect("started");
            for _ in 0..500 {
                if seen.lock().expect("log").len() > before {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let got = seen.lock().expect("log").last().cloned().expect("sent");
            assert!(
                got.contains(&format!("X-Key: {ruled}\r\n")),
                "intruder: {got}"
            );
        }
        assert!(
            seen.lock()
                .expect("log")
                .iter()
                .all(|r| !r.contains("sensitive"))
        );
    }

    /// An Intruder run and a followed redirect show the operator no secret, whatever the target
    /// answers, and take it to no other origin.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_run_shows_no_secret_and_takes_it_nowhere_else() {
        use kage_rewrite::{Options, RewriteRule, Set};
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        const SECRET: &str = "s3cr3t-value";

        /// Echoes `X-Key`; `/go` redirects to `to`.
        async fn echo(to: Option<String>) -> (String, Arc<Mutex<Vec<String>>>) {
            let ln = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = ln.local_addr().expect("addr").to_string();
            let seen: Arc<Mutex<Vec<String>>> = Arc::default();
            let log = Arc::clone(&seen);
            tokio::spawn(async move {
                while let Ok((mut s, _)) = ln.accept().await {
                    let (log, to) = (Arc::clone(&log), to.clone());
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        while s.read_buf(&mut buf).await.is_ok_and(|n| n > 0) {
                            if !buf.ends_with(b"\r\n\r\n") {
                                continue;
                            }
                            let head = String::from_utf8_lossy(&buf).into_owned();
                            buf.clear();
                            let key = head.lines().find_map(|l| l.strip_prefix("X-Key: "));
                            let body = format!("key {}", key.unwrap_or_default());
                            let go = to.as_ref().filter(|_| head.contains(" /go"));
                            let mut line = go.map_or("200 OK".to_owned(), |to| {
                                format!("302 Found\r\nLocation: http://{to}/there")
                            });
                            if head.contains(" /turn") {
                                let key = key.unwrap_or_default();
                                line = format!("302 Found\r\nLocation: /back?k={key}&id=ord-1002");
                            }
                            let len = body.len();
                            log.lock().expect("log").push(head);
                            let out =
                                format!("HTTP/1.1 {line}\r\nContent-Length: {len}\r\n\r\n{body}");
                            let _ = s.write_all(out.as_bytes()).await;
                        }
                    });
                }
            });
            (addr, seen)
        }

        let td = super::super::http::test_support::TestDaemon::new("masked-run");
        let (other, other_seen) = echo(None).await;
        let (origin, seen) = echo(Some(other.clone())).await;
        let rule: RewriteRule = serde_json::from_value(json!({
            "id": 1, "name": "key", "enabled": true, "phase": "request",
            "actions": [{"type": "set_header", "name": "X-Key", "value": SECRET, "sensitive": true}],
        }))
        .expect("rule");
        let traffic = Arc::clone(&td.cx.d.traffic);
        traffic.set_rewrite_rules(Some(Arc::new(Set::compile(&[rule], Options::default()))));
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let proxy = ln.local_addr().expect("addr");
        let serving = Arc::clone(&traffic);
        tokio::spawn(async move { serving.serve_listener(ln).await });
        let mut c = tokio::net::TcpStream::connect(proxy)
            .await
            .expect("connect");
        let get = format!(
            "GET http://{origin}/a HTTP/1.1\r\nHost: {origin}\r\nX-Key: mine\r\nConnection: close\r\n\r\n"
        );
        c.write_all(get.as_bytes()).await.expect("send");
        let _ = c.read_to_end(&mut Vec::new()).await;
        traffic.flush();
        let near = traffic.near_id(&format!("{}-0", crate::util::now()), 1);
        let ex = near.expect("rows").remove(0).id;

        let script = format!(
            r#"fn queue_requests(t, w) {{
                let e = request_engine(#{{endpoint: t.endpoint}});
                e.queue(t.req, ());
                let next = t.req;
                next.replace("/a ", "/go ");
                e.queue(next, ());
                request_engine(#{{endpoint: "http://{other}"}}).queue(t.req, ());
            }}
            fn handle_response(r, i) {{ print(r.request + r.response); table.add(r); }}"#
        );
        let v =
            json!({"kind": "intruder", "from": ex, "script": script, "follow_redirects": "always"});
        let job = td.call("job.start", v).await.expect("started");
        let id = job["job"].clone();
        td.call("job.wait", json!({"job": id})).await.expect("done");
        let show = td.call("job.show", json!({"job": id})).await.expect("job");
        let rows = td.call("job.rows", json!({"job": id})).await.expect("rows");
        let shown = format!("{show} {rows}");
        assert!(shown.contains("X-Key: <sensitive>"), "{shown}");
        assert!(shown.contains("key <sensitive>"), "{shown}");
        assert!(!shown.contains(SECRET), "{shown}");

        // The target repeats the value in a `Location`: followed, and shown and stored without it.
        let back = format!("http://{origin}/back?k=%3Csensitive%3E&id=ord-1002");
        let script = r#"fn queue_requests(t, w) {
                let next = t.req;
                next.replace("/a ", "/turn ");
                request_engine(#{endpoint: t.endpoint}).queue(next, ());
            }
            fn handle_response(r, i) { table.add(r); }"#;
        let v =
            json!({"kind": "intruder", "from": ex, "script": script, "follow_redirects": "always"});
        let job = td.call("job.start", v).await.expect("started");
        td.call("job.wait", json!({"job": job["job"]}))
            .await
            .expect("done");
        let raw = format!("GET /turn HTTP/1.1\r\nHost: {origin}\r\nX-Key: <sensitive>\r\n\r\n");
        let send = json!({"from": ex, "mode": "raw", "raw": raw, "follow_redirects": "always"});
        let sent = td.call("http.send", send).await.expect("sent");
        assert_eq!(sent["redirects"][1]["url"], json!(back), "{sent}");
        assert!(!sent.to_string().contains(SECRET), "{sent}");
        traffic.flush();
        let page = traffic
            .list(&kage_proxy::PageQuery::default(), None, 100)
            .expect("rows");
        let urls: Vec<&str> = page.rows.iter().map(|m| m.url.as_str()).collect();
        assert_eq!(urls.iter().filter(|u| **u == back).count(), 2, "{urls:?}");
        assert!(!urls.iter().any(|u| u.contains(SECRET)), "{urls:?}");
        seen.lock()
            .expect("log")
            .retain(|r| !r.contains("GET /turn") && !r.contains("GET /back"));

        let raw = format!("GET /go HTTP/1.1\r\nHost: {origin}\r\nX-Key: <sensitive>\r\n\r\n");
        let send = json!({"from": ex, "mode": "raw", "raw": raw, "follow_redirects": "always"});
        let sent = td.call("http.send", send).await.expect("sent");
        assert!(!sent.to_string().contains(SECRET), "{sent}");
        let log = |seen: &Arc<Mutex<Vec<String>>>| seen.lock().expect("log").join("");
        assert_eq!(log(&seen).matches(SECRET).count(), 4, "{}", log(&seen));
        let there = log(&other_seen);
        assert_eq!(there.matches("X-Key: mine").count(), 3, "{there}");
        assert!(!there.contains(SECRET) && !there.contains("sensitive"));
    }
}

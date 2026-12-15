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

use super::http::{SendOpts, build_draft, send_draft};
use crate::daemon::Cx;

/// Response body bytes a probe returns to the check.
const MAX_PROBE_BODY: usize = 256 * 1024;

/// The raw HTTP/1 request of exchange `ex` and its draft.
fn base(cx: &Cx, ex: &str) -> Result<(super::http::Draft, String), CallError> {
    let v = json!({"from": ex});
    let d = build_draft(cx, &Args::new("scan.probe", &v))?;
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
        sessions
            .snapshot(p)
            .ok_or_else(|| CallError::not_found(format!("persona {p}")))?;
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
            .doc("Insertion points of a recorded request: path ids, query, injectable headers, cookies, form, JSON leaves, XML element text, attribute and CDATA values (SOAP too), multipart fields and nested JSON/XML values (plain or base64), as {id, kind, name, value}. Feed an id to scan.probe.")
            .arg("ex", "string", "exchange id or handle")
            .opts(&[("persona", "string", "apply this persona before extracting points/headers")])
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
                if let Some(key) = &persona {
                    let scheme = url::Url::parse(&draft.url)
                        .map(|u| u.scheme().to_owned())
                        .unwrap_or_else(|_| "https".to_owned());
                    if let Some(applied) = cx
                        .d
                        .traffic
                        .sessions()
                        .apply_raw_h1(key, &scheme, raw.as_bytes())
                    {
                        raw = String::from_utf8_lossy(&applied).into_owned();
                    }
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
            .doc("Re-sends a recorded request with `payload` written into insertion point `point` (encoded for its place unless raw=true; empty point = unchanged), or with its body replaced (body, content_type). Recorded as origin scanner (hidden from site map and passive scan); placeholders such as {{oast}} expand, so blind hits correlate to the probe. Shapes apply in order: body, point, method/path, del_header, set_header. Returns {status, ms, len, headers, body (≤ 256 KiB), x, url}.")
            .example("let r = scan.probe(ex.id, \"query:id\", \"'\"); r.status")
            .arg("ex", "string", "exchange id or handle")
            .opt_arg("point", "string", "insertion point id from scan.points (empty: none)")
            .opt_arg("payload", "string", "the payload")
            .returns("map")
            .opts(&[
                ("raw", "bool", "write the payload as is"),
                ("body", "string", "replace the whole body instead"),
                ("content_type", "string", "with body: the new Content-Type"),
                ("method", "string", "replace the method"),
                ("path", "string", "replace the request target (path and query, as written)"),
                ("set_header", "array", "`Name: value` headers to set (replace or add; Host too)"),
                ("del_header", "array", "header names to remove"),
                ("persona", "string", "send as this persona"),
                ("timeout", "int", "seconds (default 30)"),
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
                let scheme = url::Url::parse(&draft.url)
                    .map(|u| u.scheme().to_owned())
                    .unwrap_or_else(|_| "https".to_owned());
                let preview = cx
                    .d
                    .traffic
                    .sessions()
                    .apply_raw_h1(key, &scheme, raw_for_persona.as_bytes())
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
            .doc("URL validation bypass payloads from PortSwigger's URL cheat sheet: prefix + payload + suffix with <attacker> and <allowed> replaced (kept verbatim when not given). Returns {items: [{id, list, payload, description, tags}], lists, meta: {total}}; total counts matches before max.")
            .example("scan.url_bypass(\"domain-allow-list-bypass\", #{tag: \"URL\", attacker: \"evil.example\", allowed: \"shop.example\", scheme: \"https://\", max: 10}).items")
            .opt_arg("list", "string", "a list name from `lists`, or all (default)")
            .returns("map")
            .opts(&[
                ("tag", "string", "URL, HOST or CORS: only payloads carrying it"),
                ("attacker", "string", "replaces <attacker>"),
                ("allowed", "string", "replaces <allowed>"),
                ("scheme", "string", "prepended to payloads without a prefix of their own (e.g. https://)"),
                ("max", "int", "at most this many, in list order"),
            ]),
        |_cx: Cx, v| async move {
            use kage_scan::url_bypass;
            let a = Args::new("scan.url_bypass", &v);
            let list = a.str_or("list", "all");
            let tag = url_bypass::tag(&a.str_or("tag", ""))
                .ok_or_else(|| CallError::usage("tag is URL, HOST or CORS"))?;
            let attacker = a.str("attacker");
            let allowed = a.str("allowed");
            let scheme = a.str_or("scheme", "");
            let max = a.i64_or("max", i64::MAX)?;
            if max < 1 {
                return Err(CallError::usage("max must be at least 1"));
            }
            let matches: Vec<_> = url_bypass::select(&list, tag)
                .map_err(CallError::usage)?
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
                "meta": {"total": matches.len()},
            }))
        },
    );
    r.register(
        FnDesc::new("scan.xss_cheatsheet", Effect::Reads)
            .doc("Vectors from PortSwigger's XSS cheat sheet. Returns {items: [{category, description, code, browsers, interaction, tag, event, context, hash, url, content_type, version, type, csp, setup}], categories, tags, meta: {total}}; tags lists the matches' element names, most vectors first; total counts matches before max.")
            .example("scan.xss_cheatsheet(\"events\", #{browser: \"chrome\", interaction: false, tag: \"svg\", max: 5}).items")
            .opt_arg("category", "string", "a category from `categories`, or all (default)")
            .returns("map")
            .opts(&[
                ("browser", "string", "chrome, firefox, safari or edge: only vectors working there"),
                ("interaction", "bool", "false: only vectors that run without user interaction"),
                ("hash", "bool", "false: only vectors that need no URL fragment"),
                ("tag", "string", "events: only vectors on this element"),
                ("event", "string", "events: only this handler (e.g. onerror)"),
                ("context", "string", "only vectors for this injection context (e.g. js_string_single, attribute_double)"),
                ("version", "string", "e.g. 1.4.7 or 2: AngularJS/Vue vectors for that version"),
                ("type", "string", "AngularJS/Vue: reflected or dom"),
                ("csp", "bool", "AngularJS/Vue: whether the vector works under CSP"),
                ("max", "int", "at most this many, in category order"),
            ]),
        |_cx: Cx, v| async move {
            use kage_scan::xss_cheatsheet::{self, Filter};
            let a = Args::new("scan.xss_cheatsheet", &v);
            let category = a.str_or("category", "all");
            // Absent → no filter; present → its value.
            let opt_bool = |k: &str| a.get(k).is_some().then(|| a.bool(k)).transpose();
            let browsers = xss_cheatsheet::browser(&a.str_or("browser", ""))
                .ok_or_else(|| CallError::usage("browser is chrome, firefox, safari, edge or any"))?;
            let version = match a.str("version") {
                Some(s) => Some(
                    xss_cheatsheet::version(&s)
                        .ok_or_else(|| CallError::usage("version is like 1.4.7 or 2"))?,
                ),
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
                return Err(CallError::usage("max must be at least 1"));
            }
            let matches: Vec<_> = xss_cheatsheet::select(&category, filter)
                .map_err(CallError::usage)?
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
                "meta": {"total": matches.len()},
            }))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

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
}

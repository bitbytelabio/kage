//! `oast.*`: out-of-band probes on the project's Interactsh session.

use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kage_oast::{Answer, Probe};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind};
use serde_json::{Value, json};

use super::expand::token;
use crate::daemon::{Cx, Daemon};

/// Largest file oast.upload reads from the project.
const MAX_HOSTED_FILE: u64 = 64 << 20;

/// Polls once, stores hits and emits their events.
pub(crate) async fn poll_and_emit(
    d: &std::sync::Arc<Daemon>,
    rules: Option<&kage_scope::ScopeRules>,
) -> Result<crate::oast::Polled, CallError> {
    if !d.oast.active().await {
        let d2 = std::sync::Arc::clone(d);
        let has_live = tokio::task::spawn_blocking(move || d2.oast.live_probes())
            .await
            .unwrap_or(false);
        if has_live {
            d.oast
                .resume(super::expand::token_of(d).await, rules)
                .await?;
        }
    }
    d.oast.flush_notice(d, "");
    let traffic = std::sync::Arc::clone(&d.traffic);
    let polled = d
        .oast
        .poll(rules, move |texts| {
            texts
                .iter()
                .find_map(|text| {
                    let found = traffic.find_exchanges_containing(text, 1).ok()?;
                    found.into_iter().next()
                })
                .map(|m| m.id)
                .unwrap_or_default()
        })
        .await?;
    for h in &polled.hits {
        if h.purpose == "mail" {
            crate::fns::mail::ingest_oast_hit(d, h);
            continue;
        }
        let corr = if h.exchange.is_empty() {
            String::new()
        } else {
            format!(" correlated={}", Handle::exchange(&h.exchange))
        };
        d.events.emit(
            "oast",
            &h.session,
            &format!("{} {} from={}{corr}{}", Handle::new(Kind::Oast, &h.nonce), h.protocol, if h.remote.is_empty() { "?" } else { &h.remote }, if h.label.is_empty() { String::new() } else { format!(" label={}", h.label) }),
            json!({"probe": h.nonce, "protocol": h.protocol, "from": h.remote, "exchange": h.exchange, "label": h.label, "source": h.source}),
        );
        file_blind_hit(d, h);
    }
    for h in &polled.shared_new {
        d.events.emit(
            "oast",
            "",
            &format!("shared {} from={} (unattributed)", h.protocol, if h.remote.is_empty() { "?" } else { &h.remote }),
            json!({"id": h.id, "protocol": h.protocol, "from": h.remote, "source": "shared", "unattributed": true}),
        );
    }
    Ok(polled)
}

/// An out-of-band hit from an active-scan probe is a finding: the injected payload made the
/// target (or something behind it) reach the probe domain.
fn file_blind_hit(d: &Daemon, h: &crate::oast::Hit) {
    if h.exchange.is_empty() {
        return;
    }
    let below = if let Some(job_thr) = kage_scan::Confidence::parse(&h.threshold) {
        kage_scan::Confidence::Firm < job_thr
    } else {
        super::issues::below_threshold(d, kage_scan::Confidence::Firm)
    };
    if below {
        return;
    }
    let Ok(meta) = d.traffic.meta(&h.exchange) else {
        return;
    };
    if meta.origin != kage_proxy::origin::SCANNER {
        return;
    }
    let first_line = h.raw_request.lines().next().unwrap_or_default();
    let evidence = format!(
        "{} from {}: {first_line}",
        h.protocol,
        if h.remote.is_empty() { "?" } else { &h.remote }
    );
    // A labelled probe (`{{oast:<rule>[.<detail>]}}`) of a built-in check files under that rule.
    let issue = match kage_scan::blind_rule(&h.label) {
        Some(b) => {
            let detail = h.label.split_once('.').map(|(_, d)| format!(" ({d})")).unwrap_or_default();
            kage_proxy::NewIssue {
                source: "active".to_owned(),
                rule: b.rule.to_owned(),
                severity: b.severity.to_owned(),
                confidence: "firm".to_owned(),
                title: format!("{}{detail} — {} interaction", b.title, h.protocol),
                host: meta.host.clone(),
                url: meta.url.clone(),
                exchange: h.exchange.clone(),
                evidence,
                detail: format!("A probe carrying a unique OAST domain (label {}) made the target side contact it.", h.label),
                session: h.session.clone(),
                dedup: format!(
                    "oast|{}|{}|{}|{}|{}",
                    b.rule,
                    meta.host.to_ascii_lowercase(),
                    meta.method,
                    meta.url_template,
                    h.label
                ),
                cwe: b.cwe.to_owned(),
                remediation: b.remediation.to_owned(),
            }
        }
        None => kage_proxy::NewIssue {
            source: "active".to_owned(),
            rule: "oast-interaction".to_owned(),
            severity: "high".to_owned(),
            confidence: "firm".to_owned(),
            title: format!("Out-of-band {} interaction from an injected payload", h.protocol),
            host: meta.host.clone(),
            url: meta.url.clone(),
            exchange: h.exchange.clone(),
            evidence,
            detail: "A probe carrying a unique {{oast}} domain caused the target side to contact it: blind SSRF, command injection or XML external entity resolution, depending on the payload (see the exchange).".to_owned(),
            session: h.session.clone(),
            dedup: format!(
                "oast|{}|{}|{}|{}",
                meta.host.to_ascii_lowercase(),
                meta.method,
                meta.url_template,
                h.protocol
            ),
            cwe: "918,78,611".to_owned(),
            remediation: "Find which payload in the probe triggered the lookup; block server-side fetches of user-supplied hosts, avoid shells and disable XML external entities.".to_owned(),
        },
    };
    // A built-in check's rule also answers to the check's name in the policy.
    let check = kage_scan::blind_rule(&h.label)
        .and_then(|b| kage_scan::check_of_rule(b.rule))
        .map(|c| c.name);
    if let Ok(Some(id)) = super::issues::file_from(d, issue, check) {
        super::issues::announce(d, id);
    }
}

fn nonce_of(raw: &str) -> Result<String, CallError> {
    Ok(Handle::id_of(raw, Kind::Oast)
        .map_err(|e| {
            CallError::usage(e.to_string())
                .with_hint("pass kage://oast/<nonce> or a nonce from `kage oast ls`")
        })?
        .id
        .to_ascii_lowercase())
}

fn probes_by_purpose(
    state: &crate::state::StateDb,
    purpose: &str,
    limit: usize,
) -> Result<Vec<Value>, CallError> {
    let c = state.conn();
    let mut stmt = c
        .prepare(
            "SELECT p.nonce,p.domain,p.label,p.session,p.purpose,p.created,\
             (SELECT COUNT(*) FROM oast_hits h WHERE h.nonce=p.nonce),p.url,p.file,p.short \
             FROM oast_probes p WHERE p.purpose=?1 ORDER BY p.created DESC, p.rowid DESC LIMIT ?2",
        )
        .map_err(crate::state::db_err)?;
    let rows = stmt
        .query_map(rusqlite::params![purpose, limit as i64], |r| {
            let raw_file: String = r.get(8)?;
            let file: Value = if raw_file.is_empty() {
                Value::Null
            } else {
                serde_json::from_str(&raw_file).unwrap_or(Value::String(raw_file))
            };
            Ok(json!({
                "probe": format!("kage://oast/{}", r.get::<_, String>(0)?),
                "domain": r.get::<_, String>(1)?,
                "label": r.get::<_, String>(2)?,
                "session": r.get::<_, String>(3)?,
                "purpose": r.get::<_, String>(4)?,
                "t": r.get::<_, i64>(5)?,
                "hits": r.get::<_, i64>(6)?,
                "url": r.get::<_, String>(7)?,
                "file": file,
                "short": r.get::<_, i64>(9)? != 0,
            }))
        })
        .map_err(crate::state::db_err)?;
    rows.collect::<rusqlite::Result<_>>()
        .map_err(crate::state::db_err)
}

/// The HTTP answer options of oast.new; validates them before a probe is made.
fn parse_answer(a: &Args<'_>) -> Result<Answer, CallError> {
    let status = match a.i64("status")? {
        Some(s) if (100..=999).contains(&s) => Some(s as u16),
        Some(s) => {
            return Err(
                CallError::usage(format!("status must be between 100 and 999, got {s}"))
                    .with_hint("pass an HTTP status from 100 to 999"),
            );
        }
        None => None,
    };
    let mut headers = Vec::new();
    for raw in a.strings("header") {
        let (name, value) = raw.split_once(':').ok_or_else(|| {
            CallError::usage(format!("header must be Name:value, got {raw:?}"))
                .with_hint("format each header as \"Name: value\"")
        })?;
        let (name, value) = (name.trim(), value.trim());
        if name.is_empty() {
            return Err(
                CallError::usage(format!("header must start with a name, got {raw:?}"))
                    .with_hint("format each header as \"Name: value\""),
            );
        }
        headers.push((name.to_owned(), value.to_owned()));
    }
    let delay_secs = match a.i64("delay")? {
        Some(d) if (0..=i64::from(u32::MAX)).contains(&d) => d as u32,
        Some(d) => {
            return Err(CallError::usage(format!(
                "delay must be whole seconds, 0 or more, got {d}"
            ))
            .with_hint("pass whole seconds >= 0"));
        }
        None => 0,
    };
    let answer = Answer {
        status,
        headers,
        body: a.text("body").unwrap_or_default().into_bytes(),
        delay_secs,
        path: a.str("path").unwrap_or_default(),
    };
    answer
        .url(
            "http",
            &Probe {
                nonce: String::new(),
                domain: "oast.example.com".to_owned(),
            },
        )
        .map_err(|e| CallError::usage(format!("oast.new: {e}")))?;
    Ok(answer)
}

/// The hosted file's name and bytes from `file`, or `name` with `text` or `base64`.
fn upload_source(cx: &Cx, a: &Args<'_>) -> Result<(String, Vec<u8>), CallError> {
    if let Some(path) = a.str("file") {
        if a.get("name").is_some() || a.text("text").is_some() || a.str("base64").is_some() {
            return Err(CallError::usage(
                "oast.upload: give file, or name with text or base64, not both",
            )
            .with_hint("drop name/text/base64 when passing file"));
        }
        let (p, bytes) =
            crate::confine::read_confined(&cx.d, &path, MAX_HOSTED_FILE, "hosted file")?;
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        return Ok((name, bytes));
    }
    let name = a.str("name").ok_or_else(|| {
        CallError::usage("oast.upload: give file, or name with text or base64")
            .with_hint("pass file: \"payload.dtd\" or name: \"p.dtd\", text: \"...\"")
    })?;
    match (a.text("text"), a.str("base64")) {
        (Some(_), Some(_)) => Err(
            CallError::usage("oast.upload: give text or base64, not both")
                .with_hint("keep only text or base64"),
        ),
        (Some(text), None) => Ok((name, text.into_bytes())),
        (None, Some(b64)) => STANDARD
            .decode(b64.trim())
            .map(|bytes| (name, bytes))
            .map_err(|e| {
                CallError::usage(format!("oast.upload: base64 is not valid base64: {e}"))
                    .with_hint("pass valid base64 or use text instead")
            }),
        (None, None) => Err(CallError::usage("oast.upload: name needs text or base64")
            .with_hint("add text: \"...\" or base64: \"...\"")),
    }
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("oast.new", Effect::Mutates)
            .doc("Creates an out-of-band Interactsh probe (uses config oast.server / oast.token). Returns {probe, domain, nonce, url, payloads: {http, https, mail, ldap, ftp, smb}}; hits arrive as oast events ({{oast}} automates this in sent requests).")
            .example(r#"let p = oast.new(#{label: "ssrf"}); p.payloads.http"#)
            .returns("map")
            .opts(&[
                ("label", "string", "label shown with hits"),
                ("domain", "string", "configured payload domain (default: first)"),
                ("short", "bool", "4-char name without id (needs server -wildcard, default false)"),
                ("status", "int", "HTTP answer status 100-999 (needs -dynamic-resp)"),
                ("header", "array", "HTTP answer headers \"Name: value\""),
                ("body", "string", "HTTP answer body"),
                ("delay", "int", "HTTP answer delay in whole seconds (default 0)"),
                ("path", "string", "HTTP answer path (default \"/\")"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("oast.new", &v);
            let answer = parse_answer(&a)?;
            // Registering a probe is a request to the OAST server, billed to the session.
            super::http::spend_async(&cx, 1).await?;
            let t = token(&cx).await;
            let short = a.bool("short")?;
            let domain = a.str("domain");
            let p = cx
                .d
                .oast
                .new_probe(
                    &cx,
                    &a.str_or("label", ""),
                    "probe",
                    t,
                    domain.as_deref(),
                    short,
                )
                .await?;
            let url = answer
                .url("http", &p)
                .map_err(|e| CallError::usage(format!("oast.new: {e}")))?;
            cx.d.oast.set_probe_url(&p.nonce, &url)?;
            Ok(json!({
                "probe": Handle::new(Kind::Oast, &p.nonce).to_string(),
                "domain": p.domain,
                "nonce": p.nonce,
                "url": url,
                "payloads": p.payloads(),
            }))
        },
    );
    r.register(
        FnDesc::new("oast.upload", Effect::Mutates)
            .doc("Hosts one file on the Interactsh server for the target to fetch (needs server -upload, v1.4+; server TTL defaults to 24 h). Pass file (inside the project, ≤ 64 MiB) or name with text/base64; returns {probe, domain, nonce, name, size, sha256, url, http, https, ftp, urls}.")
            .example(r#"oast.upload(#{name: "probe.dtd", text: "<!ENTITY x \"ok\">", label: "xxe"}).http"#)
            .returns("map")
            .opts(&[
                ("file", "string", "path inside the project to host (≤ 64 MiB)"),
                ("name", "string", "hosted file name for inline content"),
                ("text", "string", "inline file content"),
                ("base64", "string", "inline file content as base64"),
                ("label", "string", "label shown with hits"),
                ("domain", "string", "configured payload domain (default: first)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("oast.upload", &v);
            let (name, bytes) = upload_source(&cx, &a)?;
            super::http::spend_async(&cx, 1).await?;
            let t = token(&cx).await;
            let domain = a.str("domain");
            let (p, f) = cx
                .d
                .oast
                .upload_file(
                    &cx,
                    &a.str_or("label", ""),
                    t,
                    domain.as_deref(),
                    &name,
                    &bytes,
                )
                .await?;
            let http = f.url("http", &p);
            let https = f.url("https", &p);
            let ftp = f.ftp_url(&p);
            let file = json!({
                "name": name,
                "size": f.size,
                "sha256": f.sha256,
                "http": http,
                "https": https,
                "ftp": ftp,
            });
            cx.d.oast.set_probe_file(&p.nonce, &http, &file)?;
            Ok(json!({
                "probe": Handle::new(Kind::Oast, &p.nonce).to_string(),
                "domain": p.domain,
                "nonce": p.nonce,
                "name": name,
                "size": f.size,
                "sha256": f.sha256,
                "url": http,
                "http": http,
                "https": https,
                "ftp": ftp,
                "urls": {"http": http, "https": https, "ftp": ftp},
            }))
        },
    );
    r.register(
        FnDesc::new("oast.check", Effect::Mutates)
            .doc("Tests the configured Interactsh server end to end (id lengths, domains, dynamic response, wildcard, upload and listeners). Returns ServerCheck plus problems (one plain sentence per issue).")
            .example(r#"oast.check().problems"#)
            .returns("map"),
        |cx: Cx, v| async move {
            let _ = &v;
            super::http::spend_async(&cx, 1).await?;
            let t = token(&cx).await;
            let (check, problems) = cx.d.oast.check(&cx, t).await?;
            cx.d.oast.flush_notice(&cx.d, &cx.s.id);
            let mut out = serde_json::to_value(&check)
                .map_err(|e| CallError::runtime(format!("oast.check: {e}")))?;
            out["problems"] = json!(problems);
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("oast.poll", Effect::Mutates)
            .dynamic_effect(|args| {
                if Args::new("oast.poll", args).flag("cached") {
                    Effect::Reads
                } else {
                    Effect::Mutates
                }
            })
            .doc("Polls Interactsh and returns probe hits (or cached hits with cached=true, read-only). Returns {items, meta, unattributed, pending?, state?}; shared=true lists unattributed shared hits (newest 1000, not proof alone), and wait times out with {pending: true} (CLI exit 5).")
            .example(r#"oast.poll("kage://oast/abcd1234", #{wait: 15}).items"#)
            .opt_arg("probe", "string", "kage://oast/<nonce> or nonce")
            .returns("map")
            .opts(&[
                ("wait", "int", "seconds to poll until a hit arrives (default 0, max 55)"),
                ("after", "int", "only hits with id > after (default 0)"),
                ("cached", "bool", "read stored hits without polling (default false)"),
                ("shared", "bool", "list unattributed shared hits instead of probe hits (default false)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("oast.poll", &v);
            let nonce = a.str("probe").map(|p| nonce_of(&p)).transpose()?;
            let shared = a.bool("shared")?;
            if shared && nonce.is_some() {
                return Err(CallError::usage(
                    "oast.poll: shared=true lists unattributed hits; do not pass probe",
                )
                .with_hint("drop probe or set shared: false"));
            }
            let after = a.i64_or("after", 0)?;
            let cached = a.bool("cached")?;
            let wait = if cached {
                Duration::ZERO
            } else {
                Duration::from_secs(u64::try_from(a.i64_or("wait", 0)?.clamp(0, 55)).unwrap_or(0))
            };
            let deadline = Instant::now() + wait;
            // One poll call (however long it waits) is one request of the session's budget.
            if !cached && !cx.s.ro {
                super::http::spend_async(&cx, 1).await?;
            }
            let mut polled: Option<crate::oast::Polled> = None;
            loop {
                if !cached && !cx.s.ro {
                    polled = Some(
                        poll_and_emit(&cx.d, crate::egress::enforced_rules(&cx).as_ref())
                            .await?,
                    );
                }
                let rows = if shared {
                    cx.d.oast.shared_hits(after, 200)?
                } else {
                    cx.d.oast.hits(nonce.as_deref(), "probe", after, 200)?
                };
                let items: Vec<_> = rows.iter().map(super::super::oast::Hit::json).collect();
                let unattributed = match &polled {
                    Some(p) => p.unattributed,
                    None => cx.d.oast.unattributed_count()?,
                };
                if !items.is_empty() || Instant::now() >= deadline {
                    let mut meta = match &polled {
                        Some(p) => p.lost.json(),
                        None => cx.d.oast.lost().json(),
                    };
                    if let Some(m) = meta.as_object_mut() {
                        m.insert("total".to_owned(), json!(items.len()));
                        m.insert("unattributed".to_owned(), json!(unattributed));
                    }
                    let mut out = json!({
                        "items": items,
                        "meta": meta,
                        "unattributed": unattributed,
                    });
                    if items.is_empty() && !wait.is_zero() {
                        out["pending"] = json!(true);
                        out["state"] = json!("waiting");
                    }
                    return Ok(out);
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        },
    );
    r.register(
        FnDesc::new("oast.get", Effect::Reads)
            .doc("Returns one stored OAST hit whole, including raw and raw_response (≤ 1 MiB each; vault values masked).")
            .example(r#"oast.get(1).raw"#)
            .arg("id", "int", "hit id from oast.poll")
            .returns("map"),
        |cx: Cx, v| {
            super::blocking(cx, move |cx| {
                let a = Args::new("oast.get", &v);
                let id = a.i64("id")?.ok_or_else(|| {
                    CallError::usage("id is required")
                        .with_hint("pass a hit id from `kage oast poll --cached`")
                })?;
                let h = cx.d.oast.hit(id)?.ok_or_else(|| {
                    CallError::not_found(format!("no oast hit {id}"))
                        .with_hint("list hits with `kage oast poll --cached`")
                })?;
                Ok(cx.d.mask_output(&cx.s, h.full_json()))
            })
        },
    );
    r.register(
        FnDesc::new("oast.ls", Effect::Reads)
            .doc("Lists OAST probes newest first with hit counts, ready url and hosted file. Returns {items, domains}.")
            .example(r#"oast.ls(#{purpose: "probe", limit: 20}).items"#)
            .returns("map")
            .opts(&[
                ("limit", "int", "max rows (default 50, range 1-1000)"),
                ("purpose", "string", "filter by purpose: probe or mail"),
            ])
            .enum_values("purpose", &["probe", "mail"]),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("oast.ls", &v);
                let limit = usize::try_from(a.i64_or("limit", 50)?.clamp(1, 1000)).unwrap_or(50);
                let purpose = a.str("purpose");
                if let Some(p) = &purpose
                    && !matches!(p.as_str(), "probe" | "mail")
                {
                    return Err(CallError::usage(format!(
                        "purpose must be probe or mail, got {p:?}"
                    ))
                    .with_hint("pass purpose: \"probe\" or \"mail\""));
                }
                let items = match purpose.as_deref() {
                    Some(p) => probes_by_purpose(&cx.d.state, p, limit)?,
                    None => cx.d.oast.probes(limit)?,
                };
                Ok(json!({"items": items, "domains": cx.d.oast.domains()}))
            })
            .await
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oast_ls_filters_by_purpose_before_limit() {
        let td = super::super::jobs::tests::TestDaemon::new("oast-purpose");
        {
            let c = td.d.state.conn();
            for i in 0..2 {
                c.execute(
                    "INSERT INTO oast_probes(nonce,domain,label,session,purpose,created,threshold) VALUES(?,?,?,?,?,?,?)",
                    rusqlite::params![format!("p{i}"), format!("p{i}.oast.test"), "lbl", "s", "probe", 100 + i, ""],
                )
                .unwrap();
            }
            for i in 0..3 {
                c.execute(
                    "INSERT INTO oast_probes(nonce,domain,label,session,purpose,created,threshold) VALUES(?,?,?,?,?,?,?)",
                    rusqlite::params![format!("m{i}"), format!("m{i}.oast.test"), "mail", "s", "mail", 200 + i, ""],
                )
                .unwrap();
            }
        }
        // Even with limit=2 and 3 newer mail probes, filtering by purpose="probe" returns both probes.
        let probes = probes_by_purpose(&td.d.state, "probe", 2).expect("probes");
        assert_eq!(probes.len(), 2);
        assert!(probes.iter().all(|p| p["purpose"] == json!("probe")));

        let mails = probes_by_purpose(&td.d.state, "mail", 10).expect("mails");
        assert_eq!(mails.len(), 3);
        assert!(mails.iter().all(|p| p["purpose"] == json!("mail")));

        // Default (unfiltered) returns all 5.
        assert_eq!(td.d.oast.probes(10).unwrap().len(), 5);

        // Verify oast.ls RPC registers optional `purpose` enum and honors it end-to-end.
        let mut reg = Registry::new();
        register(&mut reg);
        let desc = reg.get("oast.ls").expect("oast.ls registered");
        let schema = desc.json_schema();
        assert_eq!(
            schema["properties"]["purpose"]["enum"],
            json!(["probe", "mail"])
        );
        let probe_res = reg
            .call(
                td.cx.clone(),
                "oast.ls",
                json!({"purpose": "probe", "limit": 2}),
            )
            .await
            .expect("oast.ls probe");
        assert_eq!(probe_res["items"].as_array().unwrap().len(), 2);
        let all_res = reg
            .call(td.cx.clone(), "oast.ls", json!({"limit": 10}))
            .await
            .expect("oast.ls all");
        assert_eq!(all_res["items"].as_array().unwrap().len(), 5);
        assert!(
            reg.call(td.cx.clone(), "oast.ls", json!({"purpose": "bogus"}))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn file_blind_hit_includes_lowercase_host_in_dedup() {
        let td = super::super::jobs::tests::TestDaemon::new("oast-dedup-host");
        let ex_a = td.record_exchange(
            "GET",
            "https://API.Example/items/1",
            kage_proxy::origin::SCANNER,
        );
        let ex_b = td.record_exchange(
            "GET",
            "https://admin.example/items/1",
            kage_proxy::origin::SCANNER,
        );
        let ex_a2 = td.record_exchange(
            "GET",
            "https://api.example/items/2",
            kage_proxy::origin::SCANNER,
        );
        let hit = |ex: &str, label: &str| crate::oast::Hit {
            id: 1,
            nonce: "abcd".into(),
            protocol: "dns".into(),
            remote: "1.2.3.4".into(),
            purpose: "probe".into(),
            label: label.into(),
            session: td.cx.s.id.clone(),
            raw_request: "A abcd.oast.test".into(),
            smtp_from: String::new(),
            exchange: ex.into(),
            threshold: String::new(),
            ts: 0,
            q_type: String::new(),
            full_id: String::new(),
            raw_response: String::new(),
            source: "session".into(),
        };

        // Labelled built-in blind rule + unlabelled probe across two hosts with same url_template.
        file_blind_hit(&td.d, &hit(&ex_a, "ssrf-header.xff"));
        file_blind_hit(&td.d, &hit(&ex_b, "ssrf-header.xff"));
        file_blind_hit(&td.d, &hit(&ex_a2, "ssrf-header.xff")); // same host (lowercase) -> deduped
        file_blind_hit(&td.d, &hit(&ex_a, ""));
        file_blind_hit(&td.d, &hit(&ex_b, ""));
        file_blind_hit(&td.d, &hit(&ex_a2, "")); // same host (lowercase) -> deduped

        let issues =
            td.d.traffic
                .issues(&kage_proxy::IssueQuery {
                    limit: 50,
                    ..kage_proxy::IssueQuery::default()
                })
                .expect("issues");
        assert_eq!(issues.len(), 4, "2 hosts * (1 labelled + 1 unlabelled)");
        let dedups: Vec<&str> = issues.iter().map(|i| i.dedup.as_str()).collect();
        assert!(dedups.contains(&"oast|ssrf-header|api.example|GET|/items/{id}|ssrf-header.xff"));
        assert!(dedups.contains(&"oast|ssrf-header|admin.example|GET|/items/{id}|ssrf-header.xff"));
        assert!(dedups.contains(&"oast|api.example|GET|/items/{id}|dns"));
        assert!(dedups.contains(&"oast|admin.example|GET|/items/{id}|dns"));
    }

    fn registry() -> Registry<Cx> {
        let mut reg = Registry::new();
        register(&mut reg);
        reg
    }

    #[tokio::test]
    async fn oast_new_uses_the_chosen_domain_and_answer() {
        use kage_oast::mock::{MockConfig, MockServer};

        let mock = MockServer::start_with(MockConfig {
            lengths: kage_oast::IdLengths::new(10, 8).expect("lengths"),
            domains: vec!["oast-a.test".into(), "oast-b.test".into()],
            wildcard: true,
            dynamic_response: true,
            ..MockConfig::default()
        })
        .await
        .expect("mock");
        let td = super::super::jobs::tests::TestDaemon::new("oast-new");
        td.d.config.set("oast.server", &mock.url()).expect("server");
        td.d.config
            .commit(
                crate::config::Layer::Project,
                "oast.domains",
                &crate::config::Edit::Json(json!(["oast-b.test"])),
            )
            .expect("domains");
        let reg = registry();
        let p = reg
            .call(
                td.cx.clone(),
                "oast.new",
                json!({
                    "label": "ssrf",
                    "domain": "oast-b.test",
                    "status": 302,
                    "header": ["Location: http://aws.oast-a.test/"],
                    "body": "go",
                    "path": "/next",
                }),
            )
            .await
            .expect("oast.new");
        let domain = p["domain"].as_str().expect("domain");
        assert!(domain.ends_with(".oast-b.test"), "{domain}");
        let url = p["url"].as_str().expect("url");
        assert!(url.starts_with(&format!("http://{domain}/next?")), "{url}");
        assert!(url.contains("status=302"), "{url}");
        assert!(url.contains("header=Location"), "{url}");
        assert!(url.contains("b64_body="), "the body is sent base64: {url}");
        assert_eq!(p["payloads"]["http"], json!(format!("http://{domain}/")));
        assert_eq!(
            p["payloads"]["ldap"],
            json!(format!(
                "ldap://{domain}/{}",
                domain.split('.').next().expect("id label")
            ))
        );
        assert!(
            p["payloads"]["smb"]
                .as_str()
                .expect("smb")
                .starts_with("\\\\")
        );
        let nonce = p["nonce"].as_str().expect("nonce");
        assert_eq!(nonce.len(), 8);

        let s = reg
            .call(
                td.cx.clone(),
                "oast.new",
                json!({"short": true, "domain": "oast-b.test"}),
            )
            .await
            .expect("short probe");
        assert_eq!(s["nonce"].as_str().expect("nonce").len(), 4);
        assert!(
            s["domain"]
                .as_str()
                .expect("domain")
                .ends_with(".oast-b.test")
        );

        let err = reg
            .call(td.cx.clone(), "oast.new", json!({"domain": "oast-c.test"}))
            .await
            .expect_err("unknown domain");
        assert!(err.message.contains("oast-b.test"), "{}", err.message);
    }

    #[tokio::test]
    async fn oast_check_reports_wrong_configured_lengths_and_undelegated_domain() {
        use kage_oast::mock::{MockConfig, MockServer};

        let mock = MockServer::start_with(MockConfig {
            lengths: kage_oast::IdLengths::new(10, 8).expect("lengths"),
            dynamic_response: true,
            wildcard: true,
            upload: true,
            capabilities: Some(kage_oast::Capabilities {
                upload: true,
                upload_max_file_size: 1 << 20,
                upload_max_files: 5,
                ftp: false,
            }),
            ..MockConfig::default()
        })
        .await
        .expect("mock");
        let td = super::super::jobs::tests::TestDaemon::new("oast-check");
        td.d.config.set("oast.server", &mock.url()).expect("server");
        td.d.config.set("oast.id_length", "20").expect("id");
        td.d.config.set("oast.nonce_length", "13").expect("nonce");
        let reg = registry();
        let res = reg
            .call(td.cx.clone(), "oast.check", json!({}))
            .await
            .expect("oast.check");
        assert_eq!(res["lengths"]["correlation"], json!(10));
        assert_eq!(res["lengths"]["nonce"], json!(8));
        let problems: Vec<&str> = res["problems"]
            .as_array()
            .expect("problems")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            problems
                .iter()
                .any(|p| p.contains("configured id lengths") && p.contains("oast.id_length")),
            "{problems:?}"
        );
        assert!(
            problems.iter().any(|p| p.contains("not delegated")),
            "{problems:?}"
        );
    }

    #[tokio::test]
    async fn oast_check_names_the_length_keys_when_measurement_fails() {
        use kage_oast::mock::{MockConfig, MockServer};

        let mock = MockServer::start_with(MockConfig {
            default_http_response: Some("fixed".into()),
            ..MockConfig::default()
        })
        .await
        .expect("mock");
        let td = super::super::jobs::tests::TestDaemon::new("oast-check-unmeasured");
        td.d.config.set("oast.server", &mock.url()).expect("server");
        let reg = registry();
        let res = reg
            .call(td.cx.clone(), "oast.check", json!({}))
            .await
            .expect("oast.check");
        assert_eq!(res["lengths"]["correlation"], json!(20));
        assert_eq!(res["lengths"]["nonce"], json!(13));
        let problems: Vec<&str> = res["problems"]
            .as_array()
            .expect("problems")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            problems
                .iter()
                .any(|p| p.contains("Could not measure") && p.contains("oast.id_length")),
            "{problems:?}"
        );
    }

    #[tokio::test]
    async fn a_short_probe_hit_is_attributed_by_name() {
        use kage_oast::mock::{MockConfig, MockServer};

        let mock = MockServer::start_with(MockConfig {
            lengths: kage_oast::IdLengths::new(10, 8).expect("lengths"),
            domains: vec!["oast-a.test".into()],
            wildcard: true,
            ..MockConfig::default()
        })
        .await
        .expect("mock");
        let td = super::super::jobs::tests::TestDaemon::new("oast-short");
        td.d.config.set("oast.server", &mock.url()).expect("server");
        td.d.config
            .commit(
                crate::config::Layer::Project,
                "oast.domains",
                &crate::config::Edit::Json(json!(["oast-a.test"])),
            )
            .expect("domains");
        let reg = registry();
        let p = reg
            .call(
                td.cx.clone(),
                "oast.new",
                json!({"short": true, "domain": "oast-a.test"}),
            )
            .await
            .expect("short probe");
        let domain = p["domain"].as_str().expect("domain").to_owned();
        let nonce = p["nonce"].as_str().expect("nonce");
        // Four characters turn up anywhere: in a cookie they do not carry the probe.
        let record = |url: String, cookie: String| {
            td.d.traffic
                .record_raw(kage_proxy::RawExchange {
                    method: "GET".to_owned(),
                    url,
                    status: 200,
                    request_headers: vec![("Cookie".to_owned(), cookie)],
                    ..kage_proxy::RawExchange::default()
                })
                .expect("record")
        };
        record("https://shop.example/".into(), format!("sid=x{nonce}y"));
        let carrier = record(
            format!("https://shop.example/fetch?u=//oast-a.test/{nonce}"),
            "sid=1".into(),
        );
        mock.push_wildcard_entry(
            json!({
                "protocol": "http",
                "unique-id": domain,
                "full-id": domain,
                "raw-request": format!("GET / HTTP/1.1\r\nHost: {domain}\r\n\r\n"),
                "remote-address": "203.0.113.7",
                "timestamp": jiff::Timestamp::now().to_string(),
            })
            .to_string()
            .as_bytes(),
        );
        let polled = reg
            .call(td.cx.clone(), "oast.poll", json!({}))
            .await
            .expect("poll");
        let items = polled["items"].as_array().expect("items");
        assert_eq!(items.len(), 1, "{polled}");
        assert_eq!(items[0]["probe"], p["probe"]);
        assert_eq!(items[0]["source"], "wildcard");
        assert_eq!(items[0]["protocol"], "http");
        assert_eq!(
            items[0]["exchange"],
            json!(Handle::exchange(&carrier).to_string())
        );
    }

    #[tokio::test]
    async fn oast_poll_keeps_unattributed_hits_for_the_shared_list() {
        use kage_oast::mock::{MockConfig, MockServer};

        let mock = MockServer::start_with(MockConfig {
            lengths: kage_oast::IdLengths::new(10, 8).expect("lengths"),
            ..MockConfig::default()
        })
        .await
        .expect("mock");
        let td = super::super::jobs::tests::TestDaemon::new("oast-shared");
        td.d.config.set("oast.server", &mock.url()).expect("server");
        let reg = registry();
        let p = reg
            .call(td.cx.clone(), "oast.new", json!({"label": "smb"}))
            .await
            .expect("probe");
        assert!(!p["probe"].as_str().expect("probe").is_empty());
        mock.push_shared_entry(
            json!({
                "protocol": "smb",
                "unique-id": "",
                "full-id": "",
                "raw-request": "user::domain:1122334455667788:00112233445566778899aabbccddeeff:ffeeddccbbaa99887766554433221100",
                "remote-address": "203.0.113.8",
                "timestamp": jiff::Timestamp::now().to_string(),
            })
            .to_string()
            .as_bytes(),
        );
        let polled = reg
            .call(td.cx.clone(), "oast.poll", json!({}))
            .await
            .expect("poll");
        assert_eq!(polled["items"].as_array().expect("items").len(), 0);
        assert_eq!(polled["unattributed"], json!(1));
        let shared = reg
            .call(
                td.cx.clone(),
                "oast.poll",
                json!({"cached": true, "shared": true}),
            )
            .await
            .expect("shared poll");
        let items = shared["items"].as_array().expect("items");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["protocol"], "smb");
        assert_eq!(items[0]["source"], "shared");
        assert_eq!(items[0]["probe"], "kage://oast/");
        let get = reg
            .call(
                td.cx.clone(),
                "oast.get",
                json!({"id": items[0]["id"].as_i64().expect("id")}),
            )
            .await
            .expect("oast.get");
        assert_eq!(get["source"], "shared");
    }

    #[tokio::test]
    async fn oast_upload_hosts_files_and_their_fetches_are_hits() {
        use kage_oast::mock::{MockConfig, MockServer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mock = MockServer::start_with(MockConfig {
            upload: true,
            upload_max_files: 1,
            capabilities: Some(kage_oast::Capabilities {
                upload: true,
                upload_max_file_size: 1 << 20,
                upload_max_files: 1,
                ftp: false,
            }),
            ..MockConfig::default()
        })
        .await
        .expect("mock");
        let td = super::super::jobs::tests::TestDaemon::new("oast-upload");
        td.d.config.set("oast.server", &mock.url()).expect("server");
        std::fs::write(
            td.dir.join("payload.dtd"),
            b"<!ENTITY x SYSTEM \"http://t/\">",
        )
        .expect("write payload");
        let reg = registry();
        let up = reg
            .call(
                td.cx.clone(),
                "oast.upload",
                json!({"file": "payload.dtd", "label": "xxe"}),
            )
            .await
            .expect("upload");
        assert_eq!(up["name"], "payload.dtd");
        // The server takes one file per session: the next one goes into a new session.
        let second = reg
            .call(
                td.cx.clone(),
                "oast.upload",
                json!({"name": "payload.dtd", "text": "second"}),
            )
            .await
            .expect("second upload");
        assert_eq!(mock.registered().len(), 2);

        let fetch = async |up: &Value| {
            let domain = up["domain"].as_str().expect("domain");
            let url = up["url"].as_str().expect("url");
            let path = url
                .strip_prefix(&format!("http://{domain}"))
                .expect("on the probe's host");
            let mut stream = tokio::net::TcpStream::connect(mock.addr())
                .await
                .expect("connect mock");
            stream
                .write_all(
                    format!("GET {path} HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .expect("write");
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.expect("read");
            String::from_utf8_lossy(&buf).into_owned()
        };
        assert!(fetch(&up).await.contains("<!ENTITY x"));
        assert!(fetch(&second).await.ends_with("second"));
        let polled = reg
            .call(td.cx.clone(), "oast.poll", json!({}))
            .await
            .expect("poll");
        let items = polled["items"].as_array().expect("items");
        let mut probes: Vec<&Value> = items.iter().map(|i| &i["probe"]).collect();
        probes.sort_by_key(|p| *p != &up["probe"]);
        assert_eq!(probes, [&up["probe"], &second["probe"]], "{polled}");
        assert!(items.iter().all(|i| i["source"] == "session"), "{polled}");

        let ls = reg
            .call(td.cx.clone(), "oast.ls", json!({"limit": 10}))
            .await
            .expect("oast.ls");
        let row = ls["items"]
            .as_array()
            .expect("items")
            .iter()
            .find(|p| p["probe"] == up["probe"])
            .expect("probe row");
        assert_eq!(row["url"], up["url"]);
        assert_eq!(row["file"]["name"], "payload.dtd");
        assert_eq!(row["file"]["sha256"], up["sha256"]);
        assert_eq!(row["file"]["http"], up["http"]);

        // After a restart of kaged both sessions still get their hits.
        let restarted = crate::oast::Oast::new(
            std::sync::Arc::clone(&td.d.state),
            std::sync::Arc::clone(&td.d.config),
            std::sync::Arc::clone(&td.d.vault),
        );
        assert!(restarted.resume(None, None).await.expect("resume"));
        fetch(&up).await;
        let hits = restarted
            .poll(None, |_| String::new())
            .await
            .expect("poll")
            .hits;
        assert_eq!(hits.len(), 1);
        assert_eq!(json!(hits[0].nonce), up["nonce"]);
    }

    #[tokio::test]
    async fn a_hit_that_cannot_be_stored_waits_for_the_next_poll() {
        use kage_oast::mock::MockServer;

        let mock = MockServer::start(None).await.expect("mock");
        let td = super::super::jobs::tests::TestDaemon::new("oast-unstored");
        td.d.config.set("oast.server", &mock.url()).expect("server");
        let reg = registry();
        let p = reg
            .call(td.cx.clone(), "oast.new", json!({}))
            .await
            .expect("probe");
        let id = p["domain"]
            .as_str()
            .and_then(|d| d.split('.').next())
            .expect("id");
        assert!(mock.push_interaction(id, "dns", "first"));
        assert!(mock.push_interaction(id, "http", "second"));
        let sql = |sql: &str| td.d.state.conn().execute_batch(sql).expect("sql");
        sql(
            "CREATE TRIGGER refuse BEFORE INSERT ON oast_hits WHEN NEW.protocol='dns' \
             BEGIN SELECT RAISE(ABORT, 'disk full'); END",
        );
        let poll = async || {
            let polled = td.d.oast.poll(None, |_| String::new()).await.expect("poll");
            let hits = polled.hits.into_iter();
            hits.map(|h| h.raw_request).collect::<Vec<_>>()
        };
        assert_eq!(poll().await, ["second"]);
        sql("DROP TRIGGER refuse");
        assert_eq!(poll().await, ["first"]);
        assert!(poll().await.is_empty());
    }
}

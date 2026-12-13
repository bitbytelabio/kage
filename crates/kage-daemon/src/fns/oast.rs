//! `oast.*`: out-of-band probes on the project's Interactsh session.

use std::time::{Duration, Instant};

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind};
use serde_json::{Value, json};

use super::expand::token;
use crate::daemon::{Cx, Daemon};

/// Polls once, stores hits and emits their events; returns the new hits as JSON.
pub(crate) async fn poll_and_emit(
    d: &std::sync::Arc<Daemon>,
    rules: Option<&kage_scope::ScopeRules>,
) -> Result<Vec<Value>, CallError> {
    let traffic = std::sync::Arc::clone(&d.traffic);
    let hits = d
        .oast
        .poll(rules, move |nonce| {
            traffic
                .find_exchanges_containing(nonce, 1)
                .ok()
                .and_then(|v| v.into_iter().next())
                .map(|m| m.id)
                .unwrap_or_default()
        })
        .await?;
    let mut out = Vec::new();
    for h in hits {
        if h.purpose == "mail" {
            crate::fns::mail::ingest_oast_hit(d, &h);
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
            json!({"probe": h.nonce, "protocol": h.protocol, "from": h.remote, "exchange": h.exchange, "label": h.label}),
        );
        file_blind_hit(d, &h);
        out.push(h.json());
    }
    Ok(out)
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
                dedup: format!("oast|{}|{}|{}|{}", b.rule, meta.method, meta.url_template, h.label),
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
            dedup: format!("oast|{}|{}|{}", meta.method, meta.url_template, h.protocol),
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
        .map_err(|e| CallError::usage(e.to_string()))?
        .id
        .to_ascii_lowercase())
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("oast.new", Effect::Mutates)
            .doc("A new out-of-band probe domain on the project's Interactsh session (server: config oast.server; token: secret oast.token). Hits arrive as `oast` events, correlated to the exchange that carried the nonce. `{{oast}}` in any sent request does this automatically.")
            .returns("map")
            .opts(&[("label", "string", "a label shown with hits")]),
        |cx: Cx, v| async move {
            let a = Args::new("oast.new", &v);
            // Registering a probe is a request to the OAST server, billed to the session.
            super::http::spend_async(&cx, 1).await?;
            let t = token(&cx).await;
            let (nonce, domain) = cx.d.oast.probe(&cx, &a.str_or("label", ""), "probe", t).await?;
            Ok(json!({"probe": Handle::new(Kind::Oast, &nonce).to_string(), "domain": domain, "nonce": nonce}))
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
            .doc("Polls now and returns the hits of a probe (or of every probe). With `wait`, keeps polling up to that many seconds until a hit arrives; still nothing → {pending: true} (CLI exit 5, not a failure). With `cached=true`, reads stored hits only without polling (read-only).")
            .opt_arg("probe", "string", "kage://oast/<nonce> or nonce")
            .returns("map")
            .opts(&[
                ("wait", "int", "seconds to wait for a hit (≤ 55)"),
                ("after", "int", "only hits with id > after"),
                ("cached", "bool", "read stored hits only without polling"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("oast.poll", &v);
            let nonce = a.str("probe").map(|p| nonce_of(&p)).transpose()?;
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
            loop {
                if !cached && !cx.s.ro {
                    poll_and_emit(&cx.d, crate::egress::enforced_rules(&cx).as_ref()).await?;
                }
                let hits = cx.d.oast.hits(nonce.as_deref(), "probe", after, 200)?;
                let hits: Vec<_> = hits.iter().map(super::super::oast::Hit::json).collect();
                if !hits.is_empty() || Instant::now() >= deadline {
                    let mut out = json!({"items": hits, "meta": {"total": hits.len()}});
                    if hits.is_empty() && !wait.is_zero() {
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
            .doc("One stored OAST hit whole: oast.poll's fields plus raw (the request) and raw_response, each up to 1 MiB; vault values masked.")
            .arg("id", "int", "hit id (oast.poll id)")
            .returns("map"),
        |cx: Cx, v| {
            super::blocking(cx, move |cx| {
                let a = Args::new("oast.get", &v);
                let id = a.i64("id")?.ok_or_else(|| CallError::usage("id is required"))?;
                let h = cx.d.oast.hit(id)?.ok_or_else(|| CallError::not_found(format!("no oast hit {id}")))?;
                Ok(cx.d.mask_output(&cx.s, h.full_json()))
            })
        },
    );
    r.register(
        FnDesc::new("oast.ls", Effect::Reads)
            .doc("Probes, newest first, with hit counts.")
            .returns("map")
            .opts(&[("limit", "int", "rows (default 50)")]),
        |cx: Cx, v| async move {
            let a = Args::new("oast.ls", &v);
            let items =
                cx.d.oast
                    .probes(usize::try_from(a.i64_or("limit", 50)?.clamp(1, 1000)).unwrap_or(50))?;
            Ok(json!({"items": items}))
        },
    );
}

//! `issue.*`: findings from the live passive scan, active checks, the authz matrix and agents;
//! plus the passive scanner the pump feeds with new exchanges.

use std::sync::Arc;

use kage_proxy::{IssueQuery, IssueRow, NewIssue, severity_rank};
use kage_scan::{ScanInput, Scanner};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind, fence};
use serde_json::{Value, json};

use super::blocking;
use crate::daemon::{Cx, Daemon};
use crate::util::proxy_err;

/// Bodies the passive scanner reads per side.
const SCAN_BODY: usize = 1 << 20;

fn issue_json(i: &IssueRow, full: bool) -> Value {
    let mut v = json!({
        "h": Handle::new(Kind::Issue, i.id.to_string()).to_string(),
        "id": i.id,
        "sev": i.severity,
        "title": kage_view::one_line(&i.title, 200),
        "host": i.host,
        "state": i.state,
        "source": i.source,
        "rule": i.rule,
        "x": i.exchange,
    });
    if !i.cwe.is_empty() {
        v["cwe"] = json!(i.cwe);
    }
    if full {
        v["remediation"] = json!(i.remediation);
        v["confidence"] = json!(i.confidence);
        v["url"] = json!(kage_view::one_line(&i.url, 2048));
        v["evidence"] = json!(fence("evidence", &i.id.to_string(), &i.evidence));
        v["detail"] = json!(fence("detail", &i.id.to_string(), &i.detail));
        v["note"] = json!(i.note);
        v["ts"] = json!(i.ts);
        v["updated"] = json!(i.updated);
    }
    v
}

/// Emits the `issue` event of a newly filed finding (hidden from in-scope watchers when its
/// host is out of scope).
pub(crate) fn announce(d: &Daemon, id: i64) {
    let Ok(Some(i)) = d.traffic.issue(id) else {
        return;
    };
    let rules = d.scope.rules();
    let out = rules.has_includes() && !i.url.is_empty() && !rules.url_in(&i.url);
    d.events.emit(
        "issue",
        &i.session,
        &format!("{} {} {:?} host={} source={}{}", Handle::new(Kind::Issue, id.to_string()), i.severity, kage_view::one_line(&i.title, 160), i.host, i.source, if i.exchange.is_empty() { String::new() } else { format!(" x={}", Handle::exchange(&i.exchange)) }),
        json!({"issue": id, "severity": i.severity, "title": kage_view::one_line(&i.title, 200), "host": i.host, "source": i.source, "exchange": i.exchange, "scope": if out { "out" } else { "in" }}),
    );
}

/// The passive scanner: built-in kage-scan rules plus `<data>/scan/*.rhai`.
pub(crate) struct Passive {
    scanner: Scanner,
}

impl Passive {
    pub(crate) fn load(d: &std::path::Path) -> (Self, Vec<String>) {
        let (scanner, warnings) = Scanner::with_dir(&d.join("scan"));
        (Self { scanner }, warnings)
    }

    /// Scans exchanges and files new issues; returns their ids.
    pub(crate) fn scan(&self, d: &Daemon, ids: &[String]) -> Vec<i64> {
        let mut out = Vec::new();
        for id in ids {
            let Ok(Some(v)) = d.traffic.scan_view(id, SCAN_BODY) else {
                continue;
            };
            let host = url::Url::parse(&v.url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_default();
            let res = self.scanner.scan(&ScanInput {
                url: &v.url,
                url_template: &v.url_template,
                method: &v.method,
                status: v.status,
                req_head: &v.req_head,
                req_body: &v.req_body,
                resp_head: &v.resp_head,
                resp_body: &v.resp_body,
                content_type: &v.content_type,
            });
            for i in res.issues {
                let ni = NewIssue {
                    source: "passive".to_owned(),
                    rule: i.rule_id.clone(),
                    severity: i.severity.as_str().to_owned(),
                    confidence: i.confidence.as_str().to_owned(),
                    title: i.title.clone(),
                    host: host.clone(),
                    url: v.url.clone(),
                    exchange: id.clone(),
                    evidence: i.evidence.clone(),
                    detail: i
                        .rule
                        .as_ref()
                        .map(|r| r.background.clone())
                        .unwrap_or_default(),
                    session: String::new(),
                    dedup: format!("passive|{}|{host}|{}", i.rule_id, i.dedup_key),
                    cwe: i
                        .rule
                        .as_ref()
                        .map(|r| {
                            r.cwe
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                        .unwrap_or_default(),
                    remediation: i
                        .rule
                        .as_ref()
                        .map(|r| r.remediation.clone())
                        .unwrap_or_default(),
                };
                if let Ok(Some(n)) = d.traffic.issue_add(&ni) {
                    out.push(n);
                }
            }
        }
        out
    }
}

fn issue_id(raw: &str) -> Result<i64, CallError> {
    let h = Handle::id_of(raw, Kind::Issue).map_err(|e| CallError::usage(e.to_string()))?;
    h.id.parse()
        .map_err(|_| CallError::usage(format!("bad issue id {raw:?}")))
}

const STATES: &[&str] = &["new", "confirmed", "false_positive", "fixed", "reported"];
const SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("issue.ls", Effect::Reads)
            .doc("Findings, most severe first: live passive scan, active checks, authz matrix and agent-filed. Out-of-scope hosts are hidden unless scope=all.")
            .returns("map")
            .opts(&[
                ("host", "string", "host"),
                ("severity", "string", "at least: info, low, medium, high, critical"),
                ("state", "string", "new, confirmed, false_positive, fixed, reported"),
                ("source", "string", "passive, active, authz, agent"),
                ("scope", "string", "in (default) or all"),
                ("after", "int", "ids > after"),
                ("limit", "int", "rows (default 50)"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("issue.ls", &v);
                let q = IssueQuery {
                    host: a.str("host"),
                    min_severity: a.str("severity"),
                    state: a.str("state"),
                    source: a.str("source"),
                    in_scope: a.str("scope").map_or_else(|| cx.s.setting("scope").as_deref() != Some("all"), |s| s != "all"),
                    after: a.i64_or("after", 0)?,
                    limit: usize::try_from(a.i64_or("limit", 50)?.clamp(1, 1000)).unwrap_or(50),
                };
                let rows = cx.d.traffic.issues(&q).map_err(proxy_err)?;
                Ok(json!({"items": rows.iter().map(|i| issue_json(i, false)).collect::<Vec<_>>(), "meta": {"shown": rows.len()}}))
            })
        },
    );
    r.register(
        FnDesc::new("issue.show", Effect::Reads)
            .doc("One finding with its evidence (fenced: target data), detail and triage note.")
            .arg("id", "string", "issue id or kage://iss/ handle")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("issue.show", &v);
                let id = issue_id(&a.req_str("id")?)?;
                let i =
                    cx.d.traffic
                        .issue(id)
                        .map_err(proxy_err)?
                        .ok_or_else(|| CallError::not_found(format!("no issue {id}")))?;
                Ok(issue_json(&i, true))
            })
        },
    );
    r.register(
        FnDesc::new("issue.add", Effect::Mutates)
            .doc("Files a finding by hand (source agent), optionally on an exchange.")
            .arg("title", "string", "title")
            .returns("map")
            .opts(&[
                ("severity", "string", "info, low, medium (default), high, critical"),
                ("exchange", "string", "exchange id or handle"),
                ("evidence", "string", "evidence"),
                ("detail", "string", "description"),
                ("confidence", "string", "certain, firm, tentative"),
                ("cwe", "string", "CWE id(s), comma-separated"),
                ("remediation", "string", "how to fix"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("issue.add", &v);
                let sev = a.str_or("severity", "medium").to_ascii_lowercase();
                if !SEVERITIES.contains(&sev.as_str()) {
                    return Err(CallError::usage(format!("severity must be one of {SEVERITIES:?}")));
                }
                let (host, url, x) = match a.str("exchange") {
                    Some(e) => {
                        let h = Handle::id_of(&e, Kind::Exchange).map_err(|e| CallError::usage(e.to_string()))?;
                        let m = cx.d.traffic.meta(&h.id).map_err(proxy_err)?;
                        (m.host, m.url, h.id)
                    }
                    None => Default::default(),
                };
                let title = a.req_str("title")?;
                let ni = NewIssue {
                    source: "agent".to_owned(),
                    rule: "agent".to_owned(),
                    severity: sev,
                    confidence: a.str_or("confidence", "firm"),
                    dedup: format!("agent|{x}|{title}"),
                    title,
                    host,
                    url,
                    exchange: x,
                    evidence: a.str_or("evidence", ""),
                    detail: a.str_or("detail", ""),
                    session: cx.s.id.clone(),
                    cwe: a.str_or("cwe", ""),
                    remediation: a.str_or("remediation", ""),
                };
                match cx.d.traffic.issue_add(&ni).map_err(proxy_err)? {
                    Some(id) => {
                        announce(&cx.d, id);
                        Ok(json!({"issue": Handle::new(Kind::Issue, id.to_string()).to_string(), "id": id}))
                    }
                    None => Err(CallError::new("exists", "that finding is already filed", 2)),
                }
            })
        },
    );
    r.register(
        FnDesc::new("issue.set", Effect::Mutates)
            .doc("Triage: sets state (new, confirmed, false_positive, fixed, reported), severity and/or a note.")
            .arg("id", "string", "issue id or handle")
            .returns("map")
            .opts(&[("state", "string", "triage state"), ("severity", "string", "severity"), ("note", "string", "note")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("issue.set", &v);
                let id = issue_id(&a.req_str("id")?)?;
                let state = a.str("state");
                if let Some(s) = &state
                    && !STATES.contains(&s.as_str())
                {
                    return Err(CallError::usage(format!("state must be one of {STATES:?}")));
                }
                let sev = a.str("severity").map(|s| s.to_ascii_lowercase());
                if let Some(s) = &sev
                    && severity_rank(s) == 0
                    && s != "info"
                {
                    return Err(CallError::usage(format!("severity must be one of {SEVERITIES:?}")));
                }
                if !cx.d.traffic.issue_set(id, state.as_deref(), sev.as_deref(), a.str("note").as_deref()).map_err(proxy_err)? {
                    return Err(CallError::not_found(format!("no issue {id}")));
                }
                let i = cx.d.traffic.issue(id).map_err(proxy_err)?.unwrap_or_default();
                Ok(issue_json(&i, false))
            })
        },
    );
}

/// The pump's passive-scan step: scans `ids` on the blocking pool and announces new issues.
pub(crate) async fn passive_step(d: &Arc<Daemon>, ids: Vec<String>) {
    if ids.is_empty() {
        return;
    }
    let d2 = Arc::clone(d);
    let _ = tokio::task::spawn_blocking(move || {
        let new = d2.passive.scan(&d2, &ids);
        for id in new {
            announce(&d2, id);
        }
    })
    .await;
}

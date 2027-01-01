//! `issue.*`: findings from the live passive scan, active checks, the authz matrix and agents;
//! plus the passive scanner the pump feeds with new exchanges.

use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use kage_proxy::{ExchangeEvent, IssueQuery, IssueRow, NewIssue, severity_rank};
use kage_scan::policy::{AlertFilter, PolicyConfig, ScanPolicy};
use kage_scan::{ScanInput, Scanner};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind, fence};
use serde_json::{Value, json};

use super::blocking;
use crate::config::ScanConfig;
use crate::daemon::{Cx, Daemon};
use crate::util::{exchange_err, proxy_err};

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
        "ts": i.ts,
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

/// Finding `ni` as `policy` files it (with the severity an alert filter gives it), or `None`
/// when the policy drops it; see [`ScanPolicy::apply`] for `check` and `bypass_disabled`.
fn through_policy(
    policy: &ScanPolicy,
    mut ni: NewIssue,
    check: Option<&str>,
    bypass_disabled: bool,
) -> Option<NewIssue> {
    ni.severity = policy.apply(&ni.rule, check, &ni.url, &ni.severity, bypass_disabled)?;
    Some(ni)
}

/// Files a finding through the scan policy: `Ok(None)` when the policy dropped it or it is
/// already filed.
pub(crate) fn file(d: &Daemon, ni: NewIssue) -> kage_proxy::Result<Option<i64>> {
    file_from(d, ni, None)
}

/// [`file`] for a finding of the active check `check` (its policy name besides the rule id).
pub(crate) fn file_from(
    d: &Daemon,
    ni: NewIssue,
    check: Option<&str>,
) -> kage_proxy::Result<Option<i64>> {
    let policy = Arc::clone(&d.passive.policy.read().unwrap_or_else(|e| e.into_inner()));
    match through_policy(&policy, ni, check, false) {
        Some(ni) => d.traffic.issue_add(&ni),
        None => Ok(None),
    }
}

/// [`file_from`] for what a check confirmed: the finding's id, also when it was filed before, and
/// whether it is new; `None` when the policy dropped it.
pub(crate) fn confirm(
    d: &Daemon,
    ni: NewIssue,
    check: &str,
) -> kage_proxy::Result<Option<(i64, bool)>> {
    let policy = Arc::clone(&d.passive.policy.read().unwrap_or_else(|e| e.into_inner()));
    let Some(ni) = through_policy(&policy, ni, Some(check), false) else {
        return Ok(None);
    };
    if let Some(id) = d.traffic.issue_add(&ni)? {
        return Ok(Some((id, true)));
    }
    let id = d
        .traffic
        .db()
        .query_row("SELECT id FROM issues WHERE dedup=?", [&ni.dedup], |r| {
            r.get(0)
        })?;
    Ok(Some((id, false)))
}

/// Whether a finding of confidence `c` is below the project's `scan.threshold`.
pub(crate) fn below_threshold(d: &Daemon, c: kage_scan::Confidence) -> bool {
    let policy = d.passive.policy.read().unwrap_or_else(|e| e.into_inner());
    c < policy.threshold
}

/// Rebuilds the policy from `kage.toml` (after an edit of `[scan]`).
pub(crate) fn reload_policy(d: &Daemon) -> Result<(), CallError> {
    let p = ScanPolicy::build(&d.config.get().scan.policy).map_err(CallError::usage)?;
    *d.passive.policy.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(p);
    Ok(())
}

/// The passive scanner: built-in kage-scan rules plus `<data>/scan/*.rhai`.
pub(crate) struct Passive {
    scanner: Scanner,
    pub(crate) policy: RwLock<Arc<ScanPolicy>>,
}

impl Passive {
    pub(crate) fn load(d: &std::path::Path, scan: &ScanConfig) -> (Self, Vec<String>) {
        let (scanner, mut warnings) = Scanner::with_dir(&d.join("scan"));
        let policy = ScanPolicy::build(&scan.policy).unwrap_or_else(|e| {
            warnings.push(format!("kage.toml [scan]: {e}; policy ignored"));
            ScanPolicy::default()
        });
        (
            Self {
                scanner,
                policy: RwLock::new(Arc::new(policy)),
            },
            warnings,
        )
    }

    /// Scans exchanges and files new issues; returns their ids.
    pub(crate) fn scan(&self, d: &Daemon, ids: &[String]) -> Vec<i64> {
        let mut out = Vec::new();
        // `scan.passive_scope = in`: only traffic the scope includes (all while it has none).
        let scope = (d.config.get().scan.passive_scope == "in")
            .then(|| d.scope.rules())
            .filter(|r| r.has_includes());
        for id in ids {
            let Ok(Some(v)) = d.traffic.scan_view(id, SCAN_BODY) else {
                continue;
            };
            if scope.as_ref().is_some_and(|r| !r.url_in(&v.url)) {
                continue;
            }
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
                if below_threshold(d, i.confidence) {
                    continue;
                }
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
                if let Ok(Some(n)) = file(d, ni) {
                    out.push(n);
                }
            }
        }
        out
    }
}

fn issue_id(raw: &str) -> Result<i64, CallError> {
    let hint = "pass an issue id or kage://iss/<id> from kage issue ls";
    let h = Handle::id_of(raw, Kind::Issue)
        .map_err(|e| CallError::usage(e.to_string()).with_hint(hint))?;
    h.id.parse()
        .map_err(|_| CallError::usage(format!("bad issue id {raw:?}")).with_hint(hint))
}

const STATES: &[&str] = &["new", "confirmed", "false_positive", "fixed", "reported"];
const SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];

/// Saves an edit of the `[scan]` policy once it compiles, then installs it.
fn edit_scan(
    d: &Daemon,
    f: impl FnOnce(&mut PolicyConfig) -> Result<(), CallError>,
) -> Result<PolicyConfig, CallError> {
    edit_scan_with(&d.scan_lock, &d.config, &d.passive.policy, f)
}

/// [`edit_scan`] over its parts: edits run one at a time under `lock`, each against the
/// config as saved, and the policy installed is the one the saved edit compiled.
fn edit_scan_with(
    lock: &std::sync::Mutex<()>,
    config: &crate::config::ConfigFile,
    policy_slot: &RwLock<Arc<ScanPolicy>>,
    f: impl FnOnce(&mut PolicyConfig) -> Result<(), CallError>,
) -> Result<PolicyConfig, CallError> {
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut policy = None;
    let saved = config.update(|c| {
        f(&mut c.scan.policy)?;
        c.scan.policy.validate().map_err(CallError::usage)?;
        policy = Some(ScanPolicy::build(&c.scan.policy).map_err(CallError::usage)?);
        Ok(())
    })?;
    if let Some(p) = policy {
        *policy_slot.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(p);
    }
    Ok(saved.scan.policy)
}

fn filters_json(s: &PolicyConfig) -> Value {
    let items: Vec<Value> = s
        .filters
        .iter()
        .enumerate()
        .map(|(i, f)| json!({"index": i, "rule": f.rule, "url": f.url, "action": f.action}))
        .collect();
    json!({"items": items, "meta": {"total": items.len()}})
}

/// Whether `id` names a passive rule or a built-in active check.
fn known_rule(d: &Daemon, id: &str) -> bool {
    d.passive.scanner.rules().any(|r| r.id == id)
        || kage_scan::ACTIVE_CHECKS
            .iter()
            .any(|c| c.name == id || c.rules.contains(&id))
}

/// `scan.rules` items: the passive `rules` by id, then the built-in active checks.
fn rule_items(rules: &[&kage_scan::RuleInfo], disabled: &HashSet<String>) -> Vec<Value> {
    let mut items: Vec<Value> = rules
        .iter()
        .map(|r| {
            json!({"id": r.id, "name": r.name, "severity": r.severity.as_str(), "confidence": r.confidence.as_str(), "cwe": r.cwe, "kind": "passive", "background": r.background, "remediation": r.remediation, "references": r.references, "disabled": disabled.contains(&r.id)})
        })
        .collect();
    items.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    for c in kage_scan::ACTIVE_CHECKS {
        let scope = match c.scope {
            kage_scan::CheckScope::Exchange => "exchange",
            kage_scan::CheckScope::Host => "host",
        };
        let severity = rules
            .iter()
            .filter(|r| c.rules.contains(&r.id.as_str()))
            .map(|r| r.severity)
            .max()
            .map_or("", kage_scan::Severity::as_str);
        items.push(json!({"id": c.name, "name": c.name, "severity": severity, "confidence": "", "cwe": [], "kind": "active", "background": "", "remediation": "", "references": [], "scope": scope, "rules": c.rules, "disabled": disabled.contains(c.name)}));
    }
    items
}

fn register_policy(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("scan.rules", Effect::Reads)
            .doc("List passive rules (built-in and <data>/scan/*.rhai) and built-in active checks with disabled status. Returns {items, meta: {total}}; passive items have {id, name, severity, confidence, cwe, kind, background, remediation, references, disabled}, active items add scope (exchange or host: once per origin per job) and rules (issue rule ids filed), with severity = max of those rules (\"\" if unknown).")
            .returns("map")
            .example(r#"scan.rules().items.filter(|r| r.kind == "active" && !r.disabled)"#),
        |cx: Cx, _v| {
            blocking(cx, move |cx| {
                let disabled: HashSet<String> = cx.d.config.raw().scan.policy.disabled.into_iter().collect();
                let rules: Vec<&kage_scan::RuleInfo> = cx.d.passive.scanner.rules().collect();
                let items = rule_items(&rules, &disabled);
                Ok(json!({"items": items, "meta": {"total": items.len()}}))
            })
        },
    );
    for (name, on) in [("scan.disable", false), ("scan.enable", true)] {
        r.register(
            FnDesc::new(name, Effect::Mutates)
                .doc(if on {
                    "Re-enable a rule by removing it from kage.toml [scan] disabled. Returns {id, disabled, known, all_disabled}."
                } else {
                    "Disable a rule project-wide in kage.toml [scan] disabled (passive rule id, active issue rule id, or active check name). Agent-filed issues (issue.add) are never dropped; unknown ids are kept for future scripts (`known` says whether it exists now). Returns {id, disabled, known, all_disabled}."
                })
                .arg("id", "string", "rule id or check name (see scan.rules)")
                .returns("map")
                .example(if on {
                    r#"scan.enable("backup-files")"#
                } else {
                    r#"scan.disable("backup-files")"#
                }),
            move |cx: Cx, v| {
                blocking(cx, move |cx| {
                    let a = Args::new(name, &v);
                    let id = a.req_str("id")?;
                    let saved = edit_scan(&cx.d, |s| {
                        s.disabled.retain(|x| *x != id);
                        if !on {
                            s.disabled.push(id.clone());
                        }
                        Ok(())
                    })?;
                    Ok(json!({"id": id, "disabled": !on, "known": known_rule(&cx.d, &id), "all_disabled": saved.disabled}))
                })
            },
        );
    }
    r.register(
        FnDesc::new("scan.filter_add", Effect::Mutates)
            .doc("Add an alert filter to kage.toml [scan] filters; first match wins and agent-filed issues are filtered too. Findings of `rule` (or * for any) matching regex `url` are dropped (`drop`) or assigned that severity. Returns {items, meta: {total}}.")
            .arg("rule", "string", "rule id or *")
            .arg("action", "string", "drop, info, low, medium, high or critical")
            .opts(&[("url", "string", "regex over the finding's URL (default any)")])
            .enum_values("action", &["drop", "info", "low", "medium", "high", "critical"])
            .returns("map")
            .example(r#"scan.filter_add("*", "drop", #{url: "^https://cdn\\."})"#),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("scan.filter_add", &v);
                let f = AlertFilter {
                    rule: a.req_str("rule")?,
                    url: a.str_or("url", ""),
                    action: a.req_str("action")?.to_ascii_lowercase(),
                };
                let saved = edit_scan(&cx.d, |s| {
                    s.filters.push(f);
                    Ok(())
                })?;
                Ok(filters_json(&saved))
            })
        },
    );
    r.register(
        FnDesc::new("scan.filter_rm", Effect::Mutates)
            .destructive()
            .doc("Remove the alert filter at 0-based `index` (from scan.filter_ls). Returns remaining {items, meta: {total}}.")
            .arg("index", "int", "0-based filter index (see scan.filter_ls)")
            .returns("map")
            .example(r#"scan.filter_rm(0)"#),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("scan.filter_rm", &v);
                let i = a.i64_or("index", -1)?;
                let saved = edit_scan(&cx.d, |s| {
                    let i = usize::try_from(i)
                        .ok()
                        .filter(|i| *i < s.filters.len())
                        .ok_or_else(|| {
                            CallError::not_found(format!("no filter {i}"))
                                .with_hint("kage scan filter ls")
                        })?;
                    s.filters.remove(i);
                    Ok(())
                })?;
                Ok(filters_json(&saved))
            })
        },
    );
    r.register(
        FnDesc::new("scan.filter_ls", Effect::Reads)
            .doc("List alert filters in order with policy disabled rules, strength and threshold. Returns {items: [{index, rule, url, action}], meta: {total, disabled, strength, threshold}}.")
            .returns("map")
            .example(r#"scan.filter_ls().items"#),
        |cx: Cx, _v| async move {
            let s = cx.d.config.get().scan.policy;
            let mut v = filters_json(&s);
            v["meta"]["disabled"] = json!(s.disabled);
            v["meta"]["strength"] = json!(s.strength);
            v["meta"]["threshold"] = json!(s.threshold);
            Ok(v)
        },
    );
}

pub(super) fn register(r: &mut Registry<Cx>) {
    register_policy(r);
    r.register(
        FnDesc::new("issue.ls", Effect::Reads)
            .doc("List findings, most severe first (passive, active, authz and agent-filed). Out-of-scope hosts are hidden unless scope=\"all\". Returns {items: [{h, id, sev, title, host, state, source, rule, x, ts, cwe?}], meta: {shown, more?}}.")
            .returns("map")
            .example(r#"issue.ls(#{host: "app.t.com", severity: "medium", state: "open", limit: 20}).items"#)
            .opts(&[
                ("host", "string", "exact host"),
                ("severity", "string", "minimum severity: info, low, medium, high or critical"),
                ("state", "string", "new, confirmed, false_positive, fixed, reported, or open (not false_positive/fixed)"),
                ("source", "string", "passive, active, authz or agent"),
                ("scope", "string", "in (default view) or all"),
                ("after", "int", "only ids > after"),
                ("limit", "int", "rows (default 50, max 1000)"),
            ])
            .enum_values("severity", SEVERITIES)
            .enum_values("state", &["new", "confirmed", "false_positive", "fixed", "reported", "open"])
            .enum_values("source", &["passive", "active", "authz", "agent"])
            .enum_values("scope", &["in", "all"]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("issue.ls", &v);
                let limit = usize::try_from(a.i64_or("limit", 50)?.clamp(1, 1000)).unwrap_or(50);
                let q = IssueQuery {
                    host: a.str("host"),
                    min_severity: a.str("severity"),
                    state: a.str("state"),
                    source: a.str("source"),
                    in_scope: a.str("scope").map_or_else(|| cx.s.setting("scope").as_deref() != Some("all"), |s| s != "all"),
                    after: a.i64_or("after", 0)?,
                    limit: limit.saturating_add(1),
                };
                let mut rows = cx.d.traffic.issues(&q).map_err(proxy_err)?;
                let more = rows.len() > limit;
                if more {
                    rows.truncate(limit);
                }
                let mut meta = json!({"shown": rows.len()});
                if more {
                    meta["more"] = json!(true);
                }
                Ok(json!({"items": rows.iter().map(|i| issue_json(i, false)).collect::<Vec<_>>(), "meta": meta}))
            })
        },
    );
    r.register(
        FnDesc::new("issue.show", Effect::Reads)
            .doc("Show one finding with fenced untrusted `evidence` and `detail`, `remediation`, `confidence`, `url`, `note` and `updated`. Returns the full issue map.")
            .arg("id", "string", "issue id or kage://iss/ handle")
            .returns("map")
            .example(r#"issue.show("1").evidence"#),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("issue.show", &v);
                let id = issue_id(&a.req_str("id")?)?;
                let i =
                    cx.d.traffic
                        .issue(id)
                        .map_err(proxy_err)?
                        .ok_or_else(|| CallError::not_found(format!("no issue {id}")).with_hint("kage issue ls"))?;
                Ok(issue_json(&i, true))
            })
        },
    );
    r.register(
        FnDesc::new("issue.add", Effect::Mutates)
            .doc("File a manual finding (`source: \"agent\"`), optionally linked to an exchange. Returns {issue: \"kage://iss/<id>\", id}, or {dropped: true, reason} if an alert filter drops it; fails with code `exists` on duplicate (exchange, title). Disabled rules do not drop manual findings, but alert filters do.")
            .arg("title", "string", "short finding title")
            .returns("map")
            .example(r#"issue.add("IDOR on invoice download", #{severity: "high", confidence: "firm", exchange: base.id, cwe: "639", evidence: "alice read bob's invoice 42"})"#)
            .opts(&[
                ("severity", "string", "info, low, medium (default), high or critical"),
                ("exchange", "string", "exchange id or kage://ex/ handle (sets host and url)"),
                ("evidence", "string", "supporting proof (fenced on read)"),
                ("detail", "string", "description and impact"),
                ("confidence", "string", "certain, firm (default) or tentative"),
                ("cwe", "string", "comma-separated CWE ids, e.g. \"639,285\""),
                ("remediation", "string", "how to fix"),
            ])
            .enum_values("severity", SEVERITIES)
            .enum_values("confidence", CONFIDENCES),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("issue.add", &v);
                let sev = a.str_or("severity", "medium").to_ascii_lowercase();
                if !SEVERITIES.contains(&sev.as_str()) {
                    return Err(CallError::usage(format!("severity must be one of {SEVERITIES:?}"))
                        .with_hint("use info, low, medium, high or critical"));
                }
                let confidence = confidence_arg(&a)?.unwrap_or_else(|| "firm".to_owned());
                let (host, url, x) = match a.str("exchange") {
                    Some(e) => {
                        let h = Handle::id_of(&e, Kind::Exchange).map_err(|e| {
                            CallError::usage(e.to_string())
                                .with_hint("pass an exchange id or kage://ex/<id> from kage ls")
                        })?;
                        let m = cx
                            .d
                            .traffic
                            .meta(&h.id)
                            .map_err(|e| exchange_err(&h.id, e))?;
                        (m.host, m.url, h.id)
                    }
                    None => Default::default(),
                };
                let title = a.req_str("title")?;
                let ni = NewIssue {
                    source: "agent".to_owned(),
                    rule: "agent".to_owned(),
                    severity: sev,
                    confidence,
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
                // Agent-filed: a disabled rule does not apply, alert filters do.
                let policy = Arc::clone(&cx.d.passive.policy.read().unwrap_or_else(|e| e.into_inner()));
                let Some(ni) = through_policy(&policy, ni, None, true) else {
                    return Ok(json!({"dropped": true, "reason": "a scan filter (scan.filter_ls) drops it"}));
                };
                match cx.d.traffic.issue_add(&ni).map_err(proxy_err)? {
                    Some(id) => {
                        announce(&cx.d, id);
                        Ok(json!({"issue": Handle::new(Kind::Issue, id.to_string()).to_string(), "id": id}))
                    }
                    None => Err(CallError::new("exists", "that finding is already filed", 2)
                        .with_hint("kage issue ls to inspect, or kage issue set ID to update")),
                }
            })
        },
    );
    r.register(
        FnDesc::new("issue.set", Effect::Mutates)
            .idempotent()
            .doc("Update a finding's triage state, severity, confidence and/or note and emit `issue-set`. Only passed fields change; returns the updated issue summary map.")
            .arg("id", "string", "issue id or kage://iss/ handle")
            .returns("map")
            .example(r#"issue.set("1", #{state: "confirmed", severity: "high", note: "reproduced as alice"})"#)
            .opts(&[
                ("state", "string", "new, confirmed, false_positive, fixed or reported"),
                ("severity", "string", "info, low, medium, high or critical"),
                ("confidence", "string", "certain, firm or tentative"),
                ("note", "string", "triage note"),
            ])
            .enum_values("state", STATES)
            .enum_values("severity", SEVERITIES)
            .enum_values("confidence", CONFIDENCES),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("issue.set", &v);
                let id = issue_id(&a.req_str("id")?)?;
                let state = a.str("state");
                if let Some(s) = &state
                    && !STATES.contains(&s.as_str())
                {
                    return Err(CallError::usage(format!("state must be one of {STATES:?}"))
                        .with_hint("use new, confirmed, false_positive, fixed or reported"));
                }
                let sev = a.str("severity").map(|s| s.to_ascii_lowercase());
                if let Some(s) = &sev
                    && severity_rank(s) == 0
                    && s != "info"
                {
                    return Err(CallError::usage(format!("severity must be one of {SEVERITIES:?}"))
                        .with_hint("use info, low, medium, high or critical"));
                }
                let conf = confidence_arg(&a)?;
                if !cx.d.traffic.issue_set(id, state.as_deref(), sev.as_deref(), conf.as_deref(), a.text("note").as_deref()).map_err(proxy_err)? {
                    return Err(CallError::not_found(format!("no issue {id}"))
                        .with_hint("kage issue ls"));
                }
                let i = cx.d.traffic.issue(id).map_err(proxy_err)?.unwrap_or_default();
                let rules = cx.d.scope.rules();
                let out = rules.has_includes() && !i.url.is_empty() && !rules.url_in(&i.url);
                cx.d.events.emit(
                    "issue-set",
                    &cx.s.id,
                    &format!("{} state={} severity={} confidence={}", Handle::new(Kind::Issue, id.to_string()), i.state, i.severity, i.confidence),
                    json!({"issue": id, "state": i.state, "severity": i.severity, "confidence": i.confidence, "scope": if out { "out" } else { "in" }}),
                );
                Ok(issue_json(&i, false))
            })
        },
    );
}

/// Confidences an issue takes.
const CONFIDENCES: &[&str] = &["certain", "firm", "tentative"];

/// `issue.add` / `issue.set`'s `confidence`, lowercased and checked.
fn confidence_arg(a: &Args<'_>) -> Result<Option<String>, CallError> {
    let Some(c) = a.str("confidence").map(|c| c.trim().to_ascii_lowercase()) else {
        return Ok(None);
    };
    if !CONFIDENCES.contains(&c.as_str()) {
        return Err(
            CallError::usage(format!("confidence must be one of {CONFIDENCES:?}"))
                .with_hint("use certain, firm or tentative"),
        );
    }
    Ok(Some(c))
}

/// Whether the pump scans exchange `ev`: tools that send variants of a request by the hundred
/// judge the answers themselves, and a dropped request has none.
pub(crate) fn scanned_live(ev: &ExchangeEvent) -> bool {
    use kage_proxy::origin;
    !ev.dropped.has(kage_query::Sides::REQ)
        && ![
            origin::INTRUDER,
            origin::AUTHZ,
            origin::SEQUENCER,
            origin::DNS,
            origin::SCANNER,
        ]
        .contains(&ev.origin.as_str())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn issue(rule: &str, url: &str) -> NewIssue {
        NewIssue {
            rule: rule.to_owned(),
            url: url.to_owned(),
            severity: "medium".to_owned(),
            ..NewIssue::default()
        }
    }

    fn filter(rule: &str, url: &str, action: &str) -> AlertFilter {
        AlertFilter {
            rule: rule.to_owned(),
            url: url.to_owned(),
            action: action.to_owned(),
        }
    }

    #[tokio::test]
    async fn a_key_in_a_stream_counts_only_when_the_server_sent_it_and_once() {
        let td = super::super::http::test_support::TestDaemon::new("stream-secret");
        let stream = |key: &str, direction: &str| {
            let id = td
                .cx
                .d
                .traffic
                .record_raw(kage_proxy::RawExchange {
                    method: "GET".into(),
                    url: "wss://target.test/socket".into(),
                    status: 101,
                    ..kage_proxy::RawExchange::default()
                })
                .expect("record ws");
            rusqlite::Connection::open(td.data.join("_index/index.sqlite"))
                .expect("open traffic index")
                .execute(
                    "INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) VALUES(?1,1,1,?2,1,?3,?4)",
                    rusqlite::params![id, direction, key.len() as i64, key.as_bytes()],
                )
                .expect("insert ws msg");
            id
        };
        let keys_of = |id: &String| {
            let new = td.cx.d.passive.scan(&td.cx.d, std::slice::from_ref(id));
            let rows = new
                .iter()
                .map(|n| td.cx.d.traffic.issue(*n).expect("issue").expect("stored"));
            rows.filter(|i| i.rule == "secret.aws_key").count()
        };
        let sent = stream("AKIACCCCCCCCCCCCCCCC", "c2s");
        let got = stream("AKIASSSSSSSSSSSSSSSS", "s2c");
        assert_eq!(keys_of(&sent), 0, "the client's own key is no disclosure");
        assert_eq!(keys_of(&got), 1);
        assert_eq!(keys_of(&got), 0, "a second scan files nothing new");
    }

    #[test]
    fn scan_rules_carry_descriptions() {
        let scanner = kage_scan::Scanner::builtin();
        let rules: Vec<&kage_scan::RuleInfo> = scanner.rules().collect();
        let disabled: HashSet<String> = [rules[0].id.clone()].into_iter().collect();
        let items = rule_items(&rules, &disabled);
        let passive: Vec<&Value> = items.iter().filter(|i| i["kind"] == "passive").collect();
        assert_eq!(passive.len(), rules.len());
        assert!(passive.iter().all(|i| {
            i["confidence"].as_str().is_some_and(|c| !c.is_empty())
                && i["background"].is_string()
                && i["remediation"].is_string()
                && i["references"].is_array()
        }));
        assert!(
            passive
                .iter()
                .any(|i| !i["background"].as_str().unwrap_or_default().is_empty())
        );
        let first = items
            .iter()
            .find(|i| i["id"] == rules[0].id.as_str())
            .expect("listed");
        assert_eq!(first["disabled"], true);
        let active: Vec<&Value> = items.iter().filter(|i| i["kind"] == "active").collect();
        assert_eq!(active.len(), kage_scan::ACTIVE_CHECKS.len());
        for (item, check) in active.iter().zip(kage_scan::ACTIVE_CHECKS) {
            let highest = rules
                .iter()
                .filter(|r| check.rules.contains(&r.id.as_str()))
                .map(|r| r.severity)
                .max()
                .map_or("", kage_scan::Severity::as_str);
            assert_eq!(item["severity"], highest, "{}", check.name);
            assert_eq!(item["background"], "");
        }
    }

    #[test]
    fn filed_findings_take_the_policy_severity() {
        let p = ScanPolicy::build(&PolicyConfig {
            disabled: vec!["sqli".to_owned()],
            filters: vec![filter("xss", "", "low")],
            ..PolicyConfig::default()
        })
        .expect("valid policy");
        let sqli = || issue("sqli-error", "https://a.test/");
        assert!(through_policy(&p, sqli(), Some("sqli"), false).is_none());
        let kept = through_policy(&p, sqli(), Some("sqli"), true).expect("bypassed");
        assert_eq!(kept.severity, "medium");
        let xss = through_policy(
            &p,
            issue("xss-reflected", "https://a.test/"),
            Some("xss"),
            false,
        )
        .expect("kept");
        assert_eq!(xss.severity, "low");
    }

    #[test]
    fn edit_scan_serializes_concurrent_edits_without_losing_updates() {
        let dir = std::env::temp_dir().join(format!("kage-edit-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cfg = Arc::new(crate::config::ConfigFile::load(dir.join("kage.toml"), None));
        let lock = Arc::new(std::sync::Mutex::new(()));
        let policy = Arc::new(RwLock::new(Arc::new(ScanPolicy::default())));

        let handles: Vec<_> = (0..8)
            .map(|i| {
                let (cfg, lock, policy) =
                    (Arc::clone(&cfg), Arc::clone(&lock), Arc::clone(&policy));
                std::thread::spawn(move || {
                    edit_scan_with(&lock, &cfg, &policy, |s| {
                        s.disabled.push(format!("rule-{i}"));
                        s.filters.push(filter(&format!("filt-{i}"), "", "low"));
                        Ok(())
                    })
                    .expect("edit_scan");
                })
            })
            .collect();
        for h in handles {
            h.join().expect("thread");
        }

        let scan = cfg.get().scan.policy;
        assert_eq!(
            scan.disabled.len(),
            8,
            "all disabled rules kept: {:?}",
            scan.disabled
        );
        assert_eq!(
            scan.filters.len(),
            8,
            "all filters kept: {:?}",
            scan.filters
        );
        let active = Arc::clone(&policy.read().expect("policy"));
        for i in 0..8 {
            assert!(
                active.disabled(&format!("rule-{i}")),
                "rule-{i} must be disabled in installed policy"
            );
            let filtered = through_policy(
                &active,
                issue(&format!("filt-{i}"), "https://a.test/"),
                None,
                false,
            )
            .expect("kept");
            assert_eq!(filtered.severity, "low");
        }

        // An invalid filter must leave both config and installed policy untouched.
        let err = edit_scan_with(&lock, &cfg, &policy, |s| {
            s.disabled.push("rule-bad".to_owned());
            s.filters.push(filter("*", "(", "drop"));
            Ok(())
        })
        .expect_err("invalid regex");
        assert_eq!(err.code, "usage");
        assert!(
            !cfg.get()
                .scan
                .policy
                .disabled
                .contains(&"rule-bad".to_owned())
        );
        assert!(!policy.read().expect("policy").disabled("rule-bad"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue_add_confidence_validation_and_scan_filter_rm_metadata() {
        let mut r = Registry::new();
        register(&mut r);

        let rm = r.get("scan.filter_rm").expect("scan.filter_rm");
        assert!(rm.destructive);
        assert!(!rm.idempotent, "positional index removal is not idempotent");

        let add = r.get("issue.add").expect("issue.add");
        let err = add
            .check_args(&json!({"title": "xss", "confidence": "bogus"}))
            .expect_err("invalid confidence rejected by enum_values");
        assert_eq!(err.code, "usage");
        assert!(
            add.check_args(&json!({"title": "xss", "confidence": "Firm"}))
                .is_ok()
        );
        assert!(add.check_args(&json!({"title": "xss"})).is_ok());

        assert_eq!(
            confidence_arg(&Args::new("issue.add", &json!({}))).expect("default"),
            None
        );
        assert_eq!(
            confidence_arg(&Args::new("issue.add", &json!({"confidence": " Certain "})))
                .expect("trimmed + lowercased"),
            Some("certain".to_owned())
        );
        assert_eq!(
            confidence_arg(&Args::new("issue.add", &json!({"confidence": "high"})))
                .expect_err("invalid")
                .code,
            "usage"
        );
    }

    #[tokio::test]
    async fn issue_ls_sets_more_when_truncated() {
        let td = super::super::http::test_support::TestDaemon::new("issue-ls-more");
        for i in 0..3 {
            td.call(
                "issue.add",
                json!({"title": format!("finding {i}"), "severity": "low"}),
            )
            .await
            .expect("add issue");
        }
        let cut = td
            .call("issue.ls", json!({"limit": 2}))
            .await
            .expect("issue.ls cut");
        assert_eq!(cut["items"].as_array().expect("items").len(), 2);
        assert_eq!(cut["meta"]["shown"], json!(2));
        assert_eq!(cut["meta"]["more"], json!(true));

        let exact = td
            .call("issue.ls", json!({"limit": 3}))
            .await
            .expect("issue.ls exact");
        assert_eq!(exact["items"].as_array().expect("items").len(), 3);
        assert_eq!(exact["meta"]["shown"], json!(3));
        assert!(exact["meta"].get("more").is_none(), "{exact}");
    }

    #[tokio::test]
    async fn scan_filter_rm_hint_names_filter_ls() {
        let td = super::super::http::test_support::TestDaemon::new("scan-filter-rm-hint");
        let err = td
            .call("scan.filter_rm", json!({"index": 999}))
            .await
            .expect_err("missing filter");
        assert_eq!(err.code, "not_found");
        assert_eq!(err.hint, "kage scan filter ls");
    }
}

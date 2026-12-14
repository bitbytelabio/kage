//! `issue.*`: findings from the live passive scan, active checks, the authz matrix and agents;
//! plus the passive scanner the pump feeds with new exchanges.

use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use kage_proxy::{IssueQuery, IssueRow, NewIssue, severity_rank};
use kage_scan::{ScanInput, Scanner};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind, fence};
use serde_json::{Value, json};

use super::blocking;
use crate::config::{AlertFilter, ScanConfig};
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

/// The compiled `[scan]` policy every finding passes through before it is filed.
#[derive(Debug, Default)]
pub(crate) struct ScanPolicy {
    disabled: HashSet<String>,
    /// (rule or `*`, URL regex, action) in order.
    filters: Vec<(String, Option<regex::Regex>, String)>,
}

/// Actions an alert filter takes.
const FILTER_ACTIONS: &[&str] = &["drop", "info", "low", "medium", "high", "critical"];

impl ScanPolicy {
    pub(crate) fn build(c: &ScanConfig) -> Result<Self, CallError> {
        let mut filters = Vec::with_capacity(c.filters.len());
        for (i, f) in c.filters.iter().enumerate() {
            if !FILTER_ACTIONS.contains(&f.action.as_str()) {
                return Err(CallError::usage(format!(
                    "scan filter {i}: action must be one of {FILTER_ACTIONS:?}"
                )));
            }
            let re = if f.url.is_empty() {
                None
            } else {
                Some(
                    regex::RegexBuilder::new(&f.url)
                        .size_limit(1 << 20)
                        .build()
                        .map_err(|e| CallError::usage(format!("scan filter {i}: url: {e}")))?,
                )
            };
            let rule = if f.rule.is_empty() {
                "*".to_owned()
            } else {
                f.rule.clone()
            };
            filters.push((rule, re, f.action.clone()));
        }
        Ok(Self {
            disabled: c.disabled.iter().cloned().collect(),
            filters,
        })
    }

    /// The finding as it is filed, or `None` when the policy drops it. A rule id matches the
    /// finding's rule or the active `check` that filed it. `bypass_disabled` files even a
    /// disabled rule's finding (an agent filed it on purpose).
    fn apply(
        &self,
        mut ni: NewIssue,
        check: Option<&str>,
        bypass_disabled: bool,
    ) -> Option<NewIssue> {
        let names = |r: &str| r == ni.rule || check == Some(r);
        if !bypass_disabled && self.disabled.iter().any(|r| names(r)) {
            return None;
        }
        let hit = self.filters.iter().find(|(rule, re, _)| {
            (rule == "*" || names(rule)) && re.as_ref().is_none_or(|re| re.is_match(&ni.url))
        });
        match hit {
            Some((_, _, action)) if action == "drop" => None,
            Some((_, _, action)) => {
                ni.severity.clone_from(action);
                Some(ni)
            }
            None => Some(ni),
        }
    }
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
    match policy.apply(ni, check, false) {
        Some(ni) => d.traffic.issue_add(&ni),
        None => Ok(None),
    }
}

/// Whether a finding of confidence `c` is below the project's `scan.threshold`.
pub(crate) fn below_threshold(d: &Daemon, c: kage_scan::Confidence) -> bool {
    c < kage_scan::Confidence::parse(&d.config.get().scan.threshold)
        .unwrap_or(kage_scan::Confidence::Tentative)
}

/// Rebuilds the policy from `kage.toml` (after an edit of `[scan]`).
pub(crate) fn reload_policy(d: &Daemon) -> Result<(), CallError> {
    let p = ScanPolicy::build(&d.config.get().scan)?;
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
        let policy = ScanPolicy::build(scan).unwrap_or_else(|e| {
            warnings.push(format!("kage.toml [scan]: {}; policy ignored", e.message));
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
    let h = Handle::id_of(raw, Kind::Issue).map_err(|e| CallError::usage(e.to_string()))?;
    h.id.parse()
        .map_err(|_| CallError::usage(format!("bad issue id {raw:?}")))
}

const STATES: &[&str] = &["new", "confirmed", "false_positive", "fixed", "reported"];
const SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];

/// Saves an edit of `[scan]` once the policy it makes compiles, then installs it.
fn edit_scan(
    d: &Daemon,
    f: impl FnOnce(&mut ScanConfig) -> Result<(), CallError>,
) -> Result<ScanConfig, CallError> {
    edit_scan_with(&d.scan_lock, &d.config, &d.passive.policy, f)
}

fn edit_scan_with(
    lock: &std::sync::Mutex<()>,
    config: &crate::config::ConfigFile,
    policy_slot: &RwLock<Arc<ScanPolicy>>,
    f: impl FnOnce(&mut ScanConfig) -> Result<(), CallError>,
) -> Result<ScanConfig, CallError> {
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut policy = None;
    let saved = config.update(|c| {
        f(&mut c.scan)?;
        policy = Some(ScanPolicy::build(&c.scan)?);
        Ok(())
    })?;
    if let Some(p) = policy {
        *policy_slot.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(p);
    }
    Ok(saved.scan)
}

fn filters_json(s: &ScanConfig) -> Value {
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
            .doc("The passive rules (built-in and <data>/scan/*.rhai) and built-in active checks, with whether the scan policy disables them: {id, name, severity, confidence, cwe, kind, background, remediation, references, disabled}; active checks add scope (exchange, or host: once per origin per job) and the issue rules they file, and take the highest severity of those rules (\"\" when none is a known rule).")
            .returns("map"),
        |cx: Cx, _v| {
            blocking(cx, move |cx| {
                let disabled: HashSet<String> = cx.d.config.raw().scan.disabled.into_iter().collect();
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
                    "Files findings of a rule again (removes it from kage.toml [scan] disabled)."
                } else {
                    "Stops filing findings of a rule (passive rule id, active issue rule id or check name), project-wide in kage.toml [scan] disabled. Agent-filed issues (issue.add) are never dropped. Unknown ids are kept (scripts may load later): `known` says whether it exists now."
                })
                .arg("id", "string", "rule id (see scan.rules)")
                .returns("map"),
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
            .doc("Adds an alert filter (kage.toml [scan] filters): findings of `rule` (or * for any) whose URL matches `url` are dropped (action drop) or get that severity. The first matching filter wins; agent-filed issues are filtered too.")
            .arg("rule", "string", "rule id or *")
            .arg("action", "string", "drop, info, low, medium, high or critical")
            .opts(&[("url", "string", "regex over the finding's URL (default any)")])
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
            .doc("Removes the alert filter at `index` (see scan.filter_ls).")
            .arg("index", "int", "filter index")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("scan.filter_rm", &v);
                let i = a.i64_or("index", -1)?;
                let saved = edit_scan(&cx.d, |s| {
                    let i = usize::try_from(i)
                        .ok()
                        .filter(|i| *i < s.filters.len())
                        .ok_or_else(|| CallError::not_found(format!("no filter {i}")))?;
                    s.filters.remove(i);
                    Ok(())
                })?;
                Ok(filters_json(&saved))
            })
        },
    );
    r.register(
        FnDesc::new("scan.filter_ls", Effect::Reads)
            .doc("The alert filters in order, with the disabled rules, strength and threshold of the scan policy.")
            .returns("map"),
        |cx: Cx, _v| async move {
            let s = cx.d.config.get().scan;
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
            .doc("Findings, most severe first: live passive scan, active checks, authz matrix and agent-filed. Out-of-scope hosts are hidden unless scope=all.")
            .returns("map")
            .opts(&[
                ("host", "string", "host"),
                ("severity", "string", "at least: info, low, medium, high, critical"),
                ("state", "string", "new, confirmed, false_positive, fixed, reported; or open (filter only: not false_positive or fixed)"),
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
            ])
            .enum_values("confidence", CONFIDENCES),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("issue.add", &v);
                let sev = a.str_or("severity", "medium").to_ascii_lowercase();
                if !SEVERITIES.contains(&sev.as_str()) {
                    return Err(CallError::usage(format!("severity must be one of {SEVERITIES:?}")));
                }
                let confidence = confidence_arg(&a)?.unwrap_or_else(|| "firm".to_owned());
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
                let Some(ni) = policy.apply(ni, None, true) else {
                    return Ok(json!({"dropped": true, "reason": "a scan filter (scan.filter_ls) drops it"}));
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
            .idempotent()
            .doc("Triage: sets state (new, confirmed, false_positive, fixed, reported), severity, confidence (certain, firm, tentative) and/or a note; emits issue-set.")
            .arg("id", "string", "issue id or handle")
            .returns("map")
            .opts(&[("state", "string", "triage state"), ("severity", "string", "severity"), ("confidence", "string", "certain, firm or tentative"), ("note", "string", "note")]),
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
                let conf = confidence_arg(&a)?;
                if !cx.d.traffic.issue_set(id, state.as_deref(), sev.as_deref(), conf.as_deref(), a.text("note").as_deref()).map_err(proxy_err)? {
                    return Err(CallError::not_found(format!("no issue {id}")));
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
        return Err(CallError::usage(format!(
            "confidence must be one of {CONFIDENCES:?}"
        )));
    }
    Ok(Some(c))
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
    fn disabled_rules_drop_unless_bypassed() {
        let p = ScanPolicy::build(&ScanConfig {
            disabled: vec!["csp".to_owned()],
            ..ScanConfig::default()
        })
        .expect("valid policy");
        assert!(
            p.apply(issue("csp", "https://a.test/"), None, false)
                .is_none()
        );
        assert!(
            p.apply(issue("csp", "https://a.test/"), None, true)
                .is_some()
        );
        assert!(
            p.apply(issue("hsts", "https://a.test/"), None, false)
                .is_some()
        );
    }

    #[test]
    fn active_check_names_disable_and_filter_their_findings() {
        let p = ScanPolicy::build(&ScanConfig {
            disabled: vec!["sqli".to_owned()],
            filters: vec![filter("xss", "", "low")],
            ..ScanConfig::default()
        })
        .expect("valid policy");
        assert!(
            p.apply(issue("sqli-error", "https://a.test/"), Some("sqli"), false)
                .is_none()
        );
        let xss = p
            .apply(
                issue("xss-reflected", "https://a.test/"),
                Some("xss"),
                false,
            )
            .expect("kept");
        assert_eq!(xss.severity, "low");
    }

    #[test]
    fn first_matching_filter_wins() {
        let p = ScanPolicy::build(&ScanConfig {
            filters: vec![
                filter("*", "^https://cdn\\.", "drop"),
                filter("csp", "", "high"),
                filter("*", "", "info"),
            ],
            ..ScanConfig::default()
        })
        .expect("valid policy");
        assert!(
            p.apply(issue("csp", "https://cdn.test/x"), None, false)
                .is_none()
        );
        let csp = p
            .apply(issue("csp", "https://a.test/"), None, false)
            .expect("kept");
        assert_eq!(csp.severity, "high");
        let other = p
            .apply(issue("hsts", "https://a.test/"), None, false)
            .expect("kept");
        assert_eq!(other.severity, "info");
    }

    #[test]
    fn bad_filters_are_refused_with_their_index() {
        let bad_re = ScanPolicy::build(&ScanConfig {
            filters: vec![filter("*", "", "drop"), filter("*", "(", "drop")],
            ..ScanConfig::default()
        })
        .expect_err("unbalanced regex");
        assert!(bad_re.message.contains("filter 1"), "{}", bad_re.message);
        let bad_action = ScanPolicy::build(&ScanConfig {
            filters: vec![filter("*", "", "nuke")],
            ..ScanConfig::default()
        });
        assert!(bad_action.is_err());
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

        let scan = cfg.get().scan;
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
                active
                    .apply(issue(&format!("rule-{i}"), "https://a.test/"), None, false)
                    .is_none(),
                "rule-{i} must be disabled in installed policy"
            );
            let filtered = active
                .apply(issue(&format!("filt-{i}"), "https://a.test/"), None, false)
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
        assert!(!cfg.get().scan.disabled.contains(&"rule-bad".to_owned()));
        assert!(
            policy
                .read()
                .expect("policy")
                .apply(issue("rule-bad", "https://a.test/"), None, false)
                .is_some()
        );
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
}

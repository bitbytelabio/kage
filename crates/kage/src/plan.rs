//! `kage plan run|check FILE.yaml`: a declarative CI plan run through kaged.
//!
//! ```yaml
//! scope: { include: [rule…], exclude: [rule…], enforce: bool }   # all optional
//! personas: { <key>: { <persona.set options> } }
//! import: [ { spec | har | burp | mitm: path, <that import.* function's options> } ]
//! jobs:                                                           # in order, each waited for
//!   - { kind: crawl|scan|intruder|ws_intruder|sequencer|script|authz, opts: { … } }
//! report: { <issue.report options: format (sarif, json, md, html, pdf), out, browser (pdf), host, severity, state, source, scope, fp> }
//! fail_on: high      # info|low|medium|high|critical|none (default high)
//! timeout: 30m       # whole-plan deadline (default 60m)
//! ```
//!
//! Relative paths (options typed `path`) resolve against the plan file's directory. Progress
//! goes to stderr; stdout gets one JSON summary `{jobs, report, failed}`.
//!
//! Exit codes: 0 ok; 1 a finding at or above `fail_on` (in scope) or a failed job; 2 a bad
//! plan; 8 the deadline passed. A failing call keeps its own code (2 usage, 3 not found,
//! 4 kaged unavailable or refused, …).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kage_rpc::{RpcError, exit};
use kage_script::FnDesc;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::client;
use crate::output::{self, Fmt};

#[derive(clap::Subcommand)]
pub(crate) enum PlanCmd {
    /// Run a plan: scope, personas, imports, jobs (each waited for), report, then exit 1 when
    /// a finding at or above fail_on exists.
    Run { file: PathBuf },
    /// Parse a plan and check every call's arguments against the API, without kaged.
    Check { file: PathBuf },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    #[serde(default)]
    scope: Option<ScopeSpec>,
    #[serde(default)]
    personas: BTreeMap<String, Map<String, Value>>,
    #[serde(default)]
    import: Vec<Map<String, Value>>,
    #[serde(default)]
    jobs: Vec<JobSpec>,
    #[serde(default)]
    report: Option<Map<String, Value>>,
    #[serde(default)]
    fail_on: Option<String>,
    #[serde(default)]
    timeout: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ScopeSpec {
    #[serde(default)]
    include: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    enforce: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobSpec {
    kind: String,
    #[serde(default)]
    opts: Map<String, Value>,
}

const FAIL_ON: &[&str] = &["info", "low", "medium", "high", "critical", "none"];
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60 * 60);
const MAX_TIMEOUT_SECS: u64 = 30 * 24 * 60 * 60;

/// One daemon call of a plan, in order.
struct Call {
    func: &'static str,
    args: Value,
}

/// A loaded plan: its calls (job starts included) and run settings.
struct Loaded {
    calls: Vec<Call>,
    fail_on: String,
    timeout: Duration,
    report: bool,
}

fn bad(msg: impl Into<String>) -> RpcError {
    RpcError::new("usage", msg, exit::USAGE)
}

fn desc(name: &str) -> Result<&'static FnDesc, RpcError> {
    kage_daemon::functions()
        .iter()
        .find(|d| d.name == name)
        .ok_or_else(|| bad(format!("{name} is not registered")))
}

/// `30m`, `2h`, `90s` or plain seconds (capped at 30 days).
fn parse_timeout(s: &str) -> Result<Duration, RpcError> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num
        .parse()
        .map_err(|_| bad(format!("timeout {s:?}: use 90s, 30m or 2h")))?;
    let mul = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return Err(bad(format!("timeout {s:?}: use 90s, 30m or 2h"))),
    };
    let secs = n
        .checked_mul(mul)
        .filter(|&secs| secs <= MAX_TIMEOUT_SECS)
        .ok_or_else(|| bad(format!("timeout {s:?} exceeds maximum (30d)")))?;
    Ok(Duration::from_secs(secs))
}

/// `args` with every relative value of a `path`-typed parameter joined onto `dir`.
fn resolve_paths(d: &FnDesc, mut args: Value, dir: &Path) -> Value {
    // A remote kaged resolves paths in its own project.
    if client::remote().is_some() {
        return args;
    }
    let Some(map) = args.as_object_mut() else {
        return args;
    };
    let path_keys = d
        .params
        .iter()
        .filter(|p| p.ty == "path")
        .map(|p| p.name)
        .chain(
            d.options
                .iter()
                .filter(|(_, t, _)| *t == "path")
                .map(|(k, _, _)| *k),
        );
    for k in path_keys {
        if let Some(Value::String(p)) = map.get_mut(k)
            && Path::new(p.as_str()).is_relative()
        {
            *p = dir.join(&*p).display().to_string();
        }
    }
    args
}

/// Parses `file` and checks every call it makes against the API.
fn load(file: &Path) -> Result<Loaded, RpcError> {
    let raw =
        std::fs::read_to_string(file).map_err(|e| bad(format!("read {}: {e}", file.display())))?;
    let plan: Plan =
        serde_norway::from_str(&raw).map_err(|e| bad(format!("{}: {e}", file.display())))?;
    let dir = file
        .canonicalize()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    let fail_on = plan.fail_on.unwrap_or_else(|| "high".to_owned());
    if !FAIL_ON.contains(&fail_on.as_str()) {
        return Err(bad(format!(
            "fail_on must be one of {FAIL_ON:?}, got {fail_on:?}"
        )));
    }
    let timeout = match &plan.timeout {
        Some(t) => parse_timeout(t)?,
        None => DEFAULT_TIMEOUT,
    };
    let mut calls = Vec::new();
    let mut push = |func: &'static str, args: Value| -> Result<(), RpcError> {
        let d = desc(func)?;
        let args = resolve_paths(d, args, &dir);
        d.check_args(&args)
            .map_err(|e| bad(e.message).with_hint(e.hint))?;
        calls.push(Call { func, args });
        Ok(())
    };
    let scope = plan.scope.unwrap_or_default();
    for rule in &scope.include {
        push("scope.add", json!({"rule": rule}))?;
    }
    for rule in &scope.exclude {
        push("scope.add", json!({"rule": rule, "exclude": true}))?;
    }
    if let Some(on) = scope.enforce {
        push("scope.enforce", json!({"on": on}))?;
    }
    for (key, opts) in plan.personas {
        let mut args = opts;
        args.insert("key".into(), json!(key));
        push("persona.set", Value::Object(args))?;
    }
    for mut i in plan.import {
        let given: Vec<(&str, Value)> = [
            ("spec", "import.spec"),
            ("har", "import.har"),
            ("burp", "import.burp"),
            ("mitm", "import.mitm"),
        ]
        .into_iter()
        .filter_map(|(k, f)| i.remove(k).map(|v| (f, v)))
        .collect();
        let [(func, file)] = <[_; 1]>::try_from(given)
            .map_err(|_| bad("import entry needs exactly one of spec, har, burp or mitm"))?;
        i.insert("file".into(), file);
        push(func, Value::Object(i))?;
    }
    // `authz_live` never finishes on its own, so a plan would wait on it forever.
    let kinds: Vec<&str> = desc("job.start")?
        .enums
        .iter()
        .find(|(k, _)| *k == "kind")
        .map(|(_, v)| *v)
        .unwrap_or_default()
        .iter()
        .copied()
        .filter(|k| *k != "authz_live")
        .collect();
    for j in plan.jobs {
        if j.kind == "authz_live" {
            return Err(bad(
                "job kind authz_live runs until cancelled; plans need jobs that finish",
            ));
        }
        if !kinds.contains(&j.kind.as_str()) {
            return Err(bad(format!(
                "job kind must be one of {kinds:?}, got {:?}",
                j.kind
            )));
        }
        let mut args = j.opts;
        args.insert("kind".into(), json!(j.kind));
        push("job.start", Value::Object(args))?;
    }
    let report = plan.report.is_some();
    if let Some(r) = plan.report {
        push("issue.report", Value::Object(r))?;
    }
    if fail_on != "none" {
        push(
            "issue.ls",
            // Triaged-away findings (false positives, fixed) do not fail a plan.
            json!({"severity": fail_on, "scope": "in", "state": "open", "limit": 1}),
        )?;
    }
    Ok(Loaded {
        calls,
        fail_on,
        timeout,
        report,
    })
}

/// The idempotency key of plan step `step` under the invocation's key `base` (`""`: none).
fn step_key(base: Option<&str>, step: usize) -> String {
    base.map(|b| format!("{b}:{step}")).unwrap_or_default()
}

/// Validates a plan file without connecting to kaged or creating a data directory.
pub(crate) fn check(file: &Path) -> Result<u8, RpcError> {
    let l = load(file)?;
    output::value(
        Fmt::Json,
        &json!({"ok": true, "calls": l.calls.iter().map(|c| c.func).collect::<Vec<_>>()}),
    );
    Ok(exit::OK)
}

/// Checks whether the plan's overall deadline has already elapsed before dispatching `func`.
fn check_deadline(deadline: Instant, func: &str) -> Result<(), RpcError> {
    if Instant::now() >= deadline {
        eprintln!("plan: deadline passed before {func}");
        return Err(RpcError::new(
            "cancelled",
            format!("plan deadline passed before {func}"),
            exit::CANCELLED,
        ));
    }
    Ok(())
}

pub(crate) async fn run(data: &Path, session: String, cmd: PlanCmd) -> Result<u8, RpcError> {
    let file = match cmd {
        PlanCmd::Check { file } => return check(&file),
        PlanCmd::Run { file } => file,
    };
    let plan = load(&file)?;
    let deadline = Instant::now()
        .checked_add(plan.timeout)
        .ok_or_else(|| bad("plan timeout overflows clock"))?;
    let mut c = client::connect(data, session, true).await?;
    let mut jobs = Vec::new();
    let mut report = Value::Null;
    let mut failed = false;
    // Each step its own key (`<key>:<step>`): one key for every call would answer each step
    // with the first step's stored result. Polls carry none.
    let base = client::idempotency_key();
    for (i, call) in plan.calls.into_iter().enumerate() {
        check_deadline(deadline, call.func)?;
        let key = step_key(base, i);
        match call.func {
            "job.start" => {
                let kind = call.args["kind"].as_str().unwrap_or_default().to_owned();
                let started = c.call_idempotent("job.start", call.args, key).await?;
                let job = started["job"].as_str().unwrap_or_default().to_owned();
                eprintln!("plan: {kind} {job} started");
                let done = loop {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        let _ = c
                            .call_idempotent("job.cancel", json!({"job": job}), String::new())
                            .await;
                        eprintln!("plan: deadline passed, {job} cancelled");
                        return Err(RpcError::new(
                            "cancelled",
                            format!("plan deadline passed while {kind} {job} ran"),
                            exit::CANCELLED,
                        ));
                    }
                    let secs = left.as_secs().clamp(1, 50);
                    let v = c
                        .call_idempotent(
                            "job.wait",
                            json!({"job": job, "timeout": secs}),
                            String::new(),
                        )
                        .await?;
                    if v.get("pending").and_then(Value::as_bool) != Some(true) {
                        break v;
                    }
                };
                let state = done["state"].as_str().unwrap_or_default();
                eprintln!("plan: {kind} {job} {state}");
                // Anything but a clean finish (partial, failed, cancelled, interrupted) fails CI.
                failed |= state != "done";
                jobs.push(json!({"id": job, "kind": kind, "state": state, "error": done["error"]}));
            }
            "issue.report" => {
                report = c.call_idempotent(call.func, call.args, key).await?;
                eprintln!("plan: report written");
            }
            "issue.ls" => {
                let v = c.call_idempotent(call.func, call.args, key).await?;
                let found = v["items"].as_array().is_some_and(|a| !a.is_empty());
                if found {
                    eprintln!("plan: findings at or above {} in scope", plan.fail_on);
                }
                failed |= found;
            }
            func => {
                c.call_idempotent(func, call.args, key).await?;
                eprintln!("plan: {func} ok");
            }
        }
    }
    if !plan.report {
        report = Value::Null;
    }
    output::value(
        Fmt::Json,
        &json!({"jobs": jobs, "report": report, "failed": failed}),
    );
    Ok(if failed { exit::RUNTIME } else { exit::OK })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeouts_parse() {
        assert_eq!(parse_timeout("0s").unwrap(), Duration::ZERO);
        assert_eq!(parse_timeout("90").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_timeout("30m").unwrap(), Duration::from_secs(1800));
        assert_eq!(parse_timeout("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(
            parse_timeout("720h").unwrap(),
            Duration::from_secs(MAX_TIMEOUT_SECS)
        );
        assert_eq!(parse_timeout("721h").unwrap_err().exit, exit::USAGE);
        assert_eq!(
            parse_timeout("999999999999999999h").unwrap_err().exit,
            exit::USAGE
        );
        assert!(parse_timeout("2d").is_err());
        assert!(parse_timeout("m").is_err());
    }

    #[test]
    fn expired_deadline_fails_before_dispatch() {
        let now = Instant::now();
        let err = check_deadline(now, "job.start").unwrap_err();
        assert_eq!(err.code, "cancelled");
        assert_eq!(err.exit, exit::CANCELLED);
        assert_eq!(err.message, "plan deadline passed before job.start");
        assert!(check_deadline(now + Duration::from_secs(60), "job.start").is_ok());
    }

    #[test]
    fn spec_options_pass_through_and_fail_on_counts_open_findings() {
        let dir = std::env::temp_dir().join(format!("kage-plan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("p.yaml");
        std::fs::write(
            &file,
            "import:\n  - { spec: api.yaml, base_url: \"https://api.t\", max: 5 }\nfail_on: medium\n",
        )
        .unwrap();
        let plan = load(&file).unwrap();
        let spec = plan.calls.iter().find(|c| c.func == "import.spec").unwrap();
        assert_eq!(spec.args["base_url"], "https://api.t");
        assert_eq!(spec.args["max"], 5);
        let fail = plan.calls.iter().find(|c| c.func == "issue.ls").unwrap();
        assert_eq!(fail.args["state"], "open");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn plan(name: &str, yaml: &str) -> Result<Loaded, RpcError> {
        let dir = std::env::temp_dir().join(format!("kage-plan-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("p.yaml");
        std::fs::write(&file, yaml).unwrap();
        let out = load(&file);
        std::fs::remove_dir_all(&dir).unwrap();
        out
    }

    #[test]
    fn report_import_and_job_kinds_follow_the_api() {
        let p = plan(
            "ok",
            "report: {format: md, host: a.test}\nimport: [{har: x.har, max: 5}]\njobs: [{kind: authz}]\n",
        )
        .unwrap();
        let r = p.calls.iter().find(|c| c.func == "issue.report").unwrap();
        assert_eq!(
            (r.args["format"].as_str(), r.args["host"].as_str()),
            (Some("md"), Some("a.test"))
        );
        let h = p.calls.iter().find(|c| c.func == "import.har").unwrap();
        assert!(h.args["file"].as_str().unwrap().ends_with("x.har"));
        assert_eq!(h.args["max"], 5);
        assert!(
            p.calls
                .iter()
                .any(|c| c.func == "job.start" && c.args["kind"] == "authz")
        );
        let e = plan("empty", "import: [{}]\n").err().unwrap();
        assert_eq!(
            e.message,
            "import entry needs exactly one of spec, har, burp or mitm"
        );
        let e = plan("kind", "jobs: [{kind: nope}]\n").err().unwrap();
        assert!(!e.message.contains("authz_live"), "{}", e.message);
        let e = plan("live", "jobs: [{kind: authz_live}]\n").err().unwrap();
        assert!(e.message.contains("authz_live"), "{}", e.message);
    }
}

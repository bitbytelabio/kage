//! `job.*` and `authz.matrix`: background Intruder attacks, active Rhai checks, script jobs
//! and the authorization matrix. Start returns a handle at once; rows stream into
//! `state.sqlite` and `job.wait` blocks ≤ 55 s (then `{pending: true}`, CLI exit 5).

use std::collections::HashSet;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use kage_intruder::{RunConfig, TableRow, TableSink};
use kage_proxy::{NewIssue, ReplayMode, WsReplayMessage, WsReplayRequest};
use kage_scan::Confidence;
use kage_script::engine::{ExecOptions, MAX_OPS_CEILING};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind};
use serde_json::{Value, json};

use super::http::{SendOpts, build_draft, diff_ids, send_draft};
use super::redirects::{raw_request, redirects_of};
use crate::daemon::{Cx, Daemon};
use crate::jobs::{self, ANOMALY_AT, Live, Resume, Row};

/// FUJIN's authz verdict threshold: a response this similar to the owner's is the same data.
pub(crate) const BYPASS_FROM: f64 = 0.85;
/// Default request cap of an Intruder job.
const DEFAULT_MAX_REQUESTS: i64 = 10_000;
/// Engine and script output lines an intruder job keeps (`result.log`); more are counted in
/// `result.log_dropped`.
const MAX_JOB_LOG: usize = 2000;
/// Longest an intruder run may take (and its default): `job.start intruder --timeout`.
const MAX_INTRUDER_SECS: u64 = 86_400;
/// Most Intruder positions one `offsets` list may name (templating and payload rows grow with
/// the count).
const MAX_OFFSETS: usize = 1024;

pub(super) fn job_id(raw: &str) -> Result<i64, CallError> {
    let h = Handle::id_of(raw, Kind::Job).map_err(|e| CallError::usage(e.to_string()))?;
    h.id.parse()
        .map_err(|_| CallError::usage(format!("bad job id {raw:?}")))
}

/// The resource pool a job sends through: its `pool` option (default `default`), which must exist.
pub(super) fn pool_of(cx: &Cx, a: &Args<'_>) -> Result<String, CallError> {
    let name = a.str_or("pool", "default");
    cx.d.pools.get(&name)?;
    Ok(name)
}

/// The send rate of a job: its `rps` option, at most the global `pacer.rps` (unless that is
/// 0, unpaced), else `pacer.rps`.
pub(super) fn rps(cx: &Cx, a: &Args<'_>) -> Result<f64, CallError> {
    let global = cx.d.config.get().pacer.rps.unwrap_or(10.0);
    let Some(job) = a.get("rps") else {
        return Ok(global);
    };
    let job = job
        .as_f64()
        .or_else(|| job.as_str().and_then(|s| s.trim().parse().ok()))
        .ok_or_else(|| CallError::usage("rps must be a number"))?;
    let job = crate::pacer::check_rps(job)?;
    Ok(if global > 0.0 {
        if job == 0.0 { global } else { job.min(global) }
    } else {
        job
    })
}

/// Separates the payloads of one request in the `combos` wordlist.
const COMBO_SEP: char = '\x1f';

fn marker_script(concurrency: i64, retries: i64) -> String {
    format!(
        r#"fn queue_requests(target, wordlists) {{
    let engine = request_engine(#{{endpoint: target.endpoint, concurrent_connections: {concurrency}, max_retries_per_request: {retries}, engine: "threaded"}});
    for w in wordlists.combos {{
        let p = w.split("\x1f");
        let i = p.shift();
        engine.queue(target.req, p, #{{label: i}});
    }}
}}
fn handle_response(req, interesting) {{
    table.add(req);
}}
"#
    )
}

/// Intruder rows hold the response as Latin-1 text: back to bytes, then read as UTF-8 so
/// patterns with non-ASCII characters match.
fn latin1_to_utf8(s: &str) -> String {
    let bytes: Vec<u8> = s
        .chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The `extra` of an intruder row: which `grep` patterns match the response, what each
/// `extract` pattern captures (group 1, else the whole match) and how many `redirects` were
/// followed; empty when none of them applies.
fn grep_extract(
    response: &str,
    grep: &[regex::Regex],
    extract: &[regex::Regex],
    redirects: usize,
) -> String {
    if grep.is_empty() && extract.is_empty() && redirects == 0 {
        return String::new();
    }
    let mut v = json!({});
    if redirects > 0 {
        v["redirects"] = json!(redirects);
    }
    if !grep.is_empty() {
        let hits: Vec<&str> = grep
            .iter()
            .filter(|r| r.is_match(response))
            .map(regex::Regex::as_str)
            .collect();
        v["grep"] = json!(hits);
    }
    if !extract.is_empty() {
        let got: Vec<String> = extract
            .iter()
            .map(|r| {
                r.captures(response)
                    .and_then(|c| c.get(1).or_else(|| c.get(0)))
                    .map(|m| m.as_str().chars().take(200).collect())
                    .unwrap_or_default()
            })
            .collect();
        v["extract"] = json!(got);
    }
    v.to_string()
}

/// Records an Intruder row as an exchange of the session with `origin`.
fn record_row(d: &Daemon, origin: &str, tag: &str, parent: &str, row: &TableRow) -> String {
    let Some(mut ex) = row.to_raw() else {
        return String::new();
    };
    ex.origin = origin.to_owned();
    ex.tag = tag.to_owned();
    ex.parent_id = parent.to_owned();
    match d.traffic.record_raw(ex) {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!("[jobs] failed to record {origin} row: {e}");
            String::new()
        }
    }
}

/// Feeds an Intruder run's responses to its pool: a 429/503 backs the host off for every
/// job in the pool.
fn pool_observer(
    d: &Arc<Daemon>,
    session: &str,
    pool: &Arc<crate::pools::Pool>,
) -> kage_intruder::OnResponse {
    let (d, session, pool) = (Arc::clone(d), session.to_owned(), Arc::clone(pool));
    Arc::new(move |host: &str, head: &[u8]| {
        let line = head.split(|&b| b == b'\n').next().unwrap_or_default();
        let status = String::from_utf8_lossy(line)
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let retry = crate::pools::retry_after_of(head);
        if let Some((wait, strikes)) = pool.observe(host, status, retry.as_deref()) {
            crate::pools::backoff_event(&d, &session, &pool.name, host, status, wait, strikes);
        }
    })
}

/// Ends a job with a `job` event summarising its rows.
pub(super) fn finish(d: &Daemon, id: i64, session: &str, state: &str, error: &str, result: Value) {
    d.jobs.finish(&d.state, id, state, error, &result);
    let (rows, anomalies) = jobs::ranked(&d.state, id).map_or((0, 0), |r| {
        (
            r.len(),
            r.iter().filter(|x| x.anomaly >= ANOMALY_AT).count(),
        )
    });
    let err = if error.is_empty() {
        String::new()
    } else {
        format!(" error={:?}", error.chars().take(120).collect::<String>())
    };
    d.events.emit(
        "job-done",
        session,
        &format!("kage://job/{id} {state} rows={rows} anomalies={anomalies}{err} (kage job rows {id} --sort anomaly)"),
        json!({"job": id, "state": state, "rows": rows, "anomalies": anomalies, "error": error}),
    );
}

fn start_intruder(cx: &Cx, a: &Args<'_>, resume: Option<Resume>) -> Result<Value, CallError> {
    let draft = build_draft(cx, a)?;
    let pool_name = pool_of(cx, a)?;
    let pool = cx.d.pools.get(&pool_name)?;
    let (mut request, endpoint) = raw_request(&draft)?;
    let payloads: Vec<String> = a.strings("payloads");
    let max = a.i64_or("max_requests", DEFAULT_MAX_REQUESTS)?.max(1);
    let mut combos: Vec<String> = Vec::new();
    let mut attack = String::new();
    // Markers that stand for a literal `%s` of the request: always filled with `%s`.
    let mut fixed: Vec<usize> = Vec::new();
    let script = match (a.str("script"), a.str("example")) {
        (Some(s), _) => s,
        (None, Some(name)) => kage_intruder::example(&name)
            .map_err(CallError::usage)?
            .to_owned(),
        (None, None) => {
            let at = positions(&request, a, "raw")?;
            // Tuples follow the request order.
            let originals;
            (originals, fixed) = at.template(&mut request);
            let tuples;
            (attack, tuples) = combo_tuples(cx, a, &at, &originals, &fixed, &payloads, max)?;
            for t in tuples {
                if t.iter().any(|p| p.contains(['\n', '\r', COMBO_SEP])) {
                    return Err(CallError::usage("payloads cannot contain CR, LF or \\x1f"));
                }
                combos.push(t.join(&COMBO_SEP.to_string()));
            }
            marker_script(
                a.i64_or("concurrency", 5)?
                    .clamp(1, 64)
                    .min(i64::try_from(pool.max_concurrent()).unwrap_or(64)),
                a.i64_or("retries", 3)?.clamp(0, 10),
            )
        }
    };
    let planned = match (combos.len(), payloads.len()) {
        (0, 0) => 0,
        (0, n) | (n, _) => (n as i64).min(max),
    };
    let grep: Vec<regex::Regex> = a
        .strings("grep")
        .iter()
        .map(|g| regex::Regex::new(g).map_err(|e| CallError::usage(format!("grep {g:?}: {e}"))))
        .collect::<Result<_, _>>()?;
    let extract: Vec<regex::Regex> = a
        .strings("extract")
        .iter()
        .map(|g| regex::Regex::new(g).map_err(|e| CallError::usage(format!("extract {g:?}: {e}"))))
        .collect::<Result<_, _>>()?;
    if let Some(r) = &resume
        && combos.is_empty()
    {
        return Err(CallError::usage(format!(
            "job {} runs an intruder script and cannot resume; job.restart starts it over",
            r.id
        )));
    }
    // Every argument is checked before the job row exists: a refused start leaves no job.
    let rate = rps(cx, a)?;
    let persona_key = a.str("persona");
    if let Some(key) = &persona_key
        && cx.d.traffic.sessions().snapshot(key).is_none()
    {
        return Err(CallError::not_found(format!("persona {key:?}")));
    }
    let max_ops = u64::try_from(a.i64_or("max_ops", MAX_OPS_CEILING as i64)?)
        .unwrap_or(MAX_OPS_CEILING)
        .clamp(1, MAX_OPS_CEILING);
    let max_duration = Duration::from_secs(
        u64::try_from(
            a.i64_or("timeout", MAX_INTRUDER_SECS as i64)?
                .clamp(1, MAX_INTRUDER_SECS as i64),
        )
        .unwrap_or(MAX_INTRUDER_SECS),
    );
    let redirects = redirects_of(cx, a, &endpoint)?;
    #[cfg(feature = "browser-fingerprint")]
    let fingerprint = intruder_fingerprint(cx, a, &draft.parent)?;
    #[cfg(not(feature = "browser-fingerprint"))]
    if super::http::fingerprint_arg(a)?.is_some() {
        return Err(CallError::usage(
            "fingerprint needs a kaged built with browser-fingerprint",
        ));
    }
    // Each followed hop is a request too: the cap grows with the hops allowed.
    let cap = max.saturating_mul(1 + redirects.as_ref().map_or(0, |r| i64::from(r.max)));
    let spec = json!({"from": draft.parent, "endpoint": endpoint, "attack": attack, "requests": combos.len(), "max_requests": max});
    let job = Resume::or_new(resume, || {
        cx.d.jobs.create(
            &cx.d.state,
            "intruder",
            &cx.s.id,
            &a.str_or("label", ""),
            planned,
            &spec,
            &pool_name,
        )
    })?;
    let (id, live) = (job.id, job.live);
    // Each combo carries its index as the row label; a resumed job skips the labels it has.
    let combos: String = combos
        .iter()
        .enumerate()
        .filter(|(i, _)| !job.done.contains(&i.to_string()))
        .map(|(i, c)| format!("{i}{COMBO_SEP}{c}\n"))
        .collect();
    let d = Arc::clone(&cx.d);
    let tag = cx.s.tag.clone();
    let session = cx.s.id.clone();
    let parent = draft.parent.clone();
    let sent = Arc::new(AtomicI64::new(job.done_count));
    // Why the run was stopped early (request cap or budget).
    let capped: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
    let sink: TableSink = {
        let d = Arc::clone(&d);
        Arc::new(move |row: &TableRow| {
            // Followed redirects: each hop is recorded, the later ones (and the final
            // response) as children of the first.
            let mut first = String::new();
            for hop in &row.hops {
                let x = record_row(
                    &d,
                    kage_proxy::origin::INTRUDER,
                    &tag,
                    if first.is_empty() { &parent } else { &first },
                    hop,
                );
                if first.is_empty() {
                    first = x;
                }
            }
            let x = record_row(
                &d,
                kage_proxy::origin::INTRUDER,
                &tag,
                if first.is_empty() { &parent } else { &first },
                row,
            );
            let extra = grep_extract(
                &latin1_to_utf8(row.response.as_deref().unwrap_or_default()),
                &grep,
                &extract,
                row.hops.len(),
            );
            jobs::add_row(
                &d.state,
                id,
                &Row {
                    words: row
                        .words
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| !fixed.contains(i))
                        .map(|(_, w)| w.as_str())
                        .collect::<Vec<_>>()
                        .join("/"),
                    label: row.label.clone(),
                    status: row.status,
                    length: row.length,
                    wc: row.word_count,
                    lc: row.line_count,
                    ttfb_us: row.ttfb_us,
                    error: row.error.clone().unwrap_or_default(),
                    exchange: x,
                    extra,
                },
            );
        })
    };
    let check = {
        let cancel = live.cancel.clone();
        let ctl = Arc::clone(&live.ctl);
        let (sent, capped) = (Arc::clone(&sent), Arc::clone(&capped));
        let cx3 = cx.clone();
        let rules = crate::egress::enforced_rules(cx);
        Arc::new(
            move |ep: &kage_intruder::Endpoint, req: &[u8]| -> Result<(), String> {
                // URL-prefix scope rules see each generated request (the dial gate sees only the
                // authority).
                if let Some(r) = &rules {
                    let urls =
                        crate::egress::raw_request_urls(ep.scheme.as_str(), &ep.authority(), req)
                            .ok_or(
                            "not an HTTP/1 request (or its pipelined requests cannot be framed)",
                        )?;
                    for u in &urls {
                        crate::egress::url_rule_ok(r, u)?;
                    }
                }
                ctl.gate_blocking()?;
                if sent.fetch_add(1, Ordering::Relaxed) >= cap {
                    let why = format!("stopped at max_requests {max}");
                    capped
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get_or_insert(why.clone());
                    cancel.cancel();
                    return Err(why);
                }
                // The session's request budget (budget.requests) covers job requests too.
                if let Err(e) = super::http::spend(&cx3, 1) {
                    capped
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get_or_insert(format!("stopped: {}", e.message));
                    cancel.cancel();
                    return Err(e.message);
                }
                Ok(())
            },
        )
    };
    let persona = persona_key.map(|key| {
        // Refreshes run as the job: its pool, pause and cancel.
        let mut pcx = cx.clone();
        pcx.job = Some(Arc::clone(&live.ctl));
        Arc::new(DaemonPersona {
            cx: pcx,
            key,
            rt: tokio::runtime::Handle::current(),
        }) as Arc<dyn kage_intruder::RunPersona>
    });
    let log_lines: Arc<std::sync::Mutex<(Vec<String>, usize)>> = Arc::default();
    let log: kage_intruder::LogSink = {
        let lines = Arc::clone(&log_lines);
        Arc::new(move |line: &str| {
            let mut g = lines.lock().unwrap_or_else(|e| e.into_inner());
            if g.0.len() < MAX_JOB_LOG {
                g.0.push(line.to_owned());
            } else {
                g.1 += 1;
            }
        })
    };
    let cfg = RunConfig {
        script,
        request: request.into_bytes(),
        endpoint,
        base_input: a.str_or("base_input", ""),
        log: Some(log),
        on_table_add: Some(sink),
        open_file: Some({
            let d = Arc::clone(&cx.d);
            Arc::new(move |path: &str| {
                crate::confine::open_confined(&d, path, "script file", false)
                    .map(|(_, f)| f)
                    .map_err(|e| e.message)
            })
        }),
        check_request: Some(check),
        persona,
        cancel: live.cancel.clone(),
        pause: Some(live.ctl.subscribe()),
        extra_wordlists: vec![
            ("payloads".to_owned(), Arc::from(payloads.join("\n"))),
            ("combos".to_owned(), Arc::from(combos)),
        ],
        tls_policy: Some((*cx.d.traffic.upstream_tls()).clone()),
        scope_gate: crate::egress::EgressGate::for_session(cx),
        redirects,
        on_response: Some(pool_observer(&d, &session, &pool)),
        slots: Some(Arc::new(PoolSlots {
            d: Arc::clone(&d),
            pool: Arc::clone(&pool),
            ctl: Arc::clone(&live.ctl),
            rate,
        })),
        upstream: Some({
            let t = Arc::clone(&cx.d.traffic);
            Arc::new(move |a: &str| t.upstream_for(a))
        }),
        upstream_tls: Some(cx.d.traffic.upstream_tls()),
        #[cfg(feature = "browser-fingerprint")]
        fingerprint,
        limits: kage_intruder::Limits {
            max_concurrent_connections: pool.max_concurrent(),
            max_operations: max_ops,
            max_expr_depth: 128,
            max_function_expr_depth: 64,
            max_randstr_len: 1 << 20,
            max_duration: Some(max_duration),
        },
        ..RunConfig::default()
    };
    let rt = tokio::runtime::Handle::current();
    let cancel = live.cancel.clone();
    let pairs = cx.d.mask_pairs(&cx.s);
    tokio::task::spawn_blocking(move || {
        let out = kage_intruder::run(cfg, rt);
        let n = sent.load(Ordering::Relaxed).min(cap);
        let (lines, dropped) =
            std::mem::take(&mut *log_lines.lock().unwrap_or_else(|e| e.into_inner()));
        // The stored row outlives the session's reveal setting: always masked.
        let mut result = json!({"sent": n, "log": lines, "log_dropped": dropped});
        crate::daemon::mask_json(&mut result, &pairs);
        let stopped = capped.lock().unwrap_or_else(|e| e.into_inner()).take();
        let (state, err) = match out {
            _ if stopped.is_some() => ("done", stopped.unwrap_or_default()),
            Ok(ref o) if o.timed_out => (
                "done",
                format!("stopped at its {}s time limit", max_duration.as_secs()),
            ),
            _ if cancel.is_cancelled() => ("cancelled", String::new()),
            Ok(o) => match o.script_error {
                Some(e) => ("failed", e.to_string()),
                None => ("done", String::new()),
            },
            Err(e) => ("failed", e.to_string()),
        };
        let err = crate::daemon::mask_text(&err, &pairs);
        finish(&d, id, &session, state, &err, result);
    });
    Ok(json!({"job": format!("kage://job/{id}"), "state": "running", "planned": planned}))
}

/// The TLS hello an intruder job presents: its `fingerprint` option, `source` (the browser
/// that made the base exchange `parent`) or `profile:<id>`.
#[cfg(feature = "browser-fingerprint")]
fn intruder_fingerprint(
    cx: &Cx,
    a: &Args<'_>,
    parent: &str,
) -> Result<Option<kage_engine::ClientFingerprint>, CallError> {
    let Some(f) = super::http::fingerprint_arg(a)? else {
        return Ok(None);
    };
    if let Some(id) = f.strip_prefix("profile:") {
        return kage_engine::profile_fingerprint(id)
            .map(Some)
            .ok_or_else(|| CallError::not_found(format!("unknown browser profile {id}")));
    }
    if parent.is_empty() {
        return Err(CallError::usage(
            "fingerprint source needs from (the exchange whose browser to mimic)",
        ));
    }
    cx.d.traffic
        .fingerprint_of(parent)
        .map_err(crate::util::proxy_err)?
        .map(Some)
        .ok_or_else(|| {
            CallError::not_found(format!(
                "exchange {parent} has no recorded client fingerprint"
            ))
        })
}

/// One response of a [`single_packet`] send.
pub(crate) struct PacketResult {
    /// Index of the request in the group.
    pub i: usize,
    /// Arrival rank (0 = first answered).
    pub order: usize,
    pub id: String,
    pub status: i64,
    pub length: i64,
    pub ms: i64,
    pub error: String,
}

fn single_packet_script(engine: &str, n: usize) -> String {
    let conns = if engine == "threaded" { n } else { 1 };
    format!(
        "fn queue_requests(t, w) {{ let e = request_engine(#{{endpoint: t.endpoint, engine: \"{engine}\", concurrent_connections: {conns}}}); let i = 0; for r in t.reqs {{ e.queue(r, [], #{{gate: \"g\", literal: true, label: `${{i}}`}}); i += 1; }} e.open_gate(\"g\"); }}\nfn handle_response(req, interesting) {{ table.add(req); }}"
    )
}

/// Sends `requests` (raw HTTP/1 texts, all to `endpoint`) behind one gate released at once:
/// the last frames of every request in one packet (`engine` http2 or http3) or the last byte
/// of each on its own connection (`threaded`). Each is recorded with origin `repeater`.
pub(crate) async fn single_packet(
    cx: &Cx,
    requests: Vec<String>,
    endpoint: String,
    engine: &str,
    persona: Option<String>,
    timeout: Duration,
) -> Result<Vec<PacketResult>, CallError> {
    let n = requests.len();
    let script = single_packet_script(engine, n);
    let results: Arc<std::sync::Mutex<Vec<PacketResult>>> = Arc::default();
    let sink: TableSink = {
        let (d, tag, results) = (Arc::clone(&cx.d), cx.s.tag.clone(), Arc::clone(&results));
        Arc::new(move |row: &TableRow| {
            let id = record_row(&d, kage_proxy::origin::REPEATER, &tag, "", row);
            let mut r = results.lock().unwrap_or_else(|e| e.into_inner());
            let order = r.len();
            r.push(PacketResult {
                i: row.label.parse().unwrap_or(order),
                order,
                id,
                status: row.status,
                length: row.length,
                ms: row.ttlb_us / 1000,
                error: row.error.clone().unwrap_or_default(),
            });
        })
    };
    let cancel = kage_intruder::CancellationToken::new();
    let check = {
        let cx3 = cx.clone();
        let rules = crate::egress::enforced_rules(cx);
        Arc::new(
            move |ep: &kage_intruder::Endpoint, req: &[u8]| -> Result<(), String> {
                if let Some(r) = &rules {
                    let urls =
                        crate::egress::raw_request_urls(ep.scheme.as_str(), &ep.authority(), req)
                            .ok_or("not an HTTP/1 request")?;
                    for u in &urls {
                        crate::egress::url_rule_ok(r, u)?;
                    }
                }
                super::http::spend(&cx3, 1).map_err(|e| e.message)
            },
        )
    };
    let persona = persona.map(|key| {
        Arc::new(DaemonPersona {
            cx: cx.clone(),
            key,
            rt: tokio::runtime::Handle::current(),
        }) as Arc<dyn kage_intruder::RunPersona>
    });
    let cfg = RunConfig {
        script,
        requests: requests.into_iter().map(String::into_bytes).collect(),
        endpoint,
        on_table_add: Some(sink),
        check_request: Some(check),
        persona,
        cancel,
        tls_policy: Some((*cx.d.traffic.upstream_tls()).clone()),
        scope_gate: crate::egress::EgressGate::for_session(cx),
        upstream: Some({
            let t = Arc::clone(&cx.d.traffic);
            Arc::new(move |a: &str| t.upstream_for(a))
        }),
        upstream_tls: Some(cx.d.traffic.upstream_tls()),
        limits: kage_intruder::Limits {
            max_concurrent_connections: n,
            max_operations: MAX_OPS_CEILING,
            max_expr_depth: 64,
            max_function_expr_depth: 32,
            max_randstr_len: 1 << 10,
            max_duration: Some(timeout),
        },
        ..RunConfig::default()
    };
    let rt = tokio::runtime::Handle::current();
    let out = tokio::task::spawn_blocking(move || kage_intruder::run(cfg, rt))
        .await
        .map_err(|e| CallError::runtime(format!("single packet: {e}")))?
        .map_err(|e| CallError::runtime(format!("single packet: {e}")))?;
    if let Some(e) = out.script_error {
        return Err(CallError::runtime(format!("single packet: {e}")));
    }
    if out.timed_out {
        return Err(CallError::runtime(format!(
            "single packet: timed out after {}s",
            timeout.as_secs()
        )));
    }
    let mut r = std::mem::take(&mut *results.lock().unwrap_or_else(|e| e.into_inner()));
    r.sort_by_key(|p| p.i);
    Ok(r)
}

/// The payload tuples of an intruder-style job, in template order: one payload set per
/// position (`sets`, or `payloads` for all), processed (`process`), combined per `attack`
/// (at most `max`), with `%s` at the `fixed` slots. Also returns the attack.
fn combo_tuples(
    cx: &Cx,
    a: &Args<'_>,
    at: &Positions,
    originals: &[String],
    fixed: &[usize],
    payloads: &[String],
    max: i64,
) -> Result<(String, Vec<Vec<String>>), CallError> {
    let mut sets: Vec<Vec<String>> = match a.get("sets") {
        Some(Value::Array(s)) => {
            let read = super::payloads::file_reader(&cx.d);
            s.iter()
                .map(|spec| super::payloads::set_of(spec, &read))
                .collect::<Result<_, _>>()?
        }
        Some(_) => return Err(CallError::usage("sets is an array of payload sets")),
        None if payloads.is_empty() => {
            return Err(CallError::usage(
                "pass --payloads (an array, or @file with one payload per line) or --sets",
            ));
        }
        None => vec![payloads.to_vec()],
    };
    let rules = super::payloads::rules(&a.strings("process"))?;
    for set in &mut sets {
        super::payloads::process_set(set, &rules)?;
    }
    // Per-set rules, in `sets` order, after the global ones.
    match a.get("set_process") {
        None | Some(Value::Null) => {}
        Some(Value::Array(lists)) => {
            if lists.len() > sets.len() {
                return Err(CallError::usage(format!(
                    "set_process has {} lists for {} sets",
                    lists.len(),
                    sets.len()
                )));
            }
            for (set, list) in sets.iter_mut().zip(lists) {
                let Some(list) = list.as_array() else {
                    return Err(CallError::usage(
                        "set_process is an array of arrays of processing rules",
                    ));
                };
                let specs: Vec<String> = list
                    .iter()
                    .map(|r| r.as_str().map(str::to_owned))
                    .collect::<Option<_>>()
                    .ok_or_else(|| CallError::usage("set_process rules are strings"))?;
                super::payloads::process_set(set, &super::payloads::rules(&specs)?)?;
            }
        }
        Some(_) => {
            return Err(CallError::usage(
                "set_process is an array of arrays of processing rules",
            ));
        }
    }
    let attack = a.str_or("attack", "sniper").to_ascii_lowercase();
    if matches!(attack.as_str(), "sniper" | "battering_ram" | "ram") && sets.len() != 1 {
        return Err(CallError::usage(format!(
            "{attack} takes 1 payload set, got {}",
            sets.len()
        )));
    }
    // Sets follow the positions as given (`positions` checked their count).
    if matches!(attack.as_str(), "pitchfork" | "cluster_bomb" | "cluster")
        && sets.len() > 1
        && sets.len() == at.given.len()
    {
        let mut by_position = std::mem::take(&mut sets);
        sets = at
            .given
            .iter()
            .map(|&i| std::mem::take(&mut by_position[i]))
            .collect();
    }
    let mut tuples = super::payloads::combos(
        &attack,
        originals,
        &sets,
        usize::try_from(max)
            .unwrap_or(usize::MAX)
            .min(super::payloads::MAX_COMBOS),
    )?;
    for t in &mut tuples {
        for &i in fixed {
            t.insert(i, "%s".to_owned());
        }
    }
    Ok((attack, tuples))
}

/// `template` with each `%s` replaced by the next of `words`, in order.
fn fill(template: &str, words: &[String]) -> String {
    let mut out =
        String::with_capacity(template.len() + words.iter().map(String::len).sum::<usize>());
    let mut words = words.iter();
    let mut rest = template;
    while let Some(at) = rest.find("%s") {
        out.push_str(&rest[..at]);
        match words.next() {
            Some(w) => out.push_str(w),
            None => out.push_str("%s"),
        }
        rest = &rest[at + 2..];
    }
    out.push_str(rest);
    out
}

/// A WebSocket Intruder job: for each payload combination, a fresh connection (the handshake
/// of `url`, `from`, set_header and persona) that sends the `prelude` frames, then `message`
/// with the payloads in its positions, and collects replies until idle. Each combination is
/// one row (label: its index) and one recorded exchange.
async fn start_ws_intruder(cx: &Cx, v: &Value, resume: Option<Resume>) -> Result<Value, CallError> {
    let a = Args::new("job.start", v);
    let raw_url = a.req_str("url")?;
    let mut message = a.req_text("message")?;
    let payloads: Vec<String> = a.strings("payloads");
    let max = a.i64_or("max_requests", DEFAULT_MAX_REQUESTS)?.max(1);
    let at = positions(&message, &a, "message")?;
    let (originals, fixed) = at.template(&mut message);
    let (attack, tuples) = combo_tuples(cx, &a, &at, &originals, &fixed, &payloads, max)?;
    let prelude: Vec<String> = match a.get("prelude") {
        None => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|p| p.as_str().map_or_else(|| p.to_string(), str::to_owned))
            .collect(),
        Some(Value::String(one)) => vec![one.clone()],
        Some(_) => return Err(CallError::usage("prelude is an array of text frames")),
    };
    if prelude.len() + 1 > kage_proxy::MAX_WS_REPLAY_MESSAGES {
        return Err(CallError::usage("prelude: too many frames"));
    }
    let idle_ms = a.i64_or("idle_ms", 1_000)?;
    if !(1..=30_000).contains(&idle_ms) {
        return Err(CallError::usage("idle_ms must be 1 to 30000"));
    }
    let concurrency = a.i64_or("concurrency", 4)?.clamp(1, 32);
    let grep: Vec<regex::Regex> = a
        .strings("grep")
        .iter()
        .map(|g| regex::Regex::new(g).map_err(|e| CallError::usage(format!("grep {g:?}: {e}"))))
        .collect::<Result<_, _>>()?;
    let extract: Vec<regex::Regex> = a
        .strings("extract")
        .iter()
        .map(|g| regex::Regex::new(g).map_err(|e| CallError::usage(format!("extract {g:?}: {e}"))))
        .collect::<Result<_, _>>()?;
    let (url, headers, parent) = super::ws::handshake_headers(cx, &a, &raw_url).await?;
    let http_url = super::ws::http_form(&url);
    crate::egress::check(cx, &http_url).await?;
    let host = url::Url::parse(&http_url)
        .map_err(|e| CallError::usage(format!("url: {e}")))?
        .host_str()
        .unwrap_or_default()
        .to_owned();
    let rate = rps(cx, &a)?;
    let pool_name = pool_of(cx, &a)?;
    let pool = cx.d.pools.get(&pool_name)?;
    let planned = tuples.len() as i64;
    let spec = json!({"url": url, "from": parent, "attack": attack, "requests": tuples.len(), "max_requests": max});
    let job = Resume::or_new(resume, || {
        cx.d.jobs.create(
            &cx.d.state,
            "ws_intruder",
            &cx.s.id,
            &a.str_or("label", ""),
            planned,
            &spec,
            &pool_name,
        )
    })?;
    let (id, live, done) = (job.id, job.live, job.done);
    let mut cx2 = cx.clone();
    cx2.job = Some(Arc::clone(&live.ctl));
    let resolve = crate::egress::EgressGate::for_session(cx).map(kage_intruder::gated_resolve);
    let shared = Arc::new(WsAttack {
        url,
        headers,
        parent,
        prelude,
        template: message,
        fixed,
        idle_ms: u64::try_from(idle_ms).unwrap_or(1_000),
        grep,
        extract,
        resolve,
        host,
        rate,
        pool,
    });
    tokio::spawn(async move {
        let d = Arc::clone(&cx2.d);
        let stopped: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
        let sem = Arc::new(tokio::sync::Semaphore::new(
            usize::try_from(concurrency).unwrap_or(4),
        ));
        let mut running = tokio::task::JoinSet::new();
        let mut sent = job.done_count;
        for (i, words) in tuples.into_iter().enumerate() {
            if done.contains(&i.to_string()) {
                continue;
            }
            if live.cancel.is_cancelled() {
                break;
            }
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                break;
            };
            sent += 1;
            let (cx3, at, stopped) = (cx2.clone(), Arc::clone(&shared), Arc::clone(&stopped));
            running.spawn(async move {
                let _permit = permit;
                at.attempt(&cx3, id, i, words, &stopped).await;
            });
            // Finished attempts free their results as they go.
            while running.try_join_next().is_some() {}
        }
        while running.join_next().await.is_some() {}
        let stop = stopped.lock().unwrap_or_else(|e| e.into_inner()).take();
        let (state, err) = match stop {
            Some(why) => ("done", why),
            None if live.cancel.is_cancelled() => ("cancelled", String::new()),
            None => ("done", String::new()),
        };
        let sid = cx2.s.id.clone();
        let _ = tokio::task::spawn_blocking(move || {
            finish(&d, id, &sid, state, &err, json!({"sent": sent}))
        })
        .await;
    });
    Ok(json!({"job": format!("kage://job/{id}"), "state": "running", "planned": planned}))
}

/// What every attempt of a WebSocket Intruder job shares.
struct WsAttack {
    url: String,
    headers: Vec<kage_proxy::ReplayHeader>,
    parent: String,
    prelude: Vec<String>,
    /// The message with `%s` in its positions.
    template: String,
    /// Slots of the template that are literal `%s` (filled with `%s` again).
    fixed: Vec<usize>,
    idle_ms: u64,
    grep: Vec<regex::Regex>,
    extract: Vec<regex::Regex>,
    resolve: Option<kage_intruder::Resolve>,
    host: String,
    rate: f64,
    pool: Arc<crate::pools::Pool>,
}

impl WsAttack {
    /// Runs combination `i` (`words`) and records its row; a budget stop or cancel is noted
    /// in `stopped` and ends the job.
    async fn attempt(
        &self,
        cx: &Cx,
        id: i64,
        i: usize,
        words: Vec<String>,
        stopped: &std::sync::Mutex<Option<String>>,
    ) {
        let Some(ctl) = cx.job.clone() else {
            return;
        };
        if ctl.gate().await.is_err() {
            return;
        }
        if cx
            .d
            .pacer
            .acquire_ctl(&self.host, self.rate, Some(&ctl))
            .await
            .is_err()
        {
            return;
        }
        let Ok(_slot) = self.pool.acquire(&self.host, Some(&ctl)).await else {
            return;
        };
        if let Err(e) = super::http::spend_async(cx, 1).await {
            stopped
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert(format!("stopped: {}", e.message));
            ctl.cancel.cancel();
            return;
        }
        let frame = fill(&self.template, &words);
        let messages: Vec<WsReplayMessage> = self
            .prelude
            .iter()
            .chain(std::iter::once(&frame))
            .map(|m| WsReplayMessage {
                data: m.as_bytes().to_vec(),
                binary: false,
                delay_ms: 0,
            })
            .collect();
        let res =
            cx.d.traffic
                .replay_ws(
                    WsReplayRequest {
                        url: self.url.clone(),
                        headers: self.headers.clone(),
                        messages,
                        idle_ms: self.idle_ms,
                        resolve: self.resolve.clone(),
                        parent_id: self.parent.clone(),
                        tag: cx.s.tag.clone(),
                        origin: kage_proxy::origin::INTRUDER.to_owned(),
                    },
                    Some(tokio::time::Instant::now() + Duration::from_secs(60)),
                )
                .await;
        let shown: Vec<&str> = words
            .iter()
            .enumerate()
            .filter(|(k, _)| !self.fixed.contains(k))
            .map(|(_, w)| w.as_str())
            .collect();
        let mut row = Row {
            words: shown.join("/"),
            label: i.to_string(),
            ..Row::default()
        };
        match res {
            Ok(r) => {
                let replies: Vec<&kage_proxy::StreamMessage> =
                    r.messages.iter().filter(|m| m.direction == "s2c").collect();
                let text: String = replies
                    .iter()
                    .map(|m| m.payload.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                let mut extra: Value =
                    serde_json::from_str(&grep_extract(&text, &self.grep, &self.extract, 0))
                        .unwrap_or_else(|_| json!({}));
                extra["received"] = json!(r.received);
                extra["closed"] = json!(r.closed);
                extra["close_code"] = json!(r.close_code);
                row.status = i64::from(r.status);
                row.length = replies.iter().map(|m| i64::from(m.size)).sum();
                row.wc = replies.len() as i64;
                row.ttfb_us = r.duration_ms.saturating_mul(1000);
                row.exchange = r.exchange_id;
                row.extra = extra.to_string();
            }
            Err(e) => {
                if ctl.cancel.is_cancelled() {
                    // Cut short by a cancel: run again on resume.
                    return;
                }
                row.error = e.to_string();
            }
        }
        let d = Arc::clone(&cx.d);
        let _ = tokio::task::spawn_blocking(move || jobs::add_row(&d.state, id, &row)).await;
    }
}

/// Exchange ids a job targets: `ids`/`from` (comma lists) or recent in-scope exchanges of `host`.
pub(super) fn targets(cx: &Cx, a: &Args<'_>) -> Result<Vec<String>, CallError> {
    let mut ids: Vec<String> = a.strings("ids");
    if let Some(f) = a.str("from") {
        ids.extend(
            f.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        );
    }
    let mut out = Vec::new();
    for i in ids {
        out.push(
            Handle::id_of(&i, Kind::Exchange)
                .map_err(|e| CallError::usage(e.to_string()))?
                .id,
        );
    }
    if let Some(host) = a.str("host") {
        let q = kage_proxy::PageQuery {
            hosts: vec![host],
            ..kage_proxy::PageQuery::default()
        };
        let limit = usize::try_from(a.i64_or("limit", 100)?.clamp(1, 1000)).unwrap_or(100);
        let page =
            cx.d.traffic
                .list(&q, None, limit)
                .map_err(crate::util::proxy_err)?;
        out.extend(page.rows.into_iter().map(|m| m.id));
    }
    if out.is_empty() {
        return Err(CallError::usage(
            "pass exchanges: --from ID[,ID…], --ids [...] or --host H",
        ));
    }
    let mut seen = HashSet::with_capacity(out.len());
    out.retain(|id| seen.insert(id.clone()));
    Ok(out)
}

/// The scan strength and confidence threshold of a scan job: its options, else the session's
/// `scan.strength`, else `kage.toml [scan]`.
fn scan_policy_of(cx: &Cx, a: &Args<'_>) -> Result<(String, Confidence), CallError> {
    let cfg = cx.d.config.get().scan;
    let strength = a
        .str("strength")
        .or_else(|| cx.s.setting("scan.strength"))
        .unwrap_or(cfg.strength);
    if !crate::config::STRENGTHS.contains(&strength.as_str()) {
        return Err(CallError::usage(format!(
            "strength must be low, medium or high, got {strength:?}"
        )));
    }
    let raw = a.str("threshold").unwrap_or(cfg.threshold);
    let threshold = Confidence::parse(&raw).ok_or_else(|| {
        CallError::usage(format!(
            "threshold must be tentative, firm or certain, got {raw:?}"
        ))
    })?;
    Ok((strength, threshold))
}

/// One check a scan job runs.
struct ScanCheck {
    name: String,
    src: String,
    scope: kage_scan::CheckScope,
}

impl ScanCheck {
    /// A user check (`--checks`, `--source`): runs on every exchange.
    fn custom(name: String, src: String) -> Self {
        Self {
            name,
            src,
            scope: kage_scan::CheckScope::Exchange,
        }
    }
}

/// Check scripts with `fn kg_strength()` prepended.
fn check_scripts(cx: &Cx, a: &Args<'_>, strength: &str) -> Result<Vec<ScanCheck>, CallError> {
    let head = format!("fn kg_strength() {{ {strength:?} }}\n");
    let disabled = cx.d.config.get().scan.disabled;
    let checks: Vec<ScanCheck> = check_sources(cx, a)?
        .into_iter()
        .filter(|c| !disabled.contains(&c.name))
        .map(|c| ScanCheck {
            src: format!("{head}{}", c.src),
            ..c
        })
        .collect();
    if checks.is_empty() {
        return Err(
            CallError::usage("every selected check is disabled by the scan policy")
                .with_hint("kage scan enable CHECK"),
        );
    }
    Ok(checks)
}

/// [`jobs::ranked`] on a blocking thread (it scores every row).
async fn ranked_async(cx: &Cx, id: i64) -> Result<Vec<jobs::Ranked>, CallError> {
    let s = Arc::clone(&cx.d.state);
    tokio::task::spawn_blocking(move || jobs::ranked(&s, id))
        .await
        .map_err(|e| CallError::runtime(e.to_string()))?
}

/// Wires a daemon persona into an Intruder job (`apply`, `persona_learn`, `persona_refresh`).
struct DaemonPersona {
    cx: Cx,
    key: String,
    rt: tokio::runtime::Handle,
}

impl kage_intruder::RunPersona for DaemonPersona {
    fn apply(&self, scheme: &str, request: Vec<u8>) -> Result<Vec<u8>, String> {
        self.cx
            .d
            .traffic
            .sessions()
            .apply_raw_h1(&self.key, scheme, &request)
            .ok_or_else(|| {
                format!(
                    "persona {:?} not found (or request has no HTTP/1 head)",
                    self.key
                )
            })
    }

    fn learn(&self, scheme: &str, request: &[u8], set_cookies: &[&str]) {
        self.cx
            .d
            .traffic
            .sessions()
            .learn_raw_h1(&self.key, scheme, request, set_cookies);
    }

    /// Each login step is billed by the macro gate (no extra charge here); a cancel of the
    /// job ends the wait.
    fn refresh(&self) -> Result<(), String> {
        let refresh = self.cx.d.traffic.refresh_persona(
            &self.key,
            Some(super::persona::macro_gate(&self.cx)),
            Some(super::persona::macro_expand(&self.cx)),
            Some(super::browser_login::macro_browser(&self.cx)),
            None,
            Some(tokio::time::Instant::now() + Duration::from_secs(120)),
        );
        let res = self.rt.block_on(async {
            match &self.cx.job {
                Some(j) => tokio::select! {
                    r = refresh => r.map_err(|e| e.to_string()),
                    () = j.cancel.cancelled() => Err(format!("job {} cancelled", j.id)),
                },
                None => refresh.await.map_err(|e| e.to_string()),
            }
        });
        super::persona::persist_dirty(&self.cx.d);
        res.map(|_| ())
    }
}

/// A pool's slots as an Intruder run's shared cap: waits out per-host pacer, 429/503 back-off,
/// and pool spacing at send/retry time (without holding a concurrency slot during sleeps), then
/// holds one slot while the request is in flight.
struct PoolSlots {
    d: Arc<Daemon>,
    pool: Arc<crate::pools::Pool>,
    ctl: Arc<crate::jobs::JobCtl>,
    rate: f64,
}

impl kage_intruder::SendSlots for PoolSlots {
    fn capacity(&self) -> usize {
        self.pool.max_concurrent()
    }

    fn acquire<'a>(
        &'a self,
        host: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<kage_intruder::SendSlot, String>> + Send + 'a>,
    > {
        Box::pin(async move {
            if !host.is_empty() {
                self.d
                    .pacer
                    .acquire_ctl(host, self.rate, Some(&self.ctl))
                    .await
                    .map_err(|e| e.message)?;
            }
            self.pool
                .acquire(host, Some(&self.ctl))
                .await
                .map(|p| Box::new(p) as kage_intruder::SendSlot)
                .map_err(|e| e.message)
        })
    }

    /// A pipelined request goes now only when everything a paced send waits for is due: a
    /// free slot, the host's rate token, pool spacing and the host's back-off spacing.
    fn try_acquire(&self, host: &str) -> Option<kage_intruder::SendSlot> {
        if !host.is_empty() && self.pool.is_backed_off(host) {
            return None;
        }
        // Spacing is checked before the rate token is taken, so a refusal spends nothing.
        if !self.pool.start_ready(host) {
            return None;
        }
        let permit = self.pool.try_slot()?;
        if !host.is_empty() && !self.d.pacer.try_take(host, self.rate) {
            return None;
        }
        if !self.pool.try_start(host) {
            return None;
        }
        Some(Box::new(permit) as kage_intruder::SendSlot)
    }

    fn try_acquire_burst(&self) -> Option<kage_intruder::SendSlot> {
        self.pool
            .try_slot()
            .map(|p| Box::new(p) as kage_intruder::SendSlot)
    }
}

/// Largest `--checks` script.
const MAX_CHECK_SCRIPT: u64 = 1 << 20;

/// Check scripts: `checks` names a .rhai file or a directory of them (relative to the project).
fn check_sources(cx: &Cx, a: &Args<'_>) -> Result<Vec<ScanCheck>, CallError> {
    if let Some(src) = a.str("source") {
        return Ok(vec![ScanCheck::custom("inline".to_owned(), src)]);
    }
    let builtin = a.strings("builtin");
    if !builtin.is_empty() || a.str("checks").is_none() {
        return builtin_checks(&builtin);
    }
    let p = a
        .req_str("checks")
        .map_err(|e| e.with_hint("--checks FILE.rhai|DIR (scripts defining fn check(ex))"))?;
    let path = crate::confine::resolve_confined(&cx.d, &p, "checks")?;
    let read = |f: &std::path::Path| {
        let f = f.to_string_lossy();
        crate::confine::read_confined(&cx.d, &f, MAX_CHECK_SCRIPT, "check script").and_then(
            |(_, b)| {
                String::from_utf8(b)
                    .map_err(|_| CallError::usage(format!("check script {f}: not UTF-8")))
            },
        )
    };
    if path.is_dir() {
        let mut files: Vec<_> = std::fs::read_dir(&path)
            .map_err(|e| CallError::usage(format!("{}: {e}", path.display())))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|f| f.extension().is_some_and(|x| x == "rhai"))
            .collect();
        files.sort();
        files
            .into_iter()
            .map(|f| {
                Ok(ScanCheck::custom(
                    f.file_stem()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                    read(&f)?,
                ))
            })
            .collect()
    } else {
        Ok(vec![ScanCheck::custom(
            path.file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            read(&path)?,
        )])
    }
}

/// The built-in active checks named in `names` (`all` or empty: every one), with the prelude.
fn builtin_checks(names: &[String]) -> Result<Vec<ScanCheck>, CallError> {
    let all = names.is_empty() || names.iter().any(|n| n == "all");
    for n in names.iter().filter(|n| *n != "all") {
        if !kage_scan::ACTIVE_CHECKS.iter().any(|c| c.name == n) {
            let known: Vec<&str> = kage_scan::ACTIVE_CHECKS.iter().map(|c| c.name).collect();
            return Err(CallError::usage(format!(
                "unknown built-in check {n:?}; checks: {}",
                known.join(", ")
            )));
        }
    }
    Ok(kage_scan::ACTIVE_CHECKS
        .iter()
        .filter(|c| all || names.iter().any(|n| n == c.name))
        .map(|c| ScanCheck {
            name: c.name.to_owned(),
            src: format!("{}\n{}", kage_scan::ACTIVE_PRELUDE, c.src),
            scope: c.scope,
        })
        .collect())
}

/// Wall-clock budget of one active check on one exchange.
const CHECK_TIMEOUT: Duration = Duration::from_secs(600);
/// Default and longest wall-clock budget of a script job.
const SCRIPT_TIMEOUT: u64 = 3600;
const SCRIPT_TIMEOUT_MAX: u64 = 86_400;

fn exec_opts(live: &Live, max_ops: u64, timeout: Option<Duration>) -> ExecOptions {
    let flag = Arc::new(AtomicBool::new(false));
    let f2 = Arc::clone(&flag);
    let c = live.cancel.clone();
    let mut done = live.done.clone();
    // Ends with the job either way (no task left waiting on a finished job).
    tokio::spawn(async move {
        tokio::select! {
            () = c.cancelled() => f2.store(true, Ordering::Relaxed),
            _ = done.wait_for(|d| *d) => {}
        }
    });
    let ctl = Arc::clone(&live.ctl);
    ExecOptions {
        max_ops,
        timeout,
        cancel: flag,
        paused: Some(Arc::new(move || ctl.paused_for())),
    }
}

fn issue_of(v: &Value, check: &str, ex: &kage_proxy::ExchangeMeta, session: &str) -> NewIssue {
    let s = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let title = if s("title").is_empty() {
        format!("{check} finding")
    } else {
        s("title")
    };
    let rule = if s("rule").is_empty() {
        check.to_owned()
    } else {
        s("rule")
    };
    NewIssue {
        source: "active".to_owned(),
        severity: if s("severity").is_empty() {
            "medium".to_owned()
        } else {
            s("severity").to_ascii_lowercase()
        },
        confidence: Confidence::parse(s("confidence").trim().to_ascii_lowercase().as_str())
            .unwrap_or(Confidence::Firm)
            .as_str()
            .to_owned(),
        host: ex.host.clone(),
        url: if s("url").is_empty() {
            ex.url.clone()
        } else {
            s("url")
        },
        exchange: if s("exchange").is_empty() {
            ex.id.clone()
        } else {
            Handle::id_of(&s("exchange"), Kind::Exchange)
                .map(|h| h.id)
                .unwrap_or_default()
        },
        evidence: s("evidence"),
        detail: s("detail"),
        session: session.to_owned(),
        // A finding about one URL (host-level checks) is that URL's, whichever exchange led there.
        dedup: if s("url").is_empty() {
            format!(
                "active|{rule}|{}|{}|{}|{title}",
                ex.host.to_ascii_lowercase(),
                ex.method,
                ex.url_template
            )
        } else {
            format!("active|{rule}|{}|{title}", s("url"))
        },
        cwe: match v.get("cwe") {
            Some(Value::Array(a)) => a
                .iter()
                .map(|c| c.to_string().trim_matches('"').to_owned())
                .collect::<Vec<_>>()
                .join(","),
            Some(Value::Number(n)) => n.to_string(),
            _ => s("cwe"),
        },
        remediation: s("remediation"),
        rule,
        title,
    }
}

/// Whether `e` is session request-budget exhaustion (as opposed to per-check `max_ops` or
/// `CHECK_TIMEOUT`, which also use `exit::BUDGET`).
fn is_request_budget(e: &CallError) -> bool {
    e.exit == kage_rpc::exit::BUDGET && e.message.starts_with("request budget")
}

/// Starts a scan job. `origins[i]` is `scheme://host:port` of `ids[i]` ("" when unknown): a
/// host-scope check runs on the first exchange of each origin only.
#[allow(clippy::too_many_arguments)]
fn start_scan(
    cx: &Cx,
    a: &Args<'_>,
    ids: Vec<String>,
    origins: Vec<String>,
    checks: Vec<ScanCheck>,
    threshold: Confidence,
    persona: Option<String>,
    resume: Option<Resume>,
) -> Result<Value, CallError> {
    let hosts = origins
        .iter()
        .filter(|o| !o.is_empty())
        .collect::<HashSet<_>>()
        .len();
    let planned: usize = checks
        .iter()
        .map(|c| match c.scope {
            kage_scan::CheckScope::Host => hosts,
            kage_scan::CheckScope::Exchange => ids.len(),
        })
        .sum();
    let planned = planned as i64;
    let browser = a.str("browser");
    let spec = json!({"targets": ids.len(), "checks": checks.iter().map(|c| &c.name).collect::<Vec<_>>(), "persona": persona, "browser": browser});
    // The DOM checks trace pages in a browser: without one they skip, said at the start.
    let dom_skipped = browser.is_none()
        && checks
            .iter()
            .any(|c| ["dom-xss", "dom-redirect", "postmessage"].contains(&c.name.as_str()));
    let rate = rps(cx, a)?;
    let job = Resume::or_new(resume, || {
        cx.d.jobs.create(
            &cx.d.state,
            "scan",
            &cx.s.id,
            &a.str_or("label", ""),
            planned,
            &spec,
            &pool_of(cx, a)?,
        )
    })?;
    let (id, live, done) = (job.id, job.live, job.done);
    let opts = exec_opts(&live, MAX_OPS_CEILING, Some(CHECK_TIMEOUT));
    let mut cx2 = cx.clone();
    // Checks are scripts: they read exchanges as recorded (credentials included).
    cx2.exec = true;
    cx2.persona = persona.map(Arc::from);
    cx2.job = Some(Arc::clone(&live.ctl));
    cx2.rps = Some(rate);
    cx2.scan_threshold = Some(threshold);
    cx2.browser = browser.map(Arc::from);
    tokio::task::spawn_blocking(move || {
        let d = Arc::clone(&cx2.d);
        let mut filed = 0;
        let (mut runs, mut errors) = (0u64, 0u64);
        let mut last_err = String::new();
        let mut budget_err: Option<String> = None;
        'outer: for c in &checks {
            let (name, src) = (&c.name, &c.src);
            let mut seen = HashSet::<&str>::new();
            for (ex_id, origin) in ids.iter().zip(&origins) {
                if live.cancel.is_cancelled() || live.ctl.gate_blocking().is_err() {
                    break 'outer;
                }
                if c.scope == kage_scan::CheckScope::Host
                    && (origin.is_empty() || !seen.insert(origin))
                {
                    continue;
                }
                if done.contains(&format!("{name} {ex_id}")) {
                    continue;
                }
                let Ok(meta) = d.traffic.meta(ex_id) else {
                    continue;
                };
                let driver = format!(
                    "{src}\n;let __r = check(history.get({ex_id:?})); if type_of(__r) == \"map\" {{ [__r] }} else if type_of(__r) == \"array\" {{ __r }} else {{ [] }}"
                );
                let mut state = kage_script::engine::SessionState::default();
                let res = d
                    .engine
                    .exec(&mut state, cx2.clone(), &driver, &opts, Arc::new(|_| {}));
                let (n_issues, err) = match res {
                    Ok(Value::Array(found)) => {
                        let mut n = 0;
                        for f in &found {
                            let ni = issue_of(f, name, &meta, &cx2.s.id);
                            let confidence =
                                Confidence::parse(&ni.confidence).unwrap_or(Confidence::Firm);
                            if confidence < threshold {
                                continue;
                            }
                            if let Ok(Some(iid)) = super::issues::file_from(&d, ni, Some(name)) {
                                n += 1;
                                super::issues::announce(&d, iid);
                            }
                        }
                        (n, String::new())
                    }
                    Ok(_) => (0, String::new()),
                    Err(e) if is_request_budget(&e) => {
                        budget_err = Some(e.message);
                        break 'outer;
                    }
                    Err(e) => (0, e.message),
                };
                if !err.is_empty() && live.cancel.is_cancelled() {
                    // Cut short by a cancel or shutdown: run again on resume.
                    break 'outer;
                }
                filed += n_issues;
                runs += 1;
                if !err.is_empty() {
                    errors += 1;
                    last_err.clone_from(&err);
                }
                jobs::add_row(
                    &d.state,
                    id,
                    &Row {
                        words: format!("{name} {ex_id}"),
                        status: meta.status.into(),
                        exchange: ex_id.clone(),
                        error: err,
                        extra: json!({"issues": n_issues}).to_string(),
                        ..Row::default()
                    },
                );
            }
        }
        // A check that errored did not scan: the job says so instead of claiming `done`.
        let (state, err_msg) = if let Some(why) = budget_err {
            ("interrupted", why)
        } else if live.cancel.is_cancelled() {
            ("cancelled", last_err)
        } else if runs > 0 && errors == runs {
            ("failed", last_err)
        } else if errors > 0 {
            ("partial", last_err)
        } else {
            ("done", last_err)
        };
        finish(
            &d,
            id,
            &cx2.s.id,
            state,
            &err_msg,
            json!({"issues": filed, "errors": errors}),
        );
    });
    let mut out =
        json!({"job": format!("kage://job/{id}"), "state": "running", "planned": planned});
    if dom_skipped {
        out["warnings"] = json!([
            "dom-xss, dom-redirect and postmessage need a browser: start the scan with --browser PROFILE; they were skipped"
        ]);
    }
    Ok(out)
}

fn start_script(cx: &Cx, a: &Args<'_>, resume: Option<Resume>) -> Result<Value, CallError> {
    if resume.is_some() {
        return Err(CallError::usage(
            "script jobs cannot resume; job.restart starts them over",
        ));
    }
    let src = a
        .req_str("source")
        .map_err(|e| e.with_hint("kage job start script --source @file.rhai"))?;
    let (id, live) = cx.d.jobs.create(
        &cx.d.state,
        "script",
        &cx.s.id,
        &a.str_or("label", ""),
        0,
        &json!({"bytes": src.len()}),
        &pool_of(cx, a)?,
    )?;
    let max_ops = u64::try_from(a.i64_or("max_ops", MAX_OPS_CEILING as i64)?)
        .unwrap_or(1)
        .clamp(1, MAX_OPS_CEILING);
    let timeout = u64::try_from(a.i64_or("timeout", SCRIPT_TIMEOUT as i64)?)
        .unwrap_or(1)
        .clamp(1, SCRIPT_TIMEOUT_MAX);
    let opts = exec_opts(&live, max_ops, Some(Duration::from_secs(timeout)));
    let mut cx2 = cx.clone();
    // A script job runs as `kage exec` does; its stored output is masked below.
    cx2.exec = true;
    cx2.job = Some(Arc::clone(&live.ctl));
    tokio::task::spawn_blocking(move || {
        let d = Arc::clone(&cx2.d);
        let prints = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let p2 = Arc::clone(&prints);
        let print = Arc::new(move |line: String| {
            let mut p = p2.lock().unwrap_or_else(|e| e.into_inner());
            if p.len() < 1000 {
                p.push(line);
            }
        });
        let mut state = kage_script::engine::SessionState::default();
        let res = d.engine.exec(&mut state, cx2.clone(), &src, &opts, print);
        let prints = std::mem::take(&mut *prints.lock().unwrap_or_else(|e| e.into_inner()));
        // The stored row outlives the session's reveal setting: always masked.
        let pairs = d.mask_pairs(&cx2.s);
        let masked = |mut v: Value| {
            crate::daemon::mask_json(&mut v, &pairs);
            v
        };
        match res {
            Ok(v) => finish(
                &d,
                id,
                &cx2.s.id,
                "done",
                "",
                masked(json!({"value": v, "prints": prints})),
            ),
            Err(e) if e.exit == 8 => finish(
                &d,
                id,
                &cx2.s.id,
                "cancelled",
                "",
                masked(json!({"prints": prints})),
            ),
            Err(e) => finish(
                &d,
                id,
                &cx2.s.id,
                "failed",
                &crate::daemon::mask_text(&e.message, &pairs),
                masked(json!({"prints": prints, "hint": e.hint})),
            ),
        }
    });
    Ok(json!({"job": format!("kage://job/{id}"), "state": "running"}))
}

/// Deduplicates identities preserving order, keeps `"none"` at index 0 whenever included or
/// `!no_unauth`, and rejects empty input under both `no_unauth: false` and `true`.
fn normalize_identities(raw: Vec<String>, no_unauth: bool) -> Result<Vec<String>, CallError> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut has_none = false;
    for p in raw {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        if p == "none" {
            has_none = true;
            continue;
        }
        if seen.insert(p.to_owned()) {
            out.push(p.to_owned());
        }
    }
    if out.is_empty() && !has_none {
        return Err(CallError::usage(
            "pass --personas P1,P2 and/or --accounts A,B (\"none\" = unauthenticated is added)",
        ));
    }
    if has_none || !no_unauth {
        out.insert(0, "none".to_owned());
    }
    Ok(out)
}

/// An authz identity: a persona key, or `none` (credentials stripped).
fn identities(cx: &Cx, a: &Args<'_>) -> Result<Vec<String>, CallError> {
    let mut raw: Vec<String> = a.strings("personas");
    for acc in a.strings("accounts") {
        let p =
            cx.d.vault
                .account_get(&acc)
                .map_err(super::vault::vault_err)?
                .persona;
        raw.push(if p.is_empty() { acc } else { p });
    }
    normalize_identities(raw, a.bool("no_unauth")?)
}

const CRED_HEADERS: &[&str] = &[
    "cookie",
    "authorization",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
];

/// What probing one owner exchange as every identity gave.
#[derive(Default)]
struct AuthzOutcome {
    /// Issues filed.
    findings: usize,
    /// Requests sent.
    sends: usize,
    /// Cancelled or shut down part way: the rest is probed again on resume.
    stop: bool,
    /// The first request-budget refusal.
    error: Option<CallError>,
}

/// Replays owner exchange `ex_id` as each identity of `who` (skipping the `"{ex_id} as
/// {ident}"` keys in `done`), adds a row per identity to job `id` and files likely bypasses.
async fn probe_owner(
    cx: &Cx,
    id: i64,
    live: &Live,
    ex_id: &str,
    who: &[String],
    rate: f64,
    done: &HashSet<String>,
) -> AuthzOutcome {
    let mut out = AuthzOutcome::default();
    let d = Arc::clone(&cx.d);
    let Ok(meta) = d.traffic.meta(ex_id) else {
        return out;
    };
    let draft = {
        let cx3 = cx.clone();
        let v = json!({"from": ex_id});
        tokio::task::spawn_blocking(move || build_draft(&cx3, &Args::new("authz", &v))).await
    };
    let Ok(Ok(base)) = draft else { return out };
    let had_creds = base
        .headers
        .iter()
        .any(|(k, _)| CRED_HEADERS.contains(&k.to_ascii_lowercase().as_str()));
    let mut none_same = false;
    for ident in who {
        if live.cancel.is_cancelled() {
            out.stop = true;
            return out;
        }
        let key = format!("{ex_id} as {ident}");
        if done.contains(&key) {
            // A resumed job: the unauthenticated verdict still marks what is public.
            if ident == "none" {
                let d2 = Arc::clone(&d);
                let label =
                    tokio::task::spawn_blocking(move || jobs::row_label(&d2.state, id, &key))
                        .await
                        .ok()
                        .flatten();
                none_same = matches!(label.as_deref(), Some("public" | "unauth-same"));
            }
            continue;
        }
        let mut dr = base.clone();
        // Credentials of the recorded identity never leak into another identity's probe.
        dr.headers
            .retain(|(k, _)| !CRED_HEADERS.contains(&k.to_ascii_lowercase().as_str()));
        let persona = (ident != "none").then(|| ident.clone());
        let res = send_draft(
            cx,
            dr,
            SendOpts {
                persona,
                mode: ReplayMode::Proxy,
                http: None,
                hooks: false,
                origin: kage_proxy::origin::AUTHZ.to_owned(),
                timeout: Duration::from_secs(30),
                rps: Some(rate),
                after_persona: None,
                raw_verbatim: false,
                refresh: true,
                profile: None,
            },
        )
        .await;
        let (status, x, sim, err) = match res {
            Ok((r, _, _)) => {
                let cx3 = cx.clone();
                let (a2, b2) = (ex_id.to_owned(), r.exchange_id.clone());
                let sim = tokio::task::spawn_blocking(move || diff_ids(&cx3, &a2, &b2))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .and_then(|v| v.get("similarity").and_then(Value::as_f64))
                    .unwrap_or(0.0);
                (i64::from(r.status), r.exchange_id, sim, String::new())
            }
            Err(e) if e.code == "budget" => {
                out.error = Some(e);
                out.stop = true;
                return out;
            }
            Err(e) => (0, String::new(), 0.0, e.message),
        };
        if !err.is_empty() && live.cancel.is_cancelled() {
            // Cut short by a cancel or shutdown: probed again on resume.
            out.stop = true;
            return out;
        }
        out.sends += 1;
        let same = (200..300).contains(&status) && sim >= BYPASS_FROM;
        let verdict = match status {
            401 | 403 => "denied",
            0 => "error",
            _ if same && ident == "none" => {
                none_same = true;
                if had_creds { "unauth-same" } else { "public" }
            }
            _ if same && none_same => "public",
            _ if same => "same",
            _ => "differs",
        };
        let finding = matches!(verdict, "same" | "unauth-same") && had_creds;
        if finding {
            let title = if ident == "none" {
                format!(
                    "Unauthenticated access: {} {}",
                    meta.method, meta.url_template
                )
            } else {
                format!(
                    "Authorization bypass: {ident} reads {} {}",
                    meta.method, meta.url_template
                )
            };
            let issue = NewIssue {
                    source: "authz".to_owned(),
                    rule: "authz-matrix".to_owned(),
                    severity: "high".to_owned(),
                    confidence: "tentative".to_owned(),
                    title,
                    host: meta.host.clone(),
                    url: meta.url.clone(),
                    exchange: x.clone(),
                    evidence: format!("similarity {sim:.3} to {} (owner), status {status}", Handle::exchange(ex_id)),
                    detail: "The response as this identity matches the recorded owner's response (similarity ≥ 0.85). Confirm the data really belongs to the owner before reporting.".to_owned(),
                    session: cx.s.id.clone(),
                    dedup: format!(
                        "authz|{ident}|{}|{}|{}",
                        meta.host.to_ascii_lowercase(),
                        meta.method,
                        meta.url_template
                    ),
                    cwe: "639,285".to_owned(),
                    remediation: "Check on the server, for every object access, that the authenticated principal owns or may act on that object; do not rely on unguessable identifiers.".to_owned(),
                };
            if let Ok(Some(iid)) = super::issues::file(&d, issue) {
                out.findings += 1;
                super::issues::announce(&d, iid);
            }
        }
        let d2 = Arc::clone(&d);
        let row = Row {
                words: format!("{ex_id} as {ident}"),
                label: verdict.to_owned(),
                status,
                error: err,
                exchange: x,
                extra: json!({"identity": ident, "owner": ex_id, "similarity": (sim * 1000.0).round() / 1000.0, "verdict": verdict}).to_string(),
                ..Row::default()
            };
        let _ = tokio::task::spawn_blocking(move || jobs::add_row(&d2.state, id, &row)).await;
    }
    out
}

fn start_authz(cx: &Cx, a: &Args<'_>, resume: Option<Resume>) -> Result<Value, CallError> {
    let ids = targets(cx, a)?;
    let who = identities(cx, a)?;
    for p in who.iter().filter(|p| *p != "none") {
        if cx.d.traffic.sessions().snapshot(p).is_none() {
            return Err(CallError::not_found(format!("persona {p}")));
        }
    }
    let planned = (ids.len() * who.len()) as i64;
    let job = Resume::or_new(resume, || {
        cx.d.jobs.create(
            &cx.d.state,
            "authz",
            &cx.s.id,
            &a.str_or("label", ""),
            planned,
            &json!({"targets": ids.len(), "identities": who}),
            &pool_of(cx, a)?,
        )
    })?;
    let (id, live, done) = (job.id, job.live, job.done);
    let mut cx2 = cx.clone();
    cx2.job = Some(Arc::clone(&live.ctl));
    let rate = rps(cx, a)?;
    tokio::spawn(async move {
        let d = Arc::clone(&cx2.d);
        let mut bypasses = 0;
        let mut budget_err = String::new();
        for ex_id in &ids {
            let o = probe_owner(&cx2, id, &live, ex_id, &who, rate, &done).await;
            bypasses += o.findings;
            if let Some(e) = o.error {
                budget_err = e.message;
                break;
            }
            if o.stop {
                break;
            }
        }
        let state = if !budget_err.is_empty() {
            "interrupted"
        } else if live.cancel.is_cancelled() {
            "cancelled"
        } else {
            "done"
        };
        let d2 = Arc::clone(&d);
        let sid = cx2.s.id.clone();
        let _ = tokio::task::spawn_blocking(move || {
            finish(
                &d2,
                id,
                &sid,
                state,
                &budget_err,
                json!({"findings": bypasses}),
            )
        })
        .await;
    });
    Ok(json!({"job": format!("kage://job/{id}"), "state": "running", "planned": planned}))
}

/// Methods `authz_live` replays by default.
const LIVE_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE"];
/// Endpoint keys an `authz_live` job remembers (and saves) to replay each once; past this it
/// stops deduplicating.
const LIVE_SEEN: usize = 10_000;

/// Which new exchanges `authz_live` replays.
#[derive(Debug, Default)]
struct LiveFilter {
    /// Exact hosts, lowercase; empty: any.
    hosts: Vec<String>,
    /// Uppercase methods.
    methods: Vec<String>,
    include_static: bool,
}

/// The dedupe key (`METHOD host url_template`) of an exchange `authz_live` replays: a proxied 2xx
/// answer, in scope, of a wanted host and method, not static (unless asked), not seen yet.
fn live_wanted(
    ev: &kage_proxy::ExchangeEvent,
    f: &LiveFilter,
    in_scope: bool,
    seen: &HashSet<String>,
) -> Option<String> {
    use kage_query::mime::Mime;
    if ev.origin != kage_proxy::origin::PROXY || !(200..300).contains(&ev.status) || !in_scope {
        return None;
    }
    if !f.hosts.is_empty() && !f.hosts.iter().any(|h| h.eq_ignore_ascii_case(&ev.host)) {
        return None;
    }
    if !f.methods.iter().any(|m| m.eq_ignore_ascii_case(&ev.method)) {
        return None;
    }
    if !f.include_static
        && matches!(
            kage_query::mime::mime_class(&ev.content_type, &ev.url),
            Mime::Css | Mime::Images | Mime::Fonts | Mime::Script
        )
    {
        return None;
    }
    let key = format!(
        "{} {} {}",
        ev.method.to_ascii_uppercase(),
        ev.host.to_ascii_lowercase(),
        ev.url_template
    );
    (!seen.contains(&key)).then_some(key)
}

/// `job.start kind=authz_live`: replays each new proxied endpoint as every identity while
/// the job runs.
fn start_authz_live(cx: &Cx, a: &Args<'_>, resume: Option<Resume>) -> Result<Value, CallError> {
    let who = identities(cx, a)?;
    let mut methods: Vec<String> = a
        .strings("methods")
        .iter()
        .map(|m| m.trim().to_ascii_uppercase())
        .filter(|m| !m.is_empty())
        .collect();
    if methods.is_empty() {
        methods = LIVE_METHODS.iter().map(|m| (*m).to_owned()).collect();
    }
    let filter = LiveFilter {
        hosts: a
            .str_or("host", "")
            .split(',')
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect(),
        methods,
        include_static: a.bool("include_static")?,
    };
    let q = a.str("q").filter(|q| !q.trim().is_empty());
    let query = q
        .as_deref()
        .map(|t| kage_query::Query::parse(t, kage_query::TextOpts::default()))
        .transpose()
        .map_err(|e| CallError::usage(format!("q: {e}")))?;
    let max = a.i64_or("max_requests", DEFAULT_MAX_REQUESTS)?.max(1);
    let rate = rps(cx, a)?;
    let spec = json!({"identities": who, "filter": {"host": filter.hosts, "methods": filter.methods, "q": q, "include_static": filter.include_static}});
    let job = Resume::or_new(resume, || {
        cx.d.jobs.create(
            &cx.d.state,
            "authz_live",
            &cx.s.id,
            &a.str_or("label", ""),
            0,
            &spec,
            &pool_of(cx, a)?,
        )
    })?;
    let (id, live) = (job.id, job.live);
    let mut seen: HashSet<String> = job
        .cursor
        .as_ref()
        .and_then(|c| c.get("seen"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut cx2 = cx.clone();
    cx2.job = Some(Arc::clone(&live.ctl));
    let dropped = Arc::new(AtomicI64::new(0));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<kage_proxy::ExchangeEvent>(1000);
    {
        let mut events = cx.d.traffic.subscribe();
        let (cancel, dropped) = (live.cancel.clone(), Arc::clone(&dropped));
        tokio::spawn(async move {
            loop {
                let ev = tokio::select! {
                    () = cancel.cancelled() => return,
                    ev = events.recv() => ev,
                };
                match ev {
                    Ok(ev) => {
                        if tx.try_send(ev).is_err() {
                            dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        dropped.fetch_add(i64::try_from(n).unwrap_or(i64::MAX), Ordering::Relaxed);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
        });
    }
    tokio::spawn(async move {
        let d = Arc::clone(&cx2.d);
        let (mut findings, mut probed, mut sends) = (0usize, 0usize, 0i64);
        let none = HashSet::new();
        let mut ending: (&str, String) = ("cancelled", String::new());
        loop {
            if live.ctl.gate().await.is_err() {
                break;
            }
            let ev = tokio::select! {
                () = live.cancel.cancelled() => break,
                ev = rx.recv() => ev,
            };
            let Some(ev) = ev else { break };
            if live.ctl.gate().await.is_err() {
                break;
            }
            let rules = d.scope.rules();
            let in_scope = !rules.has_includes() || rules.url_in(&ev.url);
            let Some(key) = live_wanted(&ev, &filter, in_scope, &seen) else {
                continue;
            };
            if let Some(q) = &query {
                let (d2, q2, ex) = (Arc::clone(&d), q.clone(), ev.id.clone());
                let hit = tokio::task::spawn_blocking(move || {
                    d2.traffic
                        .meta(&ex)
                        .is_ok_and(|m| super::history::query_matches(&d2.traffic, &q2, &m))
                })
                .await
                .unwrap_or(false);
                if !hit {
                    continue;
                }
            }
            let o = probe_owner(&cx2, id, &live, &ev.id, &who, rate, &none).await;
            findings += o.findings;
            sends += i64::try_from(o.sends).unwrap_or(i64::MAX);
            if let Some(e) = o.error {
                ending = ("interrupted", e.message);
                break;
            }
            if o.stop {
                break;
            }
            probed += 1;
            if seen.len() < LIVE_SEEN {
                seen.insert(key);
                let (d2, cursor) = (
                    Arc::clone(&d),
                    json!({"seen": seen.iter().collect::<Vec<_>>()}),
                );
                let _ =
                    tokio::task::spawn_blocking(move || jobs::set_cursor(&d2.state, id, &cursor))
                        .await;
            }
            if sends >= max {
                ending = ("done", format!("stopped at max_requests {max}"));
                break;
            }
        }
        live.cancel.cancel();
        let result = json!({"findings": findings, "probed": probed, "dropped": dropped.load(Ordering::Relaxed)});
        let sid = cx2.s.id.clone();
        let (state, err) = ending;
        let _ =
            tokio::task::spawn_blocking(move || finish(&d, id, &sid, state, &err, result)).await;
    });
    Ok(json!({"job": format!("kage://job/{id}"), "state": "running", "planned": 0}))
}

/// Waits ≤ `secs` for a job; `{pending: true}` when it is still running.
/// A row's payload words as shown: a sequencer row's words are the token it sampled, redacted
/// unless `raw`.
fn shown_words(kind: &str, words: &str, raw: bool) -> String {
    if kind == "sequencer" && !raw && !words.is_empty() {
        kage_view::redact_value(words)
    } else {
        words.to_owned()
    }
}

/// Redacts a sequencer job's stored report (its alphabet and bit values spell out the tokens)
/// unless `raw`.
fn redact_job(out: &mut Value, raw: bool) {
    if out["kind"] == "sequencer"
        && !raw
        && let Some(r) = out.pointer_mut("/result/report")
    {
        super::seq::redact_report(r);
    }
}

/// Whether a job read shows sequencer tokens as sampled: scripts, or `reveal` (audited) on a
/// direct call; never when the session forbids reveals.
async fn job_reveal(cx: &Cx, a: &Args<'_>, id: i64) -> Result<bool, CallError> {
    let reveal = a.bool("reveal")?;
    if reveal && !cx.exec {
        let (cx2, obj) = (
            cx.clone(),
            Handle::new(Kind::Job, id.to_string()).to_string(),
        );
        tokio::task::spawn_blocking(move || super::vault::audit_reveal(&cx2, &obj))
            .await
            .map_err(|e| CallError::runtime(e.to_string()))?;
    }
    Ok((cx.exec || reveal) && !cx.s.reveal_never())
}

/// Shows each item's `words` as [`shown_words`] does.
fn show_words(items: &mut [Value], kind: &str, raw: bool) {
    for it in items {
        if let Some(w) = it["words"].as_str() {
            it["words"] = json!(shown_words(kind, w, raw));
        }
    }
}

async fn wait(cx: &Cx, id: i64, secs: u64) -> Result<Value, CallError> {
    if let Some(mut live) = cx.d.jobs.live(id) {
        let _ = tokio::time::timeout(Duration::from_secs(secs), live.done.wait_for(|d| *d)).await;
    }
    let mut v =
        jobs::get(&cx.d.state, id)?.ok_or_else(|| CallError::not_found(format!("no job {id}")))?;
    if v["state"] == "running" || v["state"] == "paused" {
        v["pending"] = json!(true);
    } else if let Ok(r) = ranked_async(cx, id).await {
        v["rows"] = json!(r.len());
        v["anomalies"] = json!(r.iter().filter(|x| x.anomaly >= ANOMALY_AT).count());
    }
    Ok(v)
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("job.start", Effect::Sends)
            .doc("Starts a background job and returns its handle at once. Kinds: intruder (from an exchange; --marker TEXT replaced by each of --payloads, or --script/--example; rows recorded as origin=intruder, paced by pacer.rps, capped by max_requests), scan (active checks on --from IDs or --host: every built-in active check by default (--builtin to pick; scan.rules lists them, kind=active), or your Rhai `fn check(ex)` scripts (--checks FILE|DIR, --source) returning issue maps {title, severity, confidence, evidence, detail, cwe, remediation}; blind payloads use {{oast}} and their hits are filed when they arrive), crawl (a breadth-first spider from --url/--from over the scope, or the seeds' hosts without one: links, GET forms, script paths, robots.txt and sitemap.xml; pages recorded as origin spider; --browser PROFILE reads links from the live DOM and captures XHR; --max-pages, --max-depth), script (--source; --max_ops caps Rhai operations (default and max 50000000), --timeout caps wall-clock seconds (default 3600, max 86400); prints kept), authz (the authorization matrix; see authz.matrix), authz_live (while it runs, replays each new proxied 2xx endpoint (METHOD + URL template, once) as every identity: --personas/--accounts, --host, --methods, --q, --include-static; rows and verdicts as authz; stop it with job.cancel), sequencer (replays --from `count` times, extracts the token with --cookie/--header/--pointer/--regex and analyses it like seq.analyze; result in the job). Ends with a `job-done` event.")
            .arg("kind", "string", "intruder, ws_intruder, scan, crawl, script, authz, authz_live or sequencer")
            .enum_values(
                "kind",
                &["intruder", "ws_intruder", "scan", "crawl", "script", "authz", "authz_live", "sequencer"],
            )
            .returns("map")
            .opts(&[
                ("from", "string", "exchange id(s), comma-separated"),
                ("ids", "array", "exchange ids"),
                ("host", "string", "scan/authz: recent exchanges of this host; authz_live: only these hosts, comma-separated"),
                ("limit", "int", "with host: exchanges (default 100)"),
                ("marker", "string", "intruder: request text replaced by each payload"),
                ("payloads", "array", "intruder: payloads (@file: one per line)"),
                ("markers", "array", "intruder: several positions (texts in the request, each replaced at its first occurrence)"),
                ("offsets", "array", "intruder: positions as byte ranges [[start, end], …] into raw, sorted and not overlapping (start = end: an insertion point); instead of marker/markers"),
                ("attack", "string", "intruder: sniper (default; each position in turn), battering_ram (same payload everywhere), pitchfork (set i at position i, in step), cluster_bomb (every combination)"),
                ("sets", "array", "intruder: one payload set per position (in --markers or --offsets order): an array, or a generator num:FROM..TO[:STEP[:WIDTH]], date:FROM..TO[:FORMAT][/STEPd], null:N, chars:SET:LEN, list:a,b, file:PATH, wordlist:NAME (intruder.wordlists), url:LIST[:TAG[:ATTACKER[:ALLOWED]]], xss:CATEGORY[:BROWSER[:INTERACTION]]"),
                ("process", "array", "intruder: payload processing in order: prefix:X, suffix:X, replace:A=>B, encode:url|urlall|base64|base64url|hex|html, hash:md5|sha1|sha256, upper, lower, reverse, skip:REGEX (drops matching payloads)"),
                ("grep", "array", "intruder: regexes flagged per row (extra.grep)"),
                ("extract", "array", "intruder: regexes captured per row (extra.extract, group 1)"),
                ("script", "string", "intruder: Turbo Intruder Rhai script"),
                ("example", "string", "intruder: bundled example script name"),
                ("concurrency", "int", "intruder: connections (default 5)"),
                ("max_requests", "int", "intruder: request cap (default 10000)"),
                ("rps", "float", "requests per second per host (default pacer.rps)"),
                ("pool", "string", "resource pool (default: default): concurrency, spacing and 429/503 back-off shared by every job in it"),
                ("url", "string", "intruder: target URL instead of --from; crawl: seed URL(s), comma-separated"),
                ("method", "string", "intruder: method"),
                ("body", "string", "intruder: body"),
                ("set_header", "array", "intruder: `Name: value` headers to set"),
                ("raw", "string", "intruder: raw HTTP/1 request (with --url as endpoint)"),
                ("checks", "path", "scan: .rhai file or directory"),
                ("builtin", "array", "scan: built-in checks by name (all, or ids from scan.rules kind=active); the default without --checks/--source"),
                ("source", "string", "script: Rhai source; scan: one inline check"),
                ("strength", "string", "scan: low, medium or high (insertion points and payloads per check; default session/kage.toml scan.strength)"),
                ("threshold", "string", "scan: minimum confidence to file: tentative, firm or certain (default kage.toml scan.threshold)"),
                ("personas", "array", "authz: persona keys"),
                ("accounts", "array", "authz: accounts (their linked persona)"),
                ("no_unauth", "bool", "authz: skip the unauthenticated column"),
                ("methods", "array", "authz_live: methods replayed (default GET, POST, PUT, PATCH, DELETE)"),
                ("q", "string", "authz_live: kage-query filter on new exchanges"),
                ("include_static", "bool", "authz_live: also replay CSS, images, fonts and scripts"),
                ("count", "int", "sequencer: samples (default 200, max 20000)"),
                ("cookie", "string", "sequencer: token = this Set-Cookie value"),
                ("header", "string", "sequencer: token = this response header"),
                ("pointer", "string", "sequencer: token = this JSON pointer in the body"),
                ("regex", "string", "sequencer: token = group 1 of this regex"),
                ("persona", "string", "intruder/scan/sequencer/crawl: send as this persona"),
                ("max_ops", "int", "script/intruder: Rhai operation budget (default and cap 50000000)"),
                ("timeout", "int", "script: seconds (default 3600, max 86400); intruder: seconds (default and max 86400)"),
                ("base_input", "string", "intruder: target.base_input of the script"),
                ("max_pages", "int", "crawl: pages fetched (default 200)"),
                ("max_depth", "int", "crawl: link depth from the seeds (default 5)"),
                ("browser", "string", "crawl: load pages in this browser profile (DOM links, XHR captured) instead of fetching them; scan: the profile the DOM checks (dom-xss, dom-redirect, postmessage) trace pages in"),
                ("spa", "bool", "crawl: with --browser, explore app states: click buttons, submit forms, follow client-side routes (rows via spa list the XHR/fetch endpoints each action called)"),
                ("submit_forms", "bool", "crawl: also POST the forms found with default values (spa: submit non-GET forms)"),
                ("avoid", "string", "crawl: regex of element texts never clicked (default: logout, sign out, delete, remove, destroy, unsubscribe, deactivate, cancel)"),
                ("max_actions", "int", "crawl spa: actions queued per state (default 30, 1..=200)"),
                ("message", "string", "ws_intruder: the frame sent with payloads at --marker/--markers/--offsets (offsets index this text)"),
                ("prelude", "array", "ws_intruder: text frames sent first on each connection"),
                ("idle_ms", "int", "ws_intruder: stop reading after this much silence (default 1000, at most 30000)"),
                ("label", "string", "label"),
                ("set_process", "array", "intruder/ws_intruder: processing rules per payload set, an array of arrays in `sets` order, applied after `process`"),
                ("retries", "int", "intruder marker jobs: retries per failed request (default 3, max 10)"),
                ("follow_redirects", "string", "intruder: follow 3xx Location like Burp Redirections: never (default), on_site (same scheme, host and port), in_scope (scope includes the URL), always; the row shows the final response, extra.redirects the hops"),
                ("max_redirects", "int", "intruder: hops followed per request (default and max 10)"),
                ("fingerprint", "string", "intruder: source (the browser of --from) or profile:<id> (http.profiles): HTTPS connections present that TLS ClientHello only; HTTP/2 frames are the engine's own; not with the http3 engine"),
            ])
            .enum_values("follow_redirects", &["never", "on_site", "in_scope", "always"]),
        |cx: Cx, v| async move {
            let out = start_kind(&cx, v.clone(), None).await?;
            if let Some(id) = out["job"].as_str().and_then(|h| h.rsplit('/').next()).and_then(|n| n.parse().ok()) {
                jobs::set_args(&cx.d.state, id, &v);
            }
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("job.restart", Effect::Sends)
            .doc("Starts a job again with the arguments it was started with (a new job: rows start over). Use it after a daemon restart marked a job interrupted, or to repeat a run.")
            .arg("job", "string", "job id or handle")
            .returns("map")
            .opts(&[("label", "string", "label of the new job (default: the old one's)")]),
        |cx: Cx, v| async move {
            let a = Args::new("job.restart", &v);
            let id = job_id(&a.req_str("job")?)?;
            let mut args = jobs::args(&cx.d.state, id)?
                .ok_or_else(|| CallError::not_found(format!("job {id} has no recorded arguments (started before kage could restart jobs)")))?;
            if let Some(l) = a.str("label") {
                args["label"] = json!(l);
            }
            let mut out = start_kind(&cx, args.clone(), None).await?;
            if let Some(n) = out["job"].as_str().and_then(|h| h.rsplit('/').next()).and_then(|n| n.parse().ok()) {
                jobs::set_args(&cx.d.state, n, &args);
            }
            out["restarted"] = json!(format!("kage://job/{id}"));
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("job.ls", Effect::Reads)
            .doc("Jobs, newest first.")
            .returns("map")
            .opts(&[("limit", "int", "rows (default 20)")]),
        |cx: Cx, v| async move {
            let a = Args::new("job.ls", &v);
            Ok(json!({"items": jobs::list(&cx.d.state, usize::try_from(a.i64_or("limit", 20)?.clamp(1, 500)).unwrap_or(20))?}))
        },
    );
    register_more(r);
}

/// Starts a job of `v.kind` (the body of `job.start`).
async fn start_kind(cx: &Cx, v: Value, resume: Option<Resume>) -> Result<Value, CallError> {
    {
        {
            let a = Args::new("job.start", &v);
            let kind = a.req_str("kind")?;
            match kind.as_str() {
                "intruder" => {
                    let cx2 = cx.clone();
                    let v2 = v.clone();
                    // Drafts read the store: build on the blocking pool, start from the runtime.
                    let draft = tokio::task::spawn_blocking(move || {
                        build_draft(&cx2, &Args::new("job.start", &v2))
                    })
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))??;
                    crate::egress::check(cx, &draft.url).await?;
                    let mut v3 = v.clone();
                    v3["req"] = json!({"method": draft.method, "url": draft.url, "headers": draft.headers.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(), "parent": draft.parent});
                    super::http::body_fields(&draft.body, &mut v3["req"]);
                    if let Some(raw) = draft.raw {
                        v3["req"]["raw"] = json!(raw);
                    }
                    // A recorded request keeps the target's placeholders unfilled.
                    if draft.recorded {
                        v3["req"]["recorded"] = json!(true);
                        v3["req"]["placeholders"] = json!(draft.placeholders);
                    }
                    if let Some(m) = v3.as_object_mut() {
                        for k in [
                            "from",
                            "method",
                            "body",
                            "set_header",
                            "del_header",
                            "path",
                            "url",
                        ] {
                            m.remove(k);
                        }
                    }
                    // Wordlists (up to 64 MiB), combinations and the job row: off the async workers.
                    let cx3 = cx.clone();
                    tokio::task::spawn_blocking(move || {
                        start_intruder(&cx3, &Args::new("job.start", &v3), resume)
                    })
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))?
                }
                "scan" => {
                    let cx2 = cx.clone();
                    let v2 = v.clone();
                    let (ids, origins, checks, threshold) =
                        tokio::task::spawn_blocking(move || -> Result<_, CallError> {
                            let a = Args::new("job.start", &v2);
                            let (strength, threshold) = scan_policy_of(&cx2, &a)?;
                            let ids = targets(&cx2, &a)?;
                            let origins: Vec<String> = ids
                                .iter()
                                .map(|id| {
                                    cx2.d
                                        .traffic
                                        .meta(id)
                                        .ok()
                                        .and_then(|m| url::Url::parse(&m.url).ok())
                                        .map(|u| u.origin().ascii_serialization())
                                        .unwrap_or_default()
                                })
                                .collect();
                            Ok((ids, origins, check_scripts(&cx2, &a, &strength)?, threshold))
                        })
                        .await
                        .map_err(|e| CallError::runtime(e.to_string()))??;
                    let persona = a.str("persona");
                    if let Some(p) = &persona
                        && cx.d.traffic.sessions().snapshot(p).is_none()
                    {
                        return Err(CallError::not_found(format!("persona {p}")));
                    }
                    if let Some(b) = a.str("browser") {
                        super::browser::profile_of(&cx.d, &b)?;
                    }
                    start_scan(cx, &a, ids, origins, checks, threshold, persona, resume)
                }
                "script" => start_script(cx, &a, resume),
                "crawl" => {
                    let cx2 = cx.clone();
                    let v2 = v.clone();
                    tokio::task::spawn_blocking(move || {
                        super::crawl::start_crawl(&cx2, &Args::new("job.start", &v2), resume)
                    })
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))?
                }
                "sequencer" => {
                    let cx2 = cx.clone();
                    // Drafts read the store: build on the blocking pool.
                    tokio::task::spawn_blocking(move || super::seq::start_job(&cx2, &v, resume))
                        .await
                        .map_err(|e| CallError::runtime(e.to_string()))?
                }
                "authz" => {
                    let cx2 = cx.clone();
                    let v2 = v.clone();
                    let res = tokio::task::spawn_blocking(
                        move || -> Result<(Vec<String>, Vec<String>), CallError> {
                            let a = Args::new("job.start", &v2);
                            Ok((targets(&cx2, &a)?, identities(&cx2, &a)?))
                        },
                    )
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))??;
                    let mut v3 = v.clone();
                    v3["ids"] = json!(res.0);
                    v3["personas"] = json!(res.1);
                    v3["no_unauth"] = json!(true);
                    if let Some(m) = v3.as_object_mut() {
                        m.remove("from");
                        m.remove("host");
                        m.remove("accounts");
                    }
                    start_authz_resolved(cx, &v3, resume)
                }
                "authz_live" => {
                    let cx2 = cx.clone();
                    let v2 = v.clone();
                    let who = tokio::task::spawn_blocking(move || {
                        identities(&cx2, &Args::new("job.start", &v2))
                    })
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))??;
                    for p in who.iter().filter(|p| *p != "none") {
                        if cx.d.traffic.sessions().snapshot(p).is_none() {
                            return Err(CallError::not_found(format!("persona {p}")));
                        }
                    }
                    let mut v3 = v.clone();
                    v3["personas"] = json!(who);
                    v3["no_unauth"] = json!(true);
                    if let Some(m) = v3.as_object_mut() {
                        m.remove("accounts");
                    }
                    start_authz_live(cx, &Args::new("job.start", &v3), resume)
                }
                "ws_intruder" => start_ws_intruder(cx, &v, resume).await,
                o => Err(CallError::usage(format!(
                    "job kind must be intruder, ws_intruder, scan, crawl, script, authz, authz_live or sequencer, got {o:?}"
                ))),
            }
        }
    }
}

/// The primary key of a row in a `job.rows` order other than anomaly; rows tie-break by `n`.
fn sort_key(sort: &str, x: &jobs::Ranked) -> i64 {
    match sort {
        "status" => x.row.status,
        "len" | "length" => x.row.length.saturating_neg(),
        "time" => x.row.ttfb_us.saturating_neg(),
        _ => 0,
    }
}

/// Where the page after cursor row `n` (whose key is `key`, `None` when unknown) starts in
/// `rows`, sorted by `(sort_key, n)`. A keyset position: stable while rows are added, and
/// valid even when the cursor row itself was filtered out.
fn page_start(rows: &[jobs::Ranked], sort: &str, n: i64, key: Option<i64>) -> usize {
    let Some(key) = key else {
        return rows.len();
    };
    rows.partition_point(|x| (sort_key(sort, x), x.n) <= (key, n))
}

/// Parses `min_anomaly` from either a finite JSON number or a numeric string.
fn parse_min_anomaly(a: &Args<'_>) -> Result<Option<f64>, CallError> {
    let Some(v) = a.get("min_anomaly") else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let m = v
        .as_f64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
        .filter(|m| m.is_finite())
        .ok_or_else(|| CallError::usage("min_anomaly must be a finite number"))?;
    Ok(Some(m))
}

fn register_more(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("job.show", Effect::Reads)
            .doc("A job: state, progress, error, result, row and anomaly counts and its top 5 anomalies. A sequencer job's tokens and report are redacted unless reveal (audited).")
            .arg("job", "string", "job id or kage://job/ handle")
            .returns("map")
            .opts(&[("reveal", "bool", "sequencer tokens and report unredacted (audited)")])
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| async move {
            let a = Args::new("job.show", &v);
            let id = job_id(&a.req_str("job")?)?;
            let mut out = jobs::get(&cx.d.state, id)?.ok_or_else(|| CallError::not_found(format!("no job {id}")))?;
            let raw = job_reveal(&cx, &a, id).await?;
            let kind = out["kind"].as_str().unwrap_or_default().to_owned();
            let mut r = ranked_async(&cx, id).await?;
            out["rows"] = json!(r.len());
            out["anomalies"] = json!(r.iter().filter(|x| x.anomaly >= ANOMALY_AT).count());
            r.sort_by(|x, y| y.anomaly.total_cmp(&x.anomaly));
            let mut top: Vec<Value> = r.iter().take(5).filter(|x| x.anomaly > 0.0).map(jobs::ranked_json).collect();
            show_words(&mut top, &kind, raw);
            out["top"] = Value::Array(top);
            redact_job(&mut out, raw);
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("job.rows", Effect::Reads)
            .doc("A job's result rows without bodies (payload words, status, length, word count, time, anomaly score, recorded exchange `x`). Sort by anomaly to see outliers first.")
            .arg("job", "string", "job id or handle")
            .returns("map")
            .opts(&[
                ("sort", "string", "n (default), anomaly, status, len, time"),
                ("limit", "int", "rows (default 50)"),
                ("offset", "int", "skip rows"),
                ("after", "int", "cursor: rows after the row with this n in this order (meta.next of the previous page; stable while a job adds rows)"),
                ("status", "int", "only this status"),
                ("label", "string", "only rows with this label (authz: verdict)"),
                ("min_anomaly", "float", "only rows scoring at least this"),
                ("reveal", "bool", "sequencer tokens and report unredacted (audited)"),
            ])
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| async move {
            let a = Args::new("job.rows", &v);
            let id = job_id(&a.req_str("job")?)?;
            let kind = jobs::get(&cx.d.state, id)?
                .ok_or_else(|| CallError::not_found(format!("no job {id}")))?["kind"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let raw = job_reveal(&cx, &a, id).await?;
            let sort = a.str_or("sort", "n");
            if !["n", "anomaly", "status", "len", "length", "time"].contains(&sort.as_str()) {
                return Err(CallError::usage(format!("sort must be n, anomaly, status, len or time, got {sort:?}")));
            }
            let after = a.i64("after")?;
            if after.is_some() && sort == "anomaly" {
                return Err(CallError::usage("after needs sort n, status, len or time (anomaly scores change while a job runs); use offset"));
            }
            let min_anomaly = parse_min_anomaly(&a)?;
            let mut r = ranked_async(&cx, id).await?;
            let total = r.len();
            // The cursor row's key, from the unfiltered rows (it may be filtered away now).
            let cursor = after.map(|n| (n, r.iter().find(|x| x.n == n).map(|x| sort_key(&sort, x)).or((sort == "n").then_some(0))));
            if let Some(s) = a.i64("status")? {
                r.retain(|x| x.row.status == s);
            }
            if let Some(l) = a.str("label") {
                r.retain(|x| x.row.label == l);
            }
            if let Some(m) = min_anomaly {
                r.retain(|x| x.anomaly >= m);
            }
            if sort == "anomaly" {
                r.sort_by(|x, y| y.anomaly.total_cmp(&x.anomaly).then(x.n.cmp(&y.n)));
            } else {
                r.sort_by_key(|x| (sort_key(&sort, x), x.n));
            }
            let offset = usize::try_from(a.i64_or("offset", 0)?.max(0)).unwrap_or(0);
            let limit = usize::try_from(a.i64_or("limit", 50)?.clamp(1, 5000)).unwrap_or(50);
            let matched = r.len();
            let start = match cursor {
                Some((n, key)) => page_start(&r, &sort, n, key),
                None => offset,
            };
            let mut items: Vec<Value> = r.iter().skip(start).take(limit).map(jobs::ranked_json).collect();
            show_words(&mut items, &kind, raw);
            let shown = items.len();
            let mut meta = json!({"total": total, "matched": matched, "offset": start, "shown": shown});
            if total == jobs::MAX_RANKED {
                meta["capped"] = json!(true);
            }
            if sort != "anomaly" && start + shown < matched && let Some(last) = r.get(start + shown - 1) {
                meta["next"] = json!(last.n);
            }
            Ok(json!({"items": items, "meta": meta}))
        },
    );
    r.register(
        FnDesc::new("job.wait", Effect::Reads)
            .doc("Waits up to `timeout` seconds (≤ 55, default 50) for a job to end; still running → {pending: true} (CLI exit 5: wait again). A sequencer job's report is redacted unless reveal (audited).")
            .arg("job", "string", "job id or handle")
            .returns("map")
            .opts(&[("timeout", "int", "seconds (default 50)"), ("reveal", "bool", "sequencer tokens and report unredacted (audited)")])
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| async move {
            let a = Args::new("job.wait", &v);
            let id = job_id(&a.req_str("job")?)?;
            let secs = u64::try_from(a.i64_or("timeout", 50)?.clamp(0, 55)).unwrap_or(50);
            let raw = job_reveal(&cx, &a, id).await?;
            let mut out = wait(&cx, id, secs).await?;
            redact_job(&mut out, raw);
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("job.cancel", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Cancels a running job (rows so far are kept).")
            .arg("job", "string", "job id or handle")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("job.cancel", &v);
            let id = job_id(&a.req_str("job")?)?;
            match cx.d.jobs.live(id) {
                Some(live) => {
                    live.cancel.cancel();
                    // A cancelled job is no longer paused: its paused clock stops, so waits
                    // whose deadlines move with it (browser crawl pages) end.
                    live.ctl.set_paused(false);
                }
                None => {
                    // A paused job of an earlier daemon has no runner: end its row.
                    let n = cx
                        .d
                        .state
                        .conn()
                        .execute(
                            "UPDATE jobs SET state='cancelled', finished=?2 WHERE id=?1 AND state='paused'",
                            rusqlite::params![id, crate::util::now()],
                        )
                        .map_err(crate::state::db_err)?;
                    if n == 0 {
                        return Err(CallError::not_found(format!("job {id} is not running")));
                    }
                }
            }
            let mut out = wait(&cx, id, 10).await?;
            redact_job(&mut out, cx.exec && !cx.s.reveal_never());
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("job.pause", Effect::Mutates)
            .idempotent()
            .doc("Pauses a running job: requests in flight finish, no new one starts (or spends budget) until job.resume. A paused job keeps kaged alive and survives a daemon restart.")
            .arg("job", "string", "job id or handle")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("job.pause", &v);
            let id = job_id(&a.req_str("job")?)?;
            cx.d.jobs.pause(&cx.d.state, id)?;
            cx.d.events.emit(
                "job-paused",
                &cx.s.id,
                &format!("kage://job/{id} paused"),
                json!({"job": id}),
            );
            Ok(json!({"job": format!("kage://job/{id}"), "state": "paused"}))
        },
    );
    r.register(
        FnDesc::new("job.resume", Effect::Sends)
            .idempotent()
            .doc("Resumes a paused job, or continues a paused or interrupted one after a daemon restart from where it stopped (rows done are kept and skipped). Script jobs and intruder scripts cannot continue: job.restart starts them over.")
            .arg("job", "string", "job id or handle")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("job.resume", &v);
            let id = job_id(&a.req_str("job")?)?;
            let resumed = |done: i64| {
                cx.d.events.emit(
                    "job-resumed",
                    &cx.s.id,
                    &format!("kage://job/{id} resumed"),
                    json!({"job": id}),
                );
                json!({"job": format!("kage://job/{id}"), "state": "running", "resumed_from": done})
            };
            if cx.d.jobs.resume_live(&cx.d.state, id) {
                return Ok(resumed(jobs::done_count(&cx.d.state, id)));
            }
            let row = jobs::get(&cx.d.state, id)?.ok_or_else(|| CallError::not_found(format!("no job {id}")))?;
            let state = row["state"].as_str().unwrap_or_default().to_owned();
            if state != "paused" && state != "interrupted" {
                return Err(CallError::usage(format!("job {id} is {state}; only paused or interrupted jobs resume")));
            }
            let args = jobs::args(&cx.d.state, id)?
                .ok_or_else(|| CallError::not_found(format!("job {id} has no recorded arguments (started before kage could resume jobs)")))?;
            let col = if row["kind"] == "intruder" || row["kind"] == "ws_intruder" { "label" } else { "words" };
            let d = Arc::clone(&cx.d);
            let (done, done_count, cursor) = tokio::task::spawn_blocking(move || {
                (jobs::done_keys(&d.state, id, col), jobs::done_count(&d.state, id), jobs::cursor(&d.state, id))
            })
            .await
            .map_err(|e| CallError::runtime(e.to_string()))?;
            let pool = pool_of(&cx, &Args::new("job.resume", &args))?;
            let live = cx.d.jobs.adopt(&cx.d.state, id, &pool)?;
            let resume = Resume { id, live, done, done_count, cursor };
            if let Err(e) = start_kind(&cx, args, Some(resume)).await {
                cx.d.jobs.abandon(&cx.d.state, id, &state);
                return Err(e);
            }
            Ok(resumed(done_count))
        },
    );
    r.register(
        FnDesc::new("authz.matrix", Effect::Sends)
            .doc("The authorization matrix: replays each exchange as every identity (personas, accounts' personas, and `none` = credentials stripped) and compares each response with the recorded owner's. Verdicts: denied (401/403), same (2xx and similarity ≥ 0.85: a likely bypass, filed as an issue), unauth-same, public (anonymous gets it too), differs, error. Runs as a job; waits up to `wait` seconds for it.")
            .returns("map")
            .opts(&[
                ("from", "string", "owner exchange id(s), comma-separated"),
                ("ids", "array", "owner exchange ids"),
                ("host", "string", "recent exchanges of this host"),
                ("limit", "int", "with host: exchanges (default 100)"),
                ("personas", "array", "persona keys"),
                ("accounts", "array", "accounts (their linked persona, else a persona of the same name)"),
                ("no_unauth", "bool", "skip the unauthenticated column"),
                ("rps", "float", "requests per second per host"),
                ("wait", "int", "seconds to wait for the result (default 50, ≤ 55)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("authz.matrix", &v);
            let secs = u64::try_from(a.i64_or("wait", 50)?.clamp(0, 55)).unwrap_or(50);
            let cx2 = cx.clone();
            let v2 = v.clone();
            let (ids, who) = tokio::task::spawn_blocking(move || -> Result<(Vec<String>, Vec<String>), CallError> {
                let a = Args::new("authz.matrix", &v2);
                Ok((targets(&cx2, &a)?, identities(&cx2, &a)?))
            })
            .await
            .map_err(|e| CallError::runtime(e.to_string()))??;
            let mut v3 = v.clone();
            v3["ids"] = json!(ids);
            v3["personas"] = json!(who);
            v3["no_unauth"] = json!(true);
            if let Some(m) = v3.as_object_mut() {
                m.remove("from");
                m.remove("host");
                m.remove("accounts");
            }
            let started = start_authz_resolved(&cx, &v3, None)?;
            let id = job_id(started["job"].as_str().unwrap_or_default())?;
            // Recorded so job.restart / job.resume can run it again.
            let mut args = v3.clone();
            args["kind"] = json!("authz");
            if let Some(m) = args.as_object_mut() {
                m.remove("wait");
            }
            jobs::set_args(&cx.d.state, id, &args);
            let mut out = wait(&cx, id, secs).await?;
            if out.get("pending").is_none() {
                let rows = ranked_async(&cx, id).await?;
                out["matrix"] = rows
                    .iter()
                    .map(|r| {
                        let mut e: Value = serde_json::from_str(&r.row.extra).unwrap_or_else(|_| json!({}));
                        e["status"] = json!(r.row.status);
                        e["x"] = json!(r.row.exchange);
                        e
                    })
                    .collect();
            }
            Ok(out)
        },
    );
}

fn start_authz_resolved(cx: &Cx, v: &Value, resume: Option<Resume>) -> Result<Value, CallError> {
    start_authz(cx, &Args::new("job.start", v), resume)
}

/// Where an intruder job puts its payloads.
#[derive(Debug, PartialEq, Eq)]
struct Positions {
    /// Byte ranges of the request, in request order, each replaced by a payload.
    spans: Vec<Range<usize>>,
    /// Each span's index in the caller's list (`markers` or `offsets`), which `sets` follow.
    given: Vec<usize>,
}

impl Positions {
    /// Replaces each span of `request` with `%s`, the last first so the earlier offsets still
    /// hold (two insertion points at one offset give `%s%s`), and returns the replaced texts in
    /// request order with the marker index, ascending, of every literal `%s` outside the spans
    /// (the template has no escape: each must be filled with `%s` again).
    fn template(&self, request: &mut String) -> (Vec<String>, Vec<usize>) {
        let originals: Vec<String> = self
            .spans
            .iter()
            .map(|r| request[r.clone()].to_owned())
            .collect();
        let mut fixed = Vec::new();
        let (mut cursor, mut idx) = (0, 0);
        let mut literals = |text: &str, idx: &mut usize| {
            for _ in text.matches("%s") {
                fixed.push(*idx);
                *idx += 1;
            }
        };
        for r in &self.spans {
            literals(&request[cursor..r.start], &mut idx);
            idx += 1;
            cursor = r.end;
        }
        literals(&request[cursor..], &mut idx);
        for r in self.spans.iter().rev() {
            request.replace_range(r.clone(), "%s");
        }
        (originals, fixed)
    }
}

/// The payload positions of an intruder job from `marker`/`markers` (texts found in
/// `request`) or `offsets` (byte ranges into `raw`, which must be `request` as sent), with
/// the count of `sets` checked against them before any set is built: each may be large.
fn positions(request: &str, a: &Args<'_>, key: &str) -> Result<Positions, CallError> {
    let mut markers: Vec<String> = a.str("marker").into_iter().collect();
    markers.extend(a.strings("markers"));
    let (p, what) = match a.get("offsets") {
        Some(_) if !markers.is_empty() => {
            return Err(CallError::usage("pass offsets or marker/markers, not both"));
        }
        Some(v) => {
            if a.str(key).as_deref() != Some(request) {
                return Err(CallError::usage(format!(
                    "offsets are byte ranges into {key}: pass {key}, without vault placeholders when it edits a recorded exchange",
                )));
            }
            let spans = offsets(request, v)?;
            let given = (0..spans.len()).collect();
            (Positions { spans, given }, "offsets")
        }
        None if markers.is_empty() => {
            return Err(CallError::usage(
                "pass --marker TEXT (the value in the request to replace with each payload; --markers for several positions), --offsets, --script or --example",
            ));
        }
        None => {
            let at = marker_positions(request, &markers)?;
            let p = Positions {
                spans: at
                    .iter()
                    .map(|&(off, i)| off..off + markers[i].len())
                    .collect(),
                given: at.iter().map(|&(_, i)| i).collect(),
            };
            (p, "markers")
        }
    };
    let n = p.spans.len();
    let attack = a.str_or("attack", "sniper").to_ascii_lowercase();
    if let Some(Value::Array(s)) = a.get("sets") {
        if matches!(attack.as_str(), "sniper" | "battering_ram" | "ram") {
            if s.len() != 1 {
                return Err(CallError::usage(format!(
                    "{attack} takes 1 payload set, got {}",
                    s.len()
                )));
            }
        } else if s.len() > 1 && s.len() != n {
            return Err(CallError::usage(format!(
                "{n} {what} need 1 or {n} payload sets, got {}",
                s.len()
            )));
        }
    }
    Ok(p)
}

/// The `offsets` value (`[[start, end], …]`, or that JSON as text) as byte ranges of
/// `request`: sorted, not overlapping, in bounds and on character boundaries. An empty
/// range is an insertion point; a range may start where the one before it ends, so insertion
/// points may share an offset.
fn offsets(request: &str, v: &Value) -> Result<Vec<Range<usize>>, CallError> {
    let parsed: Value;
    let v = match v {
        Value::String(s) => {
            parsed =
                serde_json::from_str(s).map_err(|e| CallError::usage(format!("offsets: {e}")))?;
            &parsed
        }
        v => v,
    };
    let Some(pairs) = v.as_array().filter(|p| !p.is_empty()) else {
        return Err(CallError::usage(
            "offsets is a non-empty array of [start, end] byte ranges",
        ));
    };
    if pairs.len() > MAX_OFFSETS {
        return Err(CallError::usage(format!(
            "offsets: at most {MAX_OFFSETS} positions"
        )));
    }
    let mut out: Vec<Range<usize>> = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let bad = |why: &str| CallError::usage(format!("offsets: {pair} {why}"));
        let (start, end) = match pair.as_array().map(Vec::as_slice) {
            Some([s, e]) => match (s.as_u64(), e.as_u64()) {
                (Some(s), Some(e)) => (
                    usize::try_from(s).unwrap_or(usize::MAX),
                    usize::try_from(e).unwrap_or(usize::MAX),
                ),
                _ => return Err(bad("is not two non-negative integers")),
            },
            _ => return Err(bad("is not a [start, end] pair")),
        };
        if start > end {
            return Err(bad("ends before it starts"));
        }
        if end > request.len() {
            return Err(bad(&format!(
                "is past the end of raw ({} bytes)",
                request.len()
            )));
        }
        if !request.is_char_boundary(start) || !request.is_char_boundary(end) {
            return Err(bad("splits a UTF-8 character"));
        }
        if out.last().is_some_and(|p| start < p.end) {
            return Err(bad("overlaps or precedes the range before it"));
        }
        out.push(start..end);
    }
    Ok(out)
}

/// Each marker's offset in request order, as `(offset, marker index)`; a repeated marker
/// text takes its next occurrence.
fn marker_positions(request: &str, markers: &[String]) -> Result<Vec<(usize, usize)>, CallError> {
    let mut next: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    let mut at = Vec::with_capacity(markers.len());
    for (i, m) in markers.iter().enumerate() {
        let from = next.get(m.as_str()).copied().unwrap_or(0);
        let off = request
            .get(from..)
            .and_then(|r| r.find(m.as_str()))
            .map(|o| o + from)
            .filter(|_| !m.is_empty())
            .ok_or_else(|| {
                let nth = markers[..=i].iter().filter(|x| *x == m).count();
                CallError::usage(format!(
                    "marker {m:?} is not in the request (occurrence {nth})"
                ))
            })?;
        next.insert(m.as_str(), off + m.len());
        at.push((off, i));
    }
    at.sort_unstable();
    if at
        .windows(2)
        .any(|w| w[0].0 + markers[w[0].1].len() > w[1].0)
    {
        return Err(CallError::usage("markers overlap in the request"));
    }
    Ok(at)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(crate) struct TestDaemon {
        pub dir: std::path::PathBuf,
        pub d: Arc<Daemon>,
        pub cx: Cx,
    }

    impl TestDaemon {
        pub(crate) fn new(name: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("kage-stage62b-{}-{n}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let data = dir.join("kage-data");
            let paths = kage_rpc::paths::DaemonPaths::new(&data);
            paths.ensure_dirs().expect("dirs");
            let config = Arc::new(crate::config::ConfigFile::load(dir.join("kage.toml"), None));
            let traffic =
                kage_proxy::Traffic::open(&data, kage_proxy::TrafficOptions::new("127.0.0.1:0"))
                    .expect("traffic");
            let scope = crate::scope::ScopeMgr::load(data.join("scope.toml"), Arc::clone(&traffic));
            let events = crate::events::EventBus::new(Arc::clone(&traffic));
            let sessions = crate::sessions::Sessions::load(
                paths.dir.join("sessions.json"),
                Duration::from_secs(3600),
            );
            let registry = Arc::new(crate::fns::build());
            let vault = Arc::new(kage_vault::Vault::open(&data.join("_vault")).expect("vault"));
            let state = Arc::new(
                crate::state::StateDb::open(&paths.dir.join("state.sqlite")).expect("state"),
            );
            let oast =
                crate::oast::Oast::new(Arc::clone(&state), Arc::clone(&config), Arc::clone(&vault));
            let (passive, _) = crate::fns::issues::Passive::load(&data, &config.get().scan);
            let engine =
                kage_script::engine::Engine::new(registry, tokio::runtime::Handle::current());
            let d = Arc::new(Daemon {
                traffic: Arc::clone(&traffic),
                paths,
                managed: false,
                started_at: crate::util::now(),
                sessions,
                events,
                scope,
                engine,
                last_traffic: AtomicI64::new(crate::util::now()),
                execs: std::sync::atomic::AtomicUsize::new(0),
                shutdown: kage_intruder::CancellationToken::new(),
                idle_exit: Duration::from_secs(3600),
                out_seq: AtomicI64::new(0),
                protocol: kage_rpc::PROTOCOL,
                vault,
                state,
                config,
                oast,
                icpt: std::sync::Mutex::new(std::collections::BTreeMap::new()),
                rewrite_errors: Arc::default(),
                rewrite_reload: std::sync::Mutex::new(()),
                taps: crate::fns::tap::Taps::default(),
                ws_owned: std::sync::Mutex::default(),
                jobs: crate::jobs::Jobs::default(),
                pacer: crate::pacer::Pacer::default(),
                pools: crate::pools::Pools::default(),
                passive,
                browser: tokio::sync::OnceCell::new(),
                browsers: std::sync::Mutex::new(std::collections::HashMap::new()),
                browser_start: tokio::sync::Mutex::new(()),
                recordings: crate::fns::browser_login::recordings(),
                control: std::sync::Mutex::new(None),
                idem_inflight: std::sync::Mutex::default(),
                pkcs11_modules: Vec::new(),
                cli_upstream: None,
                listeners: tokio::sync::Mutex::new(Vec::new()),
                next_listener: std::sync::atomic::AtomicU64::new(1),
                net_lock: std::sync::Mutex::new(()),
                scan_lock: std::sync::Mutex::new(()),
                backup_lock: std::sync::Mutex::new(()),
                captcha_inflight: std::sync::Mutex::default(),
                masks: std::sync::Mutex::new((
                    u64::MAX,
                    std::time::Instant::now(),
                    Arc::new(Vec::new()),
                )),
            });
            d.pools.sync(&d.config.get().pools);
            let (s, _) = d
                .sessions
                .open(crate::sessions::OpenReq {
                    key: "test".to_owned(),
                    parent: String::new(),
                    name: "test".to_owned(),
                    scope: String::new(),
                    ro: false,
                    reuse: true,
                })
                .expect("session");
            let cx = Cx {
                d: Arc::clone(&d),
                s,
                exec: false,
                persona: None,
                job: None,
                rps: None,
                scan_threshold: None,
                browser: None,
            };
            Self { dir, d, cx }
        }

        pub(crate) fn set_budget(&self, cap: &str) {
            self.cx
                .s
                .settings
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert("budget.requests".to_owned(), cap.to_owned());
            super::super::http::budget_set_cap(&self.d, &self.cx.s).expect("budget_set_cap");
        }

        pub(crate) fn record_exchange(&self, method: &str, url: &str, origin: &str) -> String {
            self.d
                .traffic
                .record_raw(kage_proxy::RawExchange {
                    method: method.to_owned(),
                    url: url.to_owned(),
                    status: 200,
                    request_headers: vec![("Cookie".to_owned(), "sid=owner".to_owned())],
                    response_headers: vec![(
                        "Content-Type".to_owned(),
                        "application/json".to_owned(),
                    )],
                    response_body: b"{\"ok\":true}".to_vec(),
                    origin: origin.to_owned(),
                    ..kage_proxy::RawExchange::default()
                })
                .expect("record exchange")
        }

        pub(crate) async fn wait_job(&self, id: i64) -> Value {
            if let Some(mut live) = self.d.jobs.live(id) {
                tokio::time::timeout(Duration::from_secs(5), live.done.wait_for(|done| *done))
                    .await
                    .expect("job finishes in time")
                    .expect("watch");
            }
            jobs::get(&self.d.state, id)
                .expect("get job")
                .expect("job row")
        }
    }

    impl Drop for TestDaemon {
        fn drop(&mut self) {
            let _ = self.d.traffic.close();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn live_authz_replays_new_proxied_endpoints_once() {
        let ev = |origin: &str, method: &str, status: i32, ct: &str, url: &str| {
            kage_proxy::ExchangeEvent {
                origin: origin.into(),
                method: method.into(),
                status,
                content_type: ct.into(),
                url: url.into(),
                url_template: "/api/items/{id}".into(),
                host: "a.test".into(),
                ..kage_proxy::ExchangeEvent::default()
            }
        };
        let f = LiveFilter {
            methods: LIVE_METHODS.iter().map(|m| (*m).to_owned()).collect(),
            ..LiveFilter::default()
        };
        let none = HashSet::new();
        let api = ev(
            "proxy",
            "get",
            200,
            "application/json",
            "https://a.test/api/items/1",
        );
        assert_eq!(
            live_wanted(&api, &f, true, &none).as_deref(),
            Some("GET a.test /api/items/{id}")
        );
        assert_eq!(live_wanted(&api, &f, false, &none), None, "out of scope");
        assert_eq!(
            live_wanted(
                &ev("authz", "GET", 200, "", "https://a.test/x"),
                &f,
                true,
                &none
            ),
            None,
            "own probes"
        );
        assert_eq!(
            live_wanted(
                &ev("proxy", "GET", 302, "", "https://a.test/x"),
                &f,
                true,
                &none
            ),
            None,
            "non-2xx"
        );
        assert_eq!(
            live_wanted(
                &ev("proxy", "GET", 200, "text/css", "https://a.test/s.css"),
                &f,
                true,
                &none
            ),
            None,
            "static"
        );
        let with_static = LiveFilter {
            include_static: true,
            ..LiveFilter {
                methods: f.methods.clone(),
                ..LiveFilter::default()
            }
        };
        assert!(
            live_wanted(
                &ev("proxy", "GET", 200, "image/png", "https://a.test/i.png"),
                &with_static,
                true,
                &none
            )
            .is_some()
        );
        assert_eq!(
            live_wanted(
                &ev("proxy", "OPTIONS", 200, "", "https://a.test/x"),
                &f,
                true,
                &none
            ),
            None,
            "method filter"
        );
        let seen: HashSet<String> = ["GET a.test /api/items/{id}".to_owned()].into();
        let other_id = ev(
            "proxy",
            "GET",
            200,
            "application/json",
            "https://a.test/api/items/2",
        );
        assert_eq!(
            live_wanted(&other_id, &f, true, &seen),
            None,
            "same host, method and template"
        );
        let mut other_host = other_id.clone();
        other_host.host = "b.test".into();
        other_host.url = "https://b.test/api/items/2".into();
        assert_eq!(
            live_wanted(&other_host, &f, true, &seen).as_deref(),
            Some("GET b.test /api/items/{id}"),
            "distinct host with same method and template is not suppressed"
        );
        let mut upper_host = other_id;
        upper_host.host = "A.TEST".into();
        assert_eq!(
            live_wanted(&upper_host, &f, true, &seen),
            None,
            "host matching is case-insensitive"
        );
        let hosts = LiveFilter {
            hosts: vec!["b.test".into()],
            methods: f.methods.clone(),
            ..LiveFilter::default()
        };
        assert_eq!(live_wanted(&api, &hosts, true, &none), None, "other host");
    }

    #[test]
    fn sequencer_words_are_redacted_unless_raw() {
        let tok = "abcdefghijkl";
        let shown = shown_words("sequencer", tok, false);
        assert_eq!(shown, kage_view::redact_value(tok));
        assert_ne!(shown, tok);
        assert_eq!(shown_words("sequencer", tok, true), tok);
        assert_eq!(shown_words("intruder", tok, false), tok);
    }

    #[test]
    fn repeated_markers_take_successive_occurrences() {
        let ones = |n: usize| vec!["1".to_owned(); n];
        assert_eq!(
            marker_positions("GET /?a=1&b=1", &ones(2)).unwrap(),
            [(8, 0), (12, 1)]
        );
        assert!(marker_positions("GET /?a=1&b=1", &ones(3)).is_err());
    }

    fn pos(request: &str, v: Value) -> Result<Positions, CallError> {
        positions(request, &Args::new("job.start", &v), "raw")
    }

    #[test]
    fn ws_intruder_positions_use_the_message() {
        let msg = r#"{"op":"get","id":1}"#;
        let v = json!({"message": msg, "offsets": [[17, 18]]});
        let p = positions(msg, &Args::new("job.start", &v), "message").expect("offsets");
        assert_eq!(p.spans, vec![std::ops::Range { start: 17, end: 18 }]);
        let raw_only = json!({"raw": msg, "offsets": [[17, 18]]});
        let e = positions(msg, &Args::new("job.start", &raw_only), "message")
            .expect_err("offsets index the message");
        assert!(
            e.message
                .starts_with("offsets are byte ranges into message"),
            "{}",
            e.message
        );
        let mut template = msg.to_owned();
        let (originals, fixed) = p.template(&mut template);
        assert_eq!(
            (template.as_str(), originals, fixed),
            (r#"{"op":"get","id":%s}"#, vec!["1".to_owned()], vec![])
        );
    }

    #[test]
    fn fill_replaces_slots_in_order() {
        let words = |w: &[&str]| w.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(fill("a=%s&b=%s", &words(&["1", "2"])), "a=1&b=2");
        assert_eq!(
            fill("%s%s", &words(&["x", "%s"])),
            "x%s",
            "a literal %s goes back"
        );
        assert_eq!(fill("no slots", &words(&["1"])), "no slots");
        assert_eq!(fill("%s and %s", &words(&["only"])), "only and %s");
    }

    fn usage(r: Result<Positions, CallError>) -> String {
        let e = r.expect_err("a usage error");
        assert_eq!(e.code, "usage", "{e:?}");
        e.message
    }

    const RAW: &str = "GET /?a=1&b=é HTTP/1.1\r\n\r\n";

    #[test]
    fn intruder_offsets_mark_ranges_and_insertion_points() {
        let p = pos(
            RAW,
            json!({"raw": RAW, "offsets": [[8, 9], [12, 14], [14, 14]]}),
        )
        .expect("valid offsets");
        assert_eq!(
            p,
            Positions {
                spans: vec![8..9, 12..14, 14..14],
                given: vec![0, 1, 2]
            }
        );
        assert_eq!(&RAW[12..14], "é");
        let text = pos(RAW, json!({"raw": RAW, "offsets": "[[8, 9]]"})).expect("JSON text");
        let array = pos(RAW, json!({"raw": RAW, "offsets": [[8, 9]]})).expect("array");
        assert_eq!(text, array, "offsets as JSON text");
    }

    #[test]
    fn intruder_offsets_may_touch_or_share_an_insertion_point() {
        // `§§§§` in the app: two insertion points at one offset; ranges may also touch.
        let raw = "GET /?a=1 HTTP/1.1\r\n\r\n";
        let p = pos(
            raw,
            json!({"raw": raw, "offsets": [[5, 5], [5, 5], [5, 8], [8, 9]]}),
        )
        .expect("touching offsets");
        let mut request = raw.to_owned();
        let (originals, fixed) = p.template(&mut request);
        assert_eq!(originals, ["", "", "?a=", "1"]);
        assert!(fixed.is_empty());
        assert_eq!(request, "GET /%s%s%s%s HTTP/1.1\r\n\r\n");
    }

    #[test]
    fn intruder_literal_percent_s_is_a_fixed_marker() {
        let raw = "GET /?f=%s&a=1 HTTP/1.1\r\n\r\n";
        let p = pos(raw, json!({"raw": raw, "offsets": [[13, 14]]})).expect("offsets");
        let mut request = raw.to_owned();
        let (originals, fixed) = p.template(&mut request);
        assert_eq!(request, "GET /?f=%s&a=%s HTTP/1.1\r\n\r\n");
        assert_eq!(originals, ["1"]);
        assert_eq!(fixed, [0]);
        let raw = "GET /%s?a=1&b=%s HTTP/1.1\r\n\r\n";
        let p = pos(raw, json!({"raw": raw, "offsets": [[10, 11]]})).expect("offsets");
        let mut request = raw.to_owned();
        let (originals, fixed) = p.template(&mut request);
        assert_eq!(originals, ["1"]);
        assert_eq!(fixed, [0, 2]);
    }

    #[test]
    fn intruder_offsets_refuse_bad_ranges() {
        for (offsets, why) in [
            (json!([[6, 9], [8, 10]]), "overlaps"),
            (json!([[8, 9], [6, 7]]), "precedes"),
            (json!([[8, 99]]), "past the end"),
            (json!([[13, 14]]), "splits a UTF-8"),
            (json!([[9, 8]]), "ends before"),
            (json!([[8]]), "[start, end] pair"),
            (json!([[-1, 2]]), "non-negative"),
            (json!([]), "non-empty"),
            (json!("[[8,"), "offsets:"),
        ] {
            let msg = usage(pos(RAW, json!({"raw": RAW, "offsets": offsets})));
            assert!(msg.contains(why), "{offsets}: {msg}");
        }
        // The bad pair is named.
        let msg = usage(pos(RAW, json!({"raw": RAW, "offsets": [[1, 2], [8, 99]]})));
        assert!(msg.contains("[8,99]"), "{msg}");
        let many = vec![json!([8, 8]); MAX_OFFSETS + 1];
        let msg = usage(pos(RAW, json!({"raw": RAW, "offsets": many})));
        assert!(msg.contains("at most"), "{msg}");
    }

    #[test]
    fn intruder_offsets_exclude_markers_and_index_raw() {
        for v in [
            json!({"raw": RAW, "offsets": [[8, 9]], "marker": "1"}),
            json!({"raw": RAW, "offsets": [[8, 9]], "markers": ["1"]}),
        ] {
            assert!(usage(pos(RAW, v)).contains("not both"));
        }
        // Without raw (or when the request sent is not raw as given) they index nothing.
        assert!(usage(pos(RAW, json!({"offsets": [[8, 9]]}))).contains("pass raw"));
        assert!(
            usage(pos(
                RAW,
                json!({"raw": "GET / HTTP/1.1\r\n\r\n", "offsets": [[8, 9]]})
            ))
            .contains("pass raw")
        );
        assert!(usage(pos(RAW, json!({"raw": RAW}))).contains("--offsets"));
    }

    #[test]
    fn intruder_sets_count_follows_the_positions() {
        let two = json!([[8, 9], [12, 14]]);
        let msg = usage(pos(
            RAW,
            json!({"raw": RAW, "offsets": two, "attack": "pitchfork", "sets": [[], [], []]}),
        ));
        assert_eq!(msg, "2 offsets need 1 or 2 payload sets, got 3");
        for sets in [json!([[]]), json!([[], []])] {
            pos(
                RAW,
                json!({"raw": RAW, "offsets": two, "attack": "pitchfork", "sets": sets}),
            )
            .expect("1 or 2 sets");
        }
        let msg = usage(pos(
            RAW,
            json!({"markers": ["b", "a"], "attack": "pitchfork", "sets": [[], [], []]}),
        ));
        assert_eq!(msg, "2 markers need 1 or 2 payload sets, got 3");
        let p = pos(
            RAW,
            json!({"markers": ["b", "a"], "attack": "pitchfork", "sets": [[], []]}),
        )
        .expect("markers");
        assert_eq!(p.given, [1, 0], "sets follow the markers as given");
    }

    fn row(n: i64, status: i64) -> jobs::Ranked {
        jobs::Ranked {
            n,
            row: Row {
                status,
                ..Row::default()
            },
            anomaly: 0.0,
        }
    }

    #[test]
    fn a_filtered_out_cursor_row_still_advances() {
        // Sorted by (status, n); the cursor row (n=2, status 404) was filtered away.
        let all = [row(1, 200), row(2, 404), row(3, 200), row(4, 500)];
        let key = all.iter().find(|x| x.n == 2).map(|x| sort_key("status", x));
        let mut shown: Vec<jobs::Ranked> = all
            .iter()
            .filter(|x| x.row.status != 404)
            .cloned()
            .collect();
        shown.sort_by_key(|x| (sort_key("status", x), x.n));
        let start = page_start(&shown, "status", 2, key);
        assert_eq!(shown[start].n, 4, "resumes after the cursor's place");
        assert_eq!(page_start(&shown, "status", 3, Some(200)), 2);
        assert_eq!(page_start(&shown, "status", 9, None), shown.len());
    }

    #[test]
    fn single_packet_script_scales_connections_for_threaded_only() {
        let h1 = single_packet_script("threaded", 5);
        assert!(h1.contains("engine: \"threaded\""), "{h1}");
        assert!(h1.contains("concurrent_connections: 5"), "{h1}");
        for eng in ["http2", "http3"] {
            let s = single_packet_script(eng, 5);
            assert!(s.contains(&format!("engine: \"{eng}\"")), "{s}");
            assert!(s.contains("concurrent_connections: 1"), "{s}");
        }
    }

    #[test]
    fn normalize_identities_dedups_keeps_none_first_and_rejects_empty() {
        assert!(normalize_identities(vec![], false).is_err());
        assert!(normalize_identities(vec![], true).is_err());
        assert!(normalize_identities(vec![" ".into(), "".into()], true).is_err());
        assert_eq!(
            normalize_identities(
                vec![
                    "bob".into(),
                    "none".into(),
                    "alice".into(),
                    "bob".into(),
                    "none".into()
                ],
                true
            )
            .expect("explicit none moves to front"),
            vec!["none", "bob", "alice"]
        );
        assert_eq!(
            normalize_identities(vec!["bob".into(), "alice".into(), "bob".into()], false)
                .expect("default adds none at index 0"),
            vec!["none", "bob", "alice"]
        );
        assert_eq!(
            normalize_identities(vec!["bob".into(), "bob".into()], true)
                .expect("no_unauth keeps deduplicated personas"),
            vec!["bob"]
        );
        assert_eq!(
            normalize_identities(vec!["none".into()], true).expect("explicit none only"),
            vec!["none"]
        );
    }

    #[test]
    fn sniper_and_battering_ram_require_single_set_and_do_not_reorder() {
        for attack in ["sniper", "battering_ram", "ram"] {
            for bad in [json!([]), json!([["a"], ["b"]])] {
                let msg = usage(pos(
                    RAW,
                    json!({"markers": ["b", "a"], "attack": attack, "sets": bad}),
                ));
                assert!(msg.contains("takes 1 payload set"), "{attack} {bad}: {msg}");
            }
            pos(
                RAW,
                json!({"markers": ["b", "a"], "attack": attack, "sets": [["x"]]}),
            )
            .expect("single set accepted");
        }
    }

    #[test]
    fn issue_of_includes_lowercase_host_and_normalizes_confidence() {
        let mut ex_a = kage_proxy::ExchangeMeta {
            id: "1-1".into(),
            host: "API.Example".into(),
            method: "GET".into(),
            url: "https://api.example/items/1".into(),
            url_template: "/items/{id}".into(),
            ..kage_proxy::ExchangeMeta::default()
        };
        let mut ex_b = ex_a.clone();
        ex_b.host = "admin.example".into();
        ex_b.url = "https://admin.example/items/1".into();

        let ia = issue_of(&json!({"title": "SQLi"}), "sqli", &ex_a, "s1");
        let ib = issue_of(&json!({"title": "SQLi"}), "sqli", &ex_b, "s1");
        assert_eq!(ia.confidence, "firm", "omitted confidence defaults to firm");
        assert_eq!(ia.dedup, "active|sqli|api.example|GET|/items/{id}|SQLi");
        assert_eq!(ib.dedup, "active|sqli|admin.example|GET|/items/{id}|SQLi");
        assert_ne!(ia.dedup, ib.dedup);

        ex_a.host = "api.example".into();
        let ia_lower = issue_of(
            &json!({"title": "SQLi", "confidence": "TENTATIVE"}),
            "sqli",
            &ex_a,
            "s1",
        );
        assert_eq!(ia_lower.dedup, ia.dedup);
        assert_eq!(ia_lower.confidence, "tentative");
    }

    #[test]
    fn parse_min_anomaly_accepts_numbers_and_numeric_strings() {
        let p = |v: Value| parse_min_anomaly(&Args::new("job.rows", &v));
        assert_eq!(p(json!({})).unwrap(), None);
        assert_eq!(p(json!({"min_anomaly": null})).unwrap(), None);
        assert_eq!(p(json!({"min_anomaly": 1.5})).unwrap(), Some(1.5));
        assert_eq!(p(json!({"min_anomaly": " 2.25 "})).unwrap(), Some(2.25));
        for bad in [json!("NaN"), json!("inf"), json!("abc"), json!(true)] {
            assert!(p(json!({"min_anomaly": bad})).is_err(), "{bad}");
        }
    }

    #[test]
    fn is_request_budget_distinguishes_session_budget_from_check_limits() {
        assert!(is_request_budget(&CallError::budget(
            "request budget exhausted (1/1)"
        )));
        assert!(is_request_budget(&CallError::budget(
            "request budget of parent session p1 exhausted (2/2)"
        )));
        assert!(!is_request_budget(&CallError::budget(
            "script timed out after 600s"
        )));
        assert!(!is_request_budget(&CallError::budget(
            "script exceeded 50000000 operations"
        )));
        assert!(!is_request_budget(&CallError::runtime(
            "request budget check failed: db busy"
        )));
    }

    #[tokio::test]
    async fn record_row_preserves_raw_head_malformed_headers_and_binary_body() {
        let td = TestDaemon::new("record-row");
        let req_bytes =
            b"\t /bad<script> HTTP/1.1\r\nHost: shop.test\r\nX-Dup: 1\r\nX-Dup: 2\r\n\r\n";
        let mut resp_bytes =
            b"HTTP/1.1 200 OK\r\nBad Header: val\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n"
                .to_vec();
        let bin = [0x89u8, 0x50, 0x4e, 0x47, 0xff, 0x00, 0xfe];
        resp_bytes.extend_from_slice(&bin);
        let row = TableRow {
            id: 1,
            words: vec!["x".into()],
            label: "0".into(),
            status: 200,
            word_count: 1,
            line_count: 1,
            length: bin.len() as i64,
            ttfb_us: 100,
            ttlb_us: 200,
            connection_id: String::new(),
            interesting: false,
            error: None,
            endpoint: "https://shop.test:443".into(),
            request: req_bytes.iter().map(|&b| char::from(b)).collect(),
            response: Some(resp_bytes.iter().map(|&b| char::from(b)).collect()),
            hops: Vec::new(),
        };
        let id = record_row(&td.d, kage_proxy::origin::INTRUDER, "t", "", &row);
        assert!(!id.is_empty(), "malformed intruder row must be recorded");
        let body =
            td.d.traffic
                .read_body(&id, kage_proxy::BodySide::Resp, false, 0, 1024)
                .expect("read body");
        assert_eq!(body.data, bin);
    }

    #[tokio::test]
    async fn targets_dedups_non_adjacent_ids_preserving_order() {
        let td = TestDaemon::new("targets-dedup");
        let v = json!({"from": "1-1,1-2,1-1,1-3,1-2"});
        let got = targets(&td.cx, &Args::new("job.start", &v)).expect("targets");
        assert_eq!(got, vec!["1-1", "1-2", "1-3"]);
    }

    #[tokio::test]
    async fn start_authz_validates_persona_upfront_and_stops_interrupted_on_budget() {
        let td = TestDaemon::new("authz-budget");
        let ex1 = td.record_exchange("GET", "https://api.test/items/1", kage_proxy::origin::PROXY);
        let ex2 = td.record_exchange("GET", "https://api.test/items/2", kage_proxy::origin::PROXY);

        // Unknown persona rejected upfront before creating a job row.
        let bad = json!({"ids": [&ex1], "personas": ["missing"], "no_unauth": true});
        let err =
            start_authz(&td.cx, &Args::new("job.start", &bad), None).expect_err("unknown persona");
        assert_eq!(err.code, "not_found");
        assert_eq!(jobs::list(&td.d.state, 10).unwrap().len(), 0);

        // With budget exhausted, start_authz stops immediately as interrupted with 0 bogus rows.
        td.set_budget("0");
        let ok = json!({"ids": [&ex1, &ex2], "personas": ["none"], "no_unauth": true});
        let started = start_authz(&td.cx, &Args::new("job.start", &ok), None).expect("start");
        let id = job_id(started["job"].as_str().unwrap()).unwrap();
        let finished = td.wait_job(id).await;
        assert_eq!(finished["state"], json!("interrupted"));
        assert!(
            finished["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("request budget"),
            "{finished}"
        );
        assert_eq!(jobs::ranked(&td.d.state, id).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn start_scan_stops_interrupted_on_request_budget_without_bogus_rows() {
        let td = TestDaemon::new("scan-budget");
        let ex1 = td.record_exchange("GET", "https://api.test/a", kage_proxy::origin::PROXY);
        let ex2 = td.record_exchange("GET", "https://api.test/b", kage_proxy::origin::PROXY);
        td.set_budget("0");
        let v = json!({"ids": [&ex1, &ex2], "source": "fn check(ex) { http.send(#{url: ex.url}); [] }"});
        let a = Args::new("job.start", &v);
        let checks = check_scripts(&td.cx, &a, "low").expect("checks");
        let started = start_scan(
            &td.cx,
            &a,
            vec![ex1, ex2],
            vec!["https://api.test".into(), "https://api.test".into()],
            checks,
            Confidence::Firm,
            None,
            None,
        )
        .expect("start_scan");
        let id = job_id(started["job"].as_str().unwrap()).unwrap();
        let finished = td.wait_job(id).await;
        assert_eq!(finished["state"], json!("interrupted"), "{finished}");
        assert!(
            finished["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("request budget"),
            "{finished}"
        );
        assert_eq!(jobs::ranked(&td.d.state, id).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn start_authz_live_does_not_commit_seen_cursor_on_budget_interrupt() {
        let td = TestDaemon::new("authz-live-budget");
        td.set_budget("0");
        let v = json!({"personas": ["none"], "no_unauth": true});
        let started =
            start_authz_live(&td.cx, &Args::new("job.start", &v), None).expect("start_authz_live");
        let id = job_id(started["job"].as_str().unwrap()).unwrap();
        // Let the spawned subscriber attach, then record a proxied 2xx exchange.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ex = td.record_exchange(
            "GET",
            "https://api.test/orders/42",
            kage_proxy::origin::PROXY,
        );
        let finished = td.wait_job(id).await;
        assert_eq!(finished["state"], json!("interrupted"), "{finished}");
        assert!(
            finished["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("request budget"),
            "{finished}"
        );
        assert!(
            jobs::cursor(&td.d.state, id).is_none(),
            "interrupted endpoint must NOT be committed to seen cursor"
        );
    }

    #[tokio::test]
    async fn combo_tuples_reorders_only_for_multi_set_attacks() {
        let td = TestDaemon::new("combo-tuples");
        let raw = "GET /?a=1&b=2 HTTP/1.1\r\n\r\n";
        // Markers given out of request order: "2" (after) before "1" (earlier).
        let v_pf = json!({
            "markers": ["2", "1"],
            "attack": "pitchfork",
            "sets": [["for_b"], ["for_a"]]
        });
        let a_pf = Args::new("job.start", &v_pf);
        let at_pf = positions(raw, &a_pf, "raw").expect("pitchfork positions");
        assert_eq!(at_pf.given, [1, 0]);
        let mut req_pf = raw.to_owned();
        let (orig_pf, fixed_pf) = at_pf.template(&mut req_pf);
        let (atk, tuples) =
            combo_tuples(&td.cx, &a_pf, &at_pf, &orig_pf, &fixed_pf, &[], 10).expect("pitchfork");
        assert_eq!(atk, "pitchfork");
        // Request order is pos 0 ("1") then pos 1 ("2"): pos 0 gets "for_a", pos 1 gets "for_b".
        assert_eq!(tuples, vec![vec!["for_a", "for_b"]]);

        // Sniper with 2 sets is rejected by both positions() and combo_tuples().
        let v_sn_bad = json!({
            "markers": ["2", "1"],
            "attack": "sniper",
            "sets": [["s1"], ["s2"]]
        });
        let a_sn_bad = Args::new("job.start", &v_sn_bad);
        assert!(positions(raw, &a_sn_bad, "raw").is_err());
        assert!(combo_tuples(&td.cx, &a_sn_bad, &at_pf, &orig_pf, &fixed_pf, &[], 10).is_err());

        // Sniper with 1 set succeeds with out-of-order markers and uses that single set.
        let v_sn_ok = json!({
            "markers": ["2", "1"],
            "attack": "sniper",
            "sets": [["X"]]
        });
        let a_sn_ok = Args::new("job.start", &v_sn_ok);
        let at_sn = positions(raw, &a_sn_ok, "raw").expect("sniper positions");
        let mut req_sn = raw.to_owned();
        let (orig_sn, fixed_sn) = at_sn.template(&mut req_sn);
        let (_, tuples) =
            combo_tuples(&td.cx, &a_sn_ok, &at_sn, &orig_sn, &fixed_sn, &[], 10).expect("sniper");
        assert_eq!(tuples, vec![vec!["X", "2"], vec!["1", "X"]]);
    }
}

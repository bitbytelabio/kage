//! `seq.*` and the `sequencer` job: token randomness analysis (Burp Sequencer). Tokens come
//! from a list, from recorded responses (`--host`/`--from` with an extractor), or from a job
//! that replays one exchange N times and extracts the token from each response.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kage_diff::token::{Extract, head_pairs, redact_report, report_value};
use kage_proxy::{BodySide, ReplayMode};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use rusqlite::params;
use serde_json::{Value, json};

use super::http::{SendOpts, build_draft, send_draft};
use crate::daemon::Cx;
use crate::jobs::{self, Row};
use crate::state::db_err;

/// Default and largest sample a sequencer job collects.
const DEFAULT_COUNT: i64 = 200;
const MAX_COUNT: i64 = 20_000;

/// The extractor `cookie`/`header`/`pointer`/`regex` describe.
fn extract_of(a: &Args<'_>) -> Result<Extract, CallError> {
    Extract::new(
        a.str("cookie"),
        a.str("header"),
        a.str("pointer"),
        a.str("regex").as_deref(),
    )
    .map_err(|e| {
        CallError::usage(e)
            .with_hint("pass one of cookie, header, pointer or regex (e.g. cookie: \"SESSIONID\")")
    })
}

/// Whether `seq.analyze` reads its tokens out of recorded traffic (not `tokens` or a `job`).
/// Those are credentials: a caller mixing in tokens it knows, or narrowing with a regex, reads
/// them out of the statistics, so the call is a reveal (audited, refused under
/// `vault.reveal=never` and read-only).
pub(crate) fn reads_traffic(v: &Value) -> bool {
    let a = Args::new("seq.analyze", v);
    a.get("tokens").is_none() && a.str("job").is_none()
}

/// Tokens of recorded exchanges (`--from`/`--ids`/`--host`).
fn from_history(cx: &Cx, a: &Args<'_>, ex: &Extract) -> Result<(Vec<String>, usize), CallError> {
    let ids = super::jobs::targets(cx, a)?;
    let mut out = Vec::with_capacity(ids.len());
    for id in &ids {
        let Ok(parts) = cx.d.traffic.exchange_parts(id) else {
            continue;
        };
        let body = if ex.reads_body() {
            cx.d.traffic
                .read_body(id, BodySide::Resp, true, 0, 1 << 20)
                .map(|b| b.data)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if let Some(t) = ex.apply(&head_pairs(&parts.resp_head), &body) {
            out.push(t);
        }
    }
    Ok((out, ids.len()))
}

/// Tokens a sequencer job collected (its rows' `words`), in order.
fn from_job(cx: &Cx, job: i64) -> Result<Vec<String>, CallError> {
    let c = cx.d.state.conn();
    let mut stmt = c
        .prepare("SELECT words FROM job_rows WHERE job=? AND error='' AND words<>'' ORDER BY n")
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![job], |r| r.get::<_, String>(0))
        .map_err(db_err)?;
    rows.collect::<rusqlite::Result<_>>().map_err(db_err)
}

fn literal_tokens(a: &Args<'_>) -> Vec<String> {
    match a.get("tokens") {
        Some(Value::String(s)) => s
            .split(['\n', ','])
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => a.strings("tokens"),
    }
}

/// The summary a finished sequencer job stores: counts, rating and the redacted report (the
/// tokens themselves stay in its rows, for `seq.analyze --job`).
pub(crate) fn job_summary(tokens: &[String]) -> Value {
    let mut report = report_value(tokens, false);
    redact_report(&mut report);
    json!({
        "tokens": tokens.len(),
        "entropy_bits": report["entropy_bits"],
        "rating": report["rating"],
        "report": report,
    })
}

/// Starts a `sequencer` job: replays `--from` `count` times and keeps each response's token.
pub(crate) fn start_job(
    cx: &Cx,
    v: &Value,
    resume: Option<crate::jobs::Resume>,
) -> Result<Value, CallError> {
    let a = Args::new("job.start", v);
    let ex = extract_of(&a)?;
    let draft = build_draft(cx, &a)?;
    let count = a.i64_or("count", DEFAULT_COUNT)?.clamp(1, MAX_COUNT);
    let workers = usize::try_from(a.i64_or("concurrency", 4)?.clamp(1, 32)).unwrap_or(4);
    let persona = a.str("persona");
    if let Some(p) = &persona
        && cx.d.traffic.sessions().snapshot(p).is_none()
    {
        return Err(CallError::not_found(format!("persona {p}"))
            .with_hint("list personas with `kage persona ls`"));
    }
    let rate = Some(super::jobs::rps(cx, &a)?);
    let job = crate::jobs::Resume::or_new(resume, || {
        super::jobs::create_job(
            cx,
            "sequencer",
            &a.str_or("label", ""),
            count,
            &json!({"from": draft.parent, "url": draft.url, "count": count}),
            &super::jobs::pool_of(cx, &a)?,
        )
    })?;
    let (id, live) = (job.id, job.live);
    // A resumed job collects only the samples it still lacks.
    let next = Arc::new(AtomicUsize::new(
        usize::try_from(job.done_count).unwrap_or(0),
    ));
    let mut cx0 = cx.clone();
    cx0.job = Some(Arc::clone(&live.ctl));
    tokio::spawn(async move {
        let stopped: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..workers {
            let (cx2, draft, ex, persona, live, next, stopped) = (
                cx0.clone(),
                draft.clone(),
                ex.clone(),
                persona.clone(),
                live.clone(),
                Arc::clone(&next),
                Arc::clone(&stopped),
            );
            set.spawn(async move {
                while !live.cancel.is_cancelled()
                    && i64::try_from(next.fetch_add(1, Ordering::Relaxed)).unwrap_or(i64::MAX)
                        < count
                {
                    let res = send_draft(
                        &cx2,
                        draft.clone(),
                        SendOpts {
                            persona: persona.clone(),
                            mode: ReplayMode::Proxy,
                            http: None,
                            hooks: false,
                            origin: kage_proxy::origin::SEQUENCER.to_owned(),
                            timeout: Duration::from_secs(30),
                            rps: rate,
                            after_persona: None,
                            raw_verbatim: false,
                            refresh: true,
                            profile: None,
                        },
                    )
                    .await;
                    let row = match res {
                        Ok((r, _, _)) => {
                            let headers: Vec<(String, String)> = r
                                .headers
                                .iter()
                                .map(|h| (h.name.clone(), h.value.clone()))
                                .collect();
                            let token = ex.apply(&headers, &r.body);
                            Row {
                                error: if token.is_none() {
                                    "token not found".to_owned()
                                } else {
                                    String::new()
                                },
                                words: token.unwrap_or_default(),
                                status: i64::from(r.status),
                                length: r.body.len() as i64,
                                ttfb_us: r.duration_ms * 1000,
                                exchange: r.exchange_id,
                                ..Row::default()
                            }
                        }
                        Err(e) if e.exit == kage_rpc::exit::BUDGET => {
                            stopped
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get_or_insert_with(|| format!("stopped: {}", e.message));
                            live.cancel.cancel();
                            break;
                        }
                        // Cut short by a cancel or shutdown: collected again on resume.
                        Err(_) if live.cancel.is_cancelled() => break,
                        Err(e) => Row {
                            error: e.message,
                            ..Row::default()
                        },
                    };
                    let d = Arc::clone(&cx2.d);
                    let _ = tokio::task::spawn_blocking(move || jobs::add_row(&d.state, id, &row))
                        .await;
                }
            });
        }
        while set.join_next().await.is_some() {}
        let stop = stopped.lock().unwrap_or_else(|e| e.into_inner()).take();
        let cx3 = cx0.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let tokens = from_job(&cx3, id).unwrap_or_default();
            let (state, err) = match stop {
                Some(why) => ("done", why),
                None if live.cancel.is_cancelled() => ("cancelled", String::new()),
                None => ("done", String::new()),
            };
            super::jobs::finish(&cx3.d, id, &cx3.s.id, state, &err, job_summary(&tokens));
        })
        .await;
    });
    Ok(json!({"job": format!("kage://job/{id}"), "state": "running", "planned": count}))
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("seq.analyze", Effect::Reads)
            .doc("Analyzes token randomness (character entropy, effective bit entropy, FIPS 140-2, duplicates and counters). Sources: tokens, a sequencer job, or recorded responses (from/ids/host + extractor); collect live samples with job.start kind=\"sequencer\". Returns rating, entropy_bits, tests and scanned? (redacted for recorded tokens outside scripts or under vault.reveal=never).")
            .example("seq.analyze(#{host: \"app.example\", cookie: \"SESSIONID\", limit: 500})")
            .returns("map")
            .opts(&[
                ("tokens", "array", "token array (or one newline/comma-separated string)"),
                ("job", "string", "sequencer job id or kage://job/<id>"),
                ("from", "string", "exchange id(s) to extract tokens from"),
                ("ids", "array", "array of recorded exchange ids"),
                ("host", "string", "recent exchanges of this host"),
                ("limit", "int", "with host: max exchanges (default 100, range 1-1000)"),
                ("cookie", "string", "extract this Set-Cookie value"),
                ("header", "string", "extract this response header"),
                ("pointer", "string", "extract this JSON pointer (/a/b or a.b)"),
                ("regex", "string", "extract group 1 (else whole match) from cookie/header/body"),
                ("full", "bool", "include passing positions, not only failing ones (default false)"),
            ])
            .dynamic_effect(|v| if reads_traffic(v) { Effect::Mutates } else { Effect::Reads }),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("seq.analyze", &v);
                let mut scanned = None;
                // Tokens read from traffic are credentials: outside scripts (or with
                // vault.reveal=never) the report must not spell them out.
                let redact = !cx.exec || cx.s.reveal_never();
                let mut recorded = true;
                let tokens = if let Some(j) = a.str("job") {
                    let id = super::jobs::job_id(&j)?;
                    from_job(&cx, id)?
                } else if a.get("tokens").is_some() {
                    recorded = false;
                    literal_tokens(&a)
                } else {
                    let ex = extract_of(&a)?;
                    if !cx.exec {
                        super::vault::audit_reveal(&cx, "seq.analyze/traffic");
                    }
                    let (t, n) = from_history(&cx, &a, &ex)?;
                    scanned = Some(n);
                    t
                };
                if tokens.len() < 2 {
                    return Err(CallError::usage(format!("{} token(s) found: need at least 2", tokens.len()))
                        .with_hint("check the extractor (--cookie/--header/--pointer/--regex) or collect with `kage job start sequencer --from ID --cookie NAME`"));
                }
                let mut out = report_value(&tokens, a.bool("full")?);
                if redact && recorded {
                    redact_report(&mut out);
                }
                if let Some(n) = scanned {
                    out["scanned"] = json!(n);
                }
                Ok(out)
            })
            .await
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_summary_hides_alphabet_and_ones() {
        let toks: Vec<String> = (0..64).map(|i| format!("aa{i:04x}")).collect();
        let v = job_summary(&toks);
        assert_eq!(v["tokens"], 64);
        assert!(v["report"].get("alphabet").is_none(), "{v}");
        let failing = v
            .pointer("/report/bit_level/failing")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert!(failing.iter().all(|p| p.get("ones").is_none()), "{v}");
    }

    #[tokio::test]
    async fn start_job_rejects_unknown_persona_upfront() {
        let td = super::super::jobs::tests::TestDaemon::new("seq-persona");
        let ex = td.record_exchange("GET", "https://t.test/tok", kage_proxy::origin::PROXY);
        let v = json!({"from": ex, "cookie": "SID", "persona": "ghost", "count": 5});
        let err = start_job(&td.cx, &v, None).expect_err("unknown persona");
        assert_eq!(err.code, "not_found");
        assert_eq!(err.message, "persona ghost");
        assert_eq!(jobs::list(&td.d.state, 10).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn sequencer_budget_stop_finishes_done_with_error_and_no_bogus_rows() {
        let td = super::super::jobs::tests::TestDaemon::new("seq-budget");
        let ex = td.record_exchange("GET", "https://t.test/tok", kage_proxy::origin::PROXY);
        td.set_budget("0");
        let v = json!({"from": ex, "cookie": "SID", "count": 5, "concurrency": 2});
        let started = start_job(&td.cx, &v, None).expect("start sequencer");
        let id = super::super::jobs::job_id(started["job"].as_str().unwrap()).unwrap();
        let finished = td.wait_job(id).await;
        assert_eq!(finished["state"], json!("done"), "{finished}");
        assert!(
            finished["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("stopped: request budget"),
            "{finished}"
        );
        assert_eq!(jobs::ranked(&td.d.state, id).unwrap().len(), 0);
    }
}

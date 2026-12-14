//! `seq.*` and the `sequencer` job: token randomness analysis (Burp Sequencer). Tokens come
//! from a list, from recorded responses (`--host`/`--from` with an extractor), or from a job
//! that replays one exchange N times and extracts the token from each response.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kage_proxy::{BodySide, ReplayMode};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use regex::Regex;
use rusqlite::params;
use serde_json::{Value, json};

use super::http::{SendOpts, build_draft, send_draft};
use crate::daemon::Cx;
use crate::jobs::{self, Row};
use crate::state::db_err;

/// Default and largest sample a sequencer job collects.
const DEFAULT_COUNT: i64 = 200;
const MAX_COUNT: i64 = 20_000;
/// Longest token kept.
const MAX_TOKEN: usize = 1024;

/// Where a token sits in a response: a cookie, a header or the body, optionally narrowed by a
/// JSON pointer (body only) and a regex (first group, else the whole match).
#[derive(Clone, Debug, Default)]
pub(crate) struct Extract {
    cookie: Option<String>,
    header: Option<String>,
    json: Option<String>,
    regex: Option<Regex>,
}

impl Extract {
    pub(crate) fn from_args(a: &Args<'_>) -> Result<Self, CallError> {
        let regex = a
            .str("regex")
            .map(|r| Regex::new(&r).map_err(|e| CallError::usage(format!("regex: {e}"))))
            .transpose()?;
        let json = a.str("pointer").map(|p| {
            if p.starts_with('/') {
                p
            } else {
                format!("/{}", p.replace('.', "/"))
            }
        });
        let e = Self {
            cookie: a.str("cookie"),
            header: a.str("header"),
            json,
            regex,
        };
        if e.cookie.is_some() as u8 + e.header.is_some() as u8 > 1 {
            return Err(CallError::usage("pass one of --cookie or --header"));
        }
        if e.cookie.is_none() && e.header.is_none() && e.json.is_none() && e.regex.is_none() {
            return Err(CallError::usage(
                "say where the token is: --cookie NAME, --header NAME, --pointer /a/b or --regex RE",
            ));
        }
        Ok(e)
    }

    /// The token in a response, if present.
    pub(crate) fn apply(&self, headers: &[(String, String)], body: &[u8]) -> Option<String> {
        let header = |name: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        let mut text = if let Some(c) = &self.cookie {
            headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                .find_map(|(_, v)| {
                    let pair = v.split(';').next()?;
                    let (k, val) = pair.split_once('=')?;
                    (k.trim() == c).then(|| val.trim().trim_matches('"').to_owned())
                })?
        } else if let Some(h) = &self.header {
            header(h)?
        } else {
            String::from_utf8_lossy(body).into_owned()
        };
        if let Some(p) = &self.json {
            let v: Value = serde_json::from_str(&text).ok()?;
            text = match v.pointer(p)? {
                Value::String(s) => s.clone(),
                Value::Null => return None,
                other => other.to_string(),
            };
        }
        if let Some(re) = &self.regex {
            let caps = re.captures(&text)?;
            text = caps.get(1).or_else(|| caps.get(0))?.as_str().to_owned();
        }
        let t = text.trim();
        (!t.is_empty()).then(|| t.chars().take(MAX_TOKEN).collect())
    }
}

/// Response headers of a stored head (`HTTP/1.1 200 OK\nName: value…`).
fn head_pairs(head: &str) -> Vec<(String, String)> {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect()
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
        let body = if ex.cookie.is_some() || ex.header.is_some() {
            Vec::new()
        } else {
            cx.d.traffic
                .read_body(id, BodySide::Resp, true, 0, 1 << 20)
                .map(|b| b.data)
                .unwrap_or_default()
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

/// The report as JSON, with per-position detail trimmed unless `full`.
pub(crate) fn report_json(tokens: &[String], full: bool) -> Value {
    let r = kage_diff::token::analyze_tokens_with(tokens, full);
    let mut v = serde_json::to_value(&r).unwrap_or_default();
    if !full {
        if let Some(d) = v
            .pointer_mut("/char_level/detail")
            .and_then(Value::as_array_mut)
        {
            d.retain(|p| p["pass"] == json!(false));
            d.truncate(16);
        }
        if let Some(d) = v
            .pointer_mut("/bit_level/failing")
            .and_then(Value::as_array_mut)
        {
            d.truncate(16);
        }
    }
    v
}

/// Removes what spells out the analysed tokens: the alphabet, and which value a biased bit
/// leans to (a bit every token shares is that bit of every token). The bias stays, as
/// `bias` = |2·ones − 1|.
pub(crate) fn redact_report(v: &mut Value) {
    if let Some(o) = v.as_object_mut() {
        o.remove("alphabet");
    }
    for list in ["/bit_level/failing", "/bit_level/all"] {
        let Some(d) = v.pointer_mut(list).and_then(Value::as_array_mut) else {
            continue;
        };
        for p in d {
            if let Some(o) = p.as_object_mut()
                && let Some(ones) = o.remove("ones").and_then(|x| x.as_f64())
            {
                o.insert("bias".to_owned(), json!((2.0 * ones - 1.0).abs()));
            }
        }
    }
}

/// The summary a finished sequencer job stores: counts, rating and the redacted report (the
/// tokens themselves stay in its rows, for `seq.analyze --job`).
pub(crate) fn job_summary(tokens: &[String]) -> Value {
    let mut report = report_json(tokens, false);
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
    let ex = Extract::from_args(&a)?;
    let draft = build_draft(cx, &a)?;
    let count = a.i64_or("count", DEFAULT_COUNT)?.clamp(1, MAX_COUNT);
    let workers = usize::try_from(a.i64_or("concurrency", 4)?.clamp(1, 32)).unwrap_or(4);
    let persona = a.str("persona");
    if let Some(p) = &persona
        && cx.d.traffic.sessions().snapshot(p).is_none()
    {
        return Err(CallError::not_found(format!("persona {p}")));
    }
    let rate = Some(super::jobs::rps(cx, &a)?);
    let job = crate::jobs::Resume::or_new(resume, || {
        cx.d.jobs.create(
            &cx.d.state,
            "sequencer",
            &cx.s.id,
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
            .doc("Sequencer: how random a sample of tokens is. Character level (per-position entropy, chi-square uniformity), bit level (per-bit count and transition tests at 1 %: the passing bits are the effective entropy; hex and base64 decode exactly), FIPS 140-2 monobit/poker/runs/long-run on 20 000-bit blocks, duplicates and counters. Tokens come from `tokens`, a sequencer `job`, or recorded responses (--from/--ids/--host with --cookie/--header/--pointer/--regex). Collect live samples with `job start sequencer`.")
            .example("seq.analyze(#{host: \"app.example\", cookie: \"SESSIONID\", limit: 500})")
            .returns("map")
            .opts(&[
                ("tokens", "array", "the tokens (or one newline/comma-separated string)"),
                ("job", "string", "a sequencer job's tokens"),
                ("from", "string", "recorded exchange id(s) to extract from"),
                ("ids", "array", "recorded exchange ids"),
                ("host", "string", "recent exchanges of this host"),
                ("limit", "int", "with host: exchanges (default 100, max 1000)"),
                ("cookie", "string", "token = this Set-Cookie value"),
                ("header", "string", "token = this response header"),
                ("pointer", "string", "token = this JSON pointer in the body (/a/b or a.b)"),
                ("regex", "string", "token = group 1 (else the match) in the cookie/header/body"),
                ("full", "bool", "every position, not only failing ones"),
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
                    let ex = Extract::from_args(&a)?;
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
                let mut out = report_json(&tokens, a.bool("full")?);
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

    fn ex(v: Value) -> Extract {
        Extract::from_args(&Args::new("t", &v)).unwrap()
    }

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

    #[test]
    fn a_redacted_report_does_not_spell_out_the_tokens() {
        // A constant prefix makes constant bits: each one spells out that bit of every token.
        let toks: Vec<String> = (0..300u32)
            .map(|i| format!("abc0{:08x}", i.wrapping_mul(2_654_435_761)))
            .collect();
        let mut v = report_json(&toks, true);
        redact_report(&mut v);
        assert!(v.get("alphabet").is_none(), "{v}");
        let all = v["bit_level"]["all"]
            .as_array()
            .expect("every bit with full");
        assert_eq!(all.len() as u64, v["bit_level"]["bits"].as_u64().unwrap());
        assert!(
            all.iter()
                .all(|p| p.get("ones").is_none() && p.get("bias").is_some()),
            "{v}"
        );
        assert!(report_json(&toks, false)["bit_level"].get("all").is_none());
        let failing = v["bit_level"]["failing"].as_array().expect("failing bits");
        assert!(!failing.is_empty(), "{v}");
        for p in failing {
            assert!(p.get("ones").is_none(), "{p}");
            let bias = p["bias"].as_f64().expect("bias");
            assert!((0.0..=1.0).contains(&bias), "{p}");
        }
        assert_eq!(failing[0]["pos"], json!(0));
        assert_eq!(failing[0]["bias"], json!(1.0));
    }

    #[test]
    fn extracts_cookie_header_json_and_regex() {
        let headers = vec![
            ("Set-Cookie".to_owned(), "other=1; Path=/".to_owned()),
            (
                "set-cookie".to_owned(),
                "SID=\"abc123\"; HttpOnly".to_owned(),
            ),
            ("X-Token".to_owned(), "tok-77".to_owned()),
        ];
        let body = br#"{"data":{"token":"zz9"},"n":5}"#;
        assert_eq!(
            ex(json!({"cookie": "SID"}))
                .apply(&headers, body)
                .as_deref(),
            Some("abc123")
        );
        assert_eq!(
            ex(json!({"header": "x-token", "regex": "tok-(\\d+)"}))
                .apply(&headers, body)
                .as_deref(),
            Some("77")
        );
        assert_eq!(
            ex(json!({"pointer": "data.token"}))
                .apply(&headers, body)
                .as_deref(),
            Some("zz9")
        );
        assert_eq!(
            ex(json!({"pointer": "/n"}))
                .apply(&headers, body)
                .as_deref(),
            Some("5")
        );
        assert_eq!(ex(json!({"cookie": "missing"})).apply(&headers, body), None);
        assert!(Extract::from_args(&Args::new("t", &json!({}))).is_err());
        assert!(
            Extract::from_args(&Args::new("t", &json!({"cookie": "a", "header": "b"}))).is_err()
        );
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

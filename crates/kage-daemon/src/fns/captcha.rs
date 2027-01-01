//! `captcha.*`: 2Captcha for the captchas of a test flow: widget detection in a recorded
//! response or a live profile page, token and image solving (with an optional token injection
//! into the page), reports, and usage counters with a daily cap (budget exit 7).

use std::sync::Arc;

use base64::Engine as _;
use kage_assist::captcha::{
    IMAGE_KINDS, SolveError, TwoCaptcha, Widget, detect, image_task, solution_token, token_task,
};
use kage_proxy::BodySide;
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind};
use rusqlite::params;
use serde_json::{Map, Value, json};

use crate::daemon::{Cx, Daemon};
use crate::state::db_err;
use crate::util::{now, proxy_err};

/// Largest `--image` file.
const MAX_IMAGE: u64 = 4 << 20;

/// The 2Captcha key: `captcha.api_key` in the global config, else the vault secret
/// `2captcha.api_key`, else `KAGE_2CAPTCHA_KEY`.
fn api_key(d: &Daemon) -> Option<String> {
    let set = d.config.get().captcha.api_key.trim().to_owned();
    if !set.is_empty() {
        return Some(set);
    }
    d.vault
        .secret_get(None, None, "2captcha.api_key")
        .ok()
        .map(|(_, v)| String::from_utf8_lossy(&v).trim().to_owned())
        .or_else(|| std::env::var("KAGE_2CAPTCHA_KEY").ok())
        .filter(|k| !k.is_empty())
}

/// A 2Captcha client on `captcha.api`, resolved once, vetted as operator infrastructure under
/// the session's egress enforcement (DR-2) and pinned there.
async fn two_captcha(cx: &Cx, key: &str) -> Result<TwoCaptcha, CallError> {
    let api = cx.d.config.get().captcha.api;
    let p = crate::egress::infra_pin(crate::egress::enforced_rules(cx).as_ref(), &api).await?;
    Ok(TwoCaptcha::new(key, &api).pinned(&p.host, &p.addrs))
}

fn solve_err(e: SolveError) -> CallError {
    match e {
        SolveError::Unsupported(m) => CallError::usage(m)
            .with_hint("check type/kind and required options with kage ref captcha.solve"),
        SolveError::Api { ref code, .. } if code == "ERROR_ZERO_BALANCE" => {
            CallError::budget(e.to_string()).with_hint("top up the 2Captcha balance")
        }
        other => CallError::runtime(other.to_string()),
    }
}

/// Solves attempted today (UTC) across the project.
fn today(d: &Daemon) -> i64 {
    let start = now() - now().rem_euclid(86_400);
    d.state
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM captcha_log WHERE ts>=? AND kind NOT LIKE 'report:%'",
            params![start],
            |r| r.get(0),
        )
        .unwrap_or(0)
}

fn log(d: &Daemon, session: &str, kind: &str, ok: bool, task: &str, cost: &str, err: &str) {
    let _ = d.state.conn().execute(
        "INSERT INTO captcha_log(ts,session,kind,ok,task_id,cost,error) VALUES(?,?,?,?,?,?,?)",
        params![now(), session, kind, i64::from(ok), task, cost, err],
    );
}

/// RAII reservation of one in-flight captcha solve counted against both session
/// (`captcha.max_solves`) and project daily (`captcha.cap`) limits. Released atomically with
/// the `captcha_log` insert on [`Self::commit`] or on drop if the solve aborts early.
struct CaptchaSlot {
    d: Arc<Daemon>,
    session: String,
    active: bool,
}

impl CaptchaSlot {
    fn reserve(
        d: &Arc<Daemon>,
        session: &str,
        session_cap: Option<i64>,
        daily_cap: i64,
    ) -> Result<Self, CallError> {
        let mut inflight = d.captcha_inflight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(max) = session_cap {
            let logged: i64 = d
                .state
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM captcha_log WHERE session=? AND kind NOT LIKE 'report:%'",
                    params![session],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let active = *inflight.by_session.get(session).unwrap_or(&0);
            let used = logged + active;
            if used >= max {
                return Err(CallError::budget(format!(
                    "this session's captcha budget is spent ({used}/{max})"
                ))
                .with_hint("kage session set captcha.max_solves=N"));
            }
        }
        let used_today = today(d) + inflight.total;
        if used_today >= daily_cap {
            return Err(CallError::budget(format!(
                "captcha cap reached ({used_today}/{daily_cap} today)"
            ))
            .with_hint("kage config set captcha.cap N"));
        }
        inflight.total += 1;
        *inflight.by_session.entry(session.to_owned()).or_insert(0) += 1;
        Ok(Self {
            d: Arc::clone(d),
            session: session.to_owned(),
            active: true,
        })
    }

    fn release_locked(inflight: &mut crate::daemon::CaptchaInFlight, session: &str) {
        inflight.total = (inflight.total - 1).max(0);
        if let Some(n) = inflight.by_session.get_mut(session) {
            if *n <= 1 {
                inflight.by_session.remove(session);
            } else {
                *n -= 1;
            }
        }
    }

    fn commit(mut self, kind: &str, ok: bool, task: &str, cost: &str, err: &str) -> i64 {
        let mut inflight = self
            .d
            .captcha_inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        log(&self.d, &self.session, kind, ok, task, cost, err);
        if self.active {
            Self::release_locked(&mut inflight, &self.session);
            self.active = false;
        }
        today(&self.d)
    }
}

impl Drop for CaptchaSlot {
    fn drop(&mut self) {
        if self.active {
            let mut inflight = self
                .d
                .captcha_inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Self::release_locked(&mut inflight, &self.session);
            self.active = false;
        }
    }
}

/// Widgets of a recorded response or a running profile's page; `(widgets, page url)`.
async fn widgets(cx: &Cx, a: &Args<'_>) -> Result<(Vec<Widget>, String), CallError> {
    if let Some(p) = a.str("profile") {
        let (html, url) = super::browser::page_html(cx, &p).await?;
        return Ok((detect(&html), url));
    }
    let raw = a.str("from").or_else(|| a.str("target")).ok_or_else(|| {
        CallError::usage("pass an exchange (--from ID) or --profile NAME")
            .with_hint("e.g. kage captcha detect ID or --profile alice")
    })?;
    let id = Handle::id_of(&raw, Kind::Exchange)
        .map_err(|e| {
            CallError::usage(e.to_string()).with_hint("pass an exchange id or kage://ex/ID")
        })?
        .id;
    let d = Arc::clone(&cx.d);
    tokio::task::spawn_blocking(move || -> Result<_, CallError> {
        let meta = d.traffic.meta(&id).map_err(proxy_err)?;
        let body = d
            .traffic
            .read_body(&id, BodySide::Resp, true, 0, 4 << 20)
            .map_err(proxy_err)?;
        Ok((detect(&body.text()), meta.url))
    })
    .await
    .map_err(|e| CallError::runtime(e.to_string()))?
}

/// JS setting a solved token where the widget's form reads it.
fn inject_js(kind: &str, token: &str) -> String {
    let t = serde_json::to_string(token).unwrap_or_default();
    let field = match kind {
        "turnstile" => "cf-turnstile-response",
        "recaptcha" | "recaptcha-v3" => "g-recaptcha-response",
        "hcaptcha" => "h-captcha-response",
        "friendly" => "frc-captcha-solution",
        _ => "captcha-response",
    };
    format!(
        "(() => {{ let n = 0; for (const el of document.querySelectorAll('[name=\"{field}\"], #{field}')) {{ el.value = {t}; el.innerHTML = {t}; n++; }} return n; }})()"
    )
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("captcha.detect", Effect::Reads)
            .doc("Detects captcha widgets and sitekeys in a recorded response or running browser profile. Finds reCAPTCHA v2/v3/Enterprise, Turnstile, FunCaptcha, GeeTest v4, MTCaptcha, Friendly, Yandex and hCaptcha; returns {items, meta: {url, total}}.")
            .opt_arg("from", "string", "exchange id or handle")
            .returns("map")
            .example(r#"captcha.detect(ex.id).items"#)
            .opts(&[("profile", "string", "running browser profile name")]),
        |cx: Cx, v| async move {
            let a = Args::new("captcha.detect", &v);
            let (w, url) = widgets(&cx, &a).await?;
            Ok(json!({"items": w, "meta": {"url": url, "total": w.len()}}))
        },
    );
    r.register(
        FnDesc::new("captcha.solve", Effect::Sends)
            .doc("Solves a token or image captcha via 2Captcha. Key: config captcha.api_key, secret 2captcha.api_key or KAGE_2CAPTCHA_KEY. Counts against daily config captcha.cap and session captcha.max_solves (exit 7); returns {task_id, cost, kind, url, solution, token?, today, cap, injected?}.")
            .returns("map")
            .example(r#"captcha.solve(#{from: ex.id, profile: "alice", inject: true}).token"#)
            .opts(&[
                ("type", "string", "token captcha type (hcaptcha is unsupported by 2Captcha)"),
                ("sitekey", "string", "site key (with type and url)"),
                ("url", "string", "page URL (with type and sitekey)"),
                ("action", "string", "reCAPTCHA v3 / Turnstile action"),
                ("enterprise", "bool", "reCAPTCHA Enterprise"),
                ("invisible", "bool", "invisible reCAPTCHA"),
                ("user_agent", "string", "user agent for UA-bound tasks"),
                ("from", "string", "exchange id/handle to detect widget in"),
                ("profile", "string", "running profile to detect in (and inject into)"),
                ("inject", "bool", "with profile: set solved token in the page form"),
                ("image", "file_or_text", "image/audio file (<= 4 MiB) or base64 (not needed for kind=text)"),
                ("kind", "string", "image kind (default normal)"),
                ("comment", "string", "instructions or question (required for text, grid, boundingbox, drawaround)"),
            ])
            .enum_values(
                "type",
                &[
                    "recaptcha",
                    "recaptcha-v3",
                    "turnstile",
                    "funcaptcha",
                    "geetest",
                    "mtcaptcha",
                    "friendly",
                    "yandex",
                ],
            )
            .enum_values("kind", IMAGE_KINDS),
        |cx: Cx, v| async move {
            let a = Args::new("captcha.solve", &v);
            // Validate all arguments and build the task BEFORE reserving caps or spending budget.
            let inject = a.bool("inject")?;
            let image_arg = a.str("image");
            let kind_arg = a.str("kind");
            let (task, kind, url) = if image_arg.is_some() || kind_arg.as_deref() == Some("text") {
                let kind = kind_arg.unwrap_or_else(|| "normal".to_owned());
                let b64 = if kind == "text" {
                    String::new()
                } else {
                    let img = image_arg.unwrap_or_default();
                    let (d, img_path) = (Arc::clone(&cx.d), img.clone());
                    let file = tokio::task::spawn_blocking(move || {
                        crate::confine::read_file_or_text(&d, &img_path, MAX_IMAGE, "image")
                    })
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))??;
                    match file {
                        Some(bytes) => base64::engine::general_purpose::STANDARD.encode(bytes),
                        None => img,
                    }
                };
                let mut extra = Map::new();
                if let Some(c) = a.str("comment") {
                    extra.insert("comment".into(), json!(c));
                }
                (
                    image_task(&kind, &b64, &extra).map_err(solve_err)?,
                    kind,
                    String::new(),
                )
            } else {
                let (w, url) = if let Some(t) = a.str("type") {
                    let w = Widget {
                        kind: t,
                        sitekey: a
                            .req_str("sitekey")
                            .map_err(|e| e.with_hint("pass sitekey with type and url, or omit type and use from/profile"))?,
                        enterprise: a.bool("enterprise")?,
                        invisible: a.bool("invisible")?,
                        action: a.str_or("action", ""),
                        api_host: String::new(),
                    };
                    (
                        w,
                        a.req_str("url")
                            .map_err(|e| e.with_hint("pass url with type and sitekey"))?,
                    )
                } else {
                    let (mut ws, url) = widgets(&cx, &a).await?;
                    if ws.is_empty() {
                        return Err(CallError::not_found("no captcha widget found")
                            .with_hint("pass --type, --sitekey and --url"));
                    }
                    (ws.remove(0), url)
                };
                let ua = match (a.str("user_agent"), a.str("profile")) {
                    (Some(u), _) => u,
                    (None, Some(p)) => {
                        let r = cx
                            .d
                            .browsers
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&p)
                            .cloned();
                        match r {
                            Some(r) => r
                                .eval("navigator.userAgent")
                                .await
                                .ok()
                                .and_then(|v| v.as_str().map(str::to_owned))
                                .unwrap_or_default(),
                            None => String::new(),
                        }
                    }
                    _ => String::new(),
                };
                (token_task(&w, &url, &ua).map_err(solve_err)?, w.kind, url)
            };
            let key = {
                let d = Arc::clone(&cx.d);
                tokio::task::spawn_blocking(move || api_key(&d))
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))?
                    .ok_or_else(|| {
                        CallError::new("captcha_unconfigured", "no 2Captcha API key", 2)
                            .with_hint("kage config set captcha.api_key KEY --layer global (or kage secret set 2captcha.api_key KEY)")
                    })?
            };
            // Pin operator infrastructure BEFORE reserving a solve slot or spending budget.
            let client = two_captcha(&cx, &key).await?;
            let cap = i64::from(cx.d.config.get().captcha.cap);
            let session_cap = cx
                .s
                .setting("captcha.max_solves")
                .and_then(|v| v.parse::<i64>().ok());
            let slot = {
                let d = Arc::clone(&cx.d);
                let sid = cx.s.id.clone();
                tokio::task::spawn_blocking(move || {
                    CaptchaSlot::reserve(&d, &sid, session_cap, cap)
                })
                .await
                .map_err(|e| CallError::runtime(e.to_string()))??
            };
            // A solve is an outbound request of the session: its request budget covers it.
            // If spend_async fails, `slot` drops and releases its in-flight reservation.
            super::http::spend_async(&cx, 1).await?;
            let res = client.solve(task).await;
            let k2 = kind.clone();
            let logged = res
                .as_ref()
                .map(|s| (s.task_id.to_string(), s.cost.clone()))
                .map_err(ToString::to_string);
            let count = tokio::task::spawn_blocking(move || match &logged {
                Ok((t, c)) => slot.commit(&k2, true, t, c, ""),
                Err(e) => slot.commit(&k2, false, "", "", e),
            })
            .await
            .unwrap_or(0);
            let ok = res.is_ok();
            cx.d.events.emit(
                "captcha",
                &cx.s.id,
                &format!(
                    "{kind} {} today={count}/{cap}",
                    if ok { "solved" } else { "failed" }
                ),
                json!({"kind": kind, "ok": ok, "today": count, "cap": cap}),
            );
            let s = res.map_err(solve_err)?;
            let token = solution_token(&s.solution);
            let mut out = json!({"task_id": s.task_id, "cost": s.cost, "kind": kind, "url": url, "solution": s.solution, "today": count, "cap": cap});
            if let Some(t) = &token {
                out["token"] = json!(t);
            }
            if inject
                && let (Some(p), Some(t)) = (a.str("profile"), token)
            {
                let r = cx
                    .d
                    .browsers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&p)
                    .cloned();
                if let Some(r) = r {
                    out["injected"] = r.eval(&inject_js(&kind, &t)).await.unwrap_or(Value::Null);
                }
            }
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("captcha.report", Effect::Sends)
            .doc("Reports to 2Captcha whether a solution was accepted (refunds wrong ones). Returns {task_id, reported}.")
            .arg("task_id", "int", "task id from captcha.solve")
            .arg("correct", "bool", "whether the site accepted it")
            .returns("map")
            .example(r#"captcha.report(12345678, false)"#),
        |cx: Cx, v| async move {
            let a = Args::new("captcha.report", &v);
            let id = a
                .i64("task_id")?
                .filter(|&n| n > 0)
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| {
                    CallError::usage("task_id must be a positive integer")
                        .with_hint("pass task_id returned by captcha.solve")
                })?;
            if a.get("correct").is_none()
                || matches!(a.get("correct"), Some(Value::String(s)) if s.trim().is_empty())
            {
                return Err(CallError::usage("correct must be a boolean")
                    .with_hint("pass true if accepted or false to report bad"));
            }
            let correct = a.bool("correct")?;
            let d = Arc::clone(&cx.d);
            let key = tokio::task::spawn_blocking(move || api_key(&d))
                .await
                .map_err(|e| CallError::runtime(e.to_string()))?
                .ok_or_else(|| {
                    CallError::new("captcha_unconfigured", "no 2Captcha API key", 2)
                        .with_hint("kage config set captcha.api_key KEY --layer global (or kage secret set 2captcha.api_key KEY)")
                })?;
            let client = two_captcha(&cx, &key).await?;
            super::http::spend_async(&cx, 1).await?;
            client.report(id, correct).await.map_err(solve_err)?;
            let d = Arc::clone(&cx.d);
            let sid = cx.s.id.clone();
            let kind = if correct {
                "report:correct"
            } else {
                "report:incorrect"
            };
            let task = id.to_string();
            let _ =
                tokio::task::spawn_blocking(move || log(&d, &sid, kind, true, &task, "", "")).await;
            Ok(json!({"task_id": id, "reported": if correct { "correct" } else { "incorrect" }}))
        },
    );
    r.register(
        FnDesc::new("captcha.usage", Effect::Reads)
            .doc("Reports captcha solves, failures and reports per session and against today's cap. With balance=true, also queries the 2Captcha balance (sends); returns {items, meta: {solved, failed, reports, today, cap, kinds, configured, balance?}}.")
            .returns("map")
            .example(r#"captcha.usage(#{balance: true}).meta"#)
            .opts(&[("balance", "bool", "also query the 2Captcha balance (sends)")])
            .escalates("balance", Effect::Sends),
        |cx: Cx, v| async move {
            let a = Args::new("captcha.usage", &v);
            let want_balance = a.bool("balance")?;
            let d = Arc::clone(&cx.d);
            let (rows, used_today, key) = tokio::task::spawn_blocking(move || -> Result<_, CallError> {
                let rows: Vec<Value> = {
                    let c = d.state.conn();
                    let mut st = c
                        .prepare(
                            "SELECT session, SUM(CASE WHEN kind NOT LIKE 'report:%' AND ok=1 THEN 1 ELSE 0 END), SUM(CASE WHEN kind NOT LIKE 'report:%' AND ok=0 THEN 1 ELSE 0 END), SUM(CASE WHEN kind LIKE 'report:%' THEN 1 ELSE 0 END) FROM captcha_log GROUP BY session ORDER BY session",
                        )
                        .map_err(db_err)?;
                    st.query_map([], |r| Ok(json!({"session": r.get::<_, String>(0)?, "solved": r.get::<_, i64>(1)?, "failed": r.get::<_, i64>(2)?, "reports": r.get::<_, i64>(3)?})))
                        .map_err(db_err)?
                        .collect::<rusqlite::Result<_>>()
                        .map_err(db_err)?
                };
                Ok((rows, today(&d), api_key(&d)))
            })
            .await
            .map_err(|e| CallError::runtime(e.to_string()))??;
            let total = |k: &str| rows.iter().map(|r| r[k].as_i64().unwrap_or(0)).sum::<i64>();
            let mut out = json!({
                "items": rows,
                "meta": {
                    "solved": total("solved"),
                    "failed": total("failed"),
                    "reports": total("reports"),
                    "today": used_today,
                    "cap": cx.d.config.get().captcha.cap,
                    "kinds": IMAGE_KINDS,
                    "configured": key.is_some(),
                },
            });
            if want_balance
                && let Some(k) = key
            {
                let client = two_captcha(&cx, &k).await?;
                super::http::spend_async(&cx, 1).await?;
                out["meta"]["balance"] = json!(client.balance().await.map_err(solve_err)?);
            }
            Ok(out)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::super::persona::tests::TestEnv;
    use super::*;

    #[tokio::test]
    async fn captcha_slot_prevents_concurrent_cap_bypass_and_releases_on_drop_or_commit() {
        let env = TestEnv::new("captcha-slot");
        // Daily cap = 2, session cap = 1.
        let s1 = CaptchaSlot::reserve(&env.d, "sess-a", Some(1), 2).expect("first");
        // Same session hits session cap = 1 while s1 is in flight.
        let err = CaptchaSlot::reserve(&env.d, "sess-a", Some(1), 2)
            .err()
            .expect("session cap");
        assert_eq!(err.code, "budget");
        // Another session can take slot 2 (up to daily cap = 2).
        let s2 = CaptchaSlot::reserve(&env.d, "sess-b", Some(2), 2).expect("second");
        // Third concurrent solve hits daily cap = 2.
        let err = CaptchaSlot::reserve(&env.d, "sess-c", Some(2), 2)
            .err()
            .expect("daily cap");
        assert_eq!(err.code, "budget");
        // Dropping s2 releases its in-flight slot so sess-c can reserve it.
        drop(s2);
        let s3 = CaptchaSlot::reserve(&env.d, "sess-c", Some(2), 2).expect("after drop");
        // Committing s1 atomically writes captcha_log and releases in-flight reservation:
        // logged(1) + inflight(1 for s3) == daily_cap(2), so another reserve still fails.
        assert_eq!(s1.commit("normal", true, "101", "0.001", ""), 1);
        let err = CaptchaSlot::reserve(&env.d, "sess-d", Some(2), 2)
            .err()
            .expect("still capped");
        assert_eq!(err.code, "budget");
        drop(s3);
    }

    #[tokio::test]
    async fn captcha_solve_text_kind_works_without_image_and_preserves_budget_on_error() {
        let env = TestEnv::new("captcha-text");
        // kind="text" without comment hits image_task validation, NOT token-mode error.
        let err = env
            .call("captcha.solve", json!({"kind": "text"}))
            .await
            .unwrap_err();
        assert_eq!(err.code, "usage");
        assert!(err.message.contains("comment"), "{}", err.message);
        assert_eq!(env.d.state.budget_sent(&env.cx.s.id), 0);

        // kind="text" with comment builds TextCaptchaTask without requiring `image` and reaches
        // api_key check (`captcha_unconfigured` if no env key is set).
        if std::env::var("KAGE_2CAPTCHA_KEY")
            .ok()
            .filter(|s| !s.is_empty())
            .is_none()
        {
            let err = env
                .call(
                    "captcha.solve",
                    json!({"kind": "text", "comment": "What is 2+2?"}),
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, "captcha_unconfigured");
            assert_eq!(env.d.state.budget_sent(&env.cx.s.id), 0);
        }
    }

    #[tokio::test]
    async fn captcha_report_validates_args_and_egress_before_spending_budget() {
        let env = TestEnv::new("captcha-report");
        env.d
            .vault
            .secret_set(None, "tool", "2captcha.api_key", b"test-key", &json!({}))
            .unwrap();
        for bad in [
            json!({"task_id": -1, "correct": true}),
            json!({"task_id": 0, "correct": true}),
            json!({"task_id": "", "correct": true}),
            json!({"task_id": 123, "correct": ""}),
        ] {
            let err = env.call("captcha.report", bad.clone()).await.unwrap_err();
            assert_eq!(err.code, "usage", "{bad}");
            assert_eq!(env.d.state.budget_sent(&env.cx.s.id), 0);
        }
        // Egress block prevents budget spend.
        env.set_setting("scope.enforce", "true");
        env.d
            .config
            .set("captcha.api", "http://127.0.0.1:9")
            .unwrap();
        let err = env
            .call("captcha.report", json!({"task_id": 123, "correct": true}))
            .await
            .unwrap_err();
        assert_eq!(err.code, "scope_blocked");
        assert_eq!(env.d.state.budget_sent(&env.cx.s.id), 0);
    }

    #[tokio::test]
    async fn captcha_usage_reports_configured_meta() {
        let env = TestEnv::new("captcha-usage");
        let before = env.call("captcha.usage", json!({})).await.unwrap();
        let expected_before = std::env::var("KAGE_2CAPTCHA_KEY")
            .ok()
            .is_some_and(|s| !s.is_empty());
        assert_eq!(before["meta"]["configured"], json!(expected_before));
        env.d
            .vault
            .secret_set(None, "tool", "2captcha.api_key", b"k123", &json!({}))
            .unwrap();
        let after = env.call("captcha.usage", json!({})).await.unwrap();
        assert_eq!(after["meta"]["configured"], json!(true));
    }
}

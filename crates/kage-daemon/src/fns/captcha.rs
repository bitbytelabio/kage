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

fn api_key(d: &Daemon) -> Option<String> {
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
        SolveError::Unsupported(m) => CallError::usage(m),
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

/// Widgets of a recorded response or a running profile's page; `(widgets, page url)`.
async fn widgets(cx: &Cx, a: &Args<'_>) -> Result<(Vec<Widget>, String), CallError> {
    if let Some(p) = a.str("profile") {
        let (html, url) = super::browser::page_html(cx, &p).await?;
        return Ok((detect(&html), url));
    }
    let raw = a
        .str("from")
        .or_else(|| a.str("target"))
        .ok_or_else(|| CallError::usage("pass an exchange (--from ID) or --profile NAME"))?;
    let id = Handle::id_of(&raw, Kind::Exchange)
        .map_err(|e| CallError::usage(e.to_string()))?
        .id;
    let d = Arc::clone(&cx.d);
    tokio::task::spawn_blocking(move || -> Result<_, CallError> {
        let meta = d.traffic.meta(&id).map_err(proxy_err)?;
        let body = d
            .traffic
            .read_body(&id, BodySide::Resp, true, 0, 4 << 20)
            .map_err(proxy_err)?;
        Ok((detect(&String::from_utf8_lossy(&body.data)), meta.url))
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
            .doc("Captcha widgets (reCAPTCHA v2/v3/Enterprise, Turnstile, FunCaptcha, GeeTest v4, MTCaptcha, Friendly, Yandex, hCaptcha) with their sitekeys, in a recorded response or a running profile's page.")
            .opt_arg("from", "string", "exchange id or handle")
            .returns("map")
            .opts(&[("profile", "string", "a running browser profile")]),
        |cx: Cx, v| async move {
            let a = Args::new("captcha.detect", &v);
            let (w, url) = widgets(&cx, &a).await?;
            Ok(json!({"items": w, "meta": {"url": url, "total": w.len()}}))
        },
    );
    r.register(
        FnDesc::new("captcha.solve", Effect::Sends)
            .doc("Solves a captcha with 2Captcha (key: secret 2captcha.api_key). Token captchas: --type/--sitekey/--url, or detected from --from (exchange) or --profile (live page; --inject puts the token into the page's form). Image captchas: --image FILE|base64 with --kind normal|text|grid|coordinates|rotate|boundingbox|drawaround|audio. Counted per day against config captcha.cap (exit 7 beyond).")
            .returns("map")
            .opts(&[
                ("type", "string", "recaptcha, recaptcha-v3, turnstile, funcaptcha, geetest, mtcaptcha, friendly, yandex"),
                ("sitekey", "string", "site key"),
                ("url", "string", "page URL"),
                ("action", "string", "reCAPTCHA v3 / Turnstile action"),
                ("enterprise", "bool", "reCAPTCHA Enterprise"),
                ("invisible", "bool", "invisible reCAPTCHA"),
                ("user_agent", "string", "user agent for UA-bound tasks"),
                ("from", "string", "exchange to detect the widget in"),
                ("profile", "string", "running profile to detect in (and inject into)"),
                ("inject", "bool", "with profile: set the token in the page"),
                ("image", "file_or_text", "image captcha: file path or base64"),
                ("kind", "string", "image kind (default normal)"),
                ("comment", "string", "image instructions / text question"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("captcha.solve", &v);
            let d = Arc::clone(&cx.d);
            let (key, used) = tokio::task::spawn_blocking(move || (api_key(&d), today(&d))).await.map_err(|e| CallError::runtime(e.to_string()))?;
            let key = key.ok_or_else(|| CallError::new("captcha_unconfigured", "no 2Captcha API key", 2).with_hint("kage secret set 2captcha.api_key KEY"))?;
            // A solve is an outbound request of the session: its request budget covers it.
            super::http::spend_async(&cx, 1).await?;
            let cap = i64::from(cx.d.config.get().captcha.cap);
            if let Some(max) = cx.s.setting("captcha.max_solves").and_then(|v| v.parse::<i64>().ok()) {
                let mine: i64 = cx
                    .d
                    .state
                    .conn()
                    .query_row("SELECT COUNT(*) FROM captcha_log WHERE session=? AND kind NOT LIKE 'report:%'", params![cx.s.id], |r| r.get(0))
                    .unwrap_or(0);
                if mine >= max {
                    return Err(CallError::budget(format!("this session's captcha budget is spent ({mine}/{max})"))
                        .with_hint("kage session set captcha.max_solves=N"));
                }
            }
            if used >= cap {
                return Err(CallError::budget(format!("captcha cap reached ({used}/{cap} today)")).with_hint("kage config set captcha.cap N"));
            }
            let (task, kind, url) = if let Some(img) = a.str("image") {
                let file = {
                    let (d, img) = (Arc::clone(&cx.d), img.clone());
                    tokio::task::spawn_blocking(move || crate::confine::read_file_or_text(&d, &img, MAX_IMAGE, "image"))
                        .await
                        .map_err(|e| CallError::runtime(e.to_string()))??
                };
                let b64 = match file {
                    Some(bytes) => base64::engine::general_purpose::STANDARD.encode(bytes),
                    None => img,
                };
                let kind = a.str_or("kind", "normal");
                let mut extra = Map::new();
                if let Some(c) = a.str("comment") {
                    extra.insert("comment".into(), json!(c));
                }
                (image_task(&kind, &b64, &extra).map_err(solve_err)?, kind, String::new())
            } else {
                let (w, url) = if let Some(t) = a.str("type") {
                    let w = Widget {
                        kind: t,
                        sitekey: a.req_str("sitekey")?,
                        enterprise: a.bool("enterprise")?,
                        invisible: a.bool("invisible")?,
                        action: a.str_or("action", ""),
                        api_host: String::new(),
                    };
                    (w, a.req_str("url")?)
                } else {
                    let (mut ws, url) = widgets(&cx, &a).await?;
                    if ws.is_empty() {
                        return Err(CallError::not_found("no captcha widget found").with_hint("pass --type, --sitekey and --url"));
                    }
                    (ws.remove(0), url)
                };
                let ua = match (a.str("user_agent"), a.str("profile")) {
                    (Some(u), _) => u,
                    (None, Some(p)) => {
                        let r = cx.d.browsers.lock().unwrap_or_else(|e| e.into_inner()).get(&p).cloned();
                        match r {
                            Some(r) => r.eval("navigator.userAgent").await.ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default(),
                            None => String::new(),
                        }
                    }
                    _ => String::new(),
                };
                (token_task(&w, &url, &ua).map_err(solve_err)?, w.kind, url)
            };
            let client = two_captcha(&cx, &key).await?;
            let res = client.solve(task).await;
            let d = Arc::clone(&cx.d);
            let sid = cx.s.id.clone();
            let k2 = kind.clone();
            let logged = res.as_ref().map(|s| (s.task_id.to_string(), s.cost.clone())).map_err(ToString::to_string);
            let count = tokio::task::spawn_blocking(move || {
                match &logged {
                    Ok((t, c)) => log(&d, &sid, &k2, true, t, c, ""),
                    Err(e) => log(&d, &sid, &k2, false, "", "", e),
                }
                today(&d)
            })
            .await
            .unwrap_or(0);
            let ok = res.is_ok();
            cx.d.events.emit(
                "captcha",
                &cx.s.id,
                &format!("{kind} {} today={count}/{cap}", if ok { "solved" } else { "failed" }),
                json!({"kind": kind, "ok": ok, "today": count, "cap": cap}),
            );
            let s = res.map_err(solve_err)?;
            let token = solution_token(&s.solution);
            let mut out = json!({"task_id": s.task_id, "cost": s.cost, "kind": kind, "url": url, "solution": s.solution, "today": count, "cap": cap});
            if let Some(t) = &token {
                out["token"] = json!(t);
            }
            if a.bool("inject")?
                && let (Some(p), Some(t)) = (a.str("profile"), token)
            {
                let r = cx.d.browsers.lock().unwrap_or_else(|e| e.into_inner()).get(&p).cloned();
                if let Some(r) = r {
                    out["injected"] = r.eval(&inject_js(&kind, &t)).await.unwrap_or(Value::Null);
                }
            }
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("captcha.report", Effect::Sends)
            .doc("Tells 2Captcha whether the site accepted a solution (refunds wrong ones).")
            .arg("task_id", "int", "task id from captcha.solve")
            .arg("correct", "bool", "whether the site accepted it")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("captcha.report", &v);
            let d = Arc::clone(&cx.d);
            let key = tokio::task::spawn_blocking(move || api_key(&d))
                .await
                .ok()
                .flatten()
                .ok_or_else(|| CallError::usage("no 2Captcha API key"))?;
            let id = u64::try_from(a.i64_or("task_id", 0)?).unwrap_or(0);
            let correct = a.bool("correct")?;
            super::http::spend_async(&cx, 1).await?;
            two_captcha(&cx, &key)
                .await?
                .report(id, correct)
                .await
                .map_err(solve_err)?;
            log(
                &cx.d,
                &cx.s.id,
                if correct {
                    "report:correct"
                } else {
                    "report:incorrect"
                },
                true,
                &id.to_string(),
                "",
                "",
            );
            Ok(json!({"task_id": id, "reported": if correct { "correct" } else { "incorrect" }}))
        },
    );
    r.register(
        FnDesc::new("captcha.usage", Effect::Reads)
            .doc("Captcha usage: solves, failures and reports per session and in total, today's count against the cap, and (with `balance`) the 2Captcha balance.")
            .returns("map")
            .opts(&[("balance", "bool", "ask 2Captcha for the balance")])
            .escalates("balance", Effect::Sends),
        |cx: Cx, v| async move {
            let a = Args::new("captcha.usage", &v);
            let rows: Vec<Value> = {
                let c = cx.d.state.conn();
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
            let total = |k: &str| rows.iter().map(|r| r[k].as_i64().unwrap_or(0)).sum::<i64>();
            let mut out = json!({
                "items": rows,
                "meta": {"solved": total("solved"), "failed": total("failed"), "reports": total("reports"), "today": today(&cx.d), "cap": cx.d.config.get().captcha.cap, "kinds": IMAGE_KINDS},
            });
            if a.bool("balance")?
                && let Some(k) = api_key(&cx.d)
            {
                super::http::spend_async(&cx, 1).await?;
                out["meta"]["balance"] = json!(two_captcha(&cx, &k).await?.balance().await.map_err(solve_err)?);
            }
            Ok(out)
        },
    );
}

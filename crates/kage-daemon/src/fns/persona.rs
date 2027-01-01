//! `persona.*`: identities (headers + cookie jar + refresh macro) that sends, jobs and the
//! authorization matrix act as; persisted in the state DB; account-backed logins.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kage_proxy::{MacroAdmit, MacroExpand, MacroGate, ReplayMode};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_session::{
    BrowserLogin, Extraction, Indicator, MacroStep, Persona, PersonaState, RefreshMacro,
    SessionCookie,
};
use kage_view::redact_value;
use rusqlite::OptionalExtension as _;
use serde_json::{Value, json};

use super::http::{Draft, SendOpts, send_draft};
use crate::daemon::{Cx, Daemon};

/// Captures the first typed [`CallError`] returned by a refresh macro gate/browser so
/// callers like `persona.refresh` preserve exit codes (e.g. `exit::BUDGET`).
pub(crate) type GateErr = Arc<std::sync::Mutex<Option<CallError>>>;

/// The gate login macro steps of `cx`'s sends pass, like any send: the full-URL scope check
/// when the session's egress is enforced (dialed through the egress gate), the host's back-off
/// and cancellable pace, the request budget, and a pool slot when one is free. A refresh runs
/// inside a send that already holds a slot of the same pool, so waiting for another could never
/// end.
pub(crate) fn macro_gate(cx: &Cx) -> MacroGate {
    macro_gate_with_err(cx, None)
}

fn macro_gate_with_err(cx: &Cx, err: Option<GateErr>) -> MacroGate {
    let cx = cx.clone();
    Arc::new(move |url: &url::Url, _method: &str| {
        let cx = cx.clone();
        let url = url.clone();
        let err = err.clone();
        Box::pin(async move {
            let capture = |e: CallError| -> String {
                let msg = e.message.clone();
                if let Some(slot) = &err {
                    let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
                    if guard.is_none() {
                        *guard = Some(e);
                    }
                }
                msg
            };
            crate::egress::check_url(&cx, url.as_str()).map_err(capture)?;
            let host = url.host_str().unwrap_or_default().to_owned();
            let pool =
                cx.d.pools
                    .get(cx.job.as_ref().map_or("default", |j| j.pool.as_str()))
                    .map_err(capture)?;
            pool.backoff(&host, cx.job.as_deref())
                .await
                .map_err(capture)?;
            // Paced first: the pacer wait holds no slot and cancels promptly with the job.
            let rps = cx.d.config.get().pacer.rps.unwrap_or(10.0);
            if !host.is_empty() && rps > 0.0 {
                cx.d.pacer
                    .acquire_ctl(&host, rps, cx.job.as_deref())
                    .await
                    .map_err(capture)?;
            }
            super::http::spend_async(&cx, 1).await.map_err(capture)?;
            let permit = pool.try_slot();
            Ok(MacroAdmit {
                resolve: crate::egress::EgressGate::for_session(&cx)
                    .map(kage_intruder::gated_resolve),
                wire_check: crate::egress::wire_check(&cx),
                permit: permit.map(|p| Box::new(p) as Box<dyn Send>),
            })
        })
    })
}

/// Expands vault placeholders in login macro steps as `cx`'s session (values it sends stay
/// masked in its views).
pub(crate) fn macro_expand(cx: &Cx) -> MacroExpand {
    let cx = cx.clone();
    Arc::new(move |t: &str| {
        let e = super::expand::expand_text(&cx, t, &super::expand::Probes::default())
            .map_err(|e| e.message)?;
        cx.s.remember_secrets(&e.secrets);
        Ok(e.text)
    })
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Stored {
    key: String,
    state: PersonaState,
    refresh: Option<RefreshMacro>,
    refresh_on: Vec<u16>,
    generation: u64,
    #[serde(default)]
    tags: Vec<String>,
}

fn all_keys(d: &Daemon) -> Vec<String> {
    let c = d.state.conn();
    let Ok(mut stmt) = c.prepare("SELECT k FROM kv WHERE substr(k, 1, 8) = 'persona:' ORDER BY k")
    else {
        return Vec::new();
    };
    stmt.query_map([], |r| r.get::<_, String>(0))
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|k| k.strip_prefix("persona:").map(str::to_owned))
        .collect()
}

/// Loads the stored personas into the proxy's registry.
pub(crate) fn restore(d: &Arc<Daemon>) {
    for key in all_keys(d) {
        if let Some(raw) = d.state.kv_get(&format!("persona:{key}"))
            && let Ok(s) = serde_json::from_str::<Stored>(&raw)
        {
            let pkey = s.key.clone();
            let tags = s.tags;
            d.traffic.sessions().upsert(Persona {
                key: s.key,
                state: s.state,
                refresh: s.refresh,
                refresh_on_status: s.refresh_on,
                generation: s.generation,
            });
            for tag in tags {
                d.traffic.sessions().bind_tag(&tag, &pkey);
            }
        }
    }
}

fn stored_conn(c: &rusqlite::Connection, key: &str) -> Option<Stored> {
    c.query_row(
        "SELECT v FROM kv WHERE k=?",
        rusqlite::params![format!("persona:{key}")],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
    .and_then(|r| serde_json::from_str(&r).ok())
}

fn save(
    d: &Daemon,
    key: &str,
    refresh: Option<RefreshMacro>,
    refresh_on: Vec<u16>,
) -> Result<(), CallError> {
    let c = d.state.conn();
    let (state, generation) = d.traffic.sessions().snapshot(key).ok_or_else(|| {
        CallError::not_found(format!("persona {key}")).with_hint("kage persona ls")
    })?;
    let tags = d.traffic.sessions().tags_for(key);
    let s = Stored {
        key: key.to_owned(),
        state,
        refresh,
        refresh_on,
        generation,
        tags,
    };
    c.execute(
        "INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)",
        rusqlite::params![
            format!("persona:{key}"),
            serde_json::to_string(&s).unwrap_or_default()
        ],
    )
    .map_err(crate::state::db_err)?;
    Ok(())
}

/// The persisted record of persona `key`.
fn stored(d: &Daemon, key: &str) -> Option<Stored> {
    stored_conn(&d.state.conn(), key)
}

/// Persists personas whose jar learned something (called periodically).
pub(crate) fn persist_dirty(d: &Daemon) {
    for (key, _, _) in d.traffic.sessions().take_dirty() {
        let c = d.state.conn();
        let Some((state, generation)) = d.traffic.sessions().snapshot(&key) else {
            continue;
        };
        let prev = stored_conn(&c, &key);
        let (refresh, refresh_on) = prev.map(|p| (p.refresh, p.refresh_on)).unwrap_or_default();
        let tags = d.traffic.sessions().tags_for(&key);
        let s = Stored {
            key: key.clone(),
            state,
            refresh,
            refresh_on,
            generation,
            tags,
        };
        let _ = c.execute(
            "INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)",
            rusqlite::params![
                format!("persona:{key}"),
                serde_json::to_string(&s).unwrap_or_default()
            ],
        );
    }
}

fn summary(d: &Daemon, key: &str, reveal: bool) -> Value {
    let Some((state, generation)) = d.traffic.sessions().snapshot(key) else {
        return json!({"key": key, "missing": true});
    };
    let show = |v: &str| {
        if reveal {
            v.to_owned()
        } else {
            redact_value(v)
        }
    };
    let mac = d.traffic.sessions().refresh_macro(key);
    let mut out = summary_json(key, generation, &state, mac.as_ref(), &show);
    let tags = d.traffic.sessions().tags_for(key);
    out["tag"] = json!(tags.into_iter().next());
    // As set (empty: the defaults), so an edit sends it back unchanged.
    out["refresh_on"] = json!(stored(d, key).map(|s| s.refresh_on).unwrap_or_default());
    if reveal {
        // What `persona.set` takes back unchanged: the whole jar and the login macro.
        out["jar"] = json!(state.cookies);
        if let Some(m) = &mac {
            out["macro"] = macro_args(m);
        }
    }
    out
}

fn summary_json(
    key: &str,
    generation: u64,
    state: &PersonaState,
    mac: Option<&RefreshMacro>,
    show: &dyn Fn(&str) -> String,
) -> Value {
    json!({
        "key": key,
        "generation": generation,
        "headers": state.headers.iter().map(|(k, v)| json!([k, show(v)])).collect::<Vec<_>>(),
        "authorization": state.authorization.iter().map(|(site, v)| (site, show(v))).collect::<BTreeMap<_, _>>(),
        "cookies": state.cookies.iter().map(|c| json!({"name": c.name, "value": show(&c.value), "domain": c.domain, "path": c.path})).collect::<Vec<_>>(),
        "refresh": mac.as_ref().map(|m| &m.exchange_id),
        "refresh_steps": mac.as_ref().filter(|m| m.browser.is_none()).map_or(0, |m| m.steps.len().max(1)),
        "browser_login": mac.as_ref().and_then(|m| m.browser.as_ref()).map(|b| json!({"profile": b.profile, "steps": b.steps.len(), "success_url": b.success_url})),
        "logged_in": mac.as_ref().and_then(|m| m.logged_in.clone()),
        "logged_out": mac.as_ref().and_then(|m| m.logged_out.clone()),
    })
}

/// A login macro as the `persona.set` options that recreate it: `browser_login`, or
/// `refresh_from` + `extract` with `steps`, and the indicators.
fn macro_args(m: &RefreshMacro) -> Value {
    let mut out = json!({});
    if let Some(b) = &m.browser {
        out["browser_login"] = json!(b);
    } else {
        out["refresh_from"] = json!(m.exchange_id);
        out["extract"] = json!(m.extract);
        if !m.steps.is_empty() {
            out["steps"] = json!(m
                .steps
                .iter()
                .map(|s| {
                    let mut step = json!({
                        "from": s.exchange_id,
                        "set_header": s.set_headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>(),
                        "capture": s.capture,
                        "extract": s.extract,
                    });
                    if let Some(u) = &s.url {
                        step["url"] = json!(u);
                    }
                    if let Some(b) = &s.body {
                        step["body"] = json!(b);
                    }
                    step
                })
                .collect::<Vec<_>>());
        }
    }
    for (k, i) in [("logged_in", &m.logged_in), ("logged_out", &m.logged_out)] {
        if let Some(i) = i {
            out[k] = json!(i);
        }
    }
    out
}

fn headers_arg(a: &Args<'_>) -> Vec<(String, String)> {
    match a.get("headers") {
        Some(Value::Array(hs)) => hs
            .iter()
            .filter_map(|h| match h {
                Value::Array(kv) if kv.len() == 2 => {
                    Some((kv[0].as_str()?.to_owned(), kv[1].as_str()?.to_owned()))
                }
                Value::String(l) => l
                    .split_once(':')
                    .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned())),
                _ => None,
            })
            .collect(),
        Some(Value::Object(o)) => o
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
            .collect(),
        _ => Vec::new(),
    }
}

fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_start_matches('.').to_ascii_lowercase()
}

fn parse_cookie_expires(v: Option<&Value>, idx: usize) -> Result<Option<i64>, CallError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                Ok((i > 0).then_some(i))
            } else if let Some(u) = n.as_u64() {
                Ok((u > 0).then(|| i64::try_from(u).unwrap_or(i64::MAX)))
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(CallError::usage(format!(
                        "cookies[{idx}].expires: expected finite number"
                    ))
                    .with_hint("pass unix seconds (<= 0 or null for a session cookie)"));
                }
                if f > 0.0 {
                    if f >= i64::MAX as f64 {
                        Ok(Some(i64::MAX))
                    } else {
                        Ok(Some(f as i64))
                    }
                } else {
                    Ok(None)
                }
            } else {
                Err(
                    CallError::usage(format!("cookies[{idx}].expires: expected number"))
                        .with_hint("pass unix seconds (<= 0 or null for a session cookie)"),
                )
            }
        }
        Some(_) => Err(
            CallError::usage(format!("cookies[{idx}].expires: expected number"))
                .with_hint("pass unix seconds (<= 0 or null for a session cookie)"),
        ),
    }
}

fn cookies_arg(a: &Args<'_>) -> Result<Vec<SessionCookie>, CallError> {
    let fallback_domain = a.str_or("domain", "");
    match a.get("cookies") {
        None => Ok(Vec::new()),
        Some(Value::String(s)) => {
            let mut pairs = Vec::new();
            for part in s.split(';') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let Some((n, v)) = part.split_once('=') else {
                    return Err(CallError::usage(format!(
                        "cookies: malformed cookie {part:?} (expected name=value)"
                    ))
                    .with_hint("use \"a=b; c=d\" with domain, or an array of cookie objects"));
                };
                let name = n.trim();
                if name.is_empty() {
                    return Err(CallError::usage(format!(
                        "cookies: empty cookie name in {part:?}"
                    ))
                    .with_hint("each pair must be name=value"));
                }
                pairs.push((name.to_owned(), v.trim().to_owned()));
            }
            if pairs.is_empty() {
                return Ok(Vec::new());
            }
            let domain = normalize_domain(&fallback_domain);
            if domain.is_empty() {
                return Err(CallError::usage(
                    "cookies: non-empty `domain` is required for string cookies",
                )
                .with_hint("pass domain: \"example.com\""));
            }
            Ok(pairs
                .into_iter()
                .map(|(name, value)| SessionCookie {
                    name,
                    value,
                    domain: domain.clone(),
                    host_only: false,
                    path: "/".to_owned(),
                    ..SessionCookie::default()
                })
                .collect())
        }
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let Some(obj) = item.as_object() else {
                    return Err(
                        CallError::usage(format!("cookies[{i}]: expected cookie object"))
                            .with_hint(
                                "use {name, value, domain, path?, secure?, host_only?, expires?}",
                            ),
                    );
                };
                let name = obj
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CallError::usage(format!("cookies[{i}]: missing `name`"))
                            .with_hint("each cookie object needs name and domain")
                    })?
                    .to_owned();
                let value = match obj.get("value") {
                    None | Some(Value::Null) => String::new(),
                    Some(Value::String(s)) => s.clone(),
                    Some(_) => {
                        return Err(CallError::usage(format!(
                            "cookies[{i}].value: expected string"
                        ))
                        .with_hint("pass value as a string"));
                    }
                };
                let raw_domain = match obj.get("domain") {
                    None | Some(Value::Null) => "",
                    Some(Value::String(s)) => s.as_str(),
                    Some(_) => {
                        return Err(CallError::usage(format!(
                            "cookies[{i}].domain: expected string"
                        ))
                        .with_hint("pass domain as a string, e.g. \"t.com\""));
                    }
                };
                let effective_raw = if raw_domain.trim().is_empty() {
                    fallback_domain.as_str()
                } else {
                    raw_domain
                };
                let domain = normalize_domain(effective_raw);
                if domain.is_empty() {
                    return Err(CallError::usage(format!(
                        "cookies[{i}]: missing non-empty `domain`"
                    ))
                    .with_hint("set cookie.domain or top-level domain"));
                }
                let host_only = match obj.get("host_only") {
                    None | Some(Value::Null) => !effective_raw.trim().starts_with('.'),
                    Some(Value::Bool(b)) => *b,
                    Some(_) => {
                        return Err(CallError::usage(format!(
                            "cookies[{i}].host_only: expected bool"
                        ))
                        .with_hint("pass true or false"));
                    }
                };
                let path = match obj.get("path") {
                    None | Some(Value::Null) => "/".to_owned(),
                    Some(Value::String(s)) if s.is_empty() => "/".to_owned(),
                    Some(Value::String(s)) => s.clone(),
                    Some(_) => {
                        return Err(CallError::usage(format!(
                            "cookies[{i}].path: expected string"
                        ))
                        .with_hint("pass path as a string (default \"/\")"));
                    }
                };
                let secure = match obj.get("secure") {
                    None | Some(Value::Null) => false,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => {
                        return Err(CallError::usage(format!(
                            "cookies[{i}].secure: expected bool"
                        ))
                        .with_hint("pass true or false"));
                    }
                };
                let expires = parse_cookie_expires(obj.get("expires"), i)?;
                out.push(SessionCookie {
                    name,
                    value,
                    domain,
                    host_only,
                    path,
                    secure,
                    expires,
                });
            }
            Ok(out)
        }
        Some(_) => Err(CallError::usage(
            "cookies: expected \"a=b; c=d\" string or array of cookie objects",
        )
        .with_hint(
            "use cookies: \"sid=v\", domain: \"t.com\" or cookies: [{name, value, domain}]",
        )),
    }
}

fn extract_arg(a: &Args<'_>) -> Result<Vec<Extraction>, CallError> {
    match a.get("extract") {
        None => Ok(Vec::new()),
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            CallError::usage(format!("extract: {e}")).with_hint(r#"[{"from":{"kind":"json_pointer","pointer":"/token"},"to":{"kind":"header","name":"Authorization","template":"Bearer {}"}}]"#)
        }),
    }
}

fn exchange_of(raw: &str) -> Result<String, CallError> {
    Ok(super::history::ex_id(&Args::new("persona.set", &json!({"id": raw})), "id")?.id)
}

fn indicator_arg(a: &Args<'_>, key: &str) -> Result<Option<Indicator>, CallError> {
    let Some(v) = a.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let i: Indicator = serde_json::from_value(v.clone()).map_err(|e| {
        CallError::usage(format!("{key}: {e}"))
            .with_hint(r#"{"status": [200], "body": "Sign out", "url_contains": "/account"}"#)
    })?;
    i.validate().map_err(CallError::usage)?;
    Ok(Some(i))
}

/// The refresh macro of `persona.set`: `refresh_from` (+ `extract`), or `steps`, with the
/// logged-in/out indicators.
fn macro_arg(a: &Args<'_>) -> Result<Option<RefreshMacro>, CallError> {
    if let Some(raw) = a.get("browser_login") {
        if a.get("steps").is_some() || a.get("refresh_from").is_some() {
            return Err(CallError::usage(
                "browser_login replaces refresh_from and steps; give one of them",
            )
            .with_hint("omit refresh_from and steps when passing browser_login"));
        }
        let login: BrowserLogin = serde_json::from_value(raw.clone()).map_err(|e| {
            CallError::usage(format!("browser_login: {e}")).with_hint(
                "pass {profile, steps: [{action: \"goto\", url: \"https://t.com/login\"}, ...]}",
            )
        })?;
        login.validate().map_err(|e| {
            CallError::usage(format!("browser_login: {e}"))
                .with_hint("needs a profile, 1..200 steps starting with goto, waits <= 120000 ms")
        })?;
        return Ok(Some(RefreshMacro {
            browser: Some(login),
            logged_in: indicator_arg(a, "logged_in")?,
            logged_out: indicator_arg(a, "logged_out")?,
            ..RefreshMacro::default()
        }));
    }
    let mut steps = Vec::new();
    if let Some(Value::Array(items)) = a.get("steps") {
        for (i, s) in items.iter().enumerate() {
            let bad = |m: String, hint: &str| {
                CallError::usage(format!("steps[{i}]: {m}")).with_hint(hint)
            };
            let from = s["from"].as_str().ok_or_else(|| {
                bad(
                    "needs `from` (an exchange)".to_owned(),
                    "each step needs from (exchange id or kage://ex/ID)",
                )
            })?;
            let set_headers = s["set_header"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|h| {
                    h.as_str()
                        .and_then(|h| h.split_once(':'))
                        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
                        .ok_or_else(|| {
                            bad(
                                format!("set_header {h} must look like `Name: value`"),
                                "e.g. \"Authorization: Bearer {{var:tok}}\"",
                            )
                        })
                })
                .collect::<Result<_, _>>()?;
            let list = |k: &str| s.get(k).cloned().unwrap_or_else(|| json!([]));
            steps.push(MacroStep {
                exchange_id: exchange_of(from)?,
                url: s["url"].as_str().map(str::to_owned),
                body: s["body"].as_str().map(str::to_owned),
                set_headers,
                capture: serde_json::from_value(list("capture")).map_err(|e| {
                    bad(
                        format!("capture: {e}"),
                        r#"e.g. [{"name":"csrf","from":{"kind":"json_pointer","pointer":"/csrf"}}]"#,
                    )
                })?,
                extract: serde_json::from_value(list("extract")).map_err(|e| {
                    bad(
                        format!("extract: {e}"),
                        r#"e.g. [{"from":{"kind":"json_pointer","pointer":"/token"},"to":{"kind":"header","name":"Authorization","template":"Bearer {}"}}]"#,
                    )
                })?,
            });
        }
    }
    let exchange_id = match (a.str("refresh_from"), steps.last()) {
        (Some(id), _) => exchange_of(&id)?,
        (None, Some(last)) => last.exchange_id.clone(),
        (None, None) => return Ok(None),
    };
    Ok(Some(RefreshMacro {
        exchange_id,
        extract: extract_arg(a)?,
        steps,
        logged_in: indicator_arg(a, "logged_in")?,
        logged_out: indicator_arg(a, "logged_out")?,
        browser: None,
    }))
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("persona.set", Effect::Mutates)
            .vaults_secrets()
            .idempotent()
            .doc("Creates or replaces a persona with headers, cookies, a refresh macro and tag learning. Sends refresh once and retry when a response matches `refresh_on` or logged-in/out indicators; `tag` learns cookies and Authorization from matching traffic.")
            .arg("key", "string", "persona name")
            .returns("map")
            .example(r#"persona.set("alice", #{cookies: "sid=<token>", domain: "t.com", tag: "profile-alice", refresh_on: [401, 403]})"#)
            .opts(&[
                ("headers", "array", "[[name, value]] or \"Name: value\" lines"),
                ("cookies", "any", "\"a=b; c=d\" (needs domain) or [{name, value, domain, path?, secure?, host_only?, expires?}]"),
                ("domain", "string", "fallback cookie domain (required for string cookies)"),
                ("refresh_from", "string", "login exchange id/handle replayed to refresh"),
                ("extract", "array", "extraction rules for refresh_from"),
                ("refresh_on", "array", "statuses triggering refresh (default 401, 419, 440)"),
                ("steps", "array", "multi-step login [{from, url?, body?, set_header?, capture?, extract?}]; supports {{var:NAME}}"),
                ("logged_in", "map", "{status?, body?, header?, url_contains?}; non-match means logged out"),
                ("logged_out", "map", "{status?, body?, header?, url_contains?}; match means logged out"),
                ("tag", "string", "source tag whose traffic updates this persona"),
                ("browser_login", "map", "{profile, steps:[{action, …}], success_url?, success_selector?, cookie_domains?, storage?}; replaces refresh_from/steps"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("persona.set", &v);
            let key = a.req_str("key")?;
            let refresh = macro_arg(&a)?;
            let cookies = cookies_arg(&a)?;
            let refresh_on: Vec<u16> = a.strings("refresh_on").iter().filter_map(|s| s.parse().ok()).collect();
            let sessions = cx.d.traffic.sessions();
            sessions.upsert(Persona {
                key: key.clone(),
                state: PersonaState { headers: headers_arg(&a), cookies, ..PersonaState::default() },
                refresh: refresh.clone(),
                refresh_on_status: refresh_on.clone(),
                generation: 0,
            });
            sessions.unbind_key(&key);
            let stolen_from = if let Some(tag) = a.str("tag") {
                let prev = sessions.key_for_tag(&tag).filter(|owner| owner != &key);
                sessions.bind_tag(&tag, &key);
                prev
            } else {
                None
            };
            save(&cx.d, &key, refresh, refresh_on)?;
            if let Some(owner) = stolen_from
                && sessions.snapshot(&owner).is_some()
            {
                let prev = stored(&cx.d, &owner);
                let (prev_refresh, prev_refresh_on) = prev
                    .map(|p| (p.refresh, p.refresh_on))
                    .unwrap_or_else(|| (sessions.refresh_macro(&owner), Vec::new()));
                let _ = save(&cx.d, &owner, prev_refresh, prev_refresh_on);
            }
            Ok(summary(&cx.d, &key, false))
        },
    );
    r.register(
        FnDesc::new("persona.ls", Effect::Reads)
            .doc("Lists personas with redacted header and cookie values. Returns {items}.")
            .returns("map")
            .example(r#"persona.ls().items"#),
        |cx: Cx, _v| async move {
            let items: Vec<Value> = all_keys(&cx.d)
                .iter()
                .map(|k| summary(&cx.d, k, false))
                .collect();
            Ok(json!({"items": items}))
        },
    );
    r.register(
        FnDesc::new("persona.show", Effect::Reads)
            .doc("Shows one persona (redacted unless reveal=true). Reveal is audited and adds `jar` (all cookies) and `macro` (persona.set options); empty `refresh_on` means defaults (401, 419, 440).")
            .arg("key", "string", "persona name")
            .returns("map")
            .example(r#"persona.show("alice", #{reveal: true}).jar"#)
            .opts(&[("reveal", "bool", "show plaintext values (audited)")])
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("persona.show", &v);
                let key = a.req_str("key")?;
                if cx.d.traffic.sessions().snapshot(&key).is_none() {
                    return Err(CallError::not_found(format!("persona {key}"))
                        .with_hint("kage persona ls"));
                }
                let show = a.bool("reveal")? || cx.s.reveal_always();
                if show {
                    super::vault::audit_reveal(&cx, &format!("persona:{key}"));
                }
                Ok(summary(&cx.d, &key, show))
            })
            .await
        },
    );
    r.register(
        FnDesc::new("persona.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Deletes a persona. Returns {removed}.")
            .arg("key", "string", "persona name")
            .returns("map")
            .example(r#"persona.rm("alice")"#),
        |cx: Cx, v| async move {
            let a = Args::new("persona.rm", &v);
            let key = a.req_str("key")?;
            let c = cx.d.state.conn();
            cx.d.traffic.sessions().remove(&key);
            c.execute(
                "DELETE FROM kv WHERE k=?",
                rusqlite::params![format!("persona:{key}")],
            )
            .map_err(crate::state::db_err)?;
            Ok(json!({"removed": key}))
        },
    );
    r.register(
        FnDesc::new("persona.refresh", Effect::Sends)
            .takes_secrets()
            .doc("Replays a persona's login macro now and applies its extraction rules (120 s deadline). Returns {key, generation}.")
            .arg("key", "string", "persona name")
            .returns("map")
            .example(r#"persona.refresh("alice").generation"#),
        |cx: Cx, v| async move {
            let a = Args::new("persona.refresh", &v);
            let key = a.req_str("key")?;
            let gate_err: GateErr = Arc::new(std::sync::Mutex::new(None));
            let generation =
                cx.d.traffic
                    .refresh_persona(
                        &key,
                        Some(macro_gate_with_err(&cx, Some(Arc::clone(&gate_err)))),
                        Some(macro_expand(&cx)),
                        Some(super::browser_login::macro_browser_with_err(
                            &cx,
                            Some(Arc::clone(&gate_err)),
                        )),
                        None,
                        Some(tokio::time::Instant::now() + Duration::from_secs(120)),
                    )
                    .await
                    .map_err(|e| {
                        gate_err
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .take()
                            .unwrap_or_else(|| {
                                CallError::runtime(format!("refresh: {e}")).with_hint(format!(
                                    "inspect the persona with kage persona show {key}"
                                ))
                            })
                    })?;
            persist_dirty(&cx.d);
            Ok(json!({"key": key, "generation": generation}))
        },
    );
    r.register(
        FnDesc::new("persona.login", Effect::Sends)
            .takes_secrets()
            .doc("Logs in using a vault account by replaying a recorded exchange as the persona. Expands {{acct:NAME.FIELD}} in `body`/`set_header`, learns Set-Cookies, runs `extract`, saves the macro and links the account; returns the summary plus {status, exchange, extracted}.")
            .arg("account", "string", "account name")
            .returns("map")
            .example(r#"persona.login("alice", #{from: login.id, body: `{"user":"{{acct:alice.email}}","pass":"{{acct:alice.password}}"}`})"#)
            .opts(&[
                ("from", "string", "login exchange id or handle (required)"),
                ("body", "string", "request body template (empty clears recorded body)"),
                ("set_header", "array", "\"Name: value\" header lines"),
                ("extract", "array", "extraction rules"),
                ("persona", "string", "persona key (default: account name)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("persona.login", &v);
            let account = a.req_str("account")?;
            let key = a.str("persona").unwrap_or_else(|| account.clone());
            let extract = extract_arg(&a)?;
            let from = super::history::ex_id(&a, "from")?;
            let version = super::history::version_of(&a, &from)?;
            let from_id = from.id.clone();
            let body_override = a.text("body");
            let set_headers: Vec<(String, String)> = a
                .strings("set_header")
                .iter()
                .filter_map(|l| {
                    l.split_once(':')
                        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
                })
                .collect();
            // Validate account and load recorded exchange upfront before creating OAST probes,
            // touching sessions, or sending.
            let (parts, recorded_body) = {
                let d = Arc::clone(&cx.d);
                let acct = account.clone();
                let fid = from_id.clone();
                let need_body = body_override.is_none();
                tokio::task::spawn_blocking(move || -> Result<_, CallError> {
                    d.vault
                        .account_get(&acct)
                        .map_err(super::vault::vault_err)?;
                    let version = d.traffic.request_version(&fid, version).map_err(crate::util::proxy_err)?;
                    let parts = d.traffic.exchange_parts_at(&fid, version).map_err(crate::util::proxy_err)?;
                    let body = if need_body {
                        d.traffic
                            .read_body_at(&fid, kage_proxy::BodySide::Req, version, false, 0, 0)
                            .map_err(crate::util::proxy_err)?
                            .data
                    } else {
                        Vec::new()
                    };
                    Ok((parts, body))
                })
                .await
                .map_err(|e| CallError::runtime(format!("handler panicked: {e}")))??
            };
            let url = url::Url::parse(&parts.meta.url).map_err(|e| {
                CallError::usage(format!("login url: {e}"))
                    .with_hint("pass an exchange with a valid http(s) URL")
            })?;
            // Calculate OAST probes on unexpanded caller edits only (never on expanded secrets
            // or recorded exchange bytes).
            let mut edit_texts: Vec<&str> = Vec::new();
            if let Some(b) = &body_override {
                edit_texts.push(b.as_str());
            }
            for (_, val) in &set_headers {
                edit_texts.push(val.as_str());
            }
            let probes = super::expand::oast_probes(&cx, &edit_texts).await?;
            let d = {
                let cx2 = cx.clone();
                let body_ov = body_override.clone();
                let set_hdrs = set_headers.clone();
                let url_for_cookies = url.clone();
                let key_for_cookies = key.clone();
                let fid = from_id.clone();
                tokio::task::spawn_blocking(move || {
                    build_login_draft(
                        &cx2,
                        &parts.meta.method,
                        &parts.meta.url,
                        &parts.req_head,
                        recorded_body,
                        &fid,
                        body_ov.as_deref(),
                        &set_hdrs,
                        &probes,
                        &url_for_cookies,
                        &key_for_cookies,
                    )
                })
                .await
                .map_err(|e| CallError::runtime(format!("handler panicked: {e}")))??
            };
            // Send with persona: None, refresh: false so stale persona headers never overwrite
            // login credentials and 401 never recurses into an old refresh macro.
            let (res, _, _) = send_draft(
                &cx,
                d,
                SendOpts {
                    persona: None,
                    mode: ReplayMode::Proxy,
                    http: None,
                    hooks: false,
                    origin: kage_proxy::origin::MACRO.to_owned(),
                    timeout: Duration::from_secs(60),
                    rps: None,
                    after_persona: None,
                    raw_verbatim: false,
                    refresh: false,
                    profile: None,
                },
            )
            .await?;
            let headers: Vec<(String, String)> = res
                .headers
                .iter()
                .map(|h| (h.name.clone(), h.value.clone()))
                .collect();
            let set_cookies: Vec<&str> = headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
                .map(|(_, v)| v.as_str())
                .collect();
            let sessions = cx.d.traffic.sessions();
            let (mut state, generation) = sessions.snapshot(&key).unwrap_or_default();
            state.learn_set_cookies(&url, &set_cookies);
            let extracted = if extract.is_empty() {
                0
            } else {
                kage_session::extract(&headers, &res.body, &extract, &url, &mut state)
                    .map_err(CallError::runtime)?
            };
            // The macro keeps the templates (expanded at each refresh), not this send's secrets,
            // and the persona's earlier refresh settings.
            let prev = stored(&cx.d, &key);
            let prev_mac = prev.as_ref().and_then(|p| p.refresh.as_ref());
            let refresh = RefreshMacro {
                exchange_id: from_id.clone(),
                extract: extract.clone(),
                steps: vec![MacroStep {
                    exchange_id: from_id,
                    body: body_override,
                    set_headers,
                    ..MacroStep::default()
                }],
                logged_in: prev_mac.and_then(|m| m.logged_in.clone()),
                logged_out: prev_mac.and_then(|m| m.logged_out.clone()),
                browser: None,
            };
            let refresh_on = prev.map(|p| p.refresh_on).unwrap_or_default();
            // Link the account FIRST so a vault error leaves no partial persona state.
            let vault = Arc::clone(&cx.d.vault);
            let (acct, k2) = (account.clone(), key.clone());
            tokio::task::spawn_blocking(move || {
                vault.account_set(
                    &acct,
                    &kage_vault::AccountPatch {
                        persona: Some(k2),
                        ..kage_vault::AccountPatch::default()
                    },
                )
            })
            .await
            .map_err(|e| CallError::runtime(e.to_string()))?
            .map_err(super::vault::vault_err)?;
            sessions.upsert(Persona {
                key: key.clone(),
                state,
                refresh: Some(refresh.clone()),
                refresh_on_status: refresh_on.clone(),
                generation,
            });
            save(&cx.d, &key, Some(refresh), refresh_on)?;
            let mut out = summary(&cx.d, &key, false);
            out["status"] = json!(res.status);
            out["exchange"] = json!(res.exchange_id);
            out["extracted"] = json!(extracted);
            Ok(out)
        },
    );
}

/// Makes `login` persona `key`'s refresh macro (creating the persona), keeping its indicators
/// and refresh statuses.
pub(crate) fn set_browser_login(
    d: &Daemon,
    key: &str,
    login: BrowserLogin,
) -> Result<(), CallError> {
    let prev = stored(d, key);
    let prev_mac = prev.as_ref().and_then(|p| p.refresh.as_ref());
    let refresh = RefreshMacro {
        browser: Some(login),
        logged_in: prev_mac.and_then(|m| m.logged_in.clone()),
        logged_out: prev_mac.and_then(|m| m.logged_out.clone()),
        ..RefreshMacro::default()
    };
    let refresh_on = prev.map(|p| p.refresh_on).unwrap_or_default();
    let sessions = d.traffic.sessions();
    let (state, generation) = sessions.snapshot(key).unwrap_or_default();
    sessions.upsert(Persona {
        key: key.to_owned(),
        state,
        refresh: Some(refresh.clone()),
        refresh_on_status: refresh_on.clone(),
        generation,
    });
    save(d, key, Some(refresh), refresh_on)
}

#[allow(clippy::too_many_arguments)]
fn build_login_draft(
    cx: &Cx,
    method: &str,
    url_str: &str,
    req_head: &str,
    recorded_body: Vec<u8>,
    from_id: &str,
    body_override: Option<&str>,
    set_headers: &[(String, String)],
    probes: &super::expand::Probes,
    url: &url::Url,
    persona_key: &str,
) -> Result<Draft, CallError> {
    // Single-pass expansion of caller edits with Kinds::All; Draft is marked recorded with empty
    // placeholders so send_draft never rescans expanded secrets or target-written bytes.
    let expand_mine = |t: &str| -> Result<String, CallError> {
        let e = super::expand::expand_kinds(cx, t, probes, super::expand::Kinds::All)?;
        cx.s.remember_secrets(&e.secrets);
        Ok(e.text)
    };
    let has_body_override = body_override.is_some();
    let body = match body_override {
        Some(b) => expand_mine(b)?.into_bytes(),
        None => recorded_body,
    };
    let mut headers: Vec<(String, String)> = req_head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| {
            let lower = k.trim().to_ascii_lowercase();
            !matches!(
                lower.as_str(),
                "host" | "cookie" | "proxy-connection" | "content-length" | "transfer-encoding"
            ) && !(has_body_override && lower == "content-encoding")
        })
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();
    let caller_sets_cookie = set_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("cookie"));
    if !caller_sets_cookie
        && let Some((existing, _)) = cx.d.traffic.sessions().snapshot(persona_key)
        && !existing.cookies.is_empty()
    {
        let jar_only = PersonaState {
            cookies: existing.cookies,
            ..PersonaState::default()
        };
        jar_only.apply(url, &mut headers);
    }
    for (k, val) in set_headers {
        let val = expand_mine(val)?;
        headers.retain(|(x, _)| !x.eq_ignore_ascii_case(k));
        headers.push((k.clone(), val));
    }
    Ok(Draft {
        method: method.to_owned(),
        url: url_str.to_owned(),
        headers,
        body,
        parent: from_id.to_owned(),
        raw: None,
        recorded: true,
        ..Draft::default()
    })
}

#[cfg(test)]
pub(super) mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize};

    use super::*;

    /// In-process test daemon backed by a temporary directory (no network sockets required).
    pub(crate) struct TestEnv {
        pub dir: PathBuf,
        pub d: Arc<Daemon>,
        pub cx: Cx,
    }

    impl TestEnv {
        pub(crate) fn new(name: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("kage-stage62d-{}-{name}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("mkdir");
            let paths = kage_rpc::paths::DaemonPaths::new(&dir);
            std::fs::create_dir_all(&paths.dir).expect("mkdir _kaged");
            let config = Arc::new(crate::config::ConfigFile::load(
                dir.join("kage.toml"),
                Some(dir.join("global").join("config.toml")),
            ));
            let topts = kage_proxy::TrafficOptions::new("127.0.0.1:0".to_owned());
            let traffic = kage_proxy::Traffic::open(&dir, topts).expect("open traffic");
            let scope = crate::scope::ScopeMgr::load(dir.join("scope.toml"), Arc::clone(&traffic));
            let events = crate::events::EventBus::new(Arc::clone(&traffic));
            let sessions = crate::sessions::Sessions::load(
                paths.dir.join("sessions.json"),
                Duration::from_secs(3600),
            );
            let registry = Arc::new(crate::fns::build());
            let vault = Arc::new(kage_vault::Vault::open(&dir.join("_vault")).expect("open vault"));
            let state = Arc::new(
                crate::state::StateDb::open(&paths.dir.join("state.sqlite")).expect("open state"),
            );
            let oast =
                crate::oast::Oast::new(Arc::clone(&state), Arc::clone(&config), Arc::clone(&vault));
            let (passive, _) = crate::fns::issues::Passive::load(&dir, &config.get().scan);
            let engine =
                kage_script::engine::Engine::new(registry, tokio::runtime::Handle::current());
            let d = Arc::new(Daemon {
                traffic,
                paths,
                managed: true,
                started_at: crate::util::now(),
                sessions,
                events,
                scope,
                engine,
                last_traffic: AtomicI64::new(crate::util::now()),
                execs: AtomicUsize::new(0),
                shutdown: kage_proxy::CancellationToken::new(),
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
                next_listener: AtomicU64::new(1),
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
                    key: "test".into(),
                    name: "test".into(),
                    ..crate::sessions::OpenReq::default()
                })
                .expect("open session");
            crate::fns::http::budget_record(&d, &s).expect("budget record");
            let cx = Cx {
                d: Arc::clone(&d),
                s,
                exec: false,
                persona: None,
                job: None,
                rps: None,
                scan_threshold: None,
                sent: None,
                browser: None,
            };
            Self { dir, d, cx }
        }

        pub(crate) fn set_setting(&self, k: &str, v: &str) {
            self.cx
                .s
                .settings
                .lock()
                .unwrap()
                .insert(k.to_owned(), v.to_owned());
        }

        pub(crate) async fn call(&self, name: &str, args: Value) -> Result<Value, CallError> {
            self.d.registry().call(self.cx.clone(), name, args).await
        }

        pub(crate) async fn call_exec(&self, name: &str, args: Value) -> Result<Value, CallError> {
            let mut cx = self.cx.clone();
            cx.exec = true;
            self.d.registry().call(cx, name, args).await
        }
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[tokio::test]
    async fn persona_tags_persist_unbind_steal_and_appear_in_summary() {
        let env = TestEnv::new("persona-tags");
        let res = env
            .call(
                "persona.set",
                json!({"key": "alice", "tag": "profile-alice"}),
            )
            .await
            .expect("set alice");
        assert_eq!(res["tag"], "profile-alice");
        assert_eq!(
            env.d
                .traffic
                .sessions()
                .key_for_tag("profile-alice")
                .as_deref(),
            Some("alice")
        );

        // Simulate restart: wipe in-memory sessions and restore from SQLite kv.
        env.d.traffic.sessions().remove("alice");
        assert!(env.d.traffic.sessions().snapshot("alice").is_none());
        restore(&env.d);
        assert_eq!(
            env.d
                .traffic
                .sessions()
                .key_for_tag("profile-alice")
                .as_deref(),
            Some("alice")
        );
        let shown = env
            .call("persona.show", json!({"key": "alice"}))
            .await
            .expect("show alice");
        assert_eq!(shown["tag"], "profile-alice");

        // Stealing a tag from alice onto bob re-saves alice without the stolen tag.
        let bob = env
            .call("persona.set", json!({"key": "bob", "tag": "profile-alice"}))
            .await
            .expect("set bob");
        assert_eq!(bob["tag"], "profile-alice");
        assert!(
            stored(&env.d, "alice")
                .expect("alice stored")
                .tags
                .is_empty()
        );
        assert_eq!(
            stored(&env.d, "bob").expect("bob stored").tags,
            vec!["profile-alice".to_owned()]
        );

        // Simulate restart after steal: tag must belong to bob only.
        env.d.traffic.sessions().remove("alice");
        env.d.traffic.sessions().remove("bob");
        restore(&env.d);
        assert_eq!(
            env.d
                .traffic
                .sessions()
                .key_for_tag("profile-alice")
                .as_deref(),
            Some("bob")
        );
        assert_eq!(summary(&env.d, "alice", false)["tag"], Value::Null);
        assert_eq!(summary(&env.d, "bob", false)["tag"], "profile-alice");

        // Editing bob without a tag unbinds its previous tag.
        let bob2 = env
            .call("persona.set", json!({"key": "bob"}))
            .await
            .expect("unset bob tag");
        assert_eq!(bob2["tag"], Value::Null);
        assert!(
            env.d
                .traffic
                .sessions()
                .key_for_tag("profile-alice")
                .is_none()
        );
    }

    #[tokio::test]
    async fn persona_keys_index_removed_and_persist_dirty_skips_removed() {
        let env = TestEnv::new("persona-keys");
        env.call("persona.set", json!({"key": "beta"}))
            .await
            .expect("beta");
        env.call("persona.set", json!({"key": "alpha"}))
            .await
            .expect("alpha");
        assert!(
            env.d.state.kv_get("persona.keys").is_none(),
            "legacy persona.keys index must not be written"
        );
        // Unrelated kv entries must not appear in persona.ls.
        env.d
            .state
            .kv_set("persona.keys", "[\"ghost\"]")
            .expect("kv");
        env.d.state.kv_set("other:k", "1").expect("kv");
        assert_eq!(
            all_keys(&env.d),
            vec!["alpha".to_owned(), "beta".to_owned()]
        );

        // Mark alpha dirty, remove it, then run persist_dirty: must not resurrect alpha.
        let url = url::Url::parse("https://example.com/").unwrap();
        env.d
            .traffic
            .sessions()
            .learn_response("alpha", &url, &["sid=123; Path=/"]);
        env.call("persona.rm", json!({"key": "alpha"}))
            .await
            .expect("rm alpha");
        persist_dirty(&env.d);
        assert!(env.d.state.kv_get("persona:alpha").is_none());
        assert_eq!(all_keys(&env.d), vec!["beta".to_owned()]);
    }

    #[test]
    fn cookies_arg_normalizes_domains_accepts_cdp_floats_and_rejects_malformed() {
        let v = json!({"cookies": "sid=1; theme=dark", "domain": " .Example.COM "});
        let cs = cookies_arg(&Args::new("persona.set", &v)).expect("string cookies");
        assert_eq!(cs.len(), 2);
        assert_eq!(cs[0].domain, "example.com");
        assert!(!cs[0].host_only);
        assert_eq!(cs[0].path, "/");

        // Empty string cookies without domain succeed as empty jar.
        let empty = json!({"cookies": ""});
        assert!(
            cookies_arg(&Args::new("persona.set", &empty))
                .expect("empty")
                .is_empty()
        );

        // Non-empty string cookies without domain or with dot-only domain fail.
        for dom in [Value::Null, json!(""), json!("...")] {
            let bad = json!({"cookies": "sid=1", "domain": dom});
            assert_eq!(
                cookies_arg(&Args::new("persona.set", &bad))
                    .unwrap_err()
                    .code,
                "usage"
            );
        }

        // Array cookies: CDP float expires, session -1 expires, leading dot vs host-only, explicit bool.
        let arr = json!({
            "cookies": [
                {"name": "a", "value": "1", "domain": ".Sub.Example.COM", "expires": 1_735_689_600.75},
                {"name": "b", "value": "2", "domain": "Host.Example.COM", "expires": -1},
                {"name": "c", "value": "3", "domain": "Example.COM", "host_only": false, "path": "/api", "secure": true, "expires": 1_700_000_000}
            ]
        });
        let cs = cookies_arg(&Args::new("persona.set", &arr)).expect("array cookies");
        assert_eq!(cs.len(), 3);
        assert_eq!(cs[0].domain, "sub.example.com");
        assert!(!cs[0].host_only);
        assert_eq!(cs[0].path, "/");
        assert_eq!(cs[0].expires, Some(1_735_689_600));
        assert_eq!(cs[1].domain, "host.example.com");
        assert!(cs[1].host_only);
        assert_eq!(cs[1].expires, None);
        assert_eq!(cs[2].domain, "example.com");
        assert!(!cs[2].host_only);
        assert_eq!(cs[2].path, "/api");
        assert!(cs[2].secure);
        assert_eq!(cs[2].expires, Some(1_700_000_000));

        // Malformed array items return usage errors rather than silently dropping the jar.
        for bad in [
            json!({"cookies": ["not-an-object"]}),
            json!({"cookies": [{"value": "1", "domain": "a.com"}]}),
            json!({"cookies": [{"name": "a", "value": "1", "domain": "."}]}),
            json!({"cookies": [{"name": "a", "value": "1", "domain": "a.com", "expires": "soon"}]}),
        ] {
            assert_eq!(
                cookies_arg(&Args::new("persona.set", &bad))
                    .unwrap_err()
                    .code,
                "usage",
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn persona_refresh_does_not_burn_budget_on_missing_and_preserves_budget_exit() {
        let env = TestEnv::new("persona-refresh-budget");
        // Missing persona does not bill budget.
        let err = env
            .call("persona.refresh", json!({"key": "nobody"}))
            .await
            .unwrap_err();
        assert_eq!(err.code, "runtime");
        assert_eq!(env.d.state.budget_sent(&env.cx.s.id), 0);

        // Persona without macro does not bill budget.
        env.call("persona.set", json!({"key": "nomac"}))
            .await
            .expect("set nomac");
        let _ = env
            .call("persona.refresh", json!({"key": "nomac"}))
            .await
            .unwrap_err();
        assert_eq!(env.d.state.budget_sent(&env.cx.s.id), 0);

        // macro_gate cancels in pacer BEFORE spending budget.
        let ctl = Arc::new(crate::jobs::JobCtl::for_test(42));
        let mut job_cx = env.cx.clone();
        job_cx.job = Some(Arc::clone(&ctl));
        env.d.config.set("pacer.rps", "0.05").expect("set rps");
        // Drain the single burst token for slow.example.
        env.d
            .pacer
            .acquire_ctl("slow.example", 0.05, None)
            .await
            .unwrap();
        ctl.cancel.cancel();
        let gate_err: GateErr = Arc::new(std::sync::Mutex::new(None));
        let gate = macro_gate_with_err(&job_cx, Some(Arc::clone(&gate_err)));
        let url = url::Url::parse("https://slow.example/login").unwrap();
        assert!(gate(&url, "POST").await.is_err());
        let captured = gate_err.lock().unwrap().take().expect("captured");
        assert_eq!(captured.code, "cancelled");
        assert_eq!(env.d.state.budget_sent(&env.cx.s.id), 0);

        // Budget exhaustion in macro_gate captures exit::BUDGET (7).
        env.d.config.set("pacer.rps", "1000").expect("fast rps");
        env.set_setting("budget.requests", "0");
        crate::fns::http::budget_record(&env.d, &env.cx.s).expect("record cap 0");
        let gate_err: GateErr = Arc::new(std::sync::Mutex::new(None));
        let gate = macro_gate_with_err(&env.cx, Some(Arc::clone(&gate_err)));
        let url = url::Url::parse("https://ok.example/login").unwrap();
        assert!(gate(&url, "POST").await.is_err());
        let captured = gate_err.lock().unwrap().take().expect("captured budget");
        assert_eq!(captured.code, "budget");
        assert_eq!(captured.exit, kage_rpc::exit::BUDGET);
    }

    /// Answers one request on `s` with a session cookie.
    async fn log_in(s: &mut tokio::net::TcpStream) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(s.read_u8().await.expect("request head"));
        }
        s.write_all(b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .expect("answer");
    }

    #[tokio::test]
    async fn login_macros_leave_the_target_name_to_the_upstream() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let env = TestEnv::new("persona-upstream-name");
        let refresh = async |key: &str, url: String| {
            let login = env
                .d
                .traffic
                .record_raw(kage_proxy::RawExchange {
                    method: "GET".into(),
                    url,
                    ..kage_proxy::RawExchange::default()
                })
                .expect("record login");
            env.call("persona.set", json!({"key": key, "refresh_from": login}))
                .await
                .expect("set");
            env.call("persona.refresh", json!({"key": key})).await
        };
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();

        // No upstream: the system resolver, as ever.
        let direct = refresh("direct", format!("http://localhost:{}/login", addr.port()));
        let serve = async { log_in(&mut ln.accept().await.expect("dial").0).await };
        let (refreshed, ()) = tokio::join!(direct, serve);
        refreshed.expect("refresh without an upstream");

        env.call(
            "config.set",
            json!({"key": "net.upstream", "value": format!("socks5h://{addr}")}),
        )
        .await
        .expect("upstream");
        // `.invalid` never resolves here: only the upstream can know the name.
        let through = refresh("through", "http://login.invalid/login".to_owned());
        let serve = async {
            let (mut s, _) = ln.accept().await.expect("dial");
            let methods = s.read_u16().await.expect("greeting") & 0xff;
            s.read_exact(&mut vec![0; usize::from(methods)])
                .await
                .expect("methods");
            s.write_all(&[5, 0]).await.expect("no login");
            let mut request = [0; 5];
            s.read_exact(&mut request).await.expect("request");
            let mut rest = vec![0; usize::from(request[4]) + 2];
            s.read_exact(&mut rest).await.expect("name and port");
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .expect("reply");
            log_in(&mut s).await;
            (request, rest)
        };
        let (request, rest) = tokio::select! {
            r = through => panic!("refreshed without asking the upstream: {r:?}"),
            seen = serve => seen,
        };
        assert_eq!(request[..4], [5, 1, 0, 3], "CONNECT to a name");
        assert_eq!(rest, b"login.invalid\x00\x50");
    }

    #[tokio::test]
    async fn persona_login_validates_account_upfront_and_builds_clean_single_pass_draft() {
        let env = TestEnv::new("persona-login");
        // Missing account fails upfront without creating a ghost persona.
        let err = env
            .call(
                "persona.login",
                json!({"account": "missing", "from": "ex_nonexistent"}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "not_found");
        assert!(env.d.traffic.sessions().snapshot("missing").is_none());
        assert!(env.d.state.kv_get("persona:missing").is_none());

        // Set up account with a password containing placeholder syntax (`{{secret:other}}`)
        // plus an existing persona with stale Authorization header and a sendable jar cookie.
        env.d
            .vault
            .account_new(&kage_vault::Account {
                name: "alice".into(),
                username: "alice".into(),
                ..kage_vault::Account::default()
            })
            .expect("acct");
        env.d
            .vault
            .secret_set(
                Some("alice"),
                "password",
                "password",
                b"pw-{{secret:other}}-{{oast}}",
                &json!({}),
            )
            .expect("pw");
        env.d
            .vault
            .secret_set(None, "token", "other", b"LEAKED", &json!({}))
            .expect("other");
        env.d.traffic.sessions().upsert(Persona {
            key: "alice".into(),
            state: PersonaState {
                headers: vec![("Authorization".into(), "Bearer STALE".into())],
                cookies: vec![
                    SessionCookie {
                        name: "csrf".into(),
                        value: "tok1".into(),
                        domain: "example.com".into(),
                        path: "/".into(),
                        ..SessionCookie::default()
                    },
                    SessionCookie {
                        name: "other".into(),
                        value: "nope".into(),
                        domain: "other.com".into(),
                        path: "/".into(),
                        ..SessionCookie::default()
                    },
                ],
                ..PersonaState::default()
            },
            ..Persona::default()
        });

        let url = url::Url::parse("https://example.com/login").unwrap();
        let req_head = "POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Encoding: gzip\r\nContent-Length: 99\r\nAuthorization: Basic recorded\r\nCookie: rec=old\r\n\r\n";

        // 1) Empty body override (`body: ""`) clears recorded body and strips Content-Encoding,
        // keeps caller Authorization (not stale Bearer STALE), and attaches only sendable jar cookies.
        let d1 = build_login_draft(
            &env.cx,
            "POST",
            url.as_str(),
            req_head,
            b"recorded-gz".to_vec(),
            "ex_1",
            Some(""),
            &[("Authorization".into(), "Basic fresh".into())],
            &super::super::expand::Probes::default(),
            &url,
            "alice",
        )
        .expect("draft empty body");
        assert!(d1.body.is_empty(), "body: \"\" must clear recorded body");
        assert!(d1.recorded && d1.placeholders.is_empty());
        assert!(
            !d1.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        );
        assert!(
            d1.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v == "Basic fresh")
        );
        assert!(
            d1.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("cookie") && v == "csrf=tok1")
        );

        // 2) Password containing `{{secret:other}}` and `{{oast}}` is expanded in a single pass
        // without double-expansion, and explicit caller Cookie header overrides jar cookies.
        let d2 = build_login_draft(
            &env.cx,
            "POST",
            url.as_str(),
            req_head,
            b"recorded".to_vec(),
            "ex_1",
            Some(r#"{"p":"{{acct:alice.password}}"}"#),
            &[("Cookie".into(), "explicit=yes".into())],
            &super::super::expand::Probes::default(),
            &url,
            "alice",
        )
        .expect("draft single pass");
        assert_eq!(
            String::from_utf8(d2.body).unwrap(),
            r#"{"p":"pw-{{secret:other}}-{{oast}}"}"#
        );
        assert!(d2.recorded && d2.placeholders.is_empty());
        assert!(
            d2.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("cookie") && v == "explicit=yes")
        );

        // 3) No body override keeps recorded body (including target-written `{{secret:other}}`)
        // unexpanded and preserves Content-Encoding.
        let d3 = build_login_draft(
            &env.cx,
            "POST",
            url.as_str(),
            req_head,
            b"{{secret:other}}".to_vec(),
            "ex_1",
            None,
            &[],
            &super::super::expand::Probes::default(),
            &url,
            "alice",
        )
        .expect("draft recorded body");
        assert_eq!(d3.body, b"{{secret:other}}");
        assert!(
            d3.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("content-encoding") && v == "gzip")
        );
        assert!(
            d3.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v == "Basic recorded")
        );
    }

    #[tokio::test]
    async fn persona_show_audits_reveals_in_exec_and_under_reveal_always() {
        let env = TestEnv::new("persona-show-audit");
        env.call(
            "persona.set",
            json!({
                "key": "alice",
                "headers": [["Authorization", "Bearer top_secret_alice_tok"]],
                "cookies": "sid=cookie_secret_alice",
                "domain": "example.com"
            }),
        )
        .await
        .expect("persona.set");

        let reveal_count = || {
            env.d
                .vault
                .audit_ls(50)
                .expect("audit_ls")
                .into_iter()
                .filter(|r| r.action == "reveal" && r.object == "persona:alice")
                .count()
        };

        // Non-revealing show: redacted, 0 audit rows.
        let redacted = env
            .call("persona.show", json!({"key": "alice"}))
            .await
            .expect("redacted show");
        assert!(!redacted.to_string().contains("top_secret_alice_tok"));
        assert_eq!(reveal_count(), 0);

        // Exec call with reveal=true: returns plaintext AND records vault_audit + vault-reveal event.
        let base_seq = env.d.traffic.last_event_seq().expect("seq");
        let mut exec_cx = env.cx.clone();
        exec_cx.exec = true;
        let exec_rev = env
            .d
            .registry()
            .call(
                exec_cx.clone(),
                "persona.show",
                json!({"key": "alice", "reveal": true}),
            )
            .await
            .expect("exec persona.show reveal");
        assert!(exec_rev.to_string().contains("top_secret_alice_tok"));
        assert_eq!(reveal_count(), 1, "exec reveal must be audited");
        let events = env.d.traffic.events_after(base_seq, 20).expect("events");
        assert!(
            events
                .iter()
                .any(|e| e.kind == "vault-reveal" && e.json.contains("persona:alice")),
            "expected vault-reveal event: {events:?}"
        );

        // vault.reveal=always without explicit reveal=true: audited for both direct and exec calls.
        env.set_setting("vault.reveal", "always");
        let direct_always = env
            .call("persona.show", json!({"key": "alice"}))
            .await
            .expect("direct always");
        assert!(direct_always.to_string().contains("top_secret_alice_tok"));
        assert_eq!(reveal_count(), 2, "direct reveal_always must be audited");

        let exec_always = env
            .d
            .registry()
            .call(exec_cx, "persona.show", json!({"key": "alice"}))
            .await
            .expect("exec always");
        assert!(exec_always.to_string().contains("top_secret_alice_tok"));
        assert_eq!(reveal_count(), 3, "exec reveal_always must be audited");
    }
}

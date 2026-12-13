//! `persona.*`: identities (headers + cookie jar + refresh macro) that sends, jobs and the
//! authorization matrix act as; persisted in the state DB; account-backed logins.

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use kage_proxy::{MacroAdmit, MacroExpand, MacroGate, ReplayMode, Resolve};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_session::{
    BrowserLogin, Extraction, Indicator, MacroStep, Persona, PersonaState, RefreshMacro,
    SessionCookie,
};
use kage_view::redact_value;
use serde_json::{Value, json};

use super::http::{Draft, SendOpts, send_draft};
use crate::daemon::{Cx, Daemon};

/// Dials macro targets through the system resolver (the scope view never blocks).
fn open_resolve() -> Resolve {
    Arc::new(|host: String, port: u16| {
        Box::pin(async move {
            tokio::net::lookup_host((host.as_str(), port))
                .await
                .map(|i| i.collect())
                .map_err(|e| e.to_string())
        })
            as Pin<
                Box<
                    dyn std::future::Future<Output = Result<Vec<std::net::SocketAddr>, String>>
                        + Send,
                >,
            >
    })
}

/// The gate login macro steps of `cx`'s sends pass, like any send: the full-URL scope check
/// when the session's egress is enforced (dialed through the egress gate), the request budget,
/// the host's back-off and pace, and a pool slot when one is free. A refresh runs inside a send
/// that already holds a slot of the same pool, so waiting for another could never end.
pub(crate) fn macro_gate(cx: &Cx) -> MacroGate {
    let cx = cx.clone();
    Arc::new(move |url: &url::Url, _method: &str| {
        let cx = cx.clone();
        let url = url.clone();
        Box::pin(async move {
            crate::egress::check_url(&cx, url.as_str()).map_err(|e| e.message)?;
            super::http::spend(&cx, 1).map_err(|e| e.message)?;
            let host = url.host_str().unwrap_or_default().to_owned();
            let pool =
                cx.d.pools
                    .get(cx.job.as_ref().map_or("default", |j| j.pool.as_str()))
                    .map_err(|e| e.message)?;
            pool.backoff(&host, cx.job.as_deref())
                .await
                .map_err(|e| e.message)?;
            // Paced first: the pacer wait holds no slot.
            let rps = cx.d.config.get().pacer.rps.unwrap_or(10.0);
            if !host.is_empty() && rps > 0.0 {
                cx.d.pacer.acquire(&host, rps).await;
            }
            let permit = pool.try_slot();
            let resolve = match crate::egress::EgressGate::for_session(&cx) {
                Some(g) => kage_intruder::gated_resolve(g),
                None => open_resolve(),
            };
            Ok(MacroAdmit {
                resolve,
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
}

fn all_keys(d: &Daemon) -> Vec<String> {
    d.state
        .kv_get("persona.keys")
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Loads the stored personas into the proxy's registry.
pub(crate) fn restore(d: &Arc<Daemon>) {
    for key in all_keys(d) {
        if let Some(raw) = d.state.kv_get(&format!("persona:{key}"))
            && let Ok(s) = serde_json::from_str::<Stored>(&raw)
        {
            d.traffic.sessions().upsert(Persona {
                key: s.key,
                state: s.state,
                refresh: s.refresh,
                refresh_on_status: s.refresh_on,
                generation: s.generation,
            });
        }
    }
}

fn save(
    d: &Daemon,
    key: &str,
    refresh: Option<RefreshMacro>,
    refresh_on: Vec<u16>,
) -> Result<(), CallError> {
    let (state, generation) = d
        .traffic
        .sessions()
        .snapshot(key)
        .ok_or_else(|| CallError::not_found(format!("persona {key}")))?;
    let s = Stored {
        key: key.to_owned(),
        state,
        refresh,
        refresh_on,
        generation,
    };
    d.state.kv_set(
        &format!("persona:{key}"),
        &serde_json::to_string(&s).unwrap_or_default(),
    )?;
    let mut keys = all_keys(d);
    if !keys.iter().any(|k| k == key) {
        keys.push(key.to_owned());
        keys.sort();
        d.state.kv_set(
            "persona.keys",
            &serde_json::to_string(&keys).unwrap_or_default(),
        )?;
    }
    Ok(())
}

/// The persisted record of persona `key`.
fn stored(d: &Daemon, key: &str) -> Option<Stored> {
    d.state
        .kv_get(&format!("persona:{key}"))
        .and_then(|r| serde_json::from_str(&r).ok())
}

/// Persists personas whose jar learned something (called periodically).
pub(crate) fn persist_dirty(d: &Daemon) {
    for (key, state, generation) in d.traffic.sessions().take_dirty() {
        let prev = stored(d, &key);
        let (refresh, refresh_on) = prev.map(|p| (p.refresh, p.refresh_on)).unwrap_or_default();
        let s = Stored {
            key: key.clone(),
            state,
            refresh,
            refresh_on,
            generation,
        };
        let _ = d.state.kv_set(
            &format!("persona:{key}"),
            &serde_json::to_string(&s).unwrap_or_default(),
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

fn cookies_arg(a: &Args<'_>) -> Vec<SessionCookie> {
    let domain = a.str_or("domain", "");
    match a.get("cookies") {
        Some(Value::String(s)) => s
            .split(';')
            .filter_map(|p| p.split_once('='))
            .map(|(n, v)| SessionCookie {
                name: n.trim().to_owned(),
                value: v.trim().to_owned(),
                domain: domain.clone(),
                path: "/".to_owned(),
                ..SessionCookie::default()
            })
            .collect(),
        Some(v @ Value::Array(_)) => serde_json::from_value(v.clone()).unwrap_or_default(),
        _ => Vec::new(),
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
            ));
        }
        let login: BrowserLogin = serde_json::from_value(raw.clone())
            .map_err(|e| CallError::usage(format!("browser_login: {e}")))?;
        login
            .validate()
            .map_err(|e| CallError::usage(format!("browser_login: {e}")))?;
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
            let bad = |m: String| CallError::usage(format!("steps[{i}]: {m}"));
            let from = s["from"]
                .as_str()
                .ok_or_else(|| bad("needs `from` (an exchange)".to_owned()))?;
            let set_headers = s["set_header"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|h| {
                    h.as_str()
                        .and_then(|h| h.split_once(':'))
                        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
                        .ok_or_else(|| bad(format!("set_header {h} must look like `Name: value`")))
                })
                .collect::<Result<_, _>>()?;
            let list = |k: &str| s.get(k).cloned().unwrap_or_else(|| json!([]));
            steps.push(MacroStep {
                exchange_id: exchange_of(from)?,
                url: s["url"].as_str().map(str::to_owned),
                body: s["body"].as_str().map(str::to_owned),
                set_headers,
                capture: serde_json::from_value(list("capture"))
                    .map_err(|e| bad(format!("capture: {e}")))?,
                extract: serde_json::from_value(list("extract"))
                    .map_err(|e| bad(format!("extract: {e}")))?,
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
            .doc("Creates or replaces a persona: headers, cookies, a refresh macro (one recorded login exchange plus extraction rules, or `steps`: a multi-step login with the jar carried between steps and {{var:NAME}} captures) and what triggers it: statuses (`refresh_on`) and logged-in/out indicators. Sends as the persona refresh it once and retry when a response shows it logged out. `tag` makes traffic of that source tag teach the persona (cookies, Authorization).")
            .arg("key", "string", "persona name")
            .returns("map")
            .opts(&[
                ("headers", "array", "[[name, value]] or \"Name: value\" lines"),
                ("cookies", "any", "\"a=b; c=d\" (with domain) or cookie objects"),
                ("domain", "string", "cookie domain for the string form"),
                ("refresh_from", "string", "login exchange replayed to refresh"),
                ("extract", "array", "extraction rules for the refresh"),
                ("refresh_on", "array", "statuses that trigger a refresh (default 401, 419, 440)"),
                ("steps", "array", "multi-step login: [{from, url?, body?, set_header?: [\"Name: value\"], capture?: [{name, from}], extract?: [...]}] replayed in order with the jar carried along; {{var:NAME}} in url/body/headers takes a value captured earlier"),
                ("logged_in", "map", "indicator {status?, body?, header?, url_contains?}: a covered response NOT matching it means logged out"),
                ("logged_out", "map", "indicator {status?, body?, header?, url_contains?}: a response matching it means logged out"),
                ("tag", "string", "learn from this source tag's traffic"),
                ("browser_login", "map", "browser login macro {profile, steps:[{action: goto|click|fill|select|check|press|wait_for|wait_url|sleep, …}], success_url, success_selector, cookie_domains, storage:[{origin, area, key, pointer, header, template}]}; replaces HTTP refresh steps"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("persona.set", &v);
            let key = a.req_str("key")?;
            let refresh = macro_arg(&a)?;
            let refresh_on: Vec<u16> = a.strings("refresh_on").iter().filter_map(|s| s.parse().ok()).collect();
            cx.d.traffic.sessions().upsert(Persona {
                key: key.clone(),
                state: PersonaState { headers: headers_arg(&a), cookies: cookies_arg(&a) },
                refresh: refresh.clone(),
                refresh_on_status: refresh_on.clone(),
                generation: 0,
            });
            if let Some(tag) = a.str("tag") {
                cx.d.traffic.sessions().bind_tag(&tag, &key);
            }
            save(&cx.d, &key, refresh, refresh_on)?;
            Ok(summary(&cx.d, &key, false))
        },
    );
    r.register(
        FnDesc::new("persona.ls", Effect::Reads)
            .doc("Personas with header and cookie names (values redacted).")
            .returns("map"),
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
            .doc("One persona (values redacted unless reveal) with refresh_on as set (empty: the defaults). With reveal: `jar` (every cookie) and `macro` (the login macro as the persona.set options that recreate it).")
            .arg("key", "string", "persona name")
            .returns("map")
            .opts(&[("reveal", "bool", "show values")])
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| async move {
            let a = Args::new("persona.show", &v);
            let key = a.req_str("key")?;
            if cx.d.traffic.sessions().snapshot(&key).is_none() {
                return Err(CallError::not_found(format!("persona {key}")));
            }
            let reveal = a.bool("reveal")?;
            if reveal && !cx.exec {
                super::vault::audit_reveal(&cx, &format!("persona:{key}"));
            }
            Ok(summary(&cx.d, &key, reveal || cx.s.reveal_always()))
        },
    );
    r.register(
        FnDesc::new("persona.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Deletes a persona.")
            .arg("key", "string", "persona name")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("persona.rm", &v);
            let key = a.req_str("key")?;
            cx.d.traffic.sessions().remove(&key);
            let _ = cx.d.state.conn().execute(
                "DELETE FROM kv WHERE k=?",
                rusqlite::params![format!("persona:{key}")],
            );
            let keys: Vec<String> = all_keys(&cx.d).into_iter().filter(|k| *k != key).collect();
            cx.d.state.kv_set(
                "persona.keys",
                &serde_json::to_string(&keys).unwrap_or_default(),
            )?;
            Ok(json!({"removed": key}))
        },
    );
    r.register(
        FnDesc::new("persona.refresh", Effect::Sends)
            .takes_secrets()
            .doc("Replays the persona's login macro now and applies its extraction rules.")
            .arg("key", "string", "persona name")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("persona.refresh", &v);
            let key = a.req_str("key")?;
            super::http::spend_async(&cx, 1).await?;
            let generation =
                cx.d.traffic
                    .refresh_persona(
                        &key,
                        Some(macro_gate(&cx)),
                        Some(macro_expand(&cx)),
                        Some(super::browser_login::macro_browser(&cx)),
                        None,
                        Some(tokio::time::Instant::now() + Duration::from_secs(120)),
                    )
                    .await
                    .map_err(|e| CallError::runtime(format!("refresh: {e}")))?;
            persist_dirty(&cx.d);
            Ok(json!({"key": key, "generation": generation}))
        },
    );
    r.register(
        FnDesc::new("persona.login", Effect::Sends)
            .takes_secrets()
            .doc("Account-backed login: replays a login request (`from`, with `body`/`set_header` templates using {{acct:NAME.user}}, {{acct:NAME.password}}, {{acct:NAME.totp}}…) as the persona so its jar learns the Set-Cookies, applies `extract` rules (e.g. a JSON token into Authorization), stores the exchange as the refresh macro and links the account to the persona.")
            .arg("account", "string", "account name")
            .returns("map")
            .example(r#"persona.login("alice", #{from: login.id, body: `{"user":"{{acct:alice.email}}","pass":"{{acct:alice.password}}"}`})"#)
            .opts(&[
                ("from", "string", "the login exchange"),
                ("body", "string", "request body template"),
                ("set_header", "array", "header lines"),
                ("extract", "array", "extraction rules"),
                ("persona", "string", "persona key (default: the account name)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("persona.login", &v);
            let account = a.req_str("account")?;
            let key = a.str("persona").unwrap_or_else(|| account.clone());
            let extract = extract_arg(&a)?;
            let from = super::history::ex_id(&a, "from")?;
            let from_id = from.id.clone();
            if cx.d.traffic.sessions().snapshot(&key).is_none() {
                cx.d.traffic.sessions().upsert(Persona { key: key.clone(), ..Persona::default() });
            }
            let cx2 = cx.clone();
            let v2 = v.clone();
            let d = tokio::task::spawn_blocking(move || -> Result<Draft, CallError> {
                let a = Args::new("persona.login", &v2);
                let parts = cx2.d.traffic.exchange_parts(&from.id).map_err(crate::util::proxy_err)?;
                // Only the caller's own overrides (`body`, `set_header`) may expand vault values;
                // recorded fields stay unexpanded so target-written `{{secret:…}}` cannot leak.
                let mut placeholders: Vec<String> = Vec::new();
                let mut mine = |t: String| -> Result<String, CallError> {
                    let e = super::expand::expand_kinds(
                        &cx2,
                        &t,
                        &super::expand::Probes::default(),
                        super::expand::Kinds::VaultOnly,
                    )?;
                    cx2.s.remember_secrets(&e.secrets);
                    for p in kage_vault::template::placeholders(&e.text) {
                        if !placeholders.iter().any(|x| x == p) {
                            placeholders.push(p.to_owned());
                        }
                    }
                    Ok(e.text)
                };
                let body = match a.str("body") {
                    Some(b) => mine(b)?.into_bytes(),
                    None => cx2.d.traffic.read_body(&from.id, kage_proxy::BodySide::Req, false, 0, 0).map_err(crate::util::proxy_err)?.data,
                };
                let mut headers: Vec<(String, String)> = parts
                    .req_head
                    .lines()
                    .skip(1)
                    .filter_map(|l| l.split_once(':'))
                    .filter(|(k, _)| !["host", "cookie", "proxy-connection", "content-length", "transfer-encoding"].contains(&k.trim().to_ascii_lowercase().as_str()))
                    .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
                    .collect();
                for l in a.strings("set_header") {
                    if let Some((k, val)) = l.split_once(':') {
                        let k = k.trim();
                        let val = mine(val.trim().to_owned())?;
                        headers.retain(|(x, _)| !x.eq_ignore_ascii_case(k));
                        headers.push((k.to_owned(), val));
                    }
                }
                Ok(Draft {
                    method: parts.meta.method,
                    url: parts.meta.url,
                    headers,
                    body,
                    parent: from.id,
                    raw: None,
                    recorded: true,
                    placeholders,
                })
            })
            .await
            .map_err(|e| CallError::runtime(format!("handler panicked: {e}")))??;
            let url = url::Url::parse(&d.url).map_err(|e| CallError::usage(format!("login url: {e}")))?;
            let (res, _, _) = send_draft(
                &cx,
                d,
                SendOpts { persona: Some(key.clone()), mode: ReplayMode::Proxy, http: None, hooks: false, origin: kage_proxy::origin::MACRO.to_owned(), timeout: Duration::from_secs(60), rps: None, after_persona: None, raw_verbatim: false, refresh: true, profile: None },
            )
            .await?;
            let headers: Vec<(String, String)> = res.headers.iter().map(|h| (h.name.clone(), h.value.clone())).collect();
            let sessions = cx.d.traffic.sessions();
            let mut extracted = 0;
            if !extract.is_empty() {
                extracted = sessions
                    .update_state(&key, |state| kage_session::extract(&headers, &res.body, &extract, &url, state))
                    .ok_or_else(|| CallError::not_found(format!("persona {key}")))?
                    .map_err(CallError::runtime)?;
            }
            // The macro keeps the templates (expanded at each refresh), not this send's secrets,
            // and the persona's earlier refresh settings.
            let prev = stored(&cx.d, &key);
            let prev_mac = prev.as_ref().and_then(|p| p.refresh.as_ref());
            let set_headers: Vec<(String, String)> = a
                .strings("set_header")
                .iter()
                .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned())))
                .collect();
            let refresh = RefreshMacro {
                exchange_id: from_id.clone(),
                extract: extract.clone(),
                steps: vec![MacroStep { exchange_id: from_id, body: a.str("body"), set_headers, ..MacroStep::default() }],
                logged_in: prev_mac.and_then(|m| m.logged_in.clone()),
                logged_out: prev_mac.and_then(|m| m.logged_out.clone()),
                browser: None,
            };
            let refresh_on = prev.map(|p| p.refresh_on).unwrap_or_default();
            let (current, generation) = sessions.snapshot(&key).unwrap_or_default();
            sessions.upsert(Persona {
                key: key.clone(),
                state: current,
                refresh: Some(refresh.clone()),
                refresh_on_status: refresh_on.clone(),
                generation,
            });
            save(&cx.d, &key, Some(refresh), refresh_on)?;
            let vault = Arc::clone(&cx.d.vault);
            let (acct, k2) = (account.clone(), key.clone());
            tokio::task::spawn_blocking(move || {
                vault.account_set(&acct, &kage_vault::AccountPatch { persona: Some(k2), ..kage_vault::AccountPatch::default() })
            })
            .await
            .map_err(|e| CallError::runtime(e.to_string()))?
            .map_err(super::vault::vault_err)?;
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

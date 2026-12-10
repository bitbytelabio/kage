//! `persona.*`: identities (headers + cookie jar + refresh macro) that sends, jobs and the
//! authorization matrix act as; persisted in the state DB; account-backed logins.

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use kage_proxy::{MacroGate, ReplayMode, Resolve};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_session::{Extraction, Persona, PersonaState, RefreshMacro, SessionCookie};
use kage_view::redact_value;
use serde_json::{Value, json};

use super::http::{Draft, SendOpts, send_draft};
use crate::daemon::{Cx, Daemon};

/// Dials macro targets through the system resolver (the scope view never blocks).
pub(crate) fn open_gate() -> MacroGate {
    Arc::new(|_host: &str, _method: &str| {
        let r: Resolve = Arc::new(|host: String, port: u16| {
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
        });
        Ok(r)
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

/// Persists personas whose jar learned something (called periodically).
pub(crate) fn persist_dirty(d: &Daemon) {
    for (key, state, generation) in d.traffic.sessions().take_dirty() {
        let prev: Option<Stored> = d
            .state
            .kv_get(&format!("persona:{key}"))
            .and_then(|r| serde_json::from_str(&r).ok());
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
    json!({
        "key": key,
        "generation": generation,
        "headers": state.headers.iter().map(|(k, v)| json!([k, show(v)])).collect::<Vec<_>>(),
        "cookies": state.cookies.iter().map(|c| json!({"name": c.name, "value": show(&c.value), "domain": c.domain, "path": c.path})).collect::<Vec<_>>(),
        "refresh": d.traffic.sessions().refresh_macro(key).map(|m| m.exchange_id),
    })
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

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("persona.set", Effect::Mutates)
            .doc("Creates or replaces a persona: headers, cookies, a refresh macro (a recorded login exchange plus extraction rules) and the statuses that trigger it. `tag` makes traffic of that source tag teach the persona (cookies, Authorization).")
            .arg("key", "string", "persona name")
            .returns("map")
            .opts(&[
                ("headers", "array", "[[name, value]] or \"Name: value\" lines"),
                ("cookies", "any", "\"a=b; c=d\" (with domain) or cookie objects"),
                ("domain", "string", "cookie domain for the string form"),
                ("refresh_from", "string", "login exchange replayed to refresh"),
                ("extract", "array", "extraction rules for the refresh"),
                ("refresh_on", "array", "statuses that trigger a refresh (default 401, 419, 440)"),
                ("tag", "string", "learn from this source tag's traffic"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("persona.set", &v);
            let key = a.req_str("key")?;
            let refresh = match a.str("refresh_from") {
                Some(id) => Some(RefreshMacro {
                    exchange_id: super::history::ex_id(&Args::new("persona.set", &json!({"id": id})), "id")?.id,
                    extract: extract_arg(&a)?,
                }),
                None => None,
            };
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
            .doc("One persona (values redacted unless reveal).")
            .arg("key", "string", "persona name")
            .returns("map")
            .opts(&[("reveal", "bool", "show values")]),
        |cx: Cx, v| async move {
            let a = Args::new("persona.show", &v);
            let key = a.req_str("key")?;
            if cx.d.traffic.sessions().snapshot(&key).is_none() {
                return Err(CallError::not_found(format!("persona {key}")));
            }
            Ok(summary(
                &cx.d,
                &key,
                a.bool("reveal")? || cx.s.reveal_always(),
            ))
        },
    );
    r.register(
        FnDesc::new("persona.rm", Effect::Mutates)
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
            .doc("Replays the persona's login macro now and applies its extraction rules.")
            .arg("key", "string", "persona name")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("persona.refresh", &v);
            let key = a.req_str("key")?;
            super::http::spend(&cx, 1)?;
            let generation =
                cx.d.traffic
                    .refresh_persona(
                        &key,
                        Some(open_gate()),
                        None,
                        Some(tokio::time::Instant::now() + Duration::from_secs(60)),
                    )
                    .await
                    .map_err(|e| CallError::runtime(format!("refresh: {e}")))?;
            persist_dirty(&cx.d);
            Ok(json!({"key": key, "generation": generation}))
        },
    );
    r.register(
        FnDesc::new("persona.login", Effect::Sends)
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
            if cx.d.traffic.sessions().snapshot(&key).is_none() {
                cx.d.traffic.sessions().upsert(Persona { key: key.clone(), ..Persona::default() });
            }
            let cx2 = cx.clone();
            let v2 = v.clone();
            let draft = super::blocking(cx2, move |cx| {
                let a = Args::new("persona.login", &v2);
                let parts = cx.d.traffic.exchange_parts(&from.id).map_err(crate::util::proxy_err)?;
                let body = match a.str("body") {
                    Some(b) => b,
                    None => String::from_utf8_lossy(&cx.d.traffic.read_body(&from.id, kage_proxy::BodySide::Req, false, 0, 0).map_err(crate::util::proxy_err)?.data).into_owned(),
                };
                let mut headers: Vec<Value> = parts
                    .req_head
                    .lines()
                    .skip(1)
                    .filter_map(|l| l.split_once(':'))
                    .filter(|(k, _)| !["host", "cookie", "proxy-connection", "content-length"].contains(&k.trim().to_ascii_lowercase().as_str()))
                    .map(|(k, v)| json!([k.trim(), v.trim()]))
                    .collect();
                for l in a.strings("set_header") {
                    if let Some((k, val)) = l.split_once(':') {
                        headers.retain(|h| !h[0].as_str().is_some_and(|x| x.eq_ignore_ascii_case(k.trim())));
                        headers.push(json!([k.trim(), val.trim()]));
                    }
                }
                Ok(json!({"method": parts.meta.method, "url": parts.meta.url, "headers": headers, "body": body, "parent": from.id}))
            })
            .await?;
            let d: Draft = Draft {
                method: draft["method"].as_str().unwrap_or("POST").to_owned(),
                url: draft["url"].as_str().unwrap_or_default().to_owned(),
                headers: draft["headers"].as_array().map(|hs| hs.iter().map(|h| (h[0].as_str().unwrap_or_default().to_owned(), h[1].as_str().unwrap_or_default().to_owned())).collect()).unwrap_or_default(),
                body: draft["body"].as_str().unwrap_or_default().to_owned(),
                parent: draft["parent"].as_str().unwrap_or_default().to_owned(),
                raw: None,
            };
            let url = url::Url::parse(&d.url).map_err(|e| CallError::usage(format!("login url: {e}")))?;
            let (res, _, _) = send_draft(
                &cx,
                d,
                SendOpts { persona: Some(key.clone()), mode: ReplayMode::Proxy, http: None, hooks: false, origin: kage_proxy::origin::MACRO.to_owned(), timeout: Duration::from_secs(60), rps: None },
            )
            .await?;
            let headers: Vec<(String, String)> = res.headers.iter().map(|h| (h.name.clone(), h.value.clone())).collect();
            let mut extracted = 0;
            if !extract.is_empty() {
                let (mut state, _) = cx.d.traffic.sessions().snapshot(&key).unwrap_or_default();
                extracted = kage_session::extract(&headers, &res.body, &extract, &url, &mut state).map_err(CallError::runtime)?;
                let refresh_on = cx.d.traffic.sessions().refresh_on(&key);
                cx.d.traffic.sessions().upsert(Persona { key: key.clone(), state, refresh: None, refresh_on_status: refresh_on, generation: 0 });
            }
            let refresh = (!res.exchange_id.is_empty()).then(|| RefreshMacro { exchange_id: res.exchange_id.clone(), extract: extract.clone() });
            let current = cx.d.traffic.sessions().snapshot(&key).map(|s| s.0).unwrap_or_default();
            cx.d.traffic.sessions().upsert(Persona {
                key: key.clone(),
                state: current,
                refresh: refresh.clone(),
                refresh_on_status: Vec::new(),
                generation: 0,
            });
            save(&cx.d, &key, refresh, Vec::new())?;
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

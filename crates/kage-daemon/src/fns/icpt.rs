//! `icpt.*`: the intercept queue, configured per session ("owner"); the union of every
//! owner's sources is what the proxy holds. By default a session holds only its own agent
//! tag and only in-scope URLs.

use std::collections::BTreeSet;
use std::sync::{Arc, Weak};

use kage_proxy::{InterceptConfig, InterceptEdit, InterceptItem, InterceptPhase};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind, fence, redact_head, wrap};
use serde_json::{Value, json};

use crate::daemon::{Cx, Daemon};

/// One session's intercept settings.
#[derive(Debug, Clone, Default)]
pub(crate) struct Owner {
    pub sources: BTreeSet<String>,
    pub responses: bool,
    pub timeout_secs: u64,
    /// Hold out-of-scope URLs too.
    pub scope_all: bool,
}

fn apply(d: &Daemon) {
    let owners = d.icpt.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = InterceptConfig {
        sources: BTreeSet::new(),
        responses: false,
        timeout_secs: 0,
    };
    for o in owners.values() {
        cfg.sources.extend(o.sources.iter().cloned());
        cfg.responses |= o.responses;
        cfg.timeout_secs = match (cfg.timeout_secs, o.timeout_secs) {
            (0, t) | (t, 0) => t,
            (a, b) => a.min(b),
        };
    }
    if cfg.timeout_secs == 0 {
        cfg.timeout_secs = InterceptConfig::default().timeout_secs;
    }
    drop(owners);
    d.traffic.intercept().set_config(cfg);
}

/// Installs the hold hook (`held` events) and the scope filter.
pub(crate) fn install_hooks(d: &Arc<Daemon>) {
    let w: Weak<Daemon> = Arc::downgrade(d);
    d.traffic.intercept().set_on_hold(Some(Arc::new(move |item: &InterceptItem| {
        let Some(d) = w.upgrade() else { return };
        let size = item.body.len();
        let what = match item.phase {
            InterceptPhase::Request => format!("{} {}", item.method, item.url),
            InterceptPhase::Response => format!("{} {} → {}", item.method, item.url, item.status),
        };
        let inside = scope_in(&d, &item.url);
        d.events.emit(
            "held",
            "",
            &format!("{} tag={} {what} {}", Handle::new(Kind::Intercept, item.id.to_string()), if item.tag.is_empty() { "-" } else { &item.tag }, human_size(size)),
            json!({"id": item.id, "tag": item.tag, "url": item.url, "phase": item.phase, "scope": if inside { "in" } else { "out" }}),
        );
    })));
    let w: Weak<Daemon> = Arc::downgrade(d);
    d.traffic
        .intercept()
        .set_hold_filter(Some(Arc::new(move |tag: &str, url: &str| {
            let Some(d) = w.upgrade() else { return true };
            let owners = d.icpt.lock().unwrap_or_else(|e| e.into_inner());
            let wants_all = owners
                .values()
                .any(|o| o.sources.contains(tag) && o.scope_all);
            drop(owners);
            wants_all || scope_in(&d, url)
        })));
}

fn scope_in(d: &Daemon, url: &str) -> bool {
    let rules = d.scope.rules();
    !rules.has_includes() || rules.url_in(url)
}

fn human_size(n: usize) -> String {
    if n < 1024 {
        format!("{n}B")
    } else {
        format!("{:.1}KiB", n as f64 / 1024.0)
    }
}

fn item_row(i: &InterceptItem) -> Value {
    json!({
        "id": i.id,
        "h": Handle::new(Kind::Intercept, i.id.to_string()).to_string(),
        "phase": i.phase,
        "tag": i.tag,
        "m": i.method,
        "url": i.url,
        "s": i.status,
        "len": i.body.len(),
        "deadline": i.deadline_at,
    })
}

fn find(cx: &Cx, a: &Args<'_>) -> Result<InterceptItem, CallError> {
    let raw = a.req_str("id")?;
    let id: u64 = Handle::id_of(&raw, Kind::Intercept)
        .map_err(|e| CallError::usage(e.to_string()))?
        .id
        .parse()
        .map_err(|_| CallError::usage("intercept id must be a number"))?;
    cx.d.traffic
        .intercept()
        .items()
        .into_iter()
        .find(|i| i.id == id)
        .ok_or_else(|| {
            CallError::not_found(format!(
                "no held item {id} (forwarded, dropped or timed out)"
            ))
        })
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("icpt.on", Effect::Mutates)
            .doc("Starts holding this session's traffic (its agent tag) for review: only in-scope URLs unless scope=all. `sources` adds other tags (\"\" = untagged human traffic, only on request). Held items emit `held` events and are forwarded unchanged after `timeout` seconds.")
            .returns("map")
            .opts(&[
                ("sources", "array", "tags to hold (default: this session's tag)"),
                ("responses", "bool", "hold responses too"),
                ("timeout", "int", "seconds until forwarded unchanged (default 120; 0 = forever)"),
                ("scope", "string", "in (default) or all"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("icpt.on", &v);
            let mut sources: BTreeSet<String> = a.strings("sources").into_iter().collect();
            if sources.is_empty() && a.get("sources").is_none() {
                sources.insert(cx.s.tag.clone());
            }
            let owner = Owner {
                sources,
                responses: a.bool("responses")?,
                timeout_secs: u64::try_from(a.i64_or("timeout", 120)?.max(0)).unwrap_or(120),
                scope_all: a.str("scope").as_deref() == Some("all"),
            };
            let out = json!({"sources": owner.sources, "responses": owner.responses, "timeout": owner.timeout_secs, "scope": if owner.scope_all { "all" } else { "in" }});
            cx.d.icpt.lock().unwrap_or_else(|e| e.into_inner()).insert(cx.s.id.clone(), owner);
            apply(&cx.d);
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("icpt.off", Effect::Mutates)
            .doc("Stops this session's holding; its held items are forwarded unchanged.")
            .returns("map"),
        |cx: Cx, _v| async move {
            cx.d.icpt
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&cx.s.id);
            apply(&cx.d);
            Ok(json!({"on": false, "held": cx.d.traffic.intercept().held_len()}))
        },
    );
    r.register(
        FnDesc::new("icpt.ls", Effect::Reads)
            .doc("Held items (requests and responses), oldest first.")
            .returns("map"),
        |cx: Cx, _v| async move {
            let items: Vec<Value> =
                cx.d.traffic
                    .intercept()
                    .items()
                    .iter()
                    .map(item_row)
                    .collect();
            Ok(json!({"items": items, "meta": {"total": items.len()}}))
        },
    );
    r.register(
        FnDesc::new("icpt.show", Effect::Reads)
            .doc("A held item as raw HTTP in an untrusted fence (credentials redacted unless reveal).")
            .arg("id", "string", "item id or kage://ic/ handle")
            .returns("map")
            .opts(&[("reveal", "bool", "show credential headers")]),
        |cx: Cx, v| async move {
            let a = Args::new("icpt.show", &v);
            let i = find(&cx, &a)?;
            let mut head = match i.phase {
                InterceptPhase::Request => format!("{} {} HTTP/1.1\n", i.method, i.url),
                InterceptPhase::Response => format!("HTTP {}\n", i.status),
            };
            for (k, v) in &i.headers {
                head.push_str(&format!("{k}: {v}\n"));
            }
            if !a.bool("reveal")? {
                head = redact_head(&head);
            }
            let body: String = if i.body_base64 { format!("[base64 body, {} chars]", i.body.len()) } else { i.body.chars().take(8192).collect() };
            let kind = if i.phase == InterceptPhase::Request { "request" } else { "response" };
            let text = format!("# {} {kind} tag={}\n{}", Handle::new(Kind::Intercept, i.id.to_string()), i.tag, fence(kind, &i.id.to_string(), &format!("{head}\n{body}")));
            Ok(json!({"text": wrap(&text, kage_view::WRAP_WIDTH)}))
        },
    );
    r.register(
        FnDesc::new("icpt.fwd", Effect::Sends)
            .doc("Forwards a held item, optionally edited: method, url (requests), status (responses), headers (replaces all, [[name, value]]), body. Placeholders expand.")
            .arg("id", "string", "item id or handle")
            .returns("map")
            .opts(&[("method", "string", ""), ("url", "string", ""), ("status", "int", ""), ("headers", "array", "[[name, value]] (replaces all)"), ("body", "string", "")]),
        |cx: Cx, v| async move {
            let a = Args::new("icpt.fwd", &v);
            let i = find(&cx, &a)?;
            let probes = super::expand::Probes::default();
            let ex = |t: &str| -> Result<String, CallError> {
                let e = super::expand::expand_text(&cx, t, &probes)?;
                cx.s.remember_secrets(&e.secrets);
                Ok(e.text)
            };
            let edited = ["method", "url", "status", "headers", "body"].iter().any(|k| a.get(k).is_some());
            let edit = if edited {
                let headers = match a.get("headers") {
                    Some(Value::Array(hs)) => Some(
                        hs.iter()
                            .filter_map(|h| h.as_array().filter(|kv| kv.len() == 2).map(|kv| (kv[0].as_str().unwrap_or_default().to_owned(), kv[1].as_str().unwrap_or_default().to_owned())))
                            .map(|(k, v)| ex(&v).map(|v| (k, v)))
                            .collect::<Result<Vec<_>, _>>()?,
                    ),
                    _ => None,
                };
                Some(InterceptEdit {
                    method: a.str("method"),
                    url: a.str("url").map(|u| ex(&u)).transpose()?,
                    status: a.i64("status")?.map(|s| u16::try_from(s).unwrap_or(0)),
                    headers,
                    body: a.str("body").map(|b| ex(&b)).transpose()?,
                    body_base64: false,
                })
            } else {
                None
            };
            cx.d.traffic.intercept().forward(i.id, edit).map_err(|e| CallError::usage(e.to_string()))?;
            Ok(json!({"forwarded": i.id, "edited": edited}))
        },
    );
    r.register(
        FnDesc::new("icpt.drop", Effect::Mutates)
            .doc("Drops a held item: its client gets an empty 502.")
            .arg("id", "string", "item id or handle")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("icpt.drop", &v);
            let i = find(&cx, &a)?;
            cx.d.traffic
                .intercept()
                .drop_item(i.id)
                .map_err(|e| CallError::usage(e.to_string()))?;
            Ok(json!({"dropped": i.id}))
        },
    );
    r.register(
        FnDesc::new("icpt.sources", Effect::Reads)
            .doc("Traffic sources (tags) seen in the last 10 minutes or configured, with held counts.")
            .returns("map"),
        |cx: Cx, _v| async move { Ok(json!({"items": cx.d.traffic.intercept().sources()})) },
    );
}

/// Drops `session`'s intercept settings (session closed or expired).
pub(crate) fn forget(d: &Daemon, session: &str) {
    let removed = d
        .icpt
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(session)
        .is_some();
    if removed {
        apply(d);
    }
}

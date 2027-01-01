//! `session.*` and `daemon.*`.

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use crate::daemon::Cx;
use crate::sessions::SETTINGS;

fn info(cx: &Cx) -> Value {
    let s = &cx.s;
    let rpc = s.to_rpc(false);
    json!({
        "handle": rpc.handle,
        "id": s.id,
        "tag": s.tag,
        "key": s.key,
        "name": s.name,
        "parent": rpc.parent,
        "scope": rpc.scope,
        "ro": s.ro,
        "expires_at": rpc.expires_at,
        "settings": rpc.settings,
        "sent": cx.d.state.budget_sent(&s.id),
    })
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("session.info", Effect::Reads)
            .doc("Returns the calling session: handle, id, tag (agent-<id>), key, name, parent, scope, ro, expires_at, settings, and sent.")
            .example(r#"session.info().tag"#)
            .returns("map"),
        |cx: Cx, _v| async move { Ok(info(&cx)) },
    );
    r.register(
        FnDesc::new("session.ls", Effect::Reads)
            .doc("Lists live sessions of this daemon. Returns {items: [{handle, tag, key, name, parent, scope, expires_at}]}.")
            .example(r#"session.ls().items"#)
            .returns("map"),
        |cx: Cx, _v| async move {
            let items: Vec<Value> = cx
                .d
                .sessions
                .live()
                .iter()
                .map(|s| {
                    let r = s.to_rpc(false);
                    json!({"handle": r.handle, "tag": r.tag, "key": r.key, "name": r.name, "parent": r.parent, "scope": r.scope, "expires_at": r.expires_at})
                })
                .collect();
            Ok(json!({"items": items}))
        },
    );
    r.register(
        FnDesc::new("session.set", Effect::Mutates)
            // A change that may loosen a guardrail (a budget or cap, scope enforcement, vault
            // reveal) is asked for like a send: an agent cannot quietly lift its own limits.
            .dynamic_effect(|args| {
                let a = Args::new("session.set", args);
                let key = a.str("key").unwrap_or_default();
                let value = a.str("value").unwrap_or_default();
                let tightens = matches!(
                    (key.as_str(), value.as_str()),
                    ("vault.reveal", "never") | ("scope.enforce", "on" | "true" | "1")
                );
                let guarded = matches!(
                    key.as_str(),
                    "budget.requests"
                        | "captcha.max_solves"
                        | "browser.max_running"
                        | "scope.enforce"
                        | "vault.reveal"
                );
                if guarded && !tightens {
                    Effect::Sends
                } else {
                    Effect::Mutates
                }
            })
            .idempotent()
            .doc("Sets a session setting; empty value clears it. Keys: scope (in|all), vault.reveal (never|always; empty masks output with audited reveal), captcha.max_solves (int), browser.max_running (int), scope.enforce (on|off), budget.requests (int), scan.strength (low|medium|high). Loosening caps, scope.enforce, or vault.reveal asks for approval. Returns session.info().")
            .arg("key", "string", "setting name")
            .enum_values("key", &["scope", "vault.reveal", "captcha.max_solves", "browser.max_running", "scope.enforce", "budget.requests", "scan.strength"])
            .arg("value", "string", "new value; empty clears")
            .returns("map")
            .example(r#"session.set("scope", "all")"#),
        |cx: Cx, v| async move {
            let a = Args::new("session.set", &v);
            let key = a.req_str("key")?;
            let value = a.str_or("value", "");
            if !SETTINGS.iter().any(|(k, _)| *k == key) {
                let known: Vec<&str> = SETTINGS.iter().map(|(k, _)| *k).collect();
                return Err(CallError::usage(format!("unknown setting {key:?}")).with_hint(format!("settings: {}", known.join(", "))));
            }
            match key.as_str() {
                "scope" if !value.is_empty() && kage_proxy::ScopeFilter::parse(&value).is_none() => {
                    return Err(CallError::usage("scope must be in or all").with_hint("pass \"in\", \"all\", or \"\" to clear"));
                }
                "scope.enforce" if !matches!(value.as_str(), "" | "on" | "off" | "true" | "false" | "1" | "0") => {
                    return Err(CallError::usage("scope.enforce must be on or off (empty: the project's scope.toml)").with_hint("pass \"on\", \"off\", or \"\" to follow scope.toml"));
                }
                "scope.enforce" if cx.d.scope.file().locked && cx.d.scope.file().enforce && matches!(value.as_str(), "off" | "false" | "0") => {
                    return Err(CallError::new("scope_locked", "scope.toml is locked by the operator with enforcement on", kage_rpc::exit::DAEMON).with_hint("operator must unlock scope.toml (locked = false)"));
                }
                "scan.strength" if !value.is_empty() && !kage_scan::policy::STRENGTHS.contains(&value.as_str()) => {
                    return Err(CallError::usage("scan.strength must be low, medium or high").with_hint("pass \"low\", \"medium\", \"high\", or \"\" to clear"));
                }
                "vault.reveal" if !matches!(value.as_str(), "" | "never" | "always") => {
                    return Err(CallError::usage("vault.reveal must be never or always").with_hint("pass \"never\", \"always\", or \"\" for default masking"));
                }
                "captcha.max_solves" | "budget.requests" | "browser.max_running"
                    if !value.is_empty() && value.parse::<u64>().is_err() =>
                {
                    return Err(CallError::usage(format!("{key} must be a non-negative integer")).with_hint("pass a non-negative integer, or \"\" for no cap"));
                }
                _ => {}
            }
            {
                let mut s = cx.s.settings.lock().unwrap_or_else(|e| e.into_inner());
                if value.is_empty() {
                    s.remove(&key);
                } else {
                    s.insert(key.clone(), value.clone());
                }
            }
            if key == "budget.requests" {
                super::http::budget_set_cap(&cx.d, &cx.s)?;
            }
            cx.d.sessions.save();
            Ok(info(&cx))
        },
    );
    r.register(
        FnDesc::new("session.emit", Effect::Mutates)
            .doc("Emits a custom `KAGE-EVENT <kind> <text>` event to watchers (newlines become spaces). Returns {seq}.")
            .example(r#"session.emit("milestone", "auth check done")"#)
            .arg("kind", "string", "event kind (ASCII letters, digits, '-')")
            .arg("text", "string", "one-line event text")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("session.emit", &v);
            let kind = a.req_str("kind")?;
            if !kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(
                    CallError::usage("kind: letters, digits and '-' only")
                        .with_hint("use ASCII letters, digits and '-' only"),
                );
            }
            let text = a.str_or("text", "").replace(['\n', '\r'], " ");
            let seq = cx.d.events.emit(&kind, &cx.s.id, &text, json!({"text": text}));
            Ok(json!({"seq": seq}))
        },
    );
    r.register(
        FnDesc::new("daemon.status", Effect::Reads)
            .doc("Returns daemon status: pid, mode (managed|user), version, data, proxy, ca, active_work, started_at, and control.")
            .example(r#"daemon.status().proxy"#)
            .returns("map"),
        |cx: Cx, _v| async move {
            let h = cx.d.hello();
            Ok(json!({
                "pid": h.pid,
                "mode": h.mode,
                "version": h.version,
                "data": h.data_dir,
                "proxy": h.proxy_addr,
                "ca": h.ca_cert,
                "active_work": h.active_work,
                "started_at": h.started_at,
                "control": cx.d.control.lock().unwrap_or_else(|e| e.into_inner()).map(|a| a.to_string()),
            }))
        },
    );
}

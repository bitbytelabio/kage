//! `config.*`: the global settings (`~/.kage/config.toml`) and this project's overrides
//! (`<data>/kage.toml`).

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use crate::config::{ConfigFile, Edit, KEYS, LIST_KEYS, Layer, RESTART_KEYS};
use crate::daemon::{Cx, Daemon};

fn show(d: &Daemon) -> Value {
    let (global, project) = d.config.tables();
    let (global_path, project_path) = d.config.paths();
    json!({
        "effective": d.config.get(),
        "inherited": d.config.inherited(),
        "global": global,
        "project": project,
        "env": ConfigFile::env_keys(),
        "paths": {"global": global_path, "project": project_path},
        "keys": KEYS,
        "lists": LIST_KEYS,
        "restart": RESTART_KEYS,
    })
}

/// Validates an edit against what it touches (the proxy for `net.*`, the scan policy for
/// `scan.*`), saves it, then applies it.
fn change(d: &Daemon, layer: Layer, key: &str, edit: Edit) -> Result<(), CallError> {
    // `net.*` edits run one at a time with the other `[net]` editors.
    let _net = key
        .starts_with("net.")
        .then(|| d.net_lock.lock().unwrap_or_else(|e| e.into_inner()));
    let prev = d.config.raw();
    let next = d.config.preview(layer, key, &edit)?;
    if key.starts_with("net.") {
        super::net::apply_net(d, &next.net, Some(&prev.net))?;
    }
    if key.starts_with("scan.") {
        kage_scan::policy::ScanPolicy::build(&next.scan.policy).map_err(CallError::usage)?;
    }
    d.config.commit(layer, key, &edit)?;
    if key.starts_with("scan.") {
        super::issues::reload_policy(d)?;
    }
    if key == "pools" || key.starts_with("pools.") {
        d.pools.sync(&d.config.get().pools);
    }
    if key == "proxy.capture" {
        d.traffic
            .set_capture(d.config.get().proxy.capture.unwrap_or(true));
    }
    Ok(())
}

const LAYER_OPT: (&str, &str, &str) = ("layer", "string", "project (default) or global");

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("config.show", Effect::Reads)
            .doc("Kage settings: the global layer (~/.kage/config.toml, shared by every project's daemon) and this project's overrides (<data>/kage.toml), merged per key (a project value replaces the global one; [pools] merge by name), plus environment overrides. Returns {effective, inherited, global, project, env, paths, keys, lists, restart}.")
            .returns("map"),
        |cx: Cx, _v| async move { Ok(show(&cx.d)) },
    );
    r.register(
        FnDesc::new("config.set", Effect::Mutates)
            .idempotent()
            .doc("Sets one setting in the project layer (default) or the global layer (layer=global, every project). Scalar keys take a string; list keys (net.routes, net.passthrough, net.intercept_only, net.ca_certs, net.client_certs, net.dns_overrides, scan.disabled, scan.filters, pools) take JSON (an array, or for pools an object of name → settings; net.dns_overrides entries may be \"NAME => IP\" text). proxy.listen applies when kaged restarts; listeners are edited with listen.add/listen.rm. net.dns_strip_ech rebuilds HTTPS/SVCB answers without their ech key and drops the authority section. Tokens and API keys go in the vault (secret.set).")
            .arg("key", "string", "section.key")
            .arg("value", "any", "string, or JSON for list keys")
            .opts(&[LAYER_OPT])
            .returns("map"),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("config.set", &v);
                let key = a.req_str("key")?;
                let layer = Layer::parse(a.str("layer").as_deref())?;
                let edit = if LIST_KEYS.contains(&key.as_str()) {
                    Edit::Json(v.get("value").cloned().unwrap_or(Value::Null))
                } else {
                    // A script may pass a number or a bool.
                    Edit::Set(match v.get("value") {
                        Some(Value::String(s)) => s.clone(),
                        None | Some(Value::Null) => String::new(),
                        Some(other) => other.to_string(),
                    })
                };
                change(&cx.d, layer, &key, edit)?;
                Ok(show(&cx.d))
            })
            .await
        },
    );
    r.register(
        FnDesc::new("config.unset", Effect::Mutates)
            .idempotent()
            .doc("Removes a setting from one layer, so it falls back to the global layer (from a project) or the default (from global).")
            .arg("key", "string", "section.key, a list key, or pools.NAME")
            .opts(&[LAYER_OPT])
            .returns("map"),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("config.unset", &v);
                let key = a.req_str("key")?;
                let layer = Layer::parse(a.str("layer").as_deref())?;
                change(&cx.d, layer, &key, Edit::Unset)?;
                Ok(show(&cx.d))
            })
            .await
        },
    );
}

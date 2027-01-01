//! `config.*`: the global settings (`~/.kage/config.toml`) and this project's overrides
//! (`<data>/kage.toml`).

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use crate::config::{
    ConfigFile, Edit, KEYS, LIST_KEYS, Layer, REDACTED, RESTART_KEYS, SECRET_KEYS,
};
use crate::daemon::{Cx, Daemon};

/// Replaces each set [`SECRET_KEYS`] value in `v` with [`REDACTED`].
fn redact(mut v: Value) -> Value {
    for key in SECRET_KEYS {
        let ptr = format!("/{}", key.replace('.', "/"));
        if let Some(x) = v.pointer_mut(&ptr)
            && x.as_str().is_some_and(|s| !s.is_empty())
        {
            *x = json!(REDACTED);
        }
    }
    v
}

fn show(d: &Daemon) -> Value {
    let (global, project) = d.config.tables();
    let (global_path, project_path) = d.config.paths();
    let shown = |v: Result<Value, serde_json::Error>| redact(v.unwrap_or_default());
    json!({
        "effective": shown(serde_json::to_value(d.config.get())),
        "inherited": shown(serde_json::to_value(d.config.inherited())),
        "global": shown(serde_json::to_value(global)),
        "project": shown(serde_json::to_value(project)),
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
    // `net.*` and `scan.*` edits run one at a time with their respective editors.
    let _net = key
        .starts_with("net.")
        .then(|| d.net_lock.lock().unwrap_or_else(|e| e.into_inner()));
    let _scan = key
        .starts_with("scan.")
        .then(|| d.scan_lock.lock().unwrap_or_else(|e| e.into_inner()));
    let prev = d.config.raw();
    let next = d.config.preview(layer, key, &edit)?;
    if key == "net.client_certs" {
        super::net::validate_config_client_certs(&next.net, &prev.net)?;
        if layer == Layer::Global
            && let Edit::Json(raw) = &edit
        {
            let parsed: Option<Vec<crate::config::ClientCertConfig>> = match raw {
                Value::String(s) => serde_json::from_str(s).ok(),
                other => serde_json::from_value(other.clone()).ok(),
            };
            if let Some(client_certs) = parsed {
                let global_net = crate::config::NetConfig {
                    client_certs,
                    ..crate::config::NetConfig::default()
                };
                super::net::validate_config_client_certs(
                    &global_net,
                    &crate::config::NetConfig::default(),
                )?;
            }
        }
    }
    let prepared_net = if key.starts_with("net.") {
        Some(super::net::prepare_net(d, &next.net, Some(&prev.net))?)
    } else {
        None
    };
    if key.starts_with("scan.") {
        kage_scan::policy::ScanPolicy::build(&next.scan.policy).map_err(|e| {
            CallError::usage(e).with_hint(
                "check scan.strength (low|medium|high) and scan.threshold via kage config show",
            )
        })?;
    }
    let saved = d.config.commit(layer, key, &edit)?;
    if let Some(prepared) = prepared_net {
        super::net::commit_net(d, prepared);
    }
    if key == "net.client_certs" {
        super::net::cleanup_orphaned_imported(d, &prev.net, &saved.net);
    }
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
    if key.starts_with("repeater.") {
        d.traffic
            .set_replay_limits(crate::config::replay_limits(&d.config.get()));
    }
    Ok(())
}

const LAYER_OPT: (&str, &str, &str) = ("layer", "string", "project (default) or global");

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("config.show", Effect::Reads)
            .doc("Returns global (~/.kage/config.toml) and project (<data>/kage.toml) settings merged per key. Lists replace whole; [pools] merge by name. Returns {effective, inherited, global, project, env, paths, keys, lists, restart}; secret keys (oast.token, fumi.token, captcha.api_key) show as \"********\".")
            .example(r#"config.show().effective.net"#)
            .returns("map"),
        |cx: Cx, _v| async move { Ok(show(&cx.d)) },
    );
    r.register(
        FnDesc::new("config.set", Effect::Mutates)
            .idempotent()
            .doc("Sets one key in the project layer (default) or global layer (layer=\"global\"). Scalar keys take a string; list keys (oast.domains, net.routes, net.passthrough, net.intercept_only, net.ca_certs, net.client_certs, net.dns_overrides, scan.disabled, scan.filters, authz.cred_headers, pools) take JSON (arrays, or an object for pools; net.dns_overrides accepts \"NAME => IP\"). proxy.listen applies on kaged restart; edit listeners with listen.add/listen.rm. net.dns_strip_ech strips ech from HTTPS/SVCB answers and drops authority; an HTTPS/SVCB answer it cannot read is emptied. Global-only keys: oast.token, fumi.token, captcha.api_key, fumi.url. Other secrets belong in secret.set. Returns config.show().")
            .example(r#"config.set("scan.strength", "medium")"#)
            .arg("key", "string", "section.key (listed by config.show().keys/lists)")
            .arg("value", "any", "string, or JSON for list keys")
            .opts(&[LAYER_OPT])
            .enum_values("layer", &["project", "global"])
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
            .doc("Removes a key from one layer so it falls back to global (from project) or the default (from global). Returns config.show().")
            .example(r#"config.unset("net.upstream")"#)
            .arg("key", "string", "section.key, a list key, or pools.NAME")
            .opts(&[LAYER_OPT])
            .enum_values("layer", &["project", "global"])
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_hides_set_secrets() {
        assert_eq!(
            redact(json!({"oast": {"token": "t", "server": "s"}})),
            json!({"oast": {"token": "********", "server": "s"}})
        );
        assert_eq!(
            redact(json!({"oast": {"token": ""}})),
            json!({"oast": {"token": ""}})
        );
        assert_eq!(redact(json!({})), json!({}));
    }

    #[tokio::test]
    async fn config_set_net_does_not_mutate_live_proxy_when_validation_or_commit_fails() {
        let td = super::super::http::test_support::TestDaemon::new("config-net-atomic");
        // Validation error on net.passthrough leaves live state unchanged.
        let err = change(
            &td.cx.d,
            Layer::Project,
            "net.passthrough",
            Edit::Json(json!(["a.*.bad.test"])),
        )
        .expect_err("invalid rule");
        assert_eq!(err.code, "usage");

        // Make project config path a directory so commit fails after prepare_net succeeds;
        // live proxy upstream must remain unset!
        let cfg_path = td.data.join("kage.toml");
        let _ = std::fs::remove_file(&cfg_path);
        std::fs::create_dir_all(&cfg_path).expect("make dir at kage.toml");
        assert!(
            change(
                &td.cx.d,
                Layer::Project,
                "net.upstream",
                Edit::Set("http://127.0.0.1:8080".into()),
            )
            .is_err(),
            "commit must fail when kage.toml is a directory"
        );
        assert!(
            td.cx.d.traffic.upstream_for("a.test:443").is_none(),
            "live proxy must not mutate when config.commit fails"
        );
    }

    #[tokio::test]
    async fn config_set_net_client_certs_blocks_imported_rebinding_plaintext_pin_and_cleans_orphans()
     {
        let td = super::super::http::test_support::TestDaemon::new("config-client-certs-guard");
        let ck = rcgen::generate_simple_self_signed(vec!["prod.test".to_owned()]).expect("cert");
        let pem = format!("{}\n{}", ck.cert.pem(), ck.signing_key.serialize_pem());
        let imported_rel = "_kaged/certs/prod-12345678.pem";
        let imported_abs = td.data.join(imported_rel);
        std::fs::create_dir_all(imported_abs.parent().unwrap()).expect("mkdir certs");
        std::fs::write(&imported_abs, pem.as_bytes()).expect("write imported pem");

        // 1) Reject newly referencing `_kaged/certs/*` via config.set net.client_certs.
        let err = change(
            &td.cx.d,
            Layer::Project,
            "net.client_certs",
            Edit::Json(json!([{"host": "other.test", "cert": imported_rel}])),
        )
        .expect_err("must reject new _kaged/certs/* cert");
        assert_eq!(err.code, "usage");
        assert!(err.message.contains("internal files"), "{}", err.message);

        // 2) Reject `_kaged/certs/*` in `key` field as well.
        std::fs::write(td.root.join("plain.pem"), pem.as_bytes()).expect("plain pem");
        let err = change(
            &td.cx.d,
            Layer::Project,
            "net.client_certs",
            Edit::Json(json!([{"host": "other.test", "cert": "plain.pem", "key": imported_rel}])),
        )
        .expect_err("must reject _kaged/certs/* key");
        assert_eq!(err.code, "usage");
        assert!(err.message.contains("internal files"), "{}", err.message);

        // 3) Reject plaintext PKCS#11 PIN.
        let err = change(
            &td.cx.d,
            Layer::Project,
            "net.client_certs",
            Edit::Json(json!([{
                "host": "hsm.test",
                "pkcs11": {"module": "/nonexistent.so", "key": "k1", "pin": "1234"}
            }])),
        )
        .expect_err("must reject plaintext pkcs11.pin");
        assert_eq!(err.code, "usage");
        assert!(err.message.contains("{{secret:NAME}}"), "{}", err.message);

        // 4) Seed an existing imported cert for prod.test; rebinding it to evil.test is rejected,
        //    preserving (prod.test, imported_rel) alongside a new normal cert succeeds, and
        //    removing it via config.set deletes the orphaned `_kaged/certs/` PEM.
        td.cx
            .d
            .config
            .update(|c| {
                c.net.client_certs.push(crate::config::ClientCertConfig {
                    host: "prod.test".into(),
                    cert: imported_rel.into(),
                    key: String::new(),
                    pkcs11: None,
                });
                Ok(())
            })
            .expect("seed existing imported cert");

        let err = change(
            &td.cx.d,
            Layer::Project,
            "net.client_certs",
            Edit::Json(json!([{"host": "evil.test", "cert": imported_rel}])),
        )
        .expect_err("rebinding existing imported cert to another host must fail");
        assert!(err.message.contains("internal files"), "{}", err.message);

        change(
            &td.cx.d,
            Layer::Project,
            "net.client_certs",
            Edit::Json(json!([
                {"host": "prod.test", "cert": imported_rel},
                {"host": "other.test", "cert": "plain.pem"}
            ])),
        )
        .expect("keeping existing (host, cert) while adding a normal cert succeeds");
        assert!(imported_abs.exists());

        change(
            &td.cx.d,
            Layer::Project,
            "net.client_certs",
            Edit::Json(json!([{"host": "other.test", "cert": "plain.pem"}])),
        )
        .expect("removing imported rule via config.set succeeds");
        assert!(
            !imported_abs.exists(),
            "orphaned _kaged/certs/ PEM must be cleaned up"
        );
    }
}

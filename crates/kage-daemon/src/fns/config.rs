//! `config.*`: per-project settings in `<data>/kage.toml`.

use kage_script::{Args, Effect, FnDesc, Registry};
use serde_json::json;

use crate::config::KEYS;
use crate::daemon::Cx;

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("config.show", Effect::Reads)
            .doc("Project settings (kage.toml) with environment overrides applied: oast.server, oast.allow_public (allow public Interactsh servers: a public oast.server, or, when oast.server is empty, the built-in pool oast.pro…oast.me; self-host preferred), oast.poll_secs, fumi.url, fumi.domain, browser.engine, browser.widevine, captcha.api.")
            .returns("map"),
        |cx: Cx, _v| async move {
            Ok(json!({"effective": cx.d.config.get(), "file": cx.d.config.raw(), "path": cx.d.paths.data.join("kage.toml"), "keys": KEYS}))
        },
    );
    r.register(
        FnDesc::new("config.set", Effect::Mutates)
            .idempotent()
            .doc("Sets one project setting in kage.toml. Tokens and API keys go in the vault instead (secret.set oast.token|fumi.token|2captcha.api_key).")
            .arg("key", "string", "section.key")
            .arg("value", "string", "value")
            .returns("map"),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("config.set", &v);
                let key = a.req_str("key")?;
                let val = a.str_or("value", "");
                if key.starts_with("net.") {
                    super::net::set_key(&cx.d, &key, &val)?;
                } else {
                    cx.d.config.set(&key, &val)?;
                }
                if key.starts_with("scan.") {
                    super::issues::reload_policy(&cx.d)?;
                }
                Ok(json!({"effective": cx.d.config.get()}))
            })
            .await
        },
    );
}

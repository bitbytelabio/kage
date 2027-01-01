//! Turbo Intruder script helpers: the bundled examples and a compile check. Runs go through
//! `job.start {kind:"intruder"}`.

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use crate::daemon::Cx;

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("intruder.examples", Effect::Reads)
            .doc("Lists bundled Turbo Intruder example scripts for job.start kind=\"intruder\". Returns {items: [{name, doc, source}]}; pass script:SOURCE or example:NAME to job.start.")
            .example(r#"intruder.examples().items.map(|e| e.name)"#)
            .returns("map"),
        |_cx: Cx, _v| async move {
            let items: Vec<Value> = kage_intruder::EXAMPLES
                .iter()
                .map(|(name, source)| {
                    let first = source.lines().next().unwrap_or_default();
                    let doc = first.strip_prefix("// ").unwrap_or(first);
                    json!({"name": name, "doc": doc, "source": source})
                })
                .collect();
            Ok(json!({"items": items}))
        },
    );
    r.register(
        FnDesc::new("intruder.wordlists", Effect::Reads)
            .doc("Lists bundled wordlists with entry counts. Reference one as \"wordlist:NAME\" in intruder sets or wordlists.NAME in a script; returns {items: [{name, count}]}.")
            .example(r#"intruder.wordlists().items"#)
            .returns("map"),
        |_cx: Cx, _v| async move {
            let items: Vec<Value> = kage_intruder::WORDLISTS
                .iter()
                .map(|(name, text)| {
                    let count = text.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).count();
                    json!({"name": name, "count": count})
                })
                .collect();
            Ok(json!({"items": items}))
        },
    );
    r.register(
        FnDesc::new("intruder.check", Effect::Reads)
            .doc("Compiles a Turbo Intruder Rhai script without sending requests. Checks syntax plus fn queue_requests(target, wordlists) and fn handle_response(req, interesting); returns {ok: true}.")
            .example(r#"let src = intruder.examples().items[0].source; intruder.check(src)"#)
            .arg("script", "string", "Rhai source")
            .returns("map"),
        |_cx: Cx, v| async move {
            let a = Args::new("intruder.check", &v);
            kage_intruder::check(&a.req_str("script")?).map_err(|e| {
                CallError::usage(format!("script: {e}"))
                    .with_hint("start from `kage intruder examples` or check `kage ref intruder.check`")
            })?;
            Ok(json!({"ok": true}))
        },
    );
}

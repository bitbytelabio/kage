//! `scope.*`: the view filter (`<data>/scope.toml`). It hides, never blocks.

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::json;

use super::blocking;
use crate::daemon::Cx;
use crate::scope::RuleList;

fn list_of(a: &Args<'_>) -> Result<RuleList, CallError> {
    Ok(if a.bool("exclude")? {
        RuleList::Exclude
    } else {
        RuleList::Include
    })
}

fn edit(
    cx: Cx,
    v: serde_json::Value,
    name: &'static str,
    add: bool,
) -> Result<serde_json::Value, CallError> {
    let a = Args::new(name, &v);
    let rule = a.req_str("rule")?;
    let list = list_of(&a)?;
    let epoch = cx.d.scope.edit(list, &rule, add, &cx.s.id)?;
    let what = if add { "added" } else { "removed" };
    let which = if list == RuleList::Exclude {
        "exclude"
    } else {
        "include"
    };
    cx.d.events.emit(
        "scope-edit",
        &cx.s.id,
        &format!("{what} {which} {rule} epoch={epoch}"),
        json!({"rule": rule, "list": which, "action": what, "epoch": epoch}),
    );
    let f = cx.d.scope.file();
    Ok(json!({"epoch": epoch, "include": f.include, "exclude": f.exclude}))
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("scope.show", Effect::Reads)
            .doc("The scope view rules: include/exclude lists, the operator lock and the epoch. Without include rules nothing is hidden (`unset`).")
            .returns("map"),
        |cx: Cx, _v| async move {
            let f = cx.d.scope.file();
            Ok(json!({
                "include": f.include,
                "exclude": f.exclude,
                "locked": f.locked,
                "enforce": f.enforce,
                "enforced": crate::egress::enforced(&cx.d, &cx.s),
                "epoch": cx.d.scope.epoch(),
                "unset": f.include.is_empty(),
                "file": cx.d.paths.data.join("scope.toml"),
            }))
        },
    );
    r.register(
        FnDesc::new("scope.add", Effect::Mutates)
            .doc("Adds a rule (host, *.suffix, CIDR, host:port, or scheme://host[:port]/path-prefix). Exclude rules win. Edits are audited and emit a scope-edit event; refused when scope.toml has locked = true.")
            .arg("rule", "string", "the rule")
            .returns("map")
            .example(r#"scope.add("*.target.com"); scope.add("https://app.target.com/logout", #{exclude: true})"#)
            .opts(&[("exclude", "bool", "add to the exclude list")]),
        |cx: Cx, v| blocking(cx, move |cx| edit(cx, v, "scope.add", true)),
    );
    r.register(
        FnDesc::new("scope.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Removes a rule.")
            .arg("rule", "string", "the rule, as listed by scope.show")
            .returns("map")
            .opts(&[("exclude", "bool", "remove from the exclude list")]),
        |cx: Cx, v| blocking(cx, move |cx| edit(cx, v, "scope.rm", false)),
    );
    r.register(
        FnDesc::new("scope.enforce", Effect::Mutates)
            .idempotent()
            .doc("Turns agent egress enforcement on or off for the project (scope.toml `enforce`): sends, jobs and macros to out-of-scope targets, or to names resolving to non-public addresses the scope does not include (cloud metadata, loopback, private ranges), are refused with error[scope_blocked] (exit 4). The capture proxy stays transparent (docs/decisions.md DR-1): proxied client traffic is never gated; agent entry points into it (browser.open, icpt.fwd URL edits, rewrite map_remote targets, ws.send) are checked. A session may override it with `session set scope.enforce=on|off`.")
            .arg("on", "bool", "enforce")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("scope.enforce", &v);
                let on = a.bool("on")?;
                let epoch = cx.d.scope.set_enforce(on, &cx.s.id)?;
                cx.d.events.emit(
                    "scope-edit",
                    &cx.s.id,
                    &format!("enforce={on} epoch={epoch}"),
                    json!({"enforce": on, "epoch": epoch}),
                );
                Ok(json!({"enforce": on, "enforced": crate::egress::enforced(&cx.d, &cx.s)}))
            })
        },
    );
    r.register(
        FnDesc::new("scope.check", Effect::Reads)
            .doc("Whether a URL (or bare host) is in scope, and which include/exclude rule decided it.")
            .arg("url", "string", "URL or host")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("scope.check", &v);
            let url = a.req_str("url")?;
            Ok(serde_json::to_value(cx.d.scope.rules().check(&url)).unwrap_or_default())
        },
    );
    r.register(
        FnDesc::new("scope.audit", Effect::Reads)
            .doc("Scope edits, newest first.")
            .returns("map")
            .opts(&[("limit", "int", "rows (default 20)")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("scope.audit", &v);
                let limit = usize::try_from(a.i64_or("limit", 20)?.clamp(1, 1000)).unwrap_or(20);
                let rows = cx
                    .d
                    .traffic
                    .scope_audit(limit)
                    .map_err(|e| CallError::runtime(e.to_string()))?;
                Ok(json!({"items": rows.into_iter().map(|(ts, s, action, rule, epoch)| json!({"t": ts, "session": s, "action": action, "rule": rule, "epoch": epoch})).collect::<Vec<_>>()}))
            })
        },
    );
}

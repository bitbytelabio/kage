//! `pool.*`: shared resource pools (`[pools]` in kage.toml) that jobs send through.

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use crate::config::PoolConfig;
use crate::daemon::Cx;

pub(crate) fn valid_name(n: &str) -> bool {
    (1..=32).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Validates pools given whole (`config.set pools`): names and every field's range.
pub(crate) fn check_pools(
    pools: &std::collections::BTreeMap<String, PoolConfig>,
) -> Result<(), CallError> {
    for (name, p) in pools {
        let bad = |field: &str, range: &str| {
            Err(
                CallError::usage(format!("pool {name}: {field} must be {range}"))
                    .with_hint(format!("set {field} {range}")),
            )
        };
        if !valid_name(name) {
            return Err(
                CallError::usage(format!("pool name {name:?} must be 1-32 of [a-z0-9_-]"))
                    .with_hint("use 1-32 lowercase letters, digits, _ or -"),
            );
        }
        if !(1..=256).contains(&p.max_concurrent) {
            return bad("max_concurrent", "between 1 and 256");
        }
        if p.delay_ms > 600_000 {
            return bad("delay_ms", "at most 600000");
        }
        if p.jitter_ms > 600_000 {
            return bad("jitter_ms", "at most 600000");
        }
        if p.backoff_on.iter().any(|c| !(100..=599).contains(c)) {
            return bad("backoff_on", "HTTP statuses (100-599)");
        }
        if !(1..=3600).contains(&p.max_backoff_secs) {
            return bad("max_backoff_secs", "between 1 and 3600");
        }
    }
    Ok(())
}

/// `v` within `lo..=hi`, else a usage error naming `key`.
fn ranged(a: &Args<'_>, key: &str, lo: i64, hi: i64) -> Result<Option<i64>, CallError> {
    match a.i64(key)? {
        Some(v) if !(lo..=hi).contains(&v) => Err(CallError::usage(format!(
            "{key} must be between {lo} and {hi}, got {v}"
        ))
        .with_hint(format!("pass an integer from {lo} to {hi}"))),
        v => Ok(v),
    }
}

/// `pool.set`'s options merged over `c`.
fn merge(a: &Args<'_>, c: &mut PoolConfig) -> Result<(), CallError> {
    if let Some(v) = ranged(a, "max_concurrent", 1, 256)? {
        c.max_concurrent = u32::try_from(v).unwrap_or(1);
    }
    if let Some(v) = ranged(a, "delay_ms", 0, 600_000)? {
        c.delay_ms = v.unsigned_abs();
    }
    if let Some(v) = ranged(a, "jitter_ms", 0, 600_000)? {
        c.jitter_ms = v.unsigned_abs();
    }
    if a.get("backoff").is_some() {
        c.backoff = a.bool("backoff")?;
    }
    if a.get("backoff_on").is_some() {
        let mut on = Vec::new();
        for s in a.strings("backoff_on") {
            match s.trim().parse::<u16>() {
                Ok(code) if (100..=599).contains(&code) => on.push(code),
                _ => {
                    return Err(CallError::usage(format!(
                        "backoff_on holds HTTP statuses (100-599), got {s:?}"
                    ))
                    .with_hint("pass integers in 100..=599, e.g. [429, 503]"));
                }
            }
        }
        on.sort_unstable();
        on.dedup();
        c.backoff_on = on;
    }
    if let Some(v) = ranged(a, "max_backoff", 1, 3600)? {
        c.max_backoff_secs = v.unsigned_abs();
    }
    Ok(())
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("pool.set", Effect::Mutates)
            .idempotent()
            .doc("Creates or updates a resource pool (kage.toml [pools.NAME]) shared by jobs started with pool=NAME. Unset options keep current values (new pool: max_concurrent=32, delay_ms=0, jitter_ms=0, backoff=true, backoff_on=[429, 503], max_backoff=60). Back-off uses Retry-After or 1 s doubling per strike; 5 good answers remove one strike. Returns the pool snapshot.")
            .example("pool.set(\"slow\", #{max_concurrent: 2, delay_ms: 250})")
            .arg("name", "string", "pool name: 1-32 of [a-z0-9_-]")
            .returns("map")
            .opts(&[
                ("max_concurrent", "int", "requests in flight at once (1-256, default 32)"),
                ("delay_ms", "int", "spacing between request starts in ms (0-600000, default 0)"),
                ("jitter_ms", "int", "random extra spacing in ms (0-600000, default 0)"),
                ("backoff", "bool", "back off hosts answering backoff_on statuses (default true)"),
                ("backoff_on", "array", "HTTP statuses 100-599 triggering back-off (default [429, 503])"),
                ("max_backoff", "int", "longest back-off in seconds (1-3600, default 60)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("pool.set", &v);
            let name = a.req_str("name")?;
            if !valid_name(&name) {
                return Err(
                    CallError::usage(format!("pool name {name:?} must be 1-32 of [a-z0-9_-]"))
                        .with_hint("use 1-32 lowercase letters, digits, _ or -"),
                );
            }
            cx.d.config.update(|c| {
                let mut p = c.pools.get(&name).cloned().unwrap_or_default();
                merge(&a, &mut p)?;
                c.pools.insert(name.clone(), p);
                Ok(())
            })?;
            cx.d.pools.sync(&cx.d.config.get().pools);
            Ok(cx.d.pools.snapshot().get(&name).cloned().unwrap_or(Value::Null))
        },
    );
    r.register(
        FnDesc::new("pool.ls", Effect::Reads)
            .doc("Lists resource pools with settings, in-flight count, and backing-off hosts (strikes, back-off left, spacing, last status). Returns {items}.")
            .example(r#"pool.ls().items"#)
            .returns("map"),
        |cx: Cx, _v| async move {
            let items: Vec<Value> = match cx.d.pools.snapshot() {
                Value::Object(m) => m.into_iter().map(|(_, v)| v).collect(),
                _ => Vec::new(),
            };
            Ok(json!({"items": items}))
        },
    );
    r.register(
        FnDesc::new("pool.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Removes a resource pool from kage.toml; `default` and pools used by running jobs cannot be removed. Returns {name, removed}.")
            .example(r#"pool.rm("slow")"#)
            .arg("name", "string", "pool name")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("pool.rm", &v);
            let name = a.req_str("name")?;
            if name == "default" {
                return Err(CallError::usage(
                    "the default pool cannot be removed; change it with pool.set default …",
                )
                .with_hint("change it with: kage pool set default …"));
            }
            if cx.d.jobs.pools_in_use().contains(&name) {
                return Err(CallError::usage(format!(
                    "pool {name} is used by running jobs"
                ))
                .with_hint("wait for or cancel running jobs first: kage job ls"));
            }
            let mut removed = false;
            cx.d.config.update(|c| {
                removed = c.pools.remove(&name).is_some();
                Ok(())
            })?;
            cx.d.pools.sync(&cx.d.config.get().pools);
            Ok(json!({"name": name, "removed": removed}))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_merge_and_validate() {
        let mut c = PoolConfig::default();
        let v = json!({"max_concurrent": 4, "backoff_on": "503,429,503", "max_backoff": 10});
        merge(&Args::new("pool.set", &v), &mut c).expect("valid");
        assert_eq!((c.max_concurrent, c.max_backoff_secs), (4, 10));
        assert_eq!(c.backoff_on, vec![429, 503]);
        for bad in [
            json!({"max_concurrent": 0}),
            json!({"delay_ms": 600_001}),
            json!({"backoff_on": [99]}),
            json!({"max_backoff": 0}),
        ] {
            assert!(
                merge(&Args::new("pool.set", &bad), &mut c).is_err(),
                "{bad}"
            );
        }
        assert!(valid_name("api-2_x") && !valid_name("Api") && !valid_name(""));
    }
}

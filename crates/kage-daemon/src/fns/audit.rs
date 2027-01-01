//! The call audit log: every function call that changes or sends something (CLI, MCP or
//! script) is recorded in `state.sqlite` with its session, effect, a hash of its arguments,
//! the outcome and the time it took; `audit.ls` reads it back.

use kage_script::{Args, CallError, Effect, FnDesc, Registry, registry::CallObserver};
use rusqlite::params;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::blocking;
use crate::daemon::Cx;
use crate::state::db_err;
use crate::util::now;

tokio::task_local! {
    /// Set while a call made directly over RPC (CLI, MCP) runs; calls outside it come from
    /// scripts and jobs.
    pub(crate) static DIRECT: ();
}

/// Keys the argument hashes: per daemon run and never stored, so a hash cannot be brute-forced
/// offline into a low-entropy secret (a password, a passphrase); equal calls within a run
/// still hash equal.
static HASH_KEY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| {
    let mut k = [0u8; 32];
    let _ = getrandom::fill(&mut k);
    k
});

/// Rows kept; older ones are pruned as new ones arrive.
const KEEP: i64 = 100_000;

/// The observer installed on the registry.
pub(crate) fn observer() -> CallObserver<Cx> {
    std::sync::Arc::new(
        |cx: &Cx, desc: &FnDesc, args: &Value, res: &Result<Value, CallError>, took| {
            let effect = desc.effect_of(args);
            if effect == Effect::Reads {
                return;
            }
            let mut h = Sha256::new();
            h.update(*HASH_KEY);
            h.update(args.to_string().as_bytes());
            let hash = hex::encode(&h.finalize()[..8]);
            let code = res
                .as_ref()
                .err()
                .map(|e| e.code.clone())
                .unwrap_or_default();
            let conn = cx.d.state.conn();
            let inserted = conn.execute(
            "INSERT INTO call_audit(ts,session,fn,effect,exec,args,ok,code,ms) VALUES(?,?,?,?,?,?,?,?,?)",
            params![
                now(),
                cx.s.id,
                desc.name,
                effect.as_str(),
                DIRECT.try_with(|_| ()).is_err(),
                hash,
                res.is_ok(),
                code,
                i64::try_from(took.as_millis()).unwrap_or(i64::MAX)
            ],
        );
            if inserted.is_ok() {
                let id = conn.last_insert_rowid();
                if id % 1000 == 0 {
                    let _ =
                        conn.execute("DELETE FROM call_audit WHERE id <= ?", params![id - KEEP]);
                }
            }
        },
    )
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("audit.ls", Effect::Reads)
            .doc("Call audit log, newest first, for mutating and sending calls. Returns {items: [{id, ts, session, fn, effect, exec, args, ok, code, ms}], meta: {shown, next?}}; args is a per-run keyed hash of argument JSON, exec marks script calls, and option-raised calls log their raised effect. Reads are omitted.")
            .example(r#"audit.ls(#{fn: "http.", errors: true, limit: 20}).items"#)
            .returns("map")
            .opts(&[
                ("session", "string", "session id or \"all\" (default: current session)"),
                ("fn", "string", "exact function name or prefix ending in \".\" (e.g. \"http.\")"),
                ("errors", "bool", "only failed calls (default false)"),
                ("before", "int", "rows with id below this (pass meta.next to page)"),
                ("limit", "int", "max rows (default 50, range 1-1000)"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("audit.ls", &v);
                let session = a.str_or("session", &cx.s.id);
                let func = a.str_or("fn", "");
                let errors = a.bool("errors")?;
                let before = a.i64_or("before", i64::MAX)?;
                let limit = a.i64_or("limit", 50)?.clamp(1, 1000);
                let conn = cx.d.state.conn();
                let mut stmt = conn
                    .prepare(
                        "SELECT id,ts,session,fn,effect,exec,args,ok,code,ms FROM call_audit
                         WHERE id < ?1 AND (?2 = 'all' OR session = ?2)
                           AND (?3 = '' OR fn = ?3 OR (substr(?3, -1) = '.' AND substr(fn, 1, length(?3)) = ?3))
                           AND (?4 = 0 OR ok = 0)
                         ORDER BY id DESC LIMIT ?5",
                    )
                    .map_err(db_err)?;
                let items: Vec<Value> = stmt
                    .query_map(params![before, session, func, errors, limit + 1], |r| {
                        Ok(json!({
                            "id": r.get::<_, i64>(0)?,
                            "ts": r.get::<_, i64>(1)?,
                            "session": r.get::<_, String>(2)?,
                            "fn": r.get::<_, String>(3)?,
                            "effect": r.get::<_, String>(4)?,
                            "exec": r.get::<_, bool>(5)?,
                            "args": r.get::<_, String>(6)?,
                            "ok": r.get::<_, bool>(7)?,
                            "code": r.get::<_, String>(8)?,
                            "ms": r.get::<_, i64>(9)?,
                        }))
                    })
                    .map_err(db_err)?
                    .collect::<Result<_, _>>()
                    .map_err(db_err)?;
                let more = items.len() as i64 > limit;
                let items: Vec<Value> = items.into_iter().take(limit as usize).collect();
                let mut meta = json!({"shown": items.len()});
                if more && let Some(last) = items.last() {
                    meta["next"] = last["id"].clone();
                }
                Ok(json!({"items": items, "meta": meta}))
            })
        },
    );
}

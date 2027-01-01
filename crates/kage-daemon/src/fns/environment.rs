//! `environment.*`: named sets of variables (`staging`, `prod`, …) filled into sent requests by
//! `{{env:NAME}}` (the active environment) or `{{env:ENV/NAME}}`. The namespace is not `env`:
//! `kage env` prints proxy exports.

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use super::blocking;
use crate::daemon::Cx;
use crate::state::db_err;
use crate::util::now;

/// The `kv` key holding the active environment.
const ACTIVE: &str = "env.active";
/// Largest variable value.
const MAX_VALUE: usize = 64 << 10;

/// `env` and `name`: 1 to 64 of letters, digits, `_ . -`.
fn check_id<'a>(what: &str, s: &'a str) -> Result<&'a str, CallError> {
    let s = s.trim();
    if (1..=64).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
    {
        Ok(s)
    } else {
        Err(
            CallError::usage(format!("{what} must be 1 to 64 letters, digits, _ . or -"))
                .with_hint("use 1-64 ASCII letters, digits, _, . or -"),
        )
    }
}

fn active(c: &Connection) -> Result<String, CallError> {
    Ok(
        c.query_row("SELECT v FROM kv WHERE k=?", [ACTIVE], |r| r.get(0))
            .optional()
            .map_err(db_err)?
            .unwrap_or_default(),
    )
}

fn set_active(c: &Connection, env: &str) -> Result<(), CallError> {
    if env.is_empty() {
        c.execute("DELETE FROM kv WHERE k=?", [ACTIVE])
    } else {
        c.execute(
            "INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)",
            params![ACTIVE, env],
        )
    }
    .map_err(db_err)?;
    Ok(())
}

fn set(c: &Connection, env: &str, name: &str, value: &str, ts: i64) -> Result<(), CallError> {
    let env = check_id("env", env)?;
    let name = check_id("name", name)?;
    if value.len() > MAX_VALUE {
        return Err(CallError::usage("value is larger than 64 KiB")
            .with_hint("shorten value or store large text with: kage file put NAME @FILE"));
    }
    c.execute(
        "INSERT INTO env_vars(env,name,value,updated) VALUES(?1,?2,?3,?4)
         ON CONFLICT(env,name) DO UPDATE SET value=?3, updated=?4",
        params![env, name, value, ts],
    )
    .map_err(db_err)?;
    Ok(())
}

fn unset(c: &Connection, env: &str, name: &str) -> Result<(), CallError> {
    let env = env.trim();
    let name = name.trim();
    let n = c
        .execute(
            "DELETE FROM env_vars WHERE env=? AND name=?",
            params![env, name],
        )
        .map_err(db_err)?;
    if n == 0 {
        return Err(CallError::not_found(format!("{name} is not set in {env}"))
            .with_hint("kage environment ls lists variables"));
    }
    let remaining = c
        .query_row("SELECT 1 FROM env_vars WHERE env=? LIMIT 1", [env], |_| {
            Ok(())
        })
        .optional()
        .map_err(db_err)?;
    if remaining.is_none() && active(c)? == env {
        set_active(c, "")?;
    }
    Ok(())
}

/// Deletes every variable of `env` (and makes no environment active when it was).
fn rm(c: &Connection, env: &str) -> Result<usize, CallError> {
    let env = env.trim();
    let n = c
        .execute("DELETE FROM env_vars WHERE env=?", [env])
        .map_err(db_err)?;
    if n == 0 {
        return Err(CallError::not_found(format!("no environment {env}"))
            .with_hint("kage environment ls lists environments"));
    }
    if active(c)? == env {
        set_active(c, "")?;
    }
    Ok(n)
}

/// Makes `env` active (`""`: none); it must hold a variable.
fn use_env(c: &Connection, env: &str) -> Result<(), CallError> {
    let env = env.trim();
    if !env.is_empty() {
        let exists = c
            .query_row("SELECT 1 FROM env_vars WHERE env=? LIMIT 1", [env], |_| {
                Ok(())
            })
            .optional()
            .map_err(db_err)?;
        if exists.is_none() {
            return Err(CallError::not_found(format!("no environment {env}"))
                .with_hint("kage environment set ENV NAME VALUE creates one"));
        }
    }
    set_active(c, env)
}

/// Every environment with its variables, by name.
fn ls(c: &Connection) -> Result<Value, CallError> {
    let mut stmt = c
        .prepare("SELECT env,name,value FROM env_vars ORDER BY env, name")
        .map_err(db_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;
    let mut items: Vec<Value> = Vec::new();
    for (env, name, value) in rows {
        if items.last().is_none_or(|i| i["env"] != env) {
            items.push(json!({"env": env, "vars": []}));
        }
        if let Some(Value::Array(vars)) = items.last_mut().and_then(|i| i.get_mut("vars")) {
            vars.push(json!({"name": name, "value": value}));
        }
    }
    let active = active(c)?;
    Ok(json!({"active": active, "meta": {"total": items.len(), "active": active}, "items": items}))
}

/// The value `{{env:ARG}}` stands for: `NAME` in the active environment, or `ENV/NAME`.
pub(crate) fn value(c: &Connection, arg: &str) -> Result<String, CallError> {
    let (env, name) = match arg.split_once('/') {
        Some((env, name)) => (env.to_owned(), name),
        None => {
            let env = active(c)?;
            if env.is_empty() {
                return Err(
                    CallError::usage(format!("{{{{env:{arg}}}}}: no active environment"))
                        .with_hint("kage environment use ENV"),
                );
            }
            (env, arg)
        }
    };
    c.query_row(
        "SELECT value FROM env_vars WHERE env=? AND name=?",
        params![env, name],
        |r| r.get(0),
    )
    .optional()
    .map_err(db_err)?
    .ok_or_else(|| {
        CallError::not_found(format!("{{{{env:{arg}}}}}: not set in {env}"))
            .with_hint("kage environment ls lists variables")
    })
}

/// Announces a change: the desktop reloads its Environments list.
fn emit(cx: &Cx, env: &str) -> Result<Value, CallError> {
    let active = active(&cx.d.state.conn())?;
    cx.d.events.emit(
        "environment",
        &cx.s.id,
        &format!("environment {env} active={active}"),
        json!({"env": env, "active": active}),
    );
    Ok(json!({"env": env, "active": active}))
}

pub(crate) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("environment.ls", Effect::Reads)
            .doc("Lists environments, their variables, and the active one. Sent requests resolve {{env:NAME}} from the active environment and {{env:ENV/NAME}} from ENV. Returns {active, meta: {total, active}, items: [{env, vars: [{name, value}]}]}.")
            .example(r#"environment.ls().active"#)
            .returns("map"),
        |cx: Cx, _v| blocking(cx, move |cx| ls(&cx.d.state.conn())),
    );
    r.register(
        FnDesc::new("environment.set", Effect::Mutates)
            .idempotent()
            .doc("Sets a variable in an environment (creating the environment if needed). Returns {env, active}.")
            .example(r#"environment.set("staging", "base", "https://stg.example.com")"#)
            .arg(
                "env",
                "string",
                "environment: 1 to 64 letters, digits, _ . -",
            )
            .arg("name", "string", "variable: 1 to 64 letters, digits, _ . -")
            .arg("value", "string", "value (≤ 64 KiB)")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("environment.set", &v);
                let env = a.req_str("env")?;
                set(
                    &cx.d.state.conn(),
                    &env,
                    &a.req_str("name")?,
                    &a.str_or("value", ""),
                    now(),
                )?;
                emit(&cx, env.trim())
            })
        },
    );
    r.register(
        FnDesc::new("environment.unset", Effect::Mutates)
            .destructive()
            .doc("Removes one variable from an environment; clears active if it was the last variable of the active environment. Returns {env, active, removed}.")
            .example(r#"environment.unset("staging", "base")"#)
            .arg("env", "string", "environment")
            .arg("name", "string", "variable")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("environment.unset", &v);
                let env = a.req_str("env")?;
                unset(&cx.d.state.conn(), &env, &a.req_str("name")?)?;
                let mut out = emit(&cx, env.trim())?;
                out["removed"] = json!(true);
                Ok(out)
            })
        },
    );
    r.register(
        FnDesc::new("environment.rm", Effect::Mutates)
            .destructive()
            .doc("Deletes an environment and all its variables; clears active if it was active. Returns {env, active, removed}.")
            .example(r#"environment.rm("staging")"#)
            .arg("env", "string", "environment")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("environment.rm", &v);
                let env = a.req_str("env")?;
                let n = rm(&cx.d.state.conn(), &env)?;
                let mut out = emit(&cx, env.trim())?;
                out["removed"] = json!(n);
                Ok(out)
            })
        },
    );
    r.register(
        FnDesc::new("environment.use", Effect::Mutates)
            .idempotent()
            .doc("Makes an environment active for {{env:NAME}}; empty env clears active. The environment must hold at least one variable. Returns {env, active}.")
            .example(r#"environment.use("staging")"#)
            .arg("env", "string", "environment, or \"\" for none")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("environment.use", &v);
                let env = a.str_or("env", "");
                use_env(&cx.d.state.conn(), &env)?;
                emit(&cx, env.trim())
            })
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::StateDb;

    fn db(name: &str) -> StateDb {
        let dir = std::env::temp_dir().join(format!("kage-env-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        StateDb::open(&dir.join("state.sqlite")).expect("open")
    }

    #[test]
    fn values_come_from_the_active_or_named_environment() {
        let s = db("values");
        let c = s.conn();
        assert_eq!(value(&c, "token").unwrap_err().code, "usage");
        set(&c, "dev", "token", "abc", 1).expect("set");
        set(&c, "prod", "token", "xyz", 1).expect("set prod");
        assert_eq!(value(&c, "token").unwrap_err().code, "usage", "none active");
        use_env(&c, "dev").expect("use");
        assert_eq!(value(&c, "token").expect("active"), "abc");
        assert_eq!(value(&c, "prod/token").expect("named"), "xyz");
        assert_eq!(value(&c, "missing").unwrap_err().code, "not_found");
        set(&c, "dev", "token", "abd", 2).expect("replace");
        assert_eq!(value(&c, "token").expect("replaced"), "abd");
        let all = ls(&c).expect("ls");
        assert_eq!(all["active"], "dev");
        assert_eq!(all["items"].as_array().map(Vec::len), Some(2));
        rm(&c, "dev").expect("rm");
        assert_eq!(ls(&c).expect("ls")["active"], "", "the active one went");
        assert_eq!(use_env(&c, "dev").unwrap_err().code, "not_found");
        unset(&c, "prod", "token").expect("unset");
        assert_eq!(unset(&c, "prod", "token").unwrap_err().code, "not_found");
    }

    #[test]
    fn names_are_checked() {
        let s = db("names");
        let c = s.conn();
        assert_eq!(set(&c, "a b", "x", "", 1).unwrap_err().code, "usage");
        assert_eq!(set(&c, "a", "x/y", "", 1).unwrap_err().code, "usage");
        assert_eq!(
            set(&c, "a", "x", &"v".repeat(MAX_VALUE + 1), 1)
                .unwrap_err()
                .code,
            "usage"
        );
    }

    #[test]
    fn unset_last_var_clears_active_environment() {
        let s = db("unset-active");
        let c = s.conn();
        set(&c, "dev", "a", "1", 1).expect("set a");
        set(&c, "dev", "b", "2", 1).expect("set b");
        set(&c, "prod", "x", "9", 1).expect("set prod");
        use_env(&c, "dev").expect("use dev");

        // Removing one of two vars keeps `dev` active.
        unset(&c, "dev", "a").expect("unset a");
        assert_eq!(active(&c).expect("active"), "dev");

        // Removing the sole var of a non-active env leaves `dev` active.
        unset(&c, "prod", "x").expect("unset prod");
        assert_eq!(active(&c).expect("active"), "dev");

        // Removing the last var of the active env clears `env.active`.
        unset(&c, "dev", "b").expect("unset b");
        assert_eq!(active(&c).expect("active"), "");
        assert_eq!(ls(&c).expect("ls")["active"], "");
        let err = value(&c, "b").unwrap_err();
        assert_eq!(err.code, "usage");
        assert!(
            err.message.contains("no active environment"),
            "{}",
            err.message
        );
    }
}

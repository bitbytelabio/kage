//! `snippet.*`: named Rhai sources kept in the project (exec snippets, script jobs, scan
//! checks, hooks), for the desktop Scripts tab and `kage snippet`.

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use super::blocking;
use crate::daemon::Cx;
use crate::state::db_err;
use crate::util::now;

const KINDS: [&str; 4] = ["exec", "job", "check", "hook"];
/// Largest source kept.
const MAX_SOURCE: usize = 1 << 20;

fn check_name(name: &str) -> Result<&str, CallError> {
    let name = name.trim();
    let len = name.chars().count();
    if !(1..=100).contains(&len)
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " ._-".contains(c))
    {
        return Err(CallError::usage(
            "snippet name must be 1 to 100 characters of letters, digits, space, . _ -",
        )
        .with_hint("use 1-100 ASCII letters, digits, spaces, ., _ or -"));
    }
    Ok(name)
}

fn check_kind(kind: &str) -> Result<(), CallError> {
    if KINDS.contains(&kind) {
        Ok(())
    } else {
        Err(CallError::usage("kind must be exec, job, check or hook")
            .with_hint("pass kind: exec, job, check or hook"))
    }
}

/// Inserts or replaces the snippet named `name`; returns its id.
fn save(
    c: &Connection,
    name: &str,
    kind: &str,
    source: &str,
    note: &str,
    ts: i64,
) -> Result<i64, CallError> {
    let name = check_name(name)?;
    check_kind(kind)?;
    if source.len() > MAX_SOURCE {
        return Err(CallError::usage("source is larger than 1 MiB")
            .with_hint("split the script under 1 MiB"));
    }
    c.query_row(
        "INSERT INTO snippets(name,kind,source,note,updated) VALUES(?1,?2,?3,?4,?5)
         ON CONFLICT(name) DO UPDATE SET kind=?2, source=?3, note=?4, updated=?5
         RETURNING id",
        params![name, kind, source, note, ts],
        |r| r.get(0),
    )
    .map_err(db_err)
}

fn ls(c: &Connection, kind: Option<&str>) -> Result<Vec<Value>, CallError> {
    if let Some(k) = kind {
        check_kind(k)?;
    }
    let mut stmt = c
        .prepare(
            "SELECT id,name,kind,note,updated,length(CAST(source AS BLOB)) FROM snippets
             WHERE ?1 IS NULL OR kind=?1 ORDER BY name COLLATE NOCASE",
        )
        .map_err(db_err)?;
    stmt.query_map(params![kind], |r| {
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "name": r.get::<_, String>(1)?,
            "kind": r.get::<_, String>(2)?,
            "note": r.get::<_, String>(3)?,
            "updated": r.get::<_, i64>(4)?,
            "bytes": r.get::<_, i64>(5)?,
        }))
    })
    .map_err(db_err)?
    .collect::<Result<Vec<_>, _>>()
    .map_err(db_err)
}

fn get(c: &Connection, name: &str) -> Result<Value, CallError> {
    c.query_row(
        "SELECT id,name,kind,source,note,updated FROM snippets WHERE name=?",
        [name.trim()],
        |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "kind": r.get::<_, String>(2)?,
                "source": r.get::<_, String>(3)?,
                "note": r.get::<_, String>(4)?,
                "updated": r.get::<_, i64>(5)?,
            }))
        },
    )
    .optional()
    .map_err(db_err)?
    .ok_or_else(|| {
        CallError::not_found(format!("no snippet {:?}", name.trim()))
            .with_hint("kage snippet ls lists snippets")
    })
}

fn rm(c: &Connection, name: &str) -> Result<(), CallError> {
    let n = c
        .execute("DELETE FROM snippets WHERE name=?", [name.trim()])
        .map_err(db_err)?;
    if n == 0 {
        return Err(
            CallError::not_found(format!("no snippet {:?}", name.trim()))
                .with_hint("kage snippet ls lists snippets"),
        );
    }
    Ok(())
}

pub(crate) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("snippet.ls", Effect::Reads)
            .doc("Lists saved Rhai snippets by name (without source; use snippet.get). Returns {meta: {total}, items: [{id, name, kind, note, updated, bytes}]}.")
            .example(r#"snippet.ls(#{kind: "check"}).items"#)
            .returns("map")
            .opts(&[("kind", "string", "only this kind")])
            .enum_values("kind", &KINDS),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("snippet.ls", &v);
                let items = ls(&cx.d.state.conn(), a.str("kind").as_deref())?;
                Ok(json!({"meta": {"total": items.len()}, "items": items}))
            })
        },
    );
    r.register(
        FnDesc::new("snippet.get", Effect::Reads)
            .doc("Returns one saved snippet with its source: {id, name, kind, source, note, updated}.")
            .example(r#"snippet.get("admin-probe").source"#)
            .arg("name", "string", "snippet name")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("snippet.get", &v);
                get(&cx.d.state.conn(), &a.req_str("name")?)
            })
        },
    );
    r.register(
        FnDesc::new("snippet.save", Effect::Mutates)
            .idempotent()
            .doc("Saves or replaces a named Rhai snippet (for exec, script jobs, scan checks, or hooks). Returns {id}.")
            .example(r#"snippet.save("admin-probe", "fn check(ex) { [] }", #{kind: "check"})"#)
            .arg("name", "string", "1 to 100 letters, digits, space, . _ -")
            .arg("source", "string", "Rhai source (≤ 1 MiB; CLI: @file.rhai)")
            .returns("map")
            .opts(&[
                ("kind", "string", "exec (default), job, check or hook"),
                ("note", "string", "what it is for"),
            ])
            .enum_values("kind", &KINDS),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("snippet.save", &v);
                let id = save(
                    &cx.d.state.conn(),
                    &a.req_str("name")?,
                    &a.str_or("kind", "exec"),
                    &a.req_str("source")?,
                    &a.str_or("note", ""),
                    now(),
                )?;
                Ok(json!({"id": id}))
            })
        },
    );
    r.register(
        FnDesc::new("snippet.rm", Effect::Mutates)
            .destructive()
            .doc("Deletes a saved snippet by name. Returns {removed}.")
            .example(r#"snippet.rm("admin-probe")"#)
            .arg("name", "string", "snippet name")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("snippet.rm", &v);
                let name = a.req_str("name")?;
                rm(&cx.d.state.conn(), &name)?;
                Ok(json!({"removed": name.trim()}))
            })
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::StateDb;

    fn db(name: &str) -> StateDb {
        let dir = std::env::temp_dir().join(format!("kage-snippet-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        StateDb::open(&dir.join("state.sqlite")).expect("open")
    }

    #[test]
    fn snippets_save_get_ls_rm() {
        let s = db("crud");
        let c = s.conn();
        let id = save(&c, "probe", "check", "fn check(ex) { [] }", "admin", 1).expect("save");
        let again = save(&c, "probe", "job", "print(2)", "", 2).expect("upsert");
        assert_eq!(id, again, "same name keeps its id");
        let got = get(&c, "probe").expect("get");
        assert_eq!(
            (
                got["kind"].as_str(),
                got["source"].as_str(),
                got["updated"].as_i64()
            ),
            (Some("job"), Some("print(2)"), Some(2))
        );
        save(&c, "other", "exec", "1", "", 3).expect("save other");
        let all = ls(&c, None).expect("ls");
        assert_eq!(all.len(), 2);
        assert!(all[0].get("source").is_none());
        assert_eq!(all[1]["bytes"], 8);
        assert_eq!(ls(&c, Some("job")).expect("ls job").len(), 1);
        rm(&c, "probe").expect("rm");
        assert_eq!(get(&c, "probe").unwrap_err().code, "not_found");
        assert_eq!(rm(&c, "probe").unwrap_err().code, "not_found");
    }

    #[test]
    fn snippets_refuse_bad_kind_and_name() {
        let s = db("bad");
        let c = s.conn();
        assert_eq!(save(&c, "x", "nope", "1", "", 1).unwrap_err().code, "usage");
        assert_eq!(
            save(&c, "a/b", "exec", "1", "", 1).unwrap_err().code,
            "usage"
        );
        assert_eq!(save(&c, "", "exec", "1", "", 1).unwrap_err().code, "usage");
        assert_eq!(ls(&c, Some("nope")).unwrap_err().code, "usage");
    }
}

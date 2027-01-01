//! `organizer.*`: recorded exchanges kept for follow-up, each with a status and a note, in
//! named collections (id 0 is the built-in Inbox).

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use rusqlite::{Connection, ErrorCode, OptionalExtension, params};
use serde_json::{Value, json};

use super::history::HIGHLIGHTS;
use super::rewrite::id_arg;
use super::{blocking, history};
use crate::daemon::Cx;
use crate::state::db_err;
use crate::util::now;

const STATUSES: [&str; 5] = ["new", "in_progress", "postponed", "done", "ignored"];
/// The built-in collection every item without one belongs to.
const INBOX: i64 = 0;
/// Tags an item holds, and characters per tag.
const MAX_TAGS: usize = 32;
const MAX_TAG_CHARS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Item {
    id: i64,
    collection: i64,
    exchange: String,
    status: String,
    note: String,
    created: i64,
    updated: i64,
    color: String,
    tags: Vec<String>,
}

/// An item's highlight colour and tags; `None` leaves the stored value.
#[derive(Debug, Default, Clone, Copy)]
struct Marks<'a> {
    color: Option<&'a str>,
    tags: Option<&'a [String]>,
}

fn check_color(color: &str) -> Result<(), CallError> {
    if color.is_empty() || HIGHLIGHTS.contains(&color) {
        Ok(())
    } else {
        Err(CallError::usage(format!(
            "color must be one of {} or \"\", got {color:?}",
            HIGHLIGHTS.join(", ")
        ))
        .with_hint(
            "pass one of red, orange, yellow, green, cyan, blue, purple, pink, gray or \"\"",
        ))
    }
}

/// `tags` trimmed, without blanks and repeats, as stored (a JSON array).
fn tags_json(tags: &[String]) -> Result<String, CallError> {
    let mut out: Vec<&str> = Vec::with_capacity(tags.len());
    for t in tags.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
        if t.chars().count() > MAX_TAG_CHARS {
            return Err(
                CallError::usage(format!("a tag is at most {MAX_TAG_CHARS} characters"))
                    .with_hint("shorten the tag to 64 characters or fewer"),
            );
        }
        if !out.contains(&t) {
            out.push(t);
        }
    }
    if out.len() > MAX_TAGS {
        return Err(CallError::usage(format!("at most {MAX_TAGS} tags"))
            .with_hint("keep 32 or fewer distinct tags per item"));
    }
    Ok(serde_json::to_string(&out).unwrap_or_else(|_| "[]".into()))
}

/// The `color` and `tags` options; `tags` may also be one comma-separated string.
fn marks_args(a: &Args<'_>) -> Result<(Option<String>, Option<Vec<String>>), CallError> {
    // `str` reads an empty string as absent: an empty colour clears it.
    let color = a.get("color").map(|_| a.str_or("color", ""));
    if let Some(c) = &color {
        check_color(c)?;
    }
    let tags = match a.get("tags") {
        None => None,
        Some(Value::String(s)) => Some(s.split(',').map(str::to_owned).collect()),
        Some(_) => Some(a.strings("tags")),
    };
    Ok((color, tags))
}

fn check_status(s: &str) -> Result<(), CallError> {
    if STATUSES.contains(&s) {
        Ok(())
    } else {
        Err(
            CallError::usage("status must be one of new, in_progress, postponed, done, ignored")
                .with_hint(
                    "pass status: \"new\", \"in_progress\", \"postponed\", \"done\" or \"ignored\"",
                ),
        )
    }
}

/// Fails unless `id` is the Inbox or a stored collection.
fn check_collection(c: &Connection, id: i64) -> Result<(), CallError> {
    if id == INBOX {
        return Ok(());
    }
    let found = c
        .query_row(
            "SELECT 1 FROM organizer_collections WHERE id=?",
            [id],
            |_| Ok(()),
        )
        .optional()
        .map_err(db_err)?;
    found.ok_or_else(|| {
        CallError::not_found(format!("no collection {id}"))
            .with_hint("list collections with `kage organizer collections`")
    })
}

#[allow(clippy::too_many_arguments)]
fn add(
    c: &Connection,
    exchange: &str,
    collection: i64,
    status: &str,
    note: &str,
    marks: Marks<'_>,
    session: &str,
    ts: i64,
) -> Result<i64, CallError> {
    check_status(status)?;
    check_collection(c, collection)?;
    let color = marks.color.unwrap_or("");
    check_color(color)?;
    let tags = tags_json(marks.tags.unwrap_or_default())?;
    c.execute(
        "INSERT INTO organizer_items(collection,exchange,status,note,session,created,updated,color,tags) VALUES(?,?,?,?,?,?,?,?,?)",
        params![collection, exchange, status, note, session, ts, ts, color, tags],
    )
    .map_err(db_err)?;
    Ok(c.last_insert_rowid())
}

/// Items newest first (at most `limit`), and how many match in all.
fn ls(
    c: &Connection,
    collection: Option<i64>,
    status: Option<&str>,
    limit: i64,
) -> Result<(Vec<Item>, i64), CallError> {
    if let Some(s) = status {
        check_status(s)?;
    }
    const WHERE: &str = "WHERE (?1 IS NULL OR collection=?1) AND (?2 IS NULL OR status=?2)";
    let total: i64 = c
        .query_row(
            &format!("SELECT COUNT(*) FROM organizer_items {WHERE}"),
            params![collection, status],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    let mut stmt = c
        .prepare(&format!(
            "SELECT id,collection,exchange,status,note,created,updated,color,tags FROM organizer_items {WHERE} ORDER BY id DESC LIMIT ?3"
        ))
        .map_err(db_err)?;
    let items = stmt
        .query_map(params![collection, status, limit], |r| {
            Ok(Item {
                id: r.get(0)?,
                collection: r.get(1)?,
                exchange: r.get(2)?,
                status: r.get(3)?,
                note: r.get(4)?,
                created: r.get(5)?,
                updated: r.get(6)?,
                color: r.get(7)?,
                tags: serde_json::from_str(&r.get::<_, String>(8)?).unwrap_or_default(),
            })
        })
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;
    Ok((items, total))
}

fn set(
    c: &Connection,
    id: i64,
    status: Option<&str>,
    note: Option<&str>,
    collection: Option<i64>,
    marks: Marks<'_>,
    ts: i64,
) -> Result<(), CallError> {
    if let Some(s) = status {
        check_status(s)?;
    }
    if let Some(col) = collection {
        check_collection(c, col)?;
    }
    if let Some(color) = marks.color {
        check_color(color)?;
    }
    let tags = marks.tags.map(tags_json).transpose()?;
    let n = c
        .execute(
            "UPDATE organizer_items SET status=COALESCE(?2,status), note=COALESCE(?3,note), collection=COALESCE(?4,collection), color=COALESCE(?6,color), tags=COALESCE(?7,tags), updated=?5 WHERE id=?1",
            params![id, status, note, collection, ts, marks.color, tags],
        )
        .map_err(db_err)?;
    if n == 0 {
        return Err(CallError::not_found(format!("no item {id}"))
            .with_hint("list items with `kage organizer ls`"));
    }
    Ok(())
}

fn rm(c: &Connection, id: i64) -> Result<(), CallError> {
    let n = c
        .execute("DELETE FROM organizer_items WHERE id=?", [id])
        .map_err(db_err)?;
    if n == 0 {
        return Err(CallError::not_found(format!("no item {id}"))
            .with_hint("list items with `kage organizer ls`"));
    }
    Ok(())
}

/// `(id, name, item count)`: the Inbox first, then the stored collections by name.
fn collections(c: &Connection) -> Result<Vec<(i64, String, i64)>, CallError> {
    let inbox: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM organizer_items WHERE collection=?",
            [INBOX],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    let mut out = vec![(INBOX, "Inbox".to_owned(), inbox)];
    let mut stmt = c
        .prepare(
            "SELECT c.id, c.name, (SELECT COUNT(*) FROM organizer_items i WHERE i.collection=c.id) FROM organizer_collections c ORDER BY c.name",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(db_err)?;
    for row in rows {
        out.push(row.map_err(db_err)?);
    }
    Ok(out)
}

fn collection_add(c: &Connection, name: &str, ts: i64) -> Result<i64, CallError> {
    let name = name.trim();
    let len = name.chars().count();
    if !(1..=100).contains(&len) {
        return Err(
            CallError::usage("collection name must be 1 to 100 characters")
                .with_hint("pass a non-empty name of 100 characters or fewer"),
        );
    }
    if name.eq_ignore_ascii_case("inbox") {
        return Err(CallError::usage("the Inbox is built in")
            .with_hint("choose a different name; Inbox is id 0"));
    }
    match c.execute(
        "INSERT INTO organizer_collections(name,created) VALUES(?,?)",
        params![name, ts],
    ) {
        Ok(_) => Ok(c.last_insert_rowid()),
        Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == ErrorCode::ConstraintViolation => {
            Err(CallError::usage(format!("collection {name:?} exists"))
                .with_hint("list collections with `kage organizer collections`"))
        }
        Err(e) => Err(db_err(e)),
    }
}

/// Renames collection `id` (the Inbox cannot be renamed).
fn collection_set(c: &Connection, id: i64, name: &str) -> Result<(), CallError> {
    if id <= INBOX {
        return Err(CallError::usage("the Inbox cannot be renamed")
            .with_hint("list custom collections with `kage organizer collections`"));
    }
    let name = name.trim();
    let len = name.chars().count();
    if !(1..=100).contains(&len) {
        return Err(
            CallError::usage("collection name must be 1 to 100 characters")
                .with_hint("pass a non-empty name of 100 characters or fewer"),
        );
    }
    if name.eq_ignore_ascii_case("inbox") {
        return Err(CallError::usage("the Inbox is built in")
            .with_hint("choose a different name; Inbox is id 0"));
    }
    check_collection(c, id)?;
    match c.execute(
        "UPDATE organizer_collections SET name=? WHERE id=?",
        params![name, id],
    ) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == ErrorCode::ConstraintViolation => {
            Err(CallError::usage(format!("collection {name:?} exists"))
                .with_hint("list collections with `kage organizer collections`"))
        }
        Err(e) => Err(db_err(e)),
    }
}

/// Deletes a collection, moving its items to the Inbox; returns how many moved.
fn collection_rm(c: &Connection, id: i64) -> Result<usize, CallError> {
    if id <= INBOX {
        return Err(CallError::usage("the Inbox cannot be removed")
            .with_hint("list custom collections with `kage organizer collections`"));
    }
    check_collection(c, id)?;
    let tx = c.unchecked_transaction().map_err(db_err)?;
    let moved = tx
        .execute(
            "UPDATE organizer_items SET collection=? WHERE collection=?",
            params![INBOX, id],
        )
        .map_err(db_err)?;
    tx.execute("DELETE FROM organizer_collections WHERE id=?", [id])
        .map_err(db_err)?;
    tx.commit().map_err(db_err)?;
    Ok(moved)
}

/// Tells watchers (the desktop's Organizer) that items or collections changed.
fn changed(cx: &Cx, what: &str) {
    cx.d.events.emit(
        "organizer",
        &cx.s.id,
        &format!("organizer {what}"),
        json!({"what": what}),
    );
}

fn item_json(cx: &Cx, it: &Item) -> Value {
    let mut v = json!({
        "id": it.id,
        "collection": it.collection,
        "x": it.exchange,
        "status": it.status,
        "note": it.note,
        "created": it.created,
        "updated": it.updated,
        "color": it.color,
        "tags": it.tags,
    });
    match cx.d.traffic.meta(&it.exchange) {
        Ok(m) => {
            v["t"] = json!(m.ts);
            v["m"] = json!(m.method);
            v["url"] = json!(m.url);
            v["s"] = json!(m.status);
            v["len"] = json!(m.resp_len);
        }
        Err(_) => {
            v["t"] = json!(0);
            v["m"] = json!("");
            v["url"] = json!("");
            v["s"] = json!(0);
            v["len"] = json!(0);
            v["missing"] = json!(true);
        }
    }
    v
}

pub(crate) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("organizer.ls", Effect::Reads)
            .doc("Lists exchanges kept for follow-up, newest first. Returns {items: [{id, collection (0 = Inbox), x, status, note, color, tags, created, updated, t, m, url, s, len, missing?}], meta: {total}}.")
            .example(r#"organizer.ls(#{collection: 0, status: "in_progress", limit: 50}).items"#)
            .returns("map")
            .opts(&[
                ("collection", "int", "collection id (0 = Inbox; default all)"),
                ("status", "string", "filter by status"),
                ("limit", "int", "max items (default 500, range 1-5000)"),
            ])
            .enum_values("status", &STATUSES),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("organizer.ls", &v);
                let collection = a.i64("collection")?;
                let status = a.str("status");
                let limit = a.i64_or("limit", 500)?.clamp(1, 5000);
                let (items, total) = ls(&cx.d.state.conn(), collection, status.as_deref(), limit)?;
                let items: Vec<Value> = items.iter().map(|it| item_json(&cx, it)).collect();
                Ok(json!({"items": items, "meta": {"total": total}}))
            })
        },
    );
    r.register(
        FnDesc::new("organizer.add", Effect::Mutates)
            .doc("Keeps a recorded exchange in an organizer collection for follow-up. Returns {id}.")
            .example(r#"organizer.add("1765000000-12", #{status: "in_progress", color: "red", note: "check IDOR"})"#)
            .arg("exchange", "string", "exchange id or handle")
            .returns("map")
            .opts(&[
                ("collection", "int", "collection id (default 0 = Inbox)"),
                ("status", "string", "new (default), in_progress, postponed, done or ignored"),
                ("note", "string", "free-text note"),
                ("color", "string", "highlight colour (\"\" clears)"),
                ("tags", "array", "tags or comma-separated string (≤ 32 tags, ≤ 64 chars each)"),
            ])
            .enum_values("status", &STATUSES)
            .enum_values("color", HIGHLIGHTS),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("organizer.add", &v);
                let ex = history::ex_id(&a, "exchange")?.id;
                cx.d.traffic.meta(&ex).map_err(|_| {
                    CallError::not_found(format!("no exchange {ex}"))
                        .with_hint("list recorded exchanges with `kage ls`")
                })?;
                let (color, tags) = marks_args(&a)?;
                let marks = Marks { color: color.as_deref(), tags: tags.as_deref() };
                let id = add(
                    &cx.d.state.conn(),
                    &ex,
                    a.i64_or("collection", INBOX)?,
                    &a.str_or("status", "new"),
                    &a.str_or("note", ""),
                    marks,
                    &cx.s.id,
                    now(),
                )?;
                changed(&cx, "add");
                Ok(json!({"id": id}))
            })
        },
    );
    r.register(
        FnDesc::new("organizer.set", Effect::Mutates)
            .idempotent()
            .doc("Edits a kept organizer item; only passed fields change (\"\" clears note/color, [] clears tags). Returns {id}.")
            .example(r#"organizer.set(1, #{status: "done", tags: ["verified"]})"#)
            .arg("id", "int", "item id")
            .returns("map")
            .opts(&[
                ("status", "string", "new, in_progress, postponed, done or ignored"),
                ("note", "string", "new note (\"\" clears)"),
                ("collection", "int", "collection id (0 = Inbox)"),
                ("color", "string", "highlight colour (\"\" clears)"),
                ("tags", "array", "replacement tags or comma-separated string (≤ 32 tags, ≤ 64 chars)"),
            ])
            .enum_values("status", &STATUSES)
            .enum_values("color", HIGHLIGHTS),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("organizer.set", &v);
                let id = id_arg(&a)?;
                // An empty note clears it; `str` reads an empty string as absent.
                let note = a.get("note").map(|_| a.str_or("note", ""));
                let (color, tags) = marks_args(&a)?;
                set(
                    &cx.d.state.conn(),
                    id,
                    a.str("status").as_deref(),
                    note.as_deref(),
                    a.i64("collection")?,
                    Marks { color: color.as_deref(), tags: tags.as_deref() },
                    now(),
                )?;
                changed(&cx, "set");
                Ok(json!({"id": id}))
            })
        },
    );
    r.register(
        FnDesc::new("organizer.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Removes a kept organizer item without deleting the recorded exchange. Returns {removed}.")
            .example(r#"organizer.rm(1)"#)
            .arg("id", "int", "item id")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("organizer.rm", &v);
                let id = id_arg(&a)?;
                rm(&cx.d.state.conn(), id)?;
                changed(&cx, "rm");
                Ok(json!({"removed": id}))
            })
        },
    );
    r.register(
        FnDesc::new("organizer.collections", Effect::Reads)
            .doc("Lists organizer collections with item counts, Inbox (id 0) first then by name. Returns {items: [{id, name, count}]}.")
            .example(r#"organizer.collections().items"#)
            .returns("map"),
        |cx: Cx, _v| {
            blocking(cx, move |cx| {
                let items: Vec<Value> = collections(&cx.d.state.conn())?
                    .into_iter()
                    .map(|(id, name, count)| json!({"id": id, "name": name, "count": count}))
                    .collect();
                Ok(json!({"items": items}))
            })
        },
    );
    r.register(
        FnDesc::new("organizer.collection_add", Effect::Mutates)
            .doc("Creates an organizer collection (unique name, 1-100 chars, not Inbox). Returns {id}.")
            .example(r#"organizer.collection_add("Auth checks")"#)
            .arg("name", "string", "collection name")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("organizer.collection_add", &v);
                let id = collection_add(&cx.d.state.conn(), &a.req_str("name")?, now())?;
                changed(&cx, "collection_add");
                Ok(json!({"id": id}))
            })
        },
    );
    r.register(
        FnDesc::new("organizer.collection_set", Effect::Mutates)
            .idempotent()
            .doc("Renames an organizer collection (unique name, 1-100 chars; Inbox cannot be renamed). Returns {id}.")
            .example(r#"organizer.collection_set(1, "Login flows")"#)
            .arg("id", "int", "collection id")
            .arg("name", "string", "new name")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("organizer.collection_set", &v);
                let id = id_arg(&a)?;
                collection_set(&cx.d.state.conn(), id, &a.req_str("name")?)?;
                changed(&cx, "collection_set");
                Ok(json!({"id": id}))
            })
        },
    );
    r.register(
        FnDesc::new("organizer.collection_rm", Effect::Mutates)
            .destructive()
            .doc("Deletes an organizer collection and moves its items to the Inbox (id 0). Returns {removed, moved}.")
            .example(r#"organizer.collection_rm(1)"#)
            .arg("id", "int", "collection id")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("organizer.collection_rm", &v);
                let id = id_arg(&a)?;
                let moved = collection_rm(&cx.d.state.conn(), id)?;
                changed(&cx, "collection_rm");
                Ok(json!({"removed": id, "moved": moved}))
            })
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::StateDb;

    fn db(name: &str) -> StateDb {
        let dir =
            std::env::temp_dir().join(format!("kage-organizer-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        StateDb::open(&dir.join("state.sqlite")).expect("open")
    }

    #[test]
    fn organizer_add_then_ls_and_set() {
        let s = db("add");
        let c = s.conn();
        let id = add(&c, "1-1", INBOX, "new", "", Marks::default(), "s", 10).expect("add");
        let (items, total) = ls(&c, None, None, 500).expect("ls");
        assert_eq!(total, 1);
        assert_eq!(items[0].id, id);
        assert_eq!(items[0].exchange, "1-1");
        assert_eq!(items[0].status, "new");

        set(
            &c,
            id,
            Some("done"),
            Some("checked"),
            None,
            Marks::default(),
            20,
        )
        .expect("set");
        let (items, _) = ls(&c, Some(INBOX), Some("done"), 500).expect("ls done");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].note, "checked");
        assert_eq!(items[0].updated, 20);
        assert_eq!(ls(&c, None, Some("new"), 500).expect("ls new").1, 0);
    }

    #[test]
    fn organizer_rejects_bad_status_and_unknown_targets() {
        let s = db("bad");
        let c = s.conn();
        assert_eq!(
            add(&c, "1-1", INBOX, "open", "", Marks::default(), "s", 1)
                .unwrap_err()
                .code,
            "usage"
        );
        let id = add(&c, "1-1", INBOX, "new", "", Marks::default(), "s", 1).expect("add");
        assert_eq!(
            set(&c, id, Some("bogus"), None, None, Marks::default(), 2)
                .unwrap_err()
                .code,
            "usage"
        );
        assert_eq!(
            set(&c, id, None, None, Some(9), Marks::default(), 2)
                .unwrap_err()
                .code,
            "not_found"
        );
        assert_eq!(
            add(&c, "1-1", 9, "new", "", Marks::default(), "s", 1)
                .unwrap_err()
                .code,
            "not_found"
        );
        assert_eq!(
            set(&c, id + 1, Some("done"), None, None, Marks::default(), 2)
                .unwrap_err()
                .code,
            "not_found"
        );
        rm(&c, id).expect("rm");
        assert_eq!(rm(&c, id).unwrap_err().code, "not_found");
    }

    #[test]
    fn organizer_collection_rm_moves_items_to_inbox() {
        let s = db("collections");
        let c = s.conn();
        let col = collection_add(&c, " Auth ", 1).expect("collection");
        assert_eq!(
            collection_add(&c, "Auth", 2).unwrap_err().code,
            "usage",
            "duplicate name"
        );
        assert_eq!(collection_add(&c, "INBOX", 2).unwrap_err().code, "usage");
        assert_eq!(collection_add(&c, "  ", 2).unwrap_err().code, "usage");
        add(&c, "1-1", col, "new", "", Marks::default(), "s", 1).expect("add a");
        add(&c, "1-2", col, "new", "", Marks::default(), "s", 1).expect("add b");
        add(&c, "1-3", INBOX, "new", "", Marks::default(), "s", 1).expect("add c");
        assert_eq!(
            collections(&c).expect("collections"),
            vec![(INBOX, "Inbox".to_owned(), 1), (col, "Auth".to_owned(), 2)]
        );
        assert_eq!(collection_rm(&c, col).expect("rm"), 2);
        assert_eq!(
            collections(&c).expect("after"),
            vec![(INBOX, "Inbox".to_owned(), 3)]
        );
        assert_eq!(collection_rm(&c, col).unwrap_err().code, "not_found");
        assert_eq!(collection_rm(&c, INBOX).unwrap_err().code, "usage");
    }

    #[test]
    fn organizer_color_tags_and_rename() {
        let s = db("marks");
        let c = s.conn();
        let tags = vec![
            " idor ".to_owned(),
            "auth".into(),
            "idor".into(),
            String::new(),
        ];
        let marks = Marks {
            color: Some("red"),
            tags: Some(&tags),
        };
        let id = add(&c, "1-1", INBOX, "new", "", marks, "s", 1).expect("add");
        let (items, _) = ls(&c, None, None, 10).expect("ls");
        assert_eq!(items[0].color, "red");
        assert_eq!(
            items[0].tags,
            ["idor", "auth"],
            "trimmed, no blanks or repeats"
        );

        // Only the passed fields change; "" clears the colour.
        set(
            &c,
            id,
            None,
            None,
            None,
            Marks {
                color: Some(""),
                tags: None,
            },
            2,
        )
        .expect("clear colour");
        let (items, _) = ls(&c, None, None, 10).expect("ls");
        assert_eq!(items[0].color, "");
        assert_eq!(items[0].tags, ["idor", "auth"]);
        let one = vec!["xss".to_owned()];
        set(
            &c,
            id,
            None,
            None,
            None,
            Marks {
                color: None,
                tags: Some(&one),
            },
            3,
        )
        .expect("tags");
        assert_eq!(ls(&c, None, None, 10).expect("ls").0[0].tags, ["xss"]);
        assert_eq!(
            set(
                &c,
                id,
                None,
                None,
                None,
                Marks {
                    color: Some("teal"),
                    tags: None
                },
                4
            )
            .unwrap_err()
            .code,
            "usage"
        );

        let a = collection_add(&c, "Auth", 1).expect("a");
        collection_add(&c, "Taken", 1).expect("b");
        collection_set(&c, a, "Login").expect("rename");
        assert_eq!(collections(&c).expect("ls")[1], (a, "Login".to_owned(), 0));
        assert_eq!(collection_set(&c, a, "Taken").unwrap_err().code, "usage");
        assert_eq!(collection_set(&c, INBOX, "X").unwrap_err().code, "usage");
        assert_eq!(
            collection_set(&c, a + 10, "X").unwrap_err().code,
            "not_found"
        );
    }
}

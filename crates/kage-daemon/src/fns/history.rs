//! `history.*`: the read path over recorded traffic, the operator's annotations on it
//! (highlight colour, note) and deleting it.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use kage_api::grpc::schema::DescriptorPool;
use kage_hook::{Filter, FilterInput};
use kage_proxy::{BodySide, ExchangeMeta, PageQuery, ScopeFilter, SiteMapQuery, Traffic};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{
    ExchangeView, Handle, HeadersMode, Kind, PartView, ViewOptions, parse_range, render_exchange,
};
use rusqlite::{Connection, params};
use serde_json::{Map, Value, json};

use super::blocking;
use crate::daemon::Cx;
use crate::state::{StateDb, db_err};
use crate::util::{now, parse_since, proxy_err};

/// Body bytes a script message carries.
const MESSAGE_BODY: u64 = 1 << 20;
/// Body bytes `--grep` searches.
const GREP_BODY: u64 = 4 << 20;
/// Exchanges one `history.match` call checks.
const MATCH_IDS: usize = 500;
/// Body bytes a `history.match` filter sees.
const MATCH_BODY: u64 = 1 << 20;
/// How long the filter may run on one exchange.
const MATCH_BUDGET: Duration = Duration::from_millis(50);

/// The compact agent row of an exchange.
pub(crate) fn row(m: &ExchangeMeta) -> Value {
    let mut o = Map::new();
    o.insert("id".into(), json!(m.id));
    o.insert("t".into(), json!(m.ts));
    o.insert("m".into(), json!(m.method));
    o.insert("url".into(), json!(m.url));
    o.insert("s".into(), json!(m.status));
    if !m.content_type.is_empty() {
        o.insert("ct".into(), json!(m.content_type));
    }
    o.insert("len".into(), json!(m.resp_len));
    o.insert("o".into(), json!(m.origin));
    if !m.tag.is_empty() {
        o.insert("tag".into(), json!(m.tag));
    }
    if !m.parent_id.is_empty() {
        o.insert("parent".into(), json!(m.parent_id));
    }
    if !m.proto.is_empty() {
        o.insert("proto".into(), json!(m.proto));
    }
    if !m.ip.is_empty() {
        o.insert("ip".into(), json!(m.ip));
    }
    if m.rewritten {
        o.insert("rw".into(), json!(true));
    }
    Value::Object(o)
}

/// The agent row of a just-recorded exchange, as [`row`] lists it (plus its intercept
/// annotation).
pub(crate) fn event_row(ev: &kage_proxy::ExchangeEvent) -> Value {
    let mut o = Map::new();
    o.insert("id".into(), json!(ev.id));
    o.insert("t".into(), json!(ev.ts));
    o.insert("m".into(), json!(ev.method));
    o.insert("url".into(), json!(ev.url));
    o.insert("s".into(), json!(ev.status));
    if !ev.content_type.is_empty() {
        o.insert("ct".into(), json!(ev.content_type));
    }
    o.insert("len".into(), json!(ev.resp_len));
    o.insert("o".into(), json!(ev.origin));
    if !ev.tag.is_empty() {
        o.insert("tag".into(), json!(ev.tag));
    }
    if !ev.parent_id.is_empty() {
        o.insert("parent".into(), json!(ev.parent_id));
    }
    if !ev.proto.is_empty() {
        o.insert("proto".into(), json!(ev.proto));
    }
    if !ev.ip.is_empty() {
        o.insert("ip".into(), json!(ev.ip));
    }
    if ev.rewritten {
        o.insert("rw".into(), json!(true));
    }
    if !ev.hl.is_empty() {
        o.insert("hl".into(), json!(ev.hl));
    }
    if !ev.note.is_empty() {
        o.insert("note".into(), json!(ev.note));
    }
    Value::Object(o)
}

/// An exchange id from an id or `kage://ex/…` handle.
pub(crate) fn ex_id(a: &Args<'_>, key: &str) -> Result<Handle, CallError> {
    let raw = a.req_str(key)?;
    let h = Handle::id_of(&raw, Kind::Exchange).map_err(|e| CallError::usage(e.to_string()))?;
    if h.project.is_some() {
        return Err(CallError::usage(
            "project handles (kage://@proj/…) need `kage link` (read through that project's daemon)",
        ));
    }
    Ok(h)
}

/// The highlight colours `history.annotate` takes (the desktop's row tints).
pub(super) const HIGHLIGHTS: &[&str] = &[
    "red", "orange", "yellow", "green", "cyan", "blue", "purple", "pink", "gray",
];
/// Exchanges one `history.annotate` call marks.
const ANNOTATE_IDS: usize = 10_000;
/// Characters in an exchange note.
pub(super) const NOTE_CHARS: usize = 4096;

/// A checked `history.annotate` call: distinct exchange ids and the fields to write (`""`
/// clears one, `None` leaves it as it is).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Annotate {
    pub(crate) ids: Vec<String>,
    pub(crate) hl: Option<String>,
    pub(crate) note: Option<String>,
}

/// The `hl` and `note` options of an annotate call, checked: `None` leaves a field as it is,
/// `""` clears it; at least one is required.
pub(super) fn annotation_fields(
    a: &Args<'_>,
) -> Result<(Option<String>, Option<String>), CallError> {
    // `str` reads an empty string as absent: an empty value clears the field.
    let hl = a.get("hl").map(|_| a.str_or("hl", ""));
    if let Some(h) = &hl
        && !h.is_empty()
        && !HIGHLIGHTS.contains(&h.as_str())
    {
        return Err(CallError::usage(format!(
            "hl must be one of {} or \"\", got {h:?}",
            HIGHLIGHTS.join(", ")
        )));
    }
    let note = a.get("note").map(|_| a.str_or("note", ""));
    if let Some(n) = &note
        && n.chars().count() > NOTE_CHARS
    {
        return Err(CallError::usage(format!(
            "note is longer than {NOTE_CHARS} characters"
        )));
    }
    if hl.is_none() && note.is_none() {
        return Err(CallError::usage("pass hl or note"));
    }
    Ok((hl, note))
}

impl Annotate {
    fn parse(a: &Args<'_>) -> Result<Self, CallError> {
        let raw = a.strings("ids");
        if !(1..=ANNOTATE_IDS).contains(&raw.len()) {
            return Err(CallError::usage(format!(
                "ids: 1 to {ANNOTATE_IDS} exchange ids, got {}",
                raw.len()
            )));
        }
        let mut seen = HashSet::with_capacity(raw.len());
        let mut ids = Vec::with_capacity(raw.len());
        for r in &raw {
            let id = Handle::id_of(r, Kind::Exchange)
                .map_err(|e| CallError::usage(e.to_string()))?
                .id;
            if seen.insert(id.clone()) {
                ids.push(id);
            }
        }
        let (hl, note) = annotation_fields(a)?;
        Ok(Self { ids, hl, note })
    }

    /// Writes the given fields of every id; an id left with neither loses its row. Returns
    /// how many ids were written.
    pub(crate) fn write(&self, c: &Connection, ts: i64) -> Result<usize, CallError> {
        let tx = c.unchecked_transaction().map_err(db_err)?;
        {
            let mut up = tx
                .prepare(
                    "INSERT INTO annotations(id,hl,note,updated) VALUES(?1,COALESCE(?2,''),COALESCE(?3,''),?4) \
                     ON CONFLICT(id) DO UPDATE SET hl=COALESCE(?2,hl), note=COALESCE(?3,note), updated=?4",
                )
                .map_err(db_err)?;
            for id in &self.ids {
                up.execute(params![id, self.hl, self.note, ts])
                    .map_err(db_err)?;
            }
        }
        if self.hl.as_deref() == Some("") || self.note.as_deref() == Some("") {
            let mut rm = tx
                .prepare("DELETE FROM annotations WHERE id=? AND hl='' AND note=''")
                .map_err(db_err)?;
            for id in &self.ids {
                rm.execute([id]).map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(self.ids.len())
    }
}

/// The `(hl, note)` of each annotated id among `ids`, in one query.
fn annotations_of(
    c: &Connection,
    ids: &[&str],
) -> Result<HashMap<String, (String, String)>, CallError> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let sql = format!(
        "SELECT id,hl,note FROM annotations WHERE id IN ({})",
        vec!["?"; ids.len()].join(",")
    );
    let mut stmt = c.prepare(&sql).map_err(db_err)?;
    stmt.query_map(rusqlite::params_from_iter(ids), |r| {
        Ok((r.get(0)?, (r.get(1)?, r.get(2)?)))
    })
    .map_err(db_err)?
    .collect::<Result<_, _>>()
    .map_err(db_err)
}

/// Adds each agent row's `hl` and `note` (only when set) from the annotations table, in one
/// query for the page.
fn with_annotations(c: &Connection, rows: &mut [Value]) -> Result<(), CallError> {
    let mut found = {
        let ids: Vec<&str> = rows.iter().filter_map(|r| r["id"].as_str()).collect();
        annotations_of(c, &ids)?
    };
    if found.is_empty() {
        return Ok(());
    }
    for r in rows {
        let Some((hl, note)) = r["id"].as_str().and_then(|id| found.remove(id)) else {
            continue;
        };
        annotate_row(r, &hl, &note);
    }
    Ok(())
}

/// Sets `hl` and `note` on an agent row when they are non-empty.
fn annotate_row(r: &mut Value, hl: &str, note: &str) {
    if !hl.is_empty() {
        r["hl"] = json!(hl);
    }
    if !note.is_empty() {
        r["note"] = json!(note);
    }
}

/// Ids carrying highlight `hl` (a colour, or `any`) and, with `note_any`, a note; at most
/// [`ANNOTATED_IDS`] + 1, so a caller can tell when there are too many to list.
fn annotated_ids(
    c: &Connection,
    hl: Option<&str>,
    note_any: bool,
) -> Result<Vec<String>, CallError> {
    let mut stmt = c
        .prepare(
            "SELECT id FROM annotations WHERE (?1 IS NULL OR (?1='any' AND hl<>'') OR hl=?1) \
             AND (?2=0 OR note<>'') LIMIT ?3",
        )
        .map_err(db_err)?;
    stmt.query_map(params![hl, note_any, ANNOTATED_IDS as i64 + 1], |r| {
        r.get(0)
    })
    .map_err(db_err)?
    .collect::<Result<_, _>>()
    .map_err(db_err)
}

/// The most hosts one `history.rm` takes.
const MAX_RM_HOSTS: usize = 10_000;

/// Whether `h` (lowercase) is a host name or IP address as `history.ls` shows hosts: never a
/// path, nor a name the project's own files use (`_…`, `.…`).
fn is_hostname(h: &str) -> bool {
    !h.starts_with(['_', '.'])
        && h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}

/// What `history.rm` deletes.
#[derive(Debug, PartialEq, Eq)]
enum Remove {
    /// Exact hostnames, lowercase.
    Hosts(Vec<String>),
    /// Exchange ids.
    Ids(Vec<String>),
    All,
}

/// Most exchange ids one `history.rm` takes.
const MAX_RM_IDS: usize = 10_000;

impl Remove {
    fn parse(a: &Args<'_>) -> Result<Self, CallError> {
        let hosts: Vec<String> = a
            .strings("hosts")
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        if hosts.len() > MAX_RM_HOSTS {
            return Err(CallError::usage(format!(
                "hosts: at most {MAX_RM_HOSTS} at once"
            )));
        }
        if let Some(bad) = hosts.iter().find(|h| !is_hostname(h)) {
            return Err(CallError::usage(format!(
                "hosts: {bad:?} is not a host name"
            )));
        }
        let raw_ids = a.strings("ids");
        if raw_ids.len() > MAX_RM_IDS {
            return Err(CallError::usage(format!(
                "ids: at most {MAX_RM_IDS} at once"
            )));
        }
        let ids = raw_ids
            .iter()
            .map(|id| id.trim())
            .filter(|id| !id.is_empty())
            .map(|id| {
                Handle::id_of(id, Kind::Exchange)
                    .map(|h| h.id)
                    .map_err(|e| CallError::usage(format!("ids: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        match (hosts.is_empty(), ids.is_empty(), a.bool("all")?) {
            (false, true, false) => Ok(Self::Hosts(hosts)),
            (true, false, false) => Ok(Self::Ids(ids)),
            (true, true, true) => Ok(Self::All),
            _ => Err(CallError::usage("pass hosts, ids or all")),
        }
    }

    /// Deletes the exchanges (and, for all, every annotation: one left by a host delete is
    /// harmless); returns how many exchanges went.
    fn run(&self, traffic: &Traffic, state: &StateDb) -> Result<i64, CallError> {
        match self {
            Self::Hosts(h) => traffic.delete_hosts_exact(h).map_err(proxy_err),
            Self::Ids(ids) => {
                let n = traffic.delete_ids(ids).map_err(proxy_err)?;
                let conn = state.conn();
                for chunk in ids.chunks(500) {
                    let sql = format!(
                        "DELETE FROM annotations WHERE id IN ({})",
                        vec!["?"; chunk.len()].join(",")
                    );
                    conn.execute(&sql, rusqlite::params_from_iter(chunk))
                        .map_err(db_err)?;
                }
                Ok(n)
            }
            Self::All => {
                let (n, _) = traffic.delete_all().map_err(proxy_err)?;
                state
                    .conn()
                    .execute("DELETE FROM annotations", [])
                    .map_err(db_err)?;
                Ok(n)
            }
        }
    }

    /// The `history-rm` event text.
    fn line(&self, n: i64) -> String {
        match self {
            Self::Hosts(h) => format!("hosts={} n={n}", h.join(",")),
            Self::Ids(ids) => format!("ids={} n={n}", ids.len()),
            Self::All => format!("all n={n}"),
        }
    }
}

fn scope_of(cx: &Cx, a: &Args<'_>) -> Result<ScopeFilter, CallError> {
    match a.str("scope") {
        Some(s) => ScopeFilter::parse(&s)
            .ok_or_else(|| CallError::usage(format!("scope must be in, out or all, got {s:?}"))),
        None => Ok(cx.s.scope_view()),
    }
}

/// The `since`/`until` bounds; `until` before `since` is a usage error.
fn time_bounds(a: &Args<'_>) -> Result<(i64, i64), CallError> {
    let since = parse_since(&a.str_or("since", ""))?;
    let until = parse_since(&a.str_or("until", ""))?;
    if since > 0 && until > 0 && until < since {
        return Err(CallError::usage("until is before since"));
    }
    Ok((since, until))
}

pub(super) fn page_query(cx: &Cx, a: &Args<'_>) -> Result<PageQuery, CallError> {
    let (since, until) = time_bounds(a)?;
    Ok(PageQuery {
        host: a.str_or("host", ""),
        method: a.str_or("method", ""),
        status: a.str_or("status", ""),
        path: a.str_or("path", ""),
        query: a.str_or("text", ""),
        body: a.str_or("body", ""),
        origin: a.str_or("origin", ""),
        tag: a.str_or("tag", ""),
        since,
        until,
        exclude_probes: a.bool("exclude_probes")?,
        scope: scope_of(cx, a)?,
        ..PageQuery::default()
    })
}

fn meta_json(p: &kage_proxy::ListPage) -> Value {
    let mut m = json!({"total": p.total, "hidden": p.hidden, "scope": p.scope});
    if !p.hidden_hosts.is_empty() {
        m["hidden_hosts"] = json!(p.hidden_hosts);
    }
    if let Some(n) = &p.next {
        m["next"] = json!(n);
    }
    m
}

fn status_of(head: &str) -> i64 {
    head.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn headers_of(head: &str) -> Vec<Value> {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| json!([k.trim(), v.trim()]))
        .collect()
}

fn side_of(a: &Args<'_>, h: &Handle) -> Result<BodySide, CallError> {
    if let Some(p) = a.str("part") {
        return BodySide::parse(&p).ok_or_else(|| CallError::usage("part must be req or resp"));
    }
    Ok(h.sub
        .first()
        .and_then(|p| BodySide::parse(p))
        .unwrap_or(BodySide::Resp))
}

/// The byte range in `text` of the first case-insensitive match of `needle`. Lowercasing can
/// change byte lengths (`İ` → `i̇`, `K` (Kelvin) → `k`), so offsets in the lowered text are
/// mapped back to the source characters they came from.
fn find_ci(text: &str, needle: &str) -> Option<(usize, usize)> {
    if needle.is_empty() {
        return Some((0, 0));
    }
    let mut lower = String::with_capacity(text.len());
    // For each byte of `lower`: the source char's byte range.
    let mut span: Vec<(usize, usize)> = Vec::with_capacity(text.len());
    for (i, c) in text.char_indices() {
        let src = (i, i + c.len_utf8());
        for l in c.to_lowercase() {
            lower.push(l);
            span.extend(std::iter::repeat_n(src, l.len_utf8()));
        }
    }
    let needle = needle.to_lowercase();
    let at = lower.find(&needle)?;
    let end = at + needle.len();
    Some((span[at].0, span[end - 1].1))
}

fn snippet(text: &str, needle: &str) -> Option<String> {
    let (at, hit_end) = find_ci(text, needle)?;
    let mut start = at.saturating_sub(60);
    while !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (hit_end + 60).min(text.len());
    while !text.is_char_boundary(end) {
        end += 1;
    }
    Some(text[start..end].replace(['\n', '\r'], " "))
}

/// A decoded rendering of a gRPC, protobuf or msgpack body: `(view name, text)`. `None` when
/// the content type has no view or the body does not decode. `complete` says the body window
/// is the whole body; only gRPC frames decode from a truncated window. `schema` is the pool and
/// message type for a typed protobuf decode.
pub(crate) fn structured_view(
    ct: &str,
    data: &[u8],
    complete: bool,
    schema: Option<(&DescriptorPool, &str)>,
    encoding: Option<&str>,
) -> Option<(&'static str, String)> {
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime.starts_with("application/grpc") {
        let framed = if mime == "application/grpc-web-text" {
            kage_api::grpc::frame::text_decode(data).ok()?
        } else {
            data.to_vec()
        };
        let (msgs, trailers) =
            kage_api::grpc::frame::decode_frames_partial(&framed, encoding).ok()?;
        if msgs.is_empty() && trailers.is_empty() {
            return None;
        }
        let mut out = String::new();
        for (i, m) in msgs.iter().enumerate() {
            let v = proto_json(schema, m)?;
            out.push_str(&format!("// message {i}\n{}\n", pretty(&v)));
        }
        if !trailers.is_empty() {
            out.push_str("// trailers\n");
            for (k, v) in &trailers {
                out.push_str(&format!("{k}: {v}\n"));
            }
        }
        return Some(("grpc", out));
    }
    if !complete || data.is_empty() {
        return None;
    }
    match mime.as_str() {
        "application/x-protobuf" | "application/protobuf" | "application/vnd.google.protobuf" => {
            Some(("protobuf", pretty(&proto_json(schema, data)?)))
        }
        "application/msgpack" | "application/x-msgpack" | "application/vnd.msgpack" => {
            let mut rd = data;
            let v = rmpv::decode::read_value(&mut rd).ok()?;
            rd.is_empty().then(|| ("msgpack", pretty(&msgpack_json(v))))
        }
        _ => None,
    }
}

/// The first `name` header value of a raw header block (its start line skipped).
fn head_header(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
    })
}

/// The message coding header of a gRPC (`grpc-encoding`) or Connect
/// (`connect-content-encoding`) body, from its side's raw header block.
fn message_encoding(head: &str, ct: &str) -> Option<String> {
    let mime = ct.trim_start().to_ascii_lowercase();
    if mime.starts_with("application/grpc") {
        head_header(head, "grpc-encoding")
    } else if mime.starts_with("application/connect") {
        head_header(head, "connect-content-encoding")
    } else {
        None
    }
}

/// Whether `ct` is a type [`structured_view`] renders.
fn has_view(ct: &str) -> bool {
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    mime.starts_with("application/grpc") || mime.ends_with("protobuf") || mime.ends_with("msgpack")
}

/// The message type of one side: gRPC → the method's input (req) or output (resp) type from
/// the URL path; protobuf → `message`.
fn schema_type(
    pool: &DescriptorPool,
    url: &str,
    ct: &str,
    side: BodySide,
    message: Option<&str>,
) -> Option<String> {
    if ct
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("application/grpc")
    {
        let path = url::Url::parse(url).ok()?.path().to_owned();
        let m = kage_api::grpc::schema::method(pool, &path).ok()?;
        let t = match side {
            BodySide::Req => m.input(),
            BodySide::Resp => m.output(),
        };
        return Some(t.full_name().to_owned());
    }
    message.map(str::to_owned)
}

/// One protobuf message as JSON; `None` when it does not decode.
fn proto_json(schema: Option<(&DescriptorPool, &str)>, bytes: &[u8]) -> Option<Value> {
    let v = kage_api::grpc::schema::message_json(schema, bytes);
    v.get("$error").is_none().then_some(v)
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

/// A msgpack value as JSON: non-string map keys become their JSON text, binary `{"$b64"}`.
fn msgpack_json(v: rmpv::Value) -> Value {
    use base64::Engine as _;
    match v {
        rmpv::Value::Nil => Value::Null,
        rmpv::Value::Boolean(b) => json!(b),
        rmpv::Value::Integer(i) => i
            .as_i64()
            .map(Value::from)
            .or_else(|| i.as_u64().map(Value::from))
            .unwrap_or(Value::Null),
        rmpv::Value::F32(f) => json!(f),
        rmpv::Value::F64(f) => json!(f),
        rmpv::Value::String(s) => match s.into_str() {
            Some(s) => json!(s),
            None => Value::Null,
        },
        rmpv::Value::Binary(b) => {
            json!({"$b64": base64::engine::general_purpose::STANDARD.encode(b)})
        }
        rmpv::Value::Array(a) => Value::Array(a.into_iter().map(msgpack_json).collect()),
        rmpv::Value::Map(m) => Value::Object(
            m.into_iter()
                .map(|(k, v)| {
                    let key = match msgpack_json(k) {
                        Value::String(s) => s,
                        other => other.to_string(),
                    };
                    (key, msgpack_json(v))
                })
                .collect(),
        ),
        rmpv::Value::Ext(t, b) => {
            json!({"$ext": t, "$b64": base64::engine::general_purpose::STANDARD.encode(b)})
        }
    }
}

/// Rows a regex search examines per call before it hands back a cursor.
const MAX_REGEX_SCAN: usize = 5000;

/// Where a regex search looks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Req,
    Res,
    Any,
}

/// The `in` values [`Side::parse`] takes.
pub(super) const SIDES: &[&str] = &["any", "req", "res", "resp"];
/// The `scope` views.
pub(super) const SCOPES: &[&str] = &["in", "out", "all"];

impl Side {
    fn parse(a: &Args<'_>) -> Result<Self, CallError> {
        match a.str_or("in", "any").as_str() {
            "req" => Ok(Self::Req),
            "res" | "resp" => Ok(Self::Res),
            "any" | "" => Ok(Self::Any),
            o => Err(CallError::usage(format!(
                "in must be req, res or any, got {o:?}"
            ))),
        }
    }

    fn req(self) -> bool {
        self != Self::Res
    }

    fn res(self) -> bool {
        self != Self::Req
    }
}

/// The `regex` option compiled under a 1 MiB program limit.
fn regex_opt(a: &Args<'_>) -> Result<Option<regex::Regex>, CallError> {
    a.str("regex")
        .map(|p| {
            regex::RegexBuilder::new(&p)
                .size_limit(1 << 20)
                .build()
                .map_err(|e| CallError::usage(format!("regex: {e}")))
        })
        .transpose()
}

/// ±60 chars around the first match of `re`, on char boundaries.
fn regex_snippet(text: &str, re: &regex::Regex) -> Option<String> {
    let m = re.find(text)?;
    let mut start = m.start().saturating_sub(60);
    while !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (m.end() + 60).min(text.len());
    while !text.is_char_boundary(end) {
        end += 1;
    }
    Some(text[start..end].replace(['\n', '\r'], " "))
}

/// The first match of `re` in one exchange: URL, then heads, then decoded text bodies.
/// Redacts credential headers and masks vault values before matching unless `reveal` (or a normal
fn mask_cow<'a>(s: &'a str, pairs: Option<&[(String, String)]>) -> std::borrow::Cow<'a, str> {
    match pairs {
        Some(p) if !p.is_empty() => std::borrow::Cow::Owned(crate::daemon::mask_text(s, p)),
        _ => std::borrow::Cow::Borrowed(s),
    }
}

/// `exec` script without `vault.reveal=never`).
fn regex_match(
    cx: &Cx,
    m: &ExchangeMeta,
    re: &regex::Regex,
    side: Side,
    reveal: bool,
    pairs: Option<&[(String, String)]>,
) -> Option<String> {
    let redact = !reveal && (!cx.exec || cx.s.reveal_never());
    if side.req()
        && let Some(s) = regex_snippet(&mask_cow(&m.url, pairs), re)
    {
        return Some(s);
    }
    let parts = cx.d.traffic.exchange_parts(&m.id).ok()?;
    if side.req() {
        let head = if redact {
            kage_view::redact_head(&parts.req_head)
        } else {
            parts.req_head
        };
        if let Some(s) = regex_snippet(&mask_cow(&head, pairs), re) {
            return Some(s);
        }
    }
    if side.res() {
        let head = if redact {
            kage_view::redact_head(&parts.resp_head)
        } else {
            parts.resp_head
        };
        if let Some(s) = regex_snippet(&mask_cow(&head, pairs), re) {
            return Some(s);
        }
    }
    let bodies = [(side.req(), BodySide::Req), (side.res(), BodySide::Resp)];
    for (on, b) in bodies {
        if !on {
            continue;
        }
        let Ok(body) = cx.d.traffic.read_body(&m.id, b, true, 0, GREP_BODY) else {
            continue;
        };
        if body.binary {
            continue;
        }
        let text = String::from_utf8_lossy(&body.data);
        if let Some(s) = regex_snippet(&mask_cow(&text, pairs), re) {
            return Some(s);
        }
    }
    None
}

/// Rows of `q` whose URL, heads or bodies match `re`, newest first, with a snippet each.
/// Stops after `limit` matches or [`MAX_REGEX_SCAN`] rows; returns the matches, the cursor
/// after the last row examined (`None` once the history is exhausted) and the rows scanned.
#[allow(clippy::type_complexity)]
fn regex_scan(
    cx: &Cx,
    q: &PageQuery,
    re: &regex::Regex,
    side: Side,
    reveal: bool,
    mut cursor: Option<String>,
    limit: usize,
) -> Result<(Vec<(ExchangeMeta, String)>, Option<String>, usize), CallError> {
    // Vault values are masked for every caller (scripts included) unless revealed; credential
    // headers only for direct calls (see `regex_match`).
    let pairs = (!reveal && !cx.s.reveal_always()).then(|| cx.d.mask_pairs(&cx.s));
    let mut found = Vec::new();
    let mut scanned = 0usize;
    loop {
        // Rows only: the page totals would cost COUNT queries per page.
        let (rows, next) =
            cx.d.traffic
                .list_rows(q, cursor.as_deref(), 200)
                .map_err(proxy_err)?;
        let n = rows.len();
        for (i, m) in rows.into_iter().enumerate() {
            scanned += 1;
            let at = format!("{}:{}", m.ts, m.id);
            if let Some(s) = regex_match(cx, &m, re, side, reveal, pairs.as_deref()) {
                found.push((m, s));
            }
            if found.len() >= limit || scanned >= MAX_REGEX_SCAN {
                let last = i + 1 == n && next.is_none();
                return Ok((found, (!last).then_some(at), scanned));
            }
        }
        match next {
            Some(n) => cursor = Some(n),
            None => return Ok((found, None, scanned)),
        }
    }
}

/// Exchange IDs of `q` whose URL, heads or bodies match `re`, for `export.har --regex`, and the
/// cursor where the scan stopped when it did not reach the end (match or scan cap).
pub(super) fn regex_ids(
    cx: &Cx,
    a: &Args<'_>,
    q: &PageQuery,
    re: &regex::Regex,
    cursor: Option<String>,
    limit: usize,
) -> Result<(Vec<String>, Option<String>), CallError> {
    let side = Side::parse(a)?;
    // HAR export is `Effect::Mutates` and exports full traffic, so match against raw traffic
    // unless the session enforces `vault.reveal=never`.
    let reveal = !cx.s.reveal_never();
    let (found, next, _) = regex_scan(cx, q, re, side, reveal, cursor, limit)?;
    Ok((found.into_iter().map(|(m, _)| m.id).collect(), next))
}

/// A regex page as `{items, meta: {scanned, matched, next}}`.
/// A case-insensitive regex matching `text` literally.
fn literal_regex(text: &str) -> Result<regex::Regex, CallError> {
    regex::RegexBuilder::new(&regex::escape(text))
        .case_insensitive(true)
        .build()
        .map_err(|e| CallError::usage(format!("text: {e}")))
}

fn regex_page(
    cx: &Cx,
    a: &Args<'_>,
    q: &PageQuery,
    re: &regex::Regex,
    limit: usize,
) -> Result<Value, CallError> {
    let side = Side::parse(a)?;
    let reveal = a.bool("reveal")?;
    // A text filter beside the regex would read the unredacted index.
    if !reveal && (!q.body.is_empty() || !q.query.is_empty()) {
        return Err(CallError::usage(
            "text/body filters with regex read the unredacted index: put the text in the regex, or pass reveal",
        ));
    }
    if reveal && !cx.exec {
        super::vault::audit_reveal(cx, a.func);
    }
    let (found, next, scanned) = regex_scan(cx, q, re, side, reveal, a.str("cursor"), limit)?;
    let mut items: Vec<Value> = found
        .iter()
        .map(|(m, s)| {
            let mut r = row(m);
            let snip = if reveal {
                s.clone()
            } else {
                masked(cx, s.clone())
            };
            r["snip"] = json!(kage_view::one_line(&snip, 400));
            r
        })
        .collect();
    with_annotations(&cx.d.state.conn(), &mut items)?;
    Ok(json!({"items": items, "meta": {"scanned": scanned, "matched": found.len(), "next": next}}))
}

/// Rows one `history.ls --q` page examines at most when the query reads only metadata.
const MAX_QUERY_SCAN: usize = 50_000;
/// Rows one page examines at most when the query reads heads or bodies.
const MAX_DEEP_SCAN: usize = 5_000;
/// Annotated ids an `hl:`/`note:` query narrows its scan to; past this it scans every row.
const ANNOTATED_IDS: usize = 10_000;

/// An exchange row as the query language reads it.
struct QRow<'a> {
    m: &'a ExchangeMeta,
    hl: &'a str,
    note: &'a str,
}

impl kage_query::Exchange for QRow<'_> {
    fn id(&self) -> &str {
        &self.m.id
    }
    fn url(&self) -> &str {
        &self.m.url
    }
    fn method(&self) -> &str {
        &self.m.method
    }
    fn status(&self) -> i32 {
        self.m.status
    }
    fn content_type(&self) -> &str {
        &self.m.content_type
    }
    fn resp_len(&self) -> i64 {
        i64::from(self.m.resp_len)
    }
    fn origin(&self) -> &str {
        &self.m.origin
    }
    fn tag(&self) -> &str {
        &self.m.tag
    }
    fn parent(&self) -> &str {
        &self.m.parent_id
    }
    fn hl(&self) -> &str {
        self.hl
    }
    fn note(&self) -> &str {
        self.note
    }
    fn edited(&self) -> bool {
        self.m.rewritten
    }
    fn proto(&self) -> &str {
        &self.m.proto
    }
    fn ip(&self) -> &str {
        &self.m.ip
    }
}

/// Whether a header/body leaf matches exchange `m`: the URL, heads (credential headers
/// redacted when `redact`) and decoded text bodies it names, vault values masked by `pairs`.
/// Only the parts the leaf names are read.
fn deep_hit(
    traffic: &Traffic,
    m: &ExchangeMeta,
    d: &kage_query::Deep,
    redact: bool,
    pairs: Option<&[(String, String)]>,
) -> bool {
    use kage_query::Fields;
    let f = d.fields;
    if f.has(Fields::URL) && d.regex.is_match(&mask_cow(&m.url, pairs)) {
        return true;
    }
    if (f.has(Fields::REQ_HEAD) || f.has(Fields::RESP_HEAD))
        && let Ok(parts) = traffic.exchange_parts(&m.id)
    {
        for (field, head) in [
            (Fields::REQ_HEAD, parts.req_head),
            (Fields::RESP_HEAD, parts.resp_head),
        ] {
            if !f.has(field) {
                continue;
            }
            let head = if redact {
                kage_view::redact_head(&head)
            } else {
                head
            };
            if d.regex.is_match(&mask_cow(&head, pairs)) {
                return true;
            }
        }
    }
    for (field, side) in [
        (Fields::REQ_BODY, BodySide::Req),
        (Fields::RESP_BODY, BodySide::Resp),
    ] {
        if !f.has(field) {
            continue;
        }
        let Ok(body) = traffic.read_body(&m.id, side, true, 0, GREP_BODY) else {
            continue;
        };
        if body.binary {
            continue;
        }
        if d.regex
            .is_match(&mask_cow(&String::from_utf8_lossy(&body.data), pairs))
        {
            return true;
        }
    }
    false
}

/// The query of a `history.ls` call: `q` plus the `hl`/`note` shortcuts, `None` without any.
/// `q` replaces the text, body and regex filters.
fn query_text(a: &Args<'_>) -> Result<Option<String>, CallError> {
    let q = a.get("q").map(|_| a.str_or("q", ""));
    let (hl, note) = (a.str("hl"), a.str("note"));
    let text = if hl.is_none() && note.is_none() {
        q
    } else {
        let mut s = match q {
            Some(t) if !t.trim().is_empty() => format!("({t})"),
            _ => String::new(),
        };
        if let Some(h) = hl {
            s.push_str(&format!(" hl:{h}"));
        }
        if let Some(n) = note {
            if n.contains('"') {
                return Err(CallError::usage("note may not contain a double quote"));
            }
            if n == "any" || n == "none" {
                s.push_str(&format!(" note:{n}"));
            } else {
                s.push_str(&format!(" note:\"{n}\""));
            }
        }
        Some(s)
    };
    if text.is_some()
        && (a.get("regex").is_some() || a.str("text").is_some() || a.str("body").is_some())
    {
        return Err(CallError::usage(
            "q replaces text, body and regex: put them in q (any:\"…\", body:\"…\", /regex/)",
        ));
    }
    Ok(text)
}

/// `q_opts`: how bare words in `q` match.
fn text_opts(a: &Args<'_>) -> Result<kage_query::TextOpts, CallError> {
    match a.get("q_opts") {
        None => Ok(kage_query::TextOpts::default()),
        Some(v @ Value::Object(_)) => {
            let o = Args::new(a.func, v);
            Ok(kage_query::TextOpts {
                regex: o.bool("regex")?,
                case: o.bool("case")?,
                negative: o.bool("negative")?,
                deep: o.bool("deep")?,
            })
        }
        Some(_) => Err(CallError::usage(
            "q_opts must be a map {regex, case, negative, deep}",
        )),
    }
}

/// Whether `query` matches exchange `m` (no annotations; credential headers redacted).
pub(super) fn query_matches(
    traffic: &Traffic,
    query: &kage_query::Query,
    m: &ExchangeMeta,
) -> bool {
    let x = QRow {
        m,
        hl: "",
        note: "",
    };
    query.eval(&x, &mut |d| {
        Some(deep_hit(traffic, m, &query.deep()[d], true, None))
    }) == kage_query::Tri::Yes
}

fn parse_query(a: &Args<'_>, text: &str) -> Result<kage_query::Query, CallError> {
    kage_query::Query::parse(text, text_opts(a)?).map_err(CallError::usage)
}

/// One page of a query scan: matching agent rows (annotated), the cursor after the last row
/// examined (`None` at the end of history) and the rows examined.
struct QueryScan {
    items: Vec<Value>,
    next: Option<String>,
    scanned: usize,
}

/// Rows of `base` that `query` matches, newest first, from `cursor`: stops after `limit`
/// matches or [`MAX_QUERY_SCAN`] ([`MAX_DEEP_SCAN`] when it reads bodies) rows. `deep` answers
/// header and body leaves.
fn query_scan(
    traffic: &Traffic,
    state: &StateDb,
    base: &PageQuery,
    query: &kage_query::Query,
    mut cursor: Option<String>,
    limit: usize,
    deep: &mut dyn FnMut(&ExchangeMeta, &kage_query::Deep) -> bool,
) -> Result<QueryScan, CallError> {
    let cap = if query.deep().is_empty() {
        MAX_QUERY_SCAN
    } else {
        MAX_DEEP_SCAN
    };
    let empty = QueryScan {
        items: Vec::new(),
        next: None,
        scanned: 0,
    };
    let hints = query.hints();
    let mut base = base.clone();
    if base.method.is_empty()
        && let Some(m) = hints.method
    {
        base.method = m;
    }
    if base.status.is_empty()
        && let Some(s) = hints.status
    {
        base.status = s;
    }
    if base.origin.is_empty()
        && let Some(o) = hints.origin
    {
        base.origin = o;
    }
    base.ids = hints.ids;
    if hints.hl.is_some() || hints.note_any {
        let marked = annotated_ids(&state.conn(), hints.hl.as_deref(), hints.note_any)?;
        if marked.is_empty() {
            return Ok(empty);
        }
        if marked.len() <= ANNOTATED_IDS {
            base.ids = if base.ids.is_empty() {
                marked
            } else {
                let marked: HashSet<String> = marked.into_iter().collect();
                base.ids
                    .into_iter()
                    .filter(|i| marked.contains(i))
                    .collect()
            };
            if base.ids.is_empty() {
                return Ok(empty);
            }
        }
    }
    let mut items = Vec::new();
    let mut scanned = 0usize;
    loop {
        let (rows, next) = traffic
            .list_rows(&base, cursor.as_deref(), 200)
            .map_err(proxy_err)?;
        let notes = {
            let ids: Vec<&str> = rows.iter().map(|m| m.id.as_str()).collect();
            annotations_of(&state.conn(), &ids)?
        };
        let n = rows.len();
        for (i, m) in rows.iter().enumerate() {
            scanned += 1;
            let (hl, note) = notes
                .get(&m.id)
                .map_or(("", ""), |(h, n)| (h.as_str(), n.as_str()));
            let x = QRow { m, hl, note };
            if query.eval(&x, &mut |d| Some(deep(m, &query.deep()[d]))) == kage_query::Tri::Yes {
                let mut r = row(m);
                annotate_row(&mut r, hl, note);
                items.push(r);
            }
            if items.len() >= limit || scanned >= cap {
                let last = i + 1 == n && next.is_none();
                return Ok(QueryScan {
                    items,
                    next: (!last).then(|| format!("{}:{}", m.ts, m.id)),
                    scanned,
                });
            }
        }
        match next {
            Some(n) => cursor = Some(n),
            None => {
                return Ok(QueryScan {
                    items,
                    next: None,
                    scanned,
                });
            }
        }
    }
}

/// A `history.ls --q` page as `{items, meta: {scanned, matched, next}}`.
fn query_page(
    cx: &Cx,
    a: &Args<'_>,
    base: &PageQuery,
    query: &kage_query::Query,
    limit: usize,
) -> Result<Value, CallError> {
    let reveal = a.bool("reveal")?;
    if reveal && !query.deep().is_empty() && !cx.exec {
        super::vault::audit_reveal(cx, a.func);
    }
    let redact = !reveal && (!cx.exec || cx.s.reveal_never());
    let pairs = (!reveal && !cx.s.reveal_always()).then(|| cx.d.mask_pairs(&cx.s));
    let traffic = &cx.d.traffic;
    let scan = query_scan(
        traffic,
        &cx.d.state,
        base,
        query,
        a.str("cursor"),
        limit,
        &mut |m, d| deep_hit(traffic, m, d, redact, pairs.as_deref()),
    )?;
    let matched = scan.items.len();
    Ok(
        json!({"items": scan.items, "meta": {"scanned": scan.scanned, "matched": matched, "next": scan.next}}),
    )
}

/// Which of `ids` `query` matches (`Yes`), and how many were not found.
fn query_ids(
    traffic: &Traffic,
    state: &StateDb,
    ids: &[String],
    query: &kage_query::Query,
    deep: &mut dyn FnMut(&ExchangeMeta, &kage_query::Deep) -> bool,
) -> Result<(Vec<String>, usize), CallError> {
    let notes = {
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        annotations_of(&state.conn(), &refs)?
    };
    let (mut items, mut missing) = (Vec::new(), 0usize);
    for id in ids {
        let Ok(m) = traffic.meta(id) else {
            missing += 1;
            continue;
        };
        let (hl, note) = notes
            .get(id)
            .map_or(("", ""), |(h, n)| (h.as_str(), n.as_str()));
        let x = QRow { m: &m, hl, note };
        if query.eval(&x, &mut |d| Some(deep(&m, &query.deep()[d]))) == kage_query::Tri::Yes {
            items.push(id.clone());
        }
    }
    Ok((items, missing))
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("history.ls", Effect::Reads)
            .doc("List recorded exchanges, newest first, as compact rows (id, t, m, url, s, ct, len, o, tag, parent, proto (HTTP version) and ip (upstream address) when known; hl and note when annotated with history.annotate) plus meta {total, hidden, hidden_hosts, next, scope}. Out-of-scope traffic is hidden by default (the session's scope view); meta.hidden says how much. Pass meta.next as `cursor` for the next page: new traffic never shifts later pages. With q (key:value terms host: method: status: ext: mime: class: tag: origin: path: url: query: len: id: parent: hl: note: params: edited: proto: ip: tls:, header/body terms req: resp: body: header: reqbody: respbody: reqheader: respheader: any: taking text or /regex/, bare words, AND OR NOT - ( )) meta becomes {scanned, matched, next}.")
            .returns("Page")
            .example(r#"history.ls(#{host: "app.t.com", status: "2xx", since: "10m", limit: 20})"#)
            .opts(&[
                ("host", "string", "host substring"),
                ("method", "string", "exact method"),
                ("status", "string", "200 or 2xx"),
                ("path", "string", "URL template substring"),
                ("text", "string", "URL, heads or body text (a scan of the newest rows; with reveal: id, URL, method, content type or body via the unredacted FTS index)"),
                ("body", "string", "body text (≥ 3 chars; as text)"),
                ("origin", "string", "proxy, repeater, intruder, authz, macro, import, api"),
                ("tag", "string", "exact source tag (agent-<session>, profile-<name>)"),
                ("since", "string", "unix seconds or an age like 10m"),
                ("until", "string", "unix seconds or an age like 10m; upper time bound"),
                ("regex", "string", "Rust regex over url, headers and decoded body (meta becomes {scanned, matched, next})"),
                ("in", "string", "regex: req, res or any (default any)"),
                ("limit", "int", "rows per page (default 20, max 500)"),
                ("cursor", "string", "meta.next of the previous page"),
                ("scope", "string", "in (default view), out or all"),
                ("exclude_probes", "bool", "hide intruder, authz, sequencer and scanner probes"),
                ("reveal", "bool", "regex or q: search unredacted credential headers (audited)"),
                ("q", "string", "query: host:a status:4xx resp:\"token\" hl:red … with AND OR NOT ( ) — see kage ref history.ls"),
                ("q_opts", "map", "{regex, case, negative, deep}: how bare words in q match"),
                ("hl", "string", "highlight: a color, any or none"),
                ("note", "string", "note contains (any, none)"),
                ("count", "bool", "false: skip totals (faster paging)"),
            ])
            .enum_values("in", SIDES)
            .enum_values("scope", SCOPES)
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.ls", &v);
                let q = page_query(&cx, &a)?;
                let limit = usize::try_from(a.i64_or("limit", 20)?.clamp(1, 500)).unwrap_or(20);
                if let Some(text) = query_text(&a)? {
                    let query = parse_query(&a, &text)?;
                    return query_page(&cx, &a, &q, &query, limit);
                }
                if let Some(re) = regex_opt(&a)? {
                    return regex_page(&cx, &a, &q, &re, limit);
                }
                // Text filters read the unredacted index (see history.search): without `reveal`
                // they scan the newest rows' view instead.
                if (!q.body.is_empty() || !q.query.is_empty()) && !a.bool("reveal")? {
                    if !q.body.is_empty() && !q.query.is_empty() {
                        return Err(CallError::usage("pass text or body, not both (or reveal)"));
                    }
                    let lit = if q.body.is_empty() { &q.query } else { &q.body };
                    let re = literal_regex(lit)?;
                    let q = PageQuery { body: String::new(), query: String::new(), ..q };
                    return regex_page(&cx, &a, &q, &re, limit);
                }
                if a.bool("reveal")? && (!q.body.is_empty() || !q.query.is_empty()) && !cx.exec {
                    super::vault::audit_reveal(&cx, "history.ls");
                }
                if a.get("count").is_some() && !a.bool("count")? {
                    let (rows, next) = cx
                        .d
                        .traffic
                        .list_rows(&q, a.str("cursor").as_deref(), limit)
                        .map_err(proxy_err)?;
                    let mut items: Vec<Value> = rows.iter().map(row).collect();
                    with_annotations(&cx.d.state.conn(), &mut items)?;
                    return Ok(json!({"items": items, "meta": {"next": next}}));
                }
                let page = cx
                    .d
                    .traffic
                    .list(&q, a.str("cursor").as_deref(), limit)
                    .map_err(proxy_err)?;
                let mut items: Vec<Value> = page.rows.iter().map(row).collect();
                with_annotations(&cx.d.state.conn(), &mut items)?;
                Ok(json!({"items": items, "meta": meta_json(&page)}))
            })
        },
    );

    r.register(
        FnDesc::new("history.get", Effect::Reads)
            .doc("One exchange's metadata. Fetching by id is never hidden by the scope view; `scope` says whether it is in scope.")
            .arg("id", "string", "exchange id or kage://ex/ handle")
            .returns("Exchange"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.get", &v);
                let h = ex_id(&a, "id")?;
                let m = cx.d.traffic.meta(&h.id).map_err(proxy_err)?;
                let mut out = row(&m);
                out["host"] = json!(m.host);
                if let Some(inside) = cx.d.traffic.exchange_in_scope(&h.id).map_err(proxy_err)? {
                    out["scope"] = json!(if inside { "in" } else { "out" });
                }
                with_annotations(&cx.d.state.conn(), std::slice::from_mut(&mut out))?;
                Ok(out)
            })
        },
    );

    r.register(
        FnDesc::new("history.annotate", Effect::Mutates)
            .idempotent()
            .doc("Marks exchanges for triage: a highlight colour and/or a note, shown as `hl` and `note` on history.ls, history.get and search rows. Only the fields passed change; \"\" clears one. Returns {n: ids written}. Emits a history-annotate event.")
            .arg("ids", "array", "exchange ids or handles (1 to 10000)")
            .returns("map")
            .example(r#"history.annotate(["1765000000-12"], #{hl: "red", note: "IDOR candidate"})"#)
            .opts(&[
                ("hl", "string", "red, orange, yellow, green, cyan, blue, purple, pink, gray, or \"\" to clear"),
                ("note", "string", "up to 4096 characters, or \"\" to clear"),
            ])
            .enum_values("hl", HIGHLIGHTS),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let x = Annotate::parse(&Args::new("history.annotate", &v))?;
                let n = x.write(&cx.d.state.conn(), now())?;
                cx.d.events.emit(
                    "history-annotate",
                    &cx.s.id,
                    &format!("n={n}"),
                    json!({"ids": x.ids, "hl": x.hl, "note": x.note}),
                );
                Ok(json!({"n": n}))
            })
        },
    );

    r.register(
        FnDesc::new("history.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Deletes recorded exchanges: the given ids (and their annotations), every exchange of the given exact hosts, or all of them (and every annotation). Returns {deleted} and emits a history-rm event.")
            .returns("map")
            .example(r#"history.rm(#{hosts: ["ads.example.com"]})"#)
            .opts(&[
                ("hosts", "array", "exact hostnames (no port or userinfo)"),
                ("ids", "array", "exchange ids or handles (at most 10000)"),
                ("all", "bool", "delete every recorded exchange"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let what = Remove::parse(&Args::new("history.rm", &v))?;
                let n = what.run(&cx.d.traffic, &cx.d.state)?;
                let (hosts, ids) = match &what {
                    Remove::Hosts(h) => (json!(h), Value::Null),
                    Remove::Ids(i) => (Value::Null, json!(i)),
                    Remove::All => (Value::Null, Value::Null),
                };
                cx.d.events.emit(
                    "history-rm",
                    &cx.s.id,
                    &what.line(n),
                    json!({"hosts": hosts, "ids": ids, "all": what == Remove::All, "deleted": n}),
                );
                Ok(json!({"deleted": n}))
            })
        },
    );

    r.register(
        FnDesc::new("history.show", Effect::Reads)
            .doc("The clipped text view of an exchange: a `#` summary line, then each side in an untrusted fence. Bodies are content-decoded, JSON is pretty-printed, credentials are redacted, lines are wrapped at 512 bytes. Never hidden by scope.")
            .arg("id", "string", "exchange id or handle (kage://ex/<id>/resp?range=A:B)")
            .returns("map")
            .opts(&[
                ("part", "string", "req, resp or both (default both)"),
                ("grep", "string", "regex: print only matching lines (with line numbers)"),
                ("context", "int", "context lines around grep matches (default 2)"),
                ("range", "string", "A:B byte range of the body, or of its decoded view when one applies (pages through big bodies)"),
                ("max", "int", "body bytes shown per side (default 2048, max 65536)"),
                ("headers", "string", "all (default), key or none"),
                ("raw", "bool", "do not undo Content-Encoding (and no decoded view)"),
                ("reveal", "bool", "show credential headers unredacted"),
                ("plain", "bool", "show the binary summary instead of a decoded grpc/protobuf/msgpack view"),
                ("proto", "path", "FileDescriptorSet (protoc --descriptor_set_out) for typed protobuf/grpc decode"),
                ("message", "string", "fully-qualified message name for protobuf bodies (with proto)"),
            ])
            .enum_values("part", &["req", "resp", "both", "request", "response"])
            .enum_values("headers", &["all", "key", "none"])
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.show", &v);
                let h = ex_id(&a, "id")?;
                let parts = cx.d.traffic.exchange_parts(&h.id).map_err(proxy_err)?;
                let pool = match a.str("proto") {
                    Some(p) => {
                        let (_, bytes) = crate::confine::read_confined(&cx.d, &p, super::api::MAX_DESCRIPTOR_SET, "proto")?;
                        Some(kage_api::grpc::schema::pool_from_file(&bytes).map_err(|e| CallError::usage(format!("proto {p}: {e}")))?)
                    }
                    None => None,
                };
                let message = a.str("message");
                let views = !a.bool("plain")? && !a.bool("raw")?;
                let max = usize::try_from(a.i64_or("max", kage_view::DEFAULT_CLIP as i64)?.clamp(1, kage_view::MAX_CLIP as i64)).unwrap_or(kage_view::DEFAULT_CLIP);
                let grep = match a.str("grep") {
                    Some(g) => Some(regex::Regex::new(&g).map_err(|e| CallError::usage(format!("grep: {e}")))?),
                    None => None,
                };
                let range = match a.str("range") {
                    Some(r) => Some(parse_range(&r).ok_or_else(|| CallError::usage("range must be A:B, A: or :B"))?),
                    None => h.range,
                };
                let which = a.str("part").or_else(|| h.sub.first().cloned()).unwrap_or_else(|| "both".to_owned());
                let sides: Vec<BodySide> = match which.as_str() {
                    "both" | "" => vec![BodySide::Req, BodySide::Resp],
                    other => vec![BodySide::parse(other).ok_or_else(|| CallError::usage("part must be req, resp or both"))?],
                };
                let decode = !a.bool("raw")?;
                let mut view = ExchangeView {
                    id: h.id.clone(),
                    method: parts.meta.method.clone(),
                    url: parts.meta.url.clone(),
                    status: parts.meta.status,
                    scope_out: cx.d.traffic.exchange_in_scope(&h.id).map_err(proxy_err)? == Some(false),
                    req: None,
                    resp: None,
                };
                for side in sides {
                    let (off, len) = match (range, &grep) {
                        (Some(r), _) => (r.0, r.1.min(GREP_BODY)),
                        (None, Some(_)) => (0, GREP_BODY),
                        (None, None) => (0, max as u64),
                    };
                    let body = read_body_masked(&cx, &h.id, side, decode, off, if len == 0 { max as u64 } else { len })?;
                    let head = match side {
                        BodySide::Req => parts.req_head.clone(),
                        BodySide::Resp => parts.resp_head.clone(),
                    };
                    if views && has_view(&body.content_type) {
                        // The view decodes from offset 0 (up to `MESSAGE_BODY` bytes); `range`
                        // then pages its text. `body` stays as read, for the raw fallback.
                        let want = body.total.min(MESSAGE_BODY);
                        let reread = body.offset != 0 || (body.data.len() as u64) < want;
                        let full_owned;
                        let full = if reread {
                            full_owned = cx.d.traffic.read_body(&h.id, side, decode, 0, MESSAGE_BODY).map_err(proxy_err)?;
                            &full_owned
                        } else {
                            &body
                        };
                        let complete = full.offset == 0 && full.data.len() as u64 == full.total;
                        let type_name = pool.as_ref().and_then(|p| schema_type(p, &parts.meta.url, &full.content_type, side, message.as_deref()));
                        let schema = pool.as_ref().zip(type_name.as_deref());
                        let encoding = message_encoding(&head, &full.content_type);
                        if let Some((name, text)) = structured_view(&full.content_type, &full.data, complete, schema, encoding.as_deref()) {
                            // Masked whole before `range` pages it.
                            let text = masked(&cx, format!("[view: {name}]\n{text}")).into_bytes();
                            let body_total = text.len() as u64;
                            let (body_offset, body) = view_window(text, range);
                            let pv = PartView {
                                head,
                                body_total,
                                body,
                                body_offset,
                                binary: None,
                            };
                            match side {
                                BodySide::Req => view.req = Some(pv),
                                BodySide::Resp => view.resp = Some(pv),
                            }
                            continue;
                        }
                    }
                    let binary = body.binary.then(|| {
                        format!("[binary {}, {} bytes; read with: kage show {} --part {} --raw --range 0:256 or ReadBlob]",
                            if body.content_type.is_empty() { "application/octet-stream" } else { &body.content_type },
                            body.total, Handle::exchange(&h.id), if side == BodySide::Req { "req" } else { "resp" })
                    });
                    let pv = PartView {
                        head,
                        body: body.data,
                        body_total: body.total,
                        body_offset: body.offset,
                        binary,
                    };
                    match side {
                        BodySide::Req => view.req = Some(pv),
                        BodySide::Resp => view.resp = Some(pv),
                    }
                }
                let reveal = a.bool("reveal")?;
                let headers = match a.str("headers").as_deref() {
                    None | Some("all") => HeadersMode::All,
                    Some("key") => HeadersMode::Key,
                    Some("none") => HeadersMode::None,
                    Some(o) => return Err(CallError::usage(format!("headers must be all, key or none, got {o:?}"))),
                };
                let opts = ViewOptions {
                    max,
                    grep,
                    context: usize::try_from(a.i64_or("context", 2)?.clamp(0, 50)).unwrap_or(2),
                    headers,
                    reveal,
                };
                if reveal && !cx.exec {
                    super::vault::audit_reveal(&cx, &Handle::exchange(&h.id));
                }
                Ok(json!({"text": masked(&cx, render_exchange(&view, &opts))}))
            })
        },
    );

    r.register(
        FnDesc::new("history.message", Effect::Reads)
            .doc("One side of an exchange for scripts: head, headers [[name, value]], status, decoded body (≤ 1 MiB), body_total. Credential headers as recorded in scripts, redacted when called directly (CLI/MCP) unless reveal (audited); vault values masked unless vault.reveal=always.")
            .arg("id", "string", "exchange id or handle")
            .opt_arg("part", "string", "req or resp (default resp)")
            .opts(&[("reveal", "bool", "credential headers unredacted (audited)")])
            .escalates("reveal", Effect::Mutates)
            .returns("Message"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.message", &v);
                let h = ex_id(&a, "id")?;
                let side = side_of(&a, &h)?;
                let reveal = a.bool("reveal")?;
                let parts = cx.d.traffic.exchange_parts(&h.id).map_err(proxy_err)?;
                // Scripts get credential headers as recorded, direct calls only with `reveal`
                // (audited); vault values (and what scripts sent of them) stay masked everywhere
                // unless the session reveals them: reading one back is a `vault.reveal`, audited.
                if reveal && !cx.exec {
                    super::vault::audit_reveal(&cx, &Handle::exchange(&h.id));
                }
                let raw_script = (cx.exec || reveal) && !cx.s.reveal_never();
                let head = masked(
                    &cx,
                    message_head(
                        match side {
                            BodySide::Req => parts.req_head,
                            BodySide::Resp => parts.resp_head,
                        },
                        raw_script,
                    ),
                );
                let body = cx.d.traffic.read_body(&h.id, side, true, 0, MESSAGE_BODY).map_err(proxy_err)?;
                let body_text = masked(&cx, String::from_utf8_lossy(&body.data).into_owned());
                Ok(json!({
                    "id": h.id,
                    "part": if side == BodySide::Req { "req" } else { "resp" },
                    "status": if side == BodySide::Resp { status_of(&head) } else { 0 },
                    "headers": headers_of(&head),
                    "head": head,
                    "body": body_text,
                    "body_total": body.total,
                    "truncated": (body.data.len() as u64) < body.total,
                    "binary": body.binary,
                }))
            })
        },
    );

    r.register(
        FnDesc::new("history.request", Effect::Reads)
            .doc("An exchange's request as an editable Request {method, url, headers, body, body_base64?, parent} (Host is taken from the URL when sent; Content-Length and Transfer-Encoding are left out: the sender frames the body; a body that is not UTF-8 text is base64 with body_base64: true). Credential headers as recorded in scripts, redacted when called directly (CLI/MCP); a field holding a vault value is sent as recorded and reads back masked.")
            .arg("id", "string", "exchange id or handle")
            .returns("Request"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.request", &v);
                let h = ex_id(&a, "id")?;
                let parts = cx.d.traffic.exchange_parts(&h.id).map_err(proxy_err)?;
                // As `history.message`: credential headers raw for scripts. A field holding a
                // vault value is a Secret for scripts (replayed as recorded, read masked) and
                // masked text for direct calls.
                let raw_script = cx.exec && !cx.s.reveal_never();
                let headers: Vec<Value> = headers_of(&message_head(parts.req_head.clone(), raw_script))
                    .into_iter()
                    .filter(|h| h[0].as_str().is_some_and(super::http::replayed_header))
                    .map(|h| {
                        let v = h[1].as_str().unwrap_or_default().to_owned();
                        json!([h[0], script_text(&cx, v)])
                    })
                    .collect();
                let body = cx.d.traffic.read_body(&h.id, BodySide::Req, false, 0, 0).map_err(proxy_err)?;
                let mut out = json!({
                    "method": parts.meta.method,
                    "url": script_text(&cx, parts.meta.url.clone()),
                    "headers": headers,
                    "parent": h.id,
                    "recorded": true,
                });
                match String::from_utf8(body.data) {
                    Ok(text) => out["body"] = script_text(&cx, text),
                    Err(e) => {
                        use base64::Engine as _;
                        out["body"] = json!(base64::engine::general_purpose::STANDARD.encode(e.as_bytes()));
                        out["body_base64"] = json!(true);
                    }
                }
                Ok(out)
            })
        },
    );

    r.register(
        FnDesc::new("history.body", Effect::Reads)
            .doc("A byte range of a body (content-decoded unless raw): {data, offset, total, binary}.")
            .arg("id", "string", "exchange id or handle")
            .returns("map")
            .opts(&[
                ("part", "string", "req or resp (default resp)"),
                ("range", "string", "A:B"),
                ("raw", "bool", "do not undo Content-Encoding"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.body", &v);
                let h = ex_id(&a, "id")?;
                let side = side_of(&a, &h)?;
                let (off, len) = match a.str("range") {
                    Some(r) => parse_range(&r).ok_or_else(|| CallError::usage("range must be A:B"))?,
                    None => h.range.unwrap_or((0, MESSAGE_BODY)),
                };
                let b = read_body_masked(&cx, &h.id, side, !a.bool("raw")?, off, if len == 0 { MESSAGE_BODY } else { len.min(GREP_BODY) })?;
                Ok(json!({"data": String::from_utf8_lossy(&b.data), "offset": b.offset, "total": b.total, "binary": b.binary}))
            })
        },
    );

    r.register(
        FnDesc::new("history.search", Effect::Reads)
            .doc("Search URLs, heads and decoded bodies, newest first, returning rows with a snippet around the first match (meta {scanned, matched, next}; up to 5000 rows scanned per call). `text` is a case-insensitive literal, `regex` a Rust regex. Credentials are redacted for direct calls and vault values masked for everyone; `reveal` (audited) searches the unredacted full-text index instead (meta {total, next}).")
            .opt_arg("text", "string", "at least 3 characters (optional with regex)")
            .returns("Page")
            .opts(&[
                ("in", "string", "req, resp or any (default any): where the snippet (or regex match) comes from"),
                ("regex", "string", "Rust regex over url, headers and decoded body"),
                ("since", "string", "unix seconds or an age like 10m"),
                ("until", "string", "unix seconds or an age like 10m; upper time bound"),
                ("limit", "int", "rows (default 20)"),
                ("cursor", "string", "meta.next of the previous page"),
                ("scope", "string", "in (default view), out or all"),
                ("reveal", "bool", "search unredacted credential headers (audited)"),
            ])
            .enum_values("in", SIDES)
            .enum_values("scope", SCOPES)
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.search", &v);
                let re = regex_opt(&a)?;
                let text = a.str_or("text", "");
                if re.is_none() && text.is_empty() {
                    return Err(CallError::usage("search needs text or regex"));
                }
                if !text.is_empty() && text.chars().count() < 3 {
                    return Err(CallError::usage("search text needs at least 3 characters"));
                }
                let (since, until) = time_bounds(&a)?;
                let q = PageQuery {
                    body: text.clone(),
                    since,
                    until,
                    scope: scope_of(&cx, &a)?,
                    ..PageQuery::default()
                };
                let limit = usize::try_from(a.i64_or("limit", 20)?.clamp(1, 200)).unwrap_or(20);
                if let Some(re) = re {
                    return regex_page(&cx, &a, &q, &re, limit);
                }
                let reveal = a.bool("reveal")?;
                if !reveal {
                    // The FTS index holds credentials and vault values unredacted: any use of it
                    // (counts, cursors, how far a page reaches) answers a guess. Without `reveal`
                    // a search scans the newest rows' view instead, as `regex` does (credentials
                    // redacted for direct calls, vault values masked for everyone).
                    let re = literal_regex(&text)?;
                    let q = PageQuery { body: String::new(), ..q };
                    return regex_page(&cx, &a, &q, &re, limit);
                }
                if reveal && !cx.exec {
                    super::vault::audit_reveal(&cx, "history.search");
                }
                // `reveal` (audited; refused under vault.reveal=never): the index answers.
                let where_ = a.str_or("in", "any");
                let sides: &[BodySide] = match where_.as_str() {
                    "req" => &[BodySide::Req],
                    "resp" => &[BodySide::Resp],
                    _ => &[BodySide::Resp, BodySide::Req],
                };
                let page = cx.d.traffic.list(&q, a.str("cursor").as_deref(), limit).map_err(proxy_err)?;
                let mut items = Vec::with_capacity(page.rows.len());
                for m in &page.rows {
                    let mut r = row(m);
                    let mut found = None;
                    for side in sides {
                        if let Ok(b) = cx.d.traffic.read_body(&m.id, *side, true, 0, MESSAGE_BODY)
                            && let Some(s) = snippet(&String::from_utf8_lossy(&b.data), &text)
                        {
                            found = Some((side, s));
                            break;
                        }
                    }
                    if found.is_none()
                        && let Ok(p) = cx.d.traffic.exchange_parts(&m.id)
                    {
                        if where_ != "resp" {
                            found = snippet(&p.req_head, &text).map(|s| (&BodySide::Req, s));
                        }
                        if found.is_none() && where_ != "req" {
                            found = snippet(&p.resp_head, &text).map(|s| (&BodySide::Resp, s));
                        }
                    }
                    if let Some((side, s)) = found {
                        r["in"] = json!(if *side == BodySide::Req { "req" } else { "resp" });
                        r["snip"] = json!(kage_view::one_line(&s, 400));
                    }
                    items.push(r);
                }
                with_annotations(&cx.d.state.conn(), &mut items)?;
                Ok(json!({"items": items, "meta": meta_json(&page)}))
            })
        },
    );

    r.register(
        FnDesc::new("history.query", Effect::Reads)
            .doc("Which of these exchanges match query q (the desktop's server-side check for header/body terms). q is the history.ls query language; credential headers are redacted and vault values masked first unless reveal. Returns {items: [matched ids], meta: {checked, missing}}.")
            .example(r#"history.query(["1765000000-12"], "resp:\"token\" OR status:500")"#)
            .arg("ids", "array", "exchange ids or handles (at most 500)")
            .arg("q", "string", "query, as history.ls q")
            .opts(&[
                ("q_opts", "map", "{regex, case, negative, deep}: how bare words in q match"),
                ("reveal", "bool", "match unredacted credential headers (audited)"),
            ])
            .escalates("reveal", Effect::Mutates)
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.query", &v);
                let query = parse_query(&a, &a.str_or("q", ""))?;
                let raw = a.strings("ids");
                if raw.len() > MATCH_IDS {
                    return Err(CallError::usage(format!("at most {MATCH_IDS} ids per call")));
                }
                let ids = raw
                    .iter()
                    .map(|r| {
                        Handle::id_of(r, Kind::Exchange)
                            .map(|h| h.id)
                            .map_err(|e| CallError::usage(e.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let reveal = a.bool("reveal")?;
                if reveal && !query.deep().is_empty() && !cx.exec {
                    super::vault::audit_reveal(&cx, "history.query");
                }
                let redact = !reveal && (!cx.exec || cx.s.reveal_never());
                let pairs = (!reveal && !cx.s.reveal_always()).then(|| cx.d.mask_pairs(&cx.s));
                let traffic = &cx.d.traffic;
                let (items, missing) = query_ids(traffic, &cx.d.state, &ids, &query, &mut |m, d| {
                    deep_hit(traffic, m, d, redact, pairs.as_deref())
                })?;
                Ok(json!({"items": items, "meta": {"checked": ids.len() - missing, "missing": missing}}))
            })
        },
    );

    r.register(
        FnDesc::new("history.match", Effect::Reads)
            .doc("Which of the given exchanges a Rhai flow filter returns true for: the `f` of icpt.on and tap.add (f.method, f.url, f.host, f.path, f.query, f.status, f.content_type, f.origin, f.tag, f.req_headers, f.resp_headers; f.req_body/f.resp_body read only when the source mentions them). Credential headers are redacted and vault values masked first. Returns {items: [matched ids], meta: {checked, missing, errors, error}}.")
            .example("history.match(\"f.status >= 500\", [\"1765000000-12\"])")
            .arg("filter", "string", "Rhai expression or fn filter(f)")
            .arg("ids", "array", "exchange ids or handles (at most 500)")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.match", &v);
                let filter = Filter::compile(&a.req_str("filter")?).map_err(|e| {
                    CallError::usage(format!("filter: {e}")).with_hint(
                        "a Rhai expression over `f`, e.g. f.status >= 500 && f.path.starts_with(\"/api/\")",
                    )
                })?;
                let ids = a.strings("ids");
                if ids.len() > MATCH_IDS {
                    return Err(CallError::usage(format!("at most {MATCH_IDS} ids per call")));
                }
                let redact = !cx.exec || cx.s.reveal_never();
                let pairs = (!cx.s.reveal_always()).then(|| cx.d.mask_pairs(&cx.s));
                let pairs = pairs.as_deref();
                let bodies = filter.reads_bodies();
                let (mut items, mut missing, mut errors, mut error) = (Vec::new(), 0usize, 0usize, None);
                for raw in &ids {
                    let id = Handle::id_of(raw, Kind::Exchange)
                        .map_err(|e| CallError::usage(e.to_string()))?
                        .id;
                    let Ok(parts) = cx.d.traffic.exchange_parts(&id) else {
                        missing += 1;
                        continue;
                    };
                    let head = |h: &str| {
                        let h = if redact { kage_view::redact_head(h) } else { h.to_owned() };
                        super::tap::pairs(&mask_cow(&h, pairs))
                    };
                    let (req_headers, resp_headers) = (head(&parts.req_head), head(&parts.resp_head));
                    let body = |side| {
                        if !bodies {
                            return Vec::new();
                        }
                        let data = cx
                            .d
                            .traffic
                            .read_body(&id, side, true, 0, MATCH_BODY)
                            .map(|b| b.data)
                            .unwrap_or_default();
                        match pairs {
                            Some(p) if !p.is_empty() => crate::daemon::mask_bytes(&data, p),
                            _ => data,
                        }
                    };
                    let (req_body, resp_body) = (body(BodySide::Req), body(BodySide::Resp));
                    let m = &parts.meta;
                    let url = mask_cow(&m.url, pairs);
                    let input = FilterInput {
                        phase: "response",
                        tag: &m.tag,
                        origin: &m.origin,
                        method: &m.method,
                        url: &url,
                        req_headers: &req_headers,
                        req_body: &req_body,
                        status: i64::from(m.status),
                        resp_headers: &resp_headers,
                        resp_body: &resp_body,
                        ws: None,
                    };
                    match filter.matches(&input, Some(Instant::now() + MATCH_BUDGET)) {
                        Ok(true) => items.push(id),
                        Ok(false) => {}
                        Err(e) => {
                            errors += 1;
                            error.get_or_insert_with(|| e.to_string());
                        }
                    }
                }
                Ok(json!({"items": items, "meta": {"checked": ids.len() - missing, "missing": missing, "errors": errors, "error": error}}))
            })
        },
    );

    r.register(
        FnDesc::new("history.map", Effect::Reads)
            .doc("Site map: hosts, directories and endpoints (URL templates) with methods, statuses, parameter names and counts. Intruder and authz probes are left out; out-of-scope hosts are hidden by the scope view.")
            .returns("map")
            .opts(&[
                ("host", "string", "host substring"),
                ("prefix", "string", "path prefix of directories/endpoints"),
                ("scope", "string", "in (default view), out or all"),
            ])
            .enum_values("scope", SCOPES),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.map", &v);
                let view = scope_of(&cx, &a)?;
                // Filtered by the per-exchange scope index: a rule's scheme, port and path
                // apply to each recorded request as the history list applies them.
                let map = cx
                    .d
                    .traffic
                    .sitemap(&SiteMapQuery {
                        host: a.str_or("host", ""),
                        scope: view,
                        ..SiteMapQuery::default()
                    })
                    .map_err(proxy_err)?;
                let prefix = a.str_or("prefix", "");
                let mut nodes = Vec::new();
                for n in map.nodes {
                    if !prefix.is_empty() && n.kind != "host" && !n.path.starts_with(&prefix) {
                        continue;
                    }
                    let mut o = json!({"k": n.kind, "key": n.key, "n": n.count});
                    if !n.methods.is_empty() {
                        o["m"] = json!(n.methods);
                    }
                    if !n.statuses.is_empty() {
                        o["s"] = json!(n.statuses);
                    }
                    if !n.params.is_empty() {
                        o["p"] = json!(n.params);
                    }
                    nodes.push(o);
                }
                let scope = if cx.d.scope.rules().has_includes() { view.as_str() } else { "unset" };
                Ok(json!({"nodes": nodes, "meta": {"truncated": map.truncated, "hidden": map.hidden_hosts.len(), "hidden_hosts": map.hidden_hosts.iter().take(5).collect::<Vec<_>>(), "scope": scope}}))
            })
        },
    );

    r.register(
        FnDesc::new("out.read", Effect::Reads)
            .doc("A spilled exec result (kage://out/<n>), optionally a byte range.")
            .arg("id", "string", "out id or kage://out/ handle")
            .returns("map")
            .opts(&[("range", "string", "A:B")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("out.read", &v);
                let raw = a.req_str("id")?;
                let h = Handle::id_of(&raw, Kind::Output).map_err(|e| CallError::usage(e.to_string()))?;
                if !h.id.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(CallError::usage("bad out id"));
                }
                let out_dir = cx.d.paths.dir.join("out");
                let owner_path = out_dir.join(format!("{}.owner", h.id));
                // The owner (first line) and its ancestors when it spilled; an unreadable owner
                // file shows nothing.
                let owners = std::fs::read_to_string(&owner_path)
                    .map_err(|_| CallError::not_found(format!("no output {}", h)))?;
                let mut lines = owners.lines().map(str::trim);
                let owner = lines.next().unwrap_or_default();
                let allowed = owner == cx.s.id
                    || (!cx.s.ro
                        && (lines.any(|p| p == cx.s.id)
                            || cx.d.sessions.is_ancestor(&cx.s.id, owner)));
                if !allowed {
                    return Err(CallError::not_found(format!("no output {}", h)));
                }
                let path = out_dir.join(format!("{}.json", h.id));
                let text = std::fs::read(&path).map_err(|_| CallError::not_found(format!("no output {}", h)))?;
                let (off, len) = match a.str("range") {
                    Some(r) => parse_range(&r).ok_or_else(|| CallError::usage("range must be A:B"))?,
                    None => h.range.unwrap_or((0, 16 * 1024)),
                };
                let off = usize::try_from(off).unwrap_or(usize::MAX).min(text.len());
                let end = if len == 0 { text.len() } else { off.saturating_add(usize::try_from(len).unwrap_or(usize::MAX)).min(text.len()) };
                Ok(json!({"text": String::from_utf8_lossy(&text[off..end]), "offset": off, "total": text.len()}))
            })
        },
    );
}

/// A recorded head as a direct (CLI/MCP) call sees it: credential headers redacted; scripts
/// (`exec`) get it as recorded.
fn message_head(head: String, exec: bool) -> String {
    if exec {
        head
    } else {
        kage_view::redact_head(&head)
    }
}

/// `text` with vault values (and values this session sent) masked, unless the session
/// reveals them (`vault.reveal=always`). Scripts see history this way too, so a script cannot
/// transform a vault value it was never given.
fn masked(cx: &Cx, text: String) -> String {
    if cx.s.reveal_always() {
        text
    } else {
        crate::daemon::mask_text(&text, &cx.d.mask_pairs(&cx.s))
    }
}

/// `text` for the caller: unchanged when it holds no vault value (or the session reveals
/// them); else, for a script, a Secret that is sent as recorded and reads back masked, and
/// for a direct call the masked text.
fn script_text(cx: &Cx, text: String) -> Value {
    if cx.s.reveal_always() {
        return json!(text);
    }
    let m = crate::daemon::mask_text(&text, &cx.d.mask_pairs(&cx.s));
    if m == text {
        json!(text)
    } else if cx.exec {
        json!({"$secret": {"masked": m, "value": text, "ref": ""}})
    } else {
        json!(m)
    }
}

/// [`Traffic::read_body`] of `len` bytes at `off` with vault values masked before the window
/// is cut (see [`crate::daemon::mask_window`]), unless the session reveals them.
fn read_body_masked(
    cx: &Cx,
    id: &str,
    side: BodySide,
    decode: bool,
    off: u64,
    len: u64,
) -> Result<kage_proxy::BodyRead, CallError> {
    if cx.s.reveal_always() {
        return cx
            .d
            .traffic
            .read_body(id, side, decode, off, len)
            .map_err(proxy_err);
    }
    let pairs = cx.d.mask_pairs(&cx.s);
    let margin = crate::daemon::mask_margin(&pairs) as u64;
    let ext_off = off.saturating_sub(margin);
    let mut ext =
        cx.d.traffic
            .read_body(
                id,
                side,
                decode,
                ext_off,
                len.saturating_add(off - ext_off).saturating_add(margin),
            )
            .map_err(proxy_err)?;
    let lo = usize::try_from(off.saturating_sub(ext.offset)).unwrap_or(usize::MAX);
    let hi = lo.saturating_add(usize::try_from(len).unwrap_or(usize::MAX));
    ext.data = crate::daemon::mask_window(&ext.data, lo, hi, &pairs);
    ext.offset = ext.offset.saturating_add(lo as u64).min(ext.total.max(off));
    Ok(ext)
}

/// The `range` window of a decoded view's text: `(offset, bytes)`; `len == 0` means to the end.
fn view_window(mut text: Vec<u8>, range: Option<(u64, u64)>) -> (u64, Vec<u8>) {
    let Some((off, len)) = range else {
        return (0, text);
    };
    let total = text.len();
    let start = usize::try_from(off).unwrap_or(usize::MAX).min(total);
    let end = if len == 0 {
        total
    } else {
        usize::try_from(off.saturating_add(len))
            .unwrap_or(usize::MAX)
            .min(total)
    };
    text.truncate(end);
    text.drain(..start);
    (start as u64, text)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use kage_proxy::{RawExchange, TrafficOptions};

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("kage-history-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        d
    }

    fn state(name: &str) -> StateDb {
        StateDb::open(&tmp(name).join("state.sqlite")).expect("open state")
    }

    fn annotate(v: Value) -> Result<Annotate, CallError> {
        Annotate::parse(&Args::new("history.annotate", &v))
    }

    fn usage_of<T: std::fmt::Debug>(r: Result<T, CallError>) -> String {
        let e = r.expect_err("a usage error");
        assert_eq!(e.code, "usage", "{e:?}");
        e.message
    }

    fn rows(c: &Connection, ids: &[&str]) -> Vec<Value> {
        let mut r: Vec<Value> = ids.iter().map(|id| json!({"id": id})).collect();
        with_annotations(c, &mut r).expect("annotations");
        r
    }

    #[test]
    fn history_annotate_takes_ids_and_a_field() {
        let x =
            annotate(json!({"ids": ["1-1", "kage://ex/1-2", "1-1"], "hl": "red"})).expect("valid");
        assert_eq!(
            x,
            Annotate {
                ids: vec!["1-1".to_owned(), "1-2".to_owned()],
                hl: Some("red".to_owned()),
                note: None
            },
            "handles resolve and duplicates collapse"
        );
        let x = annotate(json!({"ids": "1-1", "hl": "", "note": ""})).expect("clears");
        assert_eq!((x.hl.as_deref(), x.note.as_deref()), (Some(""), Some("")));
        let max = vec!["1-1"; ANNOTATE_IDS];
        annotate(json!({"ids": max, "note": "x".repeat(NOTE_CHARS)})).expect("at the caps");
    }

    #[test]
    fn history_annotate_refuses_bad_calls() {
        let over = vec!["1-1"; ANNOTATE_IDS + 1];
        for (v, why) in [
            (json!({"ids": [], "hl": "red"}), "1 to 10000"),
            (json!({"ids": over, "hl": "red"}), "1 to 10000"),
            (json!({"ids": ["1-1"]}), "pass hl or note"),
            (json!({"ids": ["1-1"], "hl": null}), "pass hl or note"),
            (
                json!({"ids": ["1-1"], "hl": "magenta"}),
                "hl must be one of",
            ),
            (
                json!({"ids": ["1-1"], "note": "é".repeat(NOTE_CHARS + 1)}),
                "longer than 4096",
            ),
            (json!({"ids": ["kage://job/1"], "hl": "red"}), ""),
        ] {
            let msg = usage_of(annotate(v.clone()));
            assert!(msg.contains(why), "{v}: {msg}");
        }
    }

    #[test]
    fn history_annotations_round_trip_and_clear() {
        let s = state("annotate");
        let c = s.conn();
        let both =
            annotate(json!({"ids": ["a", "b"], "hl": "red", "note": "idor?"})).expect("valid call");
        assert_eq!(both.write(&c, 1).expect("write"), 2);
        assert_eq!(
            rows(&c, &["a", "b", "c"]),
            [
                json!({"id": "a", "hl": "red", "note": "idor?"}),
                json!({"id": "b", "hl": "red", "note": "idor?"}),
                json!({"id": "c"}),
            ]
        );
        // Only the fields passed change.
        annotate(json!({"ids": ["a"], "hl": ""}))
            .expect("valid call")
            .write(&c, 2)
            .expect("clear hl");
        annotate(json!({"ids": ["b"], "note": "checked"}))
            .expect("valid call")
            .write(&c, 2)
            .expect("note");
        assert_eq!(
            rows(&c, &["a", "b"]),
            [
                json!({"id": "a", "note": "idor?"}),
                json!({"id": "b", "hl": "red", "note": "checked"}),
            ]
        );
        annotate(json!({"ids": ["a"], "note": ""}))
            .expect("valid call")
            .write(&c, 3)
            .expect("clear note");
        assert_eq!(rows(&c, &["a"]), [json!({"id": "a"})]);
        let left: i64 = c
            .query_row("SELECT COUNT(*) FROM annotations", [], |r| r.get(0))
            .expect("count");
        assert_eq!(left, 1, "a row with neither field is deleted");
        // Clearing an id never annotated leaves no row either.
        annotate(json!({"ids": ["z"], "hl": ""}))
            .expect("valid call")
            .write(&c, 4)
            .expect("clear z");
        assert_eq!(rows(&c, &["z"]), [json!({"id": "z"})]);
    }

    fn remove(v: Value) -> Result<Remove, CallError> {
        Remove::parse(&Args::new("history.rm", &v))
    }

    #[test]
    fn history_rm_takes_hosts_or_all() {
        assert_eq!(
            remove(json!({"hosts": [" A.test ", "b.test"]})).expect("hosts"),
            Remove::Hosts(vec!["a.test".to_owned(), "b.test".to_owned()])
        );
        assert_eq!(remove(json!({"all": true})).expect("all"), Remove::All);
        assert_eq!(
            remove(json!({"hosts": [], "all": "yes"})).expect("all"),
            Remove::All
        );
        for v in [
            json!({}),
            json!({"hosts": []}),
            json!({"hosts": [" "]}),
            json!({"all": false}),
            json!({"hosts": ["a.test"], "all": true}),
            json!({"hosts": ["a.test"], "ids": ["1-1"]}),
            json!({"ids": ["1-1"], "all": true}),
        ] {
            assert_eq!(usage_of(remove(v.clone())), "pass hosts, ids or all", "{v}");
        }
        assert_eq!(
            remove(json!({"hosts": ["::1", "10.0.0.1", "x_y.test"]}))
                .expect("ip hosts")
                .line(0),
            "hosts=::1,10.0.0.1,x_y.test n=0"
        );
        for bad in ["_vault", "_KAGED", ".git", "a/b", "..\\x", "a b"] {
            assert!(
                usage_of(remove(json!({"hosts": ["a.test", bad]}))).contains("not a host name"),
                "{bad}"
            );
        }
        let many: Vec<String> = (0..=MAX_RM_HOSTS).map(|i| format!("h{i}.test")).collect();
        assert!(usage_of(remove(json!({ "hosts": many }))).contains("at most"));
        assert_eq!(
            remove(json!({"ids": [" kage://ex/1-2 ", "1-3"]})).expect("ids"),
            Remove::Ids(vec!["1-2".to_owned(), "1-3".to_owned()])
        );
        let many: Vec<String> = (0..=MAX_RM_IDS).map(|i| format!("1-{i}")).collect();
        assert_eq!(
            usage_of(remove(json!({ "ids": many }))),
            "ids: at most 10000 at once"
        );
        assert_eq!(
            Remove::Ids(vec!["a".into(), "b".into()]).line(1),
            "ids=2 n=1"
        );
        assert_eq!(Remove::All.line(3), "all n=3");
        assert_eq!(
            Remove::Hosts(vec!["a.test".to_owned(), "b.test".to_owned()]).line(2),
            "hosts=a.test,b.test n=2"
        );
    }

    #[test]
    fn history_rm_deletes_hosts_then_everything() {
        let dir = tmp("rm");
        let tr = Traffic::open(dir.join("traffic"), TrafficOptions::new("")).expect("open traffic");
        let rec = |url: &str| {
            tr.record_raw(RawExchange {
                method: "GET".into(),
                url: url.into(),
                status: 200,
                response_body: b"ok".to_vec(),
                ..RawExchange::default()
            })
            .expect("record")
        };
        let a = rec("https://a.test/1");
        rec("https://a.test:8443/2");
        rec("https://sub.a.test/3");
        rec("https://b.test/4");
        let s = StateDb::open(&dir.join("state.sqlite")).expect("open state");
        annotate(json!({"ids": [a], "hl": "red"}))
            .expect("valid call")
            .write(&s.conn(), 1)
            .expect("annotate");

        let b = rec("https://b.test/5");
        annotate(json!({"ids": [b], "note": "x"}))
            .expect("valid call")
            .write(&s.conn(), 1)
            .expect("annotate");
        let by_id = Remove::Ids(vec![b.clone(), b.clone(), "9-9".to_owned()]);
        assert_eq!(
            by_id.run(&tr, &s).expect("rm ids"),
            1,
            "duplicates and unknown ids skipped"
        );
        assert_eq!(
            rows(&s.conn(), &[b.as_str()]),
            [json!({"id": b})],
            "its annotation went too"
        );
        let hosts = remove(json!({"hosts": ["A.TEST"]})).expect("hosts");
        assert_eq!(
            hosts.run(&tr, &s).expect("rm hosts"),
            2,
            "exact host, any port"
        );
        assert_eq!(tr.count().expect("count"), 2, "sub.a.test and b.test stay");
        assert_eq!(hosts.run(&tr, &s).expect("again"), 0);

        assert_eq!(Remove::All.run(&tr, &s).expect("rm all"), 2);
        assert_eq!(tr.count().expect("count"), 0);
        assert_eq!(
            rows(&s.conn(), &[a.as_str()]),
            [json!({"id": a})],
            "annotations go with all"
        );
        tr.close().expect("close");
    }

    fn args_of(v: &Value) -> Args<'_> {
        Args::new("history.ls", v)
    }

    #[test]
    fn q_conflicts_with_text() {
        for v in [
            json!({"q": "host:a", "text": "x"}),
            json!({"q": "", "body": "x"}),
            json!({"hl": "red", "regex": "a"}),
        ] {
            assert!(
                usage_of(query_text(&args_of(&v))).starts_with("q replaces text, body and regex"),
                "{v}"
            );
        }
        assert_eq!(
            query_text(&args_of(
                &json!({"q": "a OR b", "hl": "red", "note": "any"})
            ))
            .expect("valid"),
            Some("(a OR b) hl:red note:any".to_owned())
        );
        assert_eq!(
            query_text(&args_of(&json!({"note": "to do"}))).expect("valid"),
            Some(" note:\"to do\"".to_owned())
        );
        assert_eq!(
            query_text(&args_of(&json!({"q": ""}))).expect("valid"),
            Some(String::new())
        );
        assert_eq!(
            query_text(&args_of(&json!({"text": "x"}))).expect("valid"),
            None
        );
        assert!(usage_of(query_text(&args_of(&json!({"note": "a\"b"})))).contains("double quote"));
        assert!(usage_of(text_opts(&args_of(&json!({"q_opts": "x"})))).contains("q_opts"));
        let o =
            text_opts(&args_of(&json!({"q_opts": {"regex": true, "deep": "yes"}}))).expect("opts");
        assert!(o.regex && o.deep && !o.case && !o.negative);
    }

    /// Three exchanges: a GET with a needle in its response, a POST and a 404.
    fn query_fixture(name: &str) -> (Arc<Traffic>, StateDb, [String; 3]) {
        let dir = tmp(name);
        let tr = Traffic::open(dir.join("traffic"), TrafficOptions::new("")).expect("open traffic");
        let rec = |method: &str, url: &str, status: i32, body: &[u8]| {
            tr.record_raw(RawExchange {
                method: method.into(),
                url: url.into(),
                status,
                response_headers: vec![("Content-Type".into(), "text/plain".into())],
                response_body: body.to_vec(),
                ..RawExchange::default()
            })
            .expect("record")
        };
        let a = rec("GET", "https://a.test/1", 200, b"the needle is here");
        let b = rec("POST", "https://b.test/2", 200, b"nothing");
        let c = rec("GET", "https://c.test/3", 404, b"missing");
        let s = StateDb::open(&dir.join("state.sqlite")).expect("open state");
        (tr, s, [a, b, c])
    }

    fn scan_ids(tr: &Traffic, s: &StateDb, q: &str) -> Vec<String> {
        let query = kage_query::Query::parse(q, kage_query::TextOpts::default()).expect("query");
        let scan = query_scan(
            tr,
            s,
            &PageQuery::default(),
            &query,
            None,
            50,
            &mut |m, d| deep_hit(tr, m, d, true, None),
        )
        .expect("scan");
        assert!(scan.next.is_none(), "the scan reaches the end");
        let mut ids: Vec<String> = scan
            .items
            .iter()
            .map(|r| r["id"].as_str().expect("id").to_owned())
            .collect();
        ids.sort();
        ids
    }

    #[test]
    fn query_page_filters_metadata_annotations_and_bodies() {
        let (tr, s, [a, b, c]) = query_fixture("query-page");
        annotate(json!({"ids": [a.clone()], "hl": "red", "note": "look"}))
            .expect("valid call")
            .write(&s.conn(), 1)
            .expect("annotate");
        let sorted = |mut v: Vec<String>| {
            v.sort();
            v
        };
        assert_eq!(scan_ids(&tr, &s, "hl:red"), std::slice::from_ref(&a));
        assert_eq!(scan_ids(&tr, &s, "note:any"), std::slice::from_ref(&a));
        assert_eq!(
            scan_ids(&tr, &s, "hl:none"),
            sorted(vec![b.clone(), c.clone()])
        );
        assert_eq!(scan_ids(&tr, &s, "resp:needle"), std::slice::from_ref(&a));
        assert_eq!(
            scan_ids(&tr, &s, "-resp:needle method:GET"),
            std::slice::from_ref(&c)
        );
        assert_eq!(
            scan_ids(&tr, &s, "method:POST OR status:404"),
            sorted(vec![b.clone(), c.clone()])
        );
        assert_eq!(scan_ids(&tr, &s, ""), sorted(vec![a.clone(), b, c]));
        let query = kage_query::Query::parse("", kage_query::TextOpts::default()).expect("query");
        let page = query_scan(
            &tr,
            &s,
            &PageQuery::default(),
            &query,
            None,
            1,
            &mut |_, _| false,
        )
        .expect("scan");
        assert_eq!(page.items.len(), 1);
        assert_eq!(
            page.items[0]["hl"],
            Value::Null,
            "the newest row is not annotated"
        );
        assert!(page.next.is_some(), "a full page leaves a cursor");
        assert_eq!(scan_ids(&tr, &s, &format!("id:{a}")), [a]);
        tr.close().expect("close");
    }

    #[test]
    fn history_query_returns_matching_ids() {
        let (tr, s, [a, b, c]) = query_fixture("query-ids");
        let query =
            kage_query::Query::parse("resp:needle OR status:404", kage_query::TextOpts::default())
                .expect("query");
        let ids = [a.clone(), b, c.clone(), "1-404".to_owned()];
        let (items, missing) = query_ids(&tr, &s, &ids, &query, &mut |m, d| {
            deep_hit(&tr, m, d, true, None)
        })
        .expect("query");
        assert_eq!(items, [a, c]);
        assert_eq!(missing, 1);
        tr.close().expect("close");
    }

    #[test]
    fn event_rows_match_listed_rows() {
        let m = ExchangeMeta {
            id: "1-1".into(),
            ts: 5,
            host: "a.test".into(),
            method: "POST".into(),
            url: "https://a.test/x".into(),
            status: 201,
            content_type: "text/plain".into(),
            resp_len: 7,
            rewritten: true,
            origin: "proxy".into(),
            tag: "t".into(),
            parent_id: "0-1".into(),
            ..ExchangeMeta::default()
        };
        let ev = kage_proxy::ExchangeEvent {
            id: m.id.clone(),
            ts: m.ts,
            host: m.host.clone(),
            method: m.method.clone(),
            url: m.url.clone(),
            status: m.status,
            content_type: m.content_type.clone(),
            resp_len: 7,
            rewritten: true,
            origin: m.origin.clone(),
            tag: m.tag.clone(),
            parent_id: m.parent_id.clone(),
            ..kage_proxy::ExchangeEvent::default()
        };
        assert_eq!(event_row(&ev), row(&m));
        let marked = kage_proxy::ExchangeEvent {
            hl: "red".into(),
            note: "n".into(),
            ..ev
        };
        let mut want = row(&m);
        annotate_row(&mut want, "red", "n");
        assert_eq!(event_row(&marked), want);
    }

    #[test]
    fn view_window_pages_decoded_text() {
        let t = || b"0123456789".to_vec();
        assert_eq!(view_window(t(), Some((4, 3))), (4, b"456".to_vec()));
        assert_eq!(view_window(t(), Some((4, 0))), (4, b"456789".to_vec()));
        assert_eq!(view_window(t(), Some((20, 0))), (10, Vec::new()));
        assert_eq!(view_window(t(), None), (0, t()));
    }

    #[test]
    fn direct_message_head_is_redacted() {
        let head = "HTTP/1.1 200\nSet-Cookie: sid=AbC123secretvalue\nX-A: 1".to_owned();
        let out = message_head(head.clone(), false);
        assert!(!out.contains("secretvalue"), "{out}");
        assert_eq!(headers_of(&out)[1], json!(["X-A", "1"]));
        assert_eq!(message_head(head.clone(), true), head);
    }

    #[test]
    fn snippets_find_the_match_when_lowercasing_changes_lengths() {
        let grows = format!("{} token here {}", "İ".repeat(100), "x".repeat(100));
        let s = snippet(&grows, "TOKEN").expect("found");
        assert!(s.contains("token here"), "{s}");
        let shrinks = format!("{} token here {}", "\u{212A}".repeat(100), "x".repeat(100));
        let s = snippet(&shrinks, "TOKEN").expect("found");
        assert!(s.contains("token here"), "{s}");
        assert_eq!(find_ci("abc", ""), Some((0, 0)));
        assert_eq!(find_ci("xİy", "i̇"), Some((1, 3)));
        assert!(snippet("abc", "zz").is_none());
    }

    #[test]
    fn grpc_frames_render_their_messages() {
        // Field 1, length-delimited "hi".
        let msg = [0x0a, 0x02, b'h', b'i'];
        let body = kage_api::grpc::frame::encode_frames(&[msg.to_vec()]);
        let (name, text) =
            structured_view("application/grpc", &body, true, None, None).expect("a gRPC view");
        assert_eq!(name, "grpc");
        assert!(text.contains("// message 0"), "{text}");
        assert!(text.contains("\"hi\""), "{text}");
    }

    #[test]
    fn grpc_gzip_frames_render_their_messages() {
        use kage_api::grpc::frame::{Compression, encode_frames_with};
        let msg = [0x0a, 0x02, b'h', b'i'];
        let body = encode_frames_with(&[msg.to_vec()], Compression::Gzip).expect("gzip frame");
        let head = "HTTP/2 200\r\ncontent-type: application/grpc\r\nGRPC-Encoding: gzip\r\n";
        let encoding = message_encoding(head, "application/grpc");
        assert_eq!(encoding.as_deref(), Some("gzip"));
        let (name, text) =
            structured_view("application/grpc", &body, true, None, encoding.as_deref())
                .expect("a gRPC view");
        assert_eq!(name, "grpc");
        assert!(text.contains("\"hi\""), "{text}");
        assert!(structured_view("application/grpc", &body, true, None, None).is_none());
    }

    #[test]
    fn msgpack_map_renders_as_json() {
        let body = [0x81, 0xa1, b'a', 0x01];
        let (name, text) = structured_view("application/msgpack", &body, true, None, None)
            .expect("a msgpack view");
        assert_eq!(name, "msgpack");
        assert!(text.contains("\"a\": 1"), "{text}");
    }

    #[test]
    fn undecodable_or_partial_bodies_have_no_view() {
        // An array of two holding one element.
        assert!(structured_view("application/msgpack", &[0x92, 0x01], true, None, None).is_none());
        assert!(structured_view("application/msgpack", &[0x81, 0xa1], false, None, None).is_none());
        assert!(structured_view("text/html", b"<p>", true, None, None).is_none());
    }
}

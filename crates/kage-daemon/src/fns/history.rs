//! `history.*`: the read path over recorded traffic, the operator's annotations on it
//! (highlight colour, note) and deleting it.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use kage_api::grpc::view::{has_structured_view, message_encoding, schema_type, structured_view};
use kage_hook::{Filter, FilterInput};
use kage_proxy::{
    ANNOTATED_IDS, Annotations, BodySide, EditedBy, Edits, ExchangeMeta, GroupBy, MASK, PageQuery,
    QueryError, QueryRow, RowFilter, ScopeFilter, SearchView, Selection, SiteMapQuery, Top,
    Traffic, Version, mask_text,
};
use kage_query::Sides;
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{
    ExchangeView, Handle, HeadersMode, Kind, PartView, ViewOptions, parse_range, render_exchange,
};
use rusqlite::{Connection, params};
use serde_json::{Map, Value, json};

use super::blocking;
use crate::daemon::Cx;
use crate::state::{StateDb, db_err};
use crate::util::{exchange_err, now, parse_since, proxy_err};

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
    for (k, sides) in [
        ("edited", m.edited),
        ("dropped", m.dropped),
        ("original_only", m.original_only),
        ("masked", m.masked),
    ] {
        if !sides.is_empty() {
            o.insert(k.into(), json!(sides));
        }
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
    for (k, sides) in [("edited", ev.edited), ("dropped", ev.dropped)] {
        if !sides.is_empty() {
            o.insert(k.into(), json!(sides));
        }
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
    let h = Handle::id_of(&raw, Kind::Exchange).map_err(|e| {
        CallError::usage(e.to_string())
            .with_hint("pass an exchange id or kage://ex/<id> from kage ls")
    })?;
    if h.project.is_some() {
        return Err(CallError::usage(
            "project handles (kage://@proj/…) need `kage link` (read through that project's daemon)",
        )
        .with_hint("run kage link, or pass a local exchange id from kage ls"));
    }
    Ok(h)
}

/// What the `version` option of an exchange read takes.
pub(crate) const VERSIONS: &[&str] = &["wire", "original", "edited"];
/// The doc of that option.
pub(crate) const VERSION_DOC: &str = "wire (default: sent to server / received from server), original (before edits: as client sent) or edited (after edits: as client got)";

/// The version `a.version` names, else the one its exchange handle `h` does.
pub(crate) fn version_of(a: &Args<'_>, h: &Handle) -> Result<Version, CallError> {
    let named = a.str("version").or_else(|| h.version.clone());
    let named = named.unwrap_or_default();
    Version::parse(&named).ok_or_else(|| {
        CallError::usage(format!(
            "version must be wire, original or edited, got {named:?}"
        ))
        .with_hint("use wire, original or edited")
    })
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
        ))
        .with_hint("use one of those colors, or \"\" to clear"));
    }
    let note = a.get("note").map(|_| a.str_or("note", ""));
    if let Some(n) = &note
        && n.chars().count() > NOTE_CHARS
    {
        return Err(
            CallError::usage(format!("note is longer than {NOTE_CHARS} characters"))
                .with_hint("shorten note to at most 4096 characters"),
        );
    }
    if hl.is_none() && note.is_none() {
        return Err(CallError::usage("pass hl or note")
            .with_hint("e.g. hl: \"red\" and/or note: \"IDOR candidate\" (\"\" clears)"));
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
            ))
            .with_hint("pass 1 to 10000 exchange ids from kage ls"));
        }
        let mut seen = HashSet::with_capacity(raw.len());
        let mut ids = Vec::with_capacity(raw.len());
        for r in &raw {
            let id = Handle::id_of(r, Kind::Exchange)
                .map_err(|e| {
                    CallError::usage(e.to_string())
                        .with_hint("pass exchange ids or kage://ex/<id> from kage ls")
                })?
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

/// Annotation note filter evaluated directly against each row's `note` without `q` string
/// interpolation.
enum NoteFilter {
    /// Non-empty note (`note: "any"`).
    Any,
    /// Empty / absent note (`note: "none"`).
    None,
    /// Case-insensitive literal substring (from `note_contains`, or `note` other than `"any"`/`"none"`).
    Contains(String),
    /// Case-insensitive Rust regex (from `note_regex`).
    Regex(regex::Regex),
}

impl NoteFilter {
    fn matches(&self, note: &str) -> bool {
        match self {
            Self::Any => !note.is_empty(),
            Self::None => note.is_empty(),
            Self::Contains(needle) => !note.is_empty() && find_ci(note, needle).is_some(),
            Self::Regex(re) => !note.is_empty() && re.is_match(note),
        }
    }

    fn requires_note(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Zero or more note predicates from `note`, `note_contains`, and `note_regex`, AND-ed together.
#[derive(Default)]
struct NoteFilters(Vec<NoteFilter>);

impl NoteFilters {
    fn parse(a: &Args<'_>) -> Result<Self, CallError> {
        let mut filters = Vec::new();
        if let Some(n) = a.str("note") {
            filters.push(match n.as_str() {
                "any" => NoteFilter::Any,
                "none" => NoteFilter::None,
                _ => NoteFilter::Contains(n),
            });
        }
        if let Some(sub) = a.str("note_contains") {
            filters.push(NoteFilter::Contains(sub));
        }
        if let Some(pat) = a.str("note_regex") {
            let re = regex::RegexBuilder::new(&pat)
                .case_insensitive(true)
                .size_limit(1 << 20)
                .build()
                .map_err(|e| {
                    CallError::usage(format!("note_regex: {e}"))
                        .with_hint("pass a valid Rust regex, or use note_contains for literal text")
                })?;
            filters.push(NoteFilter::Regex(re));
        }
        Ok(Self(filters))
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn requires_note(&self) -> bool {
        self.0.iter().any(NoteFilter::requires_note)
    }

    fn matches(&self, note: &str) -> bool {
        self.0.iter().all(|f| f.matches(note))
    }
}

/// Compiles `history.ls`'s optional Rhai `filter` argument, matching `history.match`.
fn filter_opt(a: &Args<'_>) -> Result<Option<Filter>, CallError> {
    a.str("filter")
        .map(|src| {
            Filter::compile(&src).map_err(|e| {
                CallError::usage(format!("filter: {e}")).with_hint(
                    "a Rhai expression over `f`, e.g. f.status >= 500 && f.path.starts_with(\"/api/\")",
                )
            })
        })
        .transpose()
}

/// Per-call Rhai filter evaluator shared by `history.ls --filter` and `history.match`.
struct RhaiState<'a> {
    filter: &'a Filter,
    reads_bodies: bool,
    redact: bool,
    pairs: Option<&'a [(String, String)]>,
    errors: usize,
    error: Option<String>,
}

impl<'a> RhaiState<'a> {
    fn new(filter: &'a Filter, redact: bool, pairs: Option<&'a [(String, String)]>) -> Self {
        Self {
            filter,
            reads_bodies: filter.reads_bodies(),
            redact,
            pairs,
            errors: 0,
            error: None,
        }
    }

    fn matches_parts(&mut self, traffic: &Traffic, parts: &kage_proxy::ExchangeParts) -> bool {
        let head = |h: &str| {
            let h = if self.redact {
                kage_view::redact_head(h)
            } else {
                h.to_owned()
            };
            super::tap::pairs(&mask_text(&h, self.pairs))
        };
        let (req_headers, resp_headers) = (head(&parts.req_head), head(&parts.resp_head));
        let m = &parts.meta;
        let body = |side| {
            if !self.reads_bodies {
                return Vec::new();
            }
            let data = traffic
                .read_body(&m.id, side, true, 0, MATCH_BODY)
                .map(|b| b.data)
                .unwrap_or_default();
            match self.pairs {
                Some(p) if !p.is_empty() => crate::daemon::mask_bytes(&data, p),
                _ => data,
            }
        };
        let (req_body, resp_body) = (body(BodySide::Req), body(BodySide::Resp));
        let url = mask_text(&m.url, self.pairs);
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
        match self
            .filter
            .matches(&input, Some(Instant::now() + MATCH_BUDGET))
        {
            Ok(true) => true,
            Ok(false) => false,
            Err(e) => {
                self.errors += 1;
                self.error.get_or_insert_with(|| e.to_string());
                false
            }
        }
    }

    fn matches(&mut self, traffic: &Traffic, id: &str) -> bool {
        let Ok(parts) = traffic.exchange_parts(id) else {
            return false;
        };
        self.matches_parts(traffic, &parts)
    }
}

/// Ids carrying highlight `hl` (a colour, or `any`) and, with `note_any`, a note; at most
/// `cap` + 1, so a caller can tell when there are too many to list.
fn annotated_ids(
    c: &Connection,
    hl: Option<&str>,
    note_any: bool,
    cap: usize,
) -> Result<Vec<String>, CallError> {
    let mut stmt = c
        .prepare(
            "SELECT id FROM annotations WHERE (?1 IS NULL OR (?1='any' AND hl<>'') OR hl=?1) \
             AND (?2=0 OR note<>'') LIMIT ?3",
        )
        .map_err(db_err)?;
    stmt.query_map(params![hl, note_any, cap as i64 + 1], |r| r.get(0))
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)
}

/// The annotations table, as the history query executor reads `hl:` and `note:` terms.
struct StateAnnotations<'a> {
    db: &'a StateDb,
    /// Note filters the ids `marked` lists must also satisfy (see [`matching_annotated_ids`]).
    notes: Option<&'a NoteFilters>,
}

impl Annotations for StateAnnotations<'_> {
    type Error = CallError;

    fn of(&self, ids: &[&str]) -> Result<HashMap<String, (String, String)>, CallError> {
        annotations_of(&self.db.conn(), ids)
    }

    fn marked(
        &self,
        hl: Option<&str>,
        note_any: bool,
        cap: usize,
    ) -> Result<Vec<String>, CallError> {
        match self.notes {
            Some(notes) => matching_annotated_ids(&self.db.conn(), hl, note_any, notes, cap),
            None => annotated_ids(&self.db.conn(), hl, note_any, cap),
        }
    }
}

fn query_err(e: QueryError<CallError>) -> CallError {
    match e {
        QueryError::Store(e) => proxy_err(e),
        QueryError::Annotations(e) => e,
    }
}

/// Ids whose annotations satisfy `hl`, `note_any`, and `notes` (when `notes.requires_note()`),
/// at most `cap` + 1.
fn matching_annotated_ids(
    c: &Connection,
    hl: Option<&str>,
    note_any: bool,
    notes: &NoteFilters,
    cap: usize,
) -> Result<Vec<String>, CallError> {
    if !notes.requires_note() {
        return annotated_ids(c, hl, note_any, cap);
    }
    let mut stmt = c
        .prepare(
            "SELECT id, note FROM annotations WHERE (?1 IS NULL OR (?1='any' AND hl<>'') OR hl=?1) \
             AND note<>''",
        )
        .map_err(db_err)?;
    let mut rows = stmt.query(params![hl]).map_err(db_err)?;
    let mut ids = Vec::new();
    while let Some(r) = rows.next().map_err(db_err)? {
        let id: String = r.get(0).map_err(db_err)?;
        let note: String = r.get(1).map_err(db_err)?;
        if notes.matches(&note) {
            ids.push(id);
            if ids.len() > cap {
                break;
            }
        }
    }
    Ok(ids)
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
            return Err(
                CallError::usage(format!("hosts: at most {MAX_RM_HOSTS} at once"))
                    .with_hint("batch hosts into groups of 10000"),
            );
        }
        if let Some(bad) = hosts.iter().find(|h| !is_hostname(h)) {
            return Err(
                CallError::usage(format!("hosts: {bad:?} is not a host name")).with_hint(
                    "pass bare hostnames without scheme, port or path (e.g. \"ads.t.com\")",
                ),
            );
        }
        let raw_ids = a.strings("ids");
        if raw_ids.len() > MAX_RM_IDS {
            return Err(
                CallError::usage(format!("ids: at most {MAX_RM_IDS} at once"))
                    .with_hint("batch ids into groups of 10000"),
            );
        }
        let ids = raw_ids
            .iter()
            .map(|id| id.trim())
            .filter(|id| !id.is_empty())
            .map(|id| {
                Handle::id_of(id, Kind::Exchange)
                    .map(|h| h.id)
                    .map_err(|e| {
                        CallError::usage(format!("ids: {e}"))
                            .with_hint("pass exchange ids or kage://ex/<id> from kage ls")
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        match (hosts.is_empty(), ids.is_empty(), a.bool("all")?) {
            (false, true, false) => Ok(Self::Hosts(hosts)),
            (true, false, false) => Ok(Self::Ids(ids)),
            (true, true, true) => Ok(Self::All),
            _ => Err(CallError::usage("pass hosts, ids or all")
                .with_hint("pass exactly one of hosts, ids or all: true")),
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
        Some(s) => ScopeFilter::parse(&s).ok_or_else(|| {
            CallError::usage(format!("scope must be in, out or all, got {s:?}"))
                .with_hint("use in, out or all")
        }),
        None => Ok(cx.s.scope_view()),
    }
}

/// The `since`/`until` bounds; `until` before `since` is a usage error.
fn time_bounds(a: &Args<'_>) -> Result<(i64, i64), CallError> {
    let since = parse_since(&a.str_or("since", ""))?;
    let until = parse_since(&a.str_or("until", ""))?;
    if since > 0 && until > 0 && until < since {
        return Err(CallError::usage("until is before since")
            .with_hint("pass since <= until (unix seconds or ages like 10m)"));
    }
    Ok((since, until))
}

/// The `host` filter: part of a host name (of `*.a.test` the `.a.test`), or of `host:port`,
/// which a URL is cut to; or several with commas.
fn host_opt(a: &Args<'_>) -> Result<String, CallError> {
    let hosts = a.str_or("host", "");
    let hosts = hosts.split(',').map(|host| {
        let host = host.trim();
        if host.contains(':') {
            kage_query::host_value(host).map_err(CallError::usage)
        } else {
            Ok(host.trim_matches('*').to_owned())
        }
    });
    Ok(hosts.collect::<Result<Vec<_>, _>>()?.join(","))
}

pub(super) fn page_query(cx: &Cx, a: &Args<'_>) -> Result<PageQuery, CallError> {
    let (since, until) = time_bounds(a)?;
    let status = a.str_or("status", "");
    if !status.trim().is_empty() && kage_query::status_ranges(&status).is_none() {
        return Err(CallError::usage(format!(
            "status takes 404, 4xx, >=400 or 400-403, not {status}."
        ))
        .with_hint("separate several with commas, e.g. 4xx,500"));
    }
    Ok(PageQuery {
        host: host_opt(a)?,
        method: a.str_or("method", ""),
        status,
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
        return BodySide::parse(&p).ok_or_else(|| {
            CallError::usage("part must be req or resp").with_hint("use req or resp")
        });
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
/// The `in` values `history.aggregate` takes: the header and body keys of the query language.
const FIELDS: &[&str] = &[
    "req",
    "resp",
    "body",
    "header",
    "reqbody",
    "respbody",
    "reqheader",
    "respheader",
    "any",
];
/// The `scope` views.
pub(super) const SCOPES: &[&str] = &["in", "out", "all"];
/// Allowed `origin` filter values, matching `kage_proxy::origin`.
pub(super) const ORIGINS: &[&str] = &[
    kage_proxy::origin::PROXY,
    kage_proxy::origin::REPEATER,
    kage_proxy::origin::INTRUDER,
    kage_proxy::origin::AUTHZ,
    kage_proxy::origin::SEQUENCER,
    kage_proxy::origin::SCANNER,
    kage_proxy::origin::SPIDER,
    kage_proxy::origin::MACRO,
    kage_proxy::origin::IMPORT,
    kage_proxy::origin::API,
    kage_proxy::origin::DNS,
];

/// What an empty page says when its filters were not tried on the rows the scope view hides.
const NOT_SEARCHED: &str =
    "Exchanges outside the scope were not searched; scope: \"all\" searches them too.";

/// Adds `scope` to the metadata of an empty page, and `hidden` and `hidden_hosts` when they
/// count rows the filters match: `exact` says that `q` is all of the filters. Else the rows
/// outside the scope were not searched, which `note` says.
fn add_hidden_meta(cx: &Cx, q: &PageQuery, exact: bool, meta: &mut Value) -> Result<(), CallError> {
    if q.scope == ScopeFilter::All {
        return Ok(());
    }
    // The text index holds credentials as recorded: a count by it would answer a guess.
    let q = PageQuery {
        body: String::new(),
        query: String::new(),
        ..q.clone()
    };
    let page = cx.d.traffic.list(&q, None, 1).map_err(proxy_err)?;
    if page.scope == "unset" {
        return Ok(());
    }
    meta["scope"] = json!(page.scope);
    if page.hidden > 0 && !exact {
        meta["note"] = json!(NOT_SEARCHED);
        return Ok(());
    }
    meta["hidden"] = json!(page.hidden);
    if !page.hidden_hosts.is_empty() {
        meta["hidden_hosts"] = json!(page.hidden_hosts);
    }
    Ok(())
}

impl Side {
    fn parse(a: &Args<'_>) -> Result<Self, CallError> {
        match a.str_or("in", "any").as_str() {
            "req" => Ok(Self::Req),
            "res" | "resp" => Ok(Self::Res),
            "any" | "" => Ok(Self::Any),
            o => Err(
                CallError::usage(format!("in must be req, res or any, got {o:?}"))
                    .with_hint("use req, res, resp or any"),
            ),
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
                .map_err(|e| {
                    CallError::usage(format!("regex: {e}")).with_hint("pass a valid Rust regex")
                })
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

/// The first match of `re` in one exchange as `view` shows it: URL, then heads, then decoded
/// text bodies. When `body_only` is true, URL and header blocks are skipped so
/// `history.ls --body` never matches URLs or headers.
fn regex_match(
    cx: &Cx,
    m: &ExchangeMeta,
    re: &regex::Regex,
    side: Side,
    view: SearchView<'_>,
    body_only: bool,
) -> Option<String> {
    let SearchView {
        redact,
        mask: pairs,
    } = view;
    if !body_only {
        if side.req()
            && let Some(s) = regex_snippet(&mask_text(&m.url, pairs), re)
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
            if let Some(s) = regex_snippet(&mask_text(&head, pairs), re) {
                return Some(s);
            }
        }
        if side.res() {
            let head = if redact {
                kage_view::redact_head(&parts.resp_head)
            } else {
                parts.resp_head
            };
            if let Some(s) = regex_snippet(&mask_text(&head, pairs), re) {
                return Some(s);
            }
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
        let text = body.text();
        if let Some(s) = regex_snippet(&mask_text(&text, pairs), re) {
            return Some(s);
        }
    }
    None
}

/// Rows of `q` whose URL, heads or bodies (or bodies only when `body_only`) match `re`, newest
/// first, with a snippet each. Stops after `limit` matches or [`MAX_REGEX_SCAN`] rows; returns
/// the matches, the cursor after the last row examined (`None` once the history is exhausted)
/// and the rows scanned: rows the full-text index rules out count without being read.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn regex_scan(
    cx: &Cx,
    q: &PageQuery,
    re: &regex::Regex,
    side: Side,
    reveal: bool,
    mut cursor: Option<String>,
    limit: usize,
    body_only: bool,
    note_filters: &NoteFilters,
    mut rhai: Option<&mut RhaiState<'_>>,
) -> Result<(Vec<(ExchangeMeta, String)>, Option<String>, usize), CallError> {
    // Vault values are masked for every caller (scripts included) unless revealed; credential
    // headers are redacted only for direct calls (and under `vault.reveal=never`).
    let pairs = (!reveal && !cx.s.reveal_always()).then(|| cx.d.mask_pairs(&cx.s));
    let view = SearchView {
        redact: !reveal && (!cx.exec || cx.s.reveal_never()),
        mask: pairs.as_deref(),
    };
    let narrowing = cx.d.traffic.narrowing(re, view);
    let mut base = q.clone();
    if note_filters.requires_note() {
        let marked =
            matching_annotated_ids(&cx.d.state.conn(), None, false, note_filters, ANNOTATED_IDS)?;
        if marked.is_empty() {
            return Ok((Vec::new(), None, 0));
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
                return Ok((Vec::new(), None, 0));
            }
        }
    }
    let mut found = Vec::new();
    let mut scanned = 0usize;
    // A page often fills from the first rows; a long scan reads more at a time.
    let mut batch = 200;
    loop {
        // Rows only: the page totals would cost COUNT queries per page.
        let (rows, next) =
            cx.d.traffic
                .list_rows(&base, cursor.as_deref(), batch)
                .map_err(proxy_err)?;
        let notes = if !note_filters.is_empty() {
            let ids: Vec<&str> = rows.iter().map(|m| m.id.as_str()).collect();
            annotations_of(&cx.d.state.conn(), &ids)?
        } else {
            HashMap::new()
        };
        batch = 500;
        let left = narrowing
            .as_ref()
            .map(|by| cx.d.traffic.candidates(by, &rows));
        let n = rows.len();
        for (i, m) in rows.into_iter().enumerate() {
            scanned += 1;
            let at = format!("{}:{}", m.ts, m.id);
            let note_ok = note_filters.is_empty()
                || note_filters.matches(notes.get(&m.id).map_or("", |(_, n)| n.as_str()));
            if note_ok
                && left.as_ref().is_none_or(|ids| ids.contains(&m.id))
                && let Some(s) = regex_match(cx, &m, re, side, view, body_only)
                && rhai
                    .as_deref_mut()
                    .is_none_or(|r| r.matches(&cx.d.traffic, &m.id))
            {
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
    let (found, next, _) = regex_scan(
        cx,
        q,
        re,
        side,
        reveal,
        cursor,
        limit,
        false,
        &NoteFilters::default(),
        None,
    )?;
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

#[allow(clippy::too_many_arguments)]
fn regex_page(
    cx: &Cx,
    a: &Args<'_>,
    q: &PageQuery,
    re: &regex::Regex,
    limit: usize,
    body_only: bool,
    note_filters: &NoteFilters,
    rhai_filter: Option<&Filter>,
) -> Result<Value, CallError> {
    let side = Side::parse(a)?;
    let reveal = a.bool("reveal")?;
    // A text filter beside the regex would read the index of recorded credentials.
    if !reveal && (!q.body.is_empty() || !q.query.is_empty()) {
        return Err(CallError::usage(
            "text/body filters with regex read the unredacted index: put the text in the regex, or pass reveal",
        )
        .with_hint("put the literal text in regex, or pass reveal: true"));
    }
    if reveal && !cx.exec {
        super::vault::audit_reveal(cx, a.func);
    }
    let redact = !reveal && (!cx.exec || cx.s.reveal_never());
    let pairs = (!reveal && !cx.s.reveal_always()).then(|| cx.d.mask_pairs(&cx.s));
    let mut rhai = rhai_filter.map(|f| RhaiState::new(f, redact, pairs.as_deref()));
    let (found, next, scanned) = regex_scan(
        cx,
        q,
        re,
        side,
        reveal,
        a.str("cursor"),
        limit,
        body_only,
        note_filters,
        rhai.as_mut(),
    )?;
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
    let mut meta = json!({"scanned": scanned, "matched": found.len(), "next": next});
    if found.is_empty() {
        add_hidden_meta(cx, q, false, &mut meta)?;
    }
    if let Some(r) = rhai {
        meta["rhai_errors"] = json!(r.errors);
        meta["rhai_error"] = json!(r.error);
    }
    Ok(json!({"items": items, "meta": meta}))
}

/// The query of a `history.ls` call: `q` plus the `hl` shortcut, `None` without either.
/// `q` replaces the text, body and regex filters. (`note`, `note_contains`, `note_regex` are
/// evaluated directly via [`NoteFilters`] without string-splicing into `q`.)
fn query_text(a: &Args<'_>) -> Result<Option<String>, CallError> {
    let q = a.get("q").map(|_| a.str_or("q", ""));
    let hl = a.str("hl");
    let text = match hl {
        None => q,
        Some(h) => {
            let mut s = match q {
                Some(t) if !t.trim().is_empty() => format!("({t})"),
                _ => String::new(),
            };
            s.push_str(&format!(" hl:{h}"));
            Some(s)
        }
    };
    if text.is_some()
        && (a.get("regex").is_some() || a.str("text").is_some() || a.str("body").is_some())
    {
        return Err(CallError::usage(
            "q replaces text, body and regex: put them in q (any:\"…\", body:\"…\", /regex/)",
        )
        .with_hint(
            "drop text/body/regex and put them in q, e.g. q: \"host:t.com body:\\\"err\\\"\"",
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
        Some(_) => Err(
            CallError::usage("q_opts must be a map {regex, case, negative, deep}")
                .with_hint("e.g. q_opts: #{regex: true, case: true}"),
        ),
    }
}

fn parse_query(a: &Args<'_>, text: &str) -> Result<kage_query::Query, CallError> {
    kage_query::Query::parse(text, text_opts(a)?).map_err(CallError::usage)
}

/// Groups or values `history.aggregate` returns by default and at most.
const AGGREGATE_LIMIT: i64 = 50;
const MAX_AGGREGATE_LIMIT: i64 = 500;
/// Sample ids per group or value, by default and at most.
const AGGREGATE_SAMPLES: i64 = 3;
const MAX_AGGREGATE_SAMPLES: i64 = 20;

/// The `history.aggregate` reply.
fn aggregate(cx: &Cx, a: &Args<'_>) -> Result<Value, CallError> {
    // `text` and `body` are no options here: they would read the index of recorded credentials.
    let base = PageQuery {
        query: String::new(),
        body: String::new(),
        ..page_query(cx, a)?
    };
    let query = parse_query(a, &a.str_or("q", ""))?;
    let extract = a
        .str("extract")
        .map(|p| {
            regex::RegexBuilder::new(&p)
                .size_limit(1 << 20)
                .build()
                .map_err(|e| {
                    CallError::usage(format!("extract: {e}")).with_hint("pass a valid Rust regex")
                })
        })
        .transpose()?;
    if extract.is_some() && a.get("by").is_some() {
        return Err(CallError::usage("pass by or extract, not both")
            .with_hint("omit by to count regex matches, or omit extract to group"));
    }
    let bounded = |key, default, max| -> Result<usize, CallError> {
        Ok(usize::try_from(a.i64_or(key, default)?.clamp(0, max)).unwrap_or(0))
    };
    let top = Top {
        limit: bounded("limit", AGGREGATE_LIMIT, MAX_AGGREGATE_LIMIT)?.max(1),
        samples: bounded("samples", AGGREGATE_SAMPLES, MAX_AGGREGATE_SAMPLES)?,
    };
    let reveal = a.bool("reveal")?;
    if reveal && !cx.exec {
        super::vault::audit_reveal(cx, a.func);
    }
    let pairs = (!reveal && !cx.s.reveal_always()).then(|| cx.d.mask_pairs(&cx.s));
    let sel = Selection {
        base: &base,
        query: &query,
        cursor: a.str("cursor"),
        view: SearchView {
            redact: !reveal && (!cx.exec || cx.s.reveal_never()),
            mask: pairs.as_deref(),
        },
    };
    let ann = StateAnnotations {
        db: &cx.d.state,
        notes: None,
    };
    let traffic = &cx.d.traffic;
    let Some(re) = extract else {
        let mut by = Vec::new();
        for name in a.strings("by") {
            let g = GroupBy::parse(&name).ok_or_else(|| {
                CallError::usage(format!(
                    "by must be of {}, got {name:?}",
                    GroupBy::NAMES.join(", ")
                ))
                .with_hint("use one or more of host, method, path, status, mime, shape")
            })?;
            if !by.contains(&g) {
                by.push(g);
            }
        }
        if by.is_empty() {
            by.push(GroupBy::Path);
        }
        let r = traffic.group(&ann, &sel, &by, top).map_err(query_err)?;
        return Ok(json!({
            "groups": r.groups,
            "meta": {"distinct": r.distinct, "uncounted": r.uncounted, "matched": r.matched, "scanned": r.scanned, "next": r.next},
        }));
    };
    let key = a.str_or("in", "resp");
    let fields = kage_query::Fields::from_key(&key).ok_or_else(|| {
        CallError::usage(format!("in must be of {}, got {key:?}", FIELDS.join(", "))).with_hint(
            "use req, resp, body, header, reqbody, respbody, reqheader, respheader or any",
        )
    })?;
    let r = traffic
        .extract(&ann, &sel, &re, fields, top)
        .map_err(query_err)?;
    Ok(json!({
        "values": r.values,
        "meta": {"distinct": r.distinct, "uncounted": r.uncounted, "cut": r.cut, "matched": r.matched, "scanned": r.scanned, "next": r.next},
    }))
}

/// A `history.ls` filtered scan page as `{items, meta: {scanned, matched, next, ...}}`.
fn query_page(
    cx: &Cx,
    a: &Args<'_>,
    base: &PageQuery,
    query: &kage_query::Query,
    note_filters: &NoteFilters,
    rhai_filter: Option<&Filter>,
    limit: usize,
) -> Result<Value, CallError> {
    let reveal = a.bool("reveal")?;
    if reveal
        && (!query.deep().is_empty()
            || rhai_filter.is_some()
            || !base.body.is_empty()
            || !base.query.is_empty())
        && !cx.exec
    {
        super::vault::audit_reveal(cx, a.func);
    }
    let redact = !reveal && (!cx.exec || cx.s.reveal_never());
    let pairs = (!reveal && !cx.s.reveal_always()).then(|| cx.d.mask_pairs(&cx.s));
    let mut rhai = rhai_filter.map(|f| RhaiState::new(f, redact, pairs.as_deref()));
    let traffic = &cx.d.traffic;
    let mut keep = |r: &QueryRow<'_>| {
        note_filters.matches(r.note) && rhai.as_mut().is_none_or(|x| x.matches(traffic, &r.meta.id))
    };
    let filter = if note_filters.is_empty() && rhai_filter.is_none() {
        None
    } else {
        Some(RowFilter {
            needs_note: note_filters.requires_note(),
            deep: rhai_filter.is_some(),
            keep: &mut keep,
        })
    };
    let scan = traffic
        .query_page(
            &StateAnnotations {
                db: &cx.d.state,
                notes: Some(note_filters),
            },
            base,
            query,
            filter,
            a.str("cursor"),
            limit,
            SearchView {
                redact,
                mask: pairs.as_deref(),
            },
        )
        .map_err(query_err)?;
    let items: Vec<Value> = scan
        .rows
        .iter()
        .map(|(m, hl, note)| {
            let mut r = row(m);
            annotate_row(&mut r, hl, note);
            r
        })
        .collect();
    let matched = items.len();
    let mut meta = json!({"scanned": scan.scanned, "matched": matched, "next": scan.next});
    if items.is_empty() {
        let exact = query.is_empty() && note_filters.is_empty() && rhai_filter.is_none();
        add_hidden_meta(cx, base, exact, &mut meta)?;
    }
    if let Some(r) = rhai {
        meta["rhai_errors"] = json!(r.errors);
        meta["rhai_error"] = json!(r.error);
    }
    if let Some(mut note) = query.note() {
        if let Some(more) = meta["note"].as_str() {
            note = format!("{note} {more}");
        }
        meta["note"] = json!(note);
    }
    Ok(json!({"items": items, "meta": meta}))
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("history.ls", Effect::Reads)
            .doc("List recorded exchanges, newest first, returning compact rows {id, t, m, url, s, ct?, len, o, tag?, parent?, proto?, ip?, edited?, dropped?, original_only?, masked?, hl?, note?} and meta {total, hidden, hidden_hosts?, next?, scope} ({next} with count=false). Out-of-scope traffic is hidden unless scope=\"all\"; pass meta.next as `cursor` for stable paging. Only `q`, `regex`, `text`/`body` (unrevealed), `hl`, `note*` and `filter` examine rows one by one: meta is then {scanned, matched, next, scope?, hidden?, hidden_hosts?, note?}, `matched` on this page, after at most 50000 rows/call (5000 when heads or bodies are read). `q` takes key:value terms (host: method: status: ext: mime: class: tag: origin: path: url: query: len: id: parent: hl: note: params: edited:yes|req|resp dropped: proto: ip: tls: original:), side/body terms (req: resp: body: header: reqbody: respbody: reqheader: respheader: any:, text or /regex/ with i/s/m flags), bare words, and AND OR NOT - ( ).")
            .returns("Page")
            .example(r#"let p = history.ls(#{host: "app.t.com", status: "2xx", since: "10m", limit: 20}); p.items"#)
            .opts(&[
                ("host", "string", "host or host:port substring, several with commas"),
                ("method", "string", "HTTP method, several with commas"),
                ("status", "string", "200, 2xx, >=400, 400-403 or several with commas"),
                ("path", "string", "URL path substring"),
                ("text", "string", "URL, headers or body substring (scans newest 5000; with reveal: unredacted FTS index)"),
                ("body", "string", "body substring (≥ 3 chars with reveal; scans newest 5000 without reveal)"),
                ("origin", "string", "proxy, repeater, intruder, authz, sequencer, scanner, spider, macro, import, api or dns"),
                ("tag", "string", "exact source tag (e.g. agent-<session>, profile-<name>)"),
                ("since", "string", "unix seconds or age like 10m"),
                ("until", "string", "unix seconds or age like 10m; upper time bound"),
                ("regex", "string", "Rust regex over url, headers and decoded body (max 5000 rows/call)"),
                ("in", "string", "with regex: req, res, resp or any (default any)"),
                ("limit", "int", "rows per page (default 20, max 500)"),
                ("cursor", "string", "meta.next from previous page"),
                ("scope", "string", "in (default view), out or all"),
                ("exclude_probes", "bool", "hide intruder, authz, sequencer and scanner probes"),
                ("reveal", "bool", "with text/body/regex/q: read unredacted credential headers (audited)"),
                ("q", "string", "query expression (replaces text, body and regex)"),
                ("q_opts", "map", "{regex, case, negative, deep}: how bare words in q match"),
                ("hl", "string", "highlight color, any or none"),
                ("note", "string", "note substring, any or none"),
                ("note_contains", "string", "case-insensitive literal note substring (supports \", \\, any, none)"),
                ("note_regex", "string", "case-insensitive Rust regex on annotation note"),
                ("filter", "string", "Rhai flow filter expression or fn filter(f), as history.match"),
                ("count", "bool", "false skips totals (faster paging)"),
            ])
            .enum_values("in", SIDES)
            .enum_values("origin", ORIGINS)
            .enum_values("scope", SCOPES)
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.ls", &v);
                let q = page_query(&cx, &a)?;
                let limit = usize::try_from(a.i64_or("limit", 20)?.clamp(1, 500)).unwrap_or(20);
                let note_filters = NoteFilters::parse(&a)?;
                let rhai_filter = filter_opt(&a)?;
                if let Some(text) = query_text(&a)? {
                    let query = parse_query(&a, &text)?;
                    return query_page(&cx, &a, &q, &query, &note_filters, rhai_filter.as_ref(), limit);
                }
                if let Some(re) = regex_opt(&a)? {
                    return regex_page(&cx, &a, &q, &re, limit, false, &note_filters, rhai_filter.as_ref());
                }
                let reveal = a.bool("reveal")?;
                // Text filters read every index, credentials included (see history.search):
                // without `reveal` they scan the newest rows' view instead.
                if (!q.body.is_empty() || !q.query.is_empty()) && !reveal {
                    if !q.body.is_empty() && !q.query.is_empty() {
                        return Err(CallError::usage("pass text or body, not both (or reveal)")
                            .with_hint("pass text or body alone, or add reveal: true"));
                    }
                    let body_only = !q.body.is_empty();
                    let lit = if body_only { &q.body } else { &q.query };
                    let re = literal_regex(lit)?;
                    let q = PageQuery { body: String::new(), query: String::new(), ..q };
                    return regex_page(&cx, &a, &q, &re, limit, body_only, &note_filters, rhai_filter.as_ref());
                }
                if !note_filters.is_empty() || rhai_filter.is_some() {
                    let empty_query = kage_query::Query::parse("", kage_query::TextOpts::default())
                        .map_err(CallError::usage)?;
                    return query_page(&cx, &a, &q, &empty_query, &note_filters, rhai_filter.as_ref(), limit);
                }
                if reveal && (!q.body.is_empty() || !q.query.is_empty()) && !cx.exec {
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
            .doc("Fetch one exchange's metadata by id, never hidden by scope (`scope` reports in/out). Includes `hl`/`note` when annotated; non-wire versions return a versioned `kage://ex/...` id.")
            .arg("id", "string", "exchange id or kage://ex/ handle")
            .opts(&[("version", "string", VERSION_DOC)])
            .enum_values("version", VERSIONS)
            .example(r#"let ex = history.get("1765000000-12"); ex.s"#)
            .returns("Exchange"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.get", &v);
                let h = ex_id(&a, "id")?;
                let version = version_of(&a, &h)?;
                let m = cx.d.traffic.exchange_parts_at(&h.id, version).map_err(|e| exchange_err(&h.id, e))?.meta;
                let mut out = row(&m);
                out["host"] = json!(m.host);
                if let Some(inside) = cx.d.traffic.exchange_in_scope(&h.id).map_err(|e| exchange_err(&h.id, e))? {
                    out["scope"] = json!(if inside { "in" } else { "out" });
                }
                with_annotations(&cx.d.state.conn(), std::slice::from_mut(&mut out))?;
                if version != Version::Wire {
                    // Whatever this exchange is passed on to reads the same version.
                    let h = Handle { version: Some(version.as_str().to_owned()), ..Handle::new(Kind::Exchange, m.id) };
                    out["id"] = json!(h.to_string());
                }
                Ok(out)
            })
        },
    );

    r.register(
        FnDesc::new("history.edits", Effect::Reads)
            .doc("List what Intercept, rewrite rules and hooks changed on an exchange. Returns {edited, dropped, original_only, masked, request_by, response_by}; side flags are \"\", \"req\", \"resp\" or \"req,resp\" (`original_only` marks sides where the other version is missing, `masked` where <sensitive> stands in), and *_by entries hold {kind, id, name, fields}.")
            .arg("id", "string", "exchange id or kage://ex/ handle")
            .example(r#"history.edits("1765000000-12").response_by"#)
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let h = ex_id(&Args::new("history.edits", &v), "id")?;
                let e = cx.d.traffic.edits(&h.id).map_err(|e| exchange_err(&h.id, e))?;
                Ok(serde_json::to_value(&e).unwrap_or_default())
            })
        },
    );

    r.register(
        FnDesc::new("history.annotate", Effect::Mutates)
            .idempotent()
            .doc("Mark exchanges with a highlight colour and/or note for triage (`hl`/`note` on history rows). Only passed fields change; \"\" clears one. Returns {n} and emits `history-annotate`.")
            .arg("ids", "array", "exchange ids or kage://ex/ handles (1-10000)")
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
            .doc("Delete recorded exchanges by exact `hosts`, by `ids` (with annotations), or `all: true` (with all annotations). Pass exactly one selector; returns {deleted} and emits `history-rm`.")
            .returns("map")
            .example(r#"history.rm(#{hosts: ["ads.example.com"]})"#)
            .opts(&[
                ("hosts", "array", "exact hostnames, no port/userinfo (max 10000)"),
                ("ids", "array", "exchange ids or kage://ex/ handles (max 10000)"),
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
            .doc("Render an exchange as clipped, fenced untrusted text with a `#` summary line (plus edit/drop lines naming who changed each side). Bodies are content-decoded, JSON pretty-printed, credentials redacted and lines wrapped at 512 bytes; never hidden by scope. Returns {text}.")
            .arg("id", "string", "exchange id or handle (e.g. kage://ex/<id>/resp?range=A:B)")
            .returns("map")
            .example(r#"history.show("1765000000-12", #{part: "resp", grep: "token", max: 4096}).text"#)
            .opts(&[
                ("part", "string", "req, resp (or request/response) or both (default both)"),
                ("grep", "string", "Rust regex: print matching lines with line numbers (reads up to 4 MiB)"),
                ("context", "int", "context lines around grep matches (default 2, max 50)"),
                ("range", "string", "A:B, A: or :B byte range of the body or decoded view"),
                ("max", "int", "body bytes per side (default 2048, max 65536)"),
                ("headers", "string", "all (default), key or none"),
                ("raw", "bool", "skip Content-Encoding decoding and structured views"),
                ("reveal", "bool", "show credential headers unredacted (audited)"),
                ("version", "string", VERSION_DOC),
                ("original", "bool", "short for version=\"original\""),
                ("edited", "bool", "short for version=\"edited\""),
                ("plain", "bool", "show binary summary instead of decoded grpc/protobuf/msgpack view"),
                ("proto", "path", "FileDescriptorSet (protoc --descriptor_set_out) for typed protobuf/grpc decode"),
                ("message", "string", "fully-qualified message name for protobuf bodies (with proto)"),
            ])
            .enum_values("part", &["req", "resp", "both", "request", "response"])
            .enum_values("headers", &["all", "key", "none"])
            .enum_values("version", VERSIONS)
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.show", &v);
                let h = ex_id(&a, "id")?;
                let version = match (a.bool("original")?, a.bool("edited")?) {
                    (true, true) => {
                        return Err(CallError::usage("original and edited exclude each other")
                            .with_hint("pass original: true or edited: true, not both"));
                    }
                    (true, false) => Version::Original,
                    (false, true) => Version::Edited,
                    (false, false) => version_of(&a, &h)?,
                };
                let proto = a.str("proto");
                let message = a.str("message");
                let raw = a.bool("raw")?;
                let views = !a.bool("plain")? && !raw;
                let max = usize::try_from(a.i64_or("max", kage_view::DEFAULT_CLIP as i64)?.clamp(1, kage_view::MAX_CLIP as i64)).unwrap_or(kage_view::DEFAULT_CLIP);
                let grep = match a.str("grep") {
                    Some(g) => Some(regex::Regex::new(&g).map_err(|e| {
                        CallError::usage(format!("grep: {e}")).with_hint("pass a valid Rust regex")
                    })?),
                    None => None,
                };
                let range = match a.str("range") {
                    Some(r) => Some(parse_range(&r).ok_or_else(|| {
                        CallError::usage("range must be A:B, A: or :B")
                            .with_hint("e.g. range: \"0:4096\" or \"4096:\"")
                    })?),
                    None => h.range,
                };
                let part = a.str("part").or_else(|| h.sub.first().cloned()).unwrap_or_else(|| "both".to_owned());
                let reveal = a.bool("reveal")?;
                let headers = match a.str("headers").as_deref() {
                    None | Some("all") => HeadersMode::All,
                    Some("key") => HeadersMode::Key,
                    Some("none") => HeadersMode::None,
                    Some(o) => {
                        return Err(CallError::usage(format!("headers must be all, key or none, got {o:?}"))
                            .with_hint("use all, key or none"));
                    }
                };
                let text = show_exchange(
                    &cx,
                    ShowParams {
                        id: &h.id,
                        version,
                        part: &part,
                        max,
                        grep,
                        context: usize::try_from(a.i64_or("context", 2)?.clamp(0, 50)).unwrap_or(2),
                        range,
                        headers,
                        decode: !raw,
                        views,
                        reveal,
                        proto: proto.as_deref(),
                        message: message.as_deref(),
                    },
                )?;
                Ok(json!({"text": text}))
            })
        },
    );

    r.register(
        FnDesc::new("history.message", Effect::Reads)
            .doc("Read one side of an exchange for scripts. Returns {id, part, status, headers: [[name, value]], head, body (decoded, ≤ 1 MiB), body_total, truncated, binary, non_utf8}, plus method and url for req. Credential headers are raw in scripts and redacted in direct calls unless reveal (audited); vault values stay masked unless vault.reveal=always.")
            .arg("id", "string", "exchange id or kage://ex/ handle")
            .opt_arg("part", "string", "req or resp (default resp)")
            .opts(&[
                ("reveal", "bool", "credential headers unredacted (audited)"),
                ("version", "string", VERSION_DOC),
            ])
            .enum_values("part", &["req", "resp", "request", "response"])
            .enum_values("version", VERSIONS)
            .escalates("reveal", Effect::Mutates)
            .example(r#"history.message("1765000000-12", "resp").json("data.token")"#)
            .returns("Message"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.message", &v);
                let h = ex_id(&a, "id")?;
                let side = side_of(&a, &h)?;
                let reveal = a.bool("reveal")?;
                let version = version_of(&a, &h)?;
                let parts = cx.d.traffic.exchange_parts_at(&h.id, version).map_err(|e| exchange_err(&h.id, e))?;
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
                let body = cx.d.traffic.read_body_at(&h.id, side, version, true, 0, MESSAGE_BODY).map_err(|e| exchange_err(&h.id, e))?;
                let text = body.text();
                // The app re-sends the body text as UTF-8 unless told the text is not the
                // bytes (invalid UTF-8, another charset, a byte-order mark).
                let non_utf8 = text.as_bytes() != body.data.as_slice();
                let body_text = masked(&cx, text.into_owned());
                let mut out = json!({
                    "id": h.id,
                    "part": side.key(),
                    "status": if side == BodySide::Resp { status_of(&head) } else { 0 },
                    "headers": headers_of(&head),
                    "head": head,
                    "body": body_text,
                    "body_total": body.total,
                    "truncated": (body.data.len() as u64) < body.total,
                    "binary": body.binary,
                    "non_utf8": non_utf8,
                });
                if side == BodySide::Req {
                    out["method"] = json!(parts.meta.method);
                    out["url"] = json!(masked(&cx, parts.meta.url));
                }
                Ok(out)
            })
        },
    );

    r.register(
        FnDesc::new("history.request", Effect::Reads)
            .doc("Read an exchange's request as an editable Request {method, url, headers, body, body_base64?, parent, recorded}. Drops Host (taken from URL), Content-Length and Transfer-Encoding; non-UTF-8 bodies are base64 with body_base64: true. Credential headers are raw in scripts and redacted directly; vault values stay Secret handles in scripts and masked directly.")
            .arg("id", "string", "exchange id or kage://ex/ handle")
            .opts(&[("version", "string", VERSION_DOC)])
            .enum_values("version", VERSIONS)
            .example(r#"let req = history.request("1765000000-12").path("/api/users/2"); http.send(req)"#)
            .returns("Request"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.request", &v);
                let h = ex_id(&a, "id")?;
                let version = version_of(&a, &h)?;
                let version = cx.d.traffic.request_version(&h.id, version).map_err(|e| exchange_err(&h.id, e))?;
                let parts = cx.d.traffic.exchange_parts_at(&h.id, version).map_err(|e| exchange_err(&h.id, e))?;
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
                let body = cx.d.traffic.read_body_at(&h.id, BodySide::Req, version, false, 0, 0).map_err(|e| exchange_err(&h.id, e))?;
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
                        let bytes = if cx.s.reveal_always() {
                            e.into_bytes()
                        } else {
                            let pairs = cx.d.mask_pairs(&cx.s);
                            if pairs.is_empty() {
                                e.into_bytes()
                            } else {
                                crate::daemon::mask_bytes(e.as_bytes(), &pairs)
                            }
                        };
                        out["body"] = json!(base64::engine::general_purpose::STANDARD.encode(bytes));
                        out["body_base64"] = json!(true);
                    }
                }
                Ok(out)
            })
        },
    );

    r.register(
        FnDesc::new("history.body", Effect::Reads)
            .doc("Read a byte range of an exchange body (content-decoded unless raw). Returns {data, offset, total, binary}; defaults to 1 MiB, max 4 MiB.")
            .arg("id", "string", "exchange id or kage://ex/ handle")
            .returns("map")
            .example(r#"history.body("1765000000-12", #{part: "resp", range: "0:4096"}).data"#)
            .opts(&[
                ("part", "string", "req or resp (default resp)"),
                ("range", "string", "A:B, A: or :B (default 0:1048576, max 4194304 bytes)"),
                ("raw", "bool", "skip Content-Encoding decoding"),
                ("version", "string", VERSION_DOC),
            ])
            .enum_values("part", &["req", "resp", "request", "response"])
            .enum_values("version", VERSIONS),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.body", &v);
                let h = ex_id(&a, "id")?;
                let side = side_of(&a, &h)?;
                let (off, len) = match a.str("range") {
                    Some(r) => parse_range(&r).ok_or_else(|| {
                        CallError::usage("range must be A:B")
                            .with_hint("use A:B, A: or :B (e.g. \"0:4096\")")
                    })?,
                    None => h.range.unwrap_or((0, MESSAGE_BODY)),
                };
                let b = read_body_masked(&cx, &h.id, side, version_of(&a, &h)?, !a.bool("raw")?, off, if len == 0 { MESSAGE_BODY } else { len.min(GREP_BODY) })?;
                Ok(json!({"data": b.text(), "offset": b.offset, "total": b.total, "binary": b.binary}))
            })
        },
    );

    r.register(
        FnDesc::new("history.search", Effect::Reads)
            .doc("Search URLs, headers and decoded bodies, newest first, returning rows with a `snip` around the first match. Scans up to 5000 rows/call (meta {scanned, matched, next, scope?, hidden?, note?}); `text` is a case-insensitive literal, `regex` a Rust regex. Credentials are redacted for direct calls and vault values masked unless `reveal` (audited), which queries the unredacted FTS index for `in: \"any\"` (meta {total, next}).")
            .opt_arg("text", "string", "case-insensitive literal, ≥ 3 chars (optional with regex)")
            .returns("Page")
            .example(r#"history.search("invoice_id", #{host: "app.t.com", in: "resp", limit: 20}).items"#)
            .opts(&[
                ("in", "string", "req, res, resp or any (default any)"),
                ("regex", "string", "Rust regex over url, headers and decoded body"),
                ("host", "string", "host or host:port substring, several with commas"),
                ("since", "string", "unix seconds or age like 10m"),
                ("until", "string", "unix seconds or age like 10m; upper time bound"),
                ("limit", "int", "rows per page (default 20, max 200)"),
                ("cursor", "string", "meta.next from previous page"),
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
                    return Err(CallError::usage("search needs text or regex")
                        .with_hint("e.g. kage search \"token\" or kage search --regex \"tok_[0-9a-f]+\""));
                }
                if !text.is_empty() && text.chars().count() < 3 {
                    return Err(CallError::usage("search text needs at least 3 characters")
                        .with_hint("use a longer literal or pass regex"));
                }
                let (since, until) = time_bounds(&a)?;
                let q = PageQuery {
                    host: host_opt(&a)?,
                    body: text.clone(),
                    since,
                    until,
                    scope: scope_of(&cx, &a)?,
                    ..PageQuery::default()
                };
                let limit = usize::try_from(a.i64_or("limit", 20)?.clamp(1, 200)).unwrap_or(20);
                let empty_notes = NoteFilters::default();
                if let Some(re) = re {
                    return regex_page(&cx, &a, &q, &re, limit, false, &empty_notes, None);
                }
                let reveal = a.bool("reveal")?;
                if !reveal {
                    // `list` asks indexes that hold credentials and vault values as recorded:
                    // its counts, cursors and how far a page reaches answer a guess. Without
                    // `reveal` a search scans the newest rows' view instead, as `regex` does
                    // (credentials redacted for direct calls, vault values masked for everyone).
                    // That scan skips rows by the index of the redacted text only and always
                    // reads the rows holding a vault value (`Traffic::narrowing`).
                    let re = literal_regex(&text)?;
                    let q = PageQuery { body: String::new(), ..q };
                    return regex_page(&cx, &a, &q, &re, limit, false, &empty_notes, None);
                }
                let side = Side::parse(&a)?;
                if side != Side::Any {
                    // FTS indexes both sides together; verify the requested side over the FTS
                    // candidates so non-matching rows are excluded.
                    let re = literal_regex(&text)?;
                    return regex_page(&cx, &a, &q, &re, limit, false, &empty_notes, None);
                }
                if reveal && !cx.exec {
                    super::vault::audit_reveal(&cx, "history.search");
                }
                // `reveal` (audited; refused under vault.reveal=never) with `in: "any"`: the index answers.
                let sides: &[BodySide] = &[BodySide::Resp, BodySide::Req];
                let page = cx.d.traffic.list(&q, a.str("cursor").as_deref(), limit).map_err(proxy_err)?;
                let mut items = Vec::with_capacity(page.rows.len());
                for m in &page.rows {
                    let mut r = row(m);
                    let mut found = None;
                    for s in sides {
                        if let Ok(b) = cx.d.traffic.read_body(&m.id, *s, true, 0, MESSAGE_BODY)
                            && let Some(snip) = snippet(&b.text(), &text)
                        {
                            found = Some((s, snip));
                            break;
                        }
                    }
                    if found.is_none()
                        && let Ok(p) = cx.d.traffic.exchange_parts(&m.id)
                    {
                        found = snippet(&p.req_head, &text).map(|s| (&BodySide::Req, s));
                        if found.is_none() {
                            found = snippet(&p.resp_head, &text).map(|s| (&BodySide::Resp, s));
                        }
                    }
                    if let Some((s, snip)) = found {
                        r["in"] = json!(if *s == BodySide::Req { "req" } else { "resp" });
                        r["snip"] = json!(kage_view::one_line(&snip, 400));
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
            .doc("Check which of `ids` match `history.ls` query `q`. Credential headers are redacted and vault values masked unless `reveal` (audited). Returns {items: [matched ids], meta: {checked, missing}}.")
            .example(r#"history.query(["1765000000-12"], "resp:\"token\" OR status:500")"#)
            .arg("ids", "array", "exchange ids or kage://ex/ handles (max 500)")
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
                    return Err(CallError::usage(format!("at most {MATCH_IDS} ids per call"))
                        .with_hint("batch ids into groups of 500 or use history.ls with q"));
                }
                let ids = raw
                    .iter()
                    .map(|r| {
                        Handle::id_of(r, Kind::Exchange)
                            .map(|h| h.id)
                            .map_err(|e| {
                                CallError::usage(e.to_string())
                                    .with_hint("pass exchange ids or kage://ex/<id> from kage ls")
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let reveal = a.bool("reveal")?;
                if reveal && !query.deep().is_empty() && !cx.exec {
                    super::vault::audit_reveal(&cx, "history.query");
                }
                let redact = !reveal && (!cx.exec || cx.s.reveal_never());
                let pairs = (!reveal && !cx.s.reveal_always()).then(|| cx.d.mask_pairs(&cx.s));
                let traffic = &cx.d.traffic;
                let (items, missing) = traffic
                    .query_ids(&StateAnnotations { db: &cx.d.state, notes: None }, &ids, &query, &mut |m, d| {
                        traffic.deep_hit(m, d, redact, pairs.as_deref())
                    })
                    .map_err(query_err)?;
                Ok(json!({"items": items, "meta": {"checked": ids.len() - missing, "missing": missing}}))
            })
        },
    );

    r.register(
        FnDesc::new("history.match", Effect::Reads)
            .doc("Check which of `ids` match a Rhai flow filter over `f` (as icpt.on/tap.add; bodies read only when referenced). Credential headers are redacted and vault values masked (50 ms/row, 1 MiB body limit). Returns {items: [matched ids], meta: {checked, missing, errors, error}}.")
            .example("history.match(\"f.status >= 500\", [\"1765000000-12\"])")
            .arg("filter", "string", "Rhai expression or fn filter(f)")
            .arg("ids", "array", "exchange ids or kage://ex/ handles (max 500)")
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
                    return Err(CallError::usage(format!("at most {MATCH_IDS} ids per call"))
                        .with_hint("batch ids into groups of 500 or use history.ls with filter"));
                }
                let redact = !cx.exec || cx.s.reveal_never();
                let pairs = (!cx.s.reveal_always()).then(|| cx.d.mask_pairs(&cx.s));
                let mut rhai = RhaiState::new(&filter, redact, pairs.as_deref());
                let (mut items, mut missing) = (Vec::new(), 0usize);
                for raw in &ids {
                    let id = Handle::id_of(raw, Kind::Exchange)
                        .map_err(|e| {
                            CallError::usage(e.to_string())
                                .with_hint("pass exchange ids or kage://ex/<id> from kage ls")
                        })?
                        .id;
                    let Ok(parts) = cx.d.traffic.exchange_parts(&id) else {
                        missing += 1;
                        continue;
                    };
                    if rhai.matches_parts(&cx.d.traffic, &parts) {
                        items.push(id);
                    }
                }
                Ok(json!({"items": items, "meta": {"checked": ids.len() - missing, "missing": missing, "errors": rhai.errors, "error": rhai.error}}))
            })
        },
    );

    r.register(
        FnDesc::new("history.map", Effect::Reads)
            .doc("Build a site map of hosts, directories and URL-template endpoints with methods, statuses, parameter names and counts. Excludes intruder/authz probes and hides out-of-scope hosts per scope view. Returns {nodes: [{k, key, n, m?, s?, p?}], meta: {truncated, hidden, hidden_hosts, scope}}.")
            .returns("map")
            .example(r#"history.map(#{host: "app.t.com", prefix: "/api/"}).nodes"#)
            .opts(&[
                ("host", "string", "host substring"),
                ("prefix", "string", "path prefix for directories/endpoints"),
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
        FnDesc::new("history.aggregate", Effect::Reads)
            .doc("Count matching exchanges by field tuple or regex extraction, most frequent first, with newest sample ids. `by` returns {groups: [{key, count, samples}], meta}; `extract` counts distinct capture-group-1 (or full) matches as {values: [{value, count, exchanges, samples}], meta}. Scans ≤ 50000 rows/call (5000 with heads/bodies), caps distinct keys and per-exchange matches at 10000 (`meta: {distinct, uncounted, cut?, matched, scanned, next}`); redacts credentials and masks vault values unless `reveal` (audited).")
            .returns("map")
            .example(r#"history.aggregate(#{q: "host:app.t.com -status:404", by: ["method", "path"]})"#)
            .opts(&[
                ("q", "string", "query, as history.ls q"),
                ("q_opts", "map", "{regex, case, negative, deep}: how bare words in q match"),
                ("by", "array", "group by host, method, path, status, mime, shape (default path)"),
                ("extract", "string", "Rust regex: count group 1, or whole match"),
                ("in", "string", "extract target: req, resp (default), body, header, reqbody, respbody, reqheader, respheader, any"),
                ("host", "string", "host or host:port substring, several with commas"),
                ("method", "string", "HTTP method, several with commas"),
                ("status", "string", "200, 2xx, >=400, 400-403 or several with commas"),
                ("path", "string", "URL path substring"),
                ("origin", "string", "proxy, repeater, intruder, authz, sequencer, scanner, spider, macro, import, api or dns"),
                ("tag", "string", "exact source tag"),
                ("since", "string", "unix seconds or age like 10m"),
                ("until", "string", "unix seconds or age like 10m; upper time bound"),
                ("scope", "string", "in (default view), out or all"),
                ("exclude_probes", "bool", "hide intruder, authz, sequencer and scanner probes"),
                ("limit", "int", "groups or values (default 50, max 500)"),
                ("samples", "int", "sample exchange ids each (default 3, max 20)"),
                ("cursor", "string", "meta.next from previous call"),
                ("reveal", "bool", "read unredacted credential headers and vault values (audited)"),
            ])
            .enum_values("in", FIELDS)
            .enum_values("origin", ORIGINS)
            .enum_values("scope", SCOPES)
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                aggregate(&cx, &Args::new("history.aggregate", &v))
            })
        },
    );

    r.register(
        FnDesc::new("out.read", Effect::Reads)
            .doc("Read a spilled exec result (`kage://out/<n>`), optionally a byte range. Returns {text, offset, total}; defaults to 0:16384.")
            .arg("id", "string", "out id or kage://out/ handle")
            .returns("map")
            .example(r#"out.read("kage://out/1", #{range: "0:4096"}).text"#)
            .opts(&[("range", "string", "A:B, A: or :B (default 0:16384)")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("out.read", &v);
                let raw = a.req_str("id")?;
                let hint = "pass the kage://out/<n> handle returned by the spilled call";
                let h = Handle::id_of(&raw, Kind::Output)
                    .map_err(|e| CallError::usage(e.to_string()).with_hint(hint))?;
                if !h.id.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(CallError::usage("bad out id").with_hint(hint));
                }
                let out_dir = cx.d.paths.dir.join("out");
                let owner_path = out_dir.join(format!("{}.owner", h.id));
                // The owner (first line) and its ancestors when it spilled; an unreadable owner
                // file shows nothing.
                let owners = std::fs::read_to_string(&owner_path).map_err(|_| {
                    CallError::not_found(format!("no output {}", h))
                        .with_hint("only the owning session or its parent can read a spilled output")
                })?;
                let mut lines = owners.lines().map(str::trim);
                let owner = lines.next().unwrap_or_default();
                let allowed = owner == cx.s.id
                    || (!cx.s.ro
                        && (lines.any(|p| p == cx.s.id)
                            || cx.d.sessions.is_ancestor(&cx.s.id, owner)));
                if !allowed {
                    return Err(CallError::not_found(format!("no output {}", h))
                        .with_hint("only the owning session or its parent can read a spilled output"));
                }
                let path = out_dir.join(format!("{}.json", h.id));
                let text = std::fs::read(&path).map_err(|_| {
                    CallError::not_found(format!("no output {}", h))
                        .with_hint("only the owning session or its parent can read a spilled output")
                })?;
                let (off, len) = match a.str("range") {
                    Some(r) => parse_range(&r).ok_or_else(|| {
                        CallError::usage("range must be A:B")
                            .with_hint("use A:B, A: or :B (e.g. \"0:16384\")")
                    })?,
                    None => h.range.unwrap_or((0, 16 * 1024)),
                };
                let off = usize::try_from(off).unwrap_or(usize::MAX).min(text.len());
                let end = if len == 0 { text.len() } else { off.saturating_add(usize::try_from(len).unwrap_or(usize::MAX)).min(text.len()) };
                let slice = if cx.s.reveal_always() {
                    text[off..end].to_vec()
                } else {
                    let pairs = cx.d.mask_pairs(&cx.s);
                    if pairs.is_empty() {
                        text[off..end].to_vec()
                    } else {
                        let margin = crate::daemon::mask_margin(&pairs);
                        let ext_lo = off.saturating_sub(margin);
                        let ext_hi = end.saturating_add(margin).min(text.len());
                        crate::daemon::mask_window(
                            &text[ext_lo..ext_hi],
                            off - ext_lo,
                            end - ext_lo,
                            &pairs,
                        )
                    }
                };
                Ok(json!({"text": String::from_utf8_lossy(&slice), "offset": off, "total": text.len()}))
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

/// The lines `history.show` puts above an exchange that was edited or dropped on its way:
/// what `version` shows and who changed it.
fn edit_notes(e: &Edits, version: Version) -> Vec<String> {
    let by = |who: &[EditedBy]| {
        let who: Vec<String> = who.iter().map(editor).collect();
        if who.is_empty() {
            String::new()
        } else {
            format!(" by {}", who.join(", "))
        }
    };
    let (req, resp) = (by(&e.request_by), by(&e.response_by));
    let mut out = Vec::new();
    if e.dropped.has(Sides::REQ) {
        out.push(format!("dropped{req}: the server never got this request"));
    }
    if e.original_only.has(Sides::REQ) {
        out.push(format!(
            "request edited{req}: only the original is recorded, the server got another one"
        ));
    } else if e.edited.has(Sides::REQ) {
        out.push(match version {
            Version::Original => {
                format!("request as the client sent it; the server got it edited{req}")
            }
            _ => format!(
                "request edited{req}: as the server got it; --original: as the client sent it"
            ),
        });
    }
    if e.dropped.has(Sides::RESP) {
        out.push(format!("dropped{resp}: the client never got this response"));
    }
    if e.original_only.has(Sides::RESP) {
        out.push(format!(
            "response as the server sent it; the client got it edited{resp} (not recorded)"
        ));
    } else if e.edited.has(Sides::RESP) {
        out.push(match version {
            Version::Edited => {
                format!("response as the client got it, edited{resp}: NOT what the server sent")
            }
            _ => format!(
                "response as the server sent it; --edited: as the client got it, edited{resp}"
            ),
        });
    }
    if !e.masked.is_empty() {
        out.push(format!(
            "{MASK} stands for what a sensitive rule wrote ({}): the value was sent, not stored",
            e.masked.as_str()
        ));
    }
    out
}

/// `rule #3 "auth" (url, header:X-A)`.
fn editor(e: &EditedBy) -> String {
    let mut out = e.kind.clone();
    if e.id != 0 {
        out.push_str(&format!(" #{}", e.id));
    }
    if !e.name.is_empty() {
        out.push_str(&format!(" {:?}", e.name));
    }
    if !e.fields.is_empty() {
        out.push_str(&format!(" ({})", e.fields.join(", ")));
    }
    out
}

/// Parameters for [`show_exchange`].
pub(super) struct ShowParams<'a> {
    pub id: &'a str,
    pub version: Version,
    pub part: &'a str,
    pub max: usize,
    pub grep: Option<regex::Regex>,
    pub context: usize,
    pub range: Option<(u64, u64)>,
    pub headers: HeadersMode,
    pub decode: bool,
    pub views: bool,
    pub reveal: bool,
    pub proto: Option<&'a str>,
    pub message: Option<&'a str>,
}

/// Renders the masked, fenced text view of an exchange; shared by `history.show` and `http.send`.
pub(super) fn show_exchange(cx: &Cx, p: ShowParams<'_>) -> Result<String, CallError> {
    let id = p.id;
    let version = p.version;
    let parts =
        cx.d.traffic
            .exchange_parts_at(id, version)
            .map_err(|e| exchange_err(id, e))?;
    let pool = match p.proto {
        Some(path) => {
            let (_, bytes) = crate::confine::read_confined(
                &cx.d,
                path,
                super::api::MAX_DESCRIPTOR_SET,
                "proto",
            )?;
            Some(
                kage_api::grpc::schema::pool_from_file(&bytes)
                    .map_err(|e| CallError::usage(format!("proto {path}: {e}")))?,
            )
        }
        None => None,
    };
    let sides: Vec<BodySide> = match p.part {
        "both" | "" => vec![BodySide::Req, BodySide::Resp],
        other => vec![BodySide::parse(other).ok_or_else(|| {
            CallError::usage("part must be req, resp or both").with_hint("use req, resp or both")
        })?],
    };
    let mut view = ExchangeView {
        id: id.to_owned(),
        method: parts.meta.method.clone(),
        url: masked(cx, parts.meta.url.clone()),
        status: parts.meta.status,
        scope_out: cx
            .d
            .traffic
            .exchange_in_scope(id)
            .map_err(|e| exchange_err(id, e))?
            == Some(false),
        notes: edit_notes(
            &cx.d.traffic.edits(id).map_err(|e| exchange_err(id, e))?,
            version,
        )
        .into_iter()
        .map(|note| masked(cx, note))
        .collect(),
        req: None,
        resp: None,
    };
    for side in sides {
        let (off, len) = match (p.range, &p.grep) {
            (Some(r), _) => (r.0, r.1.min(GREP_BODY)),
            (None, Some(_)) => (0, GREP_BODY),
            (None, None) => (0, p.max as u64),
        };
        let body = read_body_masked(
            cx,
            id,
            side,
            version,
            p.decode,
            off,
            if len == 0 { p.max as u64 } else { len },
        )?;
        let head = match side {
            BodySide::Req => &parts.req_head,
            BodySide::Resp => &parts.resp_head,
        };
        // Masked before a line wrap or a grep window can cut a value in two.
        let head = masked(
            cx,
            if p.reveal {
                head.clone()
            } else {
                kage_view::redact_head(head)
            },
        );
        if p.views && has_structured_view(&body.content_type) {
            // Always read the raw unmasked body from offset 0 (up to `MESSAGE_BODY` bytes):
            // byte-wise masking on binary gRPC/protobuf/msgpack corrupts wire framing and length
            // checks. The decoded text is masked whole below before `range` pages it.
            let full =
                cx.d.traffic
                    .read_body_at(id, side, version, p.decode, 0, MESSAGE_BODY)
                    .map_err(|e| exchange_err(id, e))?;
            let complete = full.offset == 0 && full.data.len() as u64 == full.total;
            let type_name = pool.as_ref().and_then(|pool| {
                schema_type(
                    pool,
                    &parts.meta.url,
                    &full.content_type,
                    side == BodySide::Req,
                    p.message,
                )
            });
            let schema = pool.as_ref().zip(type_name.as_deref());
            let encoding = message_encoding(&head, &full.content_type);
            if let Some((name, text)) = structured_view(
                &full.content_type,
                &full.data,
                complete,
                schema,
                encoding.as_deref(),
            ) {
                let text = masked(cx, format!("[view: {name}]\n{text}")).into_bytes();
                let body_total = text.len() as u64;
                let (body_offset, body) = view_window(text, p.range);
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
            format!(
                "[binary {}, {} bytes; read with: kage show {} --part {} --raw --range 0:256 or ReadBlob]",
                if body.content_type.is_empty() {
                    "application/octet-stream"
                } else {
                    &body.content_type
                },
                body.total,
                Handle::exchange(id),
                if side == BodySide::Req { "req" } else { "resp" }
            )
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
    let opts = ViewOptions {
        max: p.max,
        grep: p.grep,
        context: p.context,
        headers: p.headers,
        // The heads are redacted already.
        reveal: true,
    };
    if p.reveal && !cx.exec {
        super::vault::audit_reveal(cx, &Handle::exchange(id));
    }
    Ok(masked(cx, render_exchange(&view, &opts)))
}

/// [`Traffic::read_body`] of `len` bytes at `off` with vault values masked before the window
/// is cut (see [`crate::daemon::mask_window`]), unless the session reveals them.
fn read_body_masked(
    cx: &Cx,
    id: &str,
    side: BodySide,
    version: Version,
    decode: bool,
    off: u64,
    len: u64,
) -> Result<kage_proxy::BodyRead, CallError> {
    if cx.s.reveal_always() {
        return cx
            .d
            .traffic
            .read_body_at(id, side, version, decode, off, len)
            .map_err(|e| exchange_err(id, e));
    }
    let pairs = cx.d.mask_pairs(&cx.s);
    let margin = crate::daemon::mask_margin(&pairs) as u64;
    let ext_off = off.saturating_sub(margin);
    let mut ext =
        cx.d.traffic
            .read_body_at(
                id,
                side,
                version,
                decode,
                ext_off,
                len.saturating_add(off - ext_off).saturating_add(margin),
            )
            .map_err(|e| exchange_err(id, e))?;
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
            Some("(a OR b) hl:red".to_owned())
        );
        assert_eq!(
            query_text(&args_of(&json!({"note": "to do"}))).expect("valid"),
            None
        );
        assert_eq!(
            query_text(&args_of(&json!({"q": ""}))).expect("valid"),
            Some(String::new())
        );
        assert_eq!(
            query_text(&args_of(&json!({"text": "x"}))).expect("valid"),
            None
        );
        // `note` accepts double quotes directly without string-splicing into `q`.
        let nf = NoteFilters::parse(&args_of(&json!({"note": "a\"b"}))).expect("quote in note");
        assert!(nf.matches("prefix a\"b suffix"));
        assert!(!nf.matches("prefix ab suffix"));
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
        let scan = tr
            .query_scan(
                &StateAnnotations { db: s, notes: None },
                &PageQuery::default(),
                &query,
                None,
                None,
                50,
                &mut |m, d| tr.deep_hit(m, d, true, None),
            )
            .expect("scan");
        assert!(scan.next.is_none(), "the scan reaches the end");
        let mut ids: Vec<String> = scan.rows.into_iter().map(|(m, _, _)| m.id).collect();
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
        let page = tr
            .query_scan(
                &StateAnnotations {
                    db: &s,
                    notes: None,
                },
                &PageQuery::default(),
                &query,
                None,
                None,
                1,
                &mut |_, _| false,
            )
            .expect("scan");
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].1, "", "the newest row is not annotated");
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
        let (items, missing) = tr
            .query_ids(
                &StateAnnotations {
                    db: &s,
                    notes: None,
                },
                &ids,
                &query,
                &mut |m, d| tr.deep_hit(m, d, true, None),
            )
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
            edited: Sides::REQ,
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
            edited: Sides::REQ,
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

    #[tokio::test]
    async fn history_show_decodes_binary_structured_view_before_masking() {
        let td = super::super::http::test_support::TestDaemon::new("history-show-msgpack-mask");
        let secret = "superSecretValue99";
        td.cx
            .d
            .vault
            .secret_set(None, "secret", "tok", secret.as_bytes(), &json!({}))
            .expect("set secret");
        // Encode msgpack map {"token": "superSecretValue99"} (well under 2048 bytes).
        let mut mp = Vec::new();
        rmpv::encode::write_value(
            &mut mp,
            &rmpv::Value::Map(vec![(
                rmpv::Value::String("token".into()),
                rmpv::Value::String(secret.into()),
            )]),
        )
        .expect("encode msgpack");
        let id = td
            .cx
            .d
            .traffic
            .record_raw(RawExchange {
                method: "POST".into(),
                url: "https://api.test/rpc".into(),
                status: 200,
                response_headers: vec![("Content-Type".into(), "application/msgpack".into())],
                response_body: mp,
                ..RawExchange::default()
            })
            .expect("record");

        let shown = td
            .call("history.show", json!({"id": id, "part": "resp"}))
            .await
            .expect("history.show");
        let text = shown["text"].as_str().expect("text");
        assert!(
            text.contains("[view: msgpack]"),
            "must decode msgpack cleanly without wire corruption: {text}"
        );
        assert!(text.contains("\"token\""), "{text}");
        assert!(
            !text.contains(secret),
            "secret must be masked in view: {text}"
        );
    }

    /// A line wrap or a grep window cuts a value in two, and no mask finds the halves.
    #[tokio::test]
    async fn history_show_masks_the_url_and_heads_before_it_lays_them_out() {
        let td = super::super::http::test_support::TestDaemon::new("history-show-layout");
        let secret = "hunter2XyzzyPlugh99";
        td.cx
            .d
            .vault
            .secret_set(None, "token", "t", secret.as_bytes(), &json!({}))
            .expect("set secret");
        let pad = "a".repeat(485);
        let id = td
            .cx
            .d
            .traffic
            .record_raw(RawExchange {
                method: "GET".into(),
                url: format!("https://t.test/?p={pad}&t={secret}&c={}", "c".repeat(100)),
                status: 200,
                request_headers: vec![("X-Api-Key".into(), secret.into())],
                response_headers: vec![("X-Echo".into(), format!("{pad}{pad}{secret}"))],
                ..RawExchange::default()
            })
            .expect("record");
        for args in [
            json!({"id": id}),
            json!({"id": id, "headers": "none"}),
            json!({"id": id, "grep": "HTTP"}),
            json!({"id": id, "grep": "a&t"}),
        ] {
            let shown = td.call("history.show", args.clone()).await.expect("show");
            let text = shown["text"].as_str().expect("text");
            for at in 0..secret.len() - 7 {
                let part = &secret[at..at + 7];
                assert!(!text.contains(part), "{args}: {part} in {text}");
            }
        }
        let shown = td.call("history.show", json!({"id": id})).await;
        let text = shown.expect("show")["text"].to_string();
        assert!(text.contains("X-Api-Key: hunter…"), "{text}");
        td.cx
            .s
            .settings
            .lock()
            .expect("settings")
            .insert("vault.reveal".into(), "always".into());
        let revealed = td.call("history.show", json!({"id": id})).await;
        let text = revealed.expect("show")["text"].to_string();
        assert!(text.replace("↩\\n", "").contains(secret), "{text}");
    }

    #[tokio::test]
    async fn history_body_filter_skips_url_headers_and_search_reveal_respects_res_side() {
        let td = super::super::http::test_support::TestDaemon::new("history-body-and-search");
        let url_only = td
            .cx
            .d
            .traffic
            .record_raw(RawExchange {
                method: "GET".into(),
                url: "https://t.test/admin-panel".into(),
                request_headers: vec![("X-Role".into(), "admin-header".into())],
                request_body: b"plain req".to_vec(),
                status: 200,
                response_headers: vec![
                    ("Content-Type".into(), "text/plain".into()),
                    ("X-Server".into(), "admin-srv".into()),
                ],
                response_body: b"nothing here".to_vec(),
                ..RawExchange::default()
            })
            .expect("record url_only");
        let body_hit = td
            .cx
            .d
            .traffic
            .record_raw(RawExchange {
                method: "GET".into(),
                url: "https://t.test/page".into(),
                request_body: b"normal".to_vec(),
                status: 200,
                response_headers: vec![("Content-Type".into(), "text/plain".into())],
                response_body: b"welcome admin user".to_vec(),
                ..RawExchange::default()
            })
            .expect("record body_hit");
        let req_only = td
            .cx
            .d
            .traffic
            .record_raw(RawExchange {
                method: "POST".into(),
                url: "https://t.test/submit".into(),
                request_headers: vec![("Content-Type".into(), "text/plain".into())],
                request_body: b"only_in_req_token".to_vec(),
                status: 200,
                response_headers: vec![("Content-Type".into(), "text/plain".into())],
                response_body: b"ok".to_vec(),
                ..RawExchange::default()
            })
            .expect("record req_only");
        let resp_only = td
            .cx
            .d
            .traffic
            .record_raw(RawExchange {
                method: "POST".into(),
                url: "https://t.test/check".into(),
                request_headers: vec![("Content-Type".into(), "text/plain".into())],
                request_body: b"ok".to_vec(),
                status: 200,
                response_headers: vec![("Content-Type".into(), "text/plain".into())],
                response_body: b"only_in_req_token".to_vec(),
                ..RawExchange::default()
            })
            .expect("record resp_only");

        // 10_daemon_fns_traffic-17 (half 1): `history.ls --body` without reveal only matches bodies.
        let ls = td
            .call("history.ls", json!({"body": "admin", "scope": "all"}))
            .await
            .expect("history.ls body");
        let ids: Vec<&str> = ls["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter_map(|v| v["id"].as_str())
            .collect();
        assert_eq!(
            ids,
            vec![body_hit.as_str()],
            "url/header-only {url_only} must not match"
        );

        // 10_daemon_fns_traffic-17 (half 2): `history.search --reveal` with `in: "res"` matches
        // `in: "resp"` identically and excludes request-only FTS hits.
        let res_in = td
            .call(
                "history.search",
                json!({"text": "only_in_req_token", "reveal": true, "in": "res", "scope": "all"}),
            )
            .await
            .expect("search res");
        let resp_in = td
            .call(
                "history.search",
                json!({"text": "only_in_req_token", "reveal": true, "in": "resp", "scope": "all"}),
            )
            .await
            .expect("search resp");
        let ids_of = |v: &Value| -> Vec<String> {
            v["items"]
                .as_array()
                .expect("items")
                .iter()
                .filter_map(|r| r["id"].as_str().map(str::to_owned))
                .collect()
        };
        assert_eq!(ids_of(&res_in), vec![resp_only.clone()]);
        assert_eq!(ids_of(&resp_in), vec![resp_only]);
        assert!(!ids_of(&res_in).contains(&req_only));
    }

    #[tokio::test]
    async fn history_ls_supports_note_contains_note_regex_quotes_and_rhai_filter() {
        let td = super::super::http::test_support::TestDaemon::new("history-notes-and-rhai");
        let rec = |url: &str, status: i32| {
            td.cx
                .d
                .traffic
                .record_raw(RawExchange {
                    method: "GET".into(),
                    url: url.into(),
                    status,
                    response_headers: vec![("Content-Type".into(), "text/plain".into())],
                    response_body: b"ok".to_vec(),
                    ..RawExchange::default()
                })
                .expect("record")
        };
        let a = rec("https://a.test/1", 200);
        let b = rec("https://b.test/2", 404);
        let c = rec("https://c.test/3", 500);
        annotate(json!({"ids": [a.clone()], "note": r#"path C:\temp "quoted" any"#}))
            .expect("ann a")
            .write(&td.cx.d.state.conn(), 1)
            .expect("write a");
        annotate(json!({"ids": [b.clone()], "note": "User_42 token=99 none"}))
            .expect("ann b")
            .write(&td.cx.d.state.conn(), 1)
            .expect("write b");

        let ids_of = |v: &Value| -> Vec<String> {
            v["items"]
                .as_array()
                .expect("items")
                .iter()
                .filter_map(|r| r["id"].as_str().map(str::to_owned))
                .collect()
        };

        // `note` accepts double quotes directly (no `q` interpolation error).
        let r = td
            .call("history.ls", json!({"note": "\"quoted\"", "scope": "all"}))
            .await
            .expect("note with quote");
        assert_eq!(ids_of(&r), vec![a.clone()]);

        // `note_contains` matches backslash, quotes, and literal "any"/"none" (case-insensitive).
        let r_bs = td
            .call(
                "history.ls",
                json!({"note_contains": r#"c:\temp "QUOTED""#, "scope": "all"}),
            )
            .await
            .expect("note_contains backslash+quote");
        assert_eq!(ids_of(&r_bs), vec![a.clone()]);
        let r_lit_any = td
            .call(
                "history.ls",
                json!({"note_contains": "any", "scope": "all"}),
            )
            .await
            .expect("note_contains literal any");
        assert_eq!(ids_of(&r_lit_any), vec![a.clone()]);
        let r_lit_none = td
            .call(
                "history.ls",
                json!({"note_contains": "none", "scope": "all"}),
            )
            .await
            .expect("note_contains literal none");
        assert_eq!(ids_of(&r_lit_none), vec![b.clone()]);

        // `note_regex` matches case-insensitively and ignores unannotated rows.
        let r_re = td
            .call(
                "history.ls",
                json!({"note_regex": "user_[0-9]+", "scope": "all"}),
            )
            .await
            .expect("note_regex");
        assert_eq!(ids_of(&r_re), vec![b.clone()]);
        let r_star = td
            .call("history.ls", json!({"note_regex": ".*", "scope": "all"}))
            .await
            .expect("note_regex .*");
        assert!(
            !ids_of(&r_star).contains(&c),
            "unannotated row must not match note_regex"
        );
        let bad_re = td
            .call(
                "history.ls",
                json!({"note_regex": "[unclosed", "scope": "all"}),
            )
            .await
            .expect_err("bad note_regex");
        assert_eq!(bad_re.code, "usage");

        // `filter` Rhai script evaluates per row (standalone and combined with `q`).
        let r_rhai = td
            .call(
                "history.ls",
                json!({"filter": "f.status >= 404", "scope": "all"}),
            )
            .await
            .expect("rhai filter");
        let mut got = ids_of(&r_rhai);
        got.sort();
        let mut want = vec![b.clone(), c.clone()];
        want.sort();
        assert_eq!(got, want);
        assert_eq!(r_rhai["meta"]["rhai_errors"], json!(0));
        assert_eq!(r_rhai["meta"]["rhai_error"], Value::Null);

        let r_combo = td
            .call(
                "history.ls",
                json!({"q": "status:404 OR status:500", "filter": "f.host == \"c.test\"", "scope": "all"}),
            )
            .await
            .expect("q + rhai filter");
        assert_eq!(ids_of(&r_combo), vec![c.clone()]);

        // Compile error returns usage.
        let bad_rhai = td
            .call(
                "history.ls",
                json!({"filter": "f.status >= (", "scope": "all"}),
            )
            .await
            .expect_err("bad rhai");
        assert_eq!(bad_rhai.code, "usage");

        // Runtime error reports rhai_errors / rhai_error in meta.
        let rt_err = td
            .call(
                "history.ls",
                json!({"filter": "throw \"boom\"", "scope": "all"}),
            )
            .await
            .expect("runtime error handled");
        assert_eq!(ids_of(&rt_err), Vec::<String>::new());
        assert_eq!(rt_err["meta"]["rhai_errors"], json!(3));
        assert!(
            rt_err["meta"]["rhai_error"]
                .as_str()
                .is_some_and(|s| s.contains("boom")),
            "{rt_err}"
        );
    }

    #[tokio::test]
    async fn out_read_masks_sliding_four_byte_windows_and_history_request_masks_binary_bodies() {
        use base64::Engine as _;

        let td = super::super::http::test_support::TestDaemon::new("history-out-and-bin-mask");
        let secret = "hunter2secret99";
        td.cx
            .d
            .vault
            .secret_set(None, "token", "tok", secret.as_bytes(), &json!({}))
            .expect("secret");

        // 1) out.read sliding 4-byte window must leak zero substrings of a vault secret.
        let out_dir = td.cx.d.paths.dir.join("out");
        std::fs::create_dir_all(&out_dir).expect("mkdir out");
        let payload = format!("prefix={secret}&suffix=ok");
        std::fs::write(out_dir.join("12345.owner"), format!("{}\n", td.cx.s.id)).expect("owner");
        std::fs::write(out_dir.join("12345.json"), payload.as_bytes()).expect("json");

        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "never".into());
        for off in 0..payload.len() {
            let end = (off + 4).min(payload.len());
            let r = td
                .call(
                    "out.read",
                    json!({"id": "kage://out/12345", "range": format!("{off}:{end}")}),
                )
                .await
                .expect("out.read");
            let text = r["text"].as_str().expect("text");
            for part in ["hunt", "nter", "2sec", "ecre", "et99"] {
                assert!(
                    !text.contains(part),
                    "range {off}:{end} leaked {part}: {text}"
                );
            }
        }

        // 2) history.request masks non-UTF-8 binary request bodies before base64 encoding.
        let mut raw_body = vec![0xff, 0xfe, 0x00];
        raw_body.extend_from_slice(secret.as_bytes());
        raw_body.extend_from_slice(&[0x00, 0x80]);
        let ex_id = td
            .cx
            .d
            .traffic
            .record_raw(RawExchange {
                method: "POST".into(),
                url: "https://bin.test/upload".into(),
                request_headers: vec![("Host".into(), "bin.test".into())],
                request_body: raw_body,
                status: 200,
                ..RawExchange::default()
            })
            .expect("record raw");

        let req = td
            .call("history.request", json!({"id": ex_id}))
            .await
            .expect("history.request");
        assert_eq!(req["body_base64"], true);
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(req["body"].as_str().expect("b64"))
            .expect("valid base64");
        assert!(
            !decoded
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "history.request binary body leaked secret"
        );
        assert!(
            decoded.windows("‹".len()).any(|w| w == "‹".as_bytes()),
            "history.request binary body missing mask"
        );

        // Under vault.reveal=always, both out.read and history.request return unmasked bytes.
        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "always".into());
        let r_all = td
            .call("out.read", json!({"id": "kage://out/12345"}))
            .await
            .expect("out.read revealed");
        assert!(r_all["text"].as_str().unwrap().contains(secret));
        let req_rev = td
            .call("history.request", json!({"id": ex_id}))
            .await
            .expect("history.request revealed");
        let decoded_rev = base64::engine::general_purpose::STANDARD
            .decode(req_rev["body"].as_str().expect("b64"))
            .expect("valid base64");
        assert!(
            decoded_rev
                .windows(secret.len())
                .any(|w| w == secret.as_bytes())
        );
    }

    /// A store with a credential in every request and a vault value in one response.
    fn secrets_fixture(name: &str) -> super::super::http::test_support::TestDaemon {
        let td = super::super::http::test_support::TestDaemon::new(name);
        td.cx
            .d
            .vault
            .secret_set(None, "secret", "tok", b"vaultSecret77", &json!({}))
            .expect("set secret");
        for (i, body) in [
            r#"{"role":"admin","next":"user"}"#,
            r#"{"role":"user"}"#,
            r#"{"role":"vaultSecret77"}"#,
        ]
        .into_iter()
        .enumerate()
        {
            td.cx
                .d
                .traffic
                .record_raw(RawExchange {
                    method: "GET".into(),
                    url: format!("https://t.test/users/{i}"),
                    request_headers: vec![("Authorization".into(), "Bearer headerSecret55".into())],
                    status: 200,
                    response_headers: vec![("Content-Type".into(), "application/json".into())],
                    response_body: body.into(),
                    ..RawExchange::default()
                })
                .expect("record");
        }
        td
    }

    #[tokio::test]
    async fn guessing_a_hidden_value_answers_like_a_wrong_guess() {
        let td = secrets_fixture("history-guesses");
        for (right, wrong) in [
            ("headerSecret55", "headerSecret56"),
            ("vaultSecret77", "vaultSecret78"),
            ("\"role\":\"vaultS", "\"role\":\"vaultT"),
        ] {
            for (func, opt) in [
                ("history.search", "text"),
                ("history.search", "regex"),
                ("history.ls", "text"),
                ("history.ls", "body"),
                ("history.aggregate", "extract"),
            ] {
                let call = |guess: &str| td.call(func, json!({opt: guess, "scope": "all"}));
                let got = call(right).await.expect(func);
                assert_eq!(got, call(wrong).await.expect(func), "{func} {opt} {right}");
                assert_eq!(got["meta"]["scanned"], 3, "{func} {opt}");
            }
        }
        let shown = td
            .call(
                "history.search",
                json!({"text": "\"role\":\"user", "scope": "all"}),
            )
            .await
            .expect("search");
        assert_eq!(shown["meta"]["matched"], 1, "{shown}");
    }

    #[tokio::test]
    async fn history_aggregate_groups_and_extracts() {
        let td = secrets_fixture("history-aggregate");
        let groups = td
            .call(
                "history.aggregate",
                json!({"by": ["path", "status"], "samples": 1, "scope": "all"}),
            )
            .await
            .expect("groups");
        assert_eq!(groups["groups"][0]["key"], json!(["/users/{id}", "200"]));
        assert_eq!(groups["groups"][0]["count"], 3);
        assert_eq!(
            groups["groups"][0]["samples"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(groups["meta"]["matched"], 3);

        let values = td
            .call(
                "history.aggregate",
                json!({"extract": r#"":"(\w+)""#, "scope": "all"}),
            )
            .await
            .expect("values");
        assert_eq!(values["values"][0]["value"], "user");
        assert_eq!(values["values"][0]["count"], 2);
        assert_eq!(values["meta"]["distinct"], 2, "a masked value has no word");
        assert!(!values.to_string().contains("vaultSecret77"), "{values}");

        for (bad, why) in [
            (json!({"by": ["size"]}), "by must be of"),
            (json!({"by": ["host"], "extract": "x"}), "not both"),
            (json!({"extract": "("}), "extract:"),
            (json!({"extract": "x", "in": "cookies"}), "in"),
        ] {
            let err = td
                .call("history.aggregate", bad.clone())
                .await
                .expect_err("refused");
            assert_eq!(err.code, "usage", "{bad}");
            assert!(err.message.contains(why), "{bad}: {}", err.message);
        }
    }

    #[tokio::test]
    async fn history_aggregate_audits_every_direct_reveal() {
        let td = secrets_fixture("history-aggregate-audit");
        for args in [
            json!({"by": ["shape"]}),
            json!({"by": ["path"]}),
            json!({"q": "resp:role"}),
            json!({"extract": "role"}),
        ] {
            for reveal in [true, false] {
                let mut args = args.clone();
                args["reveal"] = json!(reveal);
                let mut events = td.cx.d.events.subscribe();
                td.call("history.aggregate", args.clone())
                    .await
                    .expect("aggregate");
                let audited = std::iter::from_fn(|| events.try_recv().ok())
                    .filter(|e| e.kind == "vault-reveal")
                    .count();
                assert_eq!(audited, usize::from(reveal), "{args}");
            }
        }
    }

    #[tokio::test]
    async fn history_ls_filter_forms_match_q_twins_and_reject_bad_values() {
        let td = super::super::http::test_support::TestDaemon::new("history-ls-twins");
        let rec = |url: &str, status: i32, body: &[u8]| {
            td.cx
                .d
                .traffic
                .record_raw(RawExchange {
                    method: "GET".into(),
                    url: url.into(),
                    status,
                    response_headers: vec![("Content-Type".into(), "text/plain".into())],
                    response_body: body.to_vec(),
                    ..RawExchange::default()
                })
                .expect("record")
        };
        let u1 = rec("http://127.0.0.1:8080/api/users/1", 200, b"tok_alpha");
        let u2 = rec("http://127.0.0.1:9090/api/users/2", 404, b"tok_beta");
        let u3 = rec("http://127.0.0.1:8080/api/orders/9", 500, b"tok_gamma");
        let ids = |v: &Value| -> Vec<String> {
            v["items"]
                .as_array()
                .expect("items")
                .iter()
                .filter_map(|r| r["id"].as_str().map(str::to_owned))
                .collect()
        };

        for (flag_args, q_twin) in [
            (json!({"status": "4xx,500"}), "status:4xx,500"),
            (json!({"status": ">=400"}), "status:>=400"),
            (json!({"path": "/api/users/1"}), "path:/api/users/1"),
            (json!({"host": "127.0.0.1:8080"}), "host:127.0.0.1:8080"),
            (json!({"host": "*.0.0.1"}), "host:*.0.0.1"),
        ] {
            let a = td
                .call("history.ls", flag_args.clone())
                .await
                .expect("flag");
            let b = td
                .call("history.ls", json!({"q": q_twin}))
                .await
                .expect("q twin");
            assert_eq!(ids(&a), ids(&b), "{flag_args} vs q={q_twin}");
            assert!(!ids(&a).is_empty(), "{flag_args} should match");
            assert_eq!(a["meta"]["total"], ids(&a).len(), "{flag_args}: {a}");
            let mut uncounted = flag_args.clone();
            uncounted["count"] = json!(false);
            let c = td.call("history.ls", uncounted).await.expect("uncounted");
            assert_eq!(ids(&a), ids(&c), "{flag_args}");
            assert_eq!(c["meta"], json!({"next": null}), "{flag_args}");
            // A scan for text examines the rows that pass only.
            let mut text = flag_args.clone();
            text["text"] = json!("tok_");
            let t = td.call("history.ls", text).await.expect("text");
            assert_eq!(t["meta"]["scanned"], a["meta"]["total"], "{flag_args}: {t}");
        }
        // Quotes and backslashes are text, and a URL names its host.
        for (args, found) in [
            (json!({"path": "/a b\\"}), 0),
            (json!({"path": "\"users\" OR x"}), 0),
            (json!({"host": "http://127.0.0.1:9090/"}), 1),
        ] {
            let got = td.call("history.ls", args.clone()).await.expect("literal");
            assert_eq!(got["meta"]["total"], found, "{args}: {got}");
        }

        // Paths containing `{` keep matching url_template directly.
        let tpl = td
            .call("history.ls", json!({"path": "/api/users/{id}"}))
            .await
            .expect("template path");
        assert_eq!(ids(&tpl).len(), 2, "{tpl}");

        // Promoted host filter combines with text search without dropping snippets.
        let combo = td
            .call(
                "history.ls",
                json!({"host": "127.0.0.1:8080", "text": "tok_"}),
            )
            .await
            .expect("host+text");
        assert_eq!(ids(&combo), vec![u3.clone(), u1.clone()]);
        assert!(!ids(&combo).contains(&u2));

        // Bad status exits with usage error listing accepted forms (both standalone and with regex).
        for args in [
            json!({"status": "foo"}),
            json!({"status": "foo bar"}),
            json!({"status": "foo", "regex": "tok_"}),
            json!({"status": "foo", "q": "host:a"}),
        ] {
            let err = td
                .call("history.ls", args.clone())
                .await
                .expect_err("bad status");
            assert_eq!(err.code, "usage", "{args}: {err:?}");
            assert!(err.message.contains("404"), "{args}: {}", err.message);
            assert!(err.message.contains("4xx"), "{args}: {}", err.message);
        }

        // Bad origin is rejected by enum_values.
        let err = td
            .call("history.ls", json!({"origin": "foo"}))
            .await
            .expect_err("bad origin");
        assert_eq!(err.code, "usage", "{err:?}");
        assert!(err.message.contains("proxy"), "{}", err.message);

        // Missing exchange errors name the fix instead of leaking SQL text.
        let err = td
            .call("history.show", json!({"id": "zzz"}))
            .await
            .expect_err("missing");
        assert_eq!(err.code, "not_found", "{err:?}");
        assert_eq!(err.message, "no exchange zzz (hint: kage ls)");
    }

    #[tokio::test]
    async fn empty_scoped_pages_count_only_hidden_rows_that_match() {
        let td = super::super::http::test_support::TestDaemon::new("history-hidden-meta");
        td.cx
            .d
            .traffic
            .record_raw(RawExchange {
                method: "GET".into(),
                url: "https://other.net:443/secret".into(),
                status: 200,
                response_headers: vec![("Content-Type".into(), "text/plain".into())],
                response_body: b"tok_hidden".to_vec(),
                ..RawExchange::default()
            })
            .expect("record out");
        td.cx
            .d
            .traffic
            .record_raw(RawExchange {
                method: "GET".into(),
                url: "https://app.target.test/ok".into(),
                status: 200,
                response_headers: vec![("Content-Type".into(), "text/plain".into())],
                response_body: b"tok_in".to_vec(),
                ..RawExchange::default()
            })
            .expect("record in");
        let rules = kage_scope::ScopeRules::parse(&kage_scope::ScopeFile {
            include: vec!["*.target.test".into()],
            exclude: vec![],
            locked: false,
            enforce: false,
        })
        .expect("scope rules");
        td.cx.d.traffic.set_scope(Some(rules)).expect("set scope");

        let q_empty = td
            .call("history.ls", json!({"q": "status:500"}))
            .await
            .expect("q empty");
        // The row outside the scope has another status, which nobody looked at.
        let meta = &q_empty["meta"];
        assert_eq!(
            (&meta["matched"], &meta["scope"]),
            (&json!(0), &json!("in"))
        );
        assert_eq!(meta["note"], json!(NOT_SEARCHED));
        assert!(meta.get("hidden").is_none(), "{meta}");
        for (args, hidden) in [
            (json!({"q": "", "method": "GET", "host": "other.net"}), 1),
            (json!({"host": "other.net:443"}), 1),
            (
                json!({"method": "put,get", "host": "b.test, https://other.net/"}),
                1,
            ),
            (json!({"method": "PUT,POST", "host": "other.net"}), 0),
            (json!({"path": "/secret", "status": ">=200"}), 1),
            (json!({"path": "/none"}), 0),
            (json!({"q": "status:500", "path": "/none"}), 0),
            (json!({"text": "tok_hidden", "host": "app."}), 0),
        ] {
            let got = td.call("history.ls", args.clone()).await.expect("ls");
            assert_eq!(got["items"], json!([]), "{args}");
            assert_eq!(got["meta"]["hidden"], hidden, "{args}: {got}");
            assert!(got["meta"].get("note").is_none(), "{args}: {got}");
        }

        let q_status = td
            .call("history.ls", json!({"status": "404"}))
            .await
            .expect("status 404");
        assert_eq!(q_status["meta"]["scope"], json!("in"));

        let s_empty = td
            .call("history.search", json!({"text": "tok_hidden"}))
            .await
            .expect("search hidden");
        assert_eq!(s_empty["meta"]["matched"], json!(0));
        assert_eq!(s_empty["meta"]["scope"], json!("in"));
        assert_eq!(s_empty["meta"]["note"], json!(NOT_SEARCHED));
        assert!(s_empty["meta"].get("hidden").is_none(), "{s_empty}");

        let s_all = td
            .call(
                "history.search",
                json!({"text": "tok_", "host": "other.net", "scope": "all"}),
            )
            .await
            .expect("search host");
        assert_eq!(s_all["items"].as_array().expect("items").len(), 1);
        assert_eq!(
            s_all["items"][0]["url"],
            json!("https://other.net:443/secret")
        );

        let s_port = td
            .call(
                "history.search",
                json!({"text": "tok_", "host": "other.net:443", "scope": "all"}),
            )
            .await
            .expect("search host port");
        assert_eq!(s_port["items"].as_array().expect("items").len(), 1);

        let s_wrong_port = td
            .call(
                "history.search",
                json!({"text": "tok_", "host": "other.net:8443", "scope": "all"}),
            )
            .await
            .expect("search wrong port");
        assert_eq!(s_wrong_port["items"].as_array().expect("items").len(), 0);
    }
}

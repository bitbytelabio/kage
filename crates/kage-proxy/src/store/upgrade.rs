//! Brings exchanges edited before `exchange_versions` existed to the present form, in the
//! background after a store opens.
//!
//! Their row holds the request as the client sent it; what the rules and hooks made of it is
//! told by the applied lines of their trace, each with the new value of one field. From those
//! the request the server got is rebuilt and becomes the main version. A line without its value
//! (a sensitive rule, an archived exchange) leaves the row as it was, marked as holding the
//! original only. Rebuilt heads lack what the proxy itself changes on the wire.
//!
//! `exchanges.edited` is NULL in a row nobody has looked at yet, so an older version may use the
//! store in between: its rows are converted at the next open. What becomes of a row can change
//! its host: whoever selects exchanges by host to export or delete them has
//! [`Traffic::upgrade_hosts`] convert those first.

use std::borrow::Cow;
use std::sync::Arc;

use kage_engine::uri_hostname;
use kage_http::{BODY_DEPENDENT_HEADERS, canonical_key};
use kage_query::Sides;
use kage_query::url::{path_query, template_path};
use kage_rewrite::{
    ACTION_DELETE_HEADER, ACTION_DROP, ACTION_EDIT, ACTION_REPLACE_FIRST_LINE, ACTION_RESPOND,
    ACTION_SET_TARGET, FIELD_RESPONSE, FIELD_TARGET, OUTCOME_APPLIED, PHASE_REQUEST,
    PHASE_RESPONSE,
};
use rusqlite::{OptionalExtension, ToSql, params};
use tracing::{info, warn};

use super::agent::{BodySide, head_header};
use super::sqlite_pool::{DbError, TextBytes, TxGuard, row_bytes, row_opt_string, row_string};
use super::text_index::{BodyText, IndexText, OPTIMIZE_SQL, delete_entries};
use super::versions::{Marks, OtherVersion, write_other};
use super::views::{RequestView, ResponseView, opt_nonempty};
use super::write::{StoredBody, sha256_hex};
use super::{Traffic, WriteLockErr};
use crate::error::{Error, Result};
use crate::rewrite::mask::{MASK, Tainted, mask_request, mask_response};

/// `PRAGMA user_version` of a store that holds no value of a sensitive rule: a development
/// version, whose stores have [`Marks`] but this number is lower, recorded them.
const MASKED: i64 = 3;
/// Unedited rows marked under one hold of the write lock.
const STEP: usize = 500;

/// The rows not looked at yet, by their index, which is empty once there are none.
const UNCONVERTED: &str = "FROM exchanges INDEXED BY idx_ex_unconverted WHERE edited IS NULL";
/// The id of one and whether its trace tells of an edit.
const ID_EDITED: &str = "id,EXISTS(SELECT 1 FROM exchange_rewrites r WHERE r.exchange_id=exchanges.id AND r.outcome='applied')";
/// The action in a hook's trace lines.
const HOOK: &str = "hook";

/// An applied line of a trace.
struct Line {
    phase: String,
    action: String,
    field: String,
    after_hash: String,
    after: Vec<u8>,
}

impl Line {
    /// The new value, when the trace holds it.
    fn value(&self) -> Option<&str> {
        (sha256_hex(&self.after) == self.after_hash)
            .then(|| str::from_utf8(&self.after).ok())
            .flatten()
    }
}

/// One version of a message, its head taken apart.
#[derive(Clone, PartialEq)]
struct Message {
    method: String,
    url: String,
    proto: String,
    status: i32,
    fields: Vec<(String, String)>,
    /// `None`: as it was.
    body: Option<Vec<u8>>,
}

impl Message {
    fn request(method: &str, url: &str, head: &str) -> Self {
        let (line, fields) = split_head(head);
        Self {
            method: method.to_owned(),
            url: url.to_owned(),
            proto: line.rsplit(' ').next().unwrap_or_default().to_owned(),
            status: 0,
            fields,
            body: None,
        }
    }

    fn response(status: i32, head: &str) -> Self {
        Self {
            method: String::new(),
            url: String::new(),
            proto: String::new(),
            status,
            fields: split_head(head).1,
            body: None,
        }
    }

    fn head(&self) -> String {
        let mut out = if self.method.is_empty() {
            format!("HTTP {}\n", self.status)
        } else {
            let target = self.url.parse::<http::Uri>().ok();
            let target = target.as_ref().map_or("/", kage_rewrite::request_uri);
            format!("{} {target} {}\n", self.method, self.proto)
        };
        for (k, v) in &self.fields {
            out.push_str(k);
            out.push_str(": ");
            out.push_str(v);
            out.push('\n');
        }
        out
    }

    /// Puts `values` where the header `name` was, or last.
    fn set(&mut self, name: &str, values: &[&str]) {
        let at = self
            .fields
            .iter()
            .position(|(k, _)| k.eq_ignore_ascii_case(name))
            .unwrap_or(self.fields.len());
        self.fields.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        let name = canonical_key(name);
        self.fields.splice(
            at..at,
            values.iter().map(|v| (name.clone(), (*v).to_owned())),
        );
    }

    fn has(&self, name: &str) -> bool {
        self.fields
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    }

    /// Replays the applied `lines`; `None` when one lacks its new value.
    fn replay(mut self, lines: &[&Line]) -> Option<Self> {
        let last_body = lines.iter().rposition(|l| l.field == "body");
        for (i, l) in lines.iter().enumerate() {
            match l.field.as_str() {
                // Only the last body of a phase is in the trace.
                "body" if Some(i) != last_body => {}
                "body" => {
                    if sha256_hex(&l.after) != l.after_hash {
                        return None;
                    }
                    for h in BODY_DEPENDENT_HEADERS {
                        self.set(h, &[]);
                    }
                    self.set("Content-Length", &[&l.after.len().to_string()]);
                    self.body = Some(l.after.clone());
                }
                "method" => self.method = l.value()?.to_owned(),
                "status" => self.status = l.value()?.trim().parse().ok()?,
                "url" if l.action == ACTION_SET_TARGET => {
                    let to: http::Uri = l.value()?.parse().ok()?;
                    let authority = to.authority()?.as_str();
                    let was: http::Uri = self.url.parse().ok()?;
                    let target = kage_rewrite::request_uri(&was);
                    self.url = format!("{}://{authority}{target}", to.scheme_str()?);
                    self.set("Host", &[authority]);
                }
                "url" => {
                    let mut target = l.value()?;
                    if l.action == ACTION_REPLACE_FIRST_LINE {
                        let mut parts = target.splitn(3, ' ');
                        self.method = parts.next()?.to_owned();
                        target = parts.next()?;
                    }
                    let was: http::Uri = self.url.parse().ok()?;
                    let pq = target.parse().ok()?;
                    self.url = kage_rewrite::with_path_and_query(&was, pq)
                        .ok()?
                        .to_string();
                }
                field => {
                    let name = field.strip_prefix("header:")?;
                    if l.action == ACTION_DELETE_HEADER {
                        self.set(name, &[]);
                        continue;
                    }
                    match l.value()? {
                        // The trace of a hook does not tell a removed header from an empty one.
                        "" if l.action == HOOK && self.has(name) => self.set(name, &[]),
                        v => self.set(name, &v.split('\n').collect::<Vec<_>>()),
                    }
                }
            }
        }
        Some(self)
    }
}

/// The start line of a stored head and its header fields.
fn split_head(head: &str) -> (&str, Vec<(String, String)>) {
    let mut lines = head.lines();
    let first = lines.next().unwrap_or_default();
    let fields = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();
    (first, fields)
}

/// The fields sensitive rules wrote in `phase`, told from the values its lines lack.
fn tainted(lines: &[Line], phase: &str) -> Tainted {
    let mut out = Tainted::new();
    let lines: Vec<&Line> = lines.iter().filter(|l| l.phase == phase).collect();
    let last_body = lines.iter().rposition(|l| l.field == "body");
    for (i, l) in lines.iter().enumerate() {
        let told = l.action.is_empty()
            || matches!(
                l.action.as_str(),
                ACTION_EDIT | ACTION_DROP | ACTION_DELETE_HEADER
            )
            || (l.field == "body" && Some(i) != last_body);
        if told || l.value().is_some() || sha256_hex(&l.after) == l.after_hash {
            continue;
        }
        if l.action == ACTION_REPLACE_FIRST_LINE {
            out.insert("method".to_owned());
        }
        out.insert(match l.action.as_str() {
            ACTION_SET_TARGET => FIELD_TARGET.to_owned(),
            _ => l.field.clone(),
        });
    }
    out
}

/// Forgets the blobs exchange `id` no longer uses; the next GC removes them.
fn drop_unused_refs(tx: &TxGuard, id: &str) -> Result<(), DbError> {
    tx.exec(
        "DELETE FROM blob_refs WHERE exchange_id=?1 AND hash NOT IN (
            SELECT req_blob FROM exchange_bodies WHERE id=?1 AND req_blob IS NOT NULL
            UNION ALL SELECT resp_blob FROM exchange_bodies WHERE id=?1 AND resp_blob IS NOT NULL
            UNION ALL SELECT blob FROM exchange_versions WHERE exchange_id=?1 AND blob IS NOT NULL
            UNION ALL SELECT after_blob FROM exchange_rewrites WHERE exchange_id=?1 AND after_blob IS NOT NULL
            UNION ALL SELECT payload_blob FROM stream_messages WHERE exchange_id=?1 AND payload_blob IS NOT NULL
            UNION ALL SELECT payload_blob FROM stream_message_edits WHERE exchange_id=?1 AND payload_blob IS NOT NULL)",
        [id],
    )?;
    Ok(())
}

/// A stored exchange and its applied trace.
struct Stored {
    rowid: i64,
    method: String,
    url: String,
    status: i32,
    req_head: String,
    resp_head: String,
    req: (Vec<u8>, Option<String>, i64),
    resp: (Vec<u8>, Option<String>, i64),
    lines: Vec<Line>,
}

/// What becomes of it.
#[derive(Default)]
struct Converted {
    marks: Marks,
    /// The request the server got.
    request: Option<Message>,
    /// The response the client got.
    response: Option<Message>,
    /// A rule answered: the recorded response is its answer, the server gave none.
    answered: bool,
}

fn convert(x: &Stored) -> Converted {
    let (resp_lines, req_lines): (Vec<&Line>, Vec<&Line>) =
        x.lines.iter().partition(|l| l.phase == PHASE_RESPONSE);
    let mut out = Converted {
        answered: req_lines.iter().any(|l| l.action == ACTION_RESPOND),
        ..Converted::default()
    };
    let req_lines: Vec<&Line> = req_lines
        .into_iter()
        .filter(|l| l.action != ACTION_RESPOND)
        .collect();
    if !req_lines.is_empty() {
        let client = Message::request(&x.method, &x.url, &x.req_head);
        match client.clone().replay(&req_lines) {
            Some(sent) if sent == client => {}
            Some(sent) => {
                out.marks.edited = Sides::REQ;
                out.request = Some(sent);
            }
            None => {
                out.marks.edited = Sides::REQ;
                out.marks.original_only = Sides::REQ;
            }
        }
    }
    if out.answered {
        out.marks.edited = out.marks.edited.or(Sides::RESP);
        out.marks.dropped = Sides::REQ;
        out.response = Some(Message::response(x.status, &x.resp_head));
    } else if !resp_lines.is_empty() {
        let server = Message::response(x.status, &x.resp_head);
        match server.clone().replay(&resp_lines) {
            Some(got) if got == server => {}
            got => {
                out.marks.edited = out.marks.edited.or(Sides::RESP);
                if got.is_none() {
                    out.marks.original_only = out.marks.original_only.or(Sides::RESP);
                }
                out.response = got;
            }
        }
    }
    out
}

impl Traffic {
    /// Removes what older versions and development versions left wrong and starts converting the
    /// exchanges an older version recorded, if there are any.
    pub(super) fn start_upgrade(self: &Arc<Self>) {
        if let Err(err) = self.purge_orphans() {
            warn!(err = %err, "[traffic] versions of deleted exchanges left");
        }
        if let Err(err) = self.mask_recorded() {
            warn!(err = %err, "[traffic] values of sensitive rules left, will continue at the next start");
        }
        let pending =
            self.db
                .query_row(&format!("SELECT EXISTS(SELECT 1 {UNCONVERTED})"), [], |r| {
                    r.get(0)
                });
        match pending {
            Ok(false) => {}
            Ok(true) => {
                let t = Arc::downgrade(self);
                self.spawn_reaping(move || {
                    let mut converted = 0;
                    // One strong reference per step: the store can go away between them.
                    while let Some(t) = t.upgrade() {
                        match t.upgrade_step() {
                            Ok(Some(n)) => converted += n,
                            Ok(None) => {
                                info!("[traffic] converted {converted} edited exchanges to both versions");
                                return;
                            }
                            Err(err) => {
                                warn!(err = %err, "[traffic] converting edited exchanges stopped, will continue at the next start");
                                return;
                            }
                        }
                        if *t.closed.0.lock().unwrap_or_else(|e| e.into_inner()) {
                            return;
                        }
                    }
                });
            }
            Err(err) => warn!(err = %err, "[traffic] cannot tell which exchanges to convert"),
        }
    }

    /// An older version deletes exchanges without their other versions.
    fn purge_orphans(&self) -> Result<(), DbError> {
        for table in ["exchange_versions", "stream_message_edits", "open_streams"] {
            // Reads the primary keys only.
            let gone: Vec<String> = self.db.with_conn(|c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT DISTINCT t.exchange_id FROM {table} t WHERE NOT EXISTS(SELECT 1 FROM exchanges e WHERE e.id=t.exchange_id)"
                ))?;
                stmt.query_map([], |r| row_string(r, 0))?
                    .collect::<rusqlite::Result<_>>()
                    .map_err(DbError::from)
            })?;
            for ids in gone.chunks(STEP) {
                let _w = self.wmu.lock().unwrap_or_else(WriteLockErr::into_inner);
                self.db.exec(
                    &format!(
                        "DELETE FROM {table} WHERE exchange_id IN (SELECT value FROM json_each(?))"
                    ),
                    [serde_json::Value::from(ids).to_string()],
                )?;
            }
        }
        Ok(())
    }

    /// Converts the next exchanges; how many of them were edited, `None` when none are left.
    fn upgrade_step(&self) -> Result<Option<usize>> {
        let rows = self.unconverted(
            &format!("SELECT {ID_EDITED} {UNCONVERTED} LIMIT {STEP}"),
            &[],
        )?;
        if rows.is_empty() {
            return Ok(None);
        }
        self.upgrade_rows(rows).map(Some)
    }

    /// Converts the exchanges `hosts` (a predicate over `exchanges`) selects, now or once they
    /// are converted. Until it returns, exporting or deleting them by host would miss some and
    /// take others for theirs.
    pub(crate) fn upgrade_hosts(&self, hosts: &str, args: &[&dyn ToSql]) -> Result<()> {
        let rows = self.unconverted(
            &format!(
                "SELECT {ID_EDITED} {UNCONVERTED} AND ({hosts} OR EXISTS(SELECT 1 FROM exchange_rewrites r WHERE r.exchange_id=exchanges.id AND r.outcome='{OUTCOME_APPLIED}' AND r.action='{ACTION_SET_TARGET}'))"
            ),
            args,
        )?;
        self.upgrade_rows(rows)?;
        Ok(())
    }

    fn unconverted(&self, sql: &str, args: &[&dyn ToSql]) -> Result<Vec<(String, bool)>, DbError> {
        self.db.with_conn(|c| {
            let mut stmt = c.prepare(sql)?;
            stmt.query_map(args, |r| Ok((row_string(r, 0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()
                .map_err(DbError::from)
        })
    }

    /// Converts `rows`, each with whether its trace tells of an edit; how many did.
    fn upgrade_rows(&self, rows: Vec<(String, bool)>) -> Result<usize> {
        let (edited, plain): (Vec<_>, Vec<_>) = rows.into_iter().partition(|r| r.1);
        for ids in plain.chunks(STEP) {
            let ids: Vec<&str> = ids.iter().map(|r| r.0.as_str()).collect();
            let _w = self.wmu.lock().unwrap_or_else(WriteLockErr::into_inner);
            self.db.exec(
                "UPDATE exchanges SET edited=0 WHERE edited IS NULL AND id IN (SELECT value FROM json_each(?))",
                [serde_json::Value::from(ids).to_string()],
            )?;
        }
        for (id, _) in &edited {
            self.upgrade_one(id)?;
        }
        Ok(edited.len())
    }

    /// Masks the values of sensitive rules a development version stored.
    fn mask_recorded(&self) -> Result<()> {
        let version: i64 = self.db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version >= MASKED {
            return Ok(());
        }
        // Sides already masked or in their original version hold none.
        let ids: Vec<String> = self.db.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT DISTINCT r.exchange_id FROM exchange_rewrites r JOIN exchanges e ON e.id=r.exchange_id WHERE r.outcome=? AND r.after_blob IS NULL AND COALESCE(length(r.after_inline),0)=0 AND e.edited&3<>0 AND e.edited&192=0",
            )?;
            stmt.query_map([OUTCOME_APPLIED], |r| row_string(r, 0))?
                .collect::<rusqlite::Result<_>>()
                .map_err(DbError::from)
        })?;
        let mut masked = self.mask_messages()?;
        for id in &ids {
            masked += usize::from(self.mask_one(id)?);
        }
        let _w = self.wmu.lock().unwrap_or_else(WriteLockErr::into_inner);
        if masked > 0 {
            info!("[traffic] masked the values of sensitive rules in {masked} exchanges");
            if self.fts {
                // Deleted entries stay in the index until its segments merge.
                self.db.conn()?.exec_batch(OPTIMIZE_SQL)?;
            }
            self.gc_blobs()?;
            self.reclaim();
        }
        self.db
            .conn()?
            .exec_batch(&format!("PRAGMA user_version={MASKED}"))?;
        Ok(())
    }

    /// Masks the values of sensitive rules in exchange `id`: whether there were any.
    fn mask_one(&self, id: &str) -> Result<bool> {
        let Some(x) = self.stored(id)? else {
            return Ok(false);
        };
        let _w = self.wmu.lock().unwrap_or_else(WriteLockErr::into_inner);
        let mut tx = self.db.begin()?;
        let mut marks = Marks::from_bits(tx.query_row(
            "SELECT edited FROM exchanges WHERE id=?",
            [id],
            |r| r.get(0),
        )?);
        let holds = |side| marks.edited.has(side) && !marks.original_only.has(side);
        let mut request = tainted(&x.lines, PHASE_REQUEST);
        let mut response = holds(Sides::RESP).then(|| tainted(&x.lines, PHASE_RESPONSE));
        // The answer a rule gave is what the client got.
        if request.remove(FIELD_RESPONSE)
            && let Some(r) = &mut response
        {
            r.insert(FIELD_RESPONSE.to_owned());
        }
        if !holds(Sides::REQ) {
            request.clear();
        }
        let response = response.unwrap_or_default();
        if request.is_empty() && response.is_empty() {
            return Ok(false);
        }
        // What is overwritten is not to stay in the pages it leaves.
        tx.exec("PRAGMA secure_delete=ON", [])?;
        if !request.is_empty() {
            marks.masked = Sides::REQ;
            let mut v = RequestView {
                method: x.method.clone(),
                url: x.url.parse().ok(),
                head: x.req_head.clone(),
                ..RequestView::default()
            };
            mask_request(&mut v, &request);
            let url = v.url.as_ref().map(ToString::to_string).unwrap_or_default();
            let host = v.url.as_ref().map(uri_hostname).unwrap_or_default();
            let host = host.to_ascii_lowercase();
            tx.exec(
                "UPDATE exchanges SET method=?,url=?,host=?,url_template=?,ip=CASE WHEN ? THEN '' ELSE ip END WHERE id=?",
                params![
                    v.method,
                    url,
                    host,
                    template_path(path_query(&url).0),
                    request.contains(FIELD_TARGET),
                    id
                ],
            )?;
            tx.exec("DELETE FROM scope_ex WHERE id=?", [id])?;
            tx.exec(
                "UPDATE exchange_bodies SET req_head=? WHERE id=?",
                params![TextBytes(v.head.as_bytes()), id],
            )?;
            let masked_body = request.contains("body");
            if masked_body {
                tx.exec(
                    "UPDATE exchange_bodies SET req_body=?,req_blob=NULL WHERE id=?",
                    params![v.body, id],
                )?;
                tx.exec(
                    "UPDATE exchanges SET req_len=? WHERE id=?",
                    params![v.body.len() as i64, id],
                )?;
            }
            if self.fts {
                let req = if masked_body {
                    BodyText::of(&v.head, &v.body)
                } else {
                    self.stored_text(&v.head, &x.req)
                };
                let resp = self.stored_text(&x.resp_head, &x.resp);
                let index = IndexText::new(
                    &url,
                    &v.head,
                    Cow::Owned(req),
                    &x.resp_head,
                    Cow::Owned(resp),
                );
                delete_entries(&tx, "id=?", &[&id])?;
                index.insert(&tx, x.rowid)?;
                tx.exec(
                    "UPDATE exchanges SET fts_rev=? WHERE id=?",
                    params![index.rev, id],
                )?;
            }
        }
        if !response.is_empty() {
            marks.masked = marks.masked.or(Sides::RESP);
            let (status, head) = tx.query_row(
                "SELECT status,head FROM exchange_versions WHERE exchange_id=? AND side='resp'",
                [id],
                |r| Ok((r.get(0)?, row_string(r, 1)?)),
            )?;
            let mut v = ResponseView {
                status,
                head,
                ..ResponseView::default()
            };
            mask_response(&mut v, &response);
            tx.exec(
                "UPDATE exchange_versions SET status=?,head=? WHERE exchange_id=? AND side='resp'",
                params![v.status, TextBytes(v.head.as_bytes()), id],
            )?;
            if !v.body.is_empty() {
                tx.exec(
                    "UPDATE exchange_versions SET same_body=0,len=?,body=?,blob=NULL WHERE exchange_id=? AND side='resp'",
                    params![v.body.len() as i64, v.body, id],
                )?;
            }
        }
        tx.exec(
            "UPDATE exchanges SET edited=? WHERE id=?",
            params![marks.bits(), id],
        )?;
        drop_unused_refs(&tx, id)?;
        tx.commit()?;
        tx.exec("PRAGMA secure_delete=OFF", [])?;
        Ok(true)
    }

    /// Masks the WebSocket messages rules changed: which of the rules are sensitive was not
    /// recorded.
    fn mask_messages(&self) -> Result<usize> {
        const BY_RULE: &str = "payload IS NOT NULL AND edited_by LIKE '%\"kind\":\"rule\"%'";
        let _w = self.wmu.lock().unwrap_or_else(WriteLockErr::into_inner);
        let mut tx = self.db.begin()?;
        let ids: Vec<String> = tx
            .conn_ref()
            .prepare(&format!(
                "SELECT DISTINCT exchange_id FROM stream_message_edits WHERE {BY_RULE}"
            ))
            .and_then(|mut stmt| stmt.query_map([], |r| row_string(r, 0))?.collect())
            .map_err(DbError::from)?;
        if ids.is_empty() {
            return Ok(0);
        }
        tx.exec("PRAGMA secure_delete=ON", [])?;
        // The edited version of a message to the server is the main one.
        let mask = MASK.as_bytes();
        tx.exec(
            &format!("UPDATE stream_messages SET payload=?1,payload_blob=NULL,size=length(?1),truncated=0 WHERE direction='c2s' AND (exchange_id,seq) IN (SELECT exchange_id,seq FROM stream_message_edits WHERE {BY_RULE})"),
            [mask],
        )?;
        tx.exec(
            &format!("UPDATE stream_message_edits SET payload=?1,payload_blob=NULL,size=length(?1) WHERE {BY_RULE} AND (exchange_id,seq) IN (SELECT exchange_id,seq FROM stream_messages WHERE direction='s2c')"),
            [mask],
        )?;
        tx.exec(
            &format!("UPDATE stream_message_edits SET edited_by=replace(edited_by,'\"kind\":\"rule\"','\"kind\":\"rule\",\"sensitive\":true') WHERE {BY_RULE}"),
            [],
        )?;
        for id in &ids {
            drop_unused_refs(&tx, id)?;
        }
        tx.commit()?;
        tx.exec("PRAGMA secure_delete=OFF", [])?;
        Ok(ids.len())
    }

    fn stored(&self, id: &str) -> Result<Option<Stored>> {
        let row = self.db.query_row(
            "SELECT e.rowid,e.method,e.url,e.status,b.req_head,b.resp_head,b.req_body,b.req_blob,e.req_len,b.resp_body,b.resp_blob,e.resp_len FROM exchanges e JOIN exchange_bodies b ON b.id=e.id WHERE e.id=?",
            params![id],
            |r| {
                Ok(Stored {
                    rowid: r.get(0)?,
                    method: row_string(r, 1)?,
                    url: row_string(r, 2)?,
                    status: r.get::<_, Option<i32>>(3)?.unwrap_or(0),
                    req_head: row_string(r, 4)?,
                    resp_head: row_string(r, 5)?,
                    req: (row_bytes(r, 6)?, row_opt_string(r, 7)?, r.get(8)?),
                    resp: (row_bytes(r, 9)?, row_opt_string(r, 10)?, r.get(11)?),
                    lines: Vec::new(),
                })
            },
        );
        let mut x = match row {
            Ok(x) => x,
            Err(DbError::NoRows) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let lines: Vec<(Line, Option<String>)> = self.db.with_conn(|c| {
            let mut stmt = c.prepare_cached(
                "SELECT phase,COALESCE(action,''),COALESCE(field,''),COALESCE(after_hash,''),after_inline,after_blob FROM exchange_rewrites WHERE exchange_id=? AND outcome=? ORDER BY seq",
            )?;
            stmt.query_map(params![id, OUTCOME_APPLIED], |r| {
                Ok((
                    Line {
                        phase: row_string(r, 0)?,
                        action: row_string(r, 1)?,
                        field: row_string(r, 2)?,
                        after_hash: row_string(r, 3)?,
                        after: row_bytes(r, 4)?,
                    },
                    row_opt_string(r, 5)?.filter(|h| !h.is_empty()),
                ))
            })?
            .collect::<rusqlite::Result<_>>()
            .map_err(DbError::from)
        })?;
        for (mut l, blob) in lines {
            if let Some(hash) = blob {
                // Without its blob the value is unknown: the hash of the preview differs.
                l.after = self.read_blob(&hash).unwrap_or(l.after);
            }
            x.lines.push(l);
        }
        Ok(Some(x))
    }

    fn upgrade_one(&self, id: &str) -> Result<()> {
        let x = self.stored(id)?;
        let c = x.as_ref().map(convert).unwrap_or(Converted {
            marks: Marks {
                edited: Sides::REQ,
                original_only: Sides::REQ,
                ..Marks::default()
            },
            ..Converted::default()
        });
        // Bodies and index text need no lock.
        let sent = c.request.as_ref().map(|m| (m.head(), m));
        let sent_body = c.request.as_ref().and_then(|m| m.body.as_deref());
        let sent_body = sent_body.map(|b| {
            let ct = sent.as_ref().map(|(h, _)| head_header(h, "Content-Type"));
            (b, self.prepare_body(b, &ct.unwrap_or_default()))
        });
        let index = match &x {
            Some(x) if self.fts && (sent.is_some() || c.answered) => {
                let url = sent
                    .as_ref()
                    .map_or(x.url.as_str(), |(_, m)| m.url.as_str());
                let head = sent
                    .as_ref()
                    .map_or(x.req_head.as_str(), |(h, _)| h.as_str());
                let req = match &sent_body {
                    Some((b, _)) => BodyText::of(head, b),
                    None => self.stored_text(head, &x.req),
                };
                let (resp_head, resp) = if c.answered {
                    ("", BodyText::none())
                } else {
                    (
                        x.resp_head.as_str(),
                        self.stored_text(&x.resp_head, &x.resp),
                    )
                };
                Some(IndexText::new(
                    url,
                    head,
                    Cow::Owned(req),
                    resp_head,
                    Cow::Owned(resp),
                ))
            }
            _ => None,
        };
        let got = c.response.as_ref().map(|m| (m.head(), m));
        let got_body = got.as_ref().and_then(|(h, m)| {
            let b = m.body.as_deref()?;
            Some((b, self.prepare_body(b, &head_header(h, "Content-Type"))))
        });

        let _w = self.wmu.lock().unwrap_or_else(WriteLockErr::into_inner);
        let mut tx = self.db.begin()?;
        let there = tx
            .conn_ref()
            .query_row(
                "SELECT 1 FROM exchanges WHERE id=? AND edited IS NULL",
                params![id],
                |_| Ok(()),
            )
            .optional()
            .map_err(DbError::from)?;
        if there.is_none() {
            return Ok(());
        }
        tx.exec(
            "UPDATE exchanges SET edited=? WHERE id=?",
            params![c.marks.bits(), id],
        )?;
        let Some(x) = &x else {
            tx.commit()?;
            return Ok(());
        };
        let stored = |b: &(Vec<u8>, Option<String>, i64)| StoredBody {
            inline: Some(b.0.clone().into()),
            hash: b.1.clone().unwrap_or_default(),
        };
        if let Some((head, m)) = &sent {
            let host = m.url.parse::<http::Uri>().ok();
            let host = host.as_ref().map(uri_hostname).unwrap_or_default();
            let host = host.to_ascii_lowercase();
            tx.exec(
                "UPDATE exchanges SET method=?,url=?,host=?,url_template=? WHERE id=?",
                params![
                    m.method,
                    m.url,
                    host,
                    template_path(path_query(&m.url).0),
                    id
                ],
            )?;
            self.scope_row_changed(&tx, (x.rowid, id), &host, &m.url)?;
            tx.exec(
                "UPDATE exchange_bodies SET req_head=? WHERE id=?",
                params![TextBytes(head.as_bytes()), id],
            )?;
            let client = OtherVersion {
                method: x.method.clone(),
                url: x.url.clone(),
                head: x.req_head.clone(),
                ..OtherVersion::default()
            };
            let was = sent_body.is_some().then(|| stored(&x.req));
            let was = was.as_ref().map(|b| (b, x.req.2));
            write_other(&tx, id, BodySide::Req, &client, was).map_err(Error::from)?;
        }
        if let Some((bytes, body)) = sent_body {
            let body = self.adopt_body(body);
            tx.exec(
                "UPDATE exchange_bodies SET req_body=?,req_blob=? WHERE id=?",
                params![body.inline.as_deref(), opt_nonempty(&body.hash), id],
            )?;
            tx.exec(
                "UPDATE exchanges SET req_len=? WHERE id=?",
                params![bytes.len() as i64, id],
            )?;
            if !body.hash.is_empty() {
                tx.exec(
                    "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                    params![body.hash, id],
                )?;
            }
        }
        if let Some((head, m)) = got {
            let version = OtherVersion {
                status: m.status,
                head,
                ..OtherVersion::default()
            };
            let answer = c.answered.then(|| (stored(&x.resp), x.resp.2));
            let body = got_body.map(|(b, p)| (self.adopt_body(p), b.len() as i64));
            let body = answer.or(body);
            let body = body.as_ref().map(|(b, len)| (b, *len));
            write_other(&tx, id, BodySide::Resp, &version, body).map_err(Error::from)?;
        }
        if c.answered {
            tx.exec(
                "UPDATE exchange_bodies SET resp_head='',resp_body=NULL,resp_blob=NULL WHERE id=?",
                params![id],
            )?;
            tx.exec(
                "UPDATE exchanges SET status=0,content_type='',resp_len=0 WHERE id=?",
                params![id],
            )?;
        }
        if let Some(index) = &index {
            delete_entries(&tx, "id=?", &[&id])?;
            index.insert(&tx, x.rowid)?;
            tx.exec(
                "UPDATE exchanges SET fts_rev=? WHERE id=?",
                params![index.rev, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The index text of a stored body; a search reads the body itself when its blob is lost.
    fn stored_text(&self, head: &str, body: &(Vec<u8>, Option<String>, i64)) -> BodyText {
        match body.1.as_deref().filter(|h| !h.is_empty()) {
            Some(hash) => BodyText::read(head, || self.open_blob(hash).map(|(r, _)| r))
                .unwrap_or_else(|_| BodyText::none().inexact()),
            None => BodyText::of(head, &body.0),
        }
    }
}

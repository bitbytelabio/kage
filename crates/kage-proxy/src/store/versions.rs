//! The two versions of an edited side of an exchange.
//!
//! `exchanges` and `exchange_bodies` hold what the server got and what it gave: the request
//! after every edit, the response before any. Lists, searches, scans, replays and evidence read
//! those. The other version of an edited side (the request as the client sent it, the response
//! as the client got it) is a row of `exchange_versions`; an exchange nobody edited has none.

use kage_engine::uri_hostname;
use kage_query::Sides;
use kage_query::url::{path_query, template_path};
use kage_rewrite::{
    OUTCOME_APPLIED, PHASE_RESPONSE, SOURCE_KIND_HOOK, SOURCE_KIND_RULE, TraceLine, snapshot_name,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::Traffic;
use super::agent::{BodySide, ExchangeParts, head_header};
use super::sqlite_pool::{DbError, TextBytes, TxGuard, row_bytes, row_opt_string, row_string};
use super::views::opt_nonempty;
use super::write::StoredBody;
use crate::error::{RecordError, RecordStep, Result};

/// The columns of an [`ExchangeMeta`](super::ExchangeMeta), its [`Marks`] last. A row recorded
/// before `exchanges.edited` existed has NULL there: it is edited when its trace has an applied
/// line, and shows the original of an edited request until `upgrade` rebuilds what was sent.
pub(crate) const META_COLS: &str = "id,ts,host,method,url_template,url,status,content_type,resp_len,path,origin,tag,parent_id,proto,ip,COALESCE(edited,(SELECT COALESCE(MAX(r.phase<>'response'),0)*17+COALESCE(MAX(r.phase='response'),0)*34 FROM exchange_rewrites r WHERE r.exchange_id=exchanges.id AND r.outcome='applied'))";

/// SQL predicate: the exchange was edited on either side.
pub(crate) const EDITED_SQL: &str = "COALESCE(edited&3,EXISTS(SELECT 1 FROM exchange_rewrites r WHERE r.exchange_id=exchanges.id AND r.outcome='applied'))";

/// Which sides of an exchange were edited, dropped, are known in one version only or lack the
/// values of sensitive rules: `exchanges.edited`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Marks {
    pub edited: Sides,
    pub dropped: Sides,
    pub original_only: Sides,
    pub masked: Sides,
}

impl Marks {
    pub(crate) fn bits(self) -> i64 {
        let two = |s: Sides| i64::from(s.has(Sides::REQ)) | i64::from(s.has(Sides::RESP)) << 1;
        two(self.edited)
            | two(self.dropped) << 2
            | two(self.original_only) << 4
            | two(self.masked) << 6
    }

    pub(crate) fn from_bits(bits: i64) -> Self {
        let two = |shift: i64| {
            let side = |bit: i64, s: Sides| {
                if bits >> (shift + bit) & 1 == 1 {
                    s
                } else {
                    Sides::NONE
                }
            };
            side(0, Sides::REQ).or(side(1, Sides::RESP))
        };
        Self {
            edited: two(0),
            dropped: two(2),
            original_only: two(4),
            masked: two(6),
        }
    }
}

/// Which version of an exchange to read. An unedited side has one version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Version {
    /// What the server got and gave: the request after every edit, the response before any.
    #[default]
    Wire,
    /// Before any edit: the request as the client sent it, the response as the server gave it.
    Original,
    /// After every edit: the request as the server got it, the response as the client got it.
    Edited,
}

impl Version {
    /// Reads `wire`, `original` or `edited` (empty: `wire`).
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "" | "wire" => Self::Wire,
            "original" => Self::Original,
            "edited" => Self::Edited,
            _ => return None,
        })
    }

    /// As [`Version::parse`] reads it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wire => "wire",
            Self::Original => "original",
            Self::Edited => "edited",
        }
    }

    /// The side whose version in `exchange_versions` this reads.
    fn stored_apart(self) -> Option<BodySide> {
        match self {
            Self::Wire => None,
            Self::Original => Some(BodySide::Req),
            Self::Edited => Some(BodySide::Resp),
        }
    }
}

/// Someone who changed or dropped a message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditedBy {
    /// `intercept` (by hand), `rule`, `hook` or `guard` (the embedder's veto).
    pub kind: String,
    /// The id of the rule or hook, else 0.
    pub id: i64,
    /// The name the rule or hook had then; empty for Intercept.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// What it changed: `method`, `url`, `status`, `body`, `header:<Name>`. Empty for a drop.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// Of a WebSocket message: a sensitive rule, and [`MASK`](crate::MASK) stands for the
    /// message it made.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sensitive: bool,
}

/// What was changed on an exchange's way through the proxy, and by whom.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edits {
    pub edited: Sides,
    pub dropped: Sides,
    /// Edited sides of which only the original is recorded.
    pub original_only: Sides,
    /// Sides a sensitive rule wrote to: [`MASK`](crate::MASK) stands for what it wrote.
    #[serde(default)]
    pub masked: Sides,
    pub request_by: Vec<EditedBy>,
    pub response_by: Vec<EditedBy>,
}

impl Edits {
    /// Whether anything was edited, and by which rules.
    pub(crate) fn rewritten_by(&self) -> (bool, Vec<i64>) {
        if self.edited.is_empty() {
            return (false, Vec::new());
        }
        let by = self.request_by.iter().chain(&self.response_by);
        let mut ids: Vec<i64> = by
            .filter(|b| b.kind == SOURCE_KIND_RULE && b.id != 0)
            .map(|b| b.id)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        (true, ids)
    }
}

/// The version of an edited side that is not the one in `exchange_bodies`.
#[derive(Debug, Default)]
pub(crate) struct OtherVersion {
    /// Of a request; empty for a response.
    pub method: String,
    pub url: String,
    /// Of a response; 0 for a request.
    pub status: i32,
    pub head: String,
    /// `None`: the same bytes as the version in `exchange_bodies`.
    pub body: Option<Vec<u8>>,
}

/// What to record of the changes made to an exchange.
#[derive(Debug, Default)]
pub(crate) struct Changes {
    pub lines: Vec<TraceLine>,
    /// The request as the client sent it, when it was edited.
    pub original_request: Option<OtherVersion>,
    /// The response as the client got it, when it was edited.
    pub edited_response: Option<OtherVersion>,
    pub dropped: Sides,
    /// Sides with [`MASK`](crate::MASK) in place of values.
    pub masked: Sides,
}

impl Changes {
    pub(crate) fn marks(&self) -> Marks {
        let mut edited = Sides::NONE;
        if self.original_request.is_some() {
            edited = edited.or(Sides::REQ);
        }
        if self.edited_response.is_some() {
            edited = edited.or(Sides::RESP);
        }
        Marks {
            edited,
            dropped: self.dropped,
            original_only: Sides::NONE,
            masked: self.masked,
        }
    }

    /// The versions to store apart.
    pub(crate) fn others(&self) -> impl Iterator<Item = (BodySide, &OtherVersion)> {
        let req = self.original_request.iter().map(|o| (BodySide::Req, o));
        let resp = self.edited_response.iter().map(|o| (BodySide::Resp, o));
        req.chain(resp)
    }
}

/// Stores `o` as the other version of `side` of exchange `id`; `body` is its stored body and
/// that one's length, `None` when it equals the main version's.
pub(crate) fn write_other(
    tx: &TxGuard,
    id: &str,
    side: BodySide,
    o: &OtherVersion,
    body: Option<(&StoredBody<'_>, i64)>,
) -> Result<(), RecordError> {
    let hash = body.and_then(|(b, _)| opt_nonempty(&b.hash));
    tx.exec(
        "INSERT OR REPLACE INTO exchange_versions(exchange_id,side,method,url,status,head,same_body,len,body,blob) VALUES(?,?,?,?,?,?,?,?,?,?)",
        params![
            id,
            side.key(),
            o.method,
            o.url,
            o.status,
            TextBytes(o.head.as_bytes()),
            body.is_none(),
            body.map_or(0, |(_, len)| len),
            body.and_then(|(b, _)| b.inline.as_deref()),
            hash
        ],
    )
    .map_err(RecordError::at(RecordStep::WriteVersion))?;
    if let Some(hash) = hash {
        tx.exec(
            "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
            params![hash, id],
        )
        .map_err(RecordError::at(RecordStep::RegisterBlobRef))?;
    }
    Ok(())
}

/// A row of `exchange_versions`.
pub(crate) struct OtherRow {
    pub method: String,
    pub url: String,
    pub status: i32,
    pub head: String,
    /// The body is the main version's.
    pub same_body: bool,
    pub len: i64,
    pub body: Vec<u8>,
    pub blob: Option<String>,
}

/// Who made the applied lines of a trace, per side, in order. Lines are
/// `(phase, source_kind, rule_id, hook_id, snapshot, field)`.
fn editors<'l>(
    lines: impl Iterator<Item = (&'l str, &'l str, i64, i64, &'l str, &'l str)> + Clone,
) -> (Vec<EditedBy>, Vec<EditedBy>) {
    let (mut req, mut resp): (Vec<EditedBy>, Vec<EditedBy>) = Default::default();
    for (phase, kind, rule_id, hook_id, _, field) in lines.clone() {
        let kind = if kind.is_empty() {
            SOURCE_KIND_RULE
        } else {
            kind
        };
        let id = if kind == SOURCE_KIND_HOOK {
            hook_id
        } else {
            rule_id
        };
        let side = if phase == PHASE_RESPONSE {
            &mut resp
        } else {
            &mut req
        };
        let at = side.iter().position(|e| e.kind == kind && e.id == id);
        let e = match at {
            Some(i) => &mut side[i],
            None => {
                // Only the first line of a rule or hook carries its snapshot.
                let name = lines
                    .clone()
                    .filter(|l| l.1 == kind && (l.2, l.3) == (rule_id, hook_id))
                    .map(|l| snapshot_name(l.4))
                    .find(|n| !n.is_empty())
                    .unwrap_or_default();
                side.push(EditedBy {
                    kind: kind.to_owned(),
                    id,
                    name,
                    ..EditedBy::default()
                });
                side.last_mut().expect("just pushed")
            }
        };
        // A rule that answered a request changed nothing of it.
        if !matches!(field, "" | "response") && !e.fields.iter().any(|f| f == field) {
            e.fields.push(field.to_owned());
        }
    }
    (req, resp)
}

impl Traffic {
    /// What was changed on exchange `id`'s way through the proxy, and by whom.
    pub fn edits(&self, id: &str) -> Result<Edits> {
        self.flush();
        self.committed_edits(id)
    }

    /// [`Traffic::edits`] without waiting for queued exchanges.
    pub(crate) fn committed_edits(&self, id: &str) -> Result<Edits> {
        Ok(self.db.with_conn(|c| Self::edits_on(c, id))?)
    }

    /// [`Traffic::edits`] as the transaction of `c` sees them.
    pub(crate) fn edits_on(c: &Connection, id: &str) -> Result<Edits, DbError> {
        let marks = c
            .prepare_cached(&format!("SELECT {META_COLS} FROM exchanges WHERE id=?"))?
            .query_row(params![id], |r| r.get(15).map(Marks::from_bits))?;
        let mut out = Edits {
            edited: marks.edited,
            dropped: marks.dropped,
            original_only: marks.original_only,
            masked: marks.masked,
            ..Edits::default()
        };
        if out.edited.is_empty() && out.dropped.is_empty() {
            return Ok(out);
        }
        let lines: Vec<(String, String, i64, i64, String, String)> = {
            let mut stmt = c.prepare_cached(
                "SELECT phase,source_kind,COALESCE(rule_id,0),COALESCE(hook_id,0),COALESCE(rule_snapshot,''),COALESCE(field,'') FROM exchange_rewrites WHERE exchange_id=? AND outcome=? ORDER BY seq",
            )?;
            stmt.query_map(params![id, OUTCOME_APPLIED], |r| {
                Ok((
                    row_string(r, 0)?,
                    row_string(r, 1)?,
                    r.get(2)?,
                    r.get(3)?,
                    row_string(r, 4)?,
                    row_string(r, 5)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        (out.request_by, out.response_by) = editors(lines.iter().map(|l| {
            (
                l.0.as_str(),
                l.1.as_str(),
                l.2,
                l.3,
                l.4.as_str(),
                l.5.as_str(),
            )
        }));
        Ok(out)
    }

    /// The version of `side` of exchange `id` that `exchange_bodies` does not hold.
    pub(crate) fn other_version(&self, id: &str, side: BodySide) -> Result<Option<OtherRow>> {
        Ok(self.db.with_conn(|c| Self::other_version_on(c, id, side))?)
    }

    /// [`Traffic::other_version`] as the transaction of `c` sees it.
    pub(crate) fn other_version_on(
        c: &Connection,
        id: &str,
        side: BodySide,
    ) -> Result<Option<OtherRow>, DbError> {
        let mut stmt = c.prepare_cached(
            "SELECT method,url,status,head,same_body,len,body,blob FROM exchange_versions WHERE exchange_id=? AND side=?",
        )?;
        let row = stmt.query_row(params![id, side.key()], |r| {
            Ok(OtherRow {
                method: row_string(r, 0)?,
                url: row_string(r, 1)?,
                status: r.get(2)?,
                head: row_string(r, 3)?,
                same_body: r.get(4)?,
                len: r.get(5)?,
                body: row_bytes(r, 6)?,
                blob: row_opt_string(r, 7)?.filter(|h| !h.is_empty()),
            })
        });
        Ok(row.optional()?)
    }

    /// The other version of `side` that `version` reads, if the side has one.
    pub(crate) fn version_apart(
        &self,
        id: &str,
        side: BodySide,
        version: Version,
    ) -> Result<Option<OtherRow>> {
        if version.stored_apart() != Some(side) {
            return Ok(None);
        }
        self.other_version(id, side)
    }

    /// Heads, target and body locations of exchange `id` in `version`.
    pub fn exchange_parts_at(&self, id: &str, version: Version) -> Result<ExchangeParts> {
        let mut p = self.exchange_parts(id)?;
        let Some(side) = version.stored_apart() else {
            return Ok(p);
        };
        let Some(o) = self.other_version(id, side)? else {
            return Ok(p);
        };
        match side {
            BodySide::Req => {
                if let Ok(u) = o.url.parse::<http::Uri>() {
                    p.meta.host = uri_hostname(&u).to_ascii_lowercase();
                }
                p.meta.url_template = template_path(path_query(&o.url).0);
                p.meta.method = o.method;
                p.meta.url = o.url;
                p.req_head = o.head;
                if !o.same_body {
                    (p.req_len, p.req_blob) = (o.len, o.blob);
                }
            }
            BodySide::Resp => {
                p.meta.status = o.status;
                p.meta.content_type = head_header(&o.head, "Content-Type");
                p.resp_head = o.head;
                if !o.same_body {
                    (p.resp_len, p.resp_blob) = (o.len, o.blob);
                    p.meta.resp_len = o.len;
                }
            }
        }
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_round_trip() {
        for bits in 0..256 {
            assert_eq!(Marks::from_bits(bits).bits(), bits);
        }
        let m = Marks::from_bits(17);
        assert_eq!((m.edited, m.original_only), (Sides::REQ, Sides::REQ));
    }

    #[test]
    fn editors_are_named_once_per_side() {
        let snap = r#"{"id":3,"name":"auth"}"#;
        let lines = [
            ("request", "rule", 3, 0, snap, "header:A"),
            ("request", "rule", 3, 0, "", "body"),
            ("request", "intercept", 0, 0, "", "url"),
            ("response", "rule", 3, 0, "", "status"),
        ];
        let (req, resp) = editors(lines.iter().copied());
        assert_eq!(req.len(), 2);
        assert_eq!((req[0].name.as_str(), req[0].id), ("auth", 3));
        assert_eq!(req[0].fields, ["header:A", "body"]);
        assert_eq!((req[1].kind.as_str(), req[1].id), ("intercept", 0));
        assert_eq!(resp[0].name, "auth");
    }
}

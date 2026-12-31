//! Portable task archive export of selected hosts and idempotent restore (v1 & v2 with
//! rewrite provenance).

use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io;
use std::path::Path;

use base64::Engine as _;
use kage_rewrite::{OUTCOME_APPLIED, PHASE_REQUEST, PHASE_RESPONSE, SOURCE_KIND_HOOK};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ToSql, params};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{Error, Result};
use crate::listener::raw_tcp::{blob_file, blob_stored, write_blob_atomic};
use crate::store::evidence::{Release, safe_legacy_dir};
use crate::store::sqlite_pool::{
    DbError, TextBytes, TxGuard, row_bytes, row_opt_string, row_string,
};
use crate::store::text_index::{BodyText, IndexText};
use crate::store::versions::{Marks, write_other};
use crate::store::{
    BLOB_REF_RE, BodySide, Edits, OtherVersion, StoredBody, Traffic, create_dir_0700,
    enforce_mode_0600, enforce_mode_0700, is_valid_blob_hash, opt_nonempty, sha256_hex,
    write_file_0600,
};

const ARCHIVE_VERSION_V1: i32 = 1;
const ARCHIVE_VERSION_V2: i32 = 2;
/// Largest single blob accepted when restoring an archive (64 MiB).
const MAX_ARCHIVE_BLOB_BYTES: u64 = 64 << 20;

/// Portable traffic subset embedded in one task archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveSnapshot {
    pub version: i32,
    #[serde(default)]
    pub exchanges: Option<Vec<ArchiveExchange>>,
    #[serde(default)]
    pub blobs: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveExchange {
    pub id: String,
    pub ts: i64,
    pub host: String,
    pub method: String,
    pub url_template: String,
    pub url: String,
    pub status: i32,
    pub content_type: String,
    pub req_len: i32,
    pub resp_len: i32,
    pub req_head: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "ser_b64",
        deserialize_with = "de_b64"
    )]
    pub req_body: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub req_blob: String,
    pub resp_head: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "ser_b64",
        deserialize_with = "de_b64"
    )]
    pub resp_body: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resp_blob: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub rewritten: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrite_rule_ids: Vec<i64>,
    /// What was changed in the proxy and by whom; `None` on an unedited exchange and in
    /// archives written before the other versions were kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edits: Option<Edits>,
    /// The other versions of the edited sides.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<ArchiveVersion>,
    /// `exchanges.origin`; archives written before it restore as `proxy`.
    #[serde(default = "default_origin")]
    pub origin: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<Release>,
    /// The messages of a WebSocket or an event stream; `None` on any other exchange and in
    /// archives written before messages were kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<ArchiveStream>,
}

/// The messages of a stream exchange.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveStream {
    /// Its end was not recorded.
    #[serde(default, skip_serializing_if = "is_false")]
    pub open: bool,
    #[serde(default)]
    pub messages: Vec<ArchiveMessage>,
}

/// A row of `stream_messages`, and that of `stream_message_edits` on it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveMessage {
    pub seq: i64,
    pub ts: i64,
    pub direction: String,
    pub kind: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    #[serde(default)]
    pub retry: i32,
    pub payload: ArchivePayload,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit: Option<ArchiveMessageEdit>,
}

/// What happened to a message on its way.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveMessageEdit {
    #[serde(default, skip_serializing_if = "is_false")]
    pub dropped: bool,
    /// As stored, JSON.
    pub edited_by: String,
    /// The other version, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other: Option<ArchivePayload>,
}

/// A payload as stored: whole, or its preview and the blob that holds it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchivePayload {
    pub size: i64,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "ser_b64",
        deserialize_with = "de_b64"
    )]
    pub inline: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub blob: String,
}

/// The request as the client sent it (`side` `req`) or the response as the client got it
/// (`resp`), where it differs from the exchange's.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveVersion {
    pub side: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default)]
    pub status: i32,
    pub head: String,
    /// The body is the exchange's.
    #[serde(default, skip_serializing_if = "is_false")]
    pub same_body: bool,
    #[serde(default)]
    pub len: i64,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "ser_b64",
        deserialize_with = "de_b64"
    )]
    pub body: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub blob: String,
}

impl ArchiveExchange {
    /// The blobs its versions and messages refer to.
    fn blobs(&self) -> impl Iterator<Item = &String> {
        [&self.req_blob, &self.resp_blob]
            .into_iter()
            .chain(self.versions.iter().map(|v| &v.blob))
            .chain(self.stream.iter().flat_map(|s| &s.messages).flat_map(|m| {
                let other = m.edit.as_ref().and_then(|e| e.other.as_ref());
                std::iter::once(&m.payload).chain(other).map(|p| &p.blob)
            }))
            .filter(|h| !h.is_empty())
    }
}

fn default_origin() -> String {
    crate::origin::PROXY.to_owned()
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn ser_b64<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
}

fn de_b64<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let opt: Option<String> = Option::deserialize(d)?;
    let Some(raw) = opt else {
        return Ok(Vec::new());
    };
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(serde::de::Error::custom)
}

impl Traffic {
    /// Writes an exact-host snapshot (`traffic.json` + `blobs/*.bin`) to `dir`.
    pub fn export_hosts(&self, hosts: &[String], dir: &Path) -> Result<i64> {
        Ok(self.write_hosts(hosts, dir)?.len() as i64)
    }

    /// [`Traffic::export_hosts`] for hosts to be deleted once the archive is safe: returns the
    /// count and the mark of the export for [`Traffic::prepare_archive_host_delete`], which
    /// deletes the exchanges it wrote and no others.
    pub fn export_hosts_to_delete(&self, hosts: &[String], dir: &Path) -> Result<(i64, i64)> {
        let exported = self.write_hosts(hosts, dir)?;
        let mark = self.note_export(exported.iter().map(|e| (e.id.as_str(), e.host.as_str())))?;
        Ok((exported.len() as i64, mark))
    }

    fn write_hosts(&self, hosts: &[String], dir: &Path) -> Result<Vec<ArchiveExchange>> {
        self.flush();
        let hosts = unique_archive_hosts(hosts);
        self.upgrade_exact_hosts(&hosts)?;
        let list = serde_json::Value::from(hosts).to_string();
        self.write_snapshot(
            dir,
            "lower(host) IN (SELECT value FROM json_each(?))",
            &[&list],
        )
    }

    /// Writes a snapshot of every recorded exchange (`traffic.json` + `blobs/*.bin`) to `dir`.
    pub fn export_all(&self, dir: &Path) -> Result<i64> {
        self.flush();
        self.upgrade_hosts("1=1", &[])?;
        Ok(self.write_snapshot(dir, "1=1", &[])?.len() as i64)
    }

    /// Writes a snapshot of exchanges by id (unknown ids are skipped) to `dir`.
    pub fn export_ids(&self, ids: &[String], dir: &Path) -> Result<i64> {
        const LISTED: &str = "id IN (SELECT value FROM json_each(?))";
        self.flush();
        let list = serde_json::Value::from(ids).to_string();
        self.upgrade_hosts(LISTED, &[&list])?;
        Ok(self.write_snapshot(dir, LISTED, &[&list])?.len() as i64)
    }

    /// Writes the snapshot of the exchanges matching `cond` (a `WHERE` predicate over
    /// `exchanges`) to `dir` and returns them. It takes no write lock, so recording goes on, and
    /// reads everything in one transaction: each exchange as one commit left it, and no blob is
    /// collected before it is copied.
    fn write_snapshot(
        &self,
        dir: &Path,
        cond: &str,
        args: &[&dyn ToSql],
    ) -> Result<Vec<ArchiveExchange>> {
        create_dir_0700(&dir.join("blobs"))?;
        let tx = self.db.begin_read()?;
        let exchanges = self.archived(tx.conn_ref(), cond, args)?;
        let blobs: BTreeSet<&String> = exchanges.iter().flat_map(ArchiveExchange::blobs).collect();
        for hash in &blobs {
            // Archives keep plaintext `.bin` blobs.
            let data = self.read_blob(hash)?;
            write_file_0600(&dir.join("blobs").join(format!("{hash}.bin")), &data)?;
        }
        drop(tx);
        #[derive(Serialize)]
        struct Snapshot<'s> {
            version: i32,
            exchanges: Option<&'s [ArchiveExchange]>,
            blobs: Option<&'s BTreeSet<&'s String>>,
        }
        let snapshot = Snapshot {
            version: ARCHIVE_VERSION_V2,
            exchanges: (!exchanges.is_empty()).then_some(&exchanges[..]),
            blobs: (!blobs.is_empty()).then_some(&blobs),
        };
        let raw = serde_json::to_vec(&snapshot).map_err(Error::EncodeArchive)?;
        write_file_0600(&dir.join("traffic.json"), &raw)?;
        Ok(exchanges)
    }

    /// The exchanges matching `cond` as the transaction of `c` sees them.
    fn archived(
        &self,
        c: &Connection,
        cond: &str,
        args: &[&dyn ToSql],
    ) -> Result<Vec<ArchiveExchange>> {
        let mut exchanges = Vec::new();
        let mut stmt = c
            .prepare(&format!(
                "SELECT id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,origin,tag,parent_id,path,run_id,gate,gate_copies\nFROM exchanges WHERE {cond} ORDER BY ts,id"
            ))
            .map_err(DbError::from)?;
        let mut bodies = c
            .prepare(
                "SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob\nFROM exchange_bodies WHERE id=?",
            )
            .map_err(DbError::from)?;
        let mut messages = c
            .prepare(
                "SELECT m.seq,m.ts,m.direction,m.kind,m.event,m.event_id,m.retry,m.size,m.payload,m.payload_blob,m.truncated,e.dropped,e.edited_by,e.size,e.payload,e.payload_blob\nFROM stream_messages m LEFT JOIN stream_message_edits e ON e.exchange_id=m.exchange_id AND e.seq=m.seq WHERE m.exchange_id=? ORDER BY m.seq",
            )
            .map_err(DbError::from)?;
        let mut open = c
            .prepare("SELECT 1 FROM open_streams WHERE exchange_id=?")
            .map_err(DbError::from)?;
        let mut rows = stmt.query(args).map_err(DbError::from)?;
        while let Some(r) = rows.next().map_err(DbError::from)? {
            let (mut item, legacy_path) = archived_row(r).map_err(DbError::from)?;
            let body = bodies
                .query_row(params![item.id], |r| {
                    item.req_head = row_string(r, 0)?;
                    item.req_body = row_bytes(r, 1)?;
                    item.req_blob = row_opt_string(r, 2)?.unwrap_or_default();
                    item.resp_head = row_string(r, 3)?;
                    item.resp_body = row_bytes(r, 4)?;
                    item.resp_blob = row_opt_string(r, 5)?.unwrap_or_default();
                    Ok(())
                })
                .map_err(DbError::from);
            match body {
                Ok(()) => {}
                Err(DbError::NoRows) if !legacy_path.trim().is_empty() => {
                    let legacy_dir = safe_legacy_dir(&self.dir, &legacy_path)?;
                    let req = read_file_ignore_missing(&legacy_dir.join("request.http"))?;
                    let resp = read_file_ignore_missing(&legacy_dir.join("response.http"))?;
                    (item.req_head, item.req_body, item.req_blob) =
                        split_legacy_http_for_archive(&req);
                    (item.resp_head, item.resp_body, item.resp_blob) =
                        split_legacy_http_for_archive(&resp);
                }
                Err(err) => return Err(err.into()),
            }
            let stream = ArchiveStream {
                open: open.exists(params![item.id]).map_err(DbError::from)?,
                messages: messages
                    .query_map(params![item.id], archived_message)
                    .and_then(Iterator::collect)
                    .map_err(DbError::from)?,
            };
            if stream.open || !stream.messages.is_empty() {
                item.stream = Some(stream);
            }
            let edits = Self::edits_on(c, &item.id)?;
            if !edits.edited.is_empty() || !edits.dropped.is_empty() {
                (item.rewritten, item.rewrite_rule_ids) = edits.rewritten_by();
                for side in [BodySide::Req, BodySide::Resp] {
                    if let Some(o) = Self::other_version_on(c, &item.id, side)? {
                        item.versions.push(ArchiveVersion {
                            side: side.key().to_owned(),
                            method: o.method,
                            url: o.url,
                            status: o.status,
                            head: o.head,
                            same_body: o.same_body,
                            len: o.len,
                            body: o.body,
                            blob: o.blob.unwrap_or_default(),
                        });
                    }
                }
                item.edits = Some(edits);
            }
            exchanges.push(item);
        }
        Ok(exchanges)
    }

    /// Imports missing exchange IDs from an archive directory (v1 and v2).
    pub fn import_archive(&self, dir: &Path) -> Result<i64> {
        let raw = match fs::read(dir.join("traffic.json")) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let snapshot: ArchiveSnapshot =
            serde_json::from_slice(&raw).map_err(Error::DecodeArchive)?;
        if snapshot.version != ARCHIVE_VERSION_V1 && snapshot.version != ARCHIVE_VERSION_V2 {
            return Err(Error::UnsupportedArchiveVersion {
                version: snapshot.version,
            });
        }

        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let mut archive_blobs = HashSet::new();
        for hash in snapshot.blobs.unwrap_or_default() {
            if !is_valid_blob_hash(&hash) {
                return Err(Error::InvalidArchivedBlob { hash });
            }
            let blob_src = dir.join("blobs").join(format!("{hash}.bin"));
            let meta = fs::metadata(&blob_src)?;
            if meta.len() > MAX_ARCHIVE_BLOB_BYTES {
                return Err(Error::InvalidArchivedBlob { hash });
            }
            let data = fs::read(&blob_src)?;
            if sha256_hex(&data) != hash {
                return Err(Error::BlobChecksumMismatch { hash });
            }
            let bucket = self.dir.join("_blobs").join("sha256").join(&hash[..2]);
            let dest = blob_file(&bucket, &hash);
            if !blob_stored(&bucket, &hash) {
                create_dir_0700(&bucket)?;
                enforce_mode_0700(&bucket)?;
                write_blob_atomic(&bucket, &dest, &hash, &data)?;
            } else if dest.exists() {
                let _ = enforce_mode_0600(&dest);
            }
            archive_blobs.insert(hash);
        }

        let mut tx = self.db.begin()?;
        let mut imported = 0i64;
        let items = snapshot.exchanges.unwrap_or_default();
        let ids: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
        Self::keep_restored(&tx, &ids)?;
        for item in &items {
            let host = item.host.trim().to_ascii_lowercase();
            // Archives from older versions carry their templates: group with current ones.
            let url_template = if item.url.is_empty() {
                item.url_template.clone()
            } else {
                kage_query::url::template_path(kage_query::url::path_query(&item.url).0)
            };
            let (run_id, gate, copies) = Release::columns(item.release.as_ref());
            let n = tx.exec(
                "INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,origin,tag,parent_id,edited,run_id,gate,gate_copies)\nVALUES(?,?,?,?,?,?,?,?,?,?,'',?,?,?,?,?,?,?)",
                params![
                    item.id,
                    item.ts,
                    host,
                    item.method,
                    url_template,
                    item.url,
                    item.status,
                    item.content_type,
                    item.req_len,
                    item.resp_len,
                    if item.origin.is_empty() {
                        crate::origin::PROXY
                    } else {
                        item.origin.as_str()
                    },
                    item.tag,
                    item.parent_id,
                    // An edited one without its versions is for the conversion.
                    (!item.rewritten).then_some(0i64),
                    run_id,
                    gate,
                    copies
                ],
            )?;
            if n == 0 {
                continue;
            }
            // P3-21: validate archive exchange blob hashes and verify each blob exists.
            for hash in item.blobs() {
                if !is_valid_blob_hash(hash) {
                    return Err(Error::InvalidArchivedBlob { hash: hash.clone() });
                }
                let bucket = self.dir.join("_blobs").join("sha256").join(&hash[..2]);
                if !archive_blobs.contains(hash) && !blob_stored(&bucket, hash) {
                    return Err(Error::BlobNotFound { hash: hash.clone() });
                }
            }
            let req_body_opt = if item.req_body.is_empty() {
                None
            } else {
                Some(item.req_body.as_slice())
            };
            let resp_body_opt = if item.resp_body.is_empty() {
                None
            } else {
                Some(item.resp_body.as_slice())
            };
            tx.exec(
                "INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)\nVALUES(?,?,?,?,?,?,?)",
                params![
                    item.id,
                    TextBytes(item.req_head.as_bytes()),
                    req_body_opt,
                    opt_nonempty(&item.req_blob),
                    TextBytes(item.resp_head.as_bytes()),
                    resp_body_opt,
                    opt_nonempty(&item.resp_blob)
                ],
            )?;
            for hash in item.blobs() {
                tx.exec(
                    "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                    params![hash, item.id],
                )?;
            }
            if let Some(stream) = &item.stream {
                insert_archived_stream(&mut tx, &item.id, stream)?;
            }
            if let Some(edits) = &item.edits {
                insert_archived_edits(&mut tx, item, edits)?;
            } else if snapshot.version >= ARCHIVE_VERSION_V2 && item.rewritten {
                insert_archived_rewrite_provenance(&mut tx, &item.id, &item.rewrite_rule_ids)?;
            }
            if self.fts {
                let rowid: i64 = tx.query_row(
                    "SELECT rowid FROM exchanges WHERE id=?",
                    params![item.id],
                    |r| r.get(0),
                )?;
                let req = self.archived_text(&item.req_head, &item.req_body, &item.req_blob)?;
                let resp = self.archived_text(&item.resp_head, &item.resp_body, &item.resp_blob)?;
                let index = IndexText::new(
                    &item.url,
                    &item.req_head,
                    Cow::Owned(req),
                    &item.resp_head,
                    Cow::Owned(resp),
                );
                index.insert(&tx, rowid)?;
                tx.exec(
                    "UPDATE exchanges SET fts_rev=? WHERE rowid=?",
                    params![index.rev, rowid],
                )?;
            }
            imported += 1;
        }
        tx.commit()?;
        Ok(imported)
    }

    /// The index text of an archived body: the blob when it was spilled, else the inline body.
    fn archived_text(&self, head: &str, inline: &[u8], blob_hash: &str) -> Result<BodyText> {
        if blob_hash.is_empty() {
            return Ok(BodyText::of(head, inline));
        }
        BodyText::read(head, || self.open_blob(blob_hash).map(|(src, _)| src))
    }
}

/// The metadata of an exchange to archive and its legacy path.
fn archived_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(ArchiveExchange, String)> {
    let item = ArchiveExchange {
        id: row_string(r, 0)?,
        ts: r.get(1)?,
        host: row_string(r, 2)?,
        method: row_string(r, 3)?,
        url_template: row_string(r, 4)?,
        url: row_string(r, 5)?,
        status: r.get(6)?,
        content_type: row_string(r, 7)?,
        req_len: r.get(8)?,
        resp_len: r.get(9)?,
        origin: row_string(r, 10)?,
        tag: row_string(r, 11)?,
        parent_id: row_string(r, 12)?,
        release: Release::of_row(r, 14)?,
        ..ArchiveExchange::default()
    };
    Ok((item, row_string(r, 13)?))
}

/// A message to archive, with what happened to it.
fn archived_message(r: &rusqlite::Row<'_>) -> rusqlite::Result<ArchiveMessage> {
    let payload = |at: usize| -> rusqlite::Result<ArchivePayload> {
        Ok(ArchivePayload {
            size: r.get(at)?,
            inline: row_bytes(r, at + 1)?,
            blob: row_opt_string(r, at + 2)?.unwrap_or_default(),
        })
    };
    let edit = match r.get::<_, Option<bool>>(11)? {
        Some(dropped) => Some(ArchiveMessageEdit {
            dropped,
            edited_by: row_string(r, 12)?,
            // No payload at all: there is no other version.
            other: (r.get_ref(14)? != ValueRef::Null)
                .then(|| payload(13))
                .transpose()?,
        }),
        None => None,
    };
    Ok(ArchiveMessage {
        seq: r.get(0)?,
        ts: r.get(1)?,
        direction: row_string(r, 2)?,
        kind: r.get(3)?,
        event: row_string(r, 4)?,
        event_id: row_string(r, 5)?,
        retry: r.get(6)?,
        payload: payload(7)?,
        truncated: r.get(10)?,
        edit,
    })
}

/// Restores the messages of exchange `id`.
fn insert_archived_stream(
    tx: &mut TxGuard,
    id: &str,
    stream: &ArchiveStream,
) -> Result<(), DbError> {
    if stream.open {
        tx.exec(
            "INSERT OR IGNORE INTO open_streams(exchange_id) VALUES(?)",
            params![id],
        )?;
    }
    for m in &stream.messages {
        tx.exec(
            "INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated)\nVALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                id,
                m.seq,
                m.ts,
                m.direction,
                m.kind,
                m.event,
                m.event_id,
                m.retry,
                m.payload.size,
                m.payload.inline,
                opt_nonempty(&m.payload.blob),
                m.truncated
            ],
        )?;
        if let Some(e) = &m.edit {
            let other = e.other.as_ref();
            tx.exec(
                "INSERT INTO stream_message_edits(exchange_id,seq,dropped,edited_by,size,payload,payload_blob) VALUES(?,?,?,?,?,?,?)",
                params![
                    id,
                    m.seq,
                    e.dropped,
                    e.edited_by,
                    other.map_or(0, |o| o.size),
                    other.map(|o| o.inline.as_slice()),
                    other.and_then(|o| opt_nonempty(&o.blob))
                ],
            )?;
        }
    }
    Ok(())
}

/// Restores the other versions of `item` and who made them.
fn insert_archived_edits(
    tx: &mut TxGuard,
    item: &ArchiveExchange,
    edits: &Edits,
) -> Result<(), Error> {
    let marks = Marks {
        edited: edits.edited,
        dropped: edits.dropped,
        original_only: edits.original_only,
        masked: edits.masked,
    };
    tx.exec(
        "UPDATE exchanges SET edited=? WHERE id=?",
        params![marks.bits(), item.id],
    )?;
    for v in &item.versions {
        let Some(side) = BodySide::parse(&v.side) else {
            continue;
        };
        let version = OtherVersion {
            method: v.method.clone(),
            url: v.url.clone(),
            status: v.status,
            head: v.head.clone(),
            body: None,
        };
        let body = StoredBody {
            inline: Some(v.body.as_slice().into()),
            hash: v.blob.clone(),
        };
        let body = (!v.same_body).then_some((&body, v.len));
        write_other(tx, &item.id, side, &version, body)?;
    }
    let mut seq = 0i64;
    for (phase, by) in [
        (PHASE_REQUEST, &edits.request_by),
        (PHASE_RESPONSE, &edits.response_by),
    ] {
        for e in by {
            let hook = e.kind == SOURCE_KIND_HOOK;
            let id = (e.id != 0).then_some(e.id);
            // The first line of a rule or hook names it, as in a recorded trace.
            let mut name = Some(serde_json::json!({ "name": e.name }).to_string());
            for field in e
                .fields
                .iter()
                .map(Some)
                .chain(e.fields.is_empty().then_some(None))
            {
                tx.exec(
                    "INSERT INTO exchange_rewrites(exchange_id,seq,phase,source_kind,rule_id,hook_id,rule_snapshot,field,outcome,reason) VALUES(?,?,?,?,?,?,?,?,?,'archived')",
                    params![
                        item.id,
                        seq,
                        phase,
                        e.kind,
                        id.filter(|_| !hook),
                        id.filter(|_| hook),
                        name.take(),
                        field,
                        OUTCOME_APPLIED
                    ],
                )?;
                seq += 1;
            }
        }
    }
    Ok(())
}

fn insert_archived_rewrite_provenance(
    tx: &mut TxGuard,
    exchange_id: &str,
    rule_ids: &[i64],
) -> Result<(), DbError> {
    let ids = normalize_archive_rule_ids(rule_ids);
    if ids.is_empty() {
        tx.exec(
            "INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)\nVALUES(?,0,'archived',NULL,'applied','archived')",
            params![exchange_id],
        )?;
        return Ok(());
    }
    for (seq, rid) in ids.into_iter().enumerate() {
        tx.exec(
            "INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)\nVALUES(?,?,'archived',?,'applied','archived')",
            params![exchange_id, seq as i64, rid],
        )?;
    }
    Ok(())
}

fn normalize_archive_rule_ids(ids: &[i64]) -> Vec<i64> {
    let mut out: Vec<i64> = ids.iter().copied().filter(|&id| id > 0).collect();
    out.sort_unstable();
    out.dedup();
    out
}

pub(crate) fn unique_archive_hosts(hosts: &[String]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(hosts.len());
    let mut out = Vec::with_capacity(hosts.len());
    for h in hosts {
        let norm = h.trim().to_lowercase();
        if norm.is_empty() {
            continue;
        }
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out.sort();
    out
}

fn read_file_ignore_missing(p: &Path) -> io::Result<Vec<u8>> {
    match fs::read(p) {
        Ok(b) => Ok(b),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn split_legacy_http_for_archive(raw: &[u8]) -> (String, Vec<u8>, String) {
    let crlf = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let lf = raw.windows(2).position(|w| w == b"\n\n");
    let (head_bytes, body_bytes) = match (crlf, lf) {
        (Some(a), Some(b)) if a <= b => (&raw[..a], &raw[a + 4..]),
        (Some(a), None) => (&raw[..a], &raw[a + 4..]),
        (_, Some(b)) => (&raw[..b], &raw[b + 2..]),
        (None, None) => (raw, &[][..]),
    };
    let blob = BLOB_REF_RE
        .captures(body_bytes)
        .or_else(|| BLOB_REF_RE.captures(raw))
        .map(|c| String::from_utf8_lossy(&c[1]).into_owned())
        .unwrap_or_default();
    (
        String::from_utf8_lossy(head_bytes).into_owned(),
        body_bytes.to_vec(),
        blob,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::external::RawExchange;
    use crate::{PageQuery, TrafficOptions};

    #[test]
    fn import_archive_indexes_spilled_text_blobs_and_skips_binary() {
        let base = std::env::temp_dir().join(format!("kage-arch-fts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let dst_dir = base.join("dst");
        let pack_dir = base.join("pack");

        let tr1 = Traffic::open(&src_dir, TrafficOptions::new("")).expect("open src");
        // Bodies > 256 KiB spill to blobs; unique needles placed well past the 8 KiB preview.
        let mut req_body = "a".repeat(270_000);
        req_body.push_str("NEEDLE_SPILLED_REQ_BODY_99");
        let mut resp_body = "b".repeat(270_000);
        resp_body.push_str("NEEDLE_SPILLED_RESP_BODY_88");
        tr1.record_raw(RawExchange {
            method: "POST".to_owned(),
            url: "https://fts.test/big".to_owned(),
            status: 200,
            request_headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
            request_body: req_body.into_bytes(),
            response_headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
            response_body: resp_body.into_bytes(),
            ..RawExchange::default()
        })
        .expect("record text");

        let mut bin_req = "c".repeat(270_000);
        bin_req.push_str("NEEDLE_BINARY_REQ_SHOULD_NOT_INDEX");
        tr1.record_raw(RawExchange {
            method: "POST".to_owned(),
            url: "https://fts.test/bin".to_owned(),
            status: 200,
            request_headers: vec![(
                "Content-Type".to_owned(),
                "application/octet-stream".to_owned(),
            )],
            request_body: bin_req.into_bytes(),
            response_headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
            response_body: b"ok".to_vec(),
            ..RawExchange::default()
        })
        .expect("record binary");

        assert_eq!(tr1.export_all(&pack_dir).expect("export_all"), 2);

        let tr2 = Traffic::open(&dst_dir, TrafficOptions::new("")).expect("open dst");
        assert_eq!(tr2.import_archive(&pack_dir).expect("import"), 2);

        let find = |needle: &str| {
            tr2.list(
                &PageQuery {
                    query: needle.to_owned(),
                    ..PageQuery::default()
                },
                None,
                10,
            )
            .expect("list")
            .rows
        };
        assert_eq!(find("NEEDLE_SPILLED_REQ_BODY_99").len(), 1);
        assert_eq!(find("NEEDLE_SPILLED_RESP_BODY_88").len(), 1);
        assert!(find("NEEDLE_BINARY_REQ_SHOULD_NOT_INDEX").is_empty());

        tr1.close().expect("close src");
        tr2.close().expect("close dst");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_stream_keeps_its_messages_and_older_archives_import_without() {
        use crate::Version;
        use crate::capture::stream::StreamStartMeta;
        use crate::store::{RequestView, ResponseView};
        let base = std::env::temp_dir().join(format!("kage-arch-stream-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let open = |name: &str| Traffic::open(base.join(name), TrafficOptions::new("")).unwrap();
        let request = |url: &str| {
            let headers = http::HeaderMap::new();
            RequestView::on_the_wire("GET", url.parse().unwrap(), "HTTP/1.1", None, &headers)
        };
        let src = open("src");
        let now = std::time::SystemTime::now();
        // Over the inline limit: in a blob.
        let long = "é".repeat(9000);
        let ws = src
            .record_ws_replay(
                &request("ws://arch.test/ws"),
                &ResponseView::default(),
                "",
                crate::origin::PROXY,
                "",
                vec![
                    (true, 1, b"hello".to_vec(), now),
                    (false, 1, long.clone().into_bytes(), now),
                    (false, 2, vec![0, 0xa5, b'x'], now),
                    (true, 1, b"gone".to_vec(), now),
                ],
            )
            .unwrap();
        src.db()
            .exec(
                "INSERT INTO stream_message_edits(exchange_id,seq,dropped,edited_by,size,payload) VALUES(?1,1,0,'[{\"kind\":\"intercept\"}]',3,?2),(?1,4,1,'[]',0,NULL)",
                params![ws, b"was".as_slice()],
            )
            .unwrap();
        let mut head = http::HeaderMap::new();
        let sse = http::HeaderValue::from_static("text/event-stream");
        head.insert("content-type", sse);
        let live = src
            .record_stream_start(
                &request("https://arch.test/feed"),
                &ResponseView::of(200, &head),
                "sse",
                &StreamStartMeta::default(),
            )
            .unwrap();
        let pack = base.join("pack");
        assert_eq!(
            src.export_hosts(&["arch.test".to_owned()], &pack).unwrap(),
            2
        );

        let read = |tr: &Traffic, id: &str| tr.stream_transcript(id, 1 << 20).unwrap().unwrap();
        let dst = open("dst");
        assert_eq!(dst.import_archive(&pack).unwrap(), 2);
        let restored = read(&dst, &ws);
        assert_eq!(restored, read(&src, &ws));
        assert!(!restored.truncated && restored.server.contains(&long));
        assert!(read(&dst, &live).truncated, "still open");
        for seq in 1..=4 {
            for version in [Version::Wire, Version::Original] {
                let of = |tr: &Traffic| tr.stream_message_at(&ws, seq, version).unwrap();
                assert!(of(&src).is_some());
                assert_eq!(of(&dst), of(&src));
            }
        }

        // As written before messages were archived.
        let file = pack.join("traffic.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        for e in json["exchanges"].as_array_mut().unwrap() {
            e.as_object_mut()
                .unwrap()
                .remove("stream")
                .expect("a stream");
        }
        fs::write(&file, json.to_string()).unwrap();
        let old = open("old");
        assert_eq!(old.import_archive(&pack).unwrap(), 2);
        let t = read(&old, &ws);
        assert!(t.truncated);
        assert_eq!(
            t.server,
            "[its messages (18003 bytes) are not in the store]\n"
        );
        assert_eq!(
            t.client.as_deref(),
            Some("[its messages (9 bytes) are not in the store]\n")
        );
        for tr in [src, dst, old] {
            tr.close().unwrap();
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn export_ids_deduplicates_across_chunks_and_export_all_covers_all_hosts() {
        let base = std::env::temp_dir().join(format!("kage-arch-dedup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let ids_dir = base.join("ids");
        let all_dir = base.join("all");

        let tr = Traffic::open(&src_dir, TrafficOptions::new("")).expect("open");
        let id1 = tr
            .record_raw(RawExchange {
                method: "GET".to_owned(),
                url: "https://a.test/1".to_owned(),
                status: 200,
                ..RawExchange::default()
            })
            .expect("rec 1");
        let id2 = tr
            .record_raw(RawExchange {
                method: "GET".to_owned(),
                url: "https://b.test/2".to_owned(),
                status: 200,
                ..RawExchange::default()
            })
            .expect("rec 2");

        // Place `id1` in both chunk 0 (index 0) and chunk 1 (index 500).
        let mut ids = vec![id1.clone()];
        for i in 0..499 {
            ids.push(format!("missing-{i}"));
        }
        ids.push(id1.clone());
        ids.push(id2.clone());

        let count = tr.export_ids(&ids, &ids_dir).expect("export_ids");
        assert_eq!(count, 2);
        let snap: ArchiveSnapshot =
            serde_json::from_slice(&fs::read(ids_dir.join("traffic.json")).expect("read"))
                .expect("decode");
        let exported_ids: Vec<String> = snap
            .exchanges
            .unwrap_or_default()
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(exported_ids, vec![id1, id2]);

        assert_eq!(tr.export_all(&all_dir).expect("export_all"), 2);
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&base);
    }
}

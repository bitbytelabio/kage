//! Portable task archive export of selected hosts and idempotent restore (v1 & v2 with
//! rewrite provenance).

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;

use base64::Engine as _;
use rusqlite::{ToSql, params};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{Error, Result};
use crate::listener::raw_tcp::{blob_file, blob_stored, write_blob_atomic};
use crate::store::evidence::safe_legacy_dir;
use crate::store::sqlite_pool::{
    DbError, TextBytes, TxGuard, row_bytes, row_opt_string, row_string,
};
use crate::store::{
    BLOB_REF_RE, MAX_INDEX_BODY, Traffic, clip_bytes, create_dir_0700, enforce_mode_0600,
    enforce_mode_0700, head_header, is_valid_blob_hash, opt_nonempty, sha256_hex, write_file_0600,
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
    /// `exchanges.origin`; archives written before it restore as `proxy`.
    #[serde(default = "default_origin")]
    pub origin: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_id: String,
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
        self.flush();
        if hosts.is_empty() {
            return Ok(0);
        }
        create_dir_0700(&dir.join("blobs"))?;
        // No writer lock: WAL readers + content-addressed blobs; a concurrent delete fails the export.

        let unique = unique_archive_hosts(hosts);
        if unique.is_empty() {
            let snap = ArchiveSnapshot {
                version: ARCHIVE_VERSION_V2,
                exchanges: None,
                blobs: None,
            };
            let raw = serde_json::to_vec(&snap).map_err(Error::EncodeArchive)?;
            write_file_0600(&dir.join("traffic.json"), &raw)?;
            return Ok(0);
        }

        let placeholders = vec!["?"; unique.len()].join(",");
        let args: Vec<&dyn ToSql> = unique.iter().map(|h| h as &dyn ToSql).collect();
        self.export_matching(&format!("lower(host) IN ({placeholders})"), &args, dir)
    }

    /// Writes a snapshot of every recorded exchange (`traffic.json` + `blobs/*.bin`) to `dir`.
    pub fn export_all(&self, dir: &Path) -> Result<i64> {
        self.flush();
        create_dir_0700(&dir.join("blobs"))?;
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        self.export_matching("1=1", &[], dir)
    }

    /// Writes a snapshot of exchanges by id (unknown ids are skipped) to `dir`.
    pub fn export_ids(&self, ids: &[String], dir: &Path) -> Result<i64> {
        self.flush();
        create_dir_0700(&dir.join("blobs"))?;
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let mut seen = HashSet::with_capacity(ids.len());
        let unique: Vec<&String> = ids
            .iter()
            .filter(|id| !id.is_empty() && seen.insert(id.as_str()))
            .collect();
        let mut out = 0;
        // SQLite caps bound parameters: export in chunks merged into one snapshot.
        let mut all: Vec<ArchiveExchange> = Vec::new();
        let mut blobs: Vec<String> = Vec::new();
        for chunk in unique.chunks(500) {
            let placeholders = vec!["?"; chunk.len()].join(",");
            let args: Vec<&dyn ToSql> = chunk.iter().map(|&h| h as &dyn ToSql).collect();
            let tmp = dir.join(".chunk");
            create_dir_0700(&tmp.join("blobs"))?;
            out += self.export_matching(&format!("id IN ({placeholders})"), &args, &tmp)?;
            let raw = std::fs::read(tmp.join("traffic.json")).map_err(Error::Io)?;
            let snap: ArchiveSnapshot =
                serde_json::from_slice(&raw).map_err(Error::DecodeArchive)?;
            all.extend(snap.exchanges.unwrap_or_default());
            for b in snap.blobs.unwrap_or_default() {
                std::fs::rename(
                    tmp.join("blobs").join(format!("{b}.bin")),
                    dir.join("blobs").join(format!("{b}.bin")),
                )
                .map_err(Error::Io)?;
                blobs.push(b);
            }
            let _ = std::fs::remove_dir_all(&tmp);
        }
        blobs.sort();
        blobs.dedup();
        let snapshot = ArchiveSnapshot {
            version: ARCHIVE_VERSION_V2,
            exchanges: (!all.is_empty()).then_some(all),
            blobs: (!blobs.is_empty()).then_some(blobs),
        };
        let raw = serde_json::to_vec(&snapshot).map_err(Error::EncodeArchive)?;
        write_file_0600(&dir.join("traffic.json"), &raw)?;
        Ok(out)
    }

    /// The snapshot of the exchanges matching `cond` (a `WHERE` predicate over `exchanges`).
    /// `export_all`/`export_ids` call it under the writer lock; `export_hosts` reads without it,
    /// so a concurrent deletion of the same hosts can fail the export (`NoRows` on a body)
    /// instead of stalling recording.
    fn export_matching(&self, cond: &str, args: &[&dyn ToSql], dir: &Path) -> Result<i64> {
        let sql = format!(
            "SELECT id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,origin,tag,parent_id\nFROM exchanges WHERE {cond} ORDER BY ts,id"
        );
        let base_rows = self.db.with_conn(|c| {
            let mut stmt = c.prepare(&sql)?;
            let mut rows = stmt.query(args)?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push((
                    ArchiveExchange {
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
                        origin: row_string(r, 11)?,
                        tag: row_string(r, 12)?,
                        parent_id: row_string(r, 13)?,
                        ..ArchiveExchange::default()
                    },
                    row_string(r, 10)?,
                ));
            }
            Ok(out)
        })?;

        let mut exchanges = Vec::with_capacity(base_rows.len());
        let mut blobs_set = HashSet::new();

        for (mut item, legacy_path) in base_rows {
            let body_res = self.db.query_row(
                "SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob\nFROM exchange_bodies WHERE id=?",
                params![item.id],
                |r| {
                    Ok((
                        row_string(r, 0)?,
                        row_bytes(r, 1)?,
                        row_opt_string(r, 2)?,
                        row_string(r, 3)?,
                        row_bytes(r, 4)?,
                        row_opt_string(r, 5)?,
                    ))
                },
            );
            match body_res {
                Ok((req_head, req_body, req_blob, resp_head, resp_body, resp_blob)) => {
                    item.req_head = req_head;
                    item.req_body = req_body;
                    item.req_blob = req_blob.unwrap_or_default();
                    item.resp_head = resp_head;
                    item.resp_body = resp_body;
                    item.resp_blob = resp_blob.unwrap_or_default();
                }
                Err(DbError::NoRows) if !legacy_path.trim().is_empty() => {
                    let legacy_dir = safe_legacy_dir(&self.dir, &legacy_path)?;
                    let req = read_file_ignore_missing(&legacy_dir.join("request.http"))?;
                    let resp = read_file_ignore_missing(&legacy_dir.join("response.http"))?;
                    let (req_head, req_body, req_blob) = split_legacy_http_for_archive(&req);
                    let (resp_head, resp_body, resp_blob) = split_legacy_http_for_archive(&resp);
                    item.req_head = req_head;
                    item.req_body = req_body;
                    item.req_blob = req_blob;
                    item.resp_head = resp_head;
                    item.resp_body = resp_body;
                    item.resp_blob = resp_blob;
                }
                Err(err) => return Err(err.into()),
            }
            for h in [&item.req_blob, &item.resp_blob] {
                if !h.is_empty() {
                    blobs_set.insert(h.clone());
                }
            }
            exchanges.push(item);
        }

        for ex in &mut exchanges {
            let (rewritten, rule_ids) = self.rewrite_info(&ex.id)?;
            if rewritten {
                ex.rewritten = true;
                ex.rewrite_rule_ids = rule_ids;
            }
        }

        let mut blobs_list: Vec<String> = blobs_set.into_iter().collect();
        blobs_list.sort();
        for hash in &blobs_list {
            // Archives keep plaintext `.bin` blobs.
            let data = self.read_blob(hash)?;
            write_file_0600(&dir.join("blobs").join(format!("{hash}.bin")), &data)?;
        }

        let count = exchanges.len() as i64;
        let snapshot = ArchiveSnapshot {
            version: ARCHIVE_VERSION_V2,
            exchanges: if exchanges.is_empty() {
                None
            } else {
                Some(exchanges)
            },
            blobs: if blobs_list.is_empty() {
                None
            } else {
                Some(blobs_list)
            },
        };
        let raw = serde_json::to_vec(&snapshot).map_err(Error::EncodeArchive)?;
        write_file_0600(&dir.join("traffic.json"), &raw)?;
        Ok(count)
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
        for item in snapshot.exchanges.unwrap_or_default() {
            let host = item.host.trim().to_ascii_lowercase();
            // Archives from older versions carry their templates: group with current ones.
            let url_template = if item.url.is_empty() {
                item.url_template.clone()
            } else {
                kage_query::url::template_path(kage_query::url::path_query(&item.url).0)
            };
            let n = tx.exec(
                "INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,origin,tag,parent_id)\nVALUES(?,?,?,?,?,?,?,?,?,?,'',?,?,?)",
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
                    item.parent_id
                ],
            )?;
            if n == 0 {
                continue;
            }
            // P3-21: validate archive exchange blob hashes and verify each blob exists.
            for hash in [&item.req_blob, &item.resp_blob] {
                if !hash.is_empty() {
                    if !is_valid_blob_hash(hash) {
                        return Err(Error::InvalidArchivedBlob { hash: hash.clone() });
                    }
                    let bucket = self.dir.join("_blobs").join("sha256").join(&hash[..2]);
                    if !archive_blobs.contains(hash) && !blob_stored(&bucket, hash) {
                        return Err(Error::BlobNotFound { hash: hash.clone() });
                    }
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
            for hash in [&item.req_blob, &item.resp_blob] {
                if !hash.is_empty() {
                    tx.exec(
                        "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                        params![hash, item.id],
                    )?;
                }
            }
            if snapshot.version >= ARCHIVE_VERSION_V2 && item.rewritten {
                insert_archived_rewrite_provenance(&mut tx, &item.id, &item.rewrite_rule_ids)?;
            }
            if self.fts {
                let rowid: i64 = tx.query_row(
                    "SELECT rowid FROM exchanges WHERE id=?",
                    params![item.id],
                    |r| r.get(0),
                )?;
                let req_ct = head_header(&item.req_head, "Content-Type");
                let req_idx = self.archive_fts_body(&req_ct, &item.req_body, &item.req_blob)?;
                let resp_idx =
                    self.archive_fts_body(&item.content_type, &item.resp_body, &item.resp_blob)?;
                let content = [
                    item.url.as_str(),
                    item.req_head.as_str(),
                    req_idx.as_str(),
                    item.resp_head.as_str(),
                    resp_idx.as_str(),
                ]
                .join("\n");
                tx.exec(
                    "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
                    params![rowid, TextBytes(content.as_bytes())],
                )?;
            }
            imported += 1;
        }
        tx.commit()?;
        Ok(imported)
    }

    /// Text slice indexed into `ex_fts` for an archived body: reads up to `MAX_INDEX_BODY`
    /// from the spilled blob when present, otherwise clips the inline body, skipping binary.
    fn archive_fts_body(
        &self,
        content_type: &str,
        inline: &[u8],
        blob_hash: &str,
    ) -> Result<String> {
        if kage_mime::is_binary(content_type, &[]) {
            return Ok(String::new());
        }
        if !blob_hash.is_empty() {
            let (data, _) = self.blob_range(blob_hash, 0, MAX_INDEX_BODY as i64)?;
            if kage_mime::is_binary(content_type, &data) {
                return Ok(String::new());
            }
            return Ok(kage_charset::decode(content_type, &data).into_owned());
        }
        if inline.is_empty() || kage_mime::is_binary(content_type, inline) {
            return Ok(String::new());
        }
        Ok(kage_charset::decode(content_type, clip_bytes(inline, MAX_INDEX_BODY)).into_owned())
    }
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

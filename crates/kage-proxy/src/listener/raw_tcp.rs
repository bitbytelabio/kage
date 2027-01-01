//! `raw_tcp_streams` persistence, atomic content-addressed
//! blob spilling, and queries.

use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use rusqlite::{ToSql, params};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tracing::error;

use crate::error::{RawCaptureError, Result};
use crate::listener::socks5::DEFAULT_SOCKS5_PREVIEW_BYTES;
use crate::store::query::{TAG_PREFIX_SQL, UNTAGGED_SQL, tag_or_host_rows, tag_prefix_args};
use crate::store::sqlite_pool::{DbError, row_bytes, row_opt_string, row_string};
use crate::store::views::TagsOrHosts;
use crate::store::{Traffic, create_dir_0700, opt_nonempty, sha256_hex, unix_now_millis};

#[derive(Debug, Clone, Default)]
pub struct RawTcpCapture {
    /// Source tag of the client, when it has one.
    pub tag: String,
    pub host: String,
    pub port: i32,
    pub started_at: Option<SystemTime>,
    pub ended_at: Option<SystemTime>,
    pub c2s_bytes: i64,
    pub s2c_bytes: i64,
    pub c2s_data: Vec<u8>,
    pub s2c_data: Vec<u8>,
    pub truncated: bool,
    pub paced: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawTcpStream {
    pub id: String,
    /// Source tag of the client; empty when it has none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,
    pub protocol: String,
    pub host: String,
    pub port: i32,
    pub started_at: i64,
    pub ended_at: i64,
    pub duration_ms: i64,
    pub c2s_bytes: i64,
    pub s2c_bytes: i64,
    pub truncated: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "ser_b64",
        deserialize_with = "de_b64"
    )]
    pub c2s_preview: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub c2s_blob: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "ser_b64",
        deserialize_with = "de_b64"
    )]
    pub s2c_preview: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub s2c_blob: String,
}

fn ser_b64<S: Serializer>(bytes: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
}

fn de_b64<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
    let s = String::deserialize(d)?;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(serde::de::Error::custom)
}

#[derive(Debug, Clone, Default)]
pub struct RawTcpFilter {
    /// Exact source tag; empty matches every tag.
    pub tag: String,
    /// Literal source tag prefix; empty matches every tag.
    pub tag_prefix: String,
    /// Only captures without a source tag.
    pub untagged: bool,
    /// Only those of these senders or to these hosts; `None` matches all.
    pub any_of: Option<TagsOrHosts>,
    pub host: String,
    pub port: i32,
    pub limit: i32,
    pub offset: i32,
}

impl Traffic {
    fn new_raw_tcp_stream_id(&self, started_ms: i64) -> String {
        let n = (self.seq.fetch_add(1, Ordering::Relaxed) + 1) as u64;
        format!("tcp-{started_ms}-{n:08x}")
    }

    /// The condition, with its arguments, of `tag`, `tag_prefix`, `untagged` and `any_of` on the
    /// raw captures in `table`. Tags and hosts are read by their indexes, each for itself.
    /// Empty without any.
    pub(crate) fn raw_senders_where(
        &self,
        table: &str,
        tag: &str,
        tag_prefix: &str,
        untagged: bool,
        any_of: Option<&TagsOrHosts>,
    ) -> Result<(String, Vec<Box<dyn ToSql>>)> {
        let mut conds = Vec::new();
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        if !tag.is_empty() {
            conds.push("tag=?".to_owned());
            args.push(Box::new(tag.to_owned()));
        }
        if !tag_prefix.is_empty() {
            conds.push(TAG_PREFIX_SQL.to_owned());
            args.extend(tag_prefix_args(tag_prefix));
        }
        if untagged {
            conds.push(UNTAGGED_SQL.to_owned());
        }
        if let Some(any) = any_of {
            let hosts: Vec<String> = any
                .hosts
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .collect();
            let hosts = serde_json::Value::from(hosts).to_string();
            conds.push(format!("id IN ({})", tag_or_host_rows(table, "id")));
            args.push(Box::new(
                serde_json::Value::from(any.tag_prefixes.clone()).to_string(),
            ));
            args.push(Box::new(hosts.clone()));
            args.push(Box::new(hosts));
            args.push(Box::new(
                serde_json::Value::from(any.not_tag_prefixes.clone()).to_string(),
            ));
        }
        Ok((conds.join(" AND "), args))
    }

    pub(crate) fn spill_raw_dir(
        &self,
        data: &[u8],
        preview_cap: usize,
    ) -> (Option<Vec<u8>>, String) {
        if data.is_empty() {
            return (None, String::new());
        }
        let cap = if preview_cap == 0 {
            DEFAULT_SOCKS5_PREVIEW_BYTES
        } else {
            preview_cap
        };
        if data.len() <= cap {
            return (Some(data.to_vec()), String::new());
        }
        let h = sha256_hex(data);
        let blob_dir = self.dir.join("_blobs").join("sha256").join(&h[..2]);
        if let Err(err) = create_dir_0700(&blob_dir) {
            error!(err = %err, "[traffic/socks5] failed to create blob directory");
            return (Some(data[..cap].to_vec()), String::new());
        }
        let blob_path = blob_file(&blob_dir, &h);
        if !blob_stored(&blob_dir, &h)
            && let Err(err) = write_blob_atomic(&blob_dir, &blob_path, &h, data)
        {
            error!(hash = %h, err = %err, "[traffic/socks5] failed to write blob");
            return (Some(data[..cap].to_vec()), String::new());
        }
        (Some(data[..cap].to_vec()), h)
    }

    /// Persists one raw TCP stream into `raw_tcp_streams` and registers spilled blobs in `blob_refs`.
    pub fn record_raw_tcp_stream(
        &self,
        rec: RawTcpCapture,
        preview_bytes: usize,
    ) -> Result<String> {
        let started_ms = rec
            .started_at
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or_else(unix_now_millis);
        let ended_ms = rec
            .ended_at
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .filter(|&e| e >= started_ms)
            .unwrap_or(started_ms);
        let dur_ms = (ended_ms - started_ms).max(0);

        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let (c2s_prev, c2s_blob) = self.spill_raw_dir(&rec.c2s_data, preview_bytes);
        let (s2c_prev, s2c_blob) = self.spill_raw_dir(&rec.s2c_data, preview_bytes);
        let id = self.new_raw_tcp_stream_id(started_ms);
        let trunc = i32::from(rec.truncated);
        let host = rec.host.trim().to_lowercase();

        let mut tx = self
            .db
            .begin()
            .map_err(|source| RawCaptureError::BeginTcpTx { source })?;

        tx.exec(
            "INSERT INTO raw_tcp_streams(\n  id, protocol, host, port, started_at, ended_at, duration_ms,\n  c2s_bytes, s2c_bytes, truncated, c2s_preview, c2s_blob, s2c_preview, s2c_blob, tag\n) VALUES(?, 'tcp', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                id,
                host,
                rec.port,
                started_ms,
                ended_ms,
                dur_ms,
                rec.c2s_bytes,
                rec.s2c_bytes,
                trunc,
                c2s_prev.as_deref(),
                opt_nonempty(&c2s_blob),
                s2c_prev.as_deref(),
                opt_nonempty(&s2c_blob),
                rec.tag
            ],
        )
        .map_err(|source| RawCaptureError::InsertTcpStream { source })?;

        for h in [&c2s_blob, &s2c_blob] {
            if h.is_empty() {
                continue;
            }
            tx.exec(
                "INSERT OR IGNORE INTO blob_refs(hash, exchange_id) VALUES(?, ?)",
                params![h, id],
            )
            .map_err(|source| RawCaptureError::RegisterTcpBlobRef { source })?;
        }

        tx.commit()
            .map_err(|source| RawCaptureError::CommitTcpTx { source })?;
        Ok(id)
    }

    /// Fetches a recorded raw TCP stream by ID (`Ok(None)` when not found).
    pub fn get_raw_tcp_stream(&self, id: &str) -> Result<Option<RawTcpStream>> {
        match self.db.query_row(
            "SELECT id, protocol, host, port, started_at, ended_at, duration_ms,\n       c2s_bytes, s2c_bytes, truncated, c2s_preview, c2s_blob, s2c_preview, s2c_blob, tag\nFROM raw_tcp_streams WHERE id = ?",
            params![id],
            scan_raw_tcp_stream,
        ) {
            Ok(s) => Ok(Some(s)),
            Err(DbError::NoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Lists raw TCP streams newest-first along with total matching count.
    pub fn list_raw_tcp_streams(&self, f: &RawTcpFilter) -> Result<(Vec<RawTcpStream>, i32)> {
        let (senders, mut args) = self.raw_senders_where(
            "raw_tcp_streams",
            &f.tag,
            &f.tag_prefix,
            f.untagged,
            f.any_of.as_ref(),
        )?;
        let mut conds = Vec::new();
        if !senders.is_empty() {
            conds.push(senders.as_str());
        }
        let h = f.host.trim().to_lowercase();
        if !h.is_empty() {
            conds.push("host = ?");
            args.push(Box::new(h));
        }
        if f.port > 0 {
            conds.push("port = ?");
            args.push(Box::new(f.port));
        }
        let where_clause = if conds.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conds.join(" AND "))
        };

        let refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        let total: i32 = self.db.query_row(
            &format!("SELECT COUNT(*) FROM raw_tcp_streams{where_clause}"),
            refs.as_slice(),
            |r| r.get(0),
        )?;

        let limit = if f.limit <= 0 { 50 } else { f.limit.min(500) };
        let offset = f.offset.max(0);
        let mut qargs = args;
        qargs.push(Box::new(i64::from(limit)));
        qargs.push(Box::new(i64::from(offset)));
        let qrefs: Vec<&dyn ToSql> = qargs.iter().map(Box::as_ref).collect();

        let out = self.db.with_conn(|c| {
            let mut stmt = c.prepare(&format!(
                "SELECT id, protocol, host, port, started_at, ended_at, duration_ms,\n       c2s_bytes, s2c_bytes, truncated, c2s_preview, c2s_blob, s2c_preview, s2c_blob, tag\nFROM raw_tcp_streams{where_clause}\nORDER BY started_at DESC, id DESC\nLIMIT ? OFFSET ?"
            ))?;
            let mut rows = stmt.query(qrefs.as_slice())?;
            let mut list = Vec::new();
            while let Some(r) = rows.next()? {
                list.push(scan_raw_tcp_stream(r)?);
            }
            Ok(list)
        })?;
        Ok((out, total))
    }

    /// Counts recorded raw TCP streams (all hosts when empty, else exact host).
    pub fn count_raw_tcp_streams(&self, host: &str) -> Result<i32> {
        let h = host.trim().to_lowercase();
        let n = if h.is_empty() {
            self.db
                .query_row("SELECT COUNT(*) FROM raw_tcp_streams", [], |r| r.get(0))?
        } else {
            self.db.query_row(
                "SELECT COUNT(*) FROM raw_tcp_streams WHERE host = ?",
                params![h],
                |r| r.get(0),
            )?
        };
        Ok(n)
    }
}

fn scan_raw_tcp_stream(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawTcpStream> {
    Ok(RawTcpStream {
        id: row_string(r, 0)?,
        tag: row_string(r, 14)?,
        protocol: row_string(r, 1)?,
        host: row_string(r, 2)?,
        port: r.get(3)?,
        started_at: r.get(4)?,
        ended_at: r.get(5)?,
        duration_ms: r.get(6)?,
        c2s_bytes: r.get(7)?,
        s2c_bytes: r.get(8)?,
        truncated: r.get::<_, i32>(9)? != 0,
        c2s_preview: row_bytes(r, 10)?,
        c2s_blob: row_opt_string(r, 11)?.unwrap_or_default(),
        s2c_preview: row_bytes(r, 12)?,
        s2c_blob: row_opt_string(r, 13)?.unwrap_or_default(),
    })
}

/// zstd level of stored blobs.
const BLOB_ZSTD_LEVEL: i32 = 3;

/// Path of a new blob: the zstd-compressed plaintext under its sha256.
pub(crate) fn blob_file(blob_dir: &Path, hash: &str) -> std::path::PathBuf {
    blob_dir.join(format!("{hash}.zst"))
}

/// Whether `blob_dir` already holds the blob `hash` (compressed or a legacy `.bin`).
pub(crate) fn blob_stored(blob_dir: &Path, hash: &str) -> bool {
    blob_file(blob_dir, hash).exists() || blob_dir.join(format!("{hash}.bin")).exists()
}

/// A larger body is compressed piece by piece: to do it at once takes as much memory again.
const MAX_BULK: usize = 8 << 20;

/// Does what [`encode_blob`] does, for a body in memory. One write instead of one for every 32 KiB
/// makes that a third faster for a body that does not compress.
pub(crate) fn encode_blob_bytes(data: &[u8], dst: &Path) -> io::Result<()> {
    if data.len() > MAX_BULK {
        return encode_blob(&mut &data[..], data.len() as u64, dst);
    }
    let blob = zstd::bulk::compress(data, BLOB_ZSTD_LEVEL)?;
    let res = create_blob_file(dst).and_then(|mut f| f.write_all(&blob));
    if res.is_err() {
        let _ = fs::remove_file(dst);
    }
    res
}

fn create_blob_file(dst: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(dst)
}

/// Writes the `len` bytes of `src` zstd-compressed to the new file `dst` (mode 0600), with the
/// content size in the frame header (`open_blob` requires it); removes `dst` on error.
pub(crate) fn encode_blob(src: &mut dyn io::Read, len: u64, dst: &Path) -> io::Result<()> {
    let write_res: io::Result<()> = (|| {
        let mut enc = zstd::stream::Encoder::new(create_blob_file(dst)?, BLOB_ZSTD_LEVEL)?;
        enc.include_contentsize(true)?;
        enc.set_pledged_src_size(Some(len))?;
        io::copy(src, &mut enc)?;
        let mut f = enc.finish()?;
        f.flush()?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(dst);
    }
    write_res
}

/// Writes `data` zstd-compressed to `blob_path` (mode 0600) through a temp file and rename.
pub(crate) fn write_blob_atomic(
    blob_dir: &Path,
    blob_path: &Path,
    hash: &str,
    data: &[u8],
) -> io::Result<()> {
    let tmp_path = blob_dir.join(format!("{hash}.{}.tmp", uuid::Uuid::new_v4()));
    encode_blob_bytes(data, &tmp_path)?;
    if let Err(e) = fs::rename(&tmp_path, blob_path) {
        let _ = fs::remove_file(&tmp_path);
        if blob_path.exists() {
            return Ok(());
        }
        return Err(e);
    }
    Ok(())
}

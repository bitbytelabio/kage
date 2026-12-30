//! `raw_udp_datagrams` persistence and queries.

use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use rusqlite::{ToSql, params};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{RawCaptureError, Result};
use crate::store::sqlite_pool::{DbError, row_bytes, row_opt_string, row_string};
use crate::store::views::TagsOrHosts;
use crate::store::{Traffic, opt_nonempty, unix_now_millis};

#[derive(Debug, Clone, Default)]
pub struct RawUdpCapture {
    /// Source tag of the client, when it has one.
    pub tag: String,
    pub association_id: String,
    pub host: String,
    pub port: i32,
    pub direction: String,
    pub timestamp: Option<SystemTime>,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawUdpDatagram {
    pub id: String,
    /// Source tag of the client; empty when it has none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,
    pub association_id: String,
    pub protocol: String,
    pub host: String,
    pub port: i32,
    pub direction: String,
    #[serde(rename = "ts")]
    pub timestamp: i64,
    pub size: i64,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "ser_b64",
        deserialize_with = "de_b64"
    )]
    pub preview: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub blob: String,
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
pub struct RawUdpFilter {
    /// Exact source tag; empty matches every tag.
    pub tag: String,
    /// Literal source tag prefix; empty matches every tag.
    pub tag_prefix: String,
    /// Only captures without a source tag.
    pub untagged: bool,
    /// Only those of these senders or to these hosts; `None` matches all.
    pub any_of: Option<TagsOrHosts>,
    pub association_id: String,
    pub host: String,
    pub port: i32,
    pub direction: String,
    pub limit: i32,
    pub offset: i32,
}

impl Traffic {
    fn new_raw_udp_datagram_id(&self, ts_ms: i64) -> String {
        let n = (self.seq.fetch_add(1, Ordering::Relaxed) + 1) as u64;
        format!("udp-{ts_ms}-{n:08x}")
    }

    /// Persists one forwarded UDP datagram into `raw_udp_datagrams`.
    pub fn record_raw_udp_datagram(
        &self,
        rec: RawUdpCapture,
        preview_bytes: usize,
    ) -> Result<String> {
        let dir = rec.direction.trim().to_lowercase();
        if dir != "c2s" && dir != "s2c" {
            return Err(RawCaptureError::InvalidUdpDirection {
                direction: rec.direction,
            }
            .into());
        }
        let ts_ms = rec
            .timestamp
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or_else(unix_now_millis);

        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let (preview, blob_hash) = self.spill_raw_dir(&rec.payload, preview_bytes);
        let id = self.new_raw_udp_datagram_id(ts_ms);
        let assoc_id = rec.association_id.trim().to_owned();
        let host = rec.host.trim().to_lowercase();

        let mut tx = self
            .db
            .begin()
            .map_err(|source| RawCaptureError::BeginUdpTx { source })?;

        tx.exec(
            "INSERT INTO raw_udp_datagrams(\n  id, association_id, protocol, host, port, direction, ts, size, preview, blob, tag\n) VALUES(?, ?, 'udp', ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                id,
                assoc_id,
                host,
                rec.port,
                dir,
                ts_ms,
                rec.payload.len() as i64,
                preview.as_deref(),
                opt_nonempty(&blob_hash),
                rec.tag
            ],
        )
        .map_err(|source| RawCaptureError::InsertUdpDatagram { source })?;

        if !blob_hash.is_empty() {
            tx.exec(
                "INSERT OR IGNORE INTO blob_refs(hash, exchange_id) VALUES(?, ?)",
                params![blob_hash, id],
            )
            .map_err(|source| RawCaptureError::RegisterUdpBlobRef { source })?;
        }

        tx.commit()
            .map_err(|source| RawCaptureError::CommitUdpTx { source })?;
        Ok(id)
    }

    /// Fetches one recorded UDP datagram by ID (`Ok(None)` when not found).
    pub fn get_raw_udp_datagram(&self, id: &str) -> Result<Option<RawUdpDatagram>> {
        match self.db.query_row(
            "SELECT id, association_id, protocol, host, port, direction, ts, size, preview, blob, tag\nFROM raw_udp_datagrams WHERE id = ?",
            params![id],
            scan_raw_udp_datagram,
        ) {
            Ok(d) => Ok(Some(d)),
            Err(DbError::NoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Lists recorded UDP datagrams newest-first along with total matching count.
    pub fn list_raw_udp_datagrams(&self, f: &RawUdpFilter) -> Result<(Vec<RawUdpDatagram>, i32)> {
        let (senders, mut args) = self.raw_senders_where(
            "raw_udp_datagrams",
            &f.tag,
            &f.tag_prefix,
            f.untagged,
            f.any_of.as_ref(),
        )?;
        let mut conds = Vec::new();
        if !senders.is_empty() {
            conds.push(senders.as_str());
        }
        let a = f.association_id.trim();
        if !a.is_empty() {
            conds.push("association_id = ?");
            args.push(Box::new(a.to_owned()));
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
        let d = f.direction.trim().to_lowercase();
        if !d.is_empty() {
            conds.push("direction = ?");
            args.push(Box::new(d));
        }
        let where_clause = if conds.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conds.join(" AND "))
        };

        let refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        let total: i32 = self.db.query_row(
            &format!("SELECT COUNT(*) FROM raw_udp_datagrams{where_clause}"),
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
                "SELECT id, association_id, protocol, host, port, direction, ts, size, preview, blob, tag\nFROM raw_udp_datagrams{where_clause}\nORDER BY ts DESC, id DESC\nLIMIT ? OFFSET ?"
            ))?;
            let mut rows = stmt.query(qrefs.as_slice())?;
            let mut list = Vec::new();
            while let Some(r) = rows.next()? {
                list.push(scan_raw_udp_datagram(r)?);
            }
            Ok(list)
        })?;
        Ok((out, total))
    }

    /// Counts recorded UDP datagrams optionally filtered by `association_id` and/or exact `host`.
    pub fn count_raw_udp_datagrams(&self, assoc_id: &str, host: &str) -> Result<i32> {
        let mut conds: Vec<&str> = Vec::new();
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        let a = assoc_id.trim();
        if !a.is_empty() {
            conds.push("association_id = ?");
            args.push(Box::new(a.to_owned()));
        }
        let h = host.trim().to_lowercase();
        if !h.is_empty() {
            conds.push("host = ?");
            args.push(Box::new(h));
        }
        let mut q = String::from("SELECT COUNT(*) FROM raw_udp_datagrams");
        if !conds.is_empty() {
            q.push_str(" WHERE ");
            q.push_str(&conds.join(" AND "));
        }
        let refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        Ok(self.db.query_row(&q, refs.as_slice(), |r| r.get(0))?)
    }
}

fn scan_raw_udp_datagram(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawUdpDatagram> {
    Ok(RawUdpDatagram {
        id: row_string(r, 0)?,
        tag: row_string(r, 10)?,
        association_id: row_string(r, 1)?,
        protocol: row_string(r, 2)?,
        host: row_string(r, 3)?,
        port: r.get(4)?,
        direction: row_string(r, 5)?,
        timestamp: r.get(6)?,
        size: r.get(7)?,
        preview: row_bytes(r, 8)?,
        blob: row_opt_string(r, 9)?.unwrap_or_default(),
    })
}

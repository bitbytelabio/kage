//! Read path: blobs, searches, pages and single-exchange lookups.

use std::fs::{self, File};
use std::io;
use std::path::PathBuf;
use std::sync::LazyLock;

use kage_mitm::Headers;
use regex::bytes::Regex;
use rusqlite::{ToSql, params};

use super::schema::{MAX_INDEX_BODY, MIN_TRIGRAM};
use super::views::{
    ExchangeMeta, HostCount, PageQuery, assemble_raw, is_binary_body, scan_exchange_meta,
};
use super::{Traffic, join_host_port, normalize_search_host};
use crate::encoding::decode_body;
use crate::error::{Error, Result};
use crate::export::har::{find_header_value, parse_stored_response_head};
use crate::store::sqlite_pool::{DbError, row_bytes, row_opt_string, row_string};

pub const REWRITE_FILTER_ALL: &str = "all";
pub const REWRITE_FILTER_REWRITTEN: &str = "rewritten";
pub const REWRITE_FILTER_ORIGINAL: &str = "original";

pub(super) const REWRITTEN_EXISTS_SQL: &str = "EXISTS(SELECT 1 FROM exchange_rewrites r WHERE r.exchange_id=exchanges.id AND r.outcome='applied')";

impl Traffic {
    pub(crate) fn blob_path(&self, hash: &str) -> Result<PathBuf> {
        let hash = hash.trim().to_lowercase();
        if !is_valid_blob_hash(&hash) {
            return Err(Error::InvalidBlobHash);
        }
        let candidates = [
            self.dir
                .join("_blobs")
                .join("sha256")
                .join(&hash[..2])
                .join(format!("{hash}.bin")),
            self.dir
                .join("_blobs")
                .join("sha256")
                .join(&hash[..2])
                .join(&hash[2..4])
                .join(format!("{hash}.bin")),
        ];
        for p in candidates {
            if let Ok(st) = fs::metadata(&p)
                && !st.is_dir()
            {
                return Ok(p);
            }
        }
        Err(Error::BlobNotFound { hash })
    }

    /// Opens a spilled body blob for streaming, returning `(File, total_size)`.
    pub fn blob(&self, hash: &str) -> Result<(File, i64)> {
        let p = self.blob_path(hash)?;
        let f = File::open(&p)?;
        let size = f.metadata()?.len() as i64;
        Ok((f, size))
    }

    /// Reads at most `length` bytes of a blob from `offset`, returning `(data, total_size)`.
    pub fn blob_range(&self, hash: &str, offset: i64, length: i64) -> Result<(Vec<u8>, i64)> {
        use std::io::{Read, Seek, SeekFrom};
        let (mut f, size) = self.blob(hash)?;
        let (off, n, empty) = clamp_blob_range(offset, length, size);
        if empty {
            return Ok((Vec::new(), size));
        }
        f.seek(SeekFrom::Start(off as u64))?;
        let mut buf = vec![0u8; n as usize];
        let mut read_total = 0usize;
        while read_total < buf.len() {
            match f.read(&mut buf[read_total..]) {
                Ok(0) => break,
                Ok(k) => read_total += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        buf.truncate(read_total);
        Ok((buf, size))
    }

    /// Returns paged exchange metadata (never bodies).
    pub fn search(&self, host: &str, page: i32, size: i32) -> Result<Vec<ExchangeMeta>> {
        let size = if size <= 0 || size > 500 { 100 } else { size };
        let mut q = format!(
            "SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,{REWRITTEN_EXISTS_SQL} FROM exchanges"
        );
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        if !host.is_empty() {
            q.push_str(" WHERE host=?");
            args.push(Box::new(host.to_owned()));
        }
        q.push_str(" ORDER BY ts DESC LIMIT ? OFFSET ?");
        args.push(Box::new(i64::from(size)));
        args.push(Box::new(i64::from(page) * i64::from(size)));

        let params_refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        self.db
            .with_conn(|c| {
                let mut stmt = c.prepare(&q)?;
                let mut rows = stmt.query(params_refs.as_slice())?;
                let mut out = Vec::new();
                while let Some(r) = rows.next()? {
                    out.push(scan_exchange_meta(r, true)?);
                }
                Ok(out)
            })
            .map_err(Error::from)
    }

    /// Returns the newest capture in `[from_ts, to_ts]` whose response side contains any line.
    pub fn response_containing(
        &self,
        lines: &[String],
        from_ts: i64,
        to_ts: i64,
    ) -> Result<Option<String>> {
        if lines.is_empty() {
            return Ok(None);
        }
        for line in lines {
            let Some((cond, arg)) = self.fts_filter(line) else {
                return Ok(None);
            };
            let sql = format!(
                "SELECT id FROM exchanges\nWHERE ts>=? AND ts<=? AND {cond}\nORDER BY ts DESC LIMIT 8"
            );
            let ids = self.db.with_conn(|c| {
                let mut stmt = c.prepare(&sql)?;
                let mut rows = stmt.query(params![from_ts, to_ts, arg])?;
                let mut list = Vec::with_capacity(8);
                while let Some(r) = rows.next()? {
                    list.push(row_string(r, 0)?);
                }
                Ok(list)
            })?;
            for cand in ids {
                let Ok((_, resp)) = self.get(&cand) else {
                    continue;
                };
                if resp.contains(line.as_str()) || self.decoded_response_contains(&cand, line) {
                    return Ok(Some(cand));
                }
            }
        }
        Ok(None)
    }

    pub(crate) fn decoded_response_contains(&self, id: &str, line: &str) -> bool {
        let Some((_, dec)) = self.decoded_response(id) else {
            return false;
        };
        String::from_utf8_lossy(&dec).contains(line)
    }

    pub fn decoded_response(&self, id: &str) -> Option<(String, Vec<u8>)> {
        let row = self
            .db
            .query_row(
                "SELECT resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?",
                params![id],
                |r| Ok((row_string(r, 0)?, row_bytes(r, 1)?, row_opt_string(r, 2)?)),
            )
            .ok()?;
        let (resp_head, mut resp_body, resp_blob) = row;
        let (_, _, headers) = parse_stored_response_head(&resp_head);
        let ce = find_header_value(&headers, "Content-Encoding");
        let ct = find_header_value(&headers, "Content-Type");
        if ce.is_empty() || is_binary_body(&ct, &[]) {
            return None;
        }
        if let Some(blob_hash) = resp_blob
            && !blob_hash.is_empty()
        {
            let p = self.blob_path(&blob_hash).ok()?;
            resp_body = fs::read(p).ok()?;
        }
        let mut hdr = Headers::new();
        hdr.set("Content-Encoding", ce.into_bytes());
        let dec = decode_body(&hdr, &resp_body, MAX_INDEX_BODY)?;
        if is_binary_body(&ct, &dec) {
            return None;
        }
        Some((resp_head, dec))
    }

    pub(crate) fn fts_filter(&self, term: &str) -> Option<(&'static str, String)> {
        let term = term.trim();
        if !self.fts || term.chars().count() < MIN_TRIGRAM {
            return None;
        }
        if let Some(q) = &self.ftsq {
            q.wait();
        }
        Some((
            "rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)",
            fts_quote(term),
        ))
    }

    pub(crate) fn page_where(&self, f: &PageQuery) -> (String, Vec<Box<dyn ToSql>>) {
        let mut where_clause = String::new();
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        let mut add = |cond: &str, vs: Vec<Box<dyn ToSql>>| {
            if where_clause.is_empty() {
                where_clause.push_str(" WHERE ");
            } else {
                where_clause.push_str(" AND ");
            }
            where_clause.push_str(cond);
            args.extend(vs);
        };

        let h = f.host.trim();
        if !h.is_empty() {
            add("host LIKE ?", vec![Box::new(format!("%{h}%"))]);
        }
        if f.match_none {
            add("1=0", Vec::new());
        }
        if !f.hosts.is_empty() {
            let ph = vec!["?"; f.hosts.len()].join(",");
            let vs: Vec<Box<dyn ToSql>> = f
                .hosts
                .iter()
                .map(|x| Box::new(x.clone()) as Box<dyn ToSql>)
                .collect();
            add(&format!("host IN ({ph})"), vs);
        }
        let m = f.method.trim();
        if !m.is_empty() {
            add("method=?", vec![Box::new(m.to_uppercase())]);
        }
        let p = f.path.trim();
        if !p.is_empty() {
            add("url_template LIKE ?", vec![Box::new(format!("%{p}%"))]);
        }
        if let Some((cond, sargs)) = status_filter(&f.status) {
            add(cond, sargs);
        }
        if let Some(cond) = rewrite_filter_sql(&f.rewritten) {
            add(cond, Vec::new());
        }
        if f.resp_min >= 0 {
            add("resp_len>=?", vec![Box::new(f.resp_min)]);
        }
        if f.resp_max >= 0 {
            add("resp_len<=?", vec![Box::new(f.resp_max)]);
        }
        let s = f.query.trim();
        if !s.is_empty() {
            let like = format!("%{s}%");
            const META: &str = "host LIKE ? OR url LIKE ? OR url_template LIKE ? OR method LIKE ? OR content_type LIKE ? OR CAST(status AS TEXT) LIKE ?";
            if let Some((cond, arg)) = self.fts_filter(s) {
                add(
                    &format!("(({META}) OR {cond})"),
                    vec![
                        Box::new(like.clone()),
                        Box::new(like.clone()),
                        Box::new(like.clone()),
                        Box::new(like.clone()),
                        Box::new(like.clone()),
                        Box::new(like),
                        Box::new(arg),
                    ],
                );
            } else {
                add(
                    &format!("({META})"),
                    vec![
                        Box::new(like.clone()),
                        Box::new(like.clone()),
                        Box::new(like.clone()),
                        Box::new(like.clone()),
                        Box::new(like.clone()),
                        Box::new(like),
                    ],
                );
            }
        }
        let b = f.body.trim();
        if !b.is_empty()
            && let Some((cond, arg)) = self.fts_filter(b)
        {
            add(cond, vec![Box::new(arg)]);
        }
        (where_clause, args)
    }

    /// Returns one page of filtered exchange metadata plus total count.
    pub fn page(&self, f: &PageQuery, page: i32, size: i32) -> Result<(Vec<ExchangeMeta>, i32)> {
        let size = if size <= 0 || size > 500 { 100 } else { size };
        let page = page.max(0);
        let (where_clause, args) = self.page_where(f);
        let count_sql = format!("SELECT COUNT(*) FROM exchanges{where_clause}");
        let arg_refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        let total: i32 = self
            .db
            .query_row(&count_sql, arg_refs.as_slice(), |r| r.get(0))?;

        let col = match f.sort.trim().to_lowercase().as_str() {
            "status" => "status",
            "resp_len" => "resp_len",
            _ => "ts",
        };
        let dir = if f.order.trim().eq_ignore_ascii_case("asc") {
            "ASC"
        } else {
            "DESC"
        };
        let sel = format!(
            "SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,{REWRITTEN_EXISTS_SQL} FROM exchanges{where_clause} ORDER BY {col} {dir}, id DESC LIMIT ? OFFSET ?"
        );
        let mut qargs = args;
        qargs.push(Box::new(i64::from(size)));
        qargs.push(Box::new(i64::from(page) * i64::from(size)));
        let qrefs: Vec<&dyn ToSql> = qargs.iter().map(Box::as_ref).collect();

        let rows = self.db.with_conn(|c| {
            let mut stmt = c.prepare(&sel)?;
            let mut rs = stmt.query(qrefs.as_slice())?;
            let mut out = Vec::new();
            while let Some(r) = rs.next()? {
                out.push(scan_exchange_meta(r, true)?);
            }
            Ok(out)
        })?;
        Ok((rows, total))
    }

    /// Returns the metadata row of one exchange by ID.
    pub fn meta(&self, id: &str) -> Result<ExchangeMeta> {
        let sql = format!(
            "SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,{REWRITTEN_EXISTS_SQL} FROM exchanges WHERE id=?"
        );
        self.db
            .query_row(&sql, params![id], |r| scan_exchange_meta(r, true))
            .map_err(Error::from)
    }

    /// Returns `(req_text, resp_text)` of one exchange by ID (DB or legacy disk fallback).
    pub fn get(&self, id: &str) -> Result<(String, String)> {
        let res = self.db.query_row(
            "SELECT b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob,e.req_len,e.resp_len\nFROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE b.id=?",
            params![id],
            |r| {
                Ok((
                    row_string(r, 0)?,
                    row_bytes(r, 1)?,
                    row_opt_string(r, 2)?,
                    row_string(r, 3)?,
                    row_bytes(r, 4)?,
                    row_opt_string(r, 5)?,
                    r.get::<_, i32>(6)?,
                    r.get::<_, i32>(7)?,
                ))
            },
        );
        match res {
            Ok((
                req_head,
                req_body,
                req_blob,
                resp_head,
                resp_body,
                resp_blob,
                req_len,
                resp_len,
            )) => Ok((
                assemble_raw(&req_head, &req_body, req_blob.as_deref(), req_len),
                assemble_raw(&resp_head, &resp_body, resp_blob.as_deref(), resp_len),
            )),
            Err(DbError::NoRows) => {
                let rel: String = self.db.query_row(
                    "SELECT path FROM exchanges WHERE id=?",
                    params![id],
                    |r| row_string(r, 0),
                )?;
                if rel.trim().is_empty() {
                    return Err(Error::NoBodyRecord { id: id.to_owned() });
                }
                let legacy_dir = crate::store::evidence::safe_legacy_dir(&self.dir, &rel)?;
                let rb = fs::read(legacy_dir.join("request.http")).unwrap_or_default();
                let pb = fs::read(legacy_dir.join("response.http")).unwrap_or_default();
                Ok((
                    String::from_utf8_lossy(&rb).into_owned(),
                    String::from_utf8_lossy(&pb).into_owned(),
                ))
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Returns distinct recorded hosts with exchange counts, most recent activity first.
    pub fn hosts(&self) -> Result<Vec<HostCount>> {
        self.db
            .with_conn(|c| {
                let mut stmt = c.prepare(
                    "SELECT host, COUNT(*) AS n, MAX(ts) AS last FROM exchanges GROUP BY host ORDER BY last DESC",
                )?;
                let mut rows = stmt.query([])?;
                let mut out = Vec::new();
                while let Some(r) = rows.next()? {
                    out.push(HostCount {
                        host: row_string(r, 0)?,
                        count: r.get(1)?,
                    });
                }
                Ok(out)
            })
            .map_err(Error::from)
    }

    /// Returns total recorded exchanges.
    pub fn count(&self) -> Result<i32> {
        self.db
            .query_row("SELECT COUNT(*) FROM exchanges", [], |r| r.get(0))
            .map_err(Error::from)
    }

    /// Internal tool query helper (`traffic_search`).
    pub fn query(
        &self,
        host: &str,
        contains: &str,
        body_contains: &str,
        page: i32,
        limit: i32,
    ) -> Result<Vec<ExchangeMeta>> {
        let limit = if limit <= 0 { 3 } else { limit.min(10) };
        let page = page.max(0);
        let mut q = String::from(
            "SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges WHERE 1=1",
        );
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        if !host.is_empty() {
            let (host_name, port) = normalize_search_host(host)?;
            q.push_str(" AND lower(host)=?");
            args.push(Box::new(host_name.clone()));
            if !port.is_empty() {
                let authority = join_host_port(&host_name, &port);
                let mut prefixes: Vec<String> = ["http", "https", "ws", "wss"]
                    .iter()
                    .map(|s| format!("{s}://{authority}"))
                    .collect();
                let bare = authority
                    .strip_suffix(&format!(":{port}"))
                    .unwrap_or(&authority);
                match port.as_str() {
                    "80" => {
                        prefixes.push(format!("http://{bare}"));
                        prefixes.push(format!("ws://{bare}"));
                    }
                    "443" => {
                        prefixes.push(format!("https://{bare}"));
                        prefixes.push(format!("wss://{bare}"));
                    }
                    _ => {}
                }
                let mut conds = Vec::with_capacity(prefixes.len());
                for p in prefixes {
                    conds.push("url LIKE ? OR url LIKE ? OR url LIKE ?");
                    args.push(Box::new(format!("{p}/%")));
                    args.push(Box::new(format!("{p}?%")));
                    args.push(Box::new(p));
                }
                q.push_str(" AND (");
                q.push_str(&conds.join(" OR "));
                q.push(')');
            }
        }
        if !contains.is_empty() {
            q.push_str(" AND (url LIKE ? OR url_template LIKE ?)");
            args.push(Box::new(format!("%{contains}%")));
            args.push(Box::new(format!("%{contains}%")));
        }
        let b = body_contains.trim();
        if !b.is_empty() {
            match self.fts_filter(b) {
                Some((cond, arg)) => {
                    q.push_str(" AND ");
                    q.push_str(cond);
                    args.push(Box::new(arg));
                }
                None => {
                    if !self.fts {
                        return Err(Error::BodySearchUnavailable);
                    }
                    return Err(Error::BodySearchTooShort {
                        len: b.chars().count(),
                    });
                }
            }
        }
        q.push_str(" ORDER BY ts DESC LIMIT ? OFFSET ?");
        args.push(Box::new(i64::from(limit)));
        args.push(Box::new(i64::from(page) * i64::from(limit)));

        let refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        self.db
            .with_conn(|c| {
                let mut stmt = c.prepare(&q)?;
                let mut rows = stmt.query(refs.as_slice())?;
                let mut out = Vec::new();
                while let Some(r) = rows.next()? {
                    out.push(scan_exchange_meta(r, false)?);
                }
                Ok(out)
            })
            .map_err(Error::from)
    }
}

pub(super) fn clamp_blob_range(offset: i64, length: i64, size: i64) -> (i64, i64, bool) {
    let off = offset.max(0);
    if size <= 0 || off >= size {
        return (off, 0, true);
    }
    let remain = size - off;
    let n = if length <= 0 || length > remain {
        remain
    } else {
        length
    };
    (off, n, false)
}

pub(super) fn fts_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

pub(super) fn status_filter(s: &str) -> Option<(&'static str, Vec<Box<dyn ToSql>>)> {
    let s = s.trim().to_lowercase();
    if s.is_empty() {
        return None;
    }
    let b = s.as_bytes();
    if b.len() == 3 && (b'1'..=b'5').contains(&b[0]) && b[1] == b'x' && b[2] == b'x' {
        let base = i64::from(b[0] - b'0') * 100;
        return Some((
            "status>=? AND status<?",
            vec![Box::new(base), Box::new(base + 100)],
        ));
    }
    if let Ok(n) = s.parse::<i64>() {
        return Some(("status=?", vec![Box::new(n)]));
    }
    None
}

pub(super) fn rewrite_filter_sql(s: &str) -> Option<&'static str> {
    match s.trim().to_lowercase().as_str() {
        REWRITE_FILTER_REWRITTEN | "true" | "1" => Some(REWRITTEN_EXISTS_SQL),
        REWRITE_FILTER_ORIGINAL | "false" | "0" => Some(
            "NOT EXISTS(SELECT 1 FROM exchange_rewrites r WHERE r.exchange_id=exchanges.id AND r.outcome='applied')",
        ),
        _ => None,
    }
}

pub(crate) fn is_valid_blob_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A `@blob sha256:<hex>` reference in a legacy capture file.
pub(crate) static BLOB_REF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"@blob sha256:([0-9a-f]{64})").expect("valid literal regex"));

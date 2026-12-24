//! Read path: blobs, searches, pages and single-exchange lookups.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::LazyLock;

use kage_engine::Headers;
use regex::bytes::Regex;
use rusqlite::{ToSql, params};

use super::agent::{BodySide, IN_SCOPE_SQL};
use super::schema::{MAX_INDEX_BODY, MIN_TRIGRAM};
use super::versions::{EDITED_SQL, META_COLS, Version};
use super::views::{
    ExchangeMeta, HostCount, PageQuery, ScopeFilter, SiteMap, SiteMapNode, SiteMapQuery,
    assemble_raw, scan_exchange_meta,
};
use super::{Traffic, normalize_search_host};
use crate::encoding::decode_body;
use crate::error::{Error, Result};
use crate::export::har::{find_header_value, parse_stored_response_head};
use crate::store::sqlite_pool::{DbError, row_bytes, row_opt_string, row_string};
use kage_scope::join_host_port;

pub const REWRITE_FILTER_ALL: &str = "all";
pub const REWRITE_FILTER_REWRITTEN: &str = "rewritten";
pub const REWRITE_FILTER_ORIGINAL: &str = "original";

impl Traffic {
    /// Opens a stored blob as a plaintext reader plus its plaintext size: a zstd `.zst`
    /// blob, else an uncompressed `.bin` (current or legacy two-level layout).
    pub(crate) fn open_blob(&self, hash: &str) -> Result<(Box<dyn Read + Send>, i64)> {
        let hash = hash.trim().to_lowercase();
        if !is_valid_blob_hash(&hash) {
            return Err(Error::InvalidBlobHash);
        }
        let bucket = self.dir.join("_blobs").join("sha256").join(&hash[..2]);
        let zst = bucket.join(format!("{hash}.zst"));
        if let Ok(mut f) = File::open(&zst)
            && f.metadata().is_ok_and(|m| !m.is_dir())
        {
            let size = zstd_content_size(&mut f)?;
            f.seek(SeekFrom::Start(0))?;
            let dec = zstd::stream::Decoder::new(f)?;
            return Ok((Box::new(dec), size));
        }
        for p in [
            bucket.join(format!("{hash}.bin")),
            bucket.join(&hash[2..4]).join(format!("{hash}.bin")),
        ] {
            if let Ok(st) = fs::metadata(&p)
                && !st.is_dir()
            {
                let f = File::open(&p)?;
                return Ok((Box::new(f), st.len() as i64));
            }
        }
        Err(Error::BlobNotFound { hash })
    }

    /// Reads a whole stored blob as plaintext.
    pub(crate) fn read_blob(&self, hash: &str) -> Result<Vec<u8>> {
        let (mut r, size) = self.open_blob(hash)?;
        let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        r.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Opens a spilled body blob for streaming, returning `(plaintext reader, total_size)`.
    pub fn blob(&self, hash: &str) -> Result<(Box<dyn Read + Send>, i64)> {
        self.open_blob(hash)
    }

    /// Reads at most `length` bytes of a blob from `offset`, returning `(data, total_size)`.
    pub fn blob_range(&self, hash: &str, offset: i64, length: i64) -> Result<(Vec<u8>, i64)> {
        let (mut r, size) = self.open_blob(hash)?;
        let (off, n, empty) = clamp_blob_range(offset, length, size);
        if empty {
            return Ok((Vec::new(), size));
        }
        io::copy(&mut r.by_ref().take(off as u64), &mut io::sink())?;
        let mut buf = Vec::with_capacity(n as usize);
        r.take(n as u64).read_to_end(&mut buf)?;
        Ok((buf, size))
    }

    /// Returns paged exchange metadata (never bodies).
    pub fn search(&self, host: &str, page: i32, size: i32) -> Result<Vec<ExchangeMeta>> {
        self.flush();
        let size = if size <= 0 || size > 500 { 100 } else { size };
        let mut q = format!("SELECT {META_COLS} FROM exchanges");
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        if !host.is_empty() {
            q.push_str(" WHERE lower(host)=?");
            args.push(Box::new(host.trim().to_ascii_lowercase()));
        }
        q.push_str(" ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?");
        args.push(Box::new(i64::from(size)));
        args.push(Box::new(i64::from(page) * i64::from(size)));

        let params_refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        self.db
            .with_conn(|c| {
                let mut stmt = c.prepare(&q)?;
                let mut rows = stmt.query(params_refs.as_slice())?;
                let mut out = Vec::new();
                while let Some(r) = rows.next()? {
                    out.push(scan_exchange_meta(r)?);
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
        if lines.is_empty() || !self.fts {
            return Ok(None);
        }
        self.flush();
        for line in lines {
            let Some((cond, arg)) = self.fts_filter(line) else {
                continue;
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
                if resp.contains(line.as_str())
                    || self.decoded_response_contains(&cand, line)
                    || self.spilled_response_contains(&cand, line)
                {
                    return Ok(Some(cand));
                }
            }
        }
        Ok(None)
    }

    pub(crate) fn decoded_response_contains(&self, id: &str, line: &str) -> bool {
        let Some((head, dec)) = self.decoded_response(id) else {
            return false;
        };
        kage_charset::decode(kage_charset::head_content_type(&head), &dec).contains(line)
    }

    fn spilled_response_contains(&self, id: &str, line: &str) -> bool {
        let Ok((resp_head, resp_blob)) = self.db.query_row(
            "SELECT resp_head,resp_blob FROM exchange_bodies WHERE id=?",
            params![id],
            |r| Ok((row_string(r, 0)?, row_opt_string(r, 1)?)),
        ) else {
            return false;
        };
        let Some(blob_hash) = resp_blob.filter(|h| !h.is_empty()) else {
            return false;
        };
        let (_, _, headers) = parse_stored_response_head(&resp_head);
        let ct = find_header_value(&headers, "Content-Type");
        if kage_mime::is_binary(&ct, &[]) {
            return false;
        }
        let Ok((reader, _)) = self.open_blob(&blob_hash) else {
            return false;
        };
        let mut buf = Vec::new();
        if reader
            .take(MAX_INDEX_BODY as u64)
            .read_to_end(&mut buf)
            .is_err()
        {
            return false;
        }
        if kage_mime::is_binary(&ct, &buf) {
            return false;
        }
        kage_charset::decode(&ct, &buf).contains(line)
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
        let ct = find_header_value(&headers, "Content-Type");
        let mut hdr = Headers::new();
        for h in &headers {
            if h.name.eq_ignore_ascii_case("Content-Encoding") {
                hdr.add("Content-Encoding", h.value.as_bytes().to_vec());
            }
        }
        if !hdr.has("Content-Encoding")
            || kage_mime::is_binary(&ct, &[])
            || crate::store::agent::range_slice(&resp_head)
        {
            return None;
        }
        if let Some(blob_hash) = resp_blob
            && !blob_hash.is_empty()
        {
            resp_body = self.read_blob(&blob_hash).ok()?;
        }
        let dec = decode_body(&hdr, &resp_body, MAX_INDEX_BODY)?;
        if kage_mime::is_binary(&ct, &dec) {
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
        // Credential lines as recorded are indexed apart (`text_index`).
        Some((
            "rowid IN (WITH q(term) AS (SELECT ?) SELECT f.rowid FROM q JOIN ex_fts f ON f.content MATCH q.term UNION ALL SELECT c.rowid FROM q JOIN ex_fts_cred c ON c.content MATCH q.term)",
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
            add(
                "host LIKE ? ESCAPE '\\'",
                vec![Box::new(format!("%{}%", escape_like(h)))],
            );
        }
        if f.match_none {
            add("1=0", Vec::new());
        }
        if !f.hosts.is_empty() {
            let ph = vec!["?"; f.hosts.len()].join(",");
            let vs: Vec<Box<dyn ToSql>> = f
                .hosts
                .iter()
                .map(|x| Box::new(x.trim().to_ascii_lowercase()) as Box<dyn ToSql>)
                .collect();
            add(&format!("lower(host) IN ({ph})"), vs);
        }
        if !f.ids.is_empty() {
            let ph = vec!["?"; f.ids.len()].join(",");
            let vs: Vec<Box<dyn ToSql>> = f
                .ids
                .iter()
                .map(|x| Box::new(x.clone()) as Box<dyn ToSql>)
                .collect();
            add(&format!("id IN ({ph})"), vs);
        }
        let m = f.method.trim();
        if !m.is_empty() {
            add("method=?", vec![Box::new(m.to_uppercase())]);
        }
        let p = f.path.trim();
        if !p.is_empty() {
            add(
                "url_template LIKE ? ESCAPE '\\'",
                vec![Box::new(format!("%{}%", escape_like(p)))],
            );
        }
        if let Some((cond, sargs)) = status_filter(&f.status) {
            add(cond, sargs);
        }
        if let Some(cond) = rewrite_filter_sql(&f.rewritten) {
            add(&cond, Vec::new());
        }
        let o = f.origin.trim();
        if !o.is_empty() {
            add("origin=?", vec![Box::new(o.to_owned())]);
        }
        let he = f.host_exact.trim();
        if !he.is_empty() {
            add("lower(host)=?", vec![Box::new(he.to_ascii_lowercase())]);
        }
        if !f.template.is_empty() {
            if f.template == "/" {
                add("(url_template='/' OR url_template='')", Vec::new());
            } else {
                add("url_template=?", vec![Box::new(f.template.clone())]);
            }
        }
        if !f.template_prefix.is_empty() {
            let n = f.template_prefix.chars().count() as i64;
            add(
                "substr(url_template,1,?)=?",
                vec![Box::new(n), Box::new(f.template_prefix.clone())],
            );
        }
        if f.exclude_probes {
            add(NOT_PROBE_SQL, Vec::new());
        }
        if f.resp_min >= 0 {
            add("resp_len>=?", vec![Box::new(f.resp_min)]);
        }
        if f.resp_max >= 0 {
            add("resp_len<=?", vec![Box::new(f.resp_max)]);
        }
        if !f.tag.is_empty() {
            add("tag=?", vec![Box::new(f.tag.clone())]);
        }
        if !f.tag_prefix.is_empty() {
            add(TAG_PREFIX_SQL, tag_prefix_args(&f.tag_prefix));
        }
        if f.since > 0 {
            add("ts>=?", vec![Box::new(f.since)]);
        }
        if f.until > 0 {
            add("ts<=?", vec![Box::new(f.until)]);
        }
        if self.scope_active() {
            match f.scope {
                ScopeFilter::All => {}
                ScopeFilter::In => add(IN_SCOPE_SQL, Vec::new()),
                ScopeFilter::Out => add(&format!("NOT {IN_SCOPE_SQL}"), Vec::new()),
            }
        }
        let s = f.query.trim();
        if !s.is_empty() {
            let like = format!("%{}%", escape_like(s));
            // An exchange id matches exactly.
            const META: &str = "id = ? OR host LIKE ? ESCAPE '\\' OR url LIKE ? ESCAPE '\\' OR url_template LIKE ? ESCAPE '\\' OR method LIKE ? ESCAPE '\\' OR content_type LIKE ? ESCAPE '\\' OR CAST(status AS TEXT) LIKE ? ESCAPE '\\'";
            if let Some((cond, arg)) = self.fts_filter(s) {
                add(
                    &format!("(({META}) OR {cond})"),
                    vec![
                        Box::new(s.to_owned()),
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
                        Box::new(s.to_owned()),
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
        if !b.is_empty() {
            if let Some((cond, arg)) = self.fts_filter(b) {
                add(cond, vec![Box::new(arg)]);
            } else {
                let like = format!("%{}%", escape_like(b));
                add(
                    "id IN (SELECT id FROM exchange_bodies WHERE req_head LIKE ? ESCAPE '\\' OR CAST(req_body AS TEXT) LIKE ? ESCAPE '\\' OR resp_head LIKE ? ESCAPE '\\' OR CAST(resp_body AS TEXT) LIKE ? ESCAPE '\\')",
                    vec![
                        Box::new(like.clone()),
                        Box::new(like.clone()),
                        Box::new(like.clone()),
                        Box::new(like),
                    ],
                );
            }
        }
        (where_clause, args)
    }

    /// Returns one page of filtered exchange metadata plus total count.
    pub fn page(&self, f: &PageQuery, page: i32, size: i32) -> Result<(Vec<ExchangeMeta>, i32)> {
        self.flush();
        if f.scope != ScopeFilter::All && self.scope_active() {
            let _ = self.scope_sync()?;
        }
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
            "SELECT {META_COLS} FROM exchanges{where_clause} ORDER BY {col} {dir}, id DESC LIMIT ? OFFSET ?"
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
                out.push(scan_exchange_meta(r)?);
            }
            Ok(out)
        })?;
        Ok((rows, total))
    }

    /// Returns the metadata row of one exchange by ID.
    pub fn meta(&self, id: &str) -> Result<ExchangeMeta> {
        self.flush();
        let sql = format!("SELECT {META_COLS} FROM exchanges WHERE id=?");
        self.db
            .query_row(&sql, params![id], scan_exchange_meta)
            .map_err(Error::from)
    }

    /// The exchanges recorded around the second `id` names, for an id that is not stored: first
    /// the one with its counter (which no other exchange of that time has, so the second was
    /// mistyped), then by how close they were. Empty for text that is no id.
    pub fn near_id(&self, id: &str, limit: usize) -> Result<Vec<ExchangeMeta>> {
        /// Seconds looked at before and after.
        const AROUND: i64 = 60;
        let Some((at, counter)) = id.trim().split_once('-') else {
            return Ok(Vec::new());
        };
        let Ok(at) = at.parse::<i64>() else {
            return Ok(Vec::new());
        };
        self.flush();
        let sql = format!(
            "SELECT {META_COLS} FROM exchanges WHERE id>=? AND id<? ORDER BY substr(id,instr(id,'-')+1)<>?, abs(CAST(id AS INTEGER)-?), id LIMIT ?"
        );
        Ok(self.db.with_conn(|c| {
            let mut stmt = c.prepare_cached(&sql)?;
            stmt.query_map(
                params![
                    at.saturating_sub(AROUND).to_string(),
                    at.saturating_add(AROUND + 1).to_string(),
                    counter,
                    at,
                    i64::try_from(limit).unwrap_or(i64::MAX)
                ],
                scan_exchange_meta,
            )?
            .collect::<rusqlite::Result<_>>()
            .map_err(DbError::from)
        })?)
    }

    /// [`Traffic::get`] of the exchange in `version`.
    pub fn get_at(&self, id: &str, version: Version) -> Result<(String, String)> {
        let (mut req, mut resp) = self.get(id)?;
        for (side, raw) in [(BodySide::Req, &mut req), (BodySide::Resp, &mut resp)] {
            let Some(o) = self.version_apart(id, side, version)? else {
                continue;
            };
            if o.same_body {
                let main = self.exchange_parts(id)?;
                let head = match side {
                    BodySide::Req => main.req_head,
                    BodySide::Resp => main.resp_head,
                };
                raw.replace_range(..head.len(), &o.head);
            } else {
                *raw = assemble_raw(&o.head, &o.body, o.blob.as_deref(), o.len);
            }
        }
        Ok((req, resp))
    }

    /// Returns `(req_text, resp_text)` of one exchange by ID (DB or legacy disk fallback): the
    /// request the server got and the response it gave.
    pub fn get(&self, id: &str) -> Result<(String, String)> {
        self.flush();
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
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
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
                    kage_charset::decode_message(&rb),
                    kage_charset::decode_message(&pb),
                ))
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Returns distinct recorded hosts with exchange counts, most recent activity first.
    pub fn hosts(&self) -> Result<Vec<HostCount>> {
        self.flush();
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

    /// Exchanges whose URL, request head or request body contain `needle` (an OAST correlation
    /// id carried by a probe), oldest first.
    pub fn find_exchanges_containing(
        &self,
        needle: &str,
        limit: usize,
    ) -> Result<Vec<ExchangeMeta>> {
        self.flush();
        let needle = needle.trim();
        if needle.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let like = format!("%{}%", escape_like(needle));
        let (cond, args): (String, Vec<Box<dyn ToSql>>) = match self.fts_filter(needle) {
            Some((cond, arg)) => (cond.to_owned(), vec![Box::new(arg)]),
            None => (
                "(url LIKE ? ESCAPE '\\' OR id IN (SELECT id FROM exchange_bodies WHERE req_head LIKE ? ESCAPE '\\' OR CAST(req_body AS TEXT) LIKE ? ESCAPE '\\'))".to_owned(),
                vec![Box::new(like.clone()), Box::new(like.clone()), Box::new(like)],
            ),
        };
        let sql = format!(
            "SELECT {META_COLS} FROM exchanges WHERE {cond} ORDER BY ts ASC, id ASC LIMIT ?"
        );
        let mut args = args;
        args.push(Box::new(limit));
        let refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        self.db
            .with_conn(|c| {
                let mut stmt = c.prepare(&sql)?;
                let mut rows = stmt.query(refs.as_slice())?;
                let mut out = Vec::new();
                while let Some(r) = rows.next()? {
                    out.push(scan_exchange_meta(r)?);
                }
                Ok(out)
            })
            .map_err(Error::from)
    }

    /// The hosts the site map of the exchanges whose source tag starts with `tag_prefix` holds,
    /// sorted.
    pub fn sitemap_hosts(&self, tag_prefix: &str) -> Result<Vec<String>> {
        self.flush();
        let args = tag_prefix_args(tag_prefix);
        let refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        self.db
            .with_conn(|c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT DISTINCT host FROM exchanges WHERE {TAG_PREFIX_SQL} AND {NOT_PROBE_SQL} ORDER BY host"
                ))?;
                let mut rows = stmt.query(refs.as_slice())?;
                let mut out = Vec::new();
                while let Some(r) = rows.next()? {
                    out.push(row_string(r, 0)?);
                }
                Ok(out)
            })
            .map_err(Error::from)
    }

    /// Builds the site map of recorded traffic: hosts, path directories and endpoints (URL
    /// templates) with their methods, statuses, query parameter names and counts. Intruder and
    /// authorization-matrix probes are left out.
    pub fn sitemap(&self, q: &SiteMapQuery) -> Result<SiteMap> {
        self.flush();
        if q.match_none {
            return Ok(SiteMap::default());
        }
        // The per-exchange scope index (recorded scheme and port included) decides the view.
        self.scope_sync()?;
        let mut base = String::from(NOT_PROBE_SQL);
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        let h = q.host.trim();
        if !h.is_empty() {
            base.push_str(" AND host LIKE ? ESCAPE '\\'");
            args.push(Box::new(format!("%{}%", escape_like(h))));
        }
        if !q.hosts.is_empty() {
            base.push_str(&format!(
                " AND lower(host) IN ({})",
                vec!["?"; q.hosts.len()].join(",")
            ));
            args.extend(
                q.hosts
                    .iter()
                    .map(|x| Box::new(x.trim().to_ascii_lowercase()) as Box<dyn ToSql>),
            );
        }
        if !q.tag_prefix.is_empty() {
            base.push_str(" AND ");
            base.push_str(TAG_PREFIX_SQL);
            args.extend(tag_prefix_args(&q.tag_prefix));
        }
        let pred = if self.scope_active() {
            match q.scope {
                ScopeFilter::All => None,
                ScopeFilter::In => Some(IN_SCOPE_SQL.to_owned()),
                ScopeFilter::Out => Some(format!("NOT {IN_SCOPE_SQL}")),
            }
        } else {
            None
        };
        let mut sql =
            format!("SELECT host,url_template,method,status,ts,url FROM exchanges WHERE {base}");
        if let Some(p) = &pred {
            sql.push_str(&format!(" AND {p}"));
        }
        sql.push_str(&format!(
            " ORDER BY host, url_template LIMIT {SITEMAP_MAX_ROWS}"
        ));
        let refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        let mut map = SiteMapBuilder::default();
        let rows = self.db.with_conn(|c| {
            let mut stmt = c.prepare(&sql)?;
            let mut rows = stmt.query(refs.as_slice())?;
            let mut n = 0usize;
            while let Some(r) = rows.next()? {
                n += 1;
                map.add(
                    &row_string(r, 0)?,
                    &row_string(r, 1)?,
                    &row_string(r, 2)?,
                    r.get::<_, Option<i32>>(3)?.unwrap_or(0),
                    r.get::<_, Option<i64>>(4)?.unwrap_or(0),
                    &row_string(r, 5)?,
                );
            }
            Ok(n)
        })?;
        let hidden_hosts = match &pred {
            Some(p) => self.db.with_conn(|c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT host FROM exchanges WHERE {base} GROUP BY host HAVING SUM(CASE WHEN {p} THEN 1 ELSE 0 END)=0 ORDER BY host LIMIT {SITEMAP_HIDDEN_HOSTS}"
                ))?;
                let mut rows = stmt.query(refs.as_slice())?;
                let mut out = Vec::new();
                while let Some(r) = rows.next()? {
                    out.push(row_string(r, 0)?);
                }
                Ok(out)
            })?,
            None => Vec::new(),
        };
        Ok(SiteMap {
            nodes: map.finish(),
            truncated: rows >= SITEMAP_MAX_ROWS,
            hidden_hosts,
        })
    }

    /// Returns total recorded exchanges.
    pub fn count(&self) -> Result<i32> {
        self.flush();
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
        self.flush();
        let limit = if limit <= 0 { 3 } else { limit.min(10) };
        let page = page.max(0);
        let mut q = format!("SELECT {META_COLS} FROM exchanges WHERE 1=1");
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
                    let ep = escape_like(&p);
                    conds.push("url LIKE ? ESCAPE '\\' OR url LIKE ? ESCAPE '\\' OR url = ?");
                    args.push(Box::new(format!("{ep}/%")));
                    args.push(Box::new(format!("{ep}?%")));
                    args.push(Box::new(p));
                }
                q.push_str(" AND (");
                q.push_str(&conds.join(" OR "));
                q.push(')');
            }
        }
        if !contains.is_empty() {
            let like = format!("%{}%", escape_like(contains));
            q.push_str(" AND (url LIKE ? ESCAPE '\\' OR url_template LIKE ? ESCAPE '\\')");
            args.push(Box::new(like.clone()));
            args.push(Box::new(like));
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
        q.push_str(" ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?");
        args.push(Box::new(i64::from(limit)));
        args.push(Box::new(i64::from(page) * i64::from(limit)));

        let refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        self.db
            .with_conn(|c| {
                let mut stmt = c.prepare(&q)?;
                let mut rows = stmt.query(refs.as_slice())?;
                let mut out = Vec::new();
                while let Some(r) = rows.next()? {
                    out.push(scan_exchange_meta(r)?);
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

/// Leaves out the probes the site map does not show.
const NOT_PROBE_SQL: &str = "origin NOT IN ('intruder','authz','sequencer','scanner')";

/// Tags starting with a prefix, as a range so that `idx_ex_tag_ts` serves it.
const TAG_PREFIX_SQL: &str = "(tag>=? AND tag<?)";

/// The arguments of [`TAG_PREFIX_SQL`].
fn tag_prefix_args(prefix: &str) -> Vec<Box<dyn ToSql>> {
    vec![
        Box::new(prefix.to_owned()),
        Box::new(format!("{prefix}{}", char::MAX)),
    ]
}

pub(crate) fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

pub(super) fn fts_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\0', "").replace('"', "\"\""))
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

pub(super) fn rewrite_filter_sql(s: &str) -> Option<String> {
    match s.trim().to_lowercase().as_str() {
        REWRITE_FILTER_REWRITTEN | "true" | "1" => Some(format!("{EDITED_SQL}<>0")),
        REWRITE_FILTER_ORIGINAL | "false" | "0" => Some(format!("{EDITED_SQL}=0")),
        _ => None,
    }
}

pub(crate) fn is_valid_blob_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A `@blob sha256:<hex>` reference in a legacy capture file.
pub(crate) static BLOB_REF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"@blob sha256:([0-9a-f]{64})").expect("valid literal regex"));

/// Plaintext size recorded in the zstd frame header of `f` (written with the content size).
fn zstd_content_size(f: &mut File) -> Result<i64> {
    let mut head = [0u8; 18];
    let mut n = 0;
    while n < head.len() {
        match f.read(&mut head[n..])? {
            0 => break,
            k => n += k,
        }
    }
    match zstd::zstd_safe::get_frame_content_size(&head[..n]) {
        Ok(Some(size)) => Ok(i64::try_from(size).unwrap_or(i64::MAX)),
        _ => {
            Err(io::Error::new(io::ErrorKind::InvalidData, "zstd blob without content size").into())
        }
    }
}

/// Exchange rows a site map reads at most.
const SITEMAP_MAX_ROWS: usize = 100_000;
/// Hosts `sitemap` lists as hidden by the scope view.
const SITEMAP_HIDDEN_HOSTS: i64 = 50;
/// Query parameter names kept per endpoint.
const SITEMAP_MAX_PARAMS: usize = 50;

/// Accumulates site map nodes, grouped by host and ordered by key.
#[derive(Default)]
struct SiteMapBuilder {
    nodes: std::collections::BTreeMap<(String, String), SiteMapAcc>,
}

struct SiteMapAcc {
    node: SiteMapNode,
    methods: std::collections::BTreeSet<String>,
    statuses: std::collections::BTreeSet<i32>,
    params: std::collections::BTreeSet<String>,
}

impl SiteMapBuilder {
    fn node(
        &mut self,
        host: &str,
        key: String,
        parent: String,
        label: String,
        kind: &'static str,
        path: &str,
    ) -> &mut SiteMapAcc {
        self.nodes
            .entry((host.to_owned(), key.clone()))
            .or_insert_with(|| SiteMapAcc {
                node: SiteMapNode {
                    key,
                    parent,
                    label,
                    kind,
                    host: host.to_owned(),
                    path: path.to_owned(),
                    ..SiteMapNode::default()
                },
                methods: Default::default(),
                statuses: Default::default(),
                params: Default::default(),
            })
    }

    fn bump(acc: &mut SiteMapAcc, ts: i64) {
        acc.node.count += 1;
        acc.node.last_ts = acc.node.last_ts.max(ts);
    }

    fn add(&mut self, host: &str, tmpl: &str, method: &str, status: i32, ts: i64, url: &str) {
        let tmpl = if tmpl.is_empty() { "/" } else { tmpl };
        let host_acc = self.node(
            host,
            host.to_owned(),
            String::new(),
            host.to_owned(),
            "host",
            "",
        );
        Self::bump(host_acc, ts);

        let segments: Vec<&str> = tmpl.split('/').filter(|s| !s.is_empty()).collect();
        let mut parent = host.to_owned();
        let mut prefix = String::new();
        for seg in segments.iter().take(segments.len().saturating_sub(1)) {
            prefix.push('/');
            prefix.push_str(seg);
            let key = format!("{host}{prefix}/");
            let dir = self.node(
                host,
                key.clone(),
                parent,
                format!("{seg}/"),
                "dir",
                &format!("{prefix}/"),
            );
            Self::bump(dir, ts);
            parent = key;
        }
        // An endpoint ending in '/' would share its key with the directory of that path.
        let key = if tmpl.len() > 1 && tmpl.ends_with('/') {
            format!("{host}{tmpl}#")
        } else {
            format!("{host}{tmpl}")
        };
        let label = match segments.last() {
            Some(last) if tmpl.ends_with('/') => format!("{last}/"),
            Some(last) => (*last).to_owned(),
            None => "/".to_owned(),
        };
        let ep = self.node(host, key, parent, label, "endpoint", tmpl);
        Self::bump(ep, ts);
        ep.methods.insert(method.to_uppercase());
        ep.statuses.insert(status);
        if ep.params.len() < SITEMAP_MAX_PARAMS
            && let Ok(u) = url::Url::parse(url)
        {
            for (name, _) in u.query_pairs() {
                if ep.params.len() >= SITEMAP_MAX_PARAMS {
                    break;
                }
                ep.params.insert(name.into_owned());
            }
        }
    }

    fn finish(self) -> Vec<SiteMapNode> {
        self.nodes
            .into_values()
            .map(|acc| {
                let mut node = acc.node;
                node.methods = acc.methods.into_iter().collect();
                node.statuses = acc.statuses.into_iter().collect();
                node.params = acc.params.into_iter().collect();
                node
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_containing_matches_past_8k_in_uncompressed_spilled_blob() {
        let dir = std::env::temp_dir().join(format!(
            "kage-resp-containing-{}-{}",
            std::process::id(),
            crate::store::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");

        let mut body = vec![b'a'; 100 * 1024];
        body.extend_from_slice(b"NEEDLE_PAST_8K_03_11");
        body.extend(std::iter::repeat_n(b'b', 200 * 1024));
        let id = tr
            .record_raw(crate::RawExchange {
                method: "GET".into(),
                url: "https://a.test/spilled".into(),
                status: 200,
                response_headers: vec![("Content-Type".into(), "text/plain".into())],
                response_body: body,
                ..crate::RawExchange::default()
            })
            .expect("record");

        let now = crate::store::unix_now();
        let hit = tr
            .response_containing(&["NEEDLE_PAST_8K_03_11".into()], now - 60, now + 60)
            .expect("search");
        assert_eq!(hit.as_deref(), Some(id.as_str()));

        let miss = tr
            .response_containing(&["ABSENT_NEEDLE_03_11".into()], now - 60, now + 60)
            .expect("search miss");
        assert_eq!(miss, None);

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! Read path: blobs, searches, pages and single-exchange lookups.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::LazyLock;

use kage_engine::Headers;
use kage_query::url::contains_ci;
use regex::bytes::Regex;
use rusqlite::{ToSql, params};

use super::agent::{BodySide, IN_SCOPE_SQL};
use super::schema::{MAX_INDEX_BODY, MIN_TRIGRAM};
use super::versions::{EDITED_SQL, META_COLS, Version};
use super::views::{
    ExchangeMeta, HostCount, PageQuery, ScopeFilter, TagsOrHosts, assemble_raw, scan_exchange_meta,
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

    /// The source tags, each once, of the exchanges (their bodies and stream messages) and raw
    /// captures that store blob `hash`; empty for one without a tag.
    pub fn blob_tags(&self, hash: &str) -> Result<Vec<String>> {
        self.flush();
        let hash = hash.trim().to_ascii_lowercase();
        Ok(self.db.with_conn(|c| {
            let mut stmt = c.prepare_cached(
                "SELECT x.tag FROM blob_refs b JOIN exchanges x ON x.id=b.exchange_id WHERE b.hash=?1 UNION SELECT x.tag FROM blob_refs b JOIN raw_tcp_streams x ON x.id=b.exchange_id WHERE b.hash=?1 UNION SELECT x.tag FROM blob_refs b JOIN raw_udp_datagrams x ON x.id=b.exchange_id WHERE b.hash=?1",
            )?;
            stmt.query_map([hash.as_str()], |r| row_string(r, 0))?
                .collect::<rusqlite::Result<_>>()
                .map_err(DbError::from)
        })?)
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
        // Credential lines as recorded (`text_index`) and bodies (`body_index`) are indexed apart.
        Some((
            "rowid IN (WITH q(term) AS (SELECT ?) SELECT f.rowid FROM q JOIN ex_fts f ON f.content MATCH q.term UNION ALL SELECT c.rowid FROM q JOIN ex_fts_cred c ON c.content MATCH q.term UNION ALL SELECT r.exchange FROM q JOIN ex_fts_body b ON b.content MATCH q.term CROSS JOIN ex_fts_body_refs r ON r.body=b.rowid)",
            fts_quote(term),
        ))
    }

    pub(crate) fn page_where(&self, f: &PageQuery) -> Result<(String, Vec<Box<dyn ToSql>>)> {
        let few = match &f.any_of {
            Some(any) if !f.match_none => self.few_rows(any)?,
            _ => true,
        };
        self.page_where_read(f, if few { Lookup::Index } else { Lookup::Newest })
    }

    /// [`Self::page_where`] with the way [`PageQuery::any_of`] is read.
    fn page_where_read(
        &self,
        f: &PageQuery,
        lookup: Lookup,
    ) -> Result<(String, Vec<Box<dyn ToSql>>)> {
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

        if f.match_none {
            add("1=0", Vec::new());
        } else if let Some((cond, vs)) = self.host_filter(f)? {
            add(cond, vs);
        }
        if items(&f.host).any(|h| host_parts(h).1.is_some()) {
            let (conds, vs): (Vec<String>, Vec<_>) = items(&f.host)
                .map(|h| url_part_holds(ADDRESS_SQL, h))
                .unzip();
            let vs = vs.into_iter().flatten().collect();
            add(&format!("(({}))", conds.join(") OR (")), vs);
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
        let methods: Vec<Box<dyn ToSql>> = items(&f.method)
            .map(|m| Box::new(m.to_uppercase()) as Box<dyn ToSql>)
            .collect();
        match methods.len() {
            0 => {}
            1 => add("method=?", methods),
            n => add(&format!("method IN ({})", vec!["?"; n].join(",")), methods),
        }
        let p = f.path.trim();
        if !p.is_empty() {
            let like = || vec![Box::new(format!("%{}%", escape_like(p))) as Box<dyn ToSql>];
            if p.contains('{') {
                add("url_template LIKE ? ESCAPE '\\'", like());
            } else if p.contains('?') || p.contains("://") {
                // `/search?q` and `https://a/search` go beyond the path.
                add("url LIKE ? ESCAPE '\\'", like());
            } else {
                let (cond, vs) = url_part_holds(PATH_SQL, p);
                add(&cond, vs);
            }
        }
        if let Some((cond, sargs)) = status_filter(&f.status) {
            add(&cond, sargs);
        }
        if let Some(cond) = rewrite_filter_sql(&f.rewritten) {
            add(&cond, Vec::new());
        }
        let o = f.origin.trim();
        if !o.is_empty() {
            add("origin=?", vec![Box::new(o.to_owned())]);
        }
        if !f.template.is_empty() {
            if f.template == "/" {
                add("(url_template='/' OR url_template='')", Vec::new());
            } else {
                add("url_template=?", vec![Box::new(f.template.clone())]);
            }
        }
        if !f.template_prefix.is_empty() {
            add(
                "(url_template>=? AND url_template<?)",
                vec![
                    Box::new(f.template_prefix.clone()),
                    Box::new(format!("{}{}", f.template_prefix, char::MAX)),
                ],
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
        if f.untagged {
            add(UNTAGGED_SQL, Vec::new());
        }
        if let Some(any) = &f.any_of
            && !f.match_none
        {
            let picked = self.pick(any)?;
            match lookup {
                Lookup::Index => add(
                    &format!("rowid IN ({})", tag_or_host_rows("exchanges", "rowid")),
                    picked.by_index(),
                ),
                Lookup::Newest => add(TAG_OR_HOST_SQL, self.by_row(any, picked)?),
            }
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
        Ok((where_clause, args))
    }

    /// The condition of `tag_prefix`, `untagged` and `any_of`, each as [`PageQuery`] has it, on the
    /// exchanges; it uses the indexes. Empty without any.
    pub(crate) fn senders_where(
        &self,
        tag_prefix: &str,
        untagged: bool,
        any_of: Option<&TagsOrHosts>,
    ) -> Result<(String, Vec<Box<dyn ToSql>>), DbError> {
        let mut conds = Vec::new();
        let mut args = Vec::new();
        if !tag_prefix.is_empty() {
            conds.push(TAG_PREFIX_SQL.to_owned());
            args.extend(tag_prefix_args(tag_prefix));
        }
        if untagged {
            conds.push(UNTAGGED_SQL.to_owned());
        }
        if let Some(any) = any_of {
            conds.push(format!(
                "rowid IN ({})",
                tag_or_host_rows("exchanges", "rowid")
            ));
            args.extend(self.pick(any)?.by_index());
        }
        Ok((conds.join(" AND "), args))
    }

    /// Whether `any` selects so few exchanges that the indexes give them sooner than a look at
    /// every row does.
    pub(super) fn few_rows(&self, any: &TagsOrHosts) -> Result<bool, DbError> {
        let picked = self.pick(any)?;
        self.db.query_row(
            &format!(
                "SELECT COUNT(*)<{SORTED_ROWS} FROM ({} LIMIT {SORTED_ROWS})",
                tag_or_host_rows("exchanges", "rowid")
            ),
            refs(&picked.by_index()).as_slice(),
            |r| r.get(0),
        )
    }

    /// What `any` selects by, of what is recorded.
    fn pick(&self, any: &TagsOrHosts) -> Result<Picked, DbError> {
        let named: HashSet<String> = any
            .hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        let hosts = if named.is_empty() {
            Vec::new()
        } else {
            self.stored_hosts(|h| named.contains(&h.to_ascii_lowercase()))?
        };
        let hosts = serde_json::Value::from(hosts).to_string();
        Ok(Picked {
            not_tag_prefixes: serde_json::Value::from(any.not_tag_prefixes.clone()).to_string(),
            tag_prefixes: serde_json::Value::from(any.tag_prefixes.clone()).to_string(),
            hosts,
        })
    }

    /// The arguments of [`TAG_OR_HOST_SQL`] for `any`.
    pub(super) fn tag_or_host_args(
        &self,
        any: &TagsOrHosts,
    ) -> Result<Vec<Box<dyn ToSql>>, DbError> {
        let picked = self.pick(any)?;
        self.by_row(any, picked)
    }

    fn by_row(&self, any: &TagsOrHosts, picked: Picked) -> Result<Vec<Box<dyn ToSql>>, DbError> {
        let tags = self.stored_tags(&any.tag_prefixes)?;
        Ok(vec![
            Box::new(serde_json::Value::from(tags).to_string()),
            Box::new(picked.hosts.clone()),
            Box::new(picked.hosts),
            Box::new(picked.not_tag_prefixes),
        ])
    }

    /// The recorded source tags that start with one of `prefixes`. One index seek per tag, however
    /// many exchanges each has.
    fn stored_tags(&self, prefixes: &[String]) -> Result<Vec<String>, DbError> {
        if prefixes.is_empty() {
            return Ok(Vec::new());
        }
        self.db.with_conn(|c| {
            let mut stmt = c.prepare_cached(
                "WITH RECURSIVE t(tag) AS (SELECT MIN(tag) FROM exchanges UNION ALL SELECT (SELECT MIN(e.tag) FROM exchanges e WHERE e.tag>t.tag) FROM t WHERE t.tag IS NOT NULL) SELECT tag FROM t WHERE tag IS NOT NULL",
            )?;
            tags_with(stmt.query([])?, prefixes)
        })
    }

    /// The condition of the host filters of `f`, by the names of the recorded hosts that pass
    /// all of them; `None` without any.
    fn host_filter(&self, f: &PageQuery) -> Result<Option<HostFilter>> {
        let mut parts: Vec<&str> = items(&f.host).map(|h| host_parts(h).0).collect();
        if parts.contains(&"") {
            // One of them is not about the name: every host can have it.
            parts.clear();
        }
        let exact = f.host_exact.trim();
        if parts.is_empty() && exact.is_empty() && f.hosts.is_empty() && f.host_any.is_empty() {
            return Ok(None);
        }
        let listed: HashSet<String> = f
            .hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        let pass = |h: &str| {
            (parts.is_empty() || parts.iter().any(|p| contains_ci(h, p)))
                && (exact.is_empty() || h.eq_ignore_ascii_case(exact))
                && (listed.is_empty() || listed.contains(&h.to_ascii_lowercase()))
                && (f.host_any.is_empty() || f.host_any.iter().any(|p| contains_ci(h, p)))
        };
        let mut hosts = self.stored_hosts(pass)?;
        if hosts.len() <= 1 {
            return Ok(Some(match hosts.pop() {
                // The index has the rows of one host in time order.
                Some(host) => ("host=?", vec![Box::new(host)]),
                None => ("1=0", Vec::new()),
            }));
        }
        // Those of several hosts have to be sorted: rather than many of them, SQLite reads the
        // history newest first (`+` keeps it from the index of hosts).
        let hosts = serde_json::Value::from(hosts).to_string();
        let few: bool = self.db.query_row(
            &format!(
                "SELECT COUNT(*)<{SORTED_ROWS} FROM (SELECT 1 FROM exchanges WHERE {HOST_IN_SQL} LIMIT {SORTED_ROWS})"
            ),
            [&hosts],
            |r| r.get(0),
        )?;
        let cond = if few {
            HOST_IN_SQL
        } else {
            UNINDEXED_HOST_IN_SQL
        };
        Ok(Some((cond, vec![Box::new(hosts)])))
    }

    /// Returns one page of filtered exchange metadata plus total count.
    pub fn page(&self, f: &PageQuery, page: i32, size: i32) -> Result<(Vec<ExchangeMeta>, i32)> {
        self.flush();
        if f.scope != ScopeFilter::All && self.scope_active() {
            let _ = self.scope_sync()?;
        }
        let size = if size <= 0 || size > 500 { 100 } else { size };
        let page = page.max(0);
        let (mut where_clause, mut args) = self.page_where_read(f, Lookup::Index)?;
        let count_sql = format!("SELECT COUNT(*) FROM exchanges{where_clause}");
        let total: i32 = self
            .db
            .query_row(&count_sql, refs(&args).as_slice(), |r| r.get(0))?;
        if f.any_of.is_some() && usize::try_from(total).is_ok_and(|n| n >= SORTED_ROWS) {
            (where_clause, args) = self.page_where_read(f, Lookup::Newest)?;
        }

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

/// A condition on `exchanges.host` and its arguments.
type HostFilter = (&'static str, Vec<Box<dyn ToSql>>);

/// The hosts of a JSON array.
pub(super) const HOST_IN_SQL: &str = "host IN (SELECT value FROM json_each(?))";
const UNINDEXED_HOST_IN_SQL: &str = "+host IN (SELECT value FROM json_each(?))";

/// The values of a filter that takes several with commas.
fn items(v: &str) -> impl Iterator<Item = &str> {
    v.split(',').map(str::trim).filter(|v| !v.is_empty())
}

/// What the names of all hosts have that the filter `host` matches, and the whole of it when it
/// is about more than the name (`a.test:8080`, `[::1]`).
fn host_parts(host: &str) -> (&str, Option<&str>) {
    let host = host.trim();
    // As for `host:` in a query, the match can be in the port alone or include a bracket
    // that `exchanges.host` omits.
    if host.contains(['[', ']']) || (!host.is_empty() && host.bytes().all(|b| b.is_ascii_digit())) {
        return ("", Some(host));
    }
    match host.split_once(':') {
        None => (host, None),
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => (name, Some(host)),
        Some(_) => ("", Some(host)),
    }
}

/// `name:port` and the path in what [`url_part_holds`] calls `a`.
const ADDRESS_SQL: &str =
    "(SELECT substr(h,instr(h,'@')+1) FROM (SELECT substr(a,1,instr(a||'/','/')-1) AS h))";
const PATH_SQL: &str = "iif(instr(a,'/'),substr(a,instr(a,'/')),'/')";

/// The condition that the path or address (`part`) of `exchanges.url`, as [`kage_query::url`]
/// reads it, holds `text`. `part` is made of `a`, the URL without its scheme, query and fragment.
fn url_part_holds(part: &str, text: &str) -> (String, Vec<Box<dyn ToSql>>) {
    let like = format!("%{}%", escape_like(text));
    // A look at the whole URL rules out most rows for half the time that cutting it up takes.
    (
        format!(
            "url LIKE ? ESCAPE '\\' AND (SELECT {part} FROM (SELECT substr(u,instr(u,'://')+1+2*(instr(u,'://')>0)) AS a FROM (SELECT substr(url,1,instr(replace(url,'#','?')||'?','?')-1) AS u))) LIKE ? ESCAPE '\\'"
        ),
        vec![Box::new(like.clone()), Box::new(like)],
    )
}

/// Rows of several hosts a page sorts at most instead of reading the history in order.
const SORTED_ROWS: usize = 20_000;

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
pub(super) const NOT_PROBE_SQL: &str = "origin NOT IN ('intruder','authz','sequencer','scanner')";

/// The `key` of the rows of `table` a [`TagsOrHosts`] selects: those of the tags from the tag index
/// and those of the hosts from the host index, each for itself. One condition over both would read
/// every row.
///
/// The tags that are left out are looked up in the statement itself, once: read before it, they
/// would lack one whose first row came in between, and that row would be shown.
pub(crate) fn tag_or_host_rows(table: &str, key: &str) -> String {
    format!(
        "SELECT e.{key} FROM json_each(?) p CROSS JOIN {table} e ON e.tag>=p.value AND e.tag<p.value||char(1114111) UNION ALL SELECT {key} FROM {table} WHERE {HOST_IN_SQL} AND tag NOT IN (SELECT t.tag FROM (SELECT DISTINCT tag FROM {table} WHERE {HOST_IN_SQL}) t JOIN json_each(?) n ON t.tag>=n.value AND t.tag<n.value||char(1114111))"
    )
}

/// The same as a test of one row (`+` keeps SQLite from an index), for a query that reads the
/// history newest first or one host of it.
pub(super) const TAG_OR_HOST_SQL: &str = "(+tag IN (SELECT value FROM json_each(?)) OR (+host IN (SELECT value FROM json_each(?)) AND +tag NOT IN (SELECT t.tag FROM (SELECT DISTINCT tag FROM exchanges WHERE host IN (SELECT value FROM json_each(?))) t JOIN json_each(?) n ON t.tag>=n.value AND t.tag<n.value||char(1114111))))";

/// How the rows of a [`TagsOrHosts`] are found.
#[derive(Clone, Copy)]
enum Lookup {
    /// By the indexes; a page then sorts them.
    Index,
    /// Newest first until the page is full, for more rows than are worth sorting.
    Newest,
}

/// A [`TagsOrHosts`] as the JSON lists the conditions take.
struct Picked {
    tag_prefixes: String,
    /// The recorded ones, as recorded.
    hosts: String,
    /// The starts of the tags that are left out at `hosts`.
    not_tag_prefixes: String,
}

impl Picked {
    /// The arguments of [`tag_or_host_rows`].
    fn by_index(self) -> Vec<Box<dyn ToSql>> {
        vec![
            Box::new(self.tag_prefixes),
            Box::new(self.hosts.clone()),
            Box::new(self.hosts),
            Box::new(self.not_tag_prefixes),
        ]
    }
}

fn refs(args: &[Box<dyn ToSql>]) -> Vec<&dyn ToSql> {
    args.iter().map(Box::as_ref).collect()
}

/// Those of the tags `rows` gives that start with one of `prefixes`.
fn tags_with(mut rows: rusqlite::Rows<'_>, prefixes: &[String]) -> Result<Vec<String>, DbError> {
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let tag = row_string(r, 0)?;
        if prefixes.iter().any(|p| tag.starts_with(p.as_str())) {
            out.push(tag);
        }
    }
    Ok(out)
}

/// Exchanges without a source tag; `idx_ex_tag_ts` serves it.
pub(crate) const UNTAGGED_SQL: &str = "tag=''";

/// Tags starting with a prefix, as a range so that `idx_ex_tag_ts` serves it.
pub(crate) const TAG_PREFIX_SQL: &str = "(tag>=? AND tag<?)";

/// The arguments of [`TAG_PREFIX_SQL`].
pub(crate) fn tag_prefix_args(prefix: &str) -> Vec<Box<dyn ToSql>> {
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

/// The condition of a status filter ([`kage_query::status_ranges`]); `None` when it is none.
fn status_filter(s: &str) -> Option<(String, Vec<Box<dyn ToSql>>)> {
    let mut conds = Vec::new();
    let mut args: Vec<Box<dyn ToSql>> = Vec::new();
    for (lo, hi) in kage_query::status_ranges(s)? {
        args.push(Box::new(lo));
        if lo == hi {
            conds.push("status=?");
        } else {
            conds.push("status BETWEEN ? AND ?");
            args.push(Box::new(hi));
        }
    }
    Some((format!("({})", conds.join(" OR ")), args))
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A sender that is left out stays so when its first exchange comes in while a query is made.
    #[test]
    fn a_new_tag_that_is_left_out_is_not_shown() {
        let dir = std::env::temp_dir().join(format!("kage-new-tag-{}", uuid::Uuid::new_v4()));
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let record = |tag: &str| {
            tr.record_raw(crate::RawExchange {
                method: "GET".into(),
                url: "https://a.test/".into(),
                tag: tag.into(),
                ..crate::RawExchange::default()
            })
            .expect("record");
            tr.flush();
        };
        for tag in ["t2-old", "t3-i1", ""] {
            record(tag);
        }
        let any = TagsOrHosts {
            tag_prefixes: vec!["t1-".into()],
            hosts: vec!["a.test".into()],
            not_tag_prefixes: vec!["t2-".into()],
        };
        let by_index = tr.senders_where("", false, Some(&any)).expect("condition");
        let by_row = (
            TAG_OR_HOST_SQL.to_owned(),
            tr.tag_or_host_args(&any).expect("arguments"),
        );
        for tag in ["t2-new", "t3-i2"] {
            record(tag);
        }
        for (cond, args) in [by_index, by_row] {
            let tags: Vec<String> = tr
                .db
                .with_conn(|c| {
                    let sql = format!("SELECT tag FROM exchanges WHERE {cond} ORDER BY tag");
                    let mut stmt = c.prepare(&sql)?;
                    stmt.query_map(refs(&args).as_slice(), |r| r.get(0))?
                        .collect::<rusqlite::Result<_>>()
                        .map_err(DbError::from)
                })
                .expect("tags");
            assert_eq!(tags, ["", "t3-i1", "t3-i2"], "{cond}");
        }
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A page of senders or hosts is read by the indexes until it holds more rows than are worth
    /// sorting; then newest first. Neither sorts the whole history nor reads the table for it.
    #[test]
    fn senders_or_hosts_are_read_by_an_index() {
        let dir = std::env::temp_dir().join(format!("kage-any-of-{}", uuid::Uuid::new_v4()));
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        for tag in ["t1-i1", "t2-i1", ""] {
            tr.record_raw(crate::RawExchange {
                method: "GET".into(),
                url: "https://a.test/".into(),
                tag: tag.into(),
                ..crate::RawExchange::default()
            })
            .expect("record");
        }
        let q = PageQuery {
            any_of: Some(TagsOrHosts {
                tag_prefixes: vec!["t1-".into()],
                hosts: vec!["a.test".into()],
                not_tag_prefixes: vec!["t2-".into()],
            }),
            ..PageQuery::default()
        };
        for (lookup, order, wanted, unwanted) in [
            (Lookup::Index, "", "idx_ex_tag_ts", "SCAN exchanges"),
            (
                Lookup::Index,
                " ORDER BY ts DESC, id DESC LIMIT 50",
                "SEARCH exchanges USING COVERING INDEX idx_ex_map (host=?)",
                "SCAN exchanges",
            ),
            (
                Lookup::Newest,
                " ORDER BY ts DESC LIMIT 50",
                "SCAN exchanges USING INDEX idx_ex_ts",
                "TEMP B-TREE FOR ORDER BY",
            ),
        ] {
            let (cond, args) = tr.page_where_read(&q, lookup).expect("condition");
            let plan: Vec<String> = tr
                .db
                .with_conn(|c| {
                    let sql = format!(
                        "EXPLAIN QUERY PLAN SELECT {META_COLS} FROM exchanges{cond}{order}"
                    );
                    let mut stmt = c.prepare(&sql)?;
                    stmt.query_map(refs(&args).as_slice(), |r| r.get(3))?
                        .collect::<rusqlite::Result<_>>()
                        .map_err(DbError::from)
                })
                .expect("plan");
            let plan = plan.join("\n");
            assert!(plan.contains(wanted), "{order}: {plan}");
            assert!(!plan.contains(unwanted), "{order}: {plan}");
        }
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The `host`, `path` and `status` filters find the rows that `host:`, `path:` and `status:`
    /// do in a query, which reads the URL itself.
    #[test]
    fn filters_find_what_the_query_language_finds() {
        let dir = std::env::temp_dir().join(format!("kage-filters-{}", uuid::Uuid::new_v4()));
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        for (i, url) in [
            "http://a.test:8080/api/users/1?next=/api/orders/2",
            "http://a.test:9090/api/users/12#/api/orders/2",
            "https://api.test/API/Orders/2",
            "https://a.test",
            "https://a.test?x=/api",
            "http://u:8080@b.test/100%25/a_b",
            "http://[::1]:9000/8080/aXb",
            "ws://x/y?u=http://a.test:8080/",
        ]
        .into_iter()
        .enumerate()
        {
            tr.record_raw(crate::RawExchange {
                method: "GET".into(),
                url: url.into(),
                status: [0, 200, 204, 301, 400, 403, 404, 500][i],
                ..crate::RawExchange::default()
            })
            .expect("record");
        }
        let all = |q: &PageQuery| {
            let (rows, _) = tr.list_rows(q, None, 100).expect("rows");
            rows.into_iter().map(|m| m.url).collect::<Vec<_>>()
        };
        for (key, values) in [
            (
                "host",
                &[
                    "a.test:8080",
                    "A.test:",
                    ":8080",
                    "8080",
                    "::1",
                    "1]",
                    "1]:90",
                    "[::1]:90",
                    "a.test:1",
                ][..],
            ),
            (
                "path",
                &[
                    "/api",
                    "/api/users/1",
                    "api/orders",
                    "/",
                    "a_b",
                    "%25",
                    "8080",
                    "x",
                    "?x=/a",
                    "http://a.test:8080",
                    "id",
                ],
            ),
            (
                "status",
                &[
                    "404", "4XX", "40x", ">=400", "<300", "400-403", "204,5xx", "0", "999",
                ],
            ),
        ] {
            for value in values {
                let mut q = PageQuery::default();
                match key {
                    "host" => q.host = (*value).to_owned(),
                    "path" => q.path = (*value).to_owned(),
                    _ => q.status = (*value).to_owned(),
                }
                let text = match key {
                    "status" => format!("status:{value}"),
                    _ => format!("{key}:\"{value}\""),
                };
                let query = kage_query::Query::parse(&text, kage_query::TextOpts::default());
                let query = query.expect("query");
                let page = tr
                    .query_page(
                        &crate::NoAnnotations,
                        &PageQuery::default(),
                        &query,
                        None,
                        None,
                        100,
                        crate::SearchView::default(),
                    )
                    .expect("page");
                let want: Vec<String> = page.rows.into_iter().map(|(m, _, _)| m.url).collect();
                assert_eq!(all(&q), want, "{text}");
            }
        }
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_and_method_take_several_with_commas() {
        let dir = std::env::temp_dir().join(format!("kage-lists-{}", uuid::Uuid::new_v4()));
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        for (method, url) in [
            ("GET", "http://a.test:8080/"),
            ("POST", "http://a.test:9090/"),
            ("PUT", "https://b.test/"),
            ("DELETE", "https://c.test/"),
        ] {
            tr.record_raw(crate::RawExchange {
                method: method.into(),
                url: url.into(),
                status: 200,
                ..crate::RawExchange::default()
            })
            .expect("record");
        }
        for (host, method, want) in [
            ("", "post,PUT", &["PUT", "POST"][..]),
            ("", " get , ", &["GET"]),
            ("", "PATCH,HEAD", &[]),
            ("a.test, c.test", "", &["DELETE", "POST", "GET"]),
            ("a.test:9090,b.test", "", &["PUT", "POST"]),
            ("8080,c.test", "", &["DELETE", "GET"]),
            ("a.test,b.test", "GET,PUT", &["PUT", "GET"]),
            ("x.test,y.test", "", &[]),
        ] {
            let q = PageQuery {
                host: host.to_owned(),
                method: method.to_owned(),
                ..PageQuery::default()
            };
            let (rows, _) = tr.list_rows(&q, None, 100).expect("rows");
            let got: Vec<String> = rows.into_iter().map(|m| m.method).collect();
            assert_eq!(got, want, "host {host:?} method {method:?}");
        }
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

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

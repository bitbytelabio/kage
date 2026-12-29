//! HAR export: renders stored exchanges as a HAR document, plus stored-head parsing.

use std::fs;
use std::io;

use base64::Engine as _;
use rusqlite::{Connection, ToSql, params};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{
    DEFAULT_HAR_MAX_EXPORT_BYTES, DEFAULT_HAR_MAX_EXPORT_ENTRIES,
    DEFAULT_HAR_MAX_EXPORT_JSON_BYTES, HAR_VERSION, Har, HarCache, HarContent, HarCreator,
    HarEntry, HarExportMeta, HarExportOptions, HarHeader, HarLog, HarParam, HarPostData,
    HarRequest, HarResponse, HarTimings, redact_url_userinfo,
};
use crate::error::{Error, Result};
use crate::store::sqlite_pool::{DbError, TxGuard, row_bytes, row_opt_string, row_string};
use crate::store::versions::{META_COLS, Marks};
use crate::store::{PageQuery, Traffic, valid_header_name};

type LoadedExchange = (String, Vec<u8>, String, Vec<u8>);

impl Traffic {
    /// Exports exchanges matching `f` as a HAR 1.2 document in chronological order (`ts ASC, id ASC`).
    pub fn export_har(
        &self,
        f: &PageQuery,
        mut opts: HarExportOptions,
    ) -> Result<(Har, HarExportMeta)> {
        self.flush();
        if f.scope != crate::store::ScopeFilter::All && self.scope_active() {
            let _ = self.scope_sync()?;
        }
        if opts.max_entries == 0 {
            opts.max_entries = DEFAULT_HAR_MAX_EXPORT_ENTRIES;
        }
        if opts.max_total_bytes <= 0 {
            opts.max_total_bytes = DEFAULT_HAR_MAX_EXPORT_BYTES;
        }
        if opts.max_json_bytes <= 0 {
            opts.max_json_bytes = DEFAULT_HAR_MAX_EXPORT_JSON_BYTES;
        }
        let creator_name = match opts.creator_name.trim() {
            "" => "kage".to_owned(),
            name => name.to_owned(),
        };
        let creator_ver = {
            let v = opts.creator_version.trim();
            if v.is_empty() {
                "dev".to_owned()
            } else {
                v.to_owned()
            }
        };

        let (where_clause, args) = self.page_where(f)?;
        let arg_refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        // One transaction: every entry as one commit left it.
        let tx = self.db.begin_read()?;
        let total_matched: i32 = tx.query_row(
            &format!("SELECT COUNT(*) FROM exchanges{where_clause}"),
            arg_refs.as_slice(),
            |r| r.get(0),
        )?;

        struct ExRow {
            id: String,
            ts: i64,
            method: String,
            raw_url: String,
            status: i32,
            content_type: String,
            legacy_path: String,
            started_ms: i64,
            blocked_us: i64,
            wait_us: i64,
            receive_us: i64,
            marks: Marks,
        }

        let sel = format!(
            "SELECT {META_COLS},started_ms,blocked_us,wait_us,receive_us FROM exchanges{where_clause} ORDER BY ts ASC, id ASC LIMIT ?"
        );
        let mut qargs = args;
        qargs.push(Box::new((opts.max_entries + 1) as i64));
        let qrefs: Vec<&dyn ToSql> = qargs.iter().map(Box::as_ref).collect();

        let read = |c: &Connection| -> Result<Vec<ExRow>, DbError> {
            let mut stmt = c.prepare(&sel)?;
            let mut rows = stmt.query(qrefs.as_slice())?;
            let mut list = Vec::new();
            while let Some(r) = rows.next()? {
                list.push(ExRow {
                    id: row_string(r, 0)?,
                    ts: r.get(1)?,
                    method: row_string(r, 3)?,
                    raw_url: row_string(r, 5)?,
                    status: r.get(6)?,
                    content_type: row_string(r, 7)?,
                    legacy_path: row_string(r, 9)?,
                    marks: Marks::from_bits(r.get(15)?),
                    started_ms: r.get(16)?,
                    blocked_us: r.get(17)?,
                    wait_us: r.get(18)?,
                    receive_us: r.get(19)?,
                });
            }
            Ok(list)
        };
        let mut matched = read(tx.conn_ref())?;

        let mut meta = HarExportMeta {
            total_matched,
            ..HarExportMeta::default()
        };
        let hit_entry_cap = matched.len() > opts.max_entries;
        if hit_entry_cap {
            matched.truncate(opts.max_entries);
        }

        const HAR_ENVELOPE_MARGIN: i64 = 512;
        let mut encoded_json_bytes = HAR_ENVELOPE_MARGIN;
        let mut entries = Vec::with_capacity(matched.len());

        for r in matched {
            let remaining_budget = opts.max_total_bytes.saturating_sub(meta.total_bytes);
            let loaded = match self.load_full_exchange(&tx, &r.id, &r.legacy_path, remaining_budget)
            {
                Ok(Some(v)) => v,
                Ok(None) => {
                    meta.truncated = true;
                    meta.truncated_reason = "max_bytes".to_owned();
                    break;
                }
                Err(Error::Db(DbError::NoRows)) => continue,
                Err(err) => return Err(err),
            };
            let (req_head, req_bytes, resp_head, resp_bytes) = loaded;
            let entry_raw_bytes =
                (req_head.len() + req_bytes.len() + resp_head.len() + resp_bytes.len()) as i64;
            if meta.total_bytes + entry_raw_bytes > opts.max_total_bytes {
                meta.truncated = true;
                meta.truncated_reason = "max_bytes".to_owned();
                break;
            }

            let (req_proto, req_headers) = parse_stored_request_head(&req_head);
            let (resp_proto, resp_status_text, resp_headers) =
                parse_stored_response_head(&resp_head);
            let query_string: Vec<HarParam> = url::Url::parse(&r.raw_url)
                .ok()
                .map(|u| {
                    u.query_pairs()
                        .map(|(k, v)| HarParam {
                            name: k.into_owned(),
                            value: v.into_owned(),
                            ..HarParam::default()
                        })
                        .collect()
                })
                .unwrap_or_default();
            let redirect_url = if (300..400).contains(&r.status) {
                find_header_value(&resp_headers, "Location")
            } else {
                String::new()
            };

            let post_data = if !req_bytes.is_empty() {
                let (text, enc) = encode_har_body(&req_bytes);
                Some(HarPostData {
                    mime_type: find_header_value(&req_headers, "Content-Type"),
                    params: Vec::new(),
                    text,
                    encoding: enc,
                })
            } else {
                None
            };

            let har_req = HarRequest {
                method: r.method,
                url: redact_url_userinfo(&r.raw_url),
                http_version: req_proto,
                cookies: Vec::new(),
                headers: req_headers,
                query_string,
                post_data,
                headers_size: -1,
                body_size: i32::try_from(req_bytes.len()).unwrap_or(i32::MAX),
            };

            let (resp_text, resp_enc) = if !resp_bytes.is_empty() {
                encode_har_body(&resp_bytes)
            } else {
                (String::new(), String::new())
            };
            let har_content = HarContent {
                size: i32::try_from(resp_bytes.len()).unwrap_or(i32::MAX),
                mime_type: r.content_type,
                text: resp_text,
                encoding: resp_enc,
            };

            let har_resp = HarResponse {
                status: r.status,
                status_text: resp_status_text,
                http_version: resp_proto,
                cookies: Vec::new(),
                headers: resp_headers,
                content: har_content,
                redirect_url,
                headers_size: -1,
                body_size: i32::try_from(resp_bytes.len()).unwrap_or(i32::MAX),
            };

            let started = if r.started_ms > 0 {
                OffsetDateTime::from_unix_timestamp_nanos(i128::from(r.started_ms) * 1_000_000)
            } else {
                OffsetDateTime::from_unix_timestamp(r.ts)
            }
            .unwrap_or(OffsetDateTime::UNIX_EPOCH)
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

            let ms = |us: i64| if us < 0 { -1.0 } else { us as f64 / 1000.0 };
            // HAR 1.2 requires send, wait and receive >= 0: unmeasured (legacy) rows export 0.
            let timings = HarTimings {
                blocked: ms(r.blocked_us),
                dns: -1.0,
                connect: -1.0,
                ssl: -1.0,
                send: 0.0,
                wait: ms(r.wait_us).max(0.0),
                receive: ms(r.receive_us).max(0.0),
            };
            let entry = HarEntry {
                started_date_time: started,
                time: timings.blocked.max(0.0) + timings.send + timings.wait + timings.receive,
                request: har_req,
                response: har_resp,
                cache: HarCache {},
                timings,
                sato_exchange_id: r.id,
                edited: r.marks.edited.as_str().to_owned(),
                dropped: r.marks.dropped.as_str().to_owned(),
                masked: r.marks.masked.as_str().to_owned(),
            };

            let entry_json = serde_json::to_vec(&entry).map_err(Error::EncodeHarEntry)?;
            if encoded_json_bytes + entry_json.len() as i64 + 1 > opts.max_json_bytes {
                meta.truncated = true;
                meta.truncated_reason = "max_bytes".to_owned();
                break;
            }
            encoded_json_bytes += entry_json.len() as i64 + 1;
            meta.total_bytes += entry_raw_bytes;
            entries.push(entry);
        }

        if !meta.truncated && hit_entry_cap {
            meta.truncated = true;
            meta.truncated_reason = "max_entries".to_owned();
        }
        meta.exported = i32::try_from(entries.len()).unwrap_or(i32::MAX);

        let doc = Har {
            log: Some(HarLog {
                version: HAR_VERSION.to_owned(),
                creator: HarCreator {
                    name: creator_name,
                    version: creator_ver,
                },
                entries: Some(entries),
                truncated: meta.truncated,
                truncated_reason: meta.truncated_reason.clone(),
                total_matched: if meta.truncated {
                    meta.total_matched
                } else {
                    0
                },
            }),
        };
        Ok((doc, meta))
    }

    fn load_full_exchange(
        &self,
        tx: &TxGuard,
        id: &str,
        legacy_path: &str,
        max_bytes: i64,
    ) -> Result<Option<LoadedExchange>> {
        let row_res = tx.query_row(
            "SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob\nFROM exchange_bodies WHERE id=?",
            params![id],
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
        match row_res {
            Err(DbError::NoRows) if !legacy_path.trim().is_empty() => {
                let legacy_dir = crate::store::evidence::safe_legacy_dir(&self.dir, legacy_path)?;
                let rb = read_opt_file(&legacy_dir.join("request.http"))?;
                let pb = read_opt_file(&legacy_dir.join("response.http"))?;
                let (req_head, req_body) = split_legacy_http(&rb);
                let (resp_head, resp_body) = split_legacy_http(&pb);
                Ok(Some((req_head, req_body, resp_head, resp_body)))
            }
            Err(e) => Err(e.into()),
            Ok((req_head, mut req_body, req_blob, resp_head, mut resp_body, resp_blob)) => {
                let head_bytes = (req_head.len() + resp_head.len()) as i64;
                if head_bytes > max_bytes {
                    return Ok(None);
                }
                let mut used = head_bytes;
                if let Some(h) = req_blob.filter(|s| !s.is_empty()) {
                    let (mut r, size) = self.open_blob(&h)?;
                    if used.saturating_add(size) > max_bytes {
                        return Ok(None);
                    }
                    let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
                    std::io::Read::read_to_end(&mut r, &mut out)?;
                    req_body = out;
                }
                used = used.saturating_add(req_body.len() as i64);
                if used > max_bytes {
                    return Ok(None);
                }
                if let Some(h) = resp_blob.filter(|s| !s.is_empty()) {
                    let (mut r, size) = self.open_blob(&h)?;
                    if used.saturating_add(size) > max_bytes {
                        return Ok(None);
                    }
                    let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
                    std::io::Read::read_to_end(&mut r, &mut out)?;
                    resp_body = out;
                }
                Ok(Some((req_head, req_body, resp_head, resp_body)))
            }
        }
    }
}

fn read_opt_file(p: &std::path::Path) -> io::Result<Vec<u8>> {
    match fs::read(p) {
        Ok(b) => Ok(b),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn encode_har_body(body: &[u8]) -> (String, String) {
    if let Ok(s) = std::str::from_utf8(body)
        && !body.contains(&0)
    {
        return (s.to_owned(), String::new());
    }
    (
        base64::engine::general_purpose::STANDARD.encode(body),
        "base64".to_owned(),
    )
}

fn split_legacy_http(raw: &[u8]) -> (String, Vec<u8>) {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return (
            String::from_utf8_lossy(&raw[..pos]).into_owned(),
            raw[pos + 4..].to_vec(),
        );
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return (
            String::from_utf8_lossy(&raw[..pos]).into_owned(),
            raw[pos + 2..].to_vec(),
        );
    }
    (String::from_utf8_lossy(raw).into_owned(), Vec::new())
}

pub(super) fn parse_stored_request_head(raw: &str) -> (String, Vec<HarHeader>) {
    let normalized = raw.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    if lines.is_empty() {
        return (String::new(), Vec::new());
    }
    let first = lines[0].trim();
    let mut http_version = String::new();
    let parts: Vec<&str> = first.splitn(3, ' ').collect();
    if parts.len() == 3 && parts[2].to_uppercase().starts_with("HTTP/") {
        http_version = parts[2].trim().to_owned();
    }
    let headers = parse_header_lines(&lines[1..]);
    (http_version, headers)
}

pub(crate) fn parse_stored_response_head(raw: &str) -> (String, String, Vec<HarHeader>) {
    let normalized = raw.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    if lines.is_empty() {
        return (String::new(), String::new(), Vec::new());
    }
    let first = lines[0].trim();
    let mut http_version = String::new();
    let mut status_text = String::new();
    let parts: Vec<&str> = first.splitn(3, ' ').collect();
    if parts.len() >= 2 && parts[0].to_uppercase().starts_with("HTTP") {
        if parts[0].to_uppercase().starts_with("HTTP/") {
            http_version = parts[0].trim().to_owned();
        }
        if parts.len() == 3 {
            status_text = parts[2].trim().to_owned();
        }
    }
    let headers = parse_header_lines(&lines[1..]);
    (http_version, status_text, headers)
}

fn parse_header_lines(lines: &[&str]) -> Vec<HarHeader> {
    let mut dst = Vec::new();
    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let Some(colon) = line.find(':') else {
            continue;
        };
        if colon == 0 {
            continue;
        }
        let name = line[..colon].trim();
        if name.is_empty() || !valid_header_name(name) {
            continue;
        }
        let val = line[colon + 1..].trim();
        dst.push(HarHeader {
            name: name.to_owned(),
            value: val.to_owned(),
        });
    }
    dst
}

pub(crate) fn find_header_value(headers: &[HarHeader], name: &str) -> String {
    for h in headers {
        if h.name.eq_ignore_ascii_case(name) {
            return h.value.clone();
        }
    }
    String::new()
}

//! HAR import: decodes a HAR document and records its entries as exchanges.

use std::borrow::Cow;

use base64::Engine as _;
use http::Uri;
use http::uri::Authority;
use kage_engine::uri_hostname;
use kage_query::url::template_path;
use kage_rewrite as rewrite;
use rusqlite::params;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{
    DEFAULT_HAR_MAX_IMPORT_BYTES, DEFAULT_HAR_MAX_IMPORT_ENTRIES, HAR_VERSION, Har, HarCookie,
    HarEntry, HarHeader, HarImportError, HarImportOptions, HarImportResult, HarParam,
    redact_url_userinfo,
};
use crate::error::{HarError, RecordError, RecordStep, Result};
use crate::store::sqlite_pool::{DbError, TextBytes};
use crate::store::text_index::{BodyText, IndexText};
use crate::store::{Traffic, opt_nonempty, sha256_hex, valid_header_name};

const MAX_HAR_IMPORT_ERRORS: usize = 50;
const MAX_LEGACY_ID_LEN: usize = 128;

/// Why one HAR entry was skipped (reported as [`HarImportError::reason`]).
#[derive(Debug, thiserror::Error)]
enum HarEntryError {
    #[error("missing startedDateTime")]
    MissingStartedDateTime,
    #[error("invalid startedDateTime {raw:?}")]
    InvalidStartedDateTime { raw: String },
    #[error("invalid request url {url:?}")]
    InvalidRequestUrl { url: String },
    #[error("invalid request method {method:?}")]
    InvalidRequestMethod { method: String },
    #[error("invalid response status {status}")]
    InvalidResponseStatus { status: i32 },
    #[error("invalid request headers: {source}")]
    RequestHeaders { source: HarFieldError },
    #[error("invalid request cookies: {source}")]
    RequestCookies { source: HarFieldError },
    #[error("invalid response headers: {source}")]
    ResponseHeaders { source: HarFieldError },
    #[error("invalid response cookies: {source}")]
    ResponseCookies { source: HarFieldError },
    #[error("invalid request postData: {source}")]
    RequestPostData { source: HarFieldError },
    #[error("invalid response content: {source}")]
    ResponseContent { source: HarFieldError },
    #[error("response statusText contains control characters")]
    StatusTextControl,
}

/// A malformed header, cookie or body of a HAR entry.
#[derive(Debug, thiserror::Error)]
enum HarFieldError {
    #[error("empty header name")]
    EmptyHeaderName,
    #[error("invalid header name {name:?}")]
    InvalidHeaderName { name: String },
    #[error("header {name} contains a line break or NUL byte")]
    HeaderLineBreak { name: String },
    #[error("empty cookie name")]
    EmptyCookieName,
    #[error("invalid cookie {name:?}")]
    InvalidCookie { name: String },
    #[error("invalid response cookie {name:?}")]
    InvalidResponseCookie { name: String },
    /// `pos` is the offset in the original text, line breaks included.
    #[error("invalid base64 body: illegal base64 data at input byte {pos}")]
    InvalidBase64 {
        pos: usize,
        source: base64::DecodeError,
    },
    #[error("unsupported body encoding {encoding:?}")]
    UnsupportedEncoding { encoding: String },
}

pub(crate) struct ParsedHarExchange {
    pub(crate) id: String,
    pub(crate) ts: i64,
    pub(crate) host: String,
    pub(crate) method: String,
    pub(crate) url_template: String,
    pub(crate) raw_url: String,
    pub(crate) status: i32,
    pub(crate) req_ct: String,
    pub(crate) resp_ct: String,
    pub(crate) req_head: String,
    pub(crate) req_body: Vec<u8>,
    pub(crate) resp_head: String,
    pub(crate) resp_body: Vec<u8>,
}

impl Traffic {
    /// Parses a HAR 1.2 JSON document and inserts valid entries idempotently.
    pub fn import_har(&self, raw: &[u8], mut opts: HarImportOptions) -> Result<HarImportResult> {
        if opts.max_entries == 0 {
            opts.max_entries = DEFAULT_HAR_MAX_IMPORT_ENTRIES;
        }
        if opts.max_total_bytes <= 0 {
            opts.max_total_bytes = DEFAULT_HAR_MAX_IMPORT_BYTES;
        }

        let doc = decode_har_document(raw)?;
        self.flush();
        let entries = doc
            .log
            .as_ref()
            .and_then(|l| l.entries.as_ref())
            .ok_or(HarError::MissingEntries)?;
        if entries.len() > opts.max_entries {
            return Err(HarError::TooManyEntries {
                count: entries.len(),
                limit: opts.max_entries,
            }
            .into());
        }

        let items = entries.iter().enumerate().map(|(i, entry)| {
            (
                i,
                entry.request.url.clone(),
                parse_har_entry(entry).map_err(|e| e.to_string()),
            )
        });
        Ok(self.import_parsed(items, entries.len(), &opts))
    }

    /// Inserts parsed exchanges idempotently (an id already recorded is skipped) up to
    /// `opts.max_total_bytes` of heads and bodies; at most 50 errors are kept. `total` is the
    /// number of items, for the count skipped at the byte cap.
    pub(crate) fn import_parsed(
        &self,
        items: impl Iterator<
            Item = (
                usize,
                String,
                std::result::Result<ParsedHarExchange, String>,
            ),
        >,
        total: usize,
        opts: &HarImportOptions,
    ) -> HarImportResult {
        let mut res = HarImportResult::default();
        let add_err = |res: &mut HarImportResult, idx: usize, raw_url: &str, reason: String| {
            if res.errors.len() < MAX_HAR_IMPORT_ERRORS {
                res.errors.push(HarImportError {
                    index: idx,
                    url: redact_url_userinfo(raw_url),
                    reason,
                });
            }
        };
        let mut total_bytes = 0i64;
        for (i, url, parsed) in items {
            let parsed = match parsed {
                Ok(p) => p,
                Err(err) => {
                    res.failed += 1;
                    add_err(&mut res, i, &url, err);
                    continue;
                }
            };
            let entry_bytes = (parsed.req_head.len()
                + parsed.req_body.len()
                + parsed.resp_head.len()
                + parsed.resp_body.len()) as i64;
            if total_bytes + entry_bytes > opts.max_total_bytes {
                let remaining = total - i;
                res.truncated = true;
                res.skipped = res
                    .skipped
                    .saturating_add(i32::try_from(remaining).unwrap_or(i32::MAX));
                add_err(
                    &mut res,
                    i,
                    &url,
                    format!(
                        "decoded body byte cap ({} bytes) reached; {remaining} remaining entries skipped",
                        opts.max_total_bytes
                    ),
                );
                break;
            }
            match self.insert_har_exchange(&parsed) {
                Ok(true) => {
                    total_bytes += entry_bytes;
                    res.imported += 1;
                }
                Ok(false) => {
                    res.skipped += 1;
                }
                Err(err) => {
                    res.failed += 1;
                    add_err(&mut res, i, &url, err.to_string());
                }
            }
        }
        res
    }

    pub(crate) fn insert_har_exchange(&self, ex: &ParsedHarExchange) -> Result<bool> {
        let req_b = self.prepare_body(&ex.req_body, &ex.req_ct);
        let resp_b = self.prepare_body(&ex.resp_body, &ex.resp_ct);
        let index = self.fts.then(|| {
            IndexText::new(
                &ex.raw_url,
                &ex.req_head,
                Cow::Owned(BodyText::of(&ex.req_head, &ex.req_body)),
                &ex.resp_head,
                Cow::Owned(BodyText::of(&ex.resp_head, &ex.resp_body)),
            )
        });

        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        match self
            .db
            .query_row("SELECT 1 FROM exchanges WHERE id=?", params![ex.id], |r| {
                r.get::<_, i32>(0)
            }) {
            Ok(_) => return Ok(false),
            Err(DbError::NoRows) => {}
            Err(e) => return Err(e.into()),
        }

        let req_b = self.adopt_body(req_b);
        let resp_b = self.adopt_body(resp_b);

        let mut tx = self
            .db
            .begin()
            .map_err(RecordError::at(RecordStep::BeginTx))?;

        let n = tx
            .exec(
                "INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,origin,fts_rev)\nVALUES(?,?,?,?,?,?,?,?,?,?,'',?,?)",
                params![
                    ex.id,
                    ex.ts,
                    ex.host,
                    ex.method,
                    ex.url_template,
                    ex.raw_url,
                    ex.status,
                    ex.resp_ct,
                    ex.req_body.len() as i64,
                    ex.resp_body.len() as i64,
                    crate::origin::IMPORT,
                    index.as_ref().map_or(0, |i| i.rev)
                ],
            )
            .map_err(RecordError::at(RecordStep::WriteIndex))?;
        if n == 0 {
            return Ok(false);
        }
        let rowid: i64 = tx
            .query_row(
                "SELECT rowid FROM exchanges WHERE id=?",
                params![ex.id],
                |r| r.get(0),
            )
            .map_err(RecordError::at(RecordStep::FetchRowid))?;

        tx.exec(
            "INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)\nVALUES(?,?,?,?,?,?,?)",
            params![
                ex.id,
                TextBytes(ex.req_head.as_bytes()),
                req_b.inline.as_deref(),
                opt_nonempty(&req_b.hash),
                TextBytes(ex.resp_head.as_bytes()),
                resp_b.inline.as_deref(),
                opt_nonempty(&resp_b.hash)
            ],
        )
        .map_err(RecordError::at(RecordStep::WriteBody))?;

        for h in [&req_b.hash, &resp_b.hash] {
            if h.is_empty() {
                continue;
            }
            tx.exec(
                "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                params![h, ex.id],
            )
            .map_err(RecordError::at(RecordStep::RegisterBlobRef))?;
        }

        if let Some(index) = &index {
            index
                .insert(&tx, rowid)
                .map_err(RecordError::at(RecordStep::WriteFullText))?;
        }

        tx.commit().map_err(RecordError::at(RecordStep::Commit))?;
        Ok(true)
    }
}

fn decode_har_document(raw: &[u8]) -> Result<Har, HarError> {
    if raw.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(HarError::Empty);
    }
    let mut values = serde_json::Deserializer::from_slice(raw).into_iter::<Har>();
    let doc = match values.next() {
        Some(Ok(doc)) => doc,
        Some(Err(source)) => return Err(HarError::MalformedJson { source }),
        None => return Err(HarError::Empty),
    };
    // Reject trailing content after the root object.
    if values.next().is_some() {
        return Err(HarError::TrailingContent);
    }
    let Some(log) = &doc.log else {
        return Err(HarError::MissingLog);
    };
    if log.version.trim() != HAR_VERSION {
        return Err(HarError::UnsupportedVersion {
            version: log.version.clone(),
        });
    }
    if log.entries.is_none() {
        return Err(HarError::MissingEntries);
    }
    Ok(doc)
}

fn parse_har_entry(entry: &HarEntry) -> Result<ParsedHarExchange, HarEntryError> {
    let ts_str = entry.started_date_time.trim();
    if ts_str.is_empty() {
        return Err(HarEntryError::MissingStartedDateTime);
    }
    let parsed_ts = OffsetDateTime::parse(ts_str, &Rfc3339).map_err(|_| {
        HarEntryError::InvalidStartedDateTime {
            raw: entry.started_date_time.clone(),
        }
    })?;
    let ts = parsed_ts.unix_timestamp();

    // Parsed like a recorded target (`http::Uri`), so an exported HAR imports byte for byte.
    let raw_url = entry.request.url.trim();
    let u = raw_url
        .parse::<Uri>()
        .ok()
        .filter(|u| !uri_hostname(u).is_empty() && matches!(u.scheme_str(), Some("http" | "https")))
        .and_then(without_userinfo)
        .ok_or_else(|| HarEntryError::InvalidRequestUrl {
            url: redact_url_userinfo(&entry.request.url),
        })?;

    let method = entry.request.method.trim().to_uppercase();
    if method.is_empty() || !valid_header_name(&method) {
        return Err(HarEntryError::InvalidRequestMethod {
            method: entry.request.method.clone(),
        });
    }
    if entry.response.status < 0 || entry.response.status > 999 {
        return Err(HarEntryError::InvalidResponseStatus {
            status: entry.response.status,
        });
    }

    let (mut req_hdr_text, mut req_ct, has_req_cookie) =
        format_har_headers(&entry.request.headers, "Cookie")
            .map_err(|source| HarEntryError::RequestHeaders { source })?;
    if !has_req_cookie && !entry.request.cookies.is_empty() {
        let cookie_hdr = format_har_request_cookies(&entry.request.cookies)
            .map_err(|source| HarEntryError::RequestCookies { source })?;
        req_hdr_text.push_str(&cookie_hdr);
    }

    let (mut resp_hdr_text, resp_hdr_ct, has_resp_set_cookie) =
        format_har_headers(&entry.response.headers, "Set-Cookie")
            .map_err(|source| HarEntryError::ResponseHeaders { source })?;
    if !has_resp_set_cookie && !entry.response.cookies.is_empty() {
        let set_cookies = format_har_response_cookies(&entry.response.cookies)
            .map_err(|source| HarEntryError::ResponseCookies { source })?;
        resp_hdr_text.push_str(&set_cookies);
    }

    let mut req_body = Vec::new();
    if let Some(pd) = &entry.request.post_data {
        if !pd.text.is_empty() || pd.params.is_empty() {
            req_body = decode_har_body(&pd.text, &pd.encoding)
                .map_err(|source| HarEntryError::RequestPostData { source })?;
            if req_ct.is_empty() {
                req_ct = pd.mime_type.trim().to_owned();
            }
        } else {
            req_body = encode_har_form_params(&pd.params);
            if req_ct.is_empty() {
                req_ct = pd.mime_type.trim().to_owned();
                if req_ct.is_empty() {
                    req_ct = "application/x-www-form-urlencoded".to_owned();
                }
            }
        }
    }
    let resp_body = decode_har_body(
        &entry.response.content.text,
        &entry.response.content.encoding,
    )
    .map_err(|source| HarEntryError::ResponseContent { source })?;

    let mut resp_ct = entry.response.content.mime_type.trim().to_owned();
    if resp_ct.is_empty() {
        resp_ct = resp_hdr_ct;
    }

    let req_proto = sanitize_har_proto(&entry.request.http_version);
    let resp_proto = sanitize_har_proto(&entry.response.http_version);
    let req_head = format!(
        "{method} {} {req_proto}\n{req_hdr_text}",
        rewrite::request_uri(&u)
    );

    let status_text = entry.response.status_text.trim();
    if status_text.contains(['\r', '\n', '\0']) {
        return Err(HarEntryError::StatusTextControl);
    }
    let resp_head = if status_text.is_empty() {
        format!("{resp_proto} {}\n{resp_hdr_text}", entry.response.status)
    } else {
        format!(
            "{resp_proto} {} {status_text}\n{resp_hdr_text}",
            entry.response.status
        )
    };

    let canonical_url = u.to_string();
    let mut id = har_exchange_id(
        "har",
        ts,
        &method,
        &canonical_url,
        entry.response.status,
        &req_body,
        &resp_body,
    );
    let preserved = entry.sato_exchange_id.trim();
    if valid_legacy_exchange_id(preserved) {
        id = preserved.to_owned();
    }

    Ok(ParsedHarExchange {
        id,
        ts,
        host: uri_hostname(&u).to_ascii_lowercase(),
        method,
        url_template: template_path(u.path()),
        raw_url: canonical_url,
        status: entry.response.status,
        req_ct,
        resp_ct,
        req_head,
        req_body,
        resp_head,
        resp_body,
    })
}

pub(crate) fn har_exchange_id(
    prefix: &str,
    ts: i64,
    method: &str,
    raw_url: &str,
    status: i32,
    req_body: &[u8],
    resp_body: &[u8],
) -> String {
    let req_sum = sha256_hex(req_body);
    let resp_sum = sha256_hex(resp_body);
    let mut h = Sha256::new();
    let payload = format!("{ts}\0{method}\0{raw_url}\0{status}\0{req_sum}\0{resp_sum}");
    h.update(payload.as_bytes());
    format!("{prefix}-{}", hex::encode(h.finalize()))
}

fn valid_legacy_exchange_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_LEGACY_ID_LEN {
        return false;
    }
    id.bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b':'))
}

/// `u` without the userinfo of its authority; `None` when the rest is no valid authority.
pub(crate) fn without_userinfo(u: Uri) -> Option<Uri> {
    let Some((_, host_port)) = u.authority().and_then(|a| a.as_str().rsplit_once('@')) else {
        return Some(u);
    };
    let authority: Authority = host_port.parse().ok()?;
    let mut parts = u.into_parts();
    parts.authority = Some(authority);
    Uri::from_parts(parts).ok()
}

fn format_har_headers(
    headers: &[HarHeader],
    check_header: &str,
) -> Result<(String, String, bool), HarFieldError> {
    let mut out = String::new();
    let mut content_type = String::new();
    let mut has_checked = false;
    for h in headers {
        let name = h.name.trim();
        if name.is_empty() {
            return Err(HarFieldError::EmptyHeaderName);
        }
        if name.starts_with(':') {
            continue;
        }
        if !valid_header_name(name) {
            return Err(HarFieldError::InvalidHeaderName {
                name: h.name.clone(),
            });
        }
        if h.value.contains(['\r', '\n', '\0']) {
            return Err(HarFieldError::HeaderLineBreak {
                name: name.to_owned(),
            });
        }
        if content_type.is_empty() && name.eq_ignore_ascii_case("Content-Type") {
            content_type = h.value.trim().to_owned();
        }
        if !check_header.is_empty() && name.eq_ignore_ascii_case(check_header) {
            has_checked = true;
        }
        out.push_str(name);
        out.push_str(": ");
        out.push_str(&h.value);
        out.push('\n');
    }
    Ok((out, content_type, has_checked))
}

fn format_har_request_cookies(cookies: &[HarCookie]) -> Result<String, HarFieldError> {
    let mut parts = Vec::with_capacity(cookies.len());
    for c in cookies {
        let name = c.name.trim();
        if name.is_empty() {
            return Err(HarFieldError::EmptyCookieName);
        }
        if name.contains([' ', '\t', ';', '=', '\r', '\n', '\0'])
            || c.value.contains([';', '\r', '\n', '\0'])
        {
            return Err(HarFieldError::InvalidCookie {
                name: name.to_owned(),
            });
        }
        parts.push(format!("{name}={}", c.value));
    }
    if parts.is_empty() {
        return Ok(String::new());
    }
    Ok(format!("Cookie: {}\n", parts.join("; ")))
}

fn format_har_response_cookies(cookies: &[HarCookie]) -> Result<String, HarFieldError> {
    let mut out = String::new();
    for c in cookies {
        let name = c.name.trim();
        if name.is_empty() {
            return Err(HarFieldError::EmptyCookieName);
        }
        if name.contains([' ', '\t', ';', '=', '\r', '\n', '\0'])
            || c.value.contains([';', '\r', '\n', '\0'])
            || c.path.contains([';', '\r', '\n', '\0'])
            || c.domain.contains([';', '\r', '\n', '\0'])
            || c.expires.contains([';', '\r', '\n', '\0'])
        {
            return Err(HarFieldError::InvalidResponseCookie {
                name: name.to_owned(),
            });
        }
        out.push_str("Set-Cookie: ");
        out.push_str(name);
        out.push('=');
        out.push_str(&c.value);
        if !c.path.is_empty() {
            out.push_str("; Path=");
            out.push_str(&c.path);
        }
        if !c.domain.is_empty() {
            out.push_str("; Domain=");
            out.push_str(&c.domain);
        }
        if !c.expires.is_empty() {
            out.push_str("; Expires=");
            out.push_str(&c.expires);
        }
        if c.secure {
            out.push_str("; Secure");
        }
        if c.http_only {
            out.push_str("; HttpOnly");
        }
        out.push('\n');
    }
    Ok(out)
}

fn encode_har_form_params(params: &[HarParam]) -> Vec<u8> {
    let parts: Vec<String> = params
        .iter()
        .map(|p| {
            format!(
                "{}={}",
                form_urlencoded::byte_serialize(p.name.as_bytes()).collect::<String>(),
                form_urlencoded::byte_serialize(p.value.as_bytes()).collect::<String>()
            )
        })
        .collect();
    parts.join("&").into_bytes()
}

fn decode_har_body(text: &str, encoding: &str) -> Result<Vec<u8>, HarFieldError> {
    let enc = encoding.trim().to_lowercase();
    match enc.as_str() {
        "" => Ok(text.as_bytes().to_vec()),
        "base64" => {
            if text.is_empty() {
                return Ok(Vec::new());
            }
            // Standard base64 that ignores \r and \n, reporting the offset of the first bad byte.
            let mut cleaned = Vec::with_capacity(text.len());
            let mut orig_idx = Vec::with_capacity(text.len());
            for (i, b) in text.bytes().enumerate() {
                if b != b'\r' && b != b'\n' {
                    cleaned.push(b);
                    orig_idx.push(i);
                }
            }
            base64::engine::general_purpose::STANDARD
                .decode(&cleaned)
                .map_err(|source| {
                    let pos = match source {
                        base64::DecodeError::InvalidByte(i, _)
                        | base64::DecodeError::InvalidLastSymbol { offset: i, .. } => {
                            orig_idx.get(i).copied().unwrap_or(i)
                        }
                        base64::DecodeError::InvalidLength(n) => {
                            let idx = (n / 4) * 4;
                            orig_idx.get(idx).copied().unwrap_or(idx)
                        }
                        base64::DecodeError::InvalidPadding => cleaned.len().saturating_sub(1),
                    };
                    HarFieldError::InvalidBase64 { pos, source }
                })
        }
        _ => Err(HarFieldError::UnsupportedEncoding {
            encoding: encoding.to_owned(),
        }),
    }
}

pub(crate) fn sanitize_har_proto(v: &str) -> String {
    let v = v.trim();
    if v.is_empty()
        || v.contains([' ', '\t', '\r', '\n', '\0'])
        || !v.to_uppercase().starts_with("HTTP/")
    {
        return "HTTP/1.1".to_owned();
    }
    v.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_har_accepts_null_optional_fields() {
        let har = r#"{
            "log": {
                "version": "1.2",
                "creator": {"name": null, "version": null},
                "_truncated": null,
                "_truncatedReason": null,
                "_totalMatched": null,
                "entries": [{
                    "startedDateTime": "2024-01-01T00:00:00Z",
                    "time": null,
                    "cache": null,
                    "timings": {"send": null, "wait": null, "receive": null},
                    "_satoExchangeId": null,
                    "request": {
                        "method": "POST",
                        "url": "https://null.test/submit",
                        "httpVersion": null,
                        "cookies": [{
                            "name": "sid",
                            "value": "abc",
                            "path": null,
                            "domain": null,
                            "expires": null,
                            "httpOnly": null,
                            "secure": null
                        }],
                        "headers": [{"name": "X-Empty", "value": null}],
                        "queryString": [{"name": "k", "value": null, "fileName": null, "contentType": null}],
                        "postData": {
                            "mimeType": null,
                            "params": null,
                            "text": null,
                            "encoding": null
                        },
                        "headersSize": null,
                        "bodySize": null
                    },
                    "response": {
                        "status": 204,
                        "statusText": null,
                        "httpVersion": null,
                        "cookies": [{
                            "name": "resp",
                            "value": "1",
                            "path": null,
                            "domain": null,
                            "expires": null,
                            "httpOnly": null,
                            "secure": null
                        }],
                        "headers": null,
                        "content": {
                            "size": null,
                            "mimeType": null,
                            "text": null,
                            "encoding": null
                        },
                        "redirectURL": null,
                        "headersSize": null,
                        "bodySize": null
                    }
                }]
            }
        }"#;
        let dir = std::env::temp_dir().join(format!("kage-har-null-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let res = tr
            .import_har(har.as_bytes(), HarImportOptions::default())
            .expect("import har with nulls");
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        // `log.entries: null` still reports MissingEntries.
        let missing = r#"{"log": {"version": "1.2", "entries": null}}"#;
        assert!(matches!(
            tr.import_har(missing.as_bytes(), HarImportOptions::default()),
            Err(crate::Error::InvalidHar(HarError::MissingEntries))
        ));
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

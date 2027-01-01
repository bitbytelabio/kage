//! Evidence reads: `exchange_exists`, `read_evidence`, `latest_probe_response`,
//! `probe_responses_since`.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Cursor, Read};
use std::path::{Component, Path};

use http::Uri;
use percent_encoding::percent_decode_str;
use rusqlite::{Params, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{BoxError, Error, Result};
use crate::store::sqlite_pool::{DbError, row_bytes, row_opt_string, row_string};
use crate::store::transcript::IS_STREAM;
use crate::store::{Edits, StreamTranscript, Traffic, sha256_hex};

/// Bytes of each direction of a stream kept as evidence: what the readers of a snapshot take
/// whole.
const MAX_EVIDENCE_TRANSCRIPT: usize = 1 << 20;

/// Complete captured exchange handed to the callback inside [`Traffic::read_evidence`]: the
/// request the server got and the response it gave.
pub struct EvidenceExchange<'a> {
    pub id: String,
    pub url: String,
    pub method: String,
    pub content_type: String,
    pub ts: i64,
    pub status: i32,
    pub req_head: String,
    pub resp_head: String,
    pub req_len: i64,
    pub resp_len: i64,
    pub req_hash: String,
    pub resp_hash: String,
    pub request: Box<dyn Read + 'a>,
    pub response: Box<dyn Read + 'a>,
    /// The messages of a WebSocket or an event stream. `request` and `response` are those of its
    /// handshake, without them, and `resp_len` counts the bytes of the messages.
    pub stream: Option<StreamTranscript>,
    /// What the client sent or got otherwise, and who changed it.
    pub edits: Edits,
}

/// The place of an exchange in a gated release of an Intruder run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub run_id: String,
    pub gate: String,
    /// How many requests the gate released together; 0: this one was sent alone, once all of
    /// them were answered.
    pub copies: u32,
}

impl Release {
    /// `run_id`, `gate` and `gate_copies` as stored.
    pub(crate) fn columns(release: Option<&Self>) -> (&str, &str, u32) {
        release.map_or(("", "", 0), |r| (&r.run_id, &r.gate, r.copies))
    }

    /// Reads `run_id`, `gate` and `gate_copies` from column `at` on; `None` without a run.
    pub(crate) fn of_row(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<Option<Self>> {
        let run_id = row_string(r, at)?;
        if run_id.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            run_id,
            gate: row_string(r, at + 1)?,
            copies: r.get(at + 2)?,
        }))
    }
}

/// One exchange as the passive scanner reads it: heads as stored, bodies whole (up to the
/// caller's cap) with the response content-decoded. The bodies of a stream are its transcript
/// ([`StreamTranscript`]): to send its request again, read [`Traffic::base_view`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanView {
    pub url: String,
    pub method: String,
    pub status: i32,
    pub content_type: String,
    pub url_template: String,
    /// Time from sending the request upstream to receiving the response body, in whole
    /// milliseconds; 0 when either timing is unknown.
    pub duration_ms: i64,
    pub req_head: String,
    pub req_body: Vec<u8>,
    pub resp_head: String,
    pub resp_body: Vec<u8>,
    /// A body is not whole: cut at the caller's cap, its blob gone, or the transcript of a stream
    /// that is still open or lost messages.
    pub truncated: bool,
    /// Its place in a gated Intruder release.
    pub release: Option<Release>,
}

/// Result of [`Traffic::latest_probe_response`] and [`Traffic::probe_responses_since`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResponse {
    pub status: i32,
    pub length: i64,
    pub body_hash: String,
    /// The `Location` response header, empty when absent.
    pub location: String,
}

impl Traffic {
    /// Reads exchange `id` for scanning, without the writer lock: a body whose blob was removed
    /// meanwhile reads as empty. Bodies are cut at `max_body`; `None` when `id` is unknown.
    pub fn scan_view(&self, id: &str, max_body: usize) -> Result<Option<ScanView>> {
        let Some((mut view, stream)) = self.stored_view(id, max_body)? else {
            return Ok(None);
        };
        if stream {
            // `None`: deleted meanwhile.
            let Some(t) = self.stream_transcript(id, max_body)? else {
                return Ok(None);
            };
            if let Some(client) = t.client {
                view.req_body = client.into_bytes();
            }
            view.resp_body = t.server.into_bytes();
            view.truncated |= t.truncated;
        }
        Ok(Some(view))
    }

    /// Reads only the request side of exchange `id`: its head and body (cut at `max_body`), with
    /// `truncated` reporting whether the *request* body was cut at `max_body` or its blob is
    /// missing. The response body is neither read nor decoded.
    pub fn scan_request_view(&self, id: &str, max_body: usize) -> Result<Option<ScanView>> {
        self.flush();
        let row = self.db.query_row(
            "SELECT e.url,e.method,e.status,e.content_type,e.url_template,b.req_head,b.req_body,b.req_blob,e.req_len\nFROM exchanges e JOIN exchange_bodies b ON b.id=e.id WHERE e.id=?",
            params![id],
            |r| {
                Ok((
                    row_string(r, 0)?,
                    row_string(r, 1)?,
                    r.get::<_, Option<i32>>(2)?.unwrap_or(0),
                    row_string(r, 3)?,
                    row_string(r, 4)?,
                    row_string(r, 5)?,
                    row_bytes(r, 6)?,
                    row_opt_string(r, 7)?,
                    r.get::<_, Option<i64>>(8)?.unwrap_or(-1),
                ))
            },
        );
        let (
            url,
            method,
            status,
            content_type,
            url_template,
            req_head,
            mut req_body,
            req_blob,
            req_len,
        ) = match row {
            Ok(v) => v,
            Err(DbError::NoRows) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let mut truncated = false;
        if let Some(hash) = req_blob.filter(|hash| !hash.is_empty()) {
            req_body = match self.open_blob(&hash) {
                Ok((file, size)) => {
                    let mut out = Vec::new();
                    let _ = file.take(max_body as u64).read_to_end(&mut out);
                    truncated |= i64::try_from(out.len()).unwrap_or(i64::MAX) < size;
                    truncated |= req_len >= 0 && (out.len() as i64) < req_len;
                    out
                }
                Err(_) => {
                    truncated = true;
                    Vec::new()
                }
            };
        } else {
            truncated |= req_body.len() > max_body;
            req_body.truncate(max_body);
            truncated |= req_len >= 0 && (req_body.len() as i64) < req_len;
        }
        Ok(Some(ScanView {
            url,
            method,
            status,
            content_type,
            url_template,
            duration_ms: 0,
            req_head,
            req_body,
            resp_head: String::new(),
            resp_body: Vec::new(),
            truncated,
            release: None,
        }))
    }

    /// [`Self::scan_view`] with the bodies as stored, and whether `id` is a stream: the messages
    /// of one are missing in its view, which `truncated` does not tell.
    pub(crate) fn stored_view(
        &self,
        id: &str,
        max_body: usize,
    ) -> Result<Option<(ScanView, bool)>> {
        self.flush();
        let row = self.db.query_row(
            &format!("SELECT e.url,e.method,e.status,e.content_type,e.url_template,b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob,e.wait_us,e.receive_us,{IS_STREAM},e.run_id,e.gate,e.gate_copies\nFROM exchanges e JOIN exchange_bodies b ON b.id=e.id WHERE e.id=?"),
            params![id],
            |r| {
                let wait_us = r.get::<_, i64>(11)?;
                let receive_us = r.get::<_, i64>(12)?;
                Ok((
                    ScanView {
                        url: row_string(r, 0)?,
                        method: row_string(r, 1)?,
                        status: r.get::<_, Option<i32>>(2)?.unwrap_or(0),
                        content_type: row_string(r, 3)?,
                        url_template: row_string(r, 4)?,
                        duration_ms: if wait_us < 0 || receive_us < 0 {
                            0
                        } else {
                            (wait_us + receive_us) / 1000
                        },
                        req_head: row_string(r, 5)?,
                        req_body: row_bytes(r, 6)?,
                        resp_head: row_string(r, 8)?,
                        resp_body: row_bytes(r, 9)?,
                        truncated: false,
                        release: Release::of_row(r, 14)?,
                    },
                    row_opt_string(r, 7)?,
                    row_opt_string(r, 10)?,
                    r.get::<_, bool>(13)?,
                ))
            },
        );
        let (mut view, req_blob, resp_blob, stream) = match row {
            Ok(v) => v,
            Err(DbError::NoRows) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let mut truncated = false;
        let mut read_blob = |hash: Option<String>, inline: &mut Vec<u8>| {
            if let Some(h) = hash.filter(|h| !h.is_empty()) {
                *inline = match self.open_blob(&h) {
                    Ok((r, size)) => {
                        let mut out = Vec::new();
                        let _ = r.take(max_body as u64).read_to_end(&mut out);
                        truncated |= i64::try_from(out.len()).unwrap_or(i64::MAX) < size;
                        out
                    }
                    Err(_) => {
                        truncated = true;
                        Vec::new()
                    }
                };
            }
            truncated |= inline.len() > max_body;
            inline.truncate(max_body);
        };
        read_blob(req_blob, &mut view.req_body);
        read_blob(resp_blob, &mut view.resp_body);
        let (_, _, headers) = crate::export::har::parse_stored_response_head(&view.resp_head);
        let mut h = kage_engine::Headers::new();
        for hdr in &headers {
            if hdr.name.eq_ignore_ascii_case("Content-Encoding") {
                h.add("Content-Encoding", hdr.value.as_bytes().to_vec());
            }
        }
        if h.has("Content-Encoding")
            && !crate::store::agent::range_slice(&view.resp_head)
            && let Some(mut decoded) =
                // One byte past the cap tells a cut body from one that fits.
                crate::encoding::decode_body(&h, &view.resp_body, max_body.saturating_add(1))
        {
            truncated |= decoded.len() > max_body;
            decoded.truncate(max_body);
            view.resp_body = decoded;
        }
        view.truncated = truncated;
        Ok(Some((view, stream)))
    }

    /// The wait times of the exchanges `ids`, in whole milliseconds; exchanges without a
    /// known wait (`wait_us` < 0) and unknown ids are left out.
    pub fn waits_ms(&self, ids: &[String]) -> Result<HashMap<String, i64>> {
        self.flush();
        let mut seen = HashSet::with_capacity(ids.len());
        let unique: Vec<&String> = ids.iter().filter(|id| seen.insert(id.as_str())).collect();
        let mut waits = HashMap::new();
        for chunk in unique.chunks(500) {
            let clause = format!("id IN ({})", vec!["?"; chunk.len()].join(","));
            let args: Vec<&dyn rusqlite::ToSql> =
                chunk.iter().map(|id| *id as &dyn rusqlite::ToSql).collect();
            self.db.with_conn(|c| {
                let mut stmt =
                    c.prepare(&format!("SELECT id, wait_us FROM exchanges WHERE {clause}"))?;
                let mut rows = stmt.query(args.as_slice())?;
                while let Some(r) = rows.next()? {
                    let wait_us = r.get::<_, i64>(1)?;
                    if wait_us >= 0 {
                        waits.insert(row_string(r, 0)?, wait_us / 1000);
                    }
                }
                Ok(())
            })?;
        }
        Ok(waits)
    }

    /// Reports whether `id` exists in `exchanges`.
    pub fn exchange_exists(&self, id: &str) -> Result<bool> {
        self.flush();
        match self
            .db
            .query_row("SELECT 1 FROM exchanges WHERE id=?", params![id], |r| {
                r.get::<_, i32>(0)
            }) {
            Ok(_) => Ok(true),
            Err(DbError::NoRows) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    /// Reads complete captured bodies for each ID under the writer lock so host deletion
    /// cannot race blob lookup.
    ///
    /// A failure of `consume` is reported as [`Error::EvidenceConsumer`] inside the
    /// [`Error::ReadEvidence`] of its exchange.
    pub fn read_evidence<F>(&self, ids: &[String], mut consume: F) -> Result<()>
    where
        F: FnMut(EvidenceExchange<'_>) -> Result<(), BoxError>,
    {
        self.flush();
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        for id in ids {
            self.read_one_evidence(id, &mut consume)
                .map_err(|err| Error::ReadEvidence {
                    id: id.clone(),
                    source: Box::new(err),
                })?;
        }
        Ok(())
    }

    fn read_one_evidence<F>(&self, id: &str, consume: &mut F) -> Result<()>
    where
        F: FnMut(EvidenceExchange<'_>) -> Result<(), BoxError>,
    {
        let (ts, url, method, status, content_type, req_len, resp_len, legacy) = self.db.query_row(
            "SELECT ts,url,method,status,content_type,req_len,resp_len,path FROM exchanges WHERE id=?",
            params![id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    row_string(r, 1)?,
                    row_string(r, 2)?,
                    r.get::<_, i32>(3)?,
                    row_string(r, 4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    row_string(r, 7)?,
                ))
            },
        )?;

        let edits = self.committed_edits(id)?;
        let stream = self.stream_transcript(id, MAX_EVIDENCE_TRANSCRIPT)?;
        let body_res = self.db.query_row(
            "SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?",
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

        match body_res {
            Err(DbError::NoRows) if !legacy.is_empty() => {
                let legacy_dir = safe_legacy_dir(&self.dir, &legacy)?;
                let r_file = File::open(legacy_dir.join("request.http"))?;
                let p_file = File::open(legacy_dir.join("response.http"))?;
                let (req_head, req_reader) = split_legacy_evidence(r_file)?;
                let (resp_head, resp_reader) = split_legacy_evidence(p_file)?;
                consume(EvidenceExchange {
                    id: id.to_owned(),
                    url,
                    method,
                    content_type,
                    ts,
                    status,
                    req_head,
                    resp_head,
                    req_len,
                    resp_len,
                    req_hash: String::new(),
                    resp_hash: String::new(),
                    request: Box::new(req_reader),
                    response: Box::new(resp_reader),
                    stream,
                    edits,
                })
                .map_err(Error::EvidenceConsumer)
            }
            Err(err) => Err(err.into()),
            Ok((req_head, req, req_blob, resp_head, resp, resp_blob)) => {
                let (req_reader, req_hash): (Box<dyn Read>, String) =
                    if let Some(h) = req_blob.filter(|s| !s.is_empty()) {
                        let (f, _) = self.blob(&h)?;
                        (f, h)
                    } else {
                        (Box::new(Cursor::new(req)), String::new())
                    };
                let (resp_reader, resp_hash): (Box<dyn Read>, String) =
                    if let Some(h) = resp_blob.filter(|s| !s.is_empty()) {
                        let (f, _) = self.blob(&h)?;
                        (f, h)
                    } else {
                        (Box::new(Cursor::new(resp)), String::new())
                    };
                consume(EvidenceExchange {
                    id: id.to_owned(),
                    url,
                    method,
                    content_type,
                    ts,
                    status,
                    req_head,
                    resp_head,
                    req_len,
                    resp_len,
                    req_hash,
                    resp_hash,
                    request: req_reader,
                    response: resp_reader,
                    stream,
                    edits,
                })
                .map_err(Error::EvidenceConsumer)
            }
        }
    }

    /// Returns the newest captured exchange for `(host, path)` since `since_ts`
    /// with status, response length, and SHA-256 hash of the response body.
    pub fn latest_probe_response(
        &self,
        host: &str,
        path: &str,
        since_ts: i64,
    ) -> Result<Option<ProbeResponse>> {
        self.flush();
        let Some((host, want)) = probe_key(host, path) else {
            return Ok(None);
        };
        let candidates = self.probe_candidates(
            "SELECT id, url, status, resp_len FROM exchanges WHERE lower(host)=? AND ts>=? ORDER BY ts DESC LIMIT 25",
            params![host, since_ts],
        )?;
        let matched = candidates
            .into_iter()
            .find(|(_, raw_url, _, _)| path_matches(raw_url, &want));
        Ok(matched.map(|(id, _, status, length)| self.probe_response_for(&id, status, length)))
    }

    /// Returns up to `limit` captured exchanges for `(host, path)` since `since_ts`, oldest
    /// first, attributed to source `tag` (empty = any tag), so a caller can pair each of its
    /// probes with its own response.
    pub fn probe_responses_since(
        &self,
        host: &str,
        path: &str,
        since_ts: i64,
        tag: &str,
        limit: usize,
    ) -> Result<Vec<ProbeResponse>> {
        self.flush();
        let Some((host, want)) = probe_key(host, path) else {
            return Ok(Vec::new());
        };
        let tag = tag.trim();
        let candidates = self.probe_candidates(
            "SELECT id, url, status, resp_len FROM exchanges WHERE lower(host)=? AND ts>=? AND (?='' OR tag=?) ORDER BY ts ASC, rowid ASC LIMIT 200",
            params![host, since_ts, tag, tag],
        )?;
        Ok(candidates
            .into_iter()
            .filter(|(_, raw_url, _, _)| path_matches(raw_url, &want))
            .take(limit)
            .map(|(id, _, status, length)| self.probe_response_for(&id, status, length))
            .collect())
    }

    /// `(id, url, status, resp_len)` rows of a probe query.
    fn probe_candidates(
        &self,
        sql: &str,
        args: impl Params,
    ) -> Result<Vec<(String, String, i32, i64)>> {
        Ok(self.db.with_conn(|c| {
            let mut stmt = c.prepare(sql)?;
            let mut rows = stmt.query(args)?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push((
                    row_string(r, 0)?,
                    row_string(r, 1)?,
                    r.get::<_, i32>(2)?,
                    r.get::<_, i64>(3)?,
                ));
            }
            Ok(out)
        })?)
    }

    /// The probe view of exchange `id`: its body hash and `Location` header (empty when the
    /// body row is gone).
    fn probe_response_for(&self, id: &str, status: i32, length: i64) -> ProbeResponse {
        let body_row = self.db.query_row(
            "SELECT resp_body, resp_blob, resp_head FROM exchange_bodies WHERE id=?",
            params![id],
            |r| Ok((row_bytes(r, 0)?, row_opt_string(r, 1)?, row_string(r, 2)?)),
        );
        let Ok((resp, resp_blob, head)) = body_row else {
            return ProbeResponse {
                status,
                length,
                body_hash: String::new(),
                location: String::new(),
            };
        };
        let (_, _, headers) = crate::export::har::parse_stored_response_head(&head);
        let location = crate::export::har::find_header_value(&headers, "Location");
        if let Some(h) = resp_blob.filter(|s| !s.is_empty())
            && let Ok((mut f, _)) = self.blob(&h)
        {
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 8192];
            while let Ok(n) = f.read(&mut buf) {
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            return ProbeResponse {
                status,
                length,
                body_hash: hex::encode(hasher.finalize()),
                location,
            };
        }
        ProbeResponse {
            status,
            length,
            body_hash: sha256_hex(&resp),
            location,
        }
    }
}

/// The lowercase host (trailing dot dropped) and percent-decoded path of a probe lookup;
/// `None` when either is empty.
fn probe_key(host: &str, path: &str) -> Option<(String, Vec<u8>)> {
    let host = host
        .trim()
        .strip_suffix('.')
        .unwrap_or(host.trim())
        .to_lowercase();
    let path = path.trim();
    if host.is_empty() || path.is_empty() {
        return None;
    }
    Some((host, percent_decode_str(path).collect()))
}

/// Paths compare percent-decoded: the recorded target keeps the bytes the client sent, the
/// caller's path may be encoded differently.
fn path_matches(raw_url: &str, want: &[u8]) -> bool {
    raw_url
        .parse::<Uri>()
        .is_ok_and(|u| percent_decode_str(u.path()).eq(want.iter().copied()))
}

pub(crate) fn is_local_path(p: &Path) -> bool {
    if p.as_os_str().is_empty() || p.is_absolute() {
        return false;
    }
    let mut depth: i32 = 0;
    for c in p.components() {
        match c {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

/// Validates a legacy `exchanges.path` value and resolves it strictly within `root` (P2-9).
pub(crate) fn safe_legacy_dir(root: &Path, rel: &str) -> Result<std::path::PathBuf> {
    let trimmed = rel.trim();
    let rel_path = Path::new(trimmed);
    let joined = root.join(rel_path);
    if !is_local_path(rel_path) || !crate::store::cleanup::path_strictly_within(root, &joined) {
        return Err(Error::InvalidLegacyPath {
            rel: rel.to_owned(),
        });
    }
    Ok(joined)
}

fn split_legacy_evidence<R: Read>(r: R) -> Result<(String, BufReader<R>)> {
    let mut b = BufReader::new(r);
    let mut head = String::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = b.read_until(b'\n', &mut line)?;
        if line == b"\n" || line == b"\r\n" {
            return Ok((head, b));
        }
        head.push_str(&String::from_utf8_lossy(&line));
        if head.len() > (1 << 20) {
            return Err(Error::LegacyHeaderTooLarge);
        }
        if n == 0 {
            return Ok((head, b));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_request_view_reads_only_the_request_and_reports_its_truncation() {
        let dir = std::env::temp_dir().join(format!(
            "kage-scan-request-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let traffic =
            Traffic::open(&dir, crate::TrafficOptions::new("127.0.0.1:0")).expect("open traffic");
        let inline = traffic
            .record_raw(crate::RawExchange {
                method: "POST".into(),
                url: "https://app.test/form".into(),
                status: 200,
                request_body: b"a=1".to_vec(),
                response_body: vec![b'x'; 128 * 1024],
                ..crate::RawExchange::default()
            })
            .expect("record");
        let view = traffic
            .scan_request_view(&inline, 32)
            .expect("read")
            .expect("exchange");
        assert_eq!(view.method, "POST");
        assert_eq!(view.url, "https://app.test/form");
        assert_eq!(view.status, 200);
        assert_eq!(view.req_body, b"a=1");
        assert!(
            !view.truncated,
            "a large response does not mark the request truncated"
        );
        assert!(view.resp_body.is_empty() && view.resp_head.is_empty());

        let cut = traffic
            .record_raw(crate::RawExchange {
                method: "POST".into(),
                url: "https://app.test/form".into(),
                status: 200,
                request_body: vec![b'a'; 64],
                ..crate::RawExchange::default()
            })
            .expect("record");
        let view = traffic
            .scan_request_view(&cut, 16)
            .expect("read")
            .expect("exchange");
        assert!(view.truncated, "a cut request body is reported");
        assert_eq!(view.req_body.len(), 16);
        assert!(
            traffic
                .scan_request_view("no-such-exchange", 16)
                .expect("read")
                .is_none()
        );
        drop(traffic);
        let _ = std::fs::remove_dir_all(dir);
    }
}

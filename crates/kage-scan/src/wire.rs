//! Frames between a process that records exchanges and a scan worker process.
//!
//! Every length is a little-endian `u32` of at most [`MAX_FRAME`].
//!
//! - Request: `meta_len`, the meta JSON `{"id","url","url_template","method","status",
//!   "content_type"}`, then four length-prefixed byte fields: `req_head`, `req_body`,
//!   `resp_head`, `resp_body`.
//! - Response: `len`, then the JSON [`ScanResponse`].

use std::io::{self, BufReader, BufWriter, Read, Write};

use serde::{Deserialize, Serialize};

use crate::{ScanInput, ScanOutcome, Scanner};

/// Largest length a frame or field may declare.
pub const MAX_FRAME: usize = 16 << 20;

/// The answer to request `id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResponse {
    pub id: u64,
    pub outcome: ScanOutcome,
}

/// A [`ScanInput`] read off the wire.
#[derive(Debug, Clone, Default)]
pub struct OwnedScanInput {
    pub url: String,
    pub url_template: String,
    pub method: String,
    pub status: i32,
    pub content_type: String,
    pub req_head: String,
    pub req_body: Vec<u8>,
    pub resp_head: String,
    pub resp_body: Vec<u8>,
}

impl OwnedScanInput {
    #[must_use]
    pub fn as_input(&self) -> ScanInput<'_> {
        ScanInput {
            url: &self.url,
            url_template: &self.url_template,
            method: &self.method,
            status: self.status,
            req_head: &self.req_head,
            req_body: &self.req_body,
            resp_head: &self.resp_head,
            resp_body: &self.resp_body,
            content_type: &self.content_type,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Meta<S> {
    id: u64,
    url: S,
    url_template: S,
    method: S,
    status: i32,
    content_type: S,
}

/// Appends the request frame for `i` to `out`.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidData`] without modifying `out` if any field exceeds
/// [`MAX_FRAME`].
pub fn encode_request(id: u64, i: &ScanInput<'_>, out: &mut Vec<u8>) -> io::Result<()> {
    let meta = serde_json::to_vec(&Meta {
        id,
        url: i.url,
        url_template: i.url_template,
        method: i.method,
        status: i.status,
        content_type: i.content_type,
    })
    .expect("string and integer fields always serialize");
    let fields = [
        meta.as_slice(),
        i.req_head.as_bytes(),
        i.req_body,
        i.resp_head.as_bytes(),
        i.resp_body,
    ];
    for field in fields {
        check_len(field.len())?;
    }
    for field in fields {
        put_field(field, out);
    }
    Ok(())
}

fn put_field(field: &[u8], out: &mut Vec<u8>) {
    let len = u32::try_from(field.len()).expect("caller checked len <= MAX_FRAME");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(field);
}

fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

fn read_len<R: Read>(r: &mut R) -> io::Result<usize> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    check_len(u32::from_le_bytes(len) as usize)
}

fn check_len(len: usize) -> io::Result<usize> {
    if len > MAX_FRAME {
        return Err(invalid(format!("frame of {len} bytes exceeds {MAX_FRAME}")));
    }
    Ok(len)
}

fn read_field<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let len = read_len(r)?;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn utf8(bytes: Vec<u8>, what: &str) -> io::Result<String> {
    String::from_utf8(bytes).map_err(|_| invalid(format!("{what} is not UTF-8")))
}

/// Reads one request frame; `None` on a clean end of input before it.
pub fn read_request<R: Read>(r: &mut R) -> io::Result<Option<(u64, OwnedScanInput)>> {
    let mut len = [0u8; 4];
    loop {
        match r.read(&mut len[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    r.read_exact(&mut len[1..])?;
    let meta_len = check_len(u32::from_le_bytes(len) as usize)?;
    let mut meta = vec![0u8; meta_len];
    r.read_exact(&mut meta)?;
    let meta: Meta<String> =
        serde_json::from_slice(&meta).map_err(|e| invalid(format!("request meta: {e}")))?;
    let req_head = utf8(read_field(r)?, "req_head")?;
    let req_body = read_field(r)?;
    let resp_head = utf8(read_field(r)?, "resp_head")?;
    let resp_body = read_field(r)?;
    Ok(Some((
        meta.id,
        OwnedScanInput {
            url: meta.url,
            url_template: meta.url_template,
            method: meta.method,
            status: meta.status,
            content_type: meta.content_type,
            req_head,
            req_body,
            resp_head,
            resp_body,
        },
    )))
}

/// Writes and flushes one response frame.
pub fn write_response<W: Write>(w: &mut W, resp: &ScanResponse) -> io::Result<()> {
    let payload = serde_json::to_vec(resp).map_err(|e| invalid(e.to_string()))?;
    check_len(payload.len())?;
    write_payload(w, &payload)
}

fn write_payload<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len()).map_err(|_| invalid("response too large"))?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

/// Decodes a response frame's payload (the bytes after its length).
pub fn decode_response(payload: &[u8]) -> io::Result<ScanResponse> {
    serde_json::from_slice(payload).map_err(|e| invalid(format!("scan response: {e}")))
}

/// Answers request frames from `r` on `w` until `r` ends.
pub fn serve<R: Read, W: Write>(scanner: &Scanner, r: R, w: W) -> io::Result<()> {
    let mut r = BufReader::new(r);
    let mut w = BufWriter::new(w);
    while let Some((id, input)) = read_request(&mut r)? {
        let outcome = scanner.scan(&input.as_input());
        let resp = ScanResponse { id, outcome };
        let payload = serde_json::to_vec(&resp).map_err(|e| invalid(e.to_string()))?;
        if payload.len() <= MAX_FRAME {
            write_payload(&mut w, &payload)?;
        } else {
            let fallback = ScanResponse {
                id,
                outcome: ScanOutcome {
                    issues: Vec::new(),
                    errors: vec![crate::ScriptError {
                        script: "wire".to_owned(),
                        message: format!(
                            "scan response of {} bytes exceeds {MAX_FRAME} ({} issues, {} errors dropped)",
                            payload.len(),
                            resp.outcome.issues.len(),
                            resp.outcome.errors.len(),
                        ),
                    }],
                },
            };
            write_response(&mut w, &fallback)?;
        }
    }
    Ok(())
}

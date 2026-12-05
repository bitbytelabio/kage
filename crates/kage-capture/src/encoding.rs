//! Content-Encoding decompression (`gzip`, `x-gzip`,
//! `deflate` zlib + raw flate fallback, `br`) with bounded partial output on corrupt streams.

use std::io::Read;

use brotli_decompressor::Decompressor as BrotliDecoder;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use kage_mitm::Headers;

use crate::store::{MAX_INDEX_BODY, is_binary_body};

/// Undoes a single `Content-Encoding` layer (`gzip`, `x-gzip`, `deflate`, `br`)
/// and returns at most `limit` decoded bytes.
///
/// Behavior:
/// - Returns `None` when unencoded, `"identity"`, stacked (`","`), unsupported, or empty body.
/// - For `"deflate"`, tries zlib (RFC 9110) first and falls back to raw deflate if the zlib
///   header fails to parse (note `flate2::read::ZlibDecoder` parses header lazily on first read).
/// - Keeps partial decoded bytes produced before a truncation or corruption error (`Some(out)`
///   when `!out.is_empty()`).
pub fn decode_body(header: &Headers, body: &[u8], limit: usize) -> Option<Vec<u8>> {
    let raw_enc = header.get("Content-Encoding");
    let enc = raw_enc.trim().to_lowercase();
    if enc.is_empty() || enc == "identity" || body.is_empty() || enc.contains(',') {
        return None;
    }

    match enc.as_str() {
        "gzip" | "x-gzip" => {
            // Check the gzip magic header (0x1f 0x8b) before streaming, so non-gzip input fails
            // immediately.
            if body.len() < 2 || body[0] != 0x1f || body[1] != 0x8b {
                return None;
            }
            let dec = MultiGzDecoder::new(body);
            read_bounded_partial(dec, limit)
        }
        "deflate" => {
            // Try zlib first; if header validation fails on the first read (0 bytes produced),
            // fall back to raw deflate (RFC 1951).
            let zdec = ZlibDecoder::new(body);
            if let Some(out) = read_bounded_partial(zdec, limit) {
                return Some(out);
            }
            let fdec = DeflateDecoder::new(body);
            read_bounded_partial(fdec, limit)
        }
        "br" => {
            let bdec = BrotliDecoder::new(body, 4096);
            read_bounded_partial(bdec, limit)
        }
        _ => None,
    }
}

/// Reads up to `limit` bytes from `reader`, preserving whatever decoded before an error.
fn read_bounded_partial<R: Read>(mut reader: R, limit: usize) -> Option<Vec<u8>> {
    if limit == 0 {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut saw_error = false;
    while out.len() < limit {
        let want = buf.len().min(limit - out.len());
        match reader.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                saw_error = true;
                break;
            }
        }
    }
    if saw_error && out.is_empty() {
        return None;
    }
    Some(out)
}

/// Returns the full-text index text of a compressed body (`Some(text)`), or `None` when
/// `decode_body` does not apply or `Content-Type` is already binary.
pub fn index_body(header: &Headers, body: &[u8]) -> Option<String> {
    let ct = header.get("Content-Type");
    if is_binary_body(&ct, &[]) {
        return None;
    }
    let dec = decode_body(header, body, MAX_INDEX_BODY)?;
    if is_binary_body(&ct, &dec) {
        return Some(String::new());
    }
    Some(String::from_utf8_lossy(&dec).into_owned())
}

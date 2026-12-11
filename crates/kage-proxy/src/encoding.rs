//! Content-Encoding decompression (`gzip`, `x-gzip`,
//! `deflate` zlib + raw flate fallback, `br`) with bounded partial output on corrupt streams.

use std::io::Read;

use brotli_decompressor::Decompressor as BrotliDecoder;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use kage_engine::Headers;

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
    decode_with(header, body, limit, false)
}

/// Like [`decode_body`], but all or nothing: `None` on any decoder error and when the decoded
/// body is longer than `limit`.
pub(crate) fn decode_body_exact(header: &Headers, body: &[u8], limit: usize) -> Option<Vec<u8>> {
    decode_with(header, body, limit, true)
}

/// Largest zstd window decoded (2^23 = 8 MiB, the HTTP limit of RFC 9659): a frame asking for
/// more is refused rather than allocated.
const ZSTD_WINDOW_LOG_MAX: u32 = 23;

fn decode_with(header: &Headers, body: &[u8], limit: usize, exact: bool) -> Option<Vec<u8>> {
    let read = |r: &mut dyn Read| {
        if exact {
            read_whole_bounded(r, limit)
        } else {
            read_bounded_partial(r, limit)
        }
    };
    if body.is_empty() {
        return None;
    }
    // Inspect every `Content-Encoding` header line and every comma-separated coding token.
    // Stacked codings (whether comma-separated or split across multiple header lines) are
    // refused so we never partially decode or misinterpret a multi-layer payload.
    let mut single_enc: Option<String> = None;
    for raw_val in header.values("Content-Encoding") {
        let s = String::from_utf8_lossy(raw_val);
        for tok in s.split(',') {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            if single_enc.is_some() {
                return None;
            }
            single_enc = Some(tok.to_ascii_lowercase());
        }
    }
    let enc = single_enc?;
    if enc == "identity" {
        return None;
    }

    match enc.as_str() {
        "gzip" | "x-gzip" => {
            // Check the gzip magic header (0x1f 0x8b) before streaming, so non-gzip input fails
            // immediately.
            if body.len() < 2 || body[0] != 0x1f || body[1] != 0x8b {
                return None;
            }
            read(&mut MultiGzDecoder::new(body))
        }
        "deflate" => {
            // Try zlib first; if header validation fails on the first read (0 bytes produced),
            // fall back to raw deflate (RFC 1951).
            if let Some(out) = read(&mut ZlibDecoder::new(body)) {
                return Some(out);
            }
            read(&mut DeflateDecoder::new(body))
        }
        "br" => read(&mut BrotliDecoder::new(body, 4096)),
        "zstd" => {
            let mut d = zstd::stream::read::Decoder::with_buffer(body).ok()?;
            d.window_log_max(ZSTD_WINDOW_LOG_MAX).ok()?;
            read(&mut d)
        }
        _ => None,
    }
}

/// Reads all of `reader`; `None` on an error or when it yields more than `limit` bytes.
fn read_whole_bounded(reader: &mut dyn Read, limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    reader.take(cap).read_to_end(&mut out).ok()?;
    (out.len() <= limit).then_some(out)
}

/// Reads up to `limit` bytes from `reader`, preserving whatever decoded before an error.
fn read_bounded_partial(reader: &mut dyn Read, limit: usize) -> Option<Vec<u8>> {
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

/// Most stacked `Content-Encoding` layers decoded in one stream.
const MAX_ENCODING_LAYERS: usize = 4;

/// Wraps `src` in a single content decoder; gives `src` back when `coding` is unsupported.
fn decoding_layer(
    coding: &str,
    src: Box<dyn Read + Send>,
) -> Result<Box<dyn Read + Send>, Box<dyn Read + Send>> {
    match coding {
        "gzip" | "x-gzip" => Ok(Box::new(MultiGzDecoder::new(src))),
        "deflate" => {
            // "deflate" is zlib (RFC 9110), but servers also send raw deflate: peek the zlib header.
            let mut src = std::io::BufReader::new(src);
            let zlib = match std::io::BufRead::fill_buf(&mut src) {
                Ok([b0, b1, ..]) => {
                    b0 & 0x0f == 8 && ((u16::from(*b0) << 8) | u16::from(*b1)) % 31 == 0
                }
                _ => true,
            };
            if zlib {
                Ok(Box::new(ZlibDecoder::new(src)))
            } else {
                Ok(Box::new(DeflateDecoder::new(src)))
            }
        }
        "br" => Ok(Box::new(BrotliDecoder::new(src, 4096))),
        "zstd" => {
            // The decoder takes `src`: whether one can be made is asked first, so a failure
            // still gives the stream back.
            if zstd::stream::raw::Decoder::new().is_err() {
                return Err(src);
            }
            match zstd::stream::Decoder::new(src) {
                Ok(mut d) => match d.window_log_max(ZSTD_WINDOW_LOG_MAX) {
                    Ok(()) => Ok(Box::new(d)),
                    // Return the original stream (buffered) instead of silently dropping it.
                    Err(_) => Err(Box::new(d.finish())),
                },
                Err(e) => Ok(Box::new(FailedRead(e.to_string()))),
            }
        }
        _ => Err(src),
    }
}

/// A streaming decoder undoing one or more stacked `Content-Encoding` codings (`gzip`, `x-gzip`,
/// `deflate` (zlib or raw), `br`, `zstd`, ignoring `identity`, up to 4 layers, decoded
/// outermost-first per RFC 9110) over `src`; gives `src` back when nothing applies or an
/// unsupported layer is present.
pub fn decoding_reader(
    coding: &str,
    mut src: Box<dyn Read + Send>,
) -> Result<Box<dyn Read + Send>, Box<dyn Read + Send>> {
    let layers: Vec<String> = coding
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "identity")
        .collect();
    if layers.is_empty() || layers.len() > MAX_ENCODING_LAYERS {
        return Err(src);
    }
    // Validate every layer before wrapping `src` so a bad later layer returns `src` untouched.
    if layers
        .iter()
        .any(|c| !matches!(c.as_str(), "gzip" | "x-gzip" | "deflate" | "br" | "zstd"))
    {
        return Err(src);
    }
    // Content-Encoding lists codings in application order: undo outermost (last) first.
    for (i, layer) in layers.iter().rev().enumerate() {
        src = match decoding_layer(layer, src) {
            Ok(s) => s,
            // Nothing applied yet: `src` is the body as stored.
            Err(s) if i == 0 => return Err(s),
            // A later layer failed: what is left is neither raw nor decoded, so reading fails
            // instead of passing it off as either.
            Err(_) => {
                return Ok(Box::new(FailedRead(format!(
                    "Content-Encoding layer {layer} could not be decoded"
                ))));
            }
        };
    }
    Ok(src)
}

/// A reader that fails with its message.
struct FailedRead(String);

impl Read for FailedRead {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other(self.0.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;

    #[test]
    fn decoding_reader_handles_stacked_identity_and_gzip() {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"secret-payload").expect("write");
        let body = gz.finish().expect("finish");
        let mut r = decoding_reader("identity, gzip", Box::new(std::io::Cursor::new(body)))
            .ok()
            .expect("decoder");
        let mut out = String::new();
        r.read_to_string(&mut out).expect("read");
        assert_eq!(out, "secret-payload");
        assert!(
            decoding_reader("gzip, unknown", Box::new(std::io::Cursor::new(Vec::new()))).is_err()
        );
    }
}

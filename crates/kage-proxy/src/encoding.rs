//! Content-Encoding decompression (`gzip`, `x-gzip`, `deflate` (zlib or raw flate), `br`,
//! `zstd`): best-effort with bounded partial output on corrupt streams ([`decode_body`]), or
//! exact with typed errors ([`decode_body_exact`], [`decode_coding`]).

use std::io::{self, Read};

use brotli_decompressor::Decompressor as BrotliDecoder;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use kage_engine::Headers;
use kage_http::coding::{Coding, CodingError, Codings, codings, mid_range};

use crate::store::{MAX_DECODED_TOTAL, MAX_INDEX_BODY};

/// Why a body could not be decoded exactly.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// A coding other than `identity`, `gzip`, `x-gzip`, `deflate`, `br` or `zstd`.
    #[error("unsupported content-encoding: {0:?}")]
    Unsupported(String),
    /// Two compressed layers, in one header line or across several.
    #[error("unsupported content-encoding: more than one compressed layer")]
    Stacked,
    /// The compressed stream is corrupt, cut short, or (zstd) needs too large a window.
    #[error("{coding} body: {source}")]
    Corrupt {
        /// The coding being undone.
        coding: &'static str,
        /// The decoder's error.
        #[source]
        source: io::Error,
    },
}

/// A body decoded by [`decode_coding`] or [`decode_body_exact`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// The decoded bytes: all of them, or the first `limit` when `truncated`.
    pub body: Vec<u8>,
    /// The decoded body is longer than the limit and was cut to it.
    pub truncated: bool,
}

/// Undoes the `Content-Encoding` codings of `header` (`gzip`, `x-gzip`, `deflate`, `br`, `zstd`;
/// stacked codings outermost-first, `identity` skipped) and returns at most `limit` decoded
/// bytes.
///
/// Behavior:
/// - Returns `None` when unencoded, unsupported, more than
///   [`MAX_LAYERS`](kage_http::coding::MAX_LAYERS) codings, or an empty body. A response that
///   is a byte range not starting the representation is the caller's to skip
///   ([`kage_http::coding::mid_range`]).
/// - `deflate` is zlib (RFC 9110), or raw deflate when the body has no zlib header.
/// - Each layer under the outermost reads at most twice `limit` (at least 128 KiB) of the layer
///   above, so stacked codings cannot spin on input that decodes to nothing.
/// - Keeps partial decoded bytes produced before a truncation or corruption error (`Some(out)`
///   when `!out.is_empty()`).
pub fn decode_body(header: &Headers, body: &[u8], limit: usize) -> Option<Vec<u8>> {
    if body.is_empty() {
        return None;
    }
    let layers = codings(header.values("Content-Encoding").iter().map(Vec::as_slice)).ok()?;
    if layers.is_empty() {
        return None;
    }
    // A gzip stream announces itself (0x1f 0x8b): anything else fails before streaming.
    if layers.as_slice().last() == Some(&Coding::Gzip) && !body.starts_with(&[0x1f, 0x8b]) {
        return None;
    }
    let layer_cap = u64::try_from(limit.max(1 << 16))
        .unwrap_or(u64::MAX)
        .saturating_mul(2);
    let mut r = decoding_reader_of(&layers, Box::new(body), layer_cap).ok()?;
    read_bounded_partial(&mut *r, limit)
}

/// Whether a response with `status` and `header` is a byte range of its encoded representation
/// that does not start at byte 0 ([`kage_http::coding::mid_range`]: only a 206 carries one):
/// its `Content-Encoding` cannot be undone, so it is kept as received.
pub(crate) fn range_slice(status: u16, header: &Headers) -> bool {
    mid_range(
        status,
        header.values("Content-Range").iter().map(Vec::as_slice),
    )
}

/// Largest zstd window decoded (2^23 = 8 MiB, the HTTP limit of RFC 9659): a frame asking for
/// more is refused rather than allocated.
const ZSTD_WINDOW_LOG_MAX: u32 = 23;

/// The one compressed coding the `Content-Encoding` header `values` declare (every line, every
/// comma-separated token, case-insensitive): `None` when absent, empty or `identity`; `x-gzip`
/// reports as `gzip`.
///
/// A second compressed layer is [`DecodeError::Stacked`]; any coding other than `gzip`,
/// `deflate`, `br` or `zstd` is [`DecodeError::Unsupported`].
pub fn content_coding<'a>(
    values: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Option<&'static str>, DecodeError> {
    let layers = codings(values).map_err(|e| match e {
        CodingError::Unsupported(tok) => DecodeError::Unsupported(tok),
        CodingError::TooMany => DecodeError::Stacked,
    })?;
    if layers.len() > 1 {
        return Err(DecodeError::Stacked);
    }
    Ok(layers.as_slice().first().map(|c| c.name()))
}

/// Undoes one `coding` layer (`gzip`, `x-gzip`, `deflate`, `br`, `zstd`, as [`content_coding`]
/// names it) of `body`, all or nothing: a decoder error is [`DecodeError::Corrupt`], never a
/// partial result. Past `limit` decoded bytes, the first `limit` come back with
/// [`Decoded::truncated`] set. An empty body decodes to an empty body.
///
/// `deflate` is the zlib format (RFC 9110); a body without a zlib header is read as the raw
/// deflate stream some servers send instead.
pub fn decode_coding(
    coding: &'static str,
    body: &[u8],
    limit: usize,
) -> Result<Decoded, DecodeError> {
    if body.is_empty() {
        return Ok(Decoded {
            body: Vec::new(),
            truncated: false,
        });
    }
    let read = match coding {
        "gzip" | "x-gzip" => {
            if body.len() < 2 || body[0] != 0x1f || body[1] != 0x8b {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "no gzip magic header",
                ))
            } else {
                read_whole_bounded(&mut MultiGzDecoder::new(body), limit)
            }
        }
        // A raw stream can start with bytes that pass the zlib header check, so a zlib
        // failure retries raw and reports the zlib error only when both fail.
        "deflate" if is_zlib_header(body) => read_whole_bounded(&mut ZlibDecoder::new(body), limit)
            .or_else(|zlib| {
                read_whole_bounded(&mut DeflateDecoder::new(body), limit).map_err(|_| zlib)
            }),
        "deflate" => read_whole_bounded(&mut DeflateDecoder::new(body), limit),
        "br" => read_whole_bounded(&mut BrotliDecoder::new(body, 4096), limit),
        "zstd" => zstd::stream::read::Decoder::with_buffer(body).and_then(|mut d| {
            d.window_log_max(ZSTD_WINDOW_LOG_MAX)?;
            read_whole_bounded(&mut d, limit)
        }),
        other => return Err(DecodeError::Unsupported(other.to_owned())),
    };
    let (body, truncated) = read.map_err(|source| DecodeError::Corrupt { coding, source })?;
    Ok(Decoded { body, truncated })
}

/// Undoes the single `Content-Encoding` layer of `header` on `body` ([`content_coding`], then
/// [`decode_coding`]): `Ok(None)` when the body is empty or not encoded (`identity`).
pub fn decode_body_exact(
    header: &Headers,
    body: &[u8],
    limit: usize,
) -> Result<Option<Decoded>, DecodeError> {
    let values = header.values("Content-Encoding").iter().map(Vec::as_slice);
    let Some(coding) = content_coding(values)? else {
        return Ok(None);
    };
    if body.is_empty() {
        return Ok(None);
    }
    decode_coding(coding, body, limit).map(Some)
}

/// Whether `body` starts with a zlib header (RFC 1950): deflate method, a window of at most
/// 32 KiB, and a valid header checksum.
fn is_zlib_header(body: &[u8]) -> bool {
    let [b0, b1, ..] = *body else {
        return false;
    };
    b0 & 0x0f == 8 && b0 >> 4 <= 7 && ((u16::from(b0) << 8) | u16::from(b1)) % 31 == 0
}

/// Compresses `plain` with the `Content-Encoding` values `encodings` (comma lists allowed),
/// in the order they were applied: `gzip`/`x-gzip`, `deflate` (zlib), `br`, `zstd`,
/// `identity`. `None` on any other coding.
pub(crate) fn encode_body(encodings: &[Vec<u8>], plain: &[u8]) -> Option<Vec<u8>> {
    use std::io::Write as _;
    let mut data = plain.to_vec();
    for raw in encodings {
        for tok in String::from_utf8_lossy(raw).split(',') {
            let tok = tok.trim().to_ascii_lowercase();
            data = match tok.as_str() {
                "" | "identity" => data,
                "gzip" | "x-gzip" => {
                    let mut e =
                        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                    e.write_all(&data).ok()?;
                    e.finish().ok()?
                }
                "deflate" => {
                    let mut e =
                        flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                    e.write_all(&data).ok()?;
                    e.finish().ok()?
                }
                "br" => brotli_stored(&data),
                "zstd" => zstd::stream::encode_all(&data[..], 3).ok()?,
                _ => return None,
            };
        }
    }
    Some(data)
}

/// A valid brotli stream holding `data` in uncompressed meta-blocks (RFC 7932 §9.2): no
/// brotli encoder is linked, and a receiver only needs to decode it.
fn brotli_stored(data: &[u8]) -> Vec<u8> {
    /// Bits written least significant first.
    struct Bits {
        out: Vec<u8>,
        acc: u64,
        n: u32,
    }
    impl Bits {
        fn put(&mut self, v: u64, bits: u32) {
            self.acc |= v << self.n;
            self.n += bits;
            while self.n >= 8 {
                self.out.push(self.acc as u8);
                self.acc >>= 8;
                self.n -= 8;
            }
        }
        fn align(&mut self) {
            if self.n > 0 {
                self.out.push(self.acc as u8);
                self.acc = 0;
                self.n = 0;
            }
        }
    }
    let mut b = Bits {
        out: Vec::with_capacity(data.len() + data.len() / 65_536 * 4 + 8),
        acc: 0,
        n: 0,
    };
    // WBITS = 16.
    b.put(0, 1);
    for chunk in data.chunks(1 << 16) {
        // ISLAST = 0, MNIBBLES = 4, MLEN - 1, ISUNCOMPRESSED = 1, then the bytes on a byte
        // boundary.
        b.put(0, 1);
        b.put(0, 2);
        b.put((chunk.len() - 1) as u64, 16);
        b.put(1, 1);
        b.align();
        b.out.extend_from_slice(chunk);
    }
    // ISLAST = 1, ISLASTEMPTY = 1.
    b.put(1, 1);
    b.put(1, 1);
    b.align();
    b.out
}

/// Reads all of `reader` up to `limit` bytes; past `limit`, the first `limit` bytes and `true`.
fn read_whole_bounded(reader: &mut dyn Read, limit: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    reader.take(cap).read_to_end(&mut out)?;
    let truncated = out.len() > limit;
    out.truncate(limit);
    Ok((out, truncated))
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
    if kage_mime::is_binary(&ct, &[]) {
        return None;
    }
    let dec = decode_body(header, body, MAX_INDEX_BODY)?;
    if kage_mime::is_binary(&ct, &dec) {
        return Some(String::new());
    }
    Some(kage_charset::decode(&ct, &dec).into_owned())
}

/// Wraps `src` in a single content decoder; gives `src` back when the decoder cannot be made.
fn decoding_layer<'a>(
    coding: Coding,
    src: Box<dyn Read + Send + 'a>,
) -> Result<Box<dyn Read + Send + 'a>, Box<dyn Read + Send + 'a>> {
    match coding {
        Coding::Gzip => Ok(Box::new(MultiGzDecoder::new(src))),
        Coding::Deflate => {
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
        Coding::Br => Ok(Box::new(BrotliDecoder::new(src, 4096))),
        Coding::Zstd => {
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
    }
}

/// A streaming decoder undoing one or more stacked `Content-Encoding` codings (`gzip`, `x-gzip`,
/// `deflate` (zlib or raw), `br`, `zstd`, ignoring `identity`, up to
/// [`MAX_LAYERS`](kage_http::coding::MAX_LAYERS) layers, decoded outermost-first per RFC 9110)
/// over `src`; gives `src` back when nothing applies or an unsupported layer is present.
/// A layer under the outermost reads at most [`MAX_DECODED_TOTAL`] bytes of the one above.
pub fn decoding_reader<'a>(
    coding: &str,
    src: Box<dyn Read + Send + 'a>,
) -> Result<Box<dyn Read + Send + 'a>, Box<dyn Read + Send + 'a>> {
    match codings(std::iter::once(coding.as_bytes())) {
        Ok(layers) if !layers.is_empty() => decoding_reader_of(&layers, src, MAX_DECODED_TOTAL),
        _ => Err(src),
    }
}

/// [`decoding_reader`] over already parsed `layers`; every layer under the outermost reads at
/// most `layer_cap` bytes of the layer above. An inner decoder can consume input without
/// producing any (empty deflate blocks, empty gzip members): uncapped, a small stacked body
/// would keep it busy on gigabytes from the layer above.
fn decoding_reader_of<'a>(
    layers: &Codings,
    mut src: Box<dyn Read + Send + 'a>,
    layer_cap: u64,
) -> Result<Box<dyn Read + Send + 'a>, Box<dyn Read + Send + 'a>> {
    // Content-Encoding lists codings in application order: undo outermost (last) first.
    for (i, &layer) in layers.as_slice().iter().rev().enumerate() {
        if i > 0 {
            src = Box::new(LayerCap {
                inner: src,
                left: layer_cap,
            });
        }
        src = match decoding_layer(layer, src) {
            Ok(s) => s,
            // Nothing applied yet: `src` is the body as stored.
            Err(s) if i == 0 => return Err(s),
            // A later layer failed: what is left is neither raw nor decoded, so reading fails
            // instead of passing it off as either.
            Err(_) => {
                return Ok(Box::new(FailedRead(format!(
                    "Content-Encoding layer {} could not be decoded",
                    layer.name()
                ))));
            }
        };
    }
    Ok(src)
}

/// The output of one decoded layer, failing once it passes `left` bytes.
struct LayerCap<'a> {
    inner: Box<dyn Read + Send + 'a>,
    left: u64,
}

impl Read for LayerCap<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            // At the cap: only the end of the layer is still fine.
            return match self.inner.read(&mut [0u8; 1])? {
                0 => Ok(0),
                _ => Err(io::Error::other(
                    "a stacked Content-Encoding layer decodes past its cap",
                )),
            };
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        self.left -= n as u64;
        Ok(n)
    }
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
    use std::assert_matches;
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

    #[test]
    fn encode_body_round_trips() {
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        for coding in ["gzip", "x-gzip", "deflate", "br", "zstd"] {
            for plain in [&b"hello, intercept"[..], &[][..], &big[..]] {
                let encoded =
                    encode_body(&[coding.as_bytes().to_vec()], plain).expect("a known coding");
                let mut h = Headers::new();
                h.set("Content-Encoding", coding);
                let decoded = if encoded.is_empty() {
                    Some(Vec::new())
                } else {
                    decode_body_exact(&h, &encoded, 1 << 20)
                        .ok()
                        .flatten()
                        .map(|d| d.body)
                };
                assert_eq!(
                    decoded.as_deref(),
                    Some(plain),
                    "{coding}, {} bytes",
                    plain.len()
                );
            }
        }
        assert_eq!(
            encode_body(&[b"identity".to_vec()], b"x"),
            Some(b"x".to_vec())
        );
        assert_eq!(encode_body(&[b"compress".to_vec()], b"x"), None);
        assert_eq!(brotli_stored(b""), [6], "the empty brotli stream");
    }

    const HTML: &str = "<html>\n  <body>user   admin:\tx7\n  end of dump</body>\n</html>";
    const CAP: usize = 4 << 20;

    fn gzip_body(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).expect("write");
        enc.finish().expect("finish")
    }

    fn zlib_body(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).expect("write");
        enc.finish().expect("finish")
    }

    fn raw_deflate_body(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).expect("write");
        enc.finish().expect("finish")
    }

    /// Headers with one `Content-Encoding` line per value.
    fn encoded(values: &[&str]) -> Headers {
        let mut h = Headers::new();
        for v in values {
            h.add("Content-Encoding", *v);
        }
        h
    }

    fn decoded(h: &Headers, raw: &[u8], limit: usize) -> Decoded {
        decode_body_exact(h, raw, limit)
            .expect("decodes")
            .expect("encoded")
    }

    #[test]
    fn decode_truncated_gzip_and_plain_as_gzip_fail() {
        let h = encoded(&["gzip"]);
        let raw = gzip_body(HTML.repeat(50).as_bytes());
        for cut in [5, raw.len() / 2, raw.len() - 1] {
            assert_matches!(
                decode_body_exact(&h, &raw[..cut], CAP),
                Err(DecodeError::Corrupt { coding: "gzip", .. }),
                "cut at {cut} should fail"
            );
        }
        assert_matches!(
            decode_body_exact(&h, HTML.as_bytes(), CAP),
            Err(DecodeError::Corrupt { coding: "gzip", .. })
        );
    }

    #[test]
    fn decode_identity_empty_and_no_header_are_not_encoded() {
        let raw = HTML.as_bytes();
        for values in [&[][..], &["identity"], &[" Identity "], &[""]] {
            assert_eq!(
                decode_body_exact(&encoded(values), raw, CAP).expect("ok"),
                None,
                "{values:?}"
            );
        }
        assert_eq!(
            decode_body_exact(&encoded(&["gzip"]), b"", CAP).expect("ok"),
            None
        );
        assert_eq!(
            decode_coding("gzip", b"", CAP).expect("ok"),
            Decoded {
                body: Vec::new(),
                truncated: false
            }
        );
        assert_eq!(
            content_coding([b"identity, gzip".as_slice()]).expect("ok"),
            Some("gzip")
        );
    }

    #[test]
    fn decode_unknown_and_stacked_encodings_fail() {
        let raw = gzip_body(HTML.as_bytes());
        assert_matches!(
            decode_body_exact(&encoded(&["compress"]), &raw, CAP),
            Err(DecodeError::Unsupported(ref c)) if c == "compress"
        );
        for values in [
            &["gzip, br"][..],
            &["gzip", "zstd"],
            &["gzip, gzip"],
            &["gzip", "deflate"],
        ] {
            assert_matches!(
                decode_body_exact(&encoded(values), &raw, CAP),
                Err(DecodeError::Stacked),
                "{values:?}"
            );
        }
        assert_matches!(
            decode_coding("compress", &raw, CAP),
            Err(DecodeError::Unsupported(ref c)) if c == "compress"
        );
    }

    /// `brotli.compress(b'{"unitCost":"8.88"}')` from the Python `brotli` package.
    const BR_UNIT_COST: [u8; 23] = [
        11, 9, 128, 123, 34, 117, 110, 105, 116, 67, 111, 115, 116, 34, 58, 34, 56, 46, 56, 56, 34,
        125, 3,
    ];

    #[test]
    fn decode_br_zstd_and_x_gzip() {
        let out = decoded(&encoded(&["br"]), &BR_UNIT_COST, CAP);
        assert!(!out.truncated);
        assert_eq!(out.body, br#"{"unitCost":"8.88"}"#);

        let zst = zstd::encode_all(HTML.as_bytes(), 3).expect("zstd");
        let zstd_head = encoded(&["zstd"]);
        let out = decoded(&zstd_head, &zst, CAP);
        assert!(!out.truncated);
        assert_eq!(out.body, HTML.as_bytes());
        assert_matches!(
            decode_body_exact(&zstd_head, &zst[..zst.len() - 2], CAP),
            Err(DecodeError::Corrupt { coding: "zstd", .. })
        );

        assert_eq!(
            content_coding([b"x-gzip".as_slice()]).expect("ok"),
            Some("gzip")
        );
        let out = decoded(&encoded(&["x-gzip"]), &gzip_body(HTML.as_bytes()), CAP);
        assert_eq!(out.body, HTML.as_bytes());

        assert_matches!(
            decode_body_exact(&encoded(&["br, gzip"]), &BR_UNIT_COST, CAP),
            Err(DecodeError::Stacked)
        );
    }

    #[test]
    fn decode_body_undoes_identity_and_stacked_layers() {
        let gz = gzip_body(HTML.as_bytes());
        assert_eq!(
            decode_body(&encoded(&["identity, gzip"]), &gz, CAP).as_deref(),
            Some(HTML.as_bytes())
        );
        let stacked = encode_body(&[b"gzip".to_vec(), b"br".to_vec()], b"stacked").expect("enc");
        assert_eq!(
            decode_body(&encoded(&["gzip, br"]), &stacked, CAP).as_deref(),
            Some(b"stacked".as_slice())
        );
    }

    #[test]
    fn decode_skips_a_range_not_starting_at_zero() {
        let gz = gzip_body(HTML.as_bytes());
        let ranged = |range: &str| {
            let mut h = encoded(&["gzip"]);
            h.add("Content-Range", range);
            h
        };
        assert!(range_slice(206, &ranged("bytes 100-199/1000")));
        assert!(!range_slice(206, &ranged("bytes 0-99/1000")));
        assert!(!range_slice(206, &encoded(&["gzip"])));
        // Only a 206 carries a range: on a 200 the header hides nothing.
        let fake = ranged("bytes 100-199/1000");
        assert!(!range_slice(200, &fake));
        assert_eq!(
            decode_body(&fake, &gz, CAP).as_deref(),
            Some(HTML.as_bytes())
        );
    }

    #[test]
    fn stacked_layers_stop_at_the_layer_cap() {
        // Raw deflate: 300 KB of empty stored blocks (no output at all), then "late".
        let mut inner = [0u8, 0, 0, 0xff, 0xff].repeat(60_000);
        inner.extend_from_slice(&[0x01, 0x04, 0x00, 0xfb, 0xff]);
        inner.extend_from_slice(b"late");
        let body = gzip_body(&inner);
        let h = encoded(&["deflate, gzip"]);
        // 300 KB of the gzip layer is past the 128 KiB a 1 KiB read allows the deflate layer.
        assert_eq!(decode_body(&h, &body, 1024), None);
        // A limit that covers the inner layer reaches the data.
        assert_eq!(
            decode_body(&h, &body, 1 << 20).as_deref(),
            Some(b"late".as_slice())
        );
    }

    #[test]
    fn decode_over_limit_and_at_limit() {
        const LIMIT: usize = 1000;
        let h = encoded(&["gzip"]);
        let plain = "0123456789".repeat(500);
        let out = decoded(&h, &gzip_body(plain.as_bytes()), LIMIT);
        assert!(out.truncated);
        assert_eq!(out.body, &plain.as_bytes()[..LIMIT]);

        let out = decoded(&h, &gzip_body(&plain.as_bytes()[..LIMIT]), LIMIT);
        assert!(!out.truncated);
        assert_eq!(out.body.len(), LIMIT);
    }

    #[test]
    fn decode_uppercase_header_and_deflate_variants() {
        let gz = gzip_body(HTML.as_bytes());
        let mut upper = Headers::new();
        upper.add("CONTENT-ENCODING", "GZIP");
        for h in [encoded(&["GZIP"]), upper] {
            let out = decoded(&h, &gz, CAP);
            assert!(!out.truncated);
            assert_eq!(out.body, HTML.as_bytes());
        }

        let deflate_head = encoded(&["deflate"]);
        for raw in [
            zlib_body(HTML.as_bytes()),
            raw_deflate_body(HTML.as_bytes()),
        ] {
            let out = decoded(&deflate_head, &raw, CAP);
            assert!(!out.truncated);
            assert_eq!(out.body, HTML.as_bytes());
            assert_matches!(
                decode_body_exact(&deflate_head, &raw[..raw.len() - 1], CAP),
                Err(DecodeError::Corrupt {
                    coding: "deflate",
                    ..
                })
            );
        }
    }
}

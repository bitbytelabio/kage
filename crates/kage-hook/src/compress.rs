//! Compression helpers of the script stdlib. Output is bounded; bad input throws.

use std::io::{self, Read, Write};

use flate2::Compression;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use rhai::{Blob, Dynamic, Engine};

use crate::engine::MAX_DATA_BYTES;
use crate::stdlib::{Fallible, with_bytes};

/// A helper core: the input bytes to the output, or a script error.
type Codec = fn(&[u8]) -> Fallible<Vec<u8>>;

pub(crate) fn register(engine: &mut Engine) {
    let helpers: [(&'static str, Codec); 9] = [
        ("gzip_compress", gzip_compress),
        ("gzip_decompress", gzip_decompress),
        ("zlib_compress", zlib_compress),
        ("zlib_decompress", zlib_decompress),
        ("deflate_compress", deflate_compress),
        ("deflate_decompress", deflate_decompress),
        ("zstd_compress", zstd_compress),
        ("zstd_decompress", zstd_decompress),
        ("brotli_decompress", brotli_decompress),
    ];
    for (name, f) in helpers {
        engine.register_fn(name, move |data: Dynamic| -> Fallible<Blob> {
            with_bytes(&data, name, f)?
        });
    }
}

/// Reads all of `reader`; throws when it yields more than `MAX_DATA_BYTES`.
fn read_bounded(reader: impl Read, func: &str) -> Fallible<Vec<u8>> {
    let mut out = Vec::new();
    let cap = u64::try_from(MAX_DATA_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    reader
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|e| format!("{func}: {e}"))?;
    if out.len() > MAX_DATA_BYTES {
        return Err(format!("{func}: output exceeds {MAX_DATA_BYTES} bytes").into());
    }
    Ok(out)
}

/// Writes `input` through `enc`, then finishes it.
fn encode<W: Write>(
    mut enc: W,
    input: &[u8],
    finish: impl FnOnce(W) -> io::Result<Vec<u8>>,
    func: &str,
) -> Fallible<Vec<u8>> {
    enc.write_all(input)
        .and_then(|()| finish(enc))
        .map_err(|e| format!("{func}: {e}").into())
}

/// Refuses compression when the active run forbids it (input carries a vault secret).
fn check_compress(func: &str) -> Fallible<()> {
    if crate::engine::no_compress() {
        return Err(format!("{func}: compressing a secret is not allowed").into());
    }
    Ok(())
}

fn gzip_compress(input: &[u8]) -> Fallible<Vec<u8>> {
    check_compress("gzip_compress")?;
    let enc = GzEncoder::new(Vec::new(), Compression::default());
    encode(enc, input, GzEncoder::finish, "gzip_compress")
}

pub(crate) fn gzip_decompress(input: &[u8]) -> Fallible<Vec<u8>> {
    read_bounded(MultiGzDecoder::new(input), "gzip_decompress")
}

fn zlib_compress(input: &[u8]) -> Fallible<Vec<u8>> {
    check_compress("zlib_compress")?;
    let enc = ZlibEncoder::new(Vec::new(), Compression::default());
    encode(enc, input, ZlibEncoder::finish, "zlib_compress")
}

pub(crate) fn zlib_decompress(input: &[u8]) -> Fallible<Vec<u8>> {
    read_bounded(ZlibDecoder::new(input), "zlib_decompress")
}

fn deflate_compress(input: &[u8]) -> Fallible<Vec<u8>> {
    check_compress("deflate_compress")?;
    let enc = DeflateEncoder::new(Vec::new(), Compression::default());
    encode(enc, input, DeflateEncoder::finish, "deflate_compress")
}

pub(crate) fn deflate_decompress(input: &[u8]) -> Fallible<Vec<u8>> {
    read_bounded(DeflateDecoder::new(input), "deflate_decompress")
}

fn zstd_compress(input: &[u8]) -> Fallible<Vec<u8>> {
    check_compress("zstd_compress")?;
    zstd::stream::encode_all(input, 3).map_err(|e| format!("zstd_compress: {e}").into())
}

/// Largest zstd window a frame may ask for (8 MiB, RFC 9659's HTTP limit).
const ZSTD_WINDOW_LOG_MAX: u32 = 23;

fn zstd_decompress(input: &[u8]) -> Fallible<Vec<u8>> {
    let mut dec =
        zstd::stream::read::Decoder::new(input).map_err(|e| format!("zstd_decompress: {e}"))?;
    dec.window_log_max(ZSTD_WINDOW_LOG_MAX)
        .map_err(|e| format!("zstd_decompress: {e}"))?;
    read_bounded(dec, "zstd_decompress")
}

fn brotli_decompress(input: &[u8]) -> Fallible<Vec<u8>> {
    read_bounded(
        brotli_decompressor::Decompressor::new(input, 4096),
        "brotli_decompress",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zstd_refuses_huge_windows() {
        let mut e = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        e.set_parameter(zstd::stream::raw::CParameter::WindowLog(24))
            .unwrap();
        e.include_contentsize(false).unwrap();
        e.write_all(&[b'a'; 1024]).unwrap();
        let f = e.finish().unwrap();
        let err = zstd_decompress(&f).unwrap_err().to_string();
        assert!(err.contains("zstd_decompress:"), "{err}");
        assert_eq!(
            zstd_decompress(&zstd_compress(b"hi").unwrap()).unwrap(),
            b"hi"
        );
    }
}

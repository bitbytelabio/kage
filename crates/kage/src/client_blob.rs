//! The same-host `BlobRef` fast path: decompress the stored blob file locally.

use std::io::{self, Read};

use kage_rpc::v1::BlobRef;

/// Reads the plaintext range a `BlobRef` names, undoing its content encoding when set.
pub(crate) fn read_local(r: &BlobRef) -> io::Result<Vec<u8>> {
    let f = std::fs::File::open(&r.path)?;
    let plain: Box<dyn Read> = match r.compression.as_str() {
        "zstd" => Box::new(zstd::stream::Decoder::new(f)?),
        _ => Box::new(f),
    };
    let mut reader: Box<dyn Read> = match r.content_encoding.trim().to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => Box::new(flate2::read::MultiGzDecoder::new(plain)),
        "deflate" => Box::new(flate2::read::ZlibDecoder::new(plain)),
        "br" => Box::new(brotli_decompressor::Decompressor::new(plain, 4096)),
        _ => plain,
    };
    io::copy(&mut reader.by_ref().take(r.offset), &mut io::sink())?;
    let mut out = Vec::new();
    if r.len == 0 {
        reader.read_to_end(&mut out)?;
    } else {
        reader.take(r.len).read_to_end(&mut out)?;
    }
    Ok(out)
}

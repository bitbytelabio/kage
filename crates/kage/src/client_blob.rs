//! The same-host `BlobRef` fast path: decompress the stored blob file locally.

use std::io::{self, Read};

use kage_rpc::v1::BlobRef;

/// Reads the plaintext range a `BlobRef` names, undoing its content encoding when set.
pub(crate) fn read_local(r: &BlobRef) -> io::Result<Vec<u8>> {
    let f = std::fs::File::open(&r.path)?;
    let plain: Box<dyn Read + Send> = match r.compression.as_str() {
        "zstd" => Box::new(zstd::stream::Decoder::new(f)?),
        _ => Box::new(f),
    };
    let coding = r.content_encoding.trim().to_ascii_lowercase();
    let mut reader = match kage_proxy::decoding_reader(&coding, plain) {
        Ok(decoded) => decoded,
        Err(plain) => plain,
    };
    if r.offset > kage_proxy::MAX_DECODED_TOTAL {
        return Err(io::Error::other("offset exceeds 512 MiB"));
    }
    let (_, len) = kage_proxy::clamp_range(r.offset, r.len);
    io::copy(&mut reader.by_ref().take(r.offset), &mut io::sink())?;
    let mut out = Vec::new();
    // A decompression bomb cannot exhaust memory: at most 512 MiB decode.
    if r.len == 0 {
        reader
            .take(kage_proxy::MAX_DECODED_TOTAL + 1)
            .read_to_end(&mut out)?;
        if out.len() as u64 > kage_proxy::MAX_DECODED_TOTAL {
            return Err(io::Error::other("decoded body exceeds 512 MiB"));
        }
    } else {
        reader.take(len).read_to_end(&mut out)?;
    }
    Ok(out)
}

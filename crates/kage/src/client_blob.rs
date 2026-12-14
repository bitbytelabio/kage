//! The same-host `BlobRef` fast path: decompress the stored blob file locally.

use std::io::{self, Read};

use kage_rpc::v1::BlobRef;

/// Reads the plaintext range a `BlobRef` names, undoing its content encoding when set.
pub(crate) fn read_local(r: &BlobRef) -> io::Result<Vec<u8>> {
    read_local_with_cap(r, kage_proxy::MAX_DECODED_TOTAL)
}

fn read_local_with_cap(r: &BlobRef, cap: u64) -> io::Result<Vec<u8>> {
    if r.offset > cap {
        return Err(io::Error::other("offset exceeds 512 MiB"));
    }
    let room = cap - r.offset;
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
    if room == 0 {
        return Ok(Vec::new());
    }
    io::copy(&mut reader.by_ref().take(r.offset), &mut io::sink())?;
    let mut out = Vec::new();
    // A decompression bomb cannot exhaust memory: at most `cap` bytes total decode.
    if r.len == 0 {
        reader.take(room.saturating_add(1)).read_to_end(&mut out)?;
        if out.len() as u64 > room {
            return Err(io::Error::other("decoded body exceeds 512 MiB"));
        }
    } else {
        reader.take(r.len.min(room)).read_to_end(&mut out)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(path: &std::path::Path, offset: u64, len: u64) -> BlobRef {
        BlobRef {
            path: path.display().to_string(),
            offset,
            len,
            ..BlobRef::default()
        }
    }

    #[test]
    fn read_local_with_cap_enforces_exact_cap_and_offset_edge() {
        let dir = std::env::temp_dir().join(format!("kage-blob-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f16 = dir.join("16.bin");
        let f32 = dir.join("32.bin");
        let data16: Vec<u8> = (0u8..16).collect();
        let data32: Vec<u8> = (0u8..32).collect();
        std::fs::write(&f16, &data16).unwrap();
        std::fs::write(&f32, &data32).unwrap();

        // offset > cap errors immediately.
        let err = read_local_with_cap(&blob(&f32, 17, 0), 16).unwrap_err();
        assert!(err.to_string().contains("offset exceeds"), "{err}");

        // offset == cap with len == 0 (clamped range at cap) returns 0 bytes, never reading past cap.
        assert_eq!(
            read_local_with_cap(&blob(&f32, 16, 0), 16).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            read_local_with_cap(&blob(&f32, 16, 5), 16).unwrap(),
            Vec::<u8>::new()
        );

        // offset = 0, len = 0 succeeds at exact cap and errors above cap.
        assert_eq!(read_local_with_cap(&blob(&f16, 0, 0), 16).unwrap(), data16);
        let err = read_local_with_cap(&blob(&f32, 0, 0), 16).unwrap_err();
        assert!(err.to_string().contains("decoded body exceeds"), "{err}");

        // offset > 0, len = 0 uses remaining room (never reads past cap + 1).
        assert_eq!(
            read_local_with_cap(&blob(&f16, 10, 0), 16).unwrap(),
            &data16[10..16]
        );
        let err = read_local_with_cap(&blob(&f32, 10, 0), 16).unwrap_err();
        assert!(err.to_string().contains("decoded body exceeds"), "{err}");

        // offset > 0, len > 0 clamps to remaining room.
        assert_eq!(
            read_local_with_cap(&blob(&f32, 10, 10), 16).unwrap(),
            &data32[10..16]
        );
        assert_eq!(
            read_local_with_cap(&blob(&f32, 4, 5), 16).unwrap(),
            &data32[4..9]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

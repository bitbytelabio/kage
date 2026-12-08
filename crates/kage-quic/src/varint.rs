//! QUIC variable-length integers (RFC 9000 §16), shared by transport parameters and HTTP/3.

/// Largest encodable value (2^62 - 1).
pub const MAX: u64 = (1 << 62) - 1;

/// Encoded size of `v` in bytes.
pub fn len(v: u64) -> usize {
    match v {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

/// Appends `v` in its shortest encoding. Values above [`MAX`] are clamped to it.
pub fn put(buf: &mut Vec<u8>, v: u64) {
    let v = v.min(MAX);
    match len(v) {
        1 => buf.push(v as u8),
        2 => buf.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes()),
        4 => buf.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes()),
        _ => buf.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Decodes one varint from the front of `buf` and advances it; `None` when truncated.
pub fn take(buf: &mut &[u8]) -> Option<u64> {
    let (v, n) = peek(buf)?;
    *buf = &buf[n..];
    Some(v)
}

/// Decodes one varint from the front of `buf` without consuming it: `(value, encoded length)`.
pub fn peek(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let n = 1usize << (first >> 6);
    let bytes = buf.get(..n)?;
    let mut v = u64::from(first & 0x3f);
    for b in &bytes[1..] {
        v = (v << 8) | u64::from(*b);
    }
    Some((v, n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9000_examples() {
        for (hex_in, v) in [
            ("c2197c5eff14e88c", 151_288_809_941_952_652u64),
            ("9d7f3e7d", 494_878_333),
            ("7bbd", 15_293),
            ("25", 37),
        ] {
            let raw: Vec<u8> = (0..hex_in.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex_in[i..i + 2], 16).unwrap())
                .collect();
            let mut s = &raw[..];
            assert_eq!(take(&mut s), Some(v));
            assert!(s.is_empty());
            let mut out = Vec::new();
            put(&mut out, v);
            assert_eq!(out, raw);
        }
        assert_eq!(peek(&[0x40]), None);
    }
}

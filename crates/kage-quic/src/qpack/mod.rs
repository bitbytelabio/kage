//! QPACK (RFC 9204): a stateless encoder (static table and literals only) and a full decoder
//! with dynamic table, blocked streams and decoder-stream acknowledgments.

pub mod decoder;
pub mod encoder;
pub mod huffman;
mod insert_count;
pub mod static_table;

pub use decoder::{DecodeError, DecodedSection, Decoder};
pub use encoder::{encode_fields, encode_literal};

/// Appends an HPACK-style prefixed integer: `flags` holds the bits above the `prefix`-bit field.
pub(crate) fn put_int(out: &mut Vec<u8>, flags: u8, prefix: u8, mut v: u64) {
    let max = (1u64 << prefix) - 1;
    if v < max {
        out.push(flags | v as u8);
        return;
    }
    out.push(flags | max as u8);
    v -= max;
    while v >= 128 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IntError {
    NeedMore,
    Overflow,
}

/// Reads a prefixed integer from `buf[*pos..]`, distinguishing truncation from overflow.
pub(crate) fn take_int_res(buf: &[u8], pos: &mut usize, prefix: u8) -> Result<u64, IntError> {
    let max = (1u64 << prefix) - 1;
    let first = *buf.get(*pos).ok_or(IntError::NeedMore)?;
    let mut v = u64::from(first) & max;
    *pos += 1;
    if v < max {
        return Ok(v);
    }
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos).ok_or(IntError::NeedMore)?;
        *pos += 1;
        let term = u64::from(b & 0x7f)
            .checked_shl(shift)
            .ok_or(IntError::Overflow)?;
        v = v.checked_add(term).ok_or(IntError::Overflow)?;
        if b & 0x80 == 0 {
            return Ok(v);
        }
        shift += 7;
        if shift > 62 {
            return Err(IntError::Overflow);
        }
    }
}

/// Reads a prefixed integer from `buf[*pos..]`; `None` when truncated or overflowing.
pub(crate) fn take_int(buf: &[u8], pos: &mut usize, prefix: u8) -> Option<u64> {
    take_int_res(buf, pos, prefix).ok()
}

/// Appends a string literal whose length uses a `prefix`-bit integer with the Huffman flag just
/// above it; `flags` holds the bits above that.
pub(crate) fn put_string(out: &mut Vec<u8>, flags: u8, prefix: u8, s: &[u8], huffman: bool) {
    if huffman && huffman::encoded_len(s) < s.len() {
        let enc = huffman::encode(s);
        put_int(out, flags | (1 << prefix), prefix, enc.len() as u64);
        out.extend_from_slice(&enc);
    } else {
        put_int(out, flags, prefix, s.len() as u64);
        out.extend_from_slice(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixed_ints() {
        for (prefix, v) in [(5u8, 10u64), (5, 1337), (8, 42), (3, 7), (6, 1 << 40)] {
            let mut out = Vec::new();
            put_int(&mut out, 0, prefix, v);
            let mut pos = 0;
            assert_eq!(take_int(&out, &mut pos, prefix), Some(v));
            assert_eq!(pos, out.len());
        }
        let mut out = Vec::new();
        put_int(&mut out, 0, 5, 1337);
        assert_eq!(out, [0x1f, 0x9a, 0x0a]); // RFC 7541 C.1.2
    }
}

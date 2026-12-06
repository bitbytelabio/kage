//! Latin-1 conversions: upstream reads and writes requests and responses as ISO-8859-1, so
//! text scripts see maps byte for byte onto the wire.

/// Maps each byte to the char of the same code point.
pub(crate) fn latin1_decode(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

/// Writes a char `<= U+00FF` as one byte and any other char as its UTF-8 bytes, so text read
/// with [`latin1_decode`] round-trips and Unicode typed in a script goes out as UTF-8.
pub(crate) fn wire_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    push_wire(&mut out, text);
    out
}

/// Appends `text` to `out` encoded as [`wire_bytes`] does.
pub(crate) fn push_wire(out: &mut Vec<u8>, text: &str) {
    if text.is_ascii() {
        out.extend_from_slice(text.as_bytes());
        return;
    }
    for c in text.chars() {
        match u8::try_from(u32::from(c)) {
            Ok(b) => out.push(b),
            Err(_) => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
}

/// Position of the first occurrence of `needle` in `haystack`.
pub(crate) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latin1_round_trips_every_byte() {
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(wire_bytes(&latin1_decode(&all)), all);
    }

    #[test]
    fn unicode_goes_out_as_utf8() {
        assert_eq!(wire_bytes("é€"), [0xe9, 0xe2, 0x82, 0xac]);
    }
}

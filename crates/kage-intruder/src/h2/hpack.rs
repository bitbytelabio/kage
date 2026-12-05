//! A stateless HPACK encoder: every field is a "Literal Header Field without Indexing — New
//! Name" with non-Huffman strings, so pre-encoded blocks never depend on a dynamic table.

/// Appends `value` as an HPACK integer with a 7-bit prefix (RFC 7541 section 5.1).
fn integer(mut value: usize, out: &mut Vec<u8>) {
    const MAX: usize = 127;
    if value < MAX {
        out.push(value as u8);
        return;
    }
    out.push(MAX as u8);
    value -= MAX;
    while value >= 128 {
        out.push((value % 128) as u8 | 0x80);
        value /= 128;
    }
    out.push(value as u8);
}

pub(crate) fn encode<N: AsRef<[u8]>, V: AsRef<[u8]>>(headers: &[(N, V)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in headers {
        let (name, value) = (name.as_ref(), value.as_ref());
        out.push(0x00);
        integer(name.len(), &mut out);
        out.extend_from_slice(name);
        integer(value.len(), &mut out);
        out.extend_from_slice(value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_with_loona() {
        let long = vec![b'v'; 300];
        let headers: Vec<(&[u8], &[u8])> =
            vec![(b":method", b"GET"), (b":path", b"/x"), (b"x-long", &long)];
        let block = encode(&headers);
        let decoded = loona_hpack::Decoder::new()
            .decode(&block)
            .expect("valid block");
        let expected: Vec<(Vec<u8>, Vec<u8>)> = headers
            .iter()
            .map(|(n, v)| (n.to_vec(), v.to_vec()))
            .collect();
        assert_eq!(decoded, expected);
    }
}

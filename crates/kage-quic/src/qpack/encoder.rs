//! Stateless QPACK field-section encoder: never inserts into the dynamic table, so the
//! Required Insert Count is always 0 and no encoder stream traffic is needed.

use super::{put_int, put_string, static_table};

/// Encodes a field section using static-table references where they match exactly or by name,
/// and literals otherwise. Strings are Huffman-coded when `huffman` and it is shorter.
pub fn encode_fields(fields: &[(Vec<u8>, Vec<u8>)], huffman: bool) -> Vec<u8> {
    let mut out = vec![0x00, 0x00];
    for (name, value) in fields {
        if let Some(idx) = static_table::find(name, value) {
            // Indexed field line, static (T=1).
            put_int(&mut out, 0b1100_0000, 6, idx as u64);
        } else if let Some(idx) = static_table::find_name(name) {
            // Literal with static name reference (N=0, T=1).
            put_int(&mut out, 0b0101_0000, 4, idx as u64);
            put_string(&mut out, 0, 7, value, huffman);
        } else {
            literal_literal(&mut out, name, value, huffman);
        }
    }
    out
}

/// Encodes every field as a literal with a literal name, byte-for-byte (no Huffman, no case
/// change, no table references): the Repeater/Intruder raw wire form.
pub fn encode_literal(fields: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0x00, 0x00];
    for (name, value) in fields {
        literal_literal(&mut out, name, value, false);
    }
    out
}

fn literal_literal(out: &mut Vec<u8>, name: &[u8], value: &[u8], huffman: bool) {
    put_string(out, 0b0010_0000, 3, name, huffman);
    put_string(out, 0, 7, value, huffman);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(n: &str, v: &str) -> (Vec<u8>, Vec<u8>) {
        (n.as_bytes().to_vec(), v.as_bytes().to_vec())
    }

    #[test]
    fn literal_is_byte_exact() {
        // ":method" is 7 bytes, which fills the 3-bit name-length prefix (0x27 0x00).
        let out = encode_literal(&[f(":method", "GET"), f("X-A", "1")]);
        assert_eq!(
            hex::encode(out),
            "000027003a6d6574686f640347455423582d410131"
        );
    }

    #[test]
    fn static_references() {
        let out = encode_fields(
            &[f(":method", "GET"), f(":path", "/x"), f("x-y", "z")],
            false,
        );
        // 0xd1 = indexed static 17; 0x51 = name ref static 1 (:path); then literal-literal.
        assert_eq!(hex::encode(out), "0000d151022f7823782d79017a");
    }
}

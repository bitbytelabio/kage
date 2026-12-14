//! Byte views of a message body and their edited forms: a hex dump with offsets and ASCII,
//! bare hex pairs, and control characters made visible.

/// `bytes` as canonical `hexdump -C` lines: offset, two groups of 8 hex bytes, `|ASCII|`
/// (`.` if not printable).
pub fn hexdump(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() / 16 * 80 + 80);
    for (line, chunk) in bytes.chunks(16).enumerate() {
        if line > 0 {
            out.push('\n');
        }
        out.push_str(&format!("{:08x}  ", line * 16));
        let mut hex = String::with_capacity(48);
        for (i, b) in chunk.iter().enumerate() {
            if i == 8 {
                hex.push(' ');
            }
            if i > 0 {
                hex.push(' ');
            }
            hex.push_str(&format!("{b:02x}"));
        }
        out.push_str(&format!("{hex:<48}  |"));
        out.extend(chunk.iter().map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            }
        }));
        out.push('|');
    }
    out
}

/// The bytes of a [`hexdump`] (as edited): strips an optional leading `>=4` hex-digit offset
/// and trailing `|ASCII|` preview (or legacy double-space ASCII column), then parses every
/// two-hex-digit token; `Err` holds the first line (1-based) with an invalid token.
pub fn parse_hexdump(text: &str) -> Result<Vec<u8>, usize> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let hex_prefix = trimmed.bytes().take_while(u8::is_ascii_hexdigit).count();
        let (had_offset, mut rest) = if hex_prefix >= 4 && trimmed[hex_prefix..].starts_with("  ") {
            (true, &trimmed[hex_prefix..])
        } else {
            (false, trimmed)
        };
        if let Some(i) = rest.find("  |").or_else(|| rest.find(" |")) {
            rest = &rest[..i];
        } else if had_offset {
            let body = rest.trim_start();
            rest = if let Some(i) = body.find("   ") {
                &body[..i]
            } else if let Some(first) = body.find("  ")
                && let Some(second) = body[first + 2..].find("  ")
            {
                &body[..first + 2 + second]
            } else {
                body
            };
        }
        for token in rest.split_whitespace() {
            let byte = (token.len() == 2)
                .then(|| u8::from_str_radix(token, 16).ok())
                .flatten()
                .ok_or(n + 1)?;
            out.push(byte);
        }
    }
    Ok(out)
}

/// `bytes` as space-separated hex pairs, 16 per line (the editable Hex view).
pub fn hex_pairs(bytes: &[u8]) -> String {
    bytes
        .chunks(16)
        .map(|line| {
            line.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The bytes of edited hex pairs (whitespace ignored); an error naming the first bad digit
/// (0-based byte index) or an odd digit count.
pub fn parse_hex_pairs(text: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if let Some(at) = digits.iter().position(|b| !b.is_ascii_hexdigit()) {
        return Err(format!("hex: invalid digit at byte {}", at / 2));
    }
    if digits.len() % 2 == 1 {
        return Err("hex: odd number of digits".to_owned());
    }
    Ok(digits
        .chunks(2)
        .map(|p| {
            let v = |c: u8| char::from(c).to_digit(16).unwrap_or(0) as u8;
            v(p[0]) << 4 | v(p[1])
        })
        .collect())
}

/// Control characters as visible symbols: `\r` → `␍`, `\n` → `␊` (then the line break),
/// other C0 controls but tab as their Control Pictures, DEL → `␡`.
pub fn visible_controls(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + s.len() / 8);
    for c in s.chars() {
        match c {
            '\r' => out.push('␍'),
            '\n' => out.push_str("␊\n"),
            '\t' => out.push('\t'),
            '\u{7f}' => out.push('␡'),
            c if (c as u32) < 0x20 => {
                out.push(char::from_u32(0x2400 + c as u32).unwrap_or('?'));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hexdump_lines() {
        let dump = hexdump(b"0123456789abcdef\n");
        let lines: Vec<_> = dump.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            "00000000  30 31 32 33 34 35 36 37  38 39 61 62 63 64 65 66  |0123456789abcdef|"
        );
        assert_eq!(lines[1], format!("00000010  0a{}  |.|", " ".repeat(46)));
        assert_eq!(hexdump(b""), "");
    }

    #[test]
    fn hexdump_round_trips() {
        for n in [0usize, 15, 16, 17, 300] {
            let bytes: Vec<u8> = (0..n).map(|i| (i * 37 % 256) as u8).collect();
            assert_eq!(parse_hexdump(&hexdump(&bytes)), Ok(bytes), "{n} bytes");
        }
        assert_eq!(parse_hexdump("00000000  0g"), Err(1));
    }

    #[test]
    fn parse_hexdump_handles_edits_and_offsetless_lines() {
        // Deleting a byte on a line whose ASCII preview looks like hex (`ab`) must not parse `ab`.
        let edited_delete = format!("00000000  61{}  |ab|", " ".repeat(46));
        assert_eq!(parse_hexdump(&edited_delete), Ok(vec![0x61]));
        assert_eq!(parse_hexdump("00000000  61  |ab|"), Ok(vec![0x61]));
        assert_eq!(parse_hexdump("00000000  |ab|"), Ok(vec![]));

        // Inserting a 17th byte onto a full 16-byte line must not truncate past column 58.
        let line17 =
            "00000000  30 31 32 33 34 35 36 37  38 39 61 62 63 64 65 66 ff  |0123456789abcdef|";
        let mut expected = b"0123456789abcdef".to_vec();
        expected.push(0xff);
        assert_eq!(parse_hexdump(line17), Ok(expected));

        // Offset-less hex input is accepted verbatim.
        assert_eq!(parse_hexdump("ff 00"), Ok(vec![0xff, 0x00]));
        assert_eq!(
            parse_hexdump("de ad be ef\n01 02"),
            Ok(vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02])
        );

        // ASCII preview containing `"  |"` itself still strips at the opening preview pipe.
        assert_eq!(parse_hexdump(&hexdump(b"  |")), Ok(b"  |".to_vec()));

        // Legacy (un-piped) hexdump lines still parse cleanly.
        let legacy16 =
            "00000000  30 31 32 33 34 35 36 37  38 39 61 62 63 64 65 66  0123456789abcdef";
        assert_eq!(parse_hexdump(legacy16), Ok(b"0123456789abcdef".to_vec()));
        let legacy_short = format!("00000000  61{}  ab", " ".repeat(46));
        assert_eq!(parse_hexdump(&legacy_short), Ok(vec![0x61]));
    }

    #[test]
    fn hex_edits_parse_or_say_why_not() {
        let text = "GET / HTTP/1.1\r\n\r\n";
        assert_eq!(
            parse_hex_pairs(&hex_pairs(text.as_bytes())).expect("round trip"),
            text.as_bytes()
        );
        assert!(hex_pairs(&[0; 17]).lines().count() == 2, "16 bytes a line");
        assert_eq!(parse_hex_pairs(" 41\n4 2 ").expect("spaces ignored"), b"AB");
        assert_eq!(
            parse_hex_pairs("41 4g").unwrap_err(),
            "hex: invalid digit at byte 1"
        );
        assert_eq!(
            parse_hex_pairs("414").unwrap_err(),
            "hex: odd number of digits"
        );
    }

    #[test]
    fn control_characters_show() {
        assert_eq!(visible_controls("a\r\nb\x00"), "a␍␊\nb␀");
        assert_eq!(visible_controls("\t\x7f\x1b"), "\t␡␛");
    }
}

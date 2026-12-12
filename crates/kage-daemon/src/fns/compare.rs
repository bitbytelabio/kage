//! `compare.text`: the comparer over two pasted texts or byte strings (`diff` compares
//! recorded exchanges).

use std::borrow::Cow;
use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kage_diff::text::{Unit, text_diff};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::json;

use super::blocking;
use crate::daemon::Cx;

/// Bytes each side may hold.
const MAX_INPUT: usize = 1 << 20;
/// Hunks kept.
const MAX_HUNKS: usize = 200;

/// One line per 16 bytes: the offset, then the bytes as lowercase hex.
fn hex_lines(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3 + bytes.len() / 16 * 11);
    for (n, chunk) in bytes.chunks(16).enumerate() {
        if n > 0 {
            out.push('\n');
        }
        let _ = write!(out, "{:08x} ", n * 16);
        for b in chunk {
            let _ = write!(out, " {b:02x}");
        }
    }
    out
}

/// Side `k` as bytes, base64-decoded with `b64`.
fn side(a: &Args<'_>, k: &str, b64: bool) -> Result<Vec<u8>, CallError> {
    let raw = a.str(k).unwrap_or_default();
    let bytes = if b64 {
        STANDARD
            .decode(raw.trim())
            .map_err(|e| CallError::usage(format!("{k} is not base64: {e}")))?
    } else {
        raw.into_bytes()
    };
    if bytes.len() > MAX_INPUT {
        return Err(CallError::usage(format!("{k} over 1 MiB")));
    }
    Ok(bytes)
}

pub(crate) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("compare.text", Effect::Reads)
            .doc("Diffs two texts (≤ 1 MiB each): by line (unified hunks), word (inline [-removed-]{+added+}) or byte (line diff of 16-byte hex lines). Returns equal, ratio (similarity 0..1), hunks (≤ 200), truncated, a_len and b_len (bytes).")
            .arg("a", "string", "the first text (base64 with b64)")
            .arg("b", "string", "the second text (base64 with b64)")
            .returns("map")
            .opts(&[
                ("unit", "string", "line (default), word or byte"),
                ("context", "int", "unchanged lines around each change (default 3, ≤ 100)"),
                ("b64", "bool", "a and b are base64"),
            ])
            .enum_values("unit", &["line", "word", "byte"]),
        |cx: Cx, v| {
            // A 1 MiB word diff takes a while: off the async workers.
            blocking(cx, move |_cx| {
                let a = Args::new("compare.text", &v);
                let b64 = a.bool("b64")?;
                let (x, y) = (side(&a, "a", b64)?, side(&a, "b", b64)?);
                let context = usize::try_from(a.i64_or("context", 3)?.clamp(0, 100)).unwrap_or(3);
                let (unit, x_text, y_text): (_, Cow<'_, str>, Cow<'_, str>) =
                    match a.str_or("unit", "line").as_str() {
                        "byte" => (Unit::Line, hex_lines(&x).into(), hex_lines(&y).into()),
                        u => (
                            if u == "word" { Unit::Word } else { Unit::Line },
                            String::from_utf8_lossy(&x),
                            String::from_utf8_lossy(&y),
                        ),
                    };
                let td = text_diff(&x_text, &y_text, unit, context, MAX_HUNKS);
                let mut out = serde_json::to_value(&td).map_err(|e| CallError::runtime(e.to_string()))?;
                out["a_len"] = json!(x.len());
                out["b_len"] = json!(y.len());
                Ok(out)
            })
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_hex_lines_wrap_every_16_bytes() {
        assert_eq!(hex_lines(b"ABC"), "00000000  41 42 43");
        assert_eq!(hex_lines(b""), "");
        let two = hex_lines(&[0xffu8; 17]);
        let lines: Vec<&str> = two.lines().collect();
        assert_eq!(lines.len(), 2, "{two}");
        assert_eq!(lines[1], "00000010  ff");
    }
}

//! `compare.text`: the comparer over two pasted texts or byte strings (`diff` compares
//! recorded exchanges).

use std::borrow::Cow;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kage_diff::text::{Ignore, TextDiff, Unit, bytes_diff, text_diff};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::json;

use super::blocking;
use crate::daemon::Cx;

/// Bytes each side may hold.
const MAX_INPUT: usize = 1 << 20;
/// Hunks kept.
const MAX_HUNKS: usize = 200;

/// Side `k` as bytes, base64-decoded with `b64`.
fn side(a: &Args<'_>, k: &str, b64: bool) -> Result<Vec<u8>, CallError> {
    let raw = a.str(k).unwrap_or_default();
    let bytes = if b64 {
        STANDARD.decode(raw.trim()).map_err(|e| {
            CallError::usage(format!("{k} is not base64: {e}"))
                .with_hint("pass valid base64 or drop b64=true")
        })?
    } else {
        raw.into_bytes()
    };
    if bytes.len() > MAX_INPUT {
        return Err(CallError::usage(format!("{k} over 1 MiB"))
            .with_hint("trim each side to at most 1 MiB (1048576 bytes)"));
    }
    Ok(bytes)
}

/// Diffs `x` and `y` by `unit` (`line`, `word`, `byte`) after `ignore`; line and word modes
/// reject invalid UTF-8 rather than diffing lossy text.
fn diff_sides(
    x: &[u8],
    y: &[u8],
    unit: &str,
    ignore: Ignore,
    context: usize,
) -> Result<TextDiff, CallError> {
    let utf8_err = || {
        CallError::usage("input is not valid UTF-8; use unit=byte for binary data")
            .with_hint("unit: \"byte\"")
    };
    match unit {
        "byte" if ignore.any() => Err(CallError::usage("ignore options do not apply to unit=byte")
            .with_hint("drop ignore_ws/ignore_case/ignore_headers, or use unit: \"line\"")),
        "byte" => Ok(bytes_diff(x, y, context, MAX_HUNKS)),
        u => {
            let xs = std::str::from_utf8(x).map_err(|_| utf8_err())?;
            let ys = std::str::from_utf8(y).map_err(|_| utf8_err())?;
            Ok(text_diff(
                &ignore.apply(Cow::Borrowed(xs)),
                &ignore.apply(Cow::Borrowed(ys)),
                if u == "word" { Unit::Word } else { Unit::Line },
                context,
                MAX_HUNKS,
            ))
        }
    }
}

pub(crate) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("compare.text", Effect::Reads)
            .doc("Diffs two texts (≤ 1 MiB each) by line, word or byte. Returns {equal, ratio (0..1), hunks (≤ 200), truncated, a_len, b_len}; line emits unified hunks, word inline [-removed-]{+added+}, and byte diffs 16-byte hex lines. ignore_* options show normalized text.")
            .example(r#"compare.text("a\nb\n", "a\nc\n", #{unit: "word"}).hunks"#)
            .arg("a", "string", "first text (or base64 with b64=true)")
            .arg("b", "string", "second text (or base64 with b64=true)")
            .returns("map")
            .opts(&[
                ("unit", "string", "line (default), word or byte"),
                ("context", "int", "unchanged lines around each change (default 3, range 0-100)"),
                ("b64", "bool", "decode a and b as base64 (default false)"),
                ("ignore_ws", "bool", "collapse spaces/tabs and trim line ends (default false)"),
                ("ignore_case", "bool", "lowercase both sides (default false)"),
                ("ignore_headers", "bool", "drop through the first blank line, CRLF or LF (default false)"),
            ])
            .enum_values("unit", &["line", "word", "byte"]),
        |cx: Cx, v| {
            // A 1 MiB word diff takes a while: off the async workers.
            blocking(cx, move |_cx| {
                let a = Args::new("compare.text", &v);
                let b64 = a.bool("b64")?;
                let (x, y) = (side(&a, "a", b64)?, side(&a, "b", b64)?);
                let context = usize::try_from(a.i64_or("context", 3)?.clamp(0, 100)).unwrap_or(3);
                let ignore = Ignore {
                    ws: a.bool("ignore_ws")?,
                    case: a.bool("ignore_case")?,
                    headers: a.bool("ignore_headers")?,
                };
                let td = diff_sides(&x, &y, &a.str_or("unit", "line"), ignore, context)?;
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
    fn line_and_word_modes_reject_invalid_utf8_with_byte_hint() {
        for mode in ["line", "word"] {
            for (a, b) in [
                (&b"\x80"[..], &b"\xff"[..]),
                (&b"hello"[..], &b"\xff"[..]),
                (&b"\x80"[..], &b"hello"[..]),
            ] {
                let err = diff_sides(a, b, mode, Ignore::default(), 3)
                    .expect_err("invalid UTF-8 must be rejected");
                assert_eq!(err.code, "usage");
                assert_eq!(
                    err.message,
                    "input is not valid UTF-8; use unit=byte for binary data"
                );
                assert_eq!(err.hint, "unit: \"byte\"");
            }
        }
        let td = diff_sides(b"\x80", b"\xff", "byte", Ignore::default(), 3).expect("byte mode");
        assert!(!td.equal, "distinct binary bytes must not compare equal");

        let td = diff_sides(b"hello", b"hello", "line", Ignore::default(), 3).expect("valid utf8");
        assert!(td.equal);

        let ws = Ignore {
            ws: true,
            ..Ignore::default()
        };
        let err = diff_sides(b"\x80", b"\xff", "byte", ws, 3)
            .expect_err("ignore options rejected for byte");
        assert_eq!(err.code, "usage");
    }
}

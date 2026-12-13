//! `compare.text`: the comparer over two pasted texts or byte strings (`diff` compares
//! recorded exchanges).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kage_diff::text::{Ignore, Unit, bytes_diff, text_diff};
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
            .doc("Diffs two texts (≤ 1 MiB each): by line (unified hunks), word (inline [-removed-]{+added+}) or byte (line diff of 16-byte hex lines). Returns equal, ratio (similarity 0..1), hunks (≤ 200), truncated, a_len and b_len (bytes). With ignore_* options the hunks show the normalized text.")
            .arg("a", "string", "the first text (base64 with b64)")
            .arg("b", "string", "the second text (base64 with b64)")
            .returns("map")
            .opts(&[
                ("unit", "string", "line (default), word or byte"),
                ("context", "int", "unchanged lines around each change (default 3, ≤ 100)"),
                ("b64", "bool", "a and b are base64"),
                ("ignore_ws", "bool", "collapse runs of spaces/tabs and trim line ends before diffing"),
                ("ignore_case", "bool", "lowercase both sides before diffing"),
                ("ignore_headers", "bool", "drop everything up to the first blank line (CRLF or LF) on both sides"),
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
                let td = match a.str_or("unit", "line").as_str() {
                    "byte" if ignore.any() => {
                        return Err(CallError::usage("ignore options do not apply to unit=byte"));
                    }
                    "byte" => bytes_diff(&x, &y, context, MAX_HUNKS),
                    u => text_diff(
                        &ignore.apply(String::from_utf8_lossy(&x)),
                        &ignore.apply(String::from_utf8_lossy(&y)),
                        if u == "word" { Unit::Word } else { Unit::Line },
                        context,
                        MAX_HUNKS,
                    ),
                };
                let mut out = serde_json::to_value(&td).map_err(|e| CallError::runtime(e.to_string()))?;
                out["a_len"] = json!(x.len());
                out["b_len"] = json!(y.len());
                Ok(out)
            })
        },
    );
}

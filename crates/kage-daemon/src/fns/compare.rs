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

/// What the `ignore_*` options make of a side before diffing.
#[derive(Clone, Copy, Default)]
struct Ignore {
    ws: bool,
    case: bool,
    headers: bool,
}

impl Ignore {
    fn any(self) -> bool {
        self.ws || self.case || self.headers
    }

    /// `text` without what is ignored: the head up to the first blank line, case, and runs of
    /// spaces and tabs (collapsed to one space; line ends trimmed).
    fn apply<'a>(self, text: Cow<'a, str>) -> Cow<'a, str> {
        if !self.any() {
            return text;
        }
        let mut t: &str = &text;
        if self.headers {
            let crlf = t.find("\r\n\r\n").map(|i| i + 4);
            let lf = t.find("\n\n").map(|i| i + 2);
            t = match (crlf, lf) {
                (Some(a), Some(b)) => &t[a.min(b)..],
                (Some(a), None) | (None, Some(a)) => &t[a..],
                (None, None) => "",
            };
        }
        let mut out = if self.case {
            t.to_lowercase()
        } else {
            t.to_owned()
        };
        if self.ws {
            out = out
                .split('\n')
                .map(|line| {
                    let mut l = String::with_capacity(line.len());
                    let mut blank = false;
                    for c in line.trim_end().chars() {
                        if c == ' ' || c == '\t' {
                            if !blank {
                                l.push(' ');
                            }
                            blank = true;
                        } else {
                            l.push(c);
                            blank = false;
                        }
                    }
                    l
                })
                .collect::<Vec<_>>()
                .join("\n");
        }
        Cow::Owned(out)
    }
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

/// Validates and normalizes `x` and `y` according to `unit` (`line`, `word`, `byte`) and `ignore`.
fn prepare_sides<'a>(
    x: &'a [u8],
    y: &'a [u8],
    unit: &str,
    ignore: Ignore,
) -> Result<(Unit, Cow<'a, str>, Cow<'a, str>), CallError> {
    let utf8_err = || {
        CallError::usage("input is not valid UTF-8; use unit=byte for binary data")
            .with_hint("unit: \"byte\"")
    };
    match unit {
        "byte" if ignore.any() => Err(CallError::usage("ignore options do not apply to unit=byte")),
        "byte" => Ok((Unit::Line, hex_lines(x).into(), hex_lines(y).into())),
        u => {
            let xs = std::str::from_utf8(x).map_err(|_| utf8_err())?;
            let ys = std::str::from_utf8(y).map_err(|_| utf8_err())?;
            Ok((
                if u == "word" { Unit::Word } else { Unit::Line },
                ignore.apply(Cow::Borrowed(xs)),
                ignore.apply(Cow::Borrowed(ys)),
            ))
        }
    }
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
                let (unit, x_text, y_text) =
                    prepare_sides(&x, &y, &a.str_or("unit", "line"), ignore)?;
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

    fn equal(a: &str, b: &str, ignore: Ignore) -> bool {
        let (a, b) = (ignore.apply(a.into()), ignore.apply(b.into()));
        text_diff(&a, &b, Unit::Line, 3, MAX_HUNKS).equal
    }

    #[test]
    fn ignore_options_normalize_both_sides() {
        let ws = Ignore {
            ws: true,
            ..Ignore::default()
        };
        assert!(!equal("a b", "a  b", Ignore::default()));
        assert!(equal("a b", "a  b", ws));
        assert!(equal("a\tb  \nc", "a b\nc", ws));
        let case = Ignore {
            case: true,
            ..Ignore::default()
        };
        assert!(!equal("A", "a", Ignore::default()));
        assert!(equal("A", "a", case));
        let headers = Ignore {
            headers: true,
            ..Ignore::default()
        };
        let (x, y) = (
            "HTTP/1.1 200 OK\r\nDate: 1\r\n\r\nbody",
            "HTTP/1.1 200 OK\r\nDate: 2\r\n\r\nbody",
        );
        assert!(!equal(x, y, Ignore::default()));
        assert!(equal(x, y, headers));
        assert!(equal("h: 1\n\nx", "h: 2\n\nx", headers), "LF heads too");
    }

    #[test]
    fn line_and_word_modes_reject_invalid_utf8_with_byte_hint() {
        for mode in ["line", "word"] {
            for (a, b) in [
                (&b"\x80"[..], &b"\xff"[..]),
                (&b"hello"[..], &b"\xff"[..]),
                (&b"\x80"[..], &b"hello"[..]),
            ] {
                let err = prepare_sides(a, b, mode, Ignore::default())
                    .expect_err("invalid UTF-8 must be rejected");
                assert_eq!(err.code, "usage");
                assert_eq!(
                    err.message,
                    "input is not valid UTF-8; use unit=byte for binary data"
                );
                assert_eq!(err.hint, "unit: \"byte\"");
            }
        }
        let (unit, x, y) =
            prepare_sides(b"\x80", b"\xff", "byte", Ignore::default()).expect("byte mode");
        let td = text_diff(&x, &y, unit, 3, MAX_HUNKS);
        assert!(!td.equal, "distinct binary bytes must not compare equal");

        let (unit, x, y) =
            prepare_sides(b"hello", b"hello", "line", Ignore::default()).expect("valid utf8");
        assert!(text_diff(&x, &y, unit, 3, MAX_HUNKS).equal);

        let err = prepare_sides(
            b"\x80",
            b"\xff",
            "byte",
            Ignore {
                ws: true,
                ..Ignore::default()
            },
        )
        .expect_err("ignore options rejected for byte");
        assert_eq!(err.code, "usage");
    }
}

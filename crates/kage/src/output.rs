//! The output contract: NDJSON for agents (non-TTY), tables on a TTY, one-line errors with
//! hints and documented exit codes, every line wrapped below omp's column cap.

use std::io::Write as _;

use kage_rpc::RpcError;
use kage_view::{WRAP_WIDTH, wrap};
use serde_json::{Value, json};

/// Output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fmt {
    Json,
    Text,
}

/// One JSON document per line, however long (`--json` or `KAGE_NDJSON=1`).
static STRICT_NDJSON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Makes every JSON value print on one line (an explicit `--json`).
pub(crate) fn set_strict_ndjson() {
    STRICT_NDJSON.store(true, std::sync::atomic::Ordering::Relaxed);
}

fn strict_ndjson() -> bool {
    STRICT_NDJSON.load(std::sync::atomic::Ordering::Relaxed)
        || std::env::var("KAGE_NDJSON").is_ok_and(|v| v == "1")
}

impl Fmt {
    pub(crate) fn pick(json: bool, text: bool) -> Self {
        if json {
            set_strict_ndjson();
            Fmt::Json
        } else if text || crate::client::stdout_tty() {
            Fmt::Text
        } else {
            Fmt::Json
        }
    }
}

/// URLs in list rows are clipped to keep NDJSON lines short.
const MAX_ROW_URL: usize = 300;

fn clip_str(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_owned();
    }
    let mut end = n;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

fn out(s: &str) {
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(wrap(s, WRAP_WIDTH).as_bytes());
    if !s.ends_with('\n') {
        let _ = o.write_all(b"\n");
    }
}

/// Prints text as is (wrapped).
pub(crate) fn text(s: &str) {
    out(s);
}

/// Prints one JSON value: compact for agents, pretty on a TTY.
/// JSON is never hard-wrapped (that would break parsers): a compact value longer than
/// [`WRAP_WIDTH`] is pretty-printed instead, which is still one JSON document, unless strict
/// NDJSON was asked for (`--json`, `KAGE_NDJSON=1`): then every value is one line.
pub(crate) fn value(fmt: Fmt, v: &Value) {
    let compact = v.to_string();
    let s = if fmt == Fmt::Json && (compact.len() <= WRAP_WIDTH || strict_ndjson()) {
        compact
    } else {
        serde_json::to_string_pretty(v).unwrap_or(compact)
    };
    raw_line(&s);
}

fn raw_line(s: &str) {
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(s.as_bytes());
    if !s.ends_with('\n') {
        let _ = o.write_all(b"\n");
    }
}

/// Prints `{items, meta}`: NDJSON rows then a `{"meta":…}` line, or a table.
pub(crate) fn page(fmt: Fmt, v: &Value, columns: &[(&str, &str)]) {
    let items = v
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let meta = v.get("meta").cloned().unwrap_or(json!({}));
    match fmt {
        Fmt::Json => {
            let mut s = String::new();
            for mut it in items {
                if let Some(Value::String(u)) = it.get_mut("url") {
                    *u = clip_str(u, MAX_ROW_URL);
                }
                s.push_str(&it.to_string());
                s.push('\n');
            }
            s.push_str(&json!({"meta": meta}).to_string());
            raw_line(&s);
        }
        Fmt::Text => {
            let mut rows: Vec<Vec<String>> =
                vec![columns.iter().map(|(_, h)| (*h).to_owned()).collect()];
            for it in &items {
                rows.push(
                    columns
                        .iter()
                        .map(|(k, _)| match it.get(*k) {
                            Some(Value::String(s)) => {
                                clip_str(s, if *k == "url" { 100 } else { 60 })
                            }
                            Some(Value::Null) | None => String::new(),
                            Some(other) => clip_str(&other.to_string(), 60),
                        })
                        .collect(),
                );
            }
            let widths: Vec<usize> = (0..columns.len())
                .map(|c| rows.iter().map(|r| r[c].chars().count()).max().unwrap_or(0))
                .collect();
            let mut s = String::new();
            for r in rows {
                let line: Vec<String> = r
                    .iter()
                    .enumerate()
                    .map(|(i, cell)| format!("{cell:<w$}", w = widths[i]))
                    .collect();
                s.push_str(line.join("  ").trim_end());
                s.push('\n');
            }
            let mut m = Vec::new();
            if let Some(obj) = meta.as_object() {
                for (k, v) in obj {
                    m.push(format!(
                        "{k}={}",
                        v.as_str().map_or_else(|| v.to_string(), str::to_owned)
                    ));
                }
            }
            s.push_str(&format!("-- {}\n", m.join(" ")));
            out(&s);
        }
    }
}

/// Prints an error (stderr line, plus the JSON error line on stdout in JSON mode) and returns
/// its exit code.
pub(crate) fn error(fmt: Fmt, e: &RpcError) -> u8 {
    let mut line = format!("kage: error[{}]: {}", e.code, e.message.replace('\n', " "));
    if !e.hint.is_empty() {
        line.push_str(&format!(" (hint: {})", e.hint));
    }
    eprintln!("{}", clip_str(&line, 2000));
    if fmt == Fmt::Json {
        raw_line(
            &json!({"error": {"code": e.code, "message": e.message, "hint": e.hint}}).to_string(),
        );
    }
    e.exit
}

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

impl Fmt {
    pub(crate) fn pick(json: bool, text: bool) -> Self {
        if json {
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

/// One JSON value as printed: one compact line for agents (NDJSON, however long; JSON is
/// never hard-wrapped), pretty on a TTY.
fn render(fmt: Fmt, v: &Value) -> String {
    match fmt {
        Fmt::Json => v.to_string(),
        Fmt::Text => serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string()),
    }
}

/// Prints one JSON value (see [`render`]).
pub(crate) fn value(fmt: Fmt, v: &Value) {
    raw_line(&render(fmt, v));
}

/// Prints text (wrapped), or `{"text": …}` under an explicit `--json`.
pub(crate) fn text_or_json(explicit_json: bool, s: &str) {
    if explicit_json {
        value(Fmt::Json, &json!({"text": s}));
    } else {
        text(s);
    }
}

/// Prints one line as is. Unlike `println!`, a reader that is gone is not a panic.
pub(crate) fn raw_line(s: &str) {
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
        Fmt::Text => out(&page_text(&items, &meta, columns)),
    }
}

/// A page as text: a table of `columns` (or, without columns, one item per line: a string
/// as is, anything else as JSON), then the `-- k=v` meta line.
fn page_text(items: &[Value], meta: &Value, columns: &[(&str, &str)]) -> String {
    let mut s = String::new();
    if columns.is_empty() {
        for it in items {
            match it {
                Value::String(v) => s.push_str(v),
                other => s.push_str(&other.to_string()),
            }
            s.push('\n');
        }
    } else {
        let mut rows: Vec<Vec<String>> =
            vec![columns.iter().map(|(_, h)| (*h).to_owned()).collect()];
        for it in items {
            rows.push(
                columns
                    .iter()
                    .map(|(k, _)| match it.get(*k) {
                        Some(Value::String(s)) => clip_str(s, if *k == "url" { 100 } else { 60 }),
                        Some(Value::Null) | None => String::new(),
                        Some(other) => clip_str(&other.to_string(), 60),
                    })
                    .collect(),
            );
        }
        let widths: Vec<usize> = (0..columns.len())
            .map(|c| rows.iter().map(|r| r[c].chars().count()).max().unwrap_or(0))
            .collect();
        for r in rows {
            let line: Vec<String> = r
                .iter()
                .enumerate()
                .map(|(i, cell)| format!("{cell:<w$}", w = widths[i]))
                .collect();
            s.push_str(line.join("  ").trim_end());
            s.push('\n');
        }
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
    s
}

/// Writes raw bytes to stdout or a file; `false` when the reader stopped early
/// (`kage show ID --raw | head -c 100`), which is not an error.
pub(crate) fn raw_bytes(sink: &mut dyn std::io::Write, data: &[u8]) -> Result<bool, RpcError> {
    match sink.write_all(data).and_then(|()| sink.flush()) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(false),
        Err(e) => Err(RpcError::new("io", e.to_string(), kage_rpc::exit::RUNTIME)),
    }
}

/// Resolves once the reader of stdout is gone, so a command that runs until stopped ends with
/// its pipeline (`kage watch --lines | grep -m1 oast`), not only at its next line. Never
/// resolves for a file.
pub(crate) async fn stdout_closed() {
    use std::os::fd::AsFd as _;
    use tokio::io::Interest;
    // A duplicate to watch, never written to: stdout itself stays in blocking mode.
    let watched = std::io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .and_then(tokio::net::unix::pipe::Sender::from_owned_fd_unchecked);
    if let Ok(out) = watched {
        while let Ok(ready) = out.ready(Interest::WRITABLE).await {
            if ready.is_write_closed() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }
    std::future::pending().await
}

/// Prints an error on stderr, plus the JSON error line on stdout only when `--json` was
/// explicitly passed, and returns its exit code.
pub(crate) fn error(explicit_json: bool, e: &RpcError) -> u8 {
    let mut line = format!("kage: error[{}]: {}", e.code, e.message.replace('\n', " "));
    if !e.hint.is_empty() {
        line.push_str(&format!(" (hint: {})", e.hint));
    }
    eprintln!("{}", clip_str(&line, 2000));
    if explicit_json {
        raw_line(
            &json!({"error": {"code": e.code, "message": e.message, "hint": e.hint}}).to_string(),
        );
    }
    e.exit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_items_print_one_per_line() {
        let meta = json!({"checked": 2, "missing": 0});
        assert_eq!(
            page_text(&[json!("ab12"), json!("cd34")], &meta, &[]),
            "ab12\ncd34\n-- checked=2 missing=0\n"
        );
        assert_eq!(
            page_text(
                &[json!({"id": "a", "s": 200}), json!({"id": "bb", "s": 404})],
                &json!({"total": 2}),
                &[("id", "ID"), ("s", "S")]
            ),
            "ID  S\na   200\nbb  404\n-- total=2\n"
        );
    }

    #[test]
    fn json_values_are_one_line_however_long() {
        let v = json!({"text": "x".repeat(2000)});
        assert!(!render(Fmt::Json, &v).contains('\n'));
        assert!(render(Fmt::Text, &json!({"a": 1})).contains('\n'));
    }
}

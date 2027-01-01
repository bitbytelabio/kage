//! `file.*`: hosted text files (wordlists, payload lists) in `<data>/files/`. Their absolute
//! paths are what `file:` payload generators, `graphql.recover --wordlist` and
//! `job.start scan --checks` take.

use std::path::{Path, PathBuf};

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use super::blocking;
use crate::confine;
use crate::daemon::{Cx, Daemon};

/// Largest hosted file.
const MAX_FILE: u64 = 64 << 20;
/// Lines one `file.get` returns at most.
const MAX_LINES: i64 = 5000;

fn dir(d: &Daemon) -> PathBuf {
    d.paths.data.join("files")
}

/// A file name: 1 to 128 letters, digits, `. _ -`, not starting with a dot.
fn check_name(name: &str) -> Result<&str, CallError> {
    if (1..=128).contains(&name.len())
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    {
        Ok(name)
    } else {
        Err(CallError::usage(
            "file name must be 1 to 128 letters, digits, . _ - (not starting with a dot)",
        )
        .with_hint("use a plain filename like users.txt (no slashes or leading dot)"))
    }
}

/// Lines of `bytes`: a last line without a newline counts.
fn line_count(bytes: &[u8]) -> usize {
    let n = bytes.iter().filter(|&&b| b == b'\n').count();
    n + usize::from(bytes.last().is_some_and(|&b| b != b'\n'))
}

fn ls(dir: &Path) -> Result<Vec<Value>, CallError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(CallError::runtime(format!("read {}: {e}", dir.display()))),
    };
    let mut items = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() || check_name(&name).is_err() {
            continue;
        }
        let lines = (meta.len() <= MAX_FILE)
            .then(|| std::fs::read(entry.path()).ok())
            .flatten()
            .map(|b| line_count(&b));
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        items.push(json!({
            "name": name,
            "path": entry.path(),
            "size": meta.len(),
            "lines": lines,
            "modified": modified,
        }));
    }
    items.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(items)
}

pub(crate) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("file.ls", Effect::Reads)
            .doc("Lists hosted text files in <data>/files/. Absolute paths work with file:PATH payload sets, graphql.recover --wordlist, and job.start scan --checks. Returns {dir, meta: {total, dir}, items: [{name, path, size, lines, modified}]}.")
            .example(r#"file.ls().items"#)
            .returns("map"),
        |cx: Cx, _v| {
            blocking(cx, move |cx| {
                let dir = dir(&cx.d);
                let items = ls(&dir)?;
                Ok(json!({"dir": dir, "meta": {"total": items.len(), "dir": dir}, "items": items}))
            })
        },
    );
    r.register(
        FnDesc::new("file.get", Effect::Reads)
            .doc("Reads a line slice of a hosted file. Returns {name, path, total, lines}.")
            .example(r#"file.get("users.txt", #{offset: 0, limit: 50}).lines"#)
            .arg("name", "string", "file name")
            .returns("map")
            .opts(&[
                ("offset", "int", "first line, 0-based (default 0)"),
                ("limit", "int", "lines to return (1-5000, default 200)"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("file.get", &v);
                let name = a.req_str("name")?;
                let name = check_name(&name)?;
                let offset = usize::try_from(a.i64_or("offset", 0)?.max(0)).unwrap_or(0);
                let limit =
                    usize::try_from(a.i64_or("limit", 200)?.clamp(1, MAX_LINES)).unwrap_or(200);
                let path = dir(&cx.d).join(name);
                if !path.is_file() {
                    return Err(CallError::not_found(format!("no hosted file {name}"))
                        .with_hint("kage file ls lists hosted files"));
                }
                let (path, bytes) =
                    confine::read_confined(&cx.d, &path.display().to_string(), MAX_FILE, "file")?;
                let text = String::from_utf8_lossy(&bytes);
                let lines: Vec<&str> = text.lines().skip(offset).take(limit).collect();
                Ok(json!({"name": name, "path": path, "total": line_count(&bytes), "lines": lines}))
            })
        },
    );
    r.register(
        FnDesc::new("file.put", Effect::Mutates)
            .idempotent()
            .doc("Creates or replaces a hosted text file in <data>/files/ (CLI: --content @local.txt). Returns {name, path, size}.")
            .example(r#"file.put("users.txt", "admin\nroot\n")"#)
            .arg("name", "string", "1 to 128 letters, digits, . _ - (not starting with a dot)")
            .arg("content", "string", "the text (≤ 64 MiB)")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("file.put", &v);
                let name = a.req_str("name")?;
                let name = check_name(&name)?;
                let content = a.str_or("content", "");
                if content.len() as u64 > MAX_FILE {
                    return Err(
                        CallError::usage("content is larger than 64 MiB")
                            .with_hint("split the file under 64 MiB"),
                    );
                }
                let dir = dir(&cx.d);
                std::fs::create_dir_all(&dir)
                    .map_err(|e| CallError::runtime(format!("create {}: {e}", dir.display())))?;
                let path = confine::write_confined(&cx.d, &dir.join(name).display().to_string(), content.as_bytes(), "file")?;
                Ok(json!({"name": name, "path": path, "size": content.len()}))
            })
        },
    );
    r.register(
        FnDesc::new("file.rm", Effect::Mutates)
            .destructive()
            .doc("Deletes a hosted file from <data>/files/. Returns {removed}.")
            .example(r#"file.rm("users.txt")"#)
            .arg("name", "string", "file name")
            .returns("map"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("file.rm", &v);
                let name = a.req_str("name")?;
                let name = check_name(&name)?;
                let path = dir(&cx.d).join(name);
                match std::fs::remove_file(&path) {
                    Ok(()) => Ok(json!({"removed": name})),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        Err(CallError::not_found(format!("no hosted file {name}"))
                            .with_hint("kage file ls lists hosted files"))
                    }
                    Err(e) => Err(CallError::runtime(format!(
                        "delete {}: {e}",
                        path.display()
                    ))),
                }
            })
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_stay_inside_the_files_dir() {
        for bad in ["../x", "a/b", ".hidden", "..", "", "a b"] {
            assert_eq!(check_name(bad).unwrap_err().code, "usage", "{bad:?}");
        }
        assert!(check_name("users-1.txt").is_ok());
        assert!(check_name(&"a".repeat(129)).is_err());
    }

    #[test]
    fn lines_count_a_last_line_without_newline() {
        assert_eq!(line_count(b""), 0);
        assert_eq!(line_count(b"a"), 1);
        assert_eq!(line_count(b"a\n"), 1);
        assert_eq!(line_count(b"a\nb"), 2);
    }
}

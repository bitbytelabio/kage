//! Embeds every `scripts/*.rhai` as the built-in script list in `$OUT_DIR/builtin.rs`,
//! sorted by id, and PortSwigger's URL validation bypass cheat sheet
//! (`data/url-cheatsheet-data/src/*.json`) as `$OUT_DIR/url_lists.rs` and
//! `$OUT_DIR/url_payloads.rs`.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=scripts");
    embed("scripts", "rhai", "builtin.rs");
    let dir = manifest_dir().join("../../data/url-cheatsheet-data/src");
    println!("cargo:rerun-if-changed={}", dir.display());
    url_cheatsheet(&dir);
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
}

fn write_out(out: &str, s: &str) {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(out_dir.join(out), s).unwrap_or_else(|e| panic!("write {out}: {e}"));
}

/// Writes `$OUT_DIR/{out}` as a `&[(stem, include_str!(abs path))]` expression over the
/// `*.{ext}` files directly in `$CARGO_MANIFEST_DIR/{dir}`, sorted by stem.
fn embed(dir: &str, ext: &str, out: &str) {
    let mut files = Vec::new();
    for entry in
        std::fs::read_dir(manifest_dir().join(dir)).unwrap_or_else(|e| panic!("read {dir}/: {e}"))
    {
        let path = entry.unwrap_or_else(|e| panic!("{dir}/ entry: {e}")).path();
        if !path.is_file() || path.extension().is_none_or(|e| e != ext) {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("UTF-8 file name")
            .to_owned();
        files.push((stem, path));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut s = String::from("&[\n");
    for (stem, path) in &files {
        let path = path.to_str().expect("UTF-8 path");
        writeln!(s, "    ({stem:?}, include_str!({path:?})),")
            .expect("String writes are infallible");
    }
    s.push_str("]\n");
    write_out(out, &s);
}

/// One cheat-sheet entry as emitted into `url_payloads.rs`.
struct Entry {
    id: String,
    prefix: Option<String>,
    payload: String,
    suffix: String,
    description: String,
    tags: u8,
}

impl Entry {
    fn rendered(&self) -> String {
        format!(
            "{}{}{}",
            self.prefix.as_deref().unwrap_or(""),
            self.payload,
            self.suffix
        )
    }
}

/// Writes `url_lists.rs` (list slugs, sorted) and `url_payloads.rs` (every payload, grouped by
/// list in slug order) from the `*.json` files directly in `dir`.
fn url_cheatsheet(dir: &Path) {
    const MISSING: &str = "data/url-cheatsheet-data/src has no *.json: run `git submodule update --init data/url-cheatsheet-data`";
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap_or_else(|_| panic!("{MISSING}")) {
        let path = entry
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .path();
        if !path.is_file() || path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("UTF-8 file name");
        files.push((stem.replace('_', "-"), path));
    }
    assert!(!files.is_empty(), "{MISSING}");
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut lists = String::from("&[\n");
    let mut payloads = String::from("&[\n");
    for (slug, path) in &files {
        let file = path
            .file_name()
            .and_then(|s| s.to_str())
            .expect("UTF-8 file name");
        writeln!(lists, "    {slug:?},").expect("String writes are infallible");
        for e in list_entries(file, path) {
            writeln!(
                payloads,
                "    Payload {{ list: {slug:?}, id: {:?}, prefix: {:?}, payload: {:?}, suffix: {:?}, description: {:?}, tags: {} }},",
                e.id, e.prefix, e.payload, e.suffix, e.description, e.tags
            )
            .expect("String writes are infallible");
        }
    }
    lists.push_str("]\n");
    payloads.push_str("]\n");
    write_out("url_lists.rs", &lists);
    write_out("url_payloads.rs", &payloads);
}

/// The entries of one list file: file order with NUL-containing payloads last, rendered
/// duplicates dropped.
fn list_entries(file: &str, path: &Path) -> Vec<Entry> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {file}: {e}"));
    let doc: serde_json::Value =
        serde_json::from_str(&fix_lone_surrogates(&text)).unwrap_or_else(|e| panic!("{file}: {e}"));
    let items = doc
        .get("payloads")
        .and_then(|p| p.as_array())
        .unwrap_or_else(|| panic!("{file}: no payloads array"));
    let string = |p: &serde_json::Value, key: &str| -> Option<String> {
        p.get(key).map(|v| {
            v.as_str()
                .unwrap_or_else(|| panic!("{file}: {key} is not a string"))
                .to_owned()
        })
    };
    let mut entries = Vec::with_capacity(items.len());
    for p in items {
        assert!(p.get("port").is_none(), "{file}: port is not supported");
        let required =
            |key: &str| string(p, key).unwrap_or_else(|| panic!("{file}: payload without {key}"));
        let mut tags = 0u8;
        for t in p
            .get("tags")
            .and_then(|t| t.as_array())
            .into_iter()
            .flatten()
        {
            tags |= match t.as_str() {
                Some("URL") => 1,
                Some("HOST") => 2,
                Some("CORS") => 4,
                other => panic!("{file}: unknown tag {other:?}"),
            };
        }
        entries.push(Entry {
            id: required("id"),
            prefix: string(p, "prefix"),
            payload: required("payload"),
            suffix: string(p, "suffix").unwrap_or_default(),
            description: required("description").trim().to_owned(),
            tags,
        });
    }
    // Stable: NUL-free entries keep their order, NUL-containing ones follow in theirs.
    entries.sort_by_key(|e| e.rendered().contains('\0'));
    let mut seen = HashSet::new();
    entries.retain(|e| seen.insert(e.rendered()));
    entries
}

/// Replaces `\uXXXX` escapes of unpaired UTF-16 surrogates with `\uFFFD` (what a browser's
/// `TextEncoder` sends for them), which `serde_json` would otherwise reject.
fn fix_lone_surrogates(text: &str) -> String {
    fn hex_at(s: &str, at: usize) -> Option<u16> {
        let digits = s.get(at..at + 4)?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u16::from_str_radix(digits, 16).ok()
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let unit = if rest[1..].starts_with('u') {
            hex_at(rest, 2)
        } else {
            None
        };
        match unit {
            Some(0xd800..=0xdbff) => {
                let paired = rest[6..].starts_with("\\u")
                    && matches!(hex_at(rest, 8), Some(0xdc00..=0xdfff));
                if paired {
                    out.push_str(&rest[..12]);
                    rest = &rest[12..];
                } else {
                    out.push_str("\\uFFFD");
                    rest = &rest[6..];
                }
            }
            Some(0xdc00..=0xdfff) => {
                out.push_str("\\uFFFD");
                rest = &rest[6..];
            }
            _ => {
                // An escaped backslash (or any other escape): copy it with its next char so
                // the char after `\\` is never read as the start of an escape.
                let len = rest[1..].chars().next().map_or(0, char::len_utf8);
                out.push_str(&rest[..1 + len]);
                rest = &rest[1 + len..];
            }
        }
    }
    out.push_str(rest);
    out
}

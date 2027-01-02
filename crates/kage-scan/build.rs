//! Embeds every `scripts/*.rhai` as the built-in script list in `$OUT_DIR/builtin.rs`,
//! sorted by id, and PortSwigger's URL validation bypass cheat sheet
//! (`data/url-cheatsheet-data/src/*.json`) as `$OUT_DIR/url_lists.rs` and
//! `$OUT_DIR/url_payloads.rs`, and PortSwigger's XSS cheat sheet
//! (`data/xss-cheatsheet-data/json/*.json`) as `$OUT_DIR/xss_categories.rs` and
//! `$OUT_DIR/xss_vectors.rs`.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::Value;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=scripts");
    embed("scripts", "rhai", "builtin.rs");
    // The crates.io package has no cheat sheets: PortSwigger publishes them without a license.
    if !manifest_dir()
        .join("../../data/url-cheatsheet-data")
        .exists()
    {
        for out in [
            "url_lists.rs",
            "url_payloads.rs",
            "xss_categories.rs",
            "xss_vectors.rs",
        ] {
            write_out(out, "&[]");
        }
        return;
    }
    let dir = manifest_dir().join("../../data/url-cheatsheet-data/src");
    println!("cargo:rerun-if-changed={}", dir.display());
    url_cheatsheet(&dir);
    let xss = manifest_dir().join("../../data/xss-cheatsheet-data/json");
    println!("cargo:rerun-if-changed={}", xss.display());
    xss_cheatsheet(&xss);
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

/// One XSS cheat-sheet vector as emitted into `xss_vectors.rs` (see `src/xss_cheatsheet.rs`).
#[derive(Default)]
struct Vector {
    description: String,
    code: String,
    browsers: u8,
    interaction: bool,
    tag: String,
    event: String,
    context: String,
    hash: String,
    url: String,
    content_type: String,
    version: String,
    ranges: Vec<(u32, u32)>,
    kind: String,
    csp: bool,
    setup: String,
}

/// Writes `xss_categories.rs` (category slugs, sorted) and `xss_vectors.rs` (every vector,
/// grouped by category in slug order) from the `*.json` files directly in `dir`, except
/// `impossible.json` (unsolved labs without vectors).
fn xss_cheatsheet(dir: &Path) {
    const MISSING: &str = "data/xss-cheatsheet-data/json has no *.json: run `git submodule update --init data/xss-cheatsheet-data`";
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
        let slug = stem.replace('_', "-");
        if slug != "impossible" {
            files.push((slug, path));
        }
    }
    assert!(!files.is_empty(), "{MISSING}");
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut categories = String::from("&[\n");
    let mut vectors = String::from("&[\n");
    for (slug, path) in &files {
        let file = path
            .file_name()
            .and_then(|s| s.to_str())
            .expect("UTF-8 file name");
        writeln!(categories, "    {slug:?},").expect("String writes are infallible");
        // Later repeats of a vector are dropped; one code for several framework versions stays.
        let mut seen = HashSet::new();
        for v in xss_vectors(slug, file, path) {
            let key = (
                v.code.clone(),
                v.hash.clone(),
                v.context.clone(),
                v.tag.clone(),
                v.event.clone(),
                v.content_type.clone(),
                v.version.clone(),
                v.kind.clone(),
                v.csp,
            );
            if !seen.insert(key) {
                continue;
            }
            writeln!(
                vectors,
                "    Vector {{ category: {slug:?}, description: {:?}, code: {:?}, browsers: {}, interaction: {}, tag: {:?}, event: {:?}, context: {:?}, hash: {:?}, url: {:?}, content_type: {:?}, version: {:?}, ranges: &{:?}, kind: {:?}, csp: {}, setup: {:?} }},",
                v.description, v.code, v.browsers, v.interaction, v.tag, v.event, v.context, v.hash,
                v.url, v.content_type, v.version, v.ranges, v.kind, v.csp, v.setup
            )
            .expect("String writes are infallible");
        }
    }
    categories.push_str("]\n");
    vectors.push_str("]\n");
    write_out("xss_categories.rs", &categories);
    write_out("xss_vectors.rs", &vectors);
}

/// The vectors of one category file, in file order.
fn xss_vectors(slug: &str, file: &str, path: &Path) -> Vec<Vector> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {file}: {e}"));
    let doc: Value =
        serde_json::from_str(&fix_lone_surrogates(&text)).unwrap_or_else(|e| panic!("{file}: {e}"));
    // Missing or null → "".
    let string = |o: &Value, key: &str| -> String {
        match o.get(key) {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => panic!("{file}: {key} is not a string"),
        }
    };
    let flag = |o: &Value, key: &str| -> bool {
        match o.get(key) {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => panic!("{file}: {key} is not a bool"),
        }
    };
    // Missing → every browser; [] (old-browser vectors) → none.
    let browsers = |o: &Value| -> u8 {
        let Some(list) = o.get("browsers") else {
            return 15;
        };
        let list = list
            .as_array()
            .unwrap_or_else(|| panic!("{file}: browsers is not an array"));
        list.iter().fold(0, |bits, b| {
            bits | match b.as_str() {
                Some("chrome") => 1,
                Some("firefox") => 2,
                Some("safari") => 4,
                Some("edge") => 8,
                other => panic!("{file}: unknown browser {other:?}"),
            }
        })
    };
    match slug {
        "events" => {
            let events = doc
                .as_object()
                .unwrap_or_else(|| panic!("{file}: not an object"));
            let mut out = Vec::new();
            for (event, e) in events {
                let tags = e
                    .get("tags")
                    .and_then(|t| t.as_array())
                    .unwrap_or_else(|| panic!("{file}: {event} has no tags array"));
                for t in tags {
                    let tag = string(t, "tag");
                    let mut code = string(t, "code");
                    if tag == "*" {
                        code = code.replace("<*", "<xss").replace("</*", "</xss");
                    }
                    let plain = tag.starts_with(|c: char| c.is_ascii_alphabetic())
                        && tag.bytes().all(|b| b.is_ascii_alphanumeric());
                    let heading = tag.len() == 2
                        && tag.starts_with(['h', 'H'])
                        && matches!(tag.as_bytes()[1], b'1'..=b'6');
                    let element = if tag == "*" && code.contains("<xss") {
                        "xss".to_owned()
                    } else if heading {
                        tag.to_ascii_lowercase()
                    } else if plain {
                        // `img2`, `input4`: the data numbers repeated tags.
                        tag.trim_end_matches(|c: char| c.is_ascii_digit())
                            .to_ascii_lowercase()
                    } else {
                        // `*`, `custom tags`, `meta(blob)`: the vector's own first tag.
                        first_start_tag(&code)
                            .unwrap_or_else(|| panic!("{file}: {event}: no tag in {code:?}"))
                    };
                    let own = string(t, "description");
                    out.push(Vector {
                        description: if own.is_empty() {
                            string(e, "description")
                        } else {
                            own
                        },
                        code,
                        browsers: browsers(t),
                        interaction: flag(t, "interaction"),
                        tag: element,
                        event: event.clone(),
                        context: string(t, "context"),
                        hash: string(t, "hash"),
                        url: string(t, "url"),
                        ..Vector::default()
                    });
                }
            }
            out
        }
        "angularjs" => as_array(file, &doc)
            .iter()
            .map(|v| {
                let range = string(v, "versionRange");
                let ranges = angular_ranges(&range);
                Vector {
                    description: format!("AngularJS {range}"),
                    code: string(v, "vector"),
                    browsers: browsers(v),
                    interaction: flag(v, "interaction"),
                    hash: string(v, "hash"),
                    version: range,
                    ranges,
                    kind: string(v, "type"),
                    csp: flag(v, "csp"),
                    ..Vector::default()
                }
            })
            .collect(),
        "vuejs" => as_array(file, &doc)
            .iter()
            .map(|v| {
                let major = v
                    .get("version")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n < 1000)
                    .unwrap_or_else(|| panic!("{file}: version is not a major version number"));
                let since = major * 1_000_000;
                Vector {
                    description: format!("Vue {major}"),
                    code: string(v, "vector"),
                    browsers: browsers(v),
                    hash: string(v, "hash"),
                    version: major.to_string(),
                    ranges: vec![(since, since + 999_999)],
                    kind: string(v, "type"),
                    csp: flag(v, "csp"),
                    ..Vector::default()
                }
            })
            .collect(),
        "prototype-pollution" => as_array(file, &doc)
            .iter()
            .map(|v| Vector {
                description: string(v, "library"),
                code: string(v, "payload"),
                browsers: browsers(v),
                version: string(v, "version"),
                setup: string(v, "frameworkCode"),
                ..Vector::default()
            })
            .collect(),
        _ => as_array(file, &doc)
            .iter()
            .map(|v| Vector {
                description: string(v, "description"),
                code: string(v, "code"),
                browsers: browsers(v),
                interaction: flag(v, "interaction"),
                context: string(v, "context"),
                hash: string(v, "hash"),
                url: string(v, "url"),
                content_type: match slug {
                    "content-types" => string(v, "description"),
                    "response-content-types" => string(v, "content-type"),
                    _ => String::new(),
                },
                ..Vector::default()
            })
            .collect(),
    }
}

fn as_array<'a>(file: &str, v: &'a Value) -> &'a [Value] {
    v.as_array()
        .unwrap_or_else(|| panic!("{file}: not an array"))
}

/// The lowercased name of the first start tag (`<` + ASCII letter) in `code`.
fn first_start_tag(code: &str) -> Option<String> {
    let bytes = code.as_bytes();
    let at = (0..bytes.len().saturating_sub(1))
        .find(|&i| bytes[i] == b'<' && bytes[i + 1].is_ascii_alphabetic())?;
    let name: String = code[at + 1..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    Some(name.to_ascii_lowercase())
}

/// `1.4.7` → `1_004_007`: at most 3 dot-separated parts, each below 1000, missing parts 0.
fn pack(v: &str) -> Option<u32> {
    let parts: Vec<&str> = v.split('.').collect();
    if parts.len() > 3 {
        return None;
    }
    let mut packed = 0;
    for i in 0..3 {
        let n = match parts.get(i) {
            Some(p) => p.parse::<u32>().ok().filter(|n| *n < 1000)?,
            None => 0,
        };
        packed = packed * 1000 + n;
    }
    Some(packed)
}

/// [`pack`] of the leading `[0-9.]` run of `s` (a trailing `.` dropped).
fn leading_version(s: &str) -> Option<u32> {
    let end = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    pack(s[..end].trim_end_matches('.'))
}

/// The packed `(lowest, highest)` inclusive intervals an AngularJS `versionRange` covers, e.g.
/// `"1.2.27-1.2.29/1.3.0-1.3.20"` → `[(1_002_027, 1_002_029), (1_003_000, 1_003_020)]`.
///
/// # Panics
/// The range has none of the known shapes.
fn angular_ranges(s: &str) -> Vec<(u32, u32)> {
    if s.starts_with("All versions") {
        return vec![(0, u32::MAX)];
    }
    if let Some(rest) = s.strip_prefix(">=") {
        let lo = leading_version(rest.trim())
            .unwrap_or_else(|| panic!("angularjs.json: bad versionRange {s:?}"));
        return vec![(lo, u32::MAX)];
    }
    let mut ranges = Vec::new();
    for part in s.split('/') {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let (Some(lo), Some(hi)) = (leading_version(a.trim()), leading_version(b.trim())) else {
            panic!("angularjs.json: bad versionRange {s:?}");
        };
        ranges.push((lo, hi));
    }
    assert!(!ranges.is_empty(), "angularjs.json: bad versionRange {s:?}");
    ranges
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

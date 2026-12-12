//! Embeds every `wordlists/*.txt` and `scripts/*.rhai` as the bundled wordlist and example
//! lists in `$OUT_DIR/wordlists.rs` and `$OUT_DIR/examples.rs`, sorted by name.

use std::fmt::Write as _;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=wordlists");
    println!("cargo:rerun-if-changed=scripts");
    embed("wordlists", "txt", "wordlists.rs");
    embed("scripts", "rhai", "examples.rs");
}

/// Writes `$OUT_DIR/{out}` as a `&[(stem, include_str!(abs path))]` expression over the
/// `*.{ext}` files directly in `$CARGO_MANIFEST_DIR/{dir}`, sorted by stem.
fn embed(dir: &str, ext: &str, out: &str) {
    let manifest_dir =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for entry in
        std::fs::read_dir(manifest_dir.join(dir)).unwrap_or_else(|e| panic!("read {dir}/: {e}"))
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
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(out_dir.join(out), s).unwrap_or_else(|e| panic!("write {out}: {e}"));
}

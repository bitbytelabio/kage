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

/// Writes `$OUT_DIR/{out}` as a `&[(stem, include_str!(path))]` expression over the `*.{ext}`
/// files directly in `$CARGO_MANIFEST_DIR/{dir}`, sorted by stem. The paths name
/// `CARGO_MANIFEST_DIR` rather than spell it out: cargo keeps this output when the checkout
/// moves.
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
        files.push(stem);
    }
    files.sort();

    let mut s = String::from("&[\n");
    for stem in &files {
        let path = format!("/{dir}/{stem}.{ext}");
        writeln!(
            s,
            "    ({stem:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {path:?}))),"
        )
        .expect("String writes are infallible");
    }
    s.push_str("]\n");
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(out_dir.join(out), s).unwrap_or_else(|e| panic!("write {out}: {e}"));
}

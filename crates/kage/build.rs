//! Embeds every `skill/references/*.md` (a link to `skills/kage`) as the bundled skill references in
//! `$OUT_DIR/references.rs`, sorted by name.

use std::fmt::Write as _;
use std::path::PathBuf;

const DIR: &str = "skill/references";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={DIR}");
    let manifest_dir =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let mut names = Vec::new();
    for entry in
        std::fs::read_dir(manifest_dir.join(DIR)).unwrap_or_else(|e| panic!("read {DIR}: {e}"))
    {
        let path = entry.unwrap_or_else(|e| panic!("{DIR} entry: {e}")).path();
        if !path.is_file() || path.extension().is_none_or(|e| e != "md") {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("UTF-8 file name");
        // `kage skill install --dir skills` generates api.md here; it is never bundled.
        if name != "api" {
            names.push(name.to_owned());
        }
    }
    names.sort();

    // The paths name `CARGO_MANIFEST_DIR` rather than spell it out: cargo keeps this output
    // when the checkout moves.
    let mut s = String::from("&[\n");
    for name in &names {
        let path = format!("/{DIR}/{name}.md");
        writeln!(
            s,
            "    ({name:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {path:?}))),"
        )
        .expect("String writes are infallible");
    }
    s.push_str("]\n");
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(out_dir.join("references.rs"), s)
        .unwrap_or_else(|e| panic!("write references.rs: {e}"));
}

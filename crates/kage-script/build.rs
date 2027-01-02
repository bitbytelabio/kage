//! Embeds the bundled Rhai examples for `kage ref`: the Intruder attack scripts and the passive
//! scan rules (files up to 32 KiB). `bundled/` links to the crates that own them.

use std::fmt::Write as _;
use std::path::Path;

const MAX_EXAMPLE: u64 = 32 * 1024;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dirs = [
        ("intruder", root.join("bundled/intruder")),
        ("scan", root.join("bundled/scan")),
    ];
    let mut out = String::from("pub(crate) static EXAMPLES: &[(&str, &str)] = &[\n");
    for (group, dir) in &dirs {
        // Cargo takes a watched path that does not exist for a change and rebuilds every time.
        let rd = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
        println!("cargo:rerun-if-changed={}", dir.display());
        let mut files: Vec<_> = rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "rhai"))
            .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.len() <= MAX_EXAMPLE))
            .collect();
        files.sort();
        for p in files {
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            let abs = std::fs::canonicalize(&p).unwrap_or(p.clone());
            let _ = writeln!(
                out,
                "    ({:?}, include_str!({:?})),",
                format!("{group}/{name}"),
                abs
            );
        }
    }
    out.push_str("];\n");
    let dest = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("examples.rs");
    std::fs::write(dest, out).expect("write examples.rs");
}

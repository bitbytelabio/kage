//! Embeds every `profiles/<browser>-<major>-<os>.json` as `PROFILE_FILES` in
//! `$OUT_DIR/profiles.rs`: desktop first, then by browser, newest major first, then by OS.

use std::cmp::Reverse;
use std::fmt::Write as _;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=profiles");
    println!("cargo:rerun-if-changed=build.rs");

    let manifest_dir =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    // Outside the repository btls comes from crates.io, whose release lacks APIs this feature uses.
    assert!(
        std::env::var_os("CARGO_FEATURE_BROWSER_FINGERPRINT").is_none()
            || manifest_dir.join("../../crates/kage-engine").exists(),
        "browser-fingerprint does not build from crates.io: install a release build \
         (https://kage.bitbytelab.io/guide/install/) or build the repository"
    );

    let dir = manifest_dir.join("profiles");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("read profiles/") {
        let path = entry.expect("profiles/ entry").path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("UTF-8 profile file name")
            .to_owned();
        let stem = name.trim_end_matches(".json").to_owned();
        let mut parts = stem.splitn(3, '-');
        let (Some(browser), Some(Ok(major)), Some(os)) = (
            parts.next(),
            parts.next().map(str::parse::<u32>),
            parts.next(),
        ) else {
            panic!("profiles/{name}: expected <browser>-<major>-<os>.json");
        };
        assert!(
            !browser.is_empty() && !os.is_empty(),
            "profiles/{name}: expected <browser>-<major>-<os>.json"
        );
        let key = (
            os == "android" || os == "ios",
            browser.to_owned(),
            Reverse(major),
            os.to_owned(),
        );
        files.push((key, stem, path));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = String::from("const PROFILE_FILES: &[(&str, &str)] = &[\n");
    for (_, stem, path) in &files {
        let path = path.to_str().expect("UTF-8 profile path");
        writeln!(out, "    ({stem:?}, include_str!({path:?})),")
            .expect("String writes are infallible");
    }
    out.push_str("];\n");
    let out_path = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR")).join("profiles.rs");
    std::fs::write(out_path, out).expect("write profiles.rs");
}

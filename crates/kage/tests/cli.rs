//! End-to-end checks of the `kage` binary.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A fresh directory under the system temp dir, removed on drop.
struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("kage-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create the test dir");
        Self(p)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `kage <args>` with the per-user state (the shared CA) under `dir/state`, from `dir`.
fn kage(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kage"))
        .current_dir(dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("KAGE_CONFIG_DIR", dir.join("config"))
        .env_remove("KAGE_DATA")
        .args(args)
        .output()
        .expect("run kage")
}

#[test]
fn ca_prints_trusted_cert_path() {
    let t = Tmp::new("ca");
    let out = kage(&t.0, &["ca"]);
    assert!(
        out.status.success(),
        "kage ca failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let path = String::from_utf8(out.stdout).expect("utf-8 stdout");
    let path = path.trim();
    assert_eq!(
        Path::new(path),
        t.0.join("state/kage/ca/kage-ca-cert.pem"),
        "the per-user CA, not a project's"
    );
    let pem = std::fs::read_to_string(path).expect("read CA cert");
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"), "{pem}");

    let again = kage(&t.0, &["ca"]);
    assert_eq!(String::from_utf8_lossy(&again.stdout).trim(), path);
    assert_eq!(
        std::fs::read_to_string(path).expect("read CA cert"),
        pem,
        "a second run reuses the CA"
    );
}

#[test]
fn removed_standalone_verbs_are_usage_errors() {
    let t = Tmp::new("har");
    // HAR moved to `kage export har` / `kage import har` (kaged).
    let out = kage(&t.0, &["har", "export", "--out", "x.har"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(!t.0.join("x.har").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn ca_trust_needs_keychain_flag_on_macos() {
    let t = Tmp::new("ca-trust");
    let out = kage(&t.0, &["ca", "trust"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--keychain"), "{stderr}");
}

#[cfg(target_os = "macos")]
#[test]
fn ca_status_reports_untrusted_keychain() {
    let t = Tmp::new("ca-status");
    let out = kage(&t.0, &["ca", "status"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON status");
    assert_eq!(v["store"]["store"], "keychain", "{v}");
    assert_eq!(
        v["store"]["installed"], false,
        "a fresh CA is not in the login Keychain: {v}"
    );
    assert_eq!(v["sha256"].as_str().map(str::len), Some(64), "{v}");
}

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

#[test]
fn empty_external_verb_returns_usage_json_without_panic_or_creating_data_dir() {
    let t = Tmp::new("empty-ext");
    let out = kage(&t.0, &["--", "--json"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON error on stdout");
    assert_eq!(v["error"]["code"], "usage", "{v}");
    assert!(
        !t.0.join("kage-data").exists(),
        "empty external verb must not create kage-data"
    );
}

#[test]
fn trailing_text_suppresses_json_error_line_on_pipe() {
    let t = Tmp::new("trail-text");
    let out = kage(&t.0, &["account", "new", "--text"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(
        out.stdout.is_empty(),
        "expected no JSON error on stdout with --text, got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(!t.0.join("kage-data").exists());
}

#[test]
fn help_unknown_plan_check_and_daemon_probes_never_create_data_dir() {
    let t = Tmp::new("lazy-data");
    let plan = t.0.join("ci.yaml");
    std::fs::write(&plan, "fail_on: high\ntimeout: 5m\n").unwrap();

    for (args, code) in [
        (&["send", "--help"][..], 0),
        (&["account", "--help"][..], 0),
        (&["account", "share", "--help"][..], 0),
        (&["nope"][..], 2),
        (&["daemon", "ls"][..], 0),
        (&["daemon", "status"][..], 4),
        (&["daemon", "stop"][..], 4),
    ] {
        let out = kage(&t.0, args);
        assert_eq!(out.status.code(), Some(code), "args={args:?} out={out:?}");
        assert!(
            !t.0.join("kage-data").exists(),
            "args={args:?} must not create ./kage-data"
        );
    }

    let out = kage(&t.0, &["plan", "check", plan.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(!t.0.join("kage-data").exists());

    // Huge plan timeout is rejected by `plan check` instead of overflowing `Instant`.
    let huge = t.0.join("huge.yaml");
    std::fs::write(&huge, "timeout: 999999999999999999h\n").unwrap();
    let out = kage(&t.0, &["plan", "check", huge.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(!t.0.join("kage-data").exists());
}

#[test]
fn oast_listen_help_exits_zero_and_conflicts_text_json() {
    let t = Tmp::new("oast-help");
    let out = kage(&t.0, &["oast", "listen", "--help"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--server"), "{stdout}");
    assert!(out.stderr.is_empty(), "{out:?}");

    let out = kage(&t.0, &["--text", "oast", "listen", "--json"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

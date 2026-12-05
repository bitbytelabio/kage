//! End-to-end checks of the `kage` binary.

use std::process::Command;

#[test]
fn ca_prints_trusted_cert_path() {
    let dir = std::env::temp_dir().join(format!("kage-cli-ca-{}", std::process::id()));
    let out = Command::new(env!("CARGO_BIN_EXE_kage"))
        .arg("--data")
        .arg(&dir)
        .arg("ca")
        .output()
        .expect("run kage");
    assert!(
        out.status.success(),
        "kage ca failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let path = String::from_utf8(out.stdout).expect("utf-8 stdout");
    let path = path.trim();
    assert!(path.ends_with("mitmproxy-ca-cert.pem"), "{path}");
    let pem = std::fs::read_to_string(path).expect("read CA cert");
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"), "{pem}");
    let _ = std::fs::remove_dir_all(&dir);
}

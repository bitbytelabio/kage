//! The per-user Kage CA every project shares, and the OS trust store browsers read: the NSS
//! shared DB on Linux (installed automatically when a browser starts), the login Keychain on
//! macOS (only through `kage ca trust --keychain`: every app of the user trusts it). On Linux,
//! `kage ca trust --system` also opts into the distro's system trust store (anchor dir plus
//! `update-ca-certificates` / `update-ca-trust`, through sudo), which Go, Rust and OpenSSL programs
//! read.
//!
//! Removal matches Kage's entries by certificate hash (Keychain) or by the `kage-ca-*` NSS
//! nickname, never by subject name.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use base64::Engine as _;
use sha2::{Digest, Sha256};

/// A trust store operation that did not happen.
#[derive(Debug)]
pub enum TrustError {
    /// The store's command-line tool is not on `PATH`.
    ToolMissing(&'static str),
    Failed(String),
}

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ToolMissing("certutil") => {
                f.write_str("certutil not found on PATH (install libnss3-tools or nss-tools)")
            }
            Self::ToolMissing(tool) => write!(f, "{tool} not found on PATH"),
            Self::Failed(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for TrustError {}

impl From<std::io::Error> for TrustError {
    fn from(e: std::io::Error) -> Self {
        Self::Failed(e.to_string())
    }
}

/// The shared CA on disk.
#[derive(Debug, Clone)]
pub struct UserCa {
    /// Holds [`kage_engine::CA_KEY_FILE`] and [`kage_engine::CA_CERT_FILE`].
    pub dir: PathBuf,
    /// The root certificate (PEM) clients trust.
    pub cert: PathBuf,
    /// Lowercase hex SHA-256 of the certificate DER.
    pub sha256: String,
}

/// The store browsers read on this OS: `nss`, `keychain`, or `spki` (none; the SPKI flag).
pub const STORE: &str = if cfg!(target_os = "linux") {
    "nss"
} else if cfg!(target_os = "macos") {
    "keychain"
} else {
    "spki"
};

/// The per-user CA (`kage_rpc::paths::user_ca_dir`), created on first use.
pub fn ensure() -> Result<UserCa, TrustError> {
    let dir = kage_rpc::paths::user_ca_dir().ok_or_else(|| {
        TrustError::Failed("no per-user kage dir: set HOME or XDG_STATE_HOME".into())
    })?;
    ensure_in(&dir)
}

/// The CA in `dir`, generated under `dir/ca.lock` when missing so that concurrent callers
/// (two kageds starting at once) end up with one CA.
pub fn ensure_in(dir: &Path) -> Result<UserCa, TrustError> {
    kage_rpc::paths::create_dir_0700(dir)?;
    let ca = locked(dir, || {
        kage_engine::SelfSignCa::open(dir)
            .map_err(|e| TrustError::Failed(format!("open the Kage CA in {}: {e}", dir.display())))
    })?;
    Ok(UserCa {
        dir: dir.to_path_buf(),
        cert: dir.join(kage_engine::CA_CERT_FILE),
        sha256: hex::encode(Sha256::digest(ca.root_cert_der())),
    })
}

/// Describes the certificate `pem` read from `cert` (its first `CERTIFICATE` block).
pub fn load(cert: &Path, pem: &str) -> Result<UserCa, TrustError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let no_cert = || TrustError::Failed(format!("{}: no CERTIFICATE block", cert.display()));
    let start = pem.find(BEGIN).ok_or_else(no_cert)? + BEGIN.len();
    let len = pem[start..].find(END).ok_or_else(no_cert)?;
    let b64: String = pem[start..start + len]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| TrustError::Failed(format!("{}: {e}", cert.display())))?;
    Ok(UserCa {
        dir: cert.parent().map_or_else(PathBuf::new, Path::to_path_buf),
        cert: cert.to_path_buf(),
        sha256: hex::encode(Sha256::digest(&der)),
    })
}

fn nickname(ca: &UserCa) -> String {
    format!("kage-ca-{}", &ca.sha256[..16])
}

/// Runs `f` holding the exclusive `dir/ca.lock` (released when the file closes).
fn locked<T>(dir: &Path, f: impl FnOnce() -> Result<T, TrustError>) -> Result<T, TrustError> {
    let lock = kage_rpc::paths::open_lock(&dir.join("ca.lock"))?;
    lock.lock()?;
    f()
}

// ---------------------------------------------------------------- NSS

/// In the CA dir after `kage ca untrust`: browser starts leave the NSS DB alone (and use the SPKI
/// flag) until `kage ca trust`.
const NSS_OPT_OUT: &str = "nss-untrusted";

/// The NSS DB Chromium reads (`crypto/nss_util.cc`); `None` without `HOME`.
pub fn nss_db_default() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty())?;
    Some(nss_db_for(
        Path::new(&home),
        std::env::var_os("XDG_DATA_HOME").as_deref(),
    ))
}

/// `~/.pki/nssdb` when that directory exists, else `${XDG_DATA_HOME:-~/.local/share}/pki/nssdb`.
fn nss_db_for(home: &Path, xdg_data_home: Option<&OsStr>) -> PathBuf {
    let legacy = home.join(".pki/nssdb");
    if legacy.is_dir() {
        return legacy;
    }
    match xdg_data_home.filter(|d| !d.is_empty()) {
        Some(d) => Path::new(d).join("pki/nssdb"),
        None => home.join(".local/share/pki/nssdb"),
    }
}

/// Whether `db` lists the CA under its Kage nickname as a trusted SSL CA (`C` in the SSL field).
pub fn nss_installed(db: &Path, ca: &UserCa) -> Result<bool, TrustError> {
    if !db.join("cert9.db").is_file() {
        return Ok(false);
    }
    let listing = succeeded("-L", certutil("-L", db, &[])?)?;
    let nick = nickname(ca);
    Ok(String::from_utf8_lossy(&listing.stdout)
        .lines()
        .any(|line| {
            let mut words = line.split_whitespace();
            words.next() == Some(nick.as_str())
                && words
                    .last()
                    .and_then(|trust| trust.split(',').next())
                    .is_some_and(|ssl| ssl.contains('C'))
        }))
}

/// `kage ca trust`: clears the `kage ca untrust` opt-out, then adds the CA to `db` as a trusted
/// SSL CA (`C,,`), creating the DB when missing. Idempotent.
pub fn nss_install(db: &Path, ca: &UserCa) -> Result<(), TrustError> {
    locked(&ca.dir, || {
        if let Err(e) = std::fs::remove_file(ca.dir.join(NSS_OPT_OUT))
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e.into());
        }
        nss_add(db, ca)
    })
}

/// `kage ca untrust`: records the opt-out (browser starts stop adding the CA), then removes every
/// Kage entry of `db`; returns how many nicknames it removed.
pub fn nss_untrust(db: &Path, ca: &UserCa) -> Result<usize, TrustError> {
    locked(&ca.dir, || {
        std::fs::write(ca.dir.join(NSS_OPT_OUT), b"")?;
        nss_remove_all(db)
    })
}

/// A browser start: adds the CA to `db` unless the user ran `kage ca untrust`; returns whether
/// `db` trusts it.
fn nss_auto_install(db: &Path, ca: &UserCa) -> Result<bool, TrustError> {
    locked(&ca.dir, || {
        if ca.dir.join(NSS_OPT_OUT).exists() {
            return Ok(false);
        }
        nss_add(db, ca)?;
        Ok(true)
    })
}

/// [`nss_install`] without the lock and the opt-out.
fn nss_add(db: &Path, ca: &UserCa) -> Result<(), TrustError> {
    if !db.join("cert9.db").is_file() {
        kage_rpc::paths::create_dir_0700(db)?;
        succeeded("-N", certutil("-N", db, &[])?)?;
    }
    if nss_installed(db, ca)? {
        return Ok(());
    }
    let nick = nickname(ca);
    let args = [
        OsStr::new("-n"),
        OsStr::new(&nick),
        OsStr::new("-t"),
        OsStr::new("C,,"),
        OsStr::new("-i"),
        ca.cert.as_os_str(),
    ];
    let added = certutil("-A", db, &args)?;
    if !added.status.success() {
        // A DB with a password stores the cert but not its trust: drop that half entry.
        let _ = certutil("-D", db, &[OsStr::new("-n"), OsStr::new(&nick)]);
    }
    succeeded("-A", added)?;
    Ok(())
}

/// Deletes every Kage entry (`kage-ca-<16 hex>`) of `db`; returns how many nicknames it removed.
pub fn nss_remove_all(db: &Path) -> Result<usize, TrustError> {
    if !db.join("cert9.db").is_file() {
        return Ok(0);
    }
    let listing = succeeded("-L", certutil("-L", db, &[])?)?;
    let nicks = kage_nicknames(&String::from_utf8_lossy(&listing.stdout));
    for nick in &nicks {
        succeeded(
            "-D",
            certutil("-D", db, &[OsStr::new("-n"), OsStr::new(nick)])?,
        )?;
    }
    Ok(nicks.len())
}

/// Kage's nicknames ([`nickname`]'s `kage-ca-<16 lowercase hex>`) in a `certutil -L` listing,
/// each once.
fn kage_nicknames(listing: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in listing.lines() {
        if let Some(nick) = line.split_whitespace().next()
            && is_kage_nickname(nick)
            && !out.iter().any(|n| n == nick)
        {
            out.push(nick.to_owned());
        }
    }
    out
}

/// Whether `s` is a [`nickname`] Kage mints: `kage-ca-<16 lowercase hex>`.
fn is_kage_nickname(s: &str) -> bool {
    s.strip_prefix("kage-ca-")
        .is_some_and(|h| h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// `certutil <cmd> -d sql:<db> -f /dev/null <rest>`, output captured. The empty password file
/// creates DBs without a password and makes a DB that has one fail at once: without it, certutil
/// asks on the terminal, and with none it retries forever.
fn certutil(cmd: &str, db: &Path, rest: &[&OsStr]) -> Result<Output, TrustError> {
    let mut dbarg = OsString::from("sql:");
    dbarg.push(db);
    Command::new("certutil")
        .arg(cmd)
        .arg("-d")
        .arg(dbarg)
        .args(["-f", "/dev/null"])
        .args(rest)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| tool_err("certutil", &e))
}

/// `out` when certutil exited 0, else its stderr as the error.
fn succeeded(cmd: &str, out: Output) -> Result<Output, TrustError> {
    if out.status.success() {
        return Ok(out);
    }
    Err(TrustError::Failed(format!(
        "certutil {cmd}: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    )))
}

fn tool_err(tool: &'static str, e: &std::io::Error) -> TrustError {
    if e.kind() == std::io::ErrorKind::NotFound {
        TrustError::ToolMissing(tool)
    } else {
        TrustError::Failed(format!("run {tool}: {e}"))
    }
}

// ---------------------------------------------------------------- Linux system store

/// Anchor directories of the distro trust stores (relative to `/`) and the command that rebuilds
/// the bundle from them, probed in order. Every one accepts a `.crt` file (Debian requires it).
const SYSTEM_STORES: [(&str, &[&str]); 4] = [
    (
        "usr/local/share/ca-certificates",
        &["update-ca-certificates"],
    ), // Debian, Ubuntu, Alpine
    (
        "etc/pki/ca-trust/source/anchors",
        &["update-ca-trust", "extract"],
    ), // Fedora, RHEL
    (
        "etc/ca-certificates/trust-source/anchors",
        &["update-ca-trust", "extract"],
    ), // Arch
    ("etc/pki/trust/anchors", &["update-ca-certificates"]), // openSUSE
];

/// The first [`SYSTEM_STORES`] anchor dir under `root` that exists, with its update command.
fn system_store_under(root: &Path) -> Option<(PathBuf, &'static [&'static str])> {
    SYSTEM_STORES.iter().find_map(|(dir, update)| {
        let p = root.join(dir);
        p.is_dir().then_some((p, *update))
    })
}

fn system_store() -> Option<(PathBuf, &'static [&'static str])> {
    system_store_under(Path::new("/"))
}

fn no_system_store() -> TrustError {
    let dirs: Vec<&str> = SYSTEM_STORES.iter().map(|(d, _)| *d).collect();
    TrustError::Failed(format!(
        "no system trust store found (looked for /{})",
        dirs.join(", /")
    ))
}

/// Where [`system_install`] puts the CA; `None` without a system store.
pub fn system_anchor(ca: &UserCa) -> Option<PathBuf> {
    system_store().map(|(dir, _)| dir.join(format!("{}.crt", nickname(ca))))
}

/// Whether the system store's anchor dir holds this CA (byte-identical file).
pub fn system_installed(ca: &UserCa) -> Result<bool, TrustError> {
    let Some(anchor) = system_anchor(ca) else {
        return Ok(false);
    };
    if !anchor.exists() {
        return Ok(false);
    }
    Ok(std::fs::read(anchor)? == std::fs::read(&ca.cert)?)
}

/// Runs `program args` as root: directly when already root, else through `sudo` (which may
/// prompt on the terminal).
fn privileged(program: &'static str, args: &[&OsStr]) -> Result<(), TrustError> {
    let root = nix::unistd::geteuid().is_root();
    let (shown, mut cmd) = if root {
        (program, Command::new(program))
    } else {
        let mut c = Command::new("sudo");
        c.arg("--").arg(program);
        ("sudo", c)
    };
    // stdout carries the CLI's JSON: the update tools' progress goes to stderr.
    let status = cmd
        .args(args)
        .stdout(std::io::stderr())
        .status()
        .map_err(|e| tool_err(shown, &e))?;
    if !status.success() {
        let code = status
            .code()
            .map_or_else(|| "a signal".to_owned(), |c| format!("exit {c}"));
        let mut cmdline = program.to_owned();
        for a in args {
            cmdline.push(' ');
            cmdline.push_str(&a.to_string_lossy());
        }
        return Err(TrustError::Failed(format!(
            "{shown} failed ({code}); run it as root: {cmdline}"
        )));
    }
    Ok(())
}

/// `kage ca trust --system`: copies the CA into the distro's anchor dir and rebuilds the system
/// bundle (root; runs sudo). Idempotent.
pub fn system_install(ca: &UserCa) -> Result<(), TrustError> {
    let Some((dir, update)) = system_store() else {
        return Err(no_system_store());
    };
    if system_installed(ca)? {
        return Ok(());
    }
    let anchor = dir.join(format!("{}.crt", nickname(ca)));
    privileged(
        "install",
        &[
            OsStr::new("-m"),
            OsStr::new("0644"),
            ca.cert.as_os_str(),
            anchor.as_os_str(),
        ],
    )?;
    let rest: Vec<&OsStr> = update[1..].iter().map(OsStr::new).collect();
    privileged(update[0], &rest)?;
    if !system_installed(ca)? {
        return Err(TrustError::Failed(
            "the system trust store still lacks the Kage CA".into(),
        ));
    }
    Ok(())
}

/// `kage ca untrust --system`: deletes every Kage anchor (`kage-ca-<16 hex>.crt`) from the system
/// store and rebuilds the bundle; returns how many files it removed.
pub fn system_remove_all() -> Result<usize, TrustError> {
    let Some((dir, update)) = system_store() else {
        return Ok(0);
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name
            .to_str()
            .and_then(|n| n.strip_suffix(".crt"))
            .is_some_and(is_kage_nickname)
        {
            paths.push(entry.path());
        }
    }
    if paths.is_empty() {
        return Ok(0);
    }
    let mut args: Vec<&OsStr> = vec![OsStr::new("-f")];
    args.extend(paths.iter().map(|p| p.as_os_str()));
    privileged("rm", &args)?;
    let rest: Vec<&OsStr> = update[1..].iter().map(OsStr::new).collect();
    privileged(update[0], &rest)?;
    Ok(paths.len())
}

/// The system store's state for `ca`; `None` off Linux.
pub fn system_status(ca: &UserCa) -> Option<StoreState> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let Some(anchor) = system_anchor(ca) else {
        return Some(StoreState {
            store: "system",
            location: String::new(),
            installed: None,
            error: Some("no system trust store found".into()),
        });
    };
    let (installed, error) = match system_installed(ca) {
        Ok(b) => (Some(b), None),
        Err(e) => (None, Some(e.to_string())),
    };
    Some(StoreState {
        store: "system",
        location: anchor.display().to_string(),
        installed,
        error,
    })
}

// ---------------------------------------------------------------- Keychain

fn login_keychain() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty())?;
    Some(Path::new(&home).join("Library/Keychains/login.keychain-db"))
}

fn login_keychain_or_err() -> Result<PathBuf, TrustError> {
    login_keychain().ok_or_else(|| TrustError::Failed("HOME is not set: no login Keychain".into()))
}

/// Whether the user's trust settings make the CA a trusted SSL root.
pub fn keychain_trusted(ca: &UserCa) -> Result<bool, TrustError> {
    let status = Command::new("security")
        .args(["verify-cert", "-c"])
        .arg(&ca.cert)
        .args(["-l", "-L", "-q", "-p", "ssl"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| tool_err("security", &e))?;
    Ok(status.success())
}

/// Adds the CA to the login Keychain as a trusted SSL root. macOS asks for the user's password
/// in a dialog, so this needs a GUI login session.
pub fn keychain_install(ca: &UserCa) -> Result<(), TrustError> {
    if keychain_trusted(ca)? {
        return Ok(());
    }
    let status = Command::new("security")
        .args(["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k"])
        .arg(login_keychain_or_err()?)
        .arg(&ca.cert)
        .status()
        .map_err(|e| tool_err("security", &e))?;
    if !status.success() {
        let code = status
            .code()
            .map_or_else(|| "a signal".to_owned(), |c| format!("exit {c}"));
        return Err(TrustError::Failed(format!(
            "security add-trusted-cert failed ({code}); it needs a GUI login session to confirm"
        )));
    }
    if !keychain_trusted(ca)? {
        return Err(TrustError::Failed(
            "the login Keychain still does not trust the Kage CA (dialog cancelled?)".into(),
        ));
    }
    Ok(())
}

/// Deletes the CA (by SHA-256) and its user trust settings from the login Keychain; absent is
/// not an error.
pub fn keychain_remove(ca: &UserCa) -> Result<(), TrustError> {
    let out = Command::new("security")
        .args(["delete-certificate", "-Z"])
        .arg(ca.sha256.to_ascii_uppercase())
        .arg("-t")
        .arg(login_keychain_or_err()?)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| tool_err("security", &e))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    if err.contains("Unable to delete") {
        return Ok(());
    }
    Err(TrustError::Failed(format!(
        "security delete-certificate: {}",
        err.trim()
    )))
}

// ---------------------------------------------------------------- what the CLI and browsers use

/// Whether the store browsers read on this OS holds the CA.
#[derive(Debug, serde::Serialize)]
pub struct StoreState {
    /// [`STORE`].
    pub store: &'static str,
    /// The NSS DB directory or the Keychain file.
    pub location: String,
    /// `None` when the store could not be asked (see `error`).
    pub installed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The store's state for `ca`; `None` on an OS without a supported store.
pub fn status(ca: &UserCa) -> Option<StoreState> {
    let (location, asked) = if cfg!(target_os = "linux") {
        match nss_db_default() {
            Some(db) => (db.display().to_string(), nss_installed(&db, ca)),
            None => (
                String::new(),
                Err(TrustError::Failed("HOME is not set: no NSS DB".into())),
            ),
        }
    } else if cfg!(target_os = "macos") {
        let location = login_keychain().map_or_else(String::new, |p| p.display().to_string());
        (location, keychain_trusted(ca))
    } else {
        return None;
    };
    let (installed, error) = match asked {
        Ok(b) => (Some(b), None),
        Err(e) => (None, Some(e.to_string())),
    };
    Some(StoreState {
        store: STORE,
        location,
        installed,
        error,
    })
}

/// Whether browsers trust `ca` through the OS store. On Linux this installs it in the NSS DB
/// first, unless the user ran `kage ca untrust`; on macOS it only checks the login Keychain.
pub fn trusted_for_browsers(ca: &UserCa) -> Result<bool, TrustError> {
    if cfg!(target_os = "linux") {
        let db = nss_db_default().ok_or_else(|| {
            TrustError::Failed("HOME is not set: no NSS DB to install the Kage CA in".into())
        })?;
        nss_auto_install(&db, ca)
    } else if cfg!(target_os = "macos") {
        keychain_trusted(ca)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory under the system temp dir, removed on drop.
    struct Tmp(PathBuf);

    impl Tmp {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("kage-ca-{name}-{}", std::process::id()));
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

    fn has_certutil() -> bool {
        Command::new("certutil")
            .arg("-H")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }

    #[test]
    fn nss_db_precedence() {
        let t = Tmp::new("nssdb-for");
        let home = t.0.join("home");
        std::fs::create_dir_all(&home).unwrap();
        assert_eq!(
            nss_db_for(&home, Some(OsStr::new("/x"))),
            Path::new("/x/pki/nssdb")
        );
        assert_eq!(
            nss_db_for(&home, Some(OsStr::new(""))),
            home.join(".local/share/pki/nssdb"),
            "an empty XDG_DATA_HOME counts as unset"
        );
        assert_eq!(nss_db_for(&home, None), home.join(".local/share/pki/nssdb"));
        std::fs::create_dir_all(home.join(".pki/nssdb")).unwrap();
        assert_eq!(
            nss_db_for(&home, Some(OsStr::new("/x"))),
            home.join(".pki/nssdb"),
            "an existing ~/.pki/nssdb wins"
        );
    }

    #[test]
    fn kage_nicknames_from_listing() {
        let listing = "\nCertificate Nickname                                         Trust Attributes\n                                                             SSL,S/MIME,JAR/XPI\n\nkage-ca-0123456789abcdef                                     C,,\nother                                                        CT,,\nkage-ca-backup                                               C,,\nkage-ca-0123456789ABCDEF                                     C,,\nkage-ca-0123456789abcdef                                     C,,\n";
        assert_eq!(
            kage_nicknames(listing),
            ["kage-ca-0123456789abcdef"],
            "only the nicknames Kage mints, each once"
        );
        let anchor = |f: &str| f.strip_suffix(".crt").is_some_and(is_kage_nickname);
        assert!(anchor("kage-ca-0123456789abcdef.crt"));
        assert!(!anchor("kage-ca-xyz.crt"));
    }

    #[test]
    fn system_store_probe_order() {
        let t = Tmp::new("system-store");
        let mk = |d: &str| std::fs::create_dir_all(t.0.join(d)).unwrap();
        mk("etc/pki/ca-trust/source/anchors");
        mk("etc/pki/trust/anchors");
        assert_eq!(
            system_store_under(&t.0),
            Some((
                t.0.join("etc/pki/ca-trust/source/anchors"),
                &["update-ca-trust", "extract"][..]
            ))
        );
        mk("usr/local/share/ca-certificates");
        assert_eq!(
            system_store_under(&t.0),
            Some((
                t.0.join("usr/local/share/ca-certificates"),
                &["update-ca-certificates"][..]
            ))
        );
    }

    #[test]
    fn concurrent_ensure_makes_one_ca() {
        let t = Tmp::new("ensure");
        let dir = t.0.join("ca");
        let shas: Vec<String> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..8)
                .map(|_| s.spawn(|| ensure_in(&dir).expect("ensure the CA").sha256))
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(
            shas.iter().all(|s| s == &shas[0]),
            "every caller sees the CA the first one generated: {shas:?}"
        );
        let keys = std::fs::read_dir(&dir)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() == OsStr::new(kage_engine::CA_KEY_FILE))
            .count();
        assert_eq!(keys, 1);

        let ca = ensure_in(&dir).unwrap();
        let pem = std::fs::read_to_string(&ca.cert).unwrap();
        let loaded = load(&ca.cert, &pem).unwrap();
        assert_eq!(loaded.sha256, ca.sha256, "load hashes the same DER");
        assert_eq!(loaded.dir, ca.dir);
    }

    #[test]
    fn nss_round_trip() {
        if !has_certutil() {
            eprintln!("certutil not on PATH: skipping the NSS round trip");
            return;
        }
        let t = Tmp::new("nss");
        let ca = ensure_in(&t.0.join("ca")).unwrap();
        let db = t.0.join("nssdb");

        assert!(!nss_installed(&db, &ca).unwrap(), "no DB yet");
        nss_install(&db, &ca).unwrap();
        nss_install(&db, &ca).expect("a second install is a no-op");
        assert!(nss_installed(&db, &ca).unwrap());

        let listing = certutil("-L", &db, &[]).unwrap();
        let listing = String::from_utf8_lossy(&listing.stdout);
        let nick = nickname(&ca);
        assert_eq!(
            listing
                .lines()
                .filter(|l| l.split_whitespace().next() == Some(nick.as_str()))
                .count(),
            1,
            "{listing}"
        );

        assert_eq!(nss_untrust(&db, &ca).unwrap(), 1);
        assert!(!nss_installed(&db, &ca).unwrap());
        assert_eq!(nss_remove_all(&db).unwrap(), 0);
        assert!(
            !nss_auto_install(&db, &ca).unwrap() && !nss_installed(&db, &ca).unwrap(),
            "a browser start does not undo kage ca untrust"
        );
        nss_install(&db, &ca).unwrap();
        assert!(
            nss_auto_install(&db, &ca).unwrap(),
            "kage ca trust lifts the opt-out"
        );
    }

    /// certutil must never wait for a password: run `f` on a thread and give up after 30 s.
    fn bounded<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(30))
            .expect("certutil returned instead of prompting for a password")
    }

    #[test]
    fn nss_db_with_password_fails_fast_and_clean() {
        if !has_certutil() {
            eprintln!("certutil not on PATH: skipping");
            return;
        }
        let t = Tmp::new("nss-pw");
        let ca = ensure_in(&t.0.join("ca")).unwrap();
        let db = t.0.join("nssdb");
        std::fs::create_dir_all(&db).unwrap();
        let pw = t.0.join("pw");
        std::fs::write(&pw, "secret\n").unwrap();
        let mut dbarg = OsString::from("sql:");
        dbarg.push(&db);
        let made = Command::new("certutil")
            .args([OsStr::new("-N"), OsStr::new("-d"), &dbarg, OsStr::new("-f")])
            .arg(&pw)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");

        let (db2, ca2) = (db.clone(), ca.clone());
        assert!(bounded(move || nss_install(&db2, &ca2)).is_err());
        assert!(!nss_installed(&db, &ca).unwrap());
        let listing = certutil("-L", &db, &[]).unwrap();
        assert!(
            !String::from_utf8_lossy(&listing.stdout).contains(&nickname(&ca)),
            "no half-added entry without trust is left behind"
        );

        // A key DB without its cert DB: certutil -N would ask for the old password.
        std::fs::remove_file(db.join("cert9.db")).unwrap();
        let (db3, ca3) = (db.clone(), ca.clone());
        assert!(bounded(move || nss_install(&db3, &ca3)).is_err());
    }
}

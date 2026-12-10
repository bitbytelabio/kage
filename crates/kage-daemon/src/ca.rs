//! The per-user Kage CA every project shares, and the OS trust store browsers read: the NSS
//! shared DB on Linux (installed automatically when a browser starts), the login Keychain on
//! macOS (only through `kage ca trust --keychain`: every app of the user trusts it).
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
        dir: cert.parent().map(Path::to_path_buf).unwrap_or_default(),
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

/// Whether `db` holds the CA under its Kage nickname.
pub fn nss_installed(db: &Path, ca: &UserCa) -> Result<bool, TrustError> {
    if !db.join("cert9.db").is_file() {
        return Ok(false);
    }
    let nick = nickname(ca);
    Ok(certutil("-L", db, &[OsStr::new("-n"), OsStr::new(&nick)])?
        .status
        .success())
}

/// Adds the CA to `db` as a trusted SSL CA (`C,,`), creating the DB when missing. Idempotent.
pub fn nss_install(db: &Path, ca: &UserCa) -> Result<(), TrustError> {
    locked(&ca.dir, || {
        if !db.join("cert9.db").is_file() {
            kage_rpc::paths::create_dir_0700(db)?;
            succeeded("-N", certutil("-N", db, &[OsStr::new("--empty-password")])?)?;
        }
        if !nss_installed(db, ca)? {
            let nick = nickname(ca);
            let args = [
                OsStr::new("-n"),
                OsStr::new(&nick),
                OsStr::new("-t"),
                OsStr::new("C,,"),
                OsStr::new("-i"),
                ca.cert.as_os_str(),
            ];
            succeeded("-A", certutil("-A", db, &args)?)?;
        }
        Ok(())
    })
}

/// Deletes every `kage-ca-*` entry of `db`; returns how many nicknames it removed.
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

/// Kage's nicknames in a `certutil -L` listing, each once.
fn kage_nicknames(listing: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in listing.lines() {
        if let Some(nick) = line.split_whitespace().next()
            && nick.starts_with("kage-ca-")
            && !out.iter().any(|n| n == nick)
        {
            out.push(nick.to_owned());
        }
    }
    out
}

/// `certutil <cmd> -d sql:<db> <rest>`, output captured.
fn certutil(cmd: &str, db: &Path, rest: &[&OsStr]) -> Result<Output, TrustError> {
    let mut dbarg = OsString::from("sql:");
    dbarg.push(db);
    Command::new("certutil")
        .arg(cmd)
        .arg("-d")
        .arg(dbarg)
        .args(rest)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| tool_err("certutil", e))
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

fn tool_err(tool: &'static str, e: std::io::Error) -> TrustError {
    if e.kind() == std::io::ErrorKind::NotFound {
        TrustError::ToolMissing(tool)
    } else {
        TrustError::Failed(format!("run {tool}: {e}"))
    }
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
        .map_err(|e| tool_err("security", e))?;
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
        .map_err(|e| tool_err("security", e))?;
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
        .map_err(|e| tool_err("security", e))?;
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
        let location = login_keychain()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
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
/// first; on macOS it only checks the login Keychain.
pub fn trusted_for_browsers(ca: &UserCa) -> Result<bool, TrustError> {
    if cfg!(target_os = "linux") {
        let db = nss_db_default().ok_or_else(|| {
            TrustError::Failed("HOME is not set: no NSS DB to install the Kage CA in".into())
        })?;
        nss_install(&db, ca)?;
        Ok(true)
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
        let listing = "\nCertificate Nickname                                         Trust Attributes\n                                                             SSL,S/MIME,JAR/XPI\n\nkage-ca-0123456789abcdef                                     C,,\nother                                                        CT,,\nkage-ca-0123456789abcdef                                     C,,\n";
        assert_eq!(kage_nicknames(listing), ["kage-ca-0123456789abcdef"]);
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

        assert_eq!(nss_remove_all(&db).unwrap(), 1);
        assert!(!nss_installed(&db, &ca).unwrap());
        assert_eq!(nss_remove_all(&db).unwrap(), 0);
    }
}

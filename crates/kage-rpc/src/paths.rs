//! Where a `kaged` lives: the per-data-directory registry (`<data>/_kaged/`), its Unix socket
//! and the per-user index `kage daemon ls` reads.
//!
//! ```text
//! <data>/_kaged/kaged.json   Record (0600), written atomically
//! <data>/_kaged/kaged.lock   flocked for the daemon's lifetime: the authority on liveness
//! <data>/_kaged/spawn.lock   serialises auto-spawns
//! <data>/_kaged/kaged.log    the managed daemon's stdio
//! <data>/_kaged/proxy.addr   the persisted proxy listen address
//! ```

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The registry files of one data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonPaths {
    /// The canonical data directory.
    pub data: PathBuf,
    /// `<data>/_kaged`.
    pub dir: PathBuf,
    pub record: PathBuf,
    pub lock: PathBuf,
    pub spawn_lock: PathBuf,
    pub log: PathBuf,
    pub proxy_addr: PathBuf,
    /// The daemon's Unix socket (outside the data directory: `sun_path` is short).
    pub socket: PathBuf,
}

impl DaemonPaths {
    /// Paths of the canonical data directory `data`.
    pub fn new(data: &Path) -> Self {
        let dir = data.join("_kaged");
        Self {
            data: data.to_path_buf(),
            record: dir.join("kaged.json"),
            lock: dir.join("kaged.lock"),
            spawn_lock: dir.join("spawn.lock"),
            log: dir.join("kaged.log"),
            proxy_addr: dir.join("proxy.addr"),
            socket: socket_path(data),
            dir,
        }
    }

    /// Creates `_kaged/` (0700) and the socket directory (0700).
    pub fn ensure_dirs(&self) -> io::Result<()> {
        create_dir_0700(&self.dir)?;
        if let Some(parent) = self.socket.parent() {
            create_dir_0700(parent)?;
        }
        Ok(())
    }
}

/// First 16 hex digits of SHA-256 over the canonical data directory path.
pub fn data_key(data: &Path) -> String {
    let digest = Sha256::digest(data.as_os_str().as_encoded_bytes());
    hex::encode(&digest[..8])
}

/// `$XDG_RUNTIME_DIR/kage`, else `$TMPDIR/kage-$UID` (else `/tmp/kage-$UID`).
pub fn runtime_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir).join("kage");
    }
    let tmp = std::env::var_os("TMPDIR")
        .filter(|d| !d.is_empty())
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
    tmp.join(format!("kage-{}", nix::unistd::getuid().as_raw()))
}

/// The Unix socket of the daemon serving `data` (canonical).
/// A path that would not fit `sun_path` (104 bytes on macOS) falls back to `/tmp/kage-$UID`.
pub fn socket_path(data: &Path) -> PathBuf {
    let name = format!("{}.sock", data_key(data));
    let p = runtime_dir().join(&name);
    if p.as_os_str().len() < 100 {
        return p;
    }
    PathBuf::from(format!("/tmp/kage-{}", nix::unistd::getuid().as_raw())).join(name)
}

/// The per-user daemon index: `$XDG_STATE_HOME/kage/kaged`, else
/// `~/.local/state/kage/kaged` (Linux) or `~/Library/Application Support/kage/kaged` (macOS).
pub fn user_index_dir() -> Option<PathBuf> {
    Some(user_kage_dir()?.join("kaged"))
}

/// The per-user Kage CA shared by every project: `<user kage dir>/ca`.
pub fn user_ca_dir() -> Option<PathBuf> {
    Some(user_kage_dir()?.join("ca"))
}

/// `$XDG_STATE_HOME/kage`, else `~/Library/Application Support/kage` (macOS) or
/// `~/.local/state/kage`. A relative `XDG_STATE_HOME` is ignored, as the XDG spec says: the CA key
/// must not land under whatever directory kage runs from.
pub fn user_kage_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME").filter(|d| Path::new(d).is_absolute()) {
        return Some(PathBuf::from(dir).join("kage"));
    }
    let home = PathBuf::from(std::env::var_os("HOME").filter(|h| !h.is_empty())?);
    if cfg!(target_os = "macos") {
        Some(home.join("Library/Application Support/kage"))
    } else {
        Some(home.join(".local/state/kage"))
    }
}

/// The per-user settings directory: `$KAGE_CONFIG_DIR` when set and absolute, else `~/.kage`.
/// Settings files only (`config.toml`, `desktop.toml`): the CA ([`user_ca_dir`]) and the daemon
/// index ([`user_index_dir`]) stay under [`user_kage_dir`].
pub fn user_config_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("KAGE_CONFIG_DIR").filter(|d| Path::new(d).is_absolute()) {
        return Some(PathBuf::from(dir));
    }
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty())?;
    Some(PathBuf::from(home).join(".kage"))
}

/// What a running `kaged` publishes in `kaged.json` (and the per-user index).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub pid: u32,
    pub socket: PathBuf,
    /// `http://host:port` of the capture proxy.
    pub proxy_addr: String,
    pub version: String,
    pub protocol: u32,
    pub managed: bool,
    pub started_at: i64,
    pub data_dir: PathBuf,
}

impl Record {
    pub fn read(path: &Path) -> io::Result<Self> {
        let raw = fs::read(path)?;
        serde_json::from_slice(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Writes `path` atomically with mode 0600.
    pub fn write(&self, path: &Path) -> io::Result<()> {
        let raw = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        write_atomic_0600(path, &raw)
    }
}

/// Temp-file names of [`write_atomic_0600`] taken by this process.
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Writes `bytes` to `path` through a 0600 temp file and a rename. Every call has its own
/// temp file, so concurrent writers never interleave; a failed write leaves none behind.
pub fn write_atomic_0600(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut name = path
        .file_name()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "write_atomic_0600: path has no file name",
            )
        })?
        .to_os_string();
    name.push(format!(
        ".tmp{}.{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let tmp = path.with_file_name(name);
    let res = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()
    })()
    .and_then(|()| fs::rename(&tmp, path));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Creates `dir` (and parents) and sets it to 0700.
pub fn create_dir_0700(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

/// Opens (creating, 0600) a lock file.
pub fn open_lock(path: &Path) -> io::Result<fs::File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_0600_parallel_writers_never_collide() {
        let dir = std::env::temp_dir().join(format!("kage-atomic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sessions.json");
        std::thread::scope(|s| {
            for t in 0..8u8 {
                let path = &path;
                s.spawn(move || {
                    let body = vec![b'a' + t; 64 * 1024];
                    for _ in 0..32 {
                        write_atomic_0600(path, &body).expect("write");
                    }
                });
            }
        });
        let got = fs::read(&path).unwrap();
        assert_eq!(got.len(), 64 * 1024);
        assert!(
            got.iter().all(|&b| b == got[0]),
            "one writer's bytes, whole"
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "no temp file left");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn socket_path_fits_sun_path() {
        let long = PathBuf::from("/Users/someone/Projects/a/very/long/engagement/name/kage-data");
        let sock = socket_path(&long);
        assert!(sock.as_os_str().len() < 104, "{}", sock.display());
        assert_eq!(data_key(&long).len(), 16);
    }

    #[test]
    fn record_roundtrip() {
        let dir = std::env::temp_dir().join(format!("kage-rpc-rec-{}", std::process::id()));
        create_dir_0700(&dir).unwrap();
        let p = dir.join("kaged.json");
        let r = Record {
            pid: 1,
            socket: "/tmp/x.sock".into(),
            proxy_addr: "http://127.0.0.1:8080".into(),
            version: "0".into(),
            protocol: 1,
            managed: true,
            started_at: 2,
            data_dir: dir.clone(),
        };
        r.write(&p).unwrap();
        assert_eq!(Record::read(&p).unwrap(), r);
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}

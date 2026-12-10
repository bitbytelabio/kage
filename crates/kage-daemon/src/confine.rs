//! Host file confinement (DR-3 in `docs/decisions.md`): files a session names (`map_local`,
//! `issue.report --out`, intruder `file:` payloads, descriptor sets, wordlists) must be regular
//! files inside the project directory, opened without following a final symlink and read
//! bounded. Kage internals (the data dir's `_*` entries and `kage.toml`, the user kage dir and
//! the user CA dir) are always refused.

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use kage_script::CallError;

use crate::daemon::Daemon;

/// Where confined files may live: the parent of `kage-data/`, or the data dir itself when it
/// has another name.
pub(crate) fn project_root(d: &Daemon) -> PathBuf {
    root_of(&d.paths.data)
}

fn root_of(data: &Path) -> PathBuf {
    match (data.file_name(), data.parent()) {
        (Some(n), Some(p)) if n == "kage-data" => p.to_path_buf(),
        _ => data.to_path_buf(),
    }
}

/// Why a path was refused before it was opened.
#[derive(Debug)]
enum Refusal {
    Outside,
    Internal,
    Io(io::Error),
}

/// The canonical form of `p` (relative to `root`) when it is inside `root` and not a kage
/// internal. For a write only the parent must exist.
fn confine_check(
    root: &Path,
    data: &Path,
    user_dirs: &[PathBuf],
    p: &Path,
    for_write: bool,
) -> Result<PathBuf, Refusal> {
    let full = if p.is_absolute() {
        p.to_path_buf()
    } else {
        root.join(p)
    };
    let canon = if for_write {
        let name = full.file_name().ok_or_else(|| {
            Refusal::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a file name",
            ))
        })?;
        let parent = full.parent().unwrap_or(root);
        parent.canonicalize().map_err(Refusal::Io)?.join(name)
    } else {
        full.canonicalize().map_err(Refusal::Io)?
    };
    if !canon.starts_with(root) {
        return Err(Refusal::Outside);
    }
    if let Ok(rest) = canon.strip_prefix(data)
        && let Some(Component::Normal(first)) = rest.components().next()
    {
        let first = first.to_string_lossy();
        if first.starts_with('_') || first == "kage.toml" {
            return Err(Refusal::Internal);
        }
    }
    if user_dirs.iter().any(|u| canon.starts_with(u)) {
        return Err(Refusal::Internal);
    }
    Ok(canon)
}

/// The confinement inputs, canonicalised.
struct Bounds {
    root: PathBuf,
    data: PathBuf,
    user_dirs: Vec<PathBuf>,
}

impl Bounds {
    fn of(d: &Daemon) -> Self {
        let user_dirs = [
            kage_rpc::paths::user_kage_dir(),
            kage_rpc::paths::user_ca_dir(),
        ];
        Self::new(
            &project_root(d),
            &d.paths.data,
            user_dirs.into_iter().flatten().collect(),
        )
    }

    fn new(root: &Path, data: &Path, user_dirs: Vec<PathBuf>) -> Self {
        let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
        Self {
            root: canon(root),
            data: canon(data),
            user_dirs: user_dirs.iter().map(|u| canon(u)).collect(),
        }
    }

    fn check(&self, p: &str, what: &str, for_write: bool) -> Result<PathBuf, CallError> {
        confine_check(
            &self.root,
            &self.data,
            &self.user_dirs,
            Path::new(p),
            for_write,
        )
        .map_err(|r| match r {
            Refusal::Outside => CallError::usage(format!(
                "{what} {p}: outside the project directory {}",
                self.root.display()
            )),
            Refusal::Internal => {
                CallError::usage(format!("{what} {p}: kage internal files are off limits"))
            }
            Refusal::Io(e) => io_err(what, p, &e),
        })
    }

    fn read(&self, p: &str, max: u64, what: &str) -> Result<(PathBuf, Vec<u8>), CallError> {
        let path = self.check(p, what, false)?;
        let file = OpenOptions::new()
            .read(true)
            // No final symlink; a FIFO opens without waiting for a writer.
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|e| io_err(what, p, &e))?;
        let meta = file.metadata().map_err(|e| io_err(what, p, &e))?;
        if !meta.is_file() {
            return Err(CallError::usage(format!("{what} {p}: not a regular file")));
        }
        let too_big = || CallError::usage(format!("{what} {p}: more than {max} bytes"));
        if meta.len() > max {
            return Err(too_big());
        }
        let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.take(max + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| io_err(what, p, &e))?;
        if bytes.len() as u64 > max {
            return Err(too_big());
        }
        Ok((path, bytes))
    }

    fn write(&self, p: &str, bytes: &[u8], what: &str) -> Result<PathBuf, CallError> {
        let path = self.check(p, what, true)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|e| io_err(what, p, &e))?;
        let meta = file.metadata().map_err(|e| io_err(what, p, &e))?;
        if !meta.is_file() {
            return Err(CallError::usage(format!("{what} {p}: not a regular file")));
        }
        file.write_all(bytes).map_err(|e| io_err(what, p, &e))?;
        Ok(path)
    }
}

fn io_err(what: &str, p: &str, e: &io::Error) -> CallError {
    if e.kind() == io::ErrorKind::NotFound {
        CallError::not_found(format!("{what} {p}: {e}"))
    } else {
        CallError::runtime(format!("{what} {p}: {e}"))
    }
}

/// Reads a confined file of at most `max` bytes; returns its canonical path and bytes.
pub(crate) fn read_confined(
    d: &Daemon,
    p: &str,
    max: u64,
    what: &str,
) -> Result<(PathBuf, Vec<u8>), CallError> {
    Bounds::of(d).read(p, max, what)
}

/// Creates or replaces a confined file; returns its canonical path.
pub(crate) fn write_confined(
    d: &Daemon,
    p: &str,
    bytes: &[u8],
    what: &str,
) -> Result<PathBuf, CallError> {
    Bounds::of(d).write(p, bytes, what)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    struct Tmp(PathBuf);

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A project `<tmp>/proj` with `kage-data/_kaged/control.token` and `notes.txt`.
    fn project(name: &str) -> (Tmp, Bounds) {
        let base = std::env::temp_dir().join(format!("kage-confine-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("proj");
        let data = root.join("kage-data");
        std::fs::create_dir_all(data.join("_kaged")).expect("mkdir");
        std::fs::write(data.join("_kaged/control.token"), "tok").expect("token");
        std::fs::write(data.join("kage.toml"), "").expect("toml");
        std::fs::write(root.join("notes.txt"), "hello").expect("notes");
        std::fs::write(base.join("outside.txt"), "x").expect("outside");
        assert_eq!(root_of(&data), root);
        let b = Bounds::new(&root, &data, vec![base.join("userkage")]);
        (Tmp(base), b)
    }

    fn message(r: Result<(PathBuf, Vec<u8>), CallError>) -> String {
        match r {
            Ok((p, _)) => panic!("{} was allowed", p.display()),
            Err(e) => e.message,
        }
    }

    #[test]
    fn reads_inside_and_refuses_the_rest() {
        let (_t, b) = project("rules");
        assert_eq!(b.read("notes.txt", 100, "f").expect("inside").1, b"hello");
        let m = message(b.read("kage-data/_kaged/control.token", 100, "f"));
        assert!(m.contains("internal"), "{m}");
        let m = message(b.read("kage-data/kage.toml", 100, "f"));
        assert!(m.contains("internal"), "{m}");
        let m = message(b.read("../outside.txt", 100, "f"));
        assert!(m.contains("outside"), "{m}");
        let m = message(b.read("notes.txt", 3, "f"));
        assert!(m.contains("more than 3 bytes"), "{m}");
        assert!(b.write("kage-data/_kaged/x", b"1", "out").is_err());
        assert!(b.write("../x.txt", b"1", "out").is_err());
        let out = b.write("report.md", b"ok", "out").expect("write inside");
        assert_eq!(std::fs::read(out).expect("read back"), b"ok");
    }

    #[test]
    fn symlinks_out_are_refused() {
        let (_t, b) = project("link");
        std::os::unix::fs::symlink("/etc/hosts", b.root.join("hosts")).expect("symlink");
        assert!(b.read("hosts", 1 << 20, "f").is_err());
        assert!(
            b.write("hosts", b"x", "out").is_err(),
            "no write through a symlink"
        );
    }

    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let (_t, b) = project("fifo");
        nix::unistd::mkfifo(&b.root.join("pipe"), nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
        let t0 = Instant::now();
        let m = message(b.read("pipe", 100, "f"));
        assert!(m.contains("not a regular file"), "{m}");
        assert!(t0.elapsed() < Duration::from_secs(1));
    }
}

//! Host file confinement (DR-3 in `docs/decisions.md`): files a session names (`map_local`,
//! `issue.report --out`, intruder `file:` payloads, descriptor sets, wordlists) must be regular
//! files inside the project directory, opened without following a final symlink and read
//! bounded. Kage internals (the data dir's `_*` entries, `kage.toml`, `scope.toml`, `links.toml`
//! and `scan/`, names compared ignoring case; the user kage dir, the user config dir and the user
//! CA dir) are always refused. Files are written mode 0600.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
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

/// Data-dir entries without a `_` prefix that are still kage's.
const INTERNAL_NAMES: [&str; 4] = ["kage.toml", "scope.toml", "links.toml", "scan"];

/// Case-folded name: APFS and casefolded ext4 match names ignoring case (incl. U+212A K, U+017F ſ).
fn fold(s: &OsStr) -> String {
    s.to_string_lossy()
        .chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

/// What follows `base` in `p`, comparing components with `fold`.
fn strip_fold<'a>(p: &'a Path, base: &Path) -> Option<std::path::Components<'a>> {
    let mut c = p.components();
    for b in base.components() {
        if fold(c.next()?.as_os_str()) != fold(b.as_os_str()) {
            return None;
        }
    }
    Some(c)
}

fn internal_name(n: &OsStr) -> bool {
    let n = fold(n);
    n.starts_with('_') || INTERNAL_NAMES.contains(&n.as_str())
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
    if let Some(Component::Normal(first)) = strip_fold(&canon, data).and_then(|mut r| r.next())
        && internal_name(first)
    {
        return Err(Refusal::Internal);
    }
    if user_dirs.iter().any(|u| strip_fold(&canon, u).is_some()) {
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
            kage_rpc::paths::user_config_dir(),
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

    fn refusal(&self, r: Refusal, p: &str, what: &str) -> CallError {
        match r {
            Refusal::Outside => CallError::usage(format!(
                "{what} {p}: outside the project directory {}",
                self.root.display()
            )),
            Refusal::Internal => {
                CallError::usage(format!("{what} {p}: kage internal files are off limits"))
            }
            Refusal::Io(e) => io_err(what, p, &e),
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
        .map_err(|r| self.refusal(r, p, what))
    }

    fn open(&self, p: &str, what: &str, for_write: bool) -> Result<(PathBuf, File), CallError> {
        let path = self.check(p, what, for_write)?;
        let f = open_checked(&path, p, what, for_write)?;
        Ok((path, f))
    }

    fn read(&self, p: &str, max: u64, what: &str) -> Result<(PathBuf, Vec<u8>), CallError> {
        let (path, f) = self.open(p, what, false)?;
        Ok((path, read_all(f, p, max, what)?))
    }

    fn write(&self, p: &str, bytes: &[u8], what: &str) -> Result<PathBuf, CallError> {
        let (path, mut f) = self.open(p, what, true)?;
        f.write_all(bytes).map_err(|e| io_err(what, p, &e))?;
        Ok(path)
    }

    /// A `file_or_text` value: the bytes of the confined file it names, `None` when it names
    /// nothing (the value is the data itself).
    fn file_or_text(&self, p: &str, max: u64, what: &str) -> Result<Option<Vec<u8>>, CallError> {
        match confine_check(&self.root, &self.data, &self.user_dirs, Path::new(p), false) {
            Err(Refusal::Io(_)) => Ok(None),
            Err(r) => Err(self.refusal(r, p, what)),
            Ok(path) => Ok(Some(read_all(
                open_checked(&path, p, what, false)?,
                p,
                max,
                what,
            )?)),
        }
    }
}

/// Opens `path` (already confined) without following a final symlink or waiting on a FIFO; a
/// regular file only. A write creates 0600 and empties the file only after that check.
fn open_checked(path: &Path, p: &str, what: &str, for_write: bool) -> Result<File, CallError> {
    let mut o = OpenOptions::new();
    if for_write {
        o.write(true).create(true).truncate(false).mode(0o600);
    } else {
        o.read(true);
    }
    let file = o
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| io_err(what, p, &e))?;
    if !file.metadata().map_err(|e| io_err(what, p, &e))?.is_file() {
        return Err(CallError::usage(format!("{what} {p}: not a regular file")));
    }
    if for_write {
        file.set_len(0).map_err(|e| io_err(what, p, &e))?;
    }
    Ok(file)
}

/// Reads an opened regular file of at most `max` bytes.
fn read_all(file: File, p: &str, max: u64, what: &str) -> Result<Vec<u8>, CallError> {
    let len = file.metadata().map_err(|e| io_err(what, p, &e))?.len();
    let too_big = || CallError::usage(format!("{what} {p}: more than {max} bytes"));
    if len > max {
        return Err(too_big());
    }
    let mut bytes = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io_err(what, p, &e))?;
    if bytes.len() as u64 > max {
        return Err(too_big());
    }
    Ok(bytes)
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

/// Opens a confined file to stream (read, or create 0600/replace for write).
pub(crate) fn open_confined(
    d: &Daemon,
    p: &str,
    what: &str,
    for_write: bool,
) -> Result<(PathBuf, File), CallError> {
    Bounds::of(d).open(p, what, for_write)
}

/// The canonical confined path of an existing file or directory (not opened).
pub(crate) fn resolve_confined(d: &Daemon, p: &str, what: &str) -> Result<PathBuf, CallError> {
    Bounds::of(d).check(p, what, false)
}

/// A `file_or_text` argument: `Ok(Some(bytes))` when `p` names a confined regular file,
/// `Ok(None)` when it names nothing (the value is the data itself), `Err` when it names a
/// refused, irregular or oversized file.
pub(crate) fn read_file_or_text(
    d: &Daemon,
    p: &str,
    max: u64,
    what: &str,
) -> Result<Option<Vec<u8>>, CallError> {
    Bounds::of(d).file_or_text(p, max, what)
}

/// A file kaged itself wrote (no confinement; same open hardening and bound).
pub(crate) fn read_owned(path: &Path, max: u64, what: &str) -> Result<Vec<u8>, CallError> {
    let s = path.display().to_string();
    read_all(open_checked(path, &s, what, false)?, &s, max, what)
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

    #[test]
    fn internal_names_are_refused_in_any_case() {
        let (_t, b) = project("names");
        let data = b.data.clone();
        std::fs::write(data.join("scope.toml"), "").expect("scope");
        std::fs::write(data.join("links.toml"), "").expect("links");
        std::fs::create_dir_all(data.join("scan")).expect("scan");
        std::fs::write(data.join("scan/x.rhai"), "").expect("rhai");
        for p in [
            "kage-data/scope.toml",
            "kage-data/links.toml",
            "kage-data/scan/x.rhai",
        ] {
            let m = message(b.read(p, 100, "f"));
            assert!(m.contains("internal"), "{p}: {m}");
        }
        for p in [
            "kage-data/Scope.TOML",
            "kage-data/\u{212A}AGE.TOML",
            "kage-data/ſcan",
            "kage-data/scan/y.rhai",
        ] {
            match b.write(p, b"x", "out") {
                Ok(path) => panic!("{} was allowed", path.display()),
                Err(e) => assert!(e.message.contains("internal"), "{p}: {}", e.message),
            }
        }
        assert_eq!(fold(OsStr::new("ſCAN")), "scan");
    }

    #[test]
    fn writes_are_private_and_replace_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let (_t, b) = project("private");
        let p = b.write("new.txt", b"x", "out").expect("write");
        let mode = std::fs::metadata(&p).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        b.write("notes.txt", b"ok", "out").expect("replace");
        assert_eq!(b.read("notes.txt", 100, "f").expect("read").1, b"ok");
        nix::unistd::mkfifo(&b.root.join("pipe"), nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
        let t0 = Instant::now();
        assert!(b.write("pipe", b"x", "out").is_err());
        assert!(t0.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn file_or_text_tells_values_from_files() {
        let (_t, b) = project("fot");
        assert_eq!(
            b.file_or_text("iVBORw0KGgo=", 100, "image").expect("b64"),
            None
        );
        assert_eq!(
            b.file_or_text(&"a".repeat(400), 100, "image")
                .expect("long"),
            None
        );
        assert_eq!(
            b.file_or_text("notes.txt", 100, "image").expect("file"),
            Some(b"hello".to_vec())
        );
        let e = b
            .file_or_text("kage-data/_kaged/control.token", 100, "image")
            .expect_err("internal");
        assert!(e.message.contains("internal"), "{}", e.message);
        let e = b
            .file_or_text("../outside.txt", 100, "image")
            .expect_err("outside");
        assert!(e.message.contains("outside"), "{}", e.message);
    }

    #[test]
    fn open_confined_applies_the_same_rules() {
        let (_t, b) = project("open");
        assert!(
            b.open("kage-data/_kaged/control.token", "f", false)
                .is_err()
        );
        let (_, mut f) = b.open("notes.txt", "f", false).expect("open");
        let mut s = String::new();
        f.read_to_string(&mut s).expect("read");
        assert_eq!(s, "hello");
        nix::unistd::mkfifo(&b.root.join("pipe"), nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
        assert!(b.open("pipe", "f", false).is_err());
    }
}

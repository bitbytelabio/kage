//! Owner-only permissions for traffic directories and files.

use std::fs;
use std::io;
use std::path::Path;

use tracing::error;

#[cfg(unix)]
pub(crate) fn create_dir_0700(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if path.exists() {
        return enforce_mode_0700(path);
    }
    let mut b = fs::DirBuilder::new();
    b.recursive(true).mode(0o700);
    b.create(path)?;
    enforce_mode_0700(path)
}

#[cfg(not(unix))]
pub(crate) fn create_dir_0700(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

#[cfg(unix)]
pub(crate) fn enforce_mode_0700(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::metadata(path)?;
    if (meta.permissions().mode() & 0o777) != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn enforce_mode_0700(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn enforce_mode_0600(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::metadata(path)?;
    if (meta.permissions().mode() & 0o777) != 0o600 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn enforce_mode_0600(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn write_file_0600(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    drop(f);
    enforce_mode_0600(path)
}

#[cfg(not(unix))]
pub(crate) fn write_file_0600(path: &Path, data: &[u8]) -> io::Result<()> {
    fs::write(path, data)
}

/// Restricts the blobs under `root` to their owner and removes those a killed run was still
/// writing. For a store that is not open yet.
pub(crate) fn tighten_blob_perms(root: &Path) {
    tighten_dir_walk(root);
}

fn tighten_dir_walk(dir: &Path) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        if let Err(err) = enforce_mode_0700(dir) {
            error!(path = %dir.display(), err = %err, "[traffic] failed to restrict blob directory");
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            tighten_dir_walk(&entry.path());
        }
    } else if meta.is_file() && dir.extension().is_some_and(|e| e == "tmp") {
        let _ = fs::remove_file(dir);
    } else if meta.is_file()
        && let Err(err) = enforce_mode_0600(dir)
    {
        error!(path = %dir.display(), err = %err, "[traffic] failed to restrict blob");
    }
}

#[cfg(test)]
mod tests {
    use crate::{Traffic, TrafficOptions};

    #[test]
    fn a_half_written_blob_goes_on_open() {
        let dir = std::env::temp_dir().join(format!("kage-half-{}", uuid::Uuid::new_v4()));
        let bucket = dir.join("_blobs/sha256/ab");
        std::fs::create_dir_all(&bucket).expect("bucket");
        let blob = bucket.join(format!("{}.zst", "ab".repeat(32)));
        let half = bucket.join(format!("{}.{}.tmp", "ab".repeat(32), uuid::Uuid::new_v4()));
        for file in [&blob, &half] {
            std::fs::write(file, b"x").expect("write");
        }
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        assert!(blob.exists() && !half.exists());
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

use std::{
    collections::BTreeSet,
    fs, io,
    os::unix::fs::DirBuilderExt as _,
    path::{Path, PathBuf},
};

use kage_rpc::paths::{Record, create_dir_0700};

use super::events::now;

/// Where temporary projects live: one `temp-<app pid>-<unix time>` directory each.
pub(super) fn temp_root() -> PathBuf {
    std::env::temp_dir().join("kage-desktop")
}

pub(super) fn create_temporary() -> io::Result<PathBuf> {
    let root = temp_root();
    create_dir_0700(&root)?;
    let base = format!("temp-{}-{}", std::process::id(), now());
    for n in 1..=9 {
        let dir = if n == 1 {
            root.join(&base)
        } else {
            root.join(format!("{base}-{n}"))
        };
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return dir.canonicalize(),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "Could not name a new temporary project directory.",
    ))
}

pub(super) fn is_temporary(path: &Path) -> bool {
    temp_root()
        .canonicalize()
        .is_ok_and(|root| path.starts_with(root))
}

fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.chars().count())
        && name != ".."
        && !name.starts_with('.')
        && !name.contains(['/', '\0', ':'])
}

/// Creates (or adopts, when empty) `<folder>/<name>` as a new project directory.
pub(super) fn new_project(folder: &Path, name: &str) -> io::Result<PathBuf> {
    let target = check_new(folder, name)?;
    create_dir_0700(&target)?;
    target.canonicalize()
}

/// The directory [`new_project`] would create, without creating it.
pub(super) fn check_new(folder: &Path, name: &str) -> io::Result<PathBuf> {
    let name = name.trim();
    if !valid_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Use a project name of letters, digits, dot, dash or underscore.",
        ));
    }
    let folder = folder
        .canonicalize()
        .ok()
        .filter(|f| f.is_dir())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotADirectory, "Choose an existing folder.")
        })?;
    let target = folder.join(name);
    if target.exists() && (!target.is_dir() || fs::read_dir(&target)?.next().is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists and is not empty.", target.display()),
        ));
    }
    Ok(target)
}

/// A directory that already holds a Kage project (`_kaged/` or `_index/`).
pub(super) fn open_existing(path: &Path) -> io::Result<PathBuf> {
    let path = resolve_project(path)?;
    if !path.join("_kaged").is_dir() && !path.join("_index").is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Not a Kage project: no _kaged/ or _index/ in {}. Use New project on disk.",
                path.display()
            ),
        ));
    }
    Ok(path)
}

/// Like [`open_existing`], descending into `kage-data/` if present (mirroring `kage link add`).
pub(super) fn open_existing_or_data(path: &Path) -> io::Result<PathBuf> {
    let mut p = resolve_project(path)?;
    let nested = p.join("kage-data");
    if nested.is_dir() {
        p = nested;
    }
    open_existing(&p)
}

pub(super) fn discover(index: Option<&Path>) -> io::Result<Vec<PathBuf>> {
    let Some(index) = index else {
        return Ok(Vec::new());
    };
    let entries = match fs::read_dir(index) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        result => result?,
    };
    let mut paths = BTreeSet::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "json")
            && path.is_file()
            && let Ok(record) = Record::read(&path)
            && record.data_dir.is_absolute()
            && record.data_dir.is_dir()
            && !is_temporary(&record.data_dir)
        {
            paths.insert(record.data_dir);
        }
    }
    Ok(paths.into_iter().collect())
}

pub(super) fn resolve_project(path: &Path) -> io::Result<PathBuf> {
    let path = path.canonicalize()?;
    if !path.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "Choose a directory, not a file.",
        ));
    }
    Ok(path)
}

pub(super) fn name(path: &Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .into_owned()
}

pub(super) fn display_name(path: &Path) -> String {
    if is_temporary(path) {
        "Temporary project".into()
    } else {
        name(path)
    }
}

#[cfg(test)]
pub(super) struct Fixture(pub PathBuf);

#[cfg(test)]
impl Fixture {
    pub(super) fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("kage-app-{}-{label}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }
}

#[cfg(test)]
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_is_only_a_sorted_hint() {
        let dir = Fixture::new("index");
        let missing = dir.0.join("missing");
        assert!(discover(None).unwrap().is_empty());
        assert!(discover(Some(&missing)).unwrap().is_empty());
        assert!(resolve_project(&missing).is_err());
        assert!(!missing.exists());
        let file = dir.0.join("bad.json");
        fs::write(&file, "{").unwrap();
        assert!(resolve_project(&file).is_err());
        assert!(discover(Some(&file)).is_err());
        let link = dir.0.join("alias");
        std::os::unix::fs::symlink(&dir.0, &link).unwrap();
        assert_eq!(resolve_project(&link).unwrap(), dir.0);
        for project in ["A", "B", "C"] {
            fs::create_dir(dir.0.join(project)).unwrap();
        }
        let temp = create_temporary().unwrap();
        for (file, project) in [
            ("1.json", dir.0.join("B")),
            ("2.json", dir.0.join("A")),
            ("3.json", dir.0.join("A")),
            ("x.tmp", dir.0.join("C")),
            ("4.json", dir.0.join("missing")),
            ("5.json", temp.clone()),
        ] {
            Record {
                data_dir: project,
                pid: 1,
                socket: "unused".into(),
                version: String::new(),
                protocol: 1,
                started_at: 0,
                managed: false,
                proxy_addr: String::new(),
            }
            .write(&dir.0.join(file))
            .unwrap();
        }
        assert_eq!(
            discover(Some(&dir.0)).unwrap(),
            [dir.0.join("A"), dir.0.join("B")]
        );
        fs::remove_dir(temp).unwrap();
    }

    #[test]
    fn new_and_existing_projects_are_validated() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = Fixture::new("new");
        for bad in ["", "  ", "a/b", "..", ".hidden", "a:b"] {
            assert_eq!(
                new_project(&dir.0, bad).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{bad:?}"
            );
        }
        assert_eq!(
            new_project(&dir.0.join("missing"), "p").unwrap_err().kind(),
            io::ErrorKind::NotADirectory
        );
        fs::create_dir(dir.0.join("full")).unwrap();
        fs::write(dir.0.join("full/x"), "").unwrap();
        fs::write(dir.0.join("file"), "").unwrap();
        for taken in ["full", "file"] {
            assert_eq!(
                new_project(&dir.0, taken).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
        }
        fs::create_dir(dir.0.join("empty")).unwrap();
        assert_eq!(new_project(&dir.0, "empty").unwrap(), dir.0.join("empty"));
        let made = new_project(&dir.0, " made ").unwrap();
        assert_eq!(made, dir.0.join("made"));
        assert_eq!(
            fs::metadata(&made).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let err = open_existing(&made).unwrap_err();
        assert!(err.to_string().starts_with("Not a Kage project"), "{err}");
        fs::create_dir(made.join("_index")).unwrap();
        assert_eq!(open_existing(&made).unwrap(), made);
        assert!(!is_temporary(&made));
        assert_eq!(display_name(&made), "made");
    }

    #[test]
    fn open_existing_or_data_resolves_kage_data_and_rejects_non_projects() {
        let dir = Fixture::new("open-or-data");
        // Direct project directory.
        let direct = dir.0.join("direct");
        fs::create_dir_all(direct.join("_kaged")).unwrap();
        assert_eq!(open_existing_or_data(&direct).unwrap(), direct);

        // CLI-style parent directory containing `kage-data/_index/`.
        let cli_root = dir.0.join("cli-proj");
        let cli_data = cli_root.join("kage-data");
        fs::create_dir_all(cli_data.join("_index")).unwrap();
        assert_eq!(open_existing_or_data(&cli_root).unwrap(), cli_data);
        assert_eq!(open_existing_or_data(&cli_data).unwrap(), cli_data);

        // Symlink to CLI project root resolves to canonical `kage-data/`.
        let alias = dir.0.join("cli-alias");
        std::os::unix::fs::symlink(&cli_root, &alias).unwrap();
        assert_eq!(open_existing_or_data(&alias).unwrap(), cli_data);

        // Plain directory without `_kaged/` or `_index/` is rejected.
        let plain = dir.0.join("not-a-project");
        fs::create_dir(&plain).unwrap();
        let err = open_existing_or_data(&plain).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().starts_with("Not a Kage project"), "{err}");

        // Parent directory with an empty `kage-data/` is rejected.
        let empty_nested = dir.0.join("empty-nested");
        fs::create_dir_all(empty_nested.join("kage-data")).unwrap();
        assert_eq!(
            open_existing_or_data(&empty_nested).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn temporary_projects_live_under_the_temp_root() {
        let temp = create_temporary().unwrap();
        let root = temp_root().canonicalize().unwrap();
        assert_eq!(temp.parent(), Some(root.as_path()));
        let name = name(&temp);
        assert!(
            name.starts_with(&format!("temp-{}-", std::process::id())),
            "{name}"
        );
        assert!(is_temporary(&temp));
        assert_eq!(display_name(&temp), "Temporary project");
        fs::remove_dir(temp).unwrap();
    }
}

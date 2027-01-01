use std::{
    fs, io,
    os::unix::fs::DirBuilderExt as _,
    path::{Path, PathBuf},
};

use kage_rpc::{paths::create_dir_0700, projects};

use super::events::now;

/// Where temporary projects live: one `temp-<app pid>-<unix time>` directory each.
pub(super) fn temp_root() -> PathBuf {
    #[cfg(test)]
    {
        // The orphan sweep must never see a real desktop's temporary projects.
        thread_local! {
            static ROOT: Fixture = Fixture::new(&format!("temp-{:?}", std::thread::current().id()));
        }
        ROOT.with(|dir| dir.0.join("kage-desktop"))
    }
    #[cfg(not(test))]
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

/// Creates (or adopts, when empty) `<folder>/<name>` and returns its `kage-data` directory.
pub(super) fn new_project(folder: &Path, name: &str) -> io::Result<PathBuf> {
    let data = check_new(folder, name)?;
    if let Some(root) = data.parent() {
        create_dir_0700(root)?;
    }
    // Save As rolls back by deleting this directory. It must be ours even if another
    // window chose the same empty parent after check_new.
    fs::DirBuilder::new().mode(0o700).create(&data)?;
    data.canonicalize()
}

/// The `kage-data` directory [`new_project`] would create, without creating it.
fn check_new(folder: &Path, name: &str) -> io::Result<PathBuf> {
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
    let root = folder.join(name);
    let temp = temp_root();
    let temp_canon = temp.canonicalize().unwrap_or_else(|_| {
        temp.parent()
            .and_then(|p| p.canonicalize().ok())
            .zip(temp.file_name())
            .map_or_else(|| temp.clone(), |(p, n)| p.join(n))
    });
    if root.starts_with(&temp_canon)
        || root
            .canonicalize()
            .is_ok_and(|p| p.starts_with(&temp_canon))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Choose a folder outside the temporary projects folder.",
        ));
    }
    if root.exists() && (!root.is_dir() || fs::read_dir(&root)?.next().is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists and is not empty.", root.display()),
        ));
    }
    Ok(root.join(projects::DATA_DIR))
}

/// A directory that already holds a Kage project (`_kaged/` or `_index/`).
pub(super) fn open_existing(path: &Path) -> io::Result<PathBuf> {
    let path = resolve_project(path)?;
    if !projects::is_data_dir(&path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Not a Kage project: no _kaged/ or _index/ in {}. Create a new project there instead.",
                path.display()
            ),
        ));
    }
    Ok(path)
}

/// Like [`open_existing`], descending into `kage-data/` when present.
pub(super) fn open_existing_or_data(path: &Path) -> io::Result<PathBuf> {
    let path = resolve_project(path)?;
    projects::data_dir_in(&path).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Not a Kage project: no _kaged/ or _index/ in {} (or its {}). Create a new project there instead.",
                path.display(),
                projects::DATA_DIR
            ),
        )
    })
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

/// The project directory around a `kage-data/` directory, else `data` itself.
pub(super) fn project_root(data: &Path) -> &Path {
    if data.file_name().is_some_and(|n| n == projects::DATA_DIR) {
        data.parent()
            .filter(|p| p.file_name().is_some())
            .unwrap_or(data)
    } else {
        data
    }
}

/// The parent folder that holds `data`'s project, used to preset New project's folder field.
pub(super) fn default_parent(data: &Path) -> Option<PathBuf> {
    project_root(data).parent().map(Path::to_path_buf)
}

/// The current user's home directory, when set and non-empty.
pub(super) fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// The project root of `data`, with `home` shortened to `~`.
pub(super) fn folder_label(data: &Path, home: Option<&Path>) -> String {
    let root = project_root(data);
    if let Some(home) = home
        && let Ok(rel) = root.strip_prefix(home)
    {
        return if rel.as_os_str().is_empty() {
            "~".into()
        } else {
            format!("~/{}", rel.display())
        };
    }
    root.display().to_string()
}

/// POSIX single-quoted shell argument.
pub(super) fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Shell command that points `kage` in a terminal at `data`.
pub(super) fn cli_env_command(data: &Path) -> String {
    format!(
        "eval \"$(kage env --data {})\"",
        shell_quote(&data.to_string_lossy())
    )
}

pub(super) fn display_name(path: &Path) -> String {
    if is_temporary(path) {
        "Temporary project".into()
    } else {
        projects::name(path)
    }
}

#[cfg(test)]
pub(super) struct Fixture(pub PathBuf);

#[cfg(test)]
impl Fixture {
    pub(super) fn new(label: &str) -> Self {
        Self::new_in(&std::env::temp_dir(), label)
    }

    pub(super) fn new_in(parent: &Path, label: &str) -> Self {
        let dir = parent.join(format!("kage-app-{}-{label}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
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
    fn resolve_project_checks_directories_and_follows_symlinks() {
        let dir = Fixture::new("resolve");
        let missing = dir.0.join("missing");
        assert!(resolve_project(&missing).is_err());
        assert!(!missing.exists());
        let file = dir.0.join("file");
        fs::write(&file, "x").unwrap();
        assert!(resolve_project(&file).is_err());
        let link = dir.0.join("alias");
        std::os::unix::fs::symlink(&dir.0, &link).unwrap();
        assert_eq!(resolve_project(&link).unwrap(), dir.0);
    }

    #[test]
    fn new_and_existing_projects_use_kage_data_and_keep_flat_layout() {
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
        assert_eq!(
            new_project(&dir.0, "empty").unwrap(),
            dir.0.join("empty").join(projects::DATA_DIR)
        );
        let made = new_project(&dir.0, " made ").unwrap();
        let root = dir.0.join("made");
        assert_eq!(made, root.join(projects::DATA_DIR));
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&made).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let err = open_existing(&made).unwrap_err();
        assert!(err.to_string().starts_with("Not a Kage project"), "{err}");
        fs::create_dir(made.join("_index")).unwrap();
        assert_eq!(open_existing(&made).unwrap(), made);
        assert_eq!(open_existing_or_data(&root).unwrap(), made);
        assert!(!is_temporary(&made));
        assert_eq!(display_name(&made), "made");
        assert_eq!(default_parent(&made).as_deref(), Some(dir.0.as_path()));
    }

    #[test]
    fn open_existing_or_data_resolves_kage_data_and_rejects_non_projects() {
        let dir = Fixture::new("open-or-data");
        // Direct project directory.
        let direct = dir.0.join("direct");
        fs::create_dir_all(direct.join("_kaged")).unwrap();
        assert_eq!(open_existing_or_data(&direct).unwrap(), direct);
        assert_eq!(display_name(&direct), "direct");
        assert_eq!(default_parent(&direct).as_deref(), Some(dir.0.as_path()));

        // CLI-style parent directory containing `kage-data/_index/`.
        let cli_root = dir.0.join("cli-proj");
        let cli_data = cli_root.join(projects::DATA_DIR);
        fs::create_dir_all(cli_data.join("_index")).unwrap();
        assert_eq!(open_existing_or_data(&cli_root).unwrap(), cli_data);
        assert_eq!(open_existing_or_data(&cli_data).unwrap(), cli_data);
        assert_eq!(display_name(&cli_data), "cli-proj");

        // Symlink to CLI project root resolves to canonical `kage-data/`.
        let alias = dir.0.join("cli-alias");
        std::os::unix::fs::symlink(&cli_root, &alias).unwrap();
        assert_eq!(open_existing_or_data(&alias).unwrap(), cli_data);

        // Symlinked `kage-data/` resolves to its canonical target.
        let sym_root = dir.0.join("sym-proj");
        fs::create_dir(&sym_root).unwrap();
        std::os::unix::fs::symlink(&cli_data, sym_root.join(projects::DATA_DIR)).unwrap();
        assert_eq!(open_existing_or_data(&sym_root).unwrap(), cli_data);

        // Plain directory without `_kaged/` or `_index/` is rejected.
        let plain = dir.0.join("not-a-project");
        fs::create_dir(&plain).unwrap();
        let err = open_existing_or_data(&plain).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().starts_with("Not a Kage project"), "{err}");

        // Parent directory with an empty `kage-data/` is rejected.
        let empty_nested = dir.0.join("empty-nested");
        fs::create_dir_all(empty_nested.join(projects::DATA_DIR)).unwrap();
        assert_eq!(
            open_existing_or_data(&empty_nested).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn folder_label_and_shell_quoting_handle_home_spaces_and_quotes() {
        let home = Path::new("/Users/alice");
        assert_eq!(
            folder_label(Path::new("/Users/alice/work/shop/kage-data"), Some(home)),
            "~/work/shop"
        );
        assert_eq!(
            folder_label(Path::new("/Users/alice/legacy"), Some(home)),
            "~/legacy"
        );
        assert_eq!(
            folder_label(Path::new("/opt/shop/kage-data"), Some(home)),
            "/opt/shop"
        );
        assert_eq!(
            folder_label(Path::new("/Users/alice/kage-data"), Some(home)),
            "~"
        );
        assert_eq!(
            cli_env_command(Path::new("/tmp/a b'c/kage-data")),
            "eval \"$(kage env --data '/tmp/a b'\\''c/kage-data')\""
        );
    }

    #[test]
    fn new_project_refuses_temporary_folder() {
        let temp = create_temporary().unwrap();
        let err = new_project(&temp_root(), "saved").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            err.to_string(),
            "Choose a folder outside the temporary projects folder."
        );
        let err = new_project(&temp, "nested").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let other = Fixture::new("alias-temp");
        std::os::unix::fs::symlink(&temp, other.0.join("alias")).unwrap();
        let err = new_project(&other.0, "alias").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        fs::remove_dir(temp).unwrap();
    }

    #[test]
    fn temporary_projects_live_under_the_temp_root() {
        let temp = create_temporary().unwrap();
        let root = temp_root().canonicalize().unwrap();
        assert_eq!(temp.parent(), Some(root.as_path()));
        let dir_name = temp.file_name().unwrap().to_string_lossy();
        assert!(
            dir_name.starts_with(&format!("temp-{}-", std::process::id())),
            "{dir_name}"
        );
        assert!(is_temporary(&temp));
        assert_eq!(display_name(&temp), "Temporary project");
        fs::remove_dir(temp).unwrap();
    }
}

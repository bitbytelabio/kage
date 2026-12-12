use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};

use kage_rpc::paths::Record;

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
        for (file, project) in [
            ("1.json", "B"),
            ("2.json", "A"),
            ("3.json", "A"),
            ("x.tmp", "C"),
        ] {
            Record {
                data_dir: dir.0.join(project),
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
    }
}

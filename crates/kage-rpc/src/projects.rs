//! The projects of this user, as the `kage` CLI and the desktop app both see them.
//!
//! ```text
//! <user kage dir>/projects/<key>.json   one per project: its data directory and last start
//! <user kage dir>/front                 the data directory the desktop app shows
//! ```
//!
//! `kaged` records a project each time it starts, whoever started it, so a project made by one
//! client is listed by the other. Entries are hints: a listing skips directories that are gone.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::paths::{
    DaemonPaths, Record, create_dir_0700, data_key, user_kage_dir, write_atomic_0600,
};
use crate::spawn::lock_held;
use crate::{RpcError, exit};

/// The directory a project keeps its data in, inside the project's own directory.
pub const DATA_DIR: &str = "kage-data";

/// The name that selects the project the desktop app shows (`--data @gui`).
pub const FRONT: &str = "gui";

/// Whether `dir` itself holds project data.
pub fn is_data_dir(dir: &Path) -> bool {
    dir.join("_kaged").is_dir() || dir.join("_index").is_dir()
}

/// The data directory of the project at `dir`: its `kage-data/`, or `dir` itself when it holds
/// the data directly, as projects of earlier desktop versions do.
pub fn data_dir_in(dir: &Path) -> Option<PathBuf> {
    let nested = dir.join(DATA_DIR);
    if is_data_dir(&nested) {
        Some(nested)
    } else {
        is_data_dir(dir).then(|| dir.to_path_buf())
    }
}

/// What a person calls the project of `data`: the directory around a `kage-data/`, else the
/// data directory's own name.
pub fn name(data: &Path) -> String {
    let dir = if data.file_name().is_some_and(|n| n == DATA_DIR) {
        data.parent()
            .filter(|p| p.file_name().is_some())
            .unwrap_or(data)
    } else {
        data
    };
    dir.file_name()
        .unwrap_or(dir.as_os_str())
        .to_string_lossy()
        .into_owned()
}

/// A project this user has opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    /// The canonical data directory.
    pub data: PathBuf,
    /// Unix seconds of the last start of its daemon.
    pub opened_at: i64,
    /// The record of the daemon serving it now.
    pub running: Option<Record>,
}

impl Project {
    /// See [`name`].
    pub fn name(&self) -> String {
        name(&self.data)
    }
}

#[derive(Serialize, Deserialize)]
struct Entry {
    data_dir: PathBuf,
    opened_at: i64,
}

/// The list kept in one directory ([`Projects::of_user`] outside tests).
#[derive(Debug, Clone)]
pub struct Projects {
    root: PathBuf,
}

impl Projects {
    /// The user's list; `None` without a home directory.
    pub fn of_user() -> Option<Self> {
        user_kage_dir().map(|root| Self { root })
    }

    /// The list under `root`.
    pub fn at(root: PathBuf) -> Self {
        Self { root }
    }

    fn entry(&self, data: &Path) -> PathBuf {
        self.root
            .join("projects")
            .join(format!("{}.json", data_key(data)))
    }

    /// Records that the project of the canonical directory `data` was opened at `opened_at`.
    pub fn remember(&self, data: &Path, opened_at: i64) -> io::Result<()> {
        create_dir_0700(&self.root.join("projects"))?;
        let entry = Entry {
            data_dir: data.to_path_buf(),
            opened_at,
        };
        write_atomic_0600(
            &self.entry(data),
            &serde_json::to_vec(&entry).map_err(io::Error::other)?,
        )
    }

    /// Takes the project of `data` off the list; its files stay.
    pub fn forget(&self, data: &Path) -> io::Result<()> {
        ignore_missing(fs::remove_file(self.entry(data)))
    }

    /// Every project whose directory still exists, last opened first.
    pub fn list(&self) -> io::Result<Vec<Project>> {
        let dir = match fs::read_dir(self.root.join("projects")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            dir => dir?,
        };
        let mut out = Vec::new();
        for file in dir {
            let path = file?.path();
            if path.extension().is_none_or(|e| e != "json") {
                continue;
            }
            // Another process may forget a project, or an older one leave a file this cannot read.
            let Some(entry) = fs::read(&path)
                .ok()
                .and_then(|raw| serde_json::from_slice::<Entry>(&raw).ok())
                .filter(|e| e.data_dir.is_absolute() && is_data_dir(&e.data_dir))
            else {
                continue;
            };
            let paths = DaemonPaths::new(&entry.data_dir);
            let running = Record::read(&paths.record)
                .ok()
                .filter(|_| lock_held(&paths));
            out.push(Project {
                data: entry.data_dir,
                opened_at: entry.opened_at,
                running,
            });
        }
        out.sort_by(|a, b| {
            b.opened_at
                .cmp(&a.opened_at)
                .then_with(|| a.data.cmp(&b.data))
        });
        Ok(out)
    }

    /// Publishes the project the desktop app shows; `None` when it shows none.
    pub fn set_front(&self, data: Option<&Path>) -> io::Result<()> {
        let file = self.root.join("front");
        match data {
            Some(data) => {
                create_dir_0700(&self.root)?;
                write_atomic_0600(&file, data.as_os_str().as_encoded_bytes())
            }
            None => ignore_missing(fs::remove_file(file)),
        }
    }

    /// The project the desktop app shows, while a daemon serves it.
    pub fn front(&self) -> Option<PathBuf> {
        let raw = fs::read(self.root.join("front")).ok()?;
        let data = PathBuf::from(String::from_utf8(raw).ok()?);
        (data.is_absolute() && is_data_dir(&data) && lock_held(&DaemonPaths::new(&data)))
            .then_some(data)
    }

    /// The data directory of the project called `name`, or of the desktop app's project for
    /// [`FRONT`].
    pub fn find(&self, name: &str) -> Result<PathBuf, RpcError> {
        if name == FRONT {
            return self.front().ok_or_else(|| {
                RpcError::new(
                    "not_found",
                    "the desktop app has no project open",
                    exit::NOT_FOUND,
                )
                .with_hint("open one in Kage, or name a project: kage project ls")
            });
        }
        let list = self.list().map_err(|e| {
            RpcError::new("io", format!("read the project list: {e}"), exit::RUNTIME)
        })?;
        let mut found = list.into_iter().filter(|p| p.name() == name);
        let Some(first) = found.next() else {
            return Err(RpcError::new(
                "not_found",
                format!("no project called {name:?}"),
                exit::NOT_FOUND,
            )
            .with_hint("kage project ls"));
        };
        let others: Vec<String> = found.map(|p| p.data.display().to_string()).collect();
        if others.is_empty() {
            return Ok(first.data);
        }
        Err(RpcError::new(
            "ambiguous",
            format!(
                "{} projects are called {name:?}: {}, {}",
                others.len() + 1,
                first.data.display(),
                others.join(", ")
            ),
            exit::USAGE,
        )
        .with_hint("give the path: --data PATH"))
    }
}

fn ignore_missing(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::open_lock;

    struct Dir(PathBuf);

    impl Dir {
        fn new(label: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("kage-projects-{}-{label}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create the fixture directory");
            Self(dir.canonicalize().expect("canonical fixture directory"))
        }

        /// A project directory `rel` that holds data.
        fn project(&self, rel: &str) -> PathBuf {
            let data = self.0.join(rel);
            fs::create_dir_all(data.join("_kaged")).expect("create the project");
            data
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn both_layouts_resolve_and_are_named_after_the_project() {
        let dir = Dir::new("layout");
        let nested = dir.project("shop/kage-data");
        let flat = dir.project("legacy");
        assert_eq!(data_dir_in(&dir.0.join("shop")).as_deref(), Some(&*nested));
        assert_eq!(data_dir_in(&nested).as_deref(), Some(&*nested));
        assert_eq!(data_dir_in(&flat).as_deref(), Some(&*flat));
        assert_eq!(data_dir_in(&dir.0), None, "a plain folder is no project");
        assert_eq!(
            (name(&nested), name(&flat)),
            ("shop".into(), "legacy".into())
        );
        assert_eq!(name(Path::new("/kage-data")), DATA_DIR);
    }

    #[test]
    fn the_list_is_newest_first_and_skips_what_is_gone() {
        let dir = Dir::new("list");
        let list = Projects::at(dir.0.join("state"));
        assert!(list.list().expect("an absent list is empty").is_empty());
        let (a, b, gone) = (
            dir.project("a/kage-data"),
            dir.project("b"),
            dir.project("gone"),
        );
        for (data, at) in [(&a, 10), (&b, 30), (&gone, 40), (&a, 50)] {
            list.remember(data, at).expect("remember");
        }
        fs::remove_dir_all(&gone).expect("remove a project");
        fs::write(dir.0.join("state/projects/bad.json"), "{").expect("write a broken entry");
        let names = |l: &Projects| -> Vec<String> {
            l.list().expect("list").iter().map(Project::name).collect()
        };
        assert_eq!(names(&list), ["a", "b"]);
        list.forget(&a).expect("forget");
        list.forget(&a).expect("forgetting twice is fine");
        assert_eq!(names(&list), ["b"]);
        assert!(a.is_dir(), "forgetting keeps the files");
    }

    #[test]
    fn a_name_finds_one_project_or_says_why_not() {
        let dir = Dir::new("find");
        let list = Projects::at(dir.0.join("state"));
        let (one, two, solo) = (
            dir.project("x/shop/kage-data"),
            dir.project("y/shop/kage-data"),
            dir.project("solo"),
        );
        for data in [&one, &two, &solo] {
            list.remember(data, 1).expect("remember");
        }
        assert_eq!(list.find("solo").expect("one match"), solo);
        assert_eq!(list.find("nope").expect_err("no match").code, "not_found");
        let twice = list.find("shop").expect_err("two matches");
        assert_eq!(twice.code, "ambiguous");
        assert!(
            twice.message.contains(&*one.to_string_lossy()),
            "the message names the paths: {}",
            twice.message
        );
    }

    #[test]
    fn the_front_project_counts_only_while_its_daemon_runs() {
        let dir = Dir::new("front");
        let list = Projects::at(dir.0.join("state"));
        let data = dir.project("shop/kage-data");
        assert_eq!(
            list.find(FRONT).expect_err("none is open").code,
            "not_found"
        );
        list.set_front(Some(&data)).expect("publish");
        assert_eq!(list.front(), None, "no daemon holds the lock");
        let lock = open_lock(&DaemonPaths::new(&data).lock).expect("lock file");
        lock.lock().expect("take the lock");
        assert_eq!(list.find(FRONT).expect("open project"), data);
        list.set_front(None).expect("withdraw");
        list.set_front(None).expect("withdrawing twice is fine");
        assert_eq!(list.front(), None);
    }
}

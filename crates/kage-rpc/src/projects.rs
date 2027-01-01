//! The projects of this user, as the `kage` CLI and the desktop app both see them.
//!
//! ```text
//! <user kage dir>/projects/<key>.json   one per project: its data directory and last start
//! <user kage dir>/front.<pid>.lock      one per running desktop app: since when it is in use and the
//!                                       data directory it shows; flocked while that app runs
//! <user kage dir>/front.lock            held while a `front.<pid>.lock` is written or read
//! ```
//!
//! `kaged` records a project each time it starts, whoever started it, so a project made by one
//! client is listed by the other. Entries are hints: a listing skips directories that are gone.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, TryLockError};
use std::io;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::paths::{
    DaemonPaths, Record, create_dir_0700, data_key, open_lock, user_kage_dir, write_atomic_0600,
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
        Some(nested.canonicalize().unwrap_or(nested))
    } else {
        is_data_dir(dir).then(|| dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf()))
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

/// What `kage project serve` prints: where the daemon of a project listens. The desktop app reads
/// it over ssh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Served {
    pub name: String,
    /// The canonical data directory.
    pub data: PathBuf,
    pub socket: PathBuf,
    pub pid: u32,
    pub version: String,
    pub protocol: u32,
    /// `http://host:port` of the capture proxy.
    pub proxy: String,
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

    /// Publishes the project this desktop app shows, as the app used last; `None` when it shows
    /// none.
    pub fn set_front(&self, data: Option<&Path>) -> io::Result<()> {
        self.set_front_at(data, SystemTime::now())
    }

    /// [`Projects::set_front`] for an app whose window became active at `active_at`: of several
    /// running apps, [`Projects::front`] is the one used last.
    pub fn set_front_at(&self, data: Option<&Path>, active_at: SystemTime) -> io::Result<()> {
        if data.is_some() {
            create_dir_0700(&self.root)?;
        } else if !self.root.exists() {
            return Ok(());
        }
        let lock = open_lock(&self.root.join("front.lock"))?;
        lock.lock()?;
        let mine = self.root.join(format!("front.{}.lock", std::process::id()));
        // What crashed apps left behind.
        for file in front_files(&self.root)? {
            if file != mine && !app_runs(&file) {
                let _ = fs::remove_file(file);
            }
        }
        let key = self.root.canonicalize()?;
        let mut held = HELD_FRONTS.lock().expect("front locks not poisoned");
        let Some(data) = data else {
            held.remove(&key);
            return ignore_missing(fs::remove_file(mine));
        };
        // The state directory may have been deleted while the app runs.
        if !held.get(&key).is_some_and(|f| is_file_at(f, &mine)) {
            let file = open_lock(&mine)?;
            file.try_lock()?;
            held.insert(key.clone(), file);
        }
        let file = &held[&key];
        file.set_len(0)?;
        file.write_all_at(&encode_front(active_at, data), 0)
    }

    /// The project of the desktop app used last, while a daemon serves it. An app that quit or
    /// crashed does not count; one whose daemon is away does, so a restart of that daemon never
    /// makes another app's project the front one.
    pub fn front(&self) -> Option<PathBuf> {
        let lock = fs::File::open(self.root.join("front.lock")).ok()?;
        lock.lock_shared().ok()?;
        let (_, data) = front_files(&self.root)
            .ok()?
            .into_iter()
            .filter(|file| app_runs(file))
            .filter_map(|file| parse_front(&fs::read(file).ok()?))
            .max_by_key(|(active_at, _)| *active_at)?;
        (data.is_absolute() && is_data_dir(&data) && lock_held(&DaemonPaths::new(&data)))
            .then_some(data)
    }

    /// The data directory of the project called `name`, or of the desktop app's project for
    /// [`FRONT`].
    pub fn find(&self, name: &str) -> Result<PathBuf, RpcError> {
        let list = self.list().map_err(|e| {
            RpcError::new("io", format!("read the project list: {e}"), exit::RUNTIME)
        })?;
        if name == FRONT {
            let front = self.front();
            let named: Vec<PathBuf> = list
                .into_iter()
                .filter(|p| p.name() == FRONT)
                .map(|p| p.data)
                .collect();
            return match (front, named.as_slice()) {
                (Some(f), []) => Ok(f),
                (Some(f), [only]) if only == &f => Ok(f),
                (Some(f), _) => {
                    let mut paths = vec![format!("{} (desktop app)", f.display())];
                    paths.extend(
                        named
                            .iter()
                            .filter(|p| p.as_path() != f.as_path())
                            .map(|p| p.display().to_string()),
                    );
                    Err(RpcError::new(
                        "ambiguous",
                        format!(
                            "@{FRONT} matches both the desktop app's project and a project called {FRONT:?}: {}",
                            paths.join(", ")
                        ),
                        exit::USAGE,
                    )
                    .with_hint("give the path: --data PATH"))
                }
                (None, []) => Err(RpcError::new(
                    "not_found",
                    "the desktop app has no project open",
                    exit::NOT_FOUND,
                )
                .with_hint("open one in Kage, or name a project: kage project ls")),
                (None, _) => {
                    let paths: Vec<String> =
                        named.iter().map(|p| p.display().to_string()).collect();
                    let hint = if named.len() == 1 {
                        format!(
                            "open one in Kage, or give the path: --data {}",
                            named[0].display()
                        )
                    } else {
                        "open one in Kage, or give the path: --data PATH".to_owned()
                    };
                    Err(RpcError::new(
                        "not_found",
                        format!(
                            "the desktop app has no project open (a project called {FRONT:?} is listed: {})",
                            paths.join(", ")
                        ),
                        exit::NOT_FOUND,
                    )
                    .with_hint(hint))
                }
            };
        }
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

/// The `front.<pid>.lock` this process holds, by state directory: closing the file would say that
/// the app is gone.
static HELD_FRONTS: LazyLock<Mutex<HashMap<PathBuf, fs::File>>> = LazyLock::new(Mutex::default);

/// Nanoseconds since the epoch, a line end, then the path (which may hold line ends itself).
fn encode_front(active_at: SystemTime, data: &Path) -> Vec<u8> {
    let nanos = active_at
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut out = format!("{nanos}\n").into_bytes();
    out.extend_from_slice(data.as_os_str().as_encoded_bytes());
    out
}

fn parse_front(raw: &[u8]) -> Option<(u128, PathBuf)> {
    let end = raw.iter().position(|&b| b == b'\n')?;
    let active_at = std::str::from_utf8(&raw[..end]).ok()?.parse().ok()?;
    let data = OsString::from_vec(raw[end + 1..].to_vec());
    Some((active_at, data.into()))
}

/// Every `front.<pid>.lock` under `root`.
fn front_files(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let is_front = entry.file_name().to_str().is_some_and(|name| {
            name.strip_prefix("front.")
                .and_then(|rest| rest.strip_suffix(".lock"))
                .is_some_and(|pid| pid.parse::<u32>().is_ok())
        });
        if is_front {
            out.push(entry.path());
        }
    }
    Ok(out)
}

/// Whether the app that wrote `file` still runs. The probe is a shared lock, so two readers never
/// take each other for the app.
fn app_runs(file: &Path) -> bool {
    fs::File::open(file).is_ok_and(|f| matches!(f.try_lock_shared(), Err(TryLockError::WouldBlock)))
}

/// Whether the open `file` is the one `path` names.
fn is_file_at(file: &fs::File, path: &Path) -> bool {
    match (file.metadata(), fs::metadata(path)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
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
        let real = dir.project("target/shop-data");
        let link_root = dir.0.join("linked");
        fs::create_dir(&link_root).expect("create linked root");
        std::os::unix::fs::symlink(&real, link_root.join(DATA_DIR)).expect("symlink kage-data");
        assert_eq!(data_dir_in(&link_root).as_deref(), Some(&*real));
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

    #[test]
    fn the_front_project_is_the_one_of_the_app_used_last() {
        let dir = Dir::new("front-apps");
        let root = dir.0.join("state");
        let list = Projects::at(root.clone());
        let mine = dir.project("mine/kage-data");
        let other = dir.project("other/kage-data");
        let serve = |data: &Path| {
            let lock = open_lock(&DaemonPaths::new(data).lock).expect("daemon lock");
            lock.lock().expect("hold the daemon lock");
            lock
        };
        let _mine_daemon = serve(&mine);
        let other_daemon = serve(&other);
        let at = |secs| UNIX_EPOCH + std::time::Duration::from_secs(secs);
        list.set_front_at(Some(&mine), at(10))
            .expect("publish mine");

        // Another running app, used after this one.
        let theirs = root.join(format!("front.{}.lock", std::process::id() + 1));
        let app = open_lock(&theirs).expect("their file");
        app.lock().expect("hold their file");
        app.write_all_at(&encode_front(at(20), &other), 0)
            .expect("publish other");
        assert_eq!(list.front().as_deref(), Some(&*other));
        list.set_front_at(Some(&mine), at(10))
            .expect("a reconnect publishes again");
        assert_eq!(list.front().as_deref(), Some(&*other), "still used last");
        list.set_front_at(Some(&mine), at(30)).expect("use mine");
        assert_eq!(list.front().as_deref(), Some(&*mine));

        // Its daemon restarts: no other project stands in for it.
        list.set_front_at(Some(&mine), at(10)).expect("use other");
        drop(other_daemon);
        assert_eq!(list.front(), None, "not the project of another app");
        let _other_daemon = serve(&other);
        assert_eq!(list.front().as_deref(), Some(&*other));

        // It quits or crashes: the app still running counts, and its file is cleaned up.
        drop(app);
        assert_eq!(list.front().as_deref(), Some(&*mine));
        list.set_front_at(Some(&mine), at(10)).expect("publish");
        assert!(!theirs.exists(), "a gone app's file is removed");
        list.set_front(None).expect("withdraw");
        assert_eq!(list.front(), None);
        assert_eq!(front_files(&root).expect("list").len(), 0);
    }

    #[test]
    fn find_gui_reports_collision_with_project_named_gui() {
        let dir = Dir::new("gui-collision");
        let list = Projects::at(dir.0.join("state"));
        let gui_proj = dir.project("gui/kage-data");
        let app_proj = dir.project("shop/kage-data");
        let lock = open_lock(&DaemonPaths::new(&app_proj).lock).expect("lock app");
        lock.lock().expect("hold app");
        list.remember(&gui_proj, 10).expect("remember gui");

        // Desktop app closed: not_found names the colliding project path.
        let err = list.find(FRONT).expect_err("closed app");
        assert_eq!(err.code, "not_found");
        assert!(
            err.message.contains(&*gui_proj.to_string_lossy()),
            "{}",
            err.message
        );
        assert!(
            err.hint.contains(&*gui_proj.to_string_lossy()),
            "hint should name the colliding project path: {}",
            err.hint
        );

        // Desktop app showing another project: ambiguous names both.
        list.set_front(Some(&app_proj)).expect("publish app");
        let err = list.find(FRONT).expect_err("collision");
        assert_eq!(err.code, "ambiguous");
        assert!(
            err.message.contains(&*app_proj.to_string_lossy())
                && err.message.contains(&*gui_proj.to_string_lossy()),
            "{}",
            err.message
        );

        // Desktop app showing the `gui` project itself: unambiguous.
        let gui_lock = open_lock(&DaemonPaths::new(&gui_proj).lock).expect("lock gui");
        gui_lock.lock().expect("hold gui");
        list.set_front(Some(&gui_proj)).expect("publish gui");
        assert_eq!(list.find(FRONT).expect("same project"), gui_proj);
    }

    #[test]
    fn list_skips_removed_temporary_project() {
        let dir = Dir::new("temp-list");
        let list = Projects::at(dir.0.join("state"));
        let temp = dir.project("temp-999999-1");
        list.remember(&temp, 10).expect("remember temp");
        assert_eq!(list.list().expect("list").len(), 1);
        fs::remove_dir_all(&temp).expect("remove temp");
        assert!(list.list().expect("list").is_empty());
    }
}

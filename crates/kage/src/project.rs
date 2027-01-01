//! `kage project`: the user's project list shared with the desktop app (`kage-rpc::projects`).

use std::path::{Path, PathBuf};

use kage_rpc::paths::{DaemonPaths, Record};
use kage_rpc::projects::{self, DATA_DIR, Projects, Served};
use kage_rpc::spawn::{lock_held, spawn_daemon};
use kage_rpc::{RpcError, exit};
use serde_json::json;

use crate::client;
use crate::output::{self, Fmt};

const LS_COLUMNS: &[(&str, &str)] = &[
    ("name", "NAME"),
    ("running", "RUNNING"),
    ("gui", "GUI"),
    ("proxy", "PROXY"),
    ("data", "DATA"),
];

#[derive(clap::Subcommand)]
pub(crate) enum ProjectCmd {
    /// Projects this user has opened (NDJSON rows + meta; table on a terminal).
    Ls,
    /// The project this directory resolves to, and why (never creates one).
    Show,
    /// Open the desktop app on a project (PATH, @NAME or @gui; default: the resolved project).
    Open { target: Option<String> },
    /// Start the project's kaged unless one runs, and print where it listens (the desktop app
    /// runs this over ssh to open a project of this machine).
    Serve {
        /// PATH (~/ is the home directory), @NAME or @gui; default: the resolved project.
        target: Option<String>,
        /// Create a project at PATH when there is none.
        #[arg(long, requires = "target")]
        create: bool,
    },
    /// Take a project off the list; its files stay.
    Forget { target: String },
}

fn user_projects() -> Result<Projects, RpcError> {
    Projects::of_user().ok_or_else(|| {
        RpcError::new(
            "runtime",
            "cannot find the project list: HOME is not set",
            exit::RUNTIME,
        )
    })
}

pub(crate) fn run(fmt: Fmt, data_flag: Option<&Path>, cmd: ProjectCmd) -> Result<u8, RpcError> {
    match cmd {
        ProjectCmd::Ls => ls(fmt),
        ProjectCmd::Show => show(fmt, data_flag),
        ProjectCmd::Open { target } => open(fmt, data_flag, target.as_deref()),
        ProjectCmd::Serve { target, create } => serve(fmt, data_flag, target.as_deref(), create),
        ProjectCmd::Forget { target } => forget(fmt, &target),
    }
}

fn ls(fmt: Fmt) -> Result<u8, RpcError> {
    let projects = user_projects()?;
    let list = projects
        .list()
        .map_err(|e| RpcError::new("io", format!("read the project list: {e}"), exit::RUNTIME))?;
    let front = projects.front();
    let items: Vec<_> = list
        .into_iter()
        .map(|p| {
            let gui = front.as_deref() == Some(p.data.as_path());
            let name = p.name();
            json!({
                "name": name,
                "data": p.data,
                "opened": p.opened_at,
                "running": p.running.is_some(),
                "proxy": p.running.as_ref().map(|r| r.proxy_addr.as_str()),
                "gui": gui,
            })
        })
        .collect();
    output::page(
        fmt,
        &json!({"items": items, "meta": {"total": items.len()}}),
        LS_COLUMNS,
    );
    Ok(exit::OK)
}

fn show(fmt: Fmt, data_flag: Option<&Path>) -> Result<u8, RpcError> {
    let resolved = client::inspect_data(data_flag)?;
    let exists = projects::is_data_dir(&resolved.data);
    let running = if exists {
        let paths = DaemonPaths::new(&resolved.data);
        Record::read(&paths.record)
            .ok()
            .filter(|_| lock_held(&paths))
    } else {
        None
    };
    let gui = exists
        && Projects::of_user().and_then(|p| p.front()).as_deref() == Some(resolved.data.as_path());
    output::value(
        fmt,
        &json!({
            "name": projects::name(&resolved.data),
            "data": resolved.data,
            "source": resolved.source.as_str(),
            "exists": exists,
            "running": running.is_some(),
            "proxy": running.as_ref().map(|r| r.proxy_addr.as_str()),
            "gui": gui,
        }),
    );
    Ok(exit::OK)
}

/// The data directory of the existing project `target` names, else of the resolved one.
fn existing(data_flag: Option<&Path>, target: Option<&str>) -> Result<PathBuf, RpcError> {
    if let Some(t) = target {
        return resolve_existing_target(Path::new(t));
    }
    let resolved = client::inspect_data(data_flag)?;
    if !projects::is_data_dir(&resolved.data) {
        return Err(RpcError::new(
            "not_found",
            format!("no project at {}", resolved.data.display()),
            exit::NOT_FOUND,
        )
        .with_hint("pass PATH or @NAME (kage project ls), or start a project first"));
    }
    Ok(resolved.data)
}

fn serve(
    fmt: Fmt,
    data_flag: Option<&Path>,
    target: Option<&str>,
    create: bool,
) -> Result<u8, RpcError> {
    let target = target.map(|t| expand_home(t, std::env::var_os("HOME")));
    let data = match target.as_deref() {
        Some(t) if create && !t.starts_with('@') => find_or_create(Path::new(t))?,
        t => existing(data_flag, t)?,
    };
    let paths = DaemonPaths::new(&data);
    let io = |e: std::io::Error| {
        RpcError::new(
            "io",
            format!("{}: {e}", paths.record.display()),
            exit::RUNTIME,
        )
    };
    paths.ensure_dirs().map_err(io)?;
    // `run` is not async: only this command waits for anything.
    tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(spawn_daemon(&paths, true))
    })?;
    let record = Record::read(&paths.record).map_err(io)?;
    let served = Served {
        name: projects::name(&data),
        data,
        socket: record.socket,
        pid: record.pid,
        version: record.version,
        protocol: record.protocol,
        proxy: record.proxy_addr,
    };
    output::value(fmt, &json!(served));
    Ok(exit::OK)
}

/// `target` with a leading `~/` (or a lone `~`) replaced by `home`: what comes over ssh is
/// quoted, so no shell does it.
fn expand_home(target: &str, home: Option<std::ffi::OsString>) -> String {
    let rest = match target.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => rest,
        _ => return target.to_owned(),
    };
    home.and_then(|h| h.into_string().ok())
        .filter(|h| !h.is_empty())
        .map_or_else(|| target.to_owned(), |h| format!("{h}{rest}"))
}

/// The project at `path`, else a new one in its `kage-data/`.
fn find_or_create(path: &Path) -> Result<PathBuf, RpcError> {
    if let Some(data) = projects::data_dir_in(path) {
        return Ok(data);
    }
    let data = if path.file_name().is_some_and(|n| n == DATA_DIR) {
        path.to_path_buf()
    } else {
        path.join(DATA_DIR)
    };
    kage_rpc::paths::create_dir_0700(&data)
        .and_then(|()| std::fs::canonicalize(&data))
        .map_err(|e| {
            RpcError::new(
                "io",
                format!("create {}: {e}", data.display()),
                exit::RUNTIME,
            )
            .with_hint("give a folder you can write to")
        })
}

fn open(fmt: Fmt, data_flag: Option<&Path>, target: Option<&str>) -> Result<u8, RpcError> {
    let data = existing(data_flag, target)?;
    open_desktop(&data)?;
    output::value(
        fmt,
        &json!({"opened": true, "name": projects::name(&data), "data": data}),
    );
    Ok(exit::OK)
}

fn forget(fmt: Fmt, target: &str) -> Result<u8, RpcError> {
    let projects = user_projects()?;
    let data = if let Some(name) = target.strip_prefix('@') {
        if name.is_empty() {
            return Err(
                RpcError::new("usage", "empty project name after @", exit::USAGE)
                    .with_hint("give @NAME, @gui, or ./@name for a directory starting with @"),
            );
        }
        let d = projects.find(name)?;
        projects.forget(&d).map_err(|e| {
            RpcError::new("io", format!("forget {}: {e}", d.display()), exit::RUNTIME)
        })?;
        d
    } else {
        let p = Path::new(target);
        let d = if p.exists() {
            let canon = std::fs::canonicalize(p)
                .map_err(|e| RpcError::new("io", format!("{}: {e}", p.display()), exit::RUNTIME))?;
            projects::data_dir_in(&canon).unwrap_or(canon)
        } else {
            let abs = canonicalize_missing(p);
            // A deleted project root may have been registered as its nested kage-data/.
            let _ = projects.forget(&abs.join(DATA_DIR));
            abs
        };
        projects.forget(&d).map_err(|e| {
            RpcError::new("io", format!("forget {}: {e}", d.display()), exit::RUNTIME)
        })?;
        d
    };
    output::value(fmt, &json!({"forgot": data}));
    Ok(exit::OK)
}

fn canonicalize_missing(path: &Path) -> PathBuf {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut ancestor = abs.as_path();
    let mut tail = Vec::new();
    loop {
        if let Ok(canon) = std::fs::canonicalize(ancestor) {
            return append_normalized(canon, tail.into_iter().rev());
        }
        let Some(parent) = ancestor.parent() else {
            return append_normalized(PathBuf::new(), abs.components());
        };
        if let Some(comp) = ancestor.components().next_back() {
            tail.push(comp);
        }
        ancestor = parent;
    }
}

fn append_normalized<'a>(
    mut base: PathBuf,
    comps: impl IntoIterator<Item = std::path::Component<'a>>,
) -> PathBuf {
    use std::path::Component;
    for comp in comps {
        match comp {
            Component::CurDir => (),
            Component::ParentDir => {
                base.pop();
            }
            other => base.push(other),
        }
    }
    base
}

fn resolve_existing_target(target: &Path) -> Result<PathBuf, RpcError> {
    if let Some(name) = target.to_str().and_then(|s| s.strip_prefix('@')) {
        return client::resolve_project_ref(name, Projects::of_user().as_ref());
    }
    let canon = std::fs::canonicalize(target).map_err(|e| {
        RpcError::new(
            "not_found",
            format!("{}: {e}", target.display()),
            exit::NOT_FOUND,
        )
        .with_hint("give an existing project path or @NAME (kage project ls)")
    })?;
    projects::data_dir_in(&canon).ok_or_else(|| {
        RpcError::new(
            "not_found",
            format!(
                "{} is not a Kage project (no _kaged/ or _index/)",
                canon.display()
            ),
            exit::NOT_FOUND,
        )
        .with_hint("kage project ls")
    })
}

#[cfg(target_os = "macos")]
fn macos_app_bundle() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        // .../Kage.app/Contents/MacOS/kage -> .../Kage.app
        let app = exe
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .filter(|p| p.extension().is_some_and(|e| e == "app") && p.is_dir());
        if let Some(app) = app {
            return Some(app.to_path_buf());
        }
    }
    let system = PathBuf::from("/Applications/Kage.app");
    if system.is_dir() {
        return Some(system);
    }
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let user = PathBuf::from(home).join("Applications/Kage.app");
        if user.is_dir() {
            return Some(user);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn open_desktop(data: &Path) -> Result<(), RpcError> {
    const INSTALL: &str = "brew install --cask bitbytelabio/tap/kage-desktop";
    let bundle = macos_app_bundle();
    let app = bundle.as_deref().unwrap_or_else(|| Path::new("Kage"));
    let out = std::process::Command::new("open")
        .args(["-n", "-a"])
        .arg(app)
        .args(["--args", "--data"])
        .arg(data)
        .output()
        .map_err(|e| {
            RpcError::new("runtime", format!("run open: {e}"), exit::RUNTIME)
                .with_hint(format!("install Kage with: {INSTALL}"))
        })?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr);
        let detail = detail.trim();
        let msg = if detail.is_empty() {
            "Kage desktop app is not installed".to_owned()
        } else {
            format!("cannot open Kage desktop app: {detail}")
        };
        return Err(RpcError::new("not_found", msg, exit::NOT_FOUND)
            .with_hint(format!("install it with: {INSTALL}")));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_desktop(data: &Path) -> Result<(), RpcError> {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;
    const INSTALL: &str = "curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh -s -- --ui";
    let exe = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join("kage-desktop")))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("kage-desktop"));
    std::process::Command::new(&exe)
        .arg("--data")
        .arg(data)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map(|_| ())
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                RpcError::new(
                    "not_found",
                    "kage-desktop is not installed",
                    exit::NOT_FOUND,
                )
                .with_hint(format!("install it with: {INSTALL}"))
            } else {
                RpcError::new(
                    "runtime",
                    format!("start {}: {e}", exe.display()),
                    exit::RUNTIME,
                )
            }
        })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn open_desktop(_data: &Path) -> Result<(), RpcError> {
    Err(RpcError::new(
        "usage",
        "the desktop app runs on macOS and Linux only",
        exit::USAGE,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serve_targets_expand_home_and_create_once() {
        let home = Some(std::ffi::OsString::from("/home/u"));
        for (given, want) in [
            ("~/work/acme", "/home/u/work/acme"),
            ("~", "/home/u"),
            ("~other/x", "~other/x"),
            ("/a/~/b", "/a/~/b"),
            ("@acme", "@acme"),
        ] {
            assert_eq!(expand_home(given, home.clone()), want);
        }
        assert_eq!(expand_home("~/x", None), "~/x");

        let root = std::env::temp_dir().join(format!("kage-proj-serve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("acme")).expect("an existing folder");
        std::fs::write(root.join("acme/notes.txt"), "x").expect("its file");
        let data = find_or_create(&root.join("acme")).expect("create in an existing folder");
        assert!(data.ends_with("acme/kage-data") && data.is_dir());
        std::fs::create_dir(data.join("_index")).expect("project data");
        assert_eq!(find_or_create(&root.join("acme")).expect("find"), data);
        assert_eq!(find_or_create(&data).expect("find by data dir"), data);
        assert!(
            find_or_create(&root.join("acme/notes.txt")).is_err(),
            "a file is no folder"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn canonicalize_missing_resolves_symlinked_ancestors_and_dots() {
        let root = std::env::temp_dir().join(format!("kage-proj-forget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let real = root.join("real");
        std::fs::create_dir_all(&real).expect("create real");
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).expect("create symlink");
        let real_canon = real.canonicalize().expect("canon real");

        assert_eq!(
            canonicalize_missing(&link.join("gone")),
            real_canon.join("gone")
        );
        assert_eq!(
            canonicalize_missing(&link.join("gone/sub/../kage-data")),
            real_canon.join("gone/kage-data")
        );
        assert_eq!(
            canonicalize_missing(&link.join("gone/./kage-data")),
            real_canon.join("gone/kage-data")
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

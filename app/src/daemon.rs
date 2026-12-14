//! Starting, stopping and cleaning up the project's `kaged`.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use kage_rpc::{
    paths::{DaemonPaths, Record},
    spawn::{lock_held, spawn_daemon},
    v0::{ShutdownReq, bootstrap_client::BootstrapClient},
    v1::{SessionRef, kage_client::KageClient},
};
use nix::{sys::signal::kill, unistd::Pid};
use tokio::{task::spawn_blocking, time::sleep};

use super::project;

const STOP_WAIT: Duration = Duration::from_secs(10);

/// Session keys this app opens (`desktop:<pid>` and `desktop:<pid>#ro`).
pub(super) fn session_keys() -> [String; 2] {
    let pid = std::process::id();
    [format!("desktop:{pid}"), format!("desktop:{pid}#ro")]
}

/// Whether an active-work line is a Kage Desktop lease that never keeps a Stop or Restart
/// from proceeding: this instance's own, or one left by an instance that is gone.
fn desktop_lease(line: &str) -> bool {
    let Some(key) = line
        .strip_prefix("lease ")
        .and_then(|rest| rest.split_once(" key="))
        .map(|(_, key)| key)
    else {
        return false;
    };
    let Some(pid) = key.strip_prefix("desktop:") else {
        return false;
    };
    let Ok(pid) = pid.strip_suffix("#ro").unwrap_or(pid).parse::<u32>() else {
        return false;
    };
    pid == std::process::id()
        || i32::try_from(pid).is_ok_and(|pid| kill(Pid::from_raw(pid), None).is_err())
}

/// Starts `kaged` for `data` unless one runs. Temporary daemons are unmanaged: they never
/// idle-exit, the app stops them.
pub(super) async fn ensure(data: PathBuf, temporary: bool) -> Result<(), String> {
    let paths = DaemonPaths::new(&data);
    let probe = paths.clone();
    let running = spawn_blocking(move || {
        probe.ensure_dirs()?;
        Ok::<_, std::io::Error>(lock_held(&probe))
    })
    .await
    .map_err(|e| format!("Could not start kaged: {e}"))?
    .map_err(|e| format!("Could not start kaged: {e}"))?;
    if running {
        return Ok(());
    }
    spawn_daemon(&paths, !temporary)
        .await
        .map_err(|e| format!("Could not start kaged: {e}"))
}

async fn released(paths: &DaemonPaths) -> bool {
    let deadline = tokio::time::Instant::now() + STOP_WAIT;
    loop {
        let probe = paths.clone();
        if !spawn_blocking(move || lock_held(&probe))
            .await
            .unwrap_or(true)
        {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        sleep(Duration::from_millis(50)).await;
    }
}

/// Asks the daemon of `data` to exit. Returns the work that kept it running when it refused
/// (only without `force`), else waits for it to release its lock.
pub(super) async fn stop(data: &Path, force: bool, reason: &str) -> Result<Vec<String>, String> {
    let paths = DaemonPaths::new(data);
    let probe = paths.clone();
    if !spawn_blocking(move || lock_held(&probe))
        .await
        .unwrap_or(true)
    {
        // Nothing runs: a Restart just starts it.
        return Ok(Vec::new());
    }
    let path = paths.record.clone();
    let record = spawn_blocking(move || Record::read(&path))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("Cannot read the daemon record: {e}"))?;
    let channel = kage_rpc::uds::connect(&record.socket)
        .await
        .map_err(|e| format!("Cannot reach kaged: {e}"))?;
    let mut client = BootstrapClient::new(channel.clone());
    let request = |force| ShutdownReq {
        force,
        reason: reason.to_owned(),
    };
    let mut response = client
        .shutdown(request(force))
        .await
        .map_err(|e| e.message().to_owned())?
        .into_inner();
    if !response.accepted {
        let (leases, others): (Vec<String>, Vec<String>) = response
            .active_work
            .into_iter()
            .partition(|w| desktop_lease(w));
        if !others.is_empty() {
            return Ok(others);
        }
        // Only Kage Desktop sessions were busy: close them, then ask again without force so
        // work started meanwhile still refuses.
        let mut api = KageClient::new(channel);
        // `lease <handle> key=<key>`
        let handles = leases.iter().filter_map(|l| l.split(' ').nth(1));
        for handle in handles {
            let _ = api
                .close_session(SessionRef {
                    session: handle.to_owned(),
                })
                .await;
        }
        response = client
            .shutdown(request(false))
            .await
            .map_err(|e| e.message().to_owned())?
            .into_inner();
        if !response.accepted {
            return Ok(response.active_work);
        }
    }
    if released(&paths).await {
        Ok(Vec::new())
    } else {
        Err("kaged did not stop within 10 s".into())
    }
}

/// Stops the daemon of a temporary project and deletes its directory.
pub(super) async fn close_temporary(data: PathBuf) {
    let paths = DaemonPaths::new(&data);
    let probe = paths.clone();
    let running = spawn_blocking(move || lock_held(&probe))
        .await
        .unwrap_or(true);
    let stopped = if running {
        // A failed request is fine: the daemon may be exiting already.
        let _ = stop(&data, true, "temporary project closed").await;
        released(&paths).await
    } else {
        true
    };
    if stopped {
        let dir = data.clone();
        match spawn_blocking(move || fs::remove_dir_all(&dir)).await {
            Ok(Ok(())) => return,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => return,
            _ => (),
        }
    }
    eprintln!(
        "Kage: temporary project {} left for cleanup",
        data.display()
    );
}

/// The app pid a `temp-<pid>-…` directory name carries.
fn owner(name: &str) -> Option<i32> {
    name.strip_prefix("temp-")?.split('-').next()?.parse().ok()
}

/// Closes temporary projects whose app is gone (crashed or killed).
pub(super) async fn sweep_temporary() {
    let root = project::temp_root();
    let orphans = spawn_blocking(move || {
        let Ok(entries) = fs::read_dir(root) else {
            return Vec::new();
        };
        entries
            .filter_map(|e| {
                let path = e.ok()?.path();
                let pid = owner(path.file_name()?.to_str()?)?;
                (pid > 0 && path.is_dir() && kill(Pid::from_raw(pid), None).is_err())
                    .then(|| path.canonicalize().unwrap_or(path))
            })
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();
    for dir in orphans {
        close_temporary(dir).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_leases_are_matched_by_key() {
        let keys = session_keys();
        assert!(desktop_lease(&format!("lease kage://s/1 key={}", keys[0])));
        assert!(desktop_lease(&format!("lease kage://s/1 key={}", keys[1])));
        assert!(
            desktop_lease("lease kage://s/1 key=desktop:999999#ro"),
            "a gone instance's lease is stale"
        );
        let parent = std::os::unix::process::parent_id();
        assert!(
            !desktop_lease(&format!("lease kage://s/1 key=desktop:{parent}")),
            "another live instance's lease counts as work"
        );
        assert!(!desktop_lease("lease kage://s/2 key=tty:1"));
        assert!(!desktop_lease("job kage://job/3 running"));
        assert_eq!(owner("temp-42-1700000000-2"), Some(42));
        assert_eq!(owner("temp-x-1"), None);
        assert_eq!(owner("other"), None);
    }

    #[tokio::test]
    async fn sweep_removes_only_dead_owners() {
        let root = project::temp_root();
        kage_rpc::paths::create_dir_0700(&root).unwrap();
        let dead = root.join("temp-999999-1");
        let mine = root.join(format!("temp-{}-1", std::process::id()));
        fs::create_dir_all(dead.join("_kaged")).unwrap();
        fs::create_dir_all(&mine).unwrap();
        sweep_temporary().await;
        assert!(!dead.exists(), "a dead owner's project is removed");
        assert!(mine.exists(), "a live owner's project is kept");
        fs::remove_dir_all(mine).unwrap();
    }

    /// Needs a built `kaged`: `KAGED=$PWD/target/debug/kaged cargo test -p kage-desktop
    /// temp_daemon_lifecycle -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn temp_daemon_lifecycle() {
        let dir = project::create_temporary().unwrap();
        ensure(dir.clone(), true).await.unwrap();
        let paths = DaemonPaths::new(&dir);
        assert!(lock_held(&paths), "kaged holds its lock");
        assert!(paths.record.is_file(), "kaged wrote its record");
        let socket = Record::read(&paths.record).unwrap().socket;
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let feed = tokio::spawn(super::super::live::run(socket.clone(), 0, 7, tx));
        let mut api = None;
        let mut lists = 0;
        while lists < 3 {
            let (generation, update) = rx.recv().await.expect("feed update");
            assert_eq!(generation, 7);
            match update {
                super::super::live::LiveUpdate::Ready(a) => api = Some(a),
                super::super::live::LiveUpdate::Jobs(_)
                | super::super::live::LiveUpdate::Issues(_)
                | super::super::live::LiveUpdate::Scope(_) => lists += 1,
                super::super::live::LiveUpdate::Lost(e) => panic!("feed lost: {e}"),
                super::super::live::LiveUpdate::Event { .. }
                | super::super::live::LiveUpdate::History { .. }
                | super::super::live::LiveUpdate::Backlog { .. }
                | super::super::live::LiveUpdate::HistoryRemoved(_)
                | super::super::live::LiveUpdate::HistoryAnnotated { .. } => (),
            }
        }
        let plan = super::super::launcher::StartupPlan {
            data: dir.clone(),
            import: None,
            passphrase: None,
            enforce: true,
        };
        let lines = super::super::live::startup(plan, api.clone().expect("Ready first")).await;
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].1, "Scope enforcement on");
        let enforced = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let (_, super::super::live::LiveUpdate::Scope(s)) =
                    rx.recv().await.expect("update")
                {
                    break s.enforce;
                }
            }
        })
        .await
        .expect("scope refetch after scope-edit");
        assert!(enforced, "scope.show reports enforcement");
        let mut api = api.expect("Ready first");
        let _: serde_json::Value = super::super::live::call(
            &mut api,
            false,
            "issue.add",
            serde_json::json!({"title": "Fixture", "severity": "high"}),
        )
        .await
        .unwrap();
        let inside = dir.join("x.kpack");
        let _: serde_json::Value = super::super::live::call(
            &mut api,
            false,
            "pack.export",
            serde_json::json!({"out": inside, "issues": true}),
        )
        .await
        .unwrap();
        // A delete made before a feed starts is in its backlog: the replayed event changes
        // nothing; a later one does.
        let rm_all = || serde_json::json!({"all": true});
        let _: serde_json::Value =
            super::super::live::call(&mut api, false, "history.rm", rm_all())
                .await
                .unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let replay = tokio::spawn(super::super::live::run(socket, 0, 8, tx));
        let (applied, saw_replayed) = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match rx.recv().await.expect("feed update").1 {
                    super::super::live::LiveUpdate::HistoryRemoved(_) => break (true, false),
                    super::super::live::LiveUpdate::Event { kind, replayed, .. }
                        if kind == "history-rm" =>
                    {
                        break (false, replayed);
                    }
                    _ => (),
                }
            }
        })
        .await
        .expect("the delete is replayed");
        assert!(!applied, "a replayed delete is not applied to the backlog");
        assert!(saw_replayed, "a replayed delete is marked replayed");
        let _: serde_json::Value =
            super::super::live::call(&mut api, false, "history.rm", rm_all())
                .await
                .unwrap();
        let hosts = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let super::super::live::LiveUpdate::HistoryRemoved(removal) =
                    rx.recv().await.expect("feed update").1
                {
                    break removal;
                }
            }
        })
        .await
        .expect("a live delete reaches the feed");
        assert_eq!(hosts, super::super::traffic::Removal::All, "delete all");
        replay.abort();
        let outside = project::Fixture::new("pack");
        let pack = outside.0.join("x.kpack");
        fs::copy(&inside, &pack).unwrap();
        let plan = super::super::launcher::StartupPlan {
            data: dir.clone(),
            import: Some(pack),
            passphrase: None,
            enforce: false,
        };
        let lines = super::super::live::startup(plan, api.clone()).await;
        assert!(
            lines[0].1.starts_with("Imported x.kpack: "),
            "{:?}",
            lines[0].1
        );
        let leftover = fs::read_dir(dir.join("imports"))
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .any(|e| e.path().extension().is_some_and(|ext| ext == "kpack"));
        assert!(
            !leftover,
            "staged .kpack copies are cleaned up after import"
        );
        let issues: serde_json::Value = super::super::live::call(
            &mut api,
            true,
            "issue.ls",
            serde_json::json!({"scope": "all", "limit": 50}),
        )
        .await
        .unwrap();
        assert!(
            issues["items"]
                .as_array()
                .is_some_and(|items| items.iter().any(|i| i["title"] == "Fixture")),
            "the imported issue exists: {issues}"
        );
        feed.abort();
        assert_eq!(
            stop(&dir, false, "test").await.unwrap(),
            Vec::<String>::new(),
            "this app's own leases never block a stop"
        );
        assert!(!lock_held(&paths), "kaged stopped");
        close_temporary(dir.clone()).await;
        assert!(!lock_held(&paths), "kaged exited");
        assert!(!dir.exists(), "the temporary project is deleted");
    }
}

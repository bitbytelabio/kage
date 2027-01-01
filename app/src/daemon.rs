//! Starting, stopping and cleaning up the project's `kaged`.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use kage_rpc::{
    paths::{DaemonPaths, Record},
    projects::Projects,
    spawn::{lock_held, spawn_daemon},
    v0::{ShutdownReq, ShutdownResp, bootstrap_client::BootstrapClient},
    v1::{SessionRef, kage_client::KageClient},
};
use nix::{sys::signal::kill, unistd::Pid};
use tokio::{
    task::spawn_blocking,
    time::{sleep, timeout},
};

use super::{
    connection::{Endpoint, say_hello},
    project,
    remote::{Env, Failure, Site, Tunnel, Via},
};

const STOP_WAIT: Duration = Duration::from_secs(10);

/// Session keys this app opens: `desktop:<pid>` and `desktop:<pid>#ro`. On another machine,
/// where a pid of this one says nothing, a start time follows the pid.
pub(super) fn session_keys(site: &Site) -> [String; 2] {
    static STARTED: LazyLock<u128> = LazyLock::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_micros())
    });
    let pid = std::process::id();
    let key = match site {
        Site::Local(_) => format!("desktop:{pid}"),
        Site::Remote(_) => format!("desktop:{pid}-{:x}", *STARTED),
    };
    let read_only = format!("{key}#ro");
    [key, read_only]
}

/// Whether an active-work line is a Kage Desktop lease that never keeps a Stop or Restart
/// from proceeding: this instance's own, or one left by an instance that is gone. Whether an
/// instance runs is only known on its own machine.
fn desktop_lease(line: &str, site: &Site) -> bool {
    let Some(key) = line
        .strip_prefix("lease ")
        .and_then(|rest| rest.split_once(" key="))
        .map(|(_, key)| key)
    else {
        return false;
    };
    if session_keys(site).iter().any(|own| own == key) {
        return true;
    }
    let Some(pid) = key
        .strip_prefix("desktop:")
        .filter(|_| site.local().is_some())
    else {
        return false;
    };
    let Ok(pid) = pid.strip_suffix("#ro").unwrap_or(pid).parse::<u32>() else {
        return false;
    };
    i32::try_from(pid).is_ok_and(|pid| kill(Pid::from_raw(pid), None).is_err())
}

/// A project whose daemon runs, and the ssh connection to it when it is on another machine.
pub(super) struct Started {
    pub site: Site,
    pub tunnel: Option<Tunnel>,
}

/// Starts the daemon of `site` unless one runs. Over ssh this logs in unless `tunnel` is, and
/// `create` makes a project of a folder there that is none.
pub(super) async fn start(
    env: &Env,
    site: Site,
    tunnel: Option<Tunnel>,
    create: bool,
) -> Result<Started, Failure> {
    match site.via() {
        None => {
            ensure(site.data().to_owned(), /* temporary= */ false).await?;
            Ok(Started { site, tunnel: None })
        }
        Some(Via::Ssh(ssh)) => {
            let mut open = tunnel.filter(|t| Arc::ptr_eq(t.ssh(), ssh));
            if !open.as_mut().is_some_and(Tunnel::alive) {
                open = None;
            }
            let mut tunnel = match open {
                Some(tunnel) => tunnel,
                None => Tunnel::open(ssh).await?,
            };
            let served = tunnel.serve(&site.data().to_string_lossy(), create).await?;
            let via = Via::Ssh(ssh.clone());
            Ok(Started {
                site: Site::remote(env, via, served.data),
                tunnel: Some(tunnel),
            })
        }
        Some(Via::Port(port)) => {
            let endpoint = Endpoint::Port {
                addr: port.addr.clone(),
                auth: port.auth.clone(),
            };
            let hello = timeout(STOP_WAIT, async {
                let mut client = endpoint
                    .bootstrap()
                    .await
                    .map_err(|e| unreachable(port, &e))?;
                say_hello(&mut client)
                    .await
                    .map_err(|status| match status.code() {
                        tonic::Code::Unauthenticated => Failure::from(super::connection::BAD_TOKEN),
                        _ => unreachable(port, status.message()),
                    })
            })
            .await
            .unwrap_or_else(|_| Err(unreachable(port, "no answer")))?;
            let via = Via::Port(port.clone());
            Ok(Started {
                site: Site::remote(env, via, hello.data_dir.into()),
                tunnel: None,
            })
        }
    }
}

fn unreachable(port: &super::remote::Port, detail: &str) -> Failure {
    Failure {
        message: format!(
            "No kaged answers at {}. Start it with `kaged --control-tcp`, and tunnel its port to this computer if it runs on another one.",
            port.addr
        ),
        detail: detail.to_owned(),
        transient: true,
    }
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

/// Asks the daemon of the local `data` to exit. Returns the work that kept it running when it
/// refused (only without `force`), else waits for it to release its lock.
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
    let site = Site::Local(data.to_owned());
    let response = shut_down(&site, &Endpoint::Socket(record.socket), force, reason).await?;
    if !response.accepted {
        return Ok(response.active_work);
    }
    if released(&paths).await {
        Ok(Vec::new())
    } else {
        Err("kaged did not stop within 10 s".into())
    }
}

/// [`stop`] for the daemon of a remote project, reached at `endpoint`.
pub(super) async fn stop_remote(
    site: &Site,
    endpoint: &Endpoint,
    force: bool,
    reason: &str,
) -> Result<Vec<String>, String> {
    let response = shut_down(site, endpoint, force, reason).await?;
    if !response.accepted {
        return Ok(response.active_work);
    }
    // Its lock is out of reach: it is gone once it does not answer.
    let gone = async {
        while let Ok(mut client) = endpoint.bootstrap().await {
            if say_hello(&mut client).await.is_err() {
                break;
            }
            sleep(Duration::from_millis(200)).await;
        }
    };
    timeout(STOP_WAIT, gone)
        .await
        .map(|()| Vec::new())
        .map_err(|_| "kaged did not stop within 10 s".into())
}

/// Asks the daemon at `endpoint` to exit, closing the sessions of this app when only they keep
/// it. Its answer lists the work that made it refuse.
async fn shut_down(
    site: &Site,
    endpoint: &Endpoint,
    force: bool,
    reason: &str,
) -> Result<ShutdownResp, String> {
    let (channel, auth) = endpoint
        .channel()
        .await
        .map_err(|e| format!("Cannot reach kaged: {e}"))?;
    let mut client = BootstrapClient::with_interceptor(channel.clone(), auth.clone());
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
            .partition(|w| desktop_lease(w, site));
        if !others.is_empty() {
            return Ok(ShutdownResp {
                accepted: false,
                active_work: others,
            });
        }
        // Only Kage Desktop sessions were busy: close them, then ask again without force so
        // work started meanwhile still refuses.
        let mut api = KageClient::with_interceptor(channel, auth);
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
    }
    Ok(response)
}

/// Stops the daemon of a temporary project, deletes its directory and forgets it from the
/// user's project list.
pub(super) async fn close_temporary(data: PathBuf, projects: Option<Projects>) {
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
        let removed = match spawn_blocking(move || fs::remove_dir_all(&dir)).await {
            Ok(Ok(())) => true,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => true,
            _ => false,
        };
        if removed {
            if let Some(projects) = projects {
                let _ = spawn_blocking(move || projects.forget(&data)).await;
            }
            return;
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
pub(super) async fn sweep_temporary(projects: Option<Projects>) {
    let root = project::temp_root();
    let orphans = spawn_blocking(move || {
        let Ok(entries) = root.canonicalize().and_then(fs::read_dir) else {
            return Vec::new();
        };
        entries
            .filter_map(|e| {
                let entry = e.ok()?;
                let pid = owner(entry.file_name().to_str()?)?;
                // Never follow a temp-shaped symlink and recursively remove its target.
                (pid > 0
                    && entry.file_type().ok()?.is_dir()
                    && kill(Pid::from_raw(pid), None).is_err())
                .then(|| entry.path())
            })
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();
    for dir in orphans {
        close_temporary(dir, projects.clone()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop::remote::Ssh;

    #[test]
    fn desktop_leases_are_matched_by_key() {
        let here = Site::Local("/p".into());
        let ssh = Ssh::new(Env::at(Path::new("/p")).into(), "box", "").expect("host");
        let there = Site::remote(&Env::at(Path::new("/p")), Via::Ssh(ssh.into()), "/p".into());
        for site in [&here, &there] {
            for key in session_keys(site) {
                assert!(
                    desktop_lease(&format!("lease kage://s/1 key={key}"), site),
                    "this app's own lease: {key}"
                );
            }
            assert!(!desktop_lease("lease kage://s/2 key=tty:1", site));
            assert!(!desktop_lease("job kage://job/3 running", site));
        }
        let gone = "lease kage://s/1 key=desktop:999999#ro";
        assert!(
            desktop_lease(gone, &here),
            "a gone instance's lease is stale"
        );
        assert!(
            !desktop_lease(gone, &there),
            "a pid of another machine says nothing here"
        );
        let parent = std::os::unix::process::parent_id();
        assert!(
            !desktop_lease(&format!("lease kage://s/1 key=desktop:{parent}"), &here),
            "another live instance's lease counts as work"
        );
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
        let saved = project::Fixture::new("saved");
        std::os::unix::fs::symlink(&saved.0, root.join("temp-999999-link")).unwrap();
        sweep_temporary(None).await;
        assert!(!dead.exists(), "a dead owner's project is removed");
        assert!(mine.exists(), "a live owner's project is kept");
        assert!(
            saved.0.exists(),
            "a symlink target is not a temporary project"
        );
        fs::remove_dir_all(mine).unwrap();
    }

    #[tokio::test]
    async fn close_temporary_forgets_project_entry() {
        let dir = project::Fixture::new("close-temp");
        let state = dir.0.join("state");
        let temp = dir.0.join("temp-1-1");
        fs::create_dir_all(temp.join("_kaged")).unwrap();
        let list = kage_rpc::projects::Projects::at(state.clone());
        list.remember(&temp, 42).unwrap();
        assert_eq!(list.list().unwrap().len(), 1);
        close_temporary(temp.clone(), Some(list.clone())).await;
        assert!(!temp.exists());
        assert_eq!(
            fs::read_dir(state.join("projects")).unwrap().count(),
            0,
            "index entry removed"
        );
    }

    /// Needs a built `kaged`: `KAGED=$PWD/target/debug/kaged cargo test -p kage-desktop
    /// temp_daemon_lifecycle -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn temp_daemon_lifecycle() {
        // `ensure` starts a real child which inherits its environment. Re-exec just this
        // test with private paths instead of changing the parallel test runner's env.
        const CHILD: &str = "KAGE_DESKTOP_LIFECYCLE_CHILD";
        let dirs = |home: &Path| {
            [
                ("HOME", home.to_owned()),
                ("TMPDIR", home.to_owned()),
                ("KAGE_CONFIG_DIR", home.join("config")),
                ("XDG_STATE_HOME", home.join("state")),
                ("XDG_RUNTIME_DIR", home.join("run")),
            ]
        };
        if std::env::var_os(CHILD).is_none() {
            // A long XDG_RUNTIME_DIR would send the socket back to /tmp/kage-$UID.
            let home = project::Fixture::new_in(Path::new("/tmp"), "daemon");
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "desktop::daemon::tests::temp_daemon_lifecycle",
                ])
                .env(CHILD, "1")
                .envs(dirs(&home.0))
                .status()
                .expect("run isolated daemon test");
            assert!(status.success(), "daemon test failed: {status}");
            return;
        }
        let home = PathBuf::from(format!(
            "/tmp/kage-app-{}-daemon",
            std::os::unix::process::parent_id()
        ))
        .canonicalize()
        .unwrap();
        for (key, path) in dirs(&home) {
            assert_eq!(
                std::env::var_os(key).as_deref(),
                Some(path.as_os_str()),
                "{key}"
            );
        }
        let dir = project::create_temporary().unwrap();
        ensure(dir.clone(), true).await.unwrap();
        let paths = DaemonPaths::new(&dir);
        assert!(lock_held(&paths), "kaged holds its lock");
        assert!(paths.record.is_file(), "kaged wrote its record");
        let socket = Record::read(&paths.record).unwrap().socket;
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let site = Site::Local(dir.clone());
        let endpoint = Endpoint::Socket(socket);
        let feed = tokio::spawn(super::super::live::run(
            endpoint.clone(),
            session_keys(&site),
            0,
            7,
            tx,
        ));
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
            site: site.clone(),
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
        let replay = tokio::spawn(super::super::live::run(
            endpoint,
            session_keys(&site),
            0,
            8,
            tx,
        ));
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
            site: site.clone(),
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
        close_temporary(dir.clone(), Projects::of_user()).await;
        assert!(!lock_held(&paths), "kaged exited");
        assert!(!dir.exists(), "the temporary project is deleted");
    }
}

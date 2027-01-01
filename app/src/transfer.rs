//! File › Import HAR…, Import API Definition… and Export HAR…. kaged only reads and writes
//! inside the project, so files outside it are staged in `<data>/imports` (and exports
//! written to `<data>/exports`) and the staging copies removed afterwards. The project may be on
//! another machine: the copies then go through ssh.

use std::{
    fs::{self, File, OpenOptions},
    future::Future,
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        h_flex,
        input::{EditorState, InputState},
        v_flex,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::json;
use tokio::runtime::Handle;

use super::{
    Desktop, Overlay,
    events::Level,
    fill, live,
    message::downloads_dir,
    preferences::Tool,
    remote::{self, Site, Via},
    shared::AbortOnDrop,
    widgets,
};

/// Entries Export HAR writes at most.
const EXPORT_MAX: u64 = 100_000;

/// `dir`, created private (0700) when missing.
fn private_dir(dir: &Path) -> io::Result<()> {
    match fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(dir)
    {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
        _ => Ok(()),
    }
}

/// A private local receipt for one disposable remote copy. Only its basename is recorded,
/// never the contents. A live transfer holds the lock across reconnects. If the app dies or
/// the removal fails, the next connection to this project can finish cleaning up.
struct Receipt {
    path: PathBuf,
    _lock: File,
}

impl Receipt {
    fn create(dir: &Path, id: &str, name: &str) -> io::Result<Self> {
        private_dir(dir)?;
        let path = dir.join(id);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        if let Err(e) = file.lock().and_then(|()| file.write_all(name.as_bytes())) {
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        Ok(Self { path, _lock: file })
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Cleanup {
    Reconnect,
    Quit,
}

/// Never infer ownership from the contents of imports/ or exports/: those directories also
/// hold files the user kept. On quit include this process's still-open pickers.
pub(super) async fn cleanup_remote(site: &Site, when: Cleanup) {
    let Some(ssh) = site.ssh() else { return };
    let (state, runtime) = ssh.pending_dirs(site);
    let data = site.data().to_owned();
    let pending = tokio::task::spawn_blocking(move || {
        let own = format!("tmp-{}-", std::process::id());
        let mut pending = Vec::new();
        for folder in ["imports", "exports"] {
            let entries = state
                .iter()
                .chain([&runtime])
                .filter_map(|dir| fs::read_dir(dir.join(folder)).ok())
                .flatten();
            for entry in entries.flatten() {
                let Ok(id) = entry.file_name().into_string() else {
                    continue;
                };
                let Ok(mut file) = File::open(entry.path()) else {
                    continue;
                };
                if file.try_lock().is_err() && !(when == Cleanup::Quit && id.starts_with(&own)) {
                    continue;
                }
                let mut name = String::new();
                if file.read_to_string(&mut name).is_ok()
                    && id.starts_with("tmp-")
                    && name.starts_with(&id)
                    && !name.contains('/')
                {
                    pending.push((entry.path(), data.join(folder).join(name)));
                }
            }
        }
        pending
    });
    let Ok(pending) = pending.await else { return };
    // One round trip for the open panel's files, including over a slow connection at quit.
    for batch in pending.chunks(32) {
        let names: Vec<_> = batch.iter().filter_map(|(_, path)| path.to_str()).collect();
        if names.len() == batch.len() && ssh.remove(&names).await.is_ok() {
            for (receipt, _) in batch {
                let _ = tokio::fs::remove_file(receipt).await;
            }
        }
    }
}

/// A file of the project made for one transfer, on the daemon's machine. Dropping it removes
/// the file.
struct Scratch {
    site: Site,
    path: PathBuf,
    receipt: Option<Receipt>,
    keep: bool,
    runtime: Handle,
}

impl Scratch {
    /// Takes over `path`. Must run inside the runtime.
    fn new(site: Site, path: PathBuf) -> Self {
        Self {
            site,
            path,
            receipt: None,
            keep: false,
            runtime: Handle::current(),
        }
    }

    /// Register the name before the first byte can be written on the other machine.
    async fn temporary(
        site: &Site,
        ssh: &remote::Ssh,
        folder: &'static str,
        suffix: &str,
    ) -> Result<Self, String> {
        let id = format!("tmp-{}", unique_stamp());
        let name = format!("{id}{suffix}");
        let path = site.data().join(folder).join(&name);
        let (state, runtime) = ssh.pending_dirs(site);
        let receipt = tokio::task::spawn_blocking(move || {
            if let Some(state) = state
                && let Ok(receipt) = Receipt::create(&state.join(folder), &id, &name)
            {
                return Ok(receipt);
            }
            let dir = runtime.join(folder);
            Receipt::create(&dir, &id, &name).map_err(|e| {
                format!(
                    "Cannot record the temporary copy in {}: {e}. Check that the folder is writable.",
                    dir.display()
                )
            })
        })
        .await
        .map_err(|e| e.to_string())??;
        let mut copy = Self::new(site.clone(), path);
        copy.receipt = Some(receipt);
        Ok(copy)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        let path = std::mem::take(&mut self.path);
        match self.site.ssh().cloned() {
            None => {
                let _ = fs::remove_file(path);
            }
            Some(ssh) => {
                let receipt = self.receipt.take();
                self.runtime.spawn(async move {
                    if let Some(receipt) = &receipt
                        && !tokio::fs::try_exists(&receipt.path).await.unwrap_or(true)
                    {
                        // Shutdown already removed the file while its view was still open.
                        return;
                    }
                    if ssh.remove(&[&path.to_string_lossy()]).await.is_ok()
                        && let Some(receipt) = receipt
                    {
                        let _ = tokio::fs::remove_file(receipt.path).await;
                    }
                });
            }
        }
    }
}

/// A file of this computer as kaged can read it.
pub(super) struct Staged {
    /// Its path on the daemon's machine.
    pub path: PathBuf,
    /// The copy that was made, unless the file was in the project already.
    copy: Option<Scratch>,
}

impl Staged {
    /// The path as an argument of a kaged function.
    pub(super) fn arg(&self) -> String {
        self.path.display().to_string()
    }

    /// Leaves the copy in the project, for what goes on naming it.
    pub(super) fn keep(mut self) -> PathBuf {
        if let Some(copy) = &mut self.copy {
            copy.keep = true;
        }
        std::mem::take(&mut self.path)
    }
}

/// Turns the flag true when dropped.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// `src` as the daemon of `site` can read it: itself inside a local project, else a copy in the
/// project's `imports`, sent over ssh when that is on another machine. Dropping the future
/// stops the copy and leaves nothing of it.
pub(super) async fn stage(site: Site, src: PathBuf) -> Result<Staged, String> {
    stage_file(site, src, false).await
}

/// An import is always disposable, unlike a file picked for a setting.
pub(super) async fn stage_import(site: Site, src: PathBuf) -> Result<Staged, String> {
    stage_file(site, src, true).await
}

async fn stage_file(site: Site, src: PathBuf, temporary: bool) -> Result<Staged, String> {
    match site.via() {
        None => {
            let cancel = Arc::new(AtomicBool::new(false));
            let _cancel = CancelOnDrop(cancel.clone());
            // The guard is made in the blocking job: when this future is dropped between the
            // end of the copy and its next poll, the unread result still removes the file.
            tokio::task::spawn_blocking(move || stage_local(site, &src, &cancel))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
        Some(Via::Ssh(ssh)) => {
            let name = src
                .file_name()
                .map_or_else(|| "import".into(), |n| n.to_string_lossy());
            let copy = if temporary {
                Scratch::temporary(&site, ssh, "imports", &format!("-{name}")).await?
            } else {
                let path = site
                    .data()
                    .join("imports")
                    .join(format!("{}-{name}", unique_stamp()));
                Scratch::new(site.clone(), path)
            };
            ssh.upload(&src, &copy.path).await.map_err(|e| e.line())?;
            Ok(Staged {
                path: copy.path.clone(),
                copy: Some(copy),
            })
        }
        Some(Via::Port(port)) => Err(remote::no_copies(port)),
    }
}

/// [`stage`] for a local project; an [`Interrupted`](io::ErrorKind::Interrupted) error, and no
/// partial copy, when `cancel` turns true.
fn stage_local(site: Site, src: &Path, cancel: &AtomicBool) -> io::Result<Staged> {
    let cancelled = || {
        if cancel.load(Ordering::Acquire) {
            Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"))
        } else {
            Ok(())
        }
    };
    cancelled()?;
    let data = fs::canonicalize(site.data())?;
    let real = fs::canonicalize(src)?;
    if real.starts_with(&data) {
        return Ok(Staged {
            path: real,
            copy: None,
        });
    }
    let dir = data.join("imports");
    private_dir(&dir)?;
    let name = real
        .file_name()
        .map_or_else(|| "import".into(), |n| n.to_string_lossy());
    let path = dir.join(format!("{}-{name}", unique_stamp()));
    let mut reader = File::open(&real)?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    // Only from here on: never remove a file this did not create.
    let copy = Scratch::new(site, path.clone());
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        cancelled()?;
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        writer.write_all(&buf[..n])?;
    }
    writer.flush()?;
    cancelled()?;
    Ok(Staged {
        path,
        copy: Some(copy),
    })
}

/// Runs `call` with a path in the project's `exports` that kaged writes, then copies that file
/// to `dest` here, over ssh when the project is on another machine; the file in the project is
/// removed either way.
pub(super) async fn export_staged<T, Fut>(
    site: Site,
    ext: &str,
    dest: PathBuf,
    call: impl FnOnce(String) -> Fut,
) -> Result<T, String>
where
    Fut: Future<Output = Result<T, String>>,
{
    let dir = site.data().join("exports");
    let file = match site.via() {
        None => {
            let path = dir.join(format!("{}.{ext}", unique_stamp()));
            tokio::task::spawn_blocking(move || private_dir(&dir))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            Scratch::new(site, path)
        }
        Some(Via::Ssh(ssh)) => {
            ssh.create_dir(&dir).await.map_err(|e| e.line())?;
            Scratch::temporary(&site, ssh, "exports", &format!(".{ext}")).await?
        }
        Some(Via::Port(port)) => return Err(remote::no_copies(port)),
    };
    let reply = call(file.path.display().to_string()).await?;
    match file.site.ssh() {
        None => {
            let from = file.path.clone();
            tokio::task::spawn_blocking(move || fs::copy(&from, &dest))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
        }
        Some(ssh) => ssh
            .download(&file.path, &dest)
            .await
            .map_err(|e| e.line())?,
    }
    Ok(reply)
}

/// A project can have writers on different computers with the same pid. Include a fine-grained
/// timestamp as well as the local sequence number.
fn unique_stamp() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!(
        "{}-{nanos:x}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// `import.har`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HarImport {
    imported: i64,
    skipped: i64,
    failed: i64,
    errors: Vec<HarError>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HarError {
    index: i64,
    url: String,
    reason: String,
}

/// `import.spec`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SpecImport {
    format: String,
    imported: i64,
    skipped: i64,
    failed: i64,
    errors: Vec<SpecError>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SpecError {
    operation: String,
    reason: String,
}

/// `export.har`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HarExport {
    exported: i64,
    truncated: bool,
}

struct ImportControl {
    cancel: Arc<AtomicBool>,
    started_rpc: Arc<AtomicBool>,
    abort: tokio::task::AbortHandle,
}

impl ImportControl {
    /// Cancels the import and returns whether the RPC to `kaged` may already have started.
    fn cancel(&self) -> bool {
        self.cancel.store(true, Ordering::SeqCst);
        let sent = self.started_rpc.load(Ordering::SeqCst);
        self.abort.abort();
        sent
    }
}

/// Running traffic import metadata shown in the status bar with a cancel action.
pub(super) struct ActiveImport {
    pub name: String,
    what: &'static str,
    control: ImportControl,
}

impl ActiveImport {
    /// Cancels the import and returns whether the RPC to `kaged` may already have started.
    pub(super) fn cancel(&self) -> bool {
        self.control.cancel()
    }
}

fn parse_spec_vars(lines: &[String]) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    let mut out = serde_json::Map::new();
    for line in lines {
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("Variable \"{line}\" must use name=value."));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(format!("Variable \"{line}\" is missing a name before =."));
        }
        out.insert(key.to_owned(), json!(value.trim()));
    }
    Ok(out)
}

fn parse_spec_max(raw: &str) -> Result<Option<u64>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    match raw.parse::<u64>() {
        Ok(n) if n > 0 && n <= i64::MAX as u64 => Ok(Some(n)),
        _ => Err("Max operations must be a whole number greater than 0.".into()),
    }
}

/// The Import API definition dialog.
pub(super) struct SpecDialog {
    pub file: Option<PathBuf>,
    pub base_url: Entity<InputState>,
    pub vars: Entity<EditorState>,
    pub max: Entity<InputState>,
    /// The file chooser, while it is open.
    pub choosing: Option<Task<()>>,
    /// The import, while it runs.
    pub task: Option<Task<()>>,
    control: Option<ImportControl>,
    /// File name of the spec import currently running.
    pub active_name: Option<String>,
    /// The result lines of the last import.
    pub result: Vec<String>,
    pub error: Option<String>,
}

impl SpecDialog {
    pub(super) fn new(window: &mut Window, cx: &mut App) -> Self {
        Self {
            file: None,
            base_url: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("https://api.example.com (overrides the document's servers)")
            }),
            vars: widgets::lines_field("name=value, one per line", window, cx),
            max: cx.new(|cx| InputState::new(window, cx).placeholder("2000 (default)")),
            choosing: None,
            task: None,
            control: None,
            active_name: None,
            result: Vec::new(),
            error: None,
        }
    }

    /// Forgets the previous project's dialog state and cancels any pending picker/import.
    pub(super) fn clear(&mut self, window: &mut Window, cx: &mut App) {
        if let Some(control) = self.control.take() {
            control.cancel();
        }
        self.file = None;
        fill(&self.base_url, "", window, cx);
        widgets::fill_lines(&self.vars, "", window, cx);
        fill(&self.max, "", window, cx);
        self.choosing = None;
        self.task = None;
        self.active_name = None;
        self.result.clear();
        self.error = None;
    }
}

impl Desktop {
    /// The open project while kaged answers; else an Event log error.
    fn transfer_target(&mut self, cx: &mut Context<Self>) -> Option<(Site, live::Api)> {
        match (self.connection.project.clone(), self.api.clone()) {
            (Some(site), Some(api)) => Some((site, api)),
            _ => {
                self.connection
                    .events
                    .push(Level::Error, "desktop", "Not connected to kaged");
                cx.notify();
                None
            }
        }
    }

    pub(super) fn import_har(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.import_traffic("import.har", "HAR", window, cx);
    }

    /// Import Burp items… / Import mitmproxy flows…: like HAR, through `f`.
    pub(super) fn import_traffic(
        &mut self,
        f: &'static str,
        what: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(active) = &self.har_import_active {
            self.connection.events.push(
                Level::Warning,
                "desktop",
                format!(
                    "Finish or cancel the running {} import of {} before starting another",
                    active.what, active.name
                ),
            );
            cx.notify();
            return;
        }
        let Some((site, api)) = self.transfer_target(cx) else {
            return;
        };
        let choice = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Import".into()),
        });
        let runtime = self.runtime.clone();
        // Here and below: a project switch drops the task, so what runs on belongs to the open
        // project; a Reconnect meanwhile must not lose the result or leave the import "running".
        self.har_import_task = Some(cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = choice.await else {
                let _ = this.update(cx, |app, _| {
                    if app.har_import_active.is_none() {
                        app.har_import_task = None;
                    }
                });
                return;
            };
            let Some(src) = paths.into_iter().next() else {
                let _ = this.update(cx, |app, _| {
                    if app.har_import_active.is_none() {
                        app.har_import_task = None;
                    }
                });
                return;
            };
            let name = src
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            let cancel = Arc::new(AtomicBool::new(false));
            let started_rpc = Arc::new(AtomicBool::new(false));
            let job_cancel = cancel.clone();
            let job_started = started_rpc.clone();
            let job = runtime.spawn(async move {
                let file = stage_import(site, src).await?;
                job_started.store(true, Ordering::SeqCst);
                if job_cancel.load(Ordering::SeqCst) {
                    job_started.store(false, Ordering::SeqCst);
                    return Ok(None);
                }
                let mut api = api;
                let args = json!({"file": file.arg()});
                live::call::<HarImport>(&mut api, false, f, args)
                    .await
                    .map(Some)
            });
            let abort = job.abort_handle();
            let _abort = AbortOnDrop(abort.clone());
            let active_name = name.clone();
            let attached = this
                .update(cx, |app, cx| {
                    if app.har_import_active.is_some() {
                        return false;
                    }
                    app.har_import_active = Some(ActiveImport {
                        name: active_name,
                        what,
                        control: ImportControl {
                            cancel,
                            started_rpc,
                            abort,
                        },
                    });
                    cx.notify();
                    true
                })
                .unwrap_or(false);
            if !attached {
                return;
            }
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update(cx, |app, cx| {
                app.har_import_active = None;
                app.har_import_task = None;
                let events = &mut app.connection.events;
                match result {
                    Ok(Some(r)) => {
                        events.push(
                            Level::Info,
                            "desktop",
                            format!(
                                "Imported {name}: {} imported, {} skipped, {} failed",
                                r.imported, r.skipped, r.failed
                            ),
                        );
                        for e in r.errors.iter().take(5) {
                            events.push(
                                Level::Warning,
                                "desktop",
                                format!("{what} entry {} {}: {}", e.index, e.url, e.reason),
                            );
                        }
                    }
                    Ok(None) => (),
                    Err(e) => events.push(Level::Error, "desktop", format!("Import {name}: {e}")),
                }
                cx.notify();
            });
        }));
    }

    pub(super) fn cancel_import_traffic(&mut self, cx: &mut Context<Self>) {
        if let Some(active) = self.har_import_active.take() {
            let sent = active.cancel();
            self.har_import_task = None;
            let message = if sent {
                format!(
                    "Stopped waiting for {} import of {}; any staged copy removed, and kaged may still finish importing",
                    active.what, active.name
                )
            } else {
                format!(
                    "Cancelled {} import of {} before kaged started; any staged copy removed",
                    active.what, active.name
                )
            };
            self.connection.events.push(Level::Info, "desktop", message);
            cx.notify();
        }
    }

    pub(super) fn cancel_import_spec(&mut self, cx: &mut Context<Self>) {
        let sent = self
            .import_spec
            .control
            .take()
            .is_some_and(|control| control.cancel());
        self.import_spec.task = None;
        let name = self.import_spec.active_name.take();
        self.import_spec.result.clear();
        if let Some(name) = name {
            let (banner, event) = if sent {
                (
                    "Stopped waiting; any staged copy removed, and kaged may still finish importing.",
                    format!(
                        "Stopped waiting for import of {name}; any staged copy removed, and kaged may still finish importing"
                    ),
                )
            } else {
                (
                    "Import cancelled before kaged started; any staged copy removed.",
                    format!(
                        "Cancelled import of {name} before kaged started; any staged copy removed"
                    ),
                )
            };
            self.import_spec.error = Some(banner.into());
            self.connection.events.push(Level::Info, "desktop", event);
        }
        cx.notify();
    }

    pub(super) fn open_import_spec(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.transfer_target(cx).is_none() {
            return;
        }
        // A chooser left behind (its panel gone without an answer) must not keep Choose
        // disabled; a running import keeps its progress line.
        self.import_spec.choosing = None;
        if self.import_spec.task.is_none() {
            self.import_spec.result.clear();
            self.import_spec.error = None;
        }
        self.show(Overlay::ImportSpec, window, cx);
    }

    fn choose_spec(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let choice = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Choose".into()),
        });
        self.import_spec.choosing = Some(cx.spawn_in(window, async move |this, cx| {
            let file = match choice.await {
                Ok(Ok(Some(paths))) => paths.into_iter().next(),
                _ => None,
            };
            let _ = this.update(cx, |app, cx| {
                app.import_spec.choosing = None;
                if file.is_some() {
                    app.import_spec.file = file;
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn run_import_spec(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.import_spec.task.is_some() {
            return;
        }
        let Some(src) = self.import_spec.file.clone() else {
            self.import_spec.error = Some("Choose a spec file to import.".into());
            cx.notify();
            return;
        };
        let vars = match parse_spec_vars(&widgets::field_lines(&self.import_spec.vars, cx)) {
            Ok(v) => v,
            Err(e) => {
                self.import_spec.error = Some(e);
                cx.notify();
                return;
            }
        };
        let max = match parse_spec_max(self.import_spec.max.read(cx).value().as_ref()) {
            Ok(m) => m,
            Err(e) => {
                self.import_spec.error = Some(e);
                cx.notify();
                return;
            }
        };
        let Some((site, api)) = self.transfer_target(cx) else {
            return;
        };
        let base = self.import_spec.base_url.read(cx).value().trim().to_owned();
        let active_name = src.file_name().map_or_else(
            || src.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let runtime = self.runtime.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let started_rpc = Arc::new(AtomicBool::new(false));
        let job_cancel = cancel.clone();
        let job_started = started_rpc.clone();
        self.import_spec.error = None;
        self.import_spec.result.clear();
        self.import_spec.active_name = Some(active_name);
        let job = runtime.spawn(async move {
            let file = stage_import(site, src).await?;
            job_started.store(true, Ordering::SeqCst);
            if job_cancel.load(Ordering::SeqCst) {
                job_started.store(false, Ordering::SeqCst);
                return Ok(None);
            }
            let mut api = api;
            let mut args = json!({"file": file.arg()});
            if !base.is_empty() {
                args["base_url"] = json!(base);
            }
            if !vars.is_empty() {
                args["vars"] = serde_json::Value::Object(vars);
            }
            if let Some(max) = max {
                args["max"] = json!(max);
            }
            live::call::<SpecImport>(&mut api, false, "import.spec", args)
                .await
                .map(Some)
        });
        let abort = job.abort_handle();
        let abort_guard = AbortOnDrop(abort.clone());
        self.import_spec.control = Some(ImportControl {
            cancel,
            started_rpc,
            abort,
        });
        self.import_spec.task = Some(cx.spawn_in(window, async move |this, cx| {
            let _abort = abort_guard;
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update(cx, |app, cx| {
                app.import_spec.control = None;
                app.import_spec.active_name = None;
                app.import_spec.task = None;
                match result {
                    Ok(Some(r)) => {
                        let mut lines = vec![format!(
                            "{}: {} imported, {} skipped, {} failed",
                            r.format, r.imported, r.skipped, r.failed
                        )];
                        lines.extend(
                            r.errors
                                .iter()
                                .take(10)
                                .map(|e| format!("{}: {}", e.operation, e.reason)),
                        );
                        app.connection
                            .events
                            .push(Level::Info, "desktop", lines[0].clone());
                        app.import_spec.result = lines;
                    }
                    Ok(None) => (),
                    Err(e) => {
                        app.import_spec.result.clear();
                        app.import_spec.error = Some(e);
                    }
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    /// Export HAR…: every exchange, or those of `host`.
    pub(super) fn export_har(
        &mut self,
        host: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((site, api)) = self.transfer_target(cx) else {
            return;
        };
        let mut name = site.name();
        if let Some(h) = &host {
            name.push('-');
            // A bare IPv6 host has colons, which Finder shows as slashes.
            name.push_str(&h.replace(':', "_"));
        }
        name.push_str(".har");
        let choice = cx.prompt_for_new_path(&downloads_dir(), Some(&name));
        let runtime = self.runtime.clone();
        self.har_export_task = Some(cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(target))) = choice.await else {
                let _ = this.update(cx, |app, _| app.har_export_task = None);
                return;
            };
            let dest = target.clone();
            let job = runtime.spawn(async move {
                let mut args = json!({"scope": "all", "max": EXPORT_MAX});
                if let Some(h) = host {
                    // `hosts` matches exactly; `host` would match any host containing it.
                    args["hosts"] = json!([h]);
                }
                let mut api = api;
                export_staged(site, "har", dest, |out| async move {
                    args["out"] = json!(out);
                    live::call::<HarExport>(&mut api, false, "export.har", args).await
                })
                .await
            });
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update(cx, |app, cx| {
                app.har_export_task = None;
                let line = match result {
                    Ok(r) => {
                        let mut line =
                            format!("Exported {} exchanges to {}", r.exported, target.display());
                        if r.truncated {
                            line.push_str(" (truncated at 100,000)");
                        }
                        (Level::Info, line)
                    }
                    Err(e) => (Level::Error, format!("Export HAR: {e}")),
                };
                app.connection.events.push(line.0, "desktop", line.1);
                cx.notify();
            });
        }));
    }

    /// The Import API definition dialog's body.
    pub(super) fn import_spec_view(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let spec = &self.import_spec;
        let running = spec.task.is_some();
        let choosing = spec.choosing.is_some();
        let field_label = |text: &'static str| {
            div()
                .flex_none()
                .w(px(156.))
                .text_color(t.muted_foreground)
                .child(text)
        };
        let file = spec
            .file
            .as_ref()
            .map_or_else(|| "No file chosen".to_owned(), |p| p.display().to_string());
        v_flex()
            .size_full()
            .p_5()
            .gap_2()
            .child(
                div()
                    .flex_none()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Import API definition"),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        h_flex()
                            .flex_none()
                            .w(px(156.))
                            .gap_1()
                            .text_color(t.muted_foreground)
                            .child("File")
                            .child(widgets::help_text(
                                "spec-formats-help",
                                "Supported specs",
                                "OpenAPI 3, Swagger 2, Postman v2, GraphQL (SDL or introspection JSON) and WSDL 1.1",
                            )),
                    )
                    .child(div().flex_1().min_w_0().truncate().child(file))
                    .child(
                        self.button("spec-choose", "Choose…")
                            .disabled(running || choosing)
                            .on_click(cx.listener(|app, _, w, cx| app.choose_spec(w, cx))),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(field_label("Base URL"))
                    .child(div().flex_1().child(self.input(&spec.base_url, "Base URL"))),
            )
            .child(
                h_flex()
                    .items_start()
                    .gap_2()
                    .child(field_label("Variables (name=value)"))
                    .child(widgets::lines_input(
                        &spec.vars,
                        "Variables (name=value)",
                        356.,
                        cx,
                    )),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(field_label("Max operations"))
                    .child(
                        div()
                            .flex_1()
                            .child(self.input(&spec.max, "Max operations")),
                    ),
            )
            .when_some(spec.active_name.as_ref(), |el, name| {
                el.child(
                    h_flex()
                        .flex_none()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_color(t.muted_foreground)
                                .child(format!("Importing {name}…")),
                        )
                        .child(
                            self.button("spec-cancel", "Cancel")
                                .ghost()
                                .on_click(cx.listener(|app, _, _, cx| app.cancel_import_spec(cx))),
                        ),
                )
            })
            .when_some(spec.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(
                div()
                    .id("spec-result")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .children(spec.result.iter().map(|l| div().child(l.clone()))),
            )
            .child(
                h_flex()
                    .flex_none()
                    .gap_2()
                    .child(
                        self.button("spec-logger", "Show in Logger")
                            .ghost()
                            .disabled(spec.result.is_empty() || running)
                            .on_click(cx.listener(|app, _, w, cx| {
                                app.dismiss(w, cx);
                                app.select_tool(Tool::Logger, w, cx);
                            })),
                    )
                    .child(div().flex_1())
                    .child(self.close_button(cx).ghost())
                    .child(
                        self.button(
                            "spec-import",
                            if running { "Importing…" } else { "Import" },
                        )
                        .primary()
                        .disabled(running)
                        .on_click(cx.listener(|app, _, w, cx| app.run_import_spec(w, cx))),
                    ),
            )
    }
}

/// One CSV record of `fields` with its line end: a field holding `,` `"` CR or LF is quoted,
/// its `"` doubled.
pub(super) fn csv_line(fields: &[&str]) -> String {
    let mut out = String::new();
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        if f.contains([',', '"', '\r', '\n']) {
            out.push('"');
            out.push_str(&f.replace('"', "\"\""));
            out.push('"');
        } else {
            out.push_str(f);
        }
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop::project::Fixture;
    use std::prelude::v1::test;

    /// A project directory, a file outside it and one inside.
    fn project(label: &str) -> (Fixture, Site, PathBuf, PathBuf) {
        let dir = Fixture::new(label);
        let data = dir.0.join("data");
        fs::create_dir(&data).expect("data dir");
        let (outside, inside) = (dir.0.join("b.har"), data.join("a.har"));
        fs::write(&outside, "{\"log\":1}").expect("outside file");
        fs::write(&inside, "{}").expect("inside file");
        (dir, Site::Local(data), outside, inside)
    }

    #[tokio::test]
    async fn staging_copies_outside_files_only() {
        let (_dir, site, outside, inside) = project("stage");
        let staged = stage(site.clone(), inside.clone()).await.expect("inside");
        assert!(staged.copy.is_none(), "read in place");
        assert_eq!(staged.keep(), inside);
        let staged = stage(site.clone(), outside.clone()).await.expect("outside");
        let copy = staged.path.clone();
        assert!(copy.starts_with(site.data()) && staged.arg().ends_with("-b.har"));
        assert_eq!(fs::read(&copy).expect("copy"), b"{\"log\":1}");
        assert_eq!(staged.keep(), copy);
        // A copy onto itself would empty a file that is in `imports` already.
        let again = stage(site, copy.clone()).await.expect("staged before");
        drop(again);
        assert_eq!(fs::read(&copy).expect("copy"), b"{\"log\":1}");
        assert!(outside.is_file(), "the source stays");
    }

    #[test]
    fn a_cancelled_or_abandoned_copy_leaves_nothing() {
        let (_dir, site, outside, inside) = project("stage-cancel");
        let imports = site.data().join("imports");
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        rt.block_on(async {
            assert!(stage_local(site.clone(), &outside, &AtomicBool::new(true)).is_err());
            assert!(!imports.exists(), "cancelled before it began");
            for src in [&outside, &inside] {
                let staged = stage(site.clone(), src.clone()).await.expect("staged");
                assert!(staged.path.is_file(), "{}", staged.path.display());
                drop(staged);
            }
        });
        assert_eq!(fs::read_dir(&imports).expect("imports").count(), 0);
        assert!(outside.is_file() && inside.is_file(), "only the copy goes");
    }

    #[test]
    fn an_export_is_moved_out_of_the_project() {
        let (dir, site, ..) = project("export");
        let (exports, dest) = (site.data().join("exports"), dir.0.join("out.har"));
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        rt.block_on(async {
            let write = |out: String| async move {
                fs::write(out, "HAR").map_err(|e| e.to_string())?;
                Ok::<_, String>(7)
            };
            let n = export_staged(site.clone(), "har", dest.clone(), write).await;
            assert_eq!(n, Ok(7));
            let fail = |out: String| async move {
                fs::write(out, "half").map_err(|e| e.to_string())?;
                Err::<(), _>("refused".to_owned())
            };
            let other = dir.0.join("other.har");
            assert!(
                export_staged(site, "har", other.clone(), fail)
                    .await
                    .is_err()
            );
            assert!(!other.exists(), "a failed export writes no file");
        });
        assert_eq!(fs::read(&dest).expect("export"), b"HAR");
        assert_eq!(fs::read_dir(&exports).expect("exports").count(), 0);
    }

    #[test]
    fn csv_quotes_only_what_needs_it() {
        assert_eq!(
            csv_line(&["a", "b,c", "d\"e", "x\ny"]),
            "a,\"b,c\",\"d\"\"e\",\"x\ny\"\n"
        );
        assert_eq!(csv_line(&[]), "\n");
    }

    #[test]
    fn spec_vars_and_max_validate_inputs() {
        let vars = parse_spec_vars(&["base=https://a.test".into(), "k = v=1 ".into()])
            .expect("valid vars");
        assert_eq!(vars.get("base"), Some(&json!("https://a.test")));
        assert_eq!(vars.get("k"), Some(&json!("v=1")));
        assert!(parse_spec_vars(&["noequals".into()]).is_err());
        assert!(parse_spec_vars(&["=value".into()]).is_err());
        assert_eq!(parse_spec_max("").expect("empty max"), None);
        assert_eq!(parse_spec_max(" 250 ").expect("numeric max"), Some(250));
        assert!(parse_spec_max("0").is_err());
        assert!(parse_spec_max("-5").is_err());
        assert!(parse_spec_max("abc").is_err());
    }
}

use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui::component::checkbox::Checkbox;
use gpui::component::menu::{ContextMenuExt, DropdownMenu, PopupMenu, PopupMenuItem};
use kage_rpc::paths::{DaemonPaths, Record};
use kage_rpc::projects::{self, Project};
use kage_rpc::spawn::{find_kaged, lock_held};
use kage_rpc::tcp::Auth;

use super::daemon::Started;
use super::preferences::{Recent, RecentRemote, RecentVia, StartupChoice};
use super::remote::{Env, Failure, Listed, Port, Ssh, Via};
use super::*;

/// What `Start Kage` asked for, run once the live feed of `site` is ready.
pub(super) struct StartupPlan {
    pub site: Site,
    pub import: Option<PathBuf>,
    /// The pack's passphrase, for packs with encrypted secrets.
    pub passphrase: Option<String>,
    pub enforce: bool,
}

#[derive(Clone)]
enum LaunchAction {
    Temporary,
    New,
    Existing(Site),
    /// The project in this folder of another machine, created when there is none.
    Folder(Site),
}

struct Row {
    site: Site,
    /// The project's identity as an element id.
    id: SharedString,
    name: SharedString,
    folder: SharedString,
    full: SharedString,
    date: SharedString,
    menu_id: SharedString,
    opened_at: i64,
    live_pid: Option<u32>,
    running_label: Option<SharedString>,
    /// Raw and canonical paths removed from `preferences::recent` when forgetting this row.
    forget_paths: Vec<PathBuf>,
}

/// Another machine whose projects the list shows.
struct Machine {
    ssh: Arc<Ssh>,
    /// Its ssh connection, until a project opened over it takes it along.
    tunnel: Option<Tunnel>,
}

/// "Connect to a remote daemon…".
struct RemoteForm {
    open: bool,
    /// Through a control port instead of ssh.
    port: bool,
    host: Entity<InputState>,
    /// The path of `kage` there, when it is not found by itself.
    kage: Entity<InputState>,
    address: Entity<InputState>,
    token: Entity<InputState>,
    /// The file `token` was read from, while it is unchanged.
    token_file: Option<PathBuf>,
    token_read: Option<Task<()>>,
    /// Hosts used before and those ~/.ssh/config names.
    hosts: Vec<SharedString>,
    hosts_task: Option<Task<()>>,
    machine: Option<Machine>,
    /// A project folder on `machine`.
    folder: Entity<InputState>,
}

pub(super) struct Launcher {
    name: Entity<InputState>,
    folder: Entity<InputState>,
    filter: Entity<InputState>,
    pack: Entity<InputState>,
    /// The pack's passphrase (secrets are imported only with it).
    pack_passphrase: Entity<InputState>,
    selected: Option<Site>,
    rows: Vec<Row>,
    home: Option<PathBuf>,
    recent_scroll: ScrollHandle,
    list_focus: FocusHandle,
    new_open: bool,
    options_open: bool,
    import: bool,
    enforce: bool,
    remember: bool,
    kaged: bool,
    loading: bool,
    warning: Option<String>,
    /// A dropped or chosen folder that holds no project yet (`(path, is_empty)`).
    not_project: Option<(PathBuf, bool)>,
    pub error: Option<Failure>,
    remote: RemoteForm,
    pub starting: bool,
    discovery: Option<Task<()>>,
    resolution: Option<Task<()>>,
    cleanups: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

fn format_opened(opened_at: i64) -> SharedString {
    if opened_at > 0 {
        events::local_time(opened_at, "%b %-d, %Y").into()
    } else {
        "Unknown".into()
    }
}

/// Shared projects merged with app-local recents, deduped by canonical data dir, newest first.
fn rows(shared: Vec<Project>, recent: Vec<Recent>, home: Option<&Path>) -> Vec<Row> {
    let mut out: Vec<Row> = Vec::with_capacity(shared.len() + recent.len());
    let mut push = |raw: PathBuf, opened_at: i64, running_pid: Option<u32>| {
        let Some(data) = raw
            .canonicalize()
            .ok()
            .and_then(|p| projects::data_dir_in(&p))
        else {
            return;
        };
        if project::is_temporary(&data) {
            return;
        }
        if let Some(existing) = out.iter_mut().find(|r| r.site.local() == Some(&data)) {
            if opened_at > existing.opened_at {
                existing.opened_at = opened_at;
                existing.date = format_opened(opened_at);
            }
            if existing.live_pid.is_none()
                && let Some(pid) = running_pid
            {
                existing.live_pid = Some(pid);
                existing.running_label = Some(format!("Running · PID {pid}").into());
            }
            if !existing.forget_paths.contains(&raw) {
                existing.forget_paths.push(raw);
            }
            return;
        }
        let paths = DaemonPaths::new(&data);
        let record = (running_pid.is_none() || opened_at == 0)
            .then(|| Record::read(&paths.record).ok())
            .flatten();
        let opened_at = if opened_at > 0 {
            opened_at
        } else {
            record.as_ref().map_or(0, |r| r.started_at)
        };
        let live_pid = running_pid.or_else(|| record.filter(|_| lock_held(&paths)).map(|r| r.pid));
        let running_label = live_pid.map(|pid| format!("Running · PID {pid}").into());
        let mut forget_paths = vec![data.clone()];
        if raw != data {
            forget_paths.push(raw);
        }
        let menu_id = SharedString::from(format!("project-menu:{}", data.display()));
        out.push(Row {
            name: project::display_name(&data).into(),
            folder: project::folder_label(&data, home).into(),
            full: project::project_root(&data).display().to_string().into(),
            menu_id,
            id: data.display().to_string().into(),
            site: Site::Local(data),
            date: format_opened(opened_at),
            opened_at,
            live_pid,
            running_label,
            forget_paths,
        });
    };
    for p in shared {
        push(p.data, p.opened_at, p.running.map(|r| r.pid));
    }
    for r in recent {
        push(r.path, r.opened_at, None);
    }
    newest_first(&mut out);
    out
}

fn newest_first(rows: &mut [Row]) {
    rows.sort_by(|a, b| {
        b.opened_at
            .cmp(&a.opened_at)
            .then_with(|| a.site.data().cmp(b.site.data()))
    });
}

fn remote_row(site: Site, name: String, opened_at: i64, running: bool) -> Row {
    let place = site.place();
    let way = if site.ssh().is_some() { "ssh" } else { "port" };
    let id = format!("{way}:{place}");
    Row {
        name: name.into(),
        folder: place.clone().into(),
        menu_id: format!("project-menu:{id}").into(),
        id: id.into(),
        full: place.into(),
        site,
        date: format_opened(opened_at),
        opened_at,
        live_pid: None,
        running_label: running.then(|| "Running".into()),
        forget_paths: Vec::new(),
    }
}

/// The projects opened on other machines before. Nothing is asked of those machines yet.
fn recent_rows(env: &Arc<Env>, recent: Vec<RecentRemote>) -> Vec<Row> {
    recent
        .into_iter()
        .filter_map(|r| {
            let via = match r.via {
                RecentVia::Ssh { host, kage } => {
                    Via::Ssh(Ssh::new(env.clone(), &host, &kage).ok()?.into())
                }
                // The token is read or asked for when the project is opened.
                RecentVia::Port {
                    address,
                    token_file,
                } => Via::Port(Arc::new(Port {
                    addr: address,
                    auth: Auth::default(),
                    token_file,
                })),
            };
            let site = Site::remote(env, via, r.data);
            let title = site.title();
            Some(remote_row(site, title, r.opened_at, false))
        })
        .collect()
}

/// The projects `kage` lists on the machine of `ssh`.
fn machine_rows(env: &Env, ssh: &Arc<Ssh>, listed: Vec<Listed>) -> Vec<Row> {
    let mut rows: Vec<Row> = listed
        .into_iter()
        .map(|p| {
            let site = Site::remote(env, Via::Ssh(ssh.clone()), p.data);
            remote_row(site, p.name, p.opened, p.running)
        })
        .collect();
    newest_first(&mut rows);
    rows
}

/// A Start in progress. Dropped before it finished (Cancel, quit), it closes the temporary
/// project the job creates and records the cleanup task so shutdown waits for it; a job that
/// connects to another machine ends with its ssh.
struct Abandon {
    job: Option<tokio::task::JoinHandle<Result<Started, Failure>>>,
    temporary: bool,
    remote: bool,
    projects: Option<Projects>,
    runtime: Handle,
    cleanups: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl Abandon {
    async fn wait(&mut self) -> Result<Started, Failure> {
        let job = self.job.as_mut().expect("a Start is awaited once");
        let result = job.await.map_err(|e| e.to_string().into()).and_then(|r| r);
        self.job = None;
        result
    }
}

impl Drop for Abandon {
    fn drop(&mut self) {
        let Some(job) = self.job.take() else { return };
        if self.remote {
            job.abort();
        } else if self.temporary {
            let projects = self.projects.take();
            let handle = self.runtime.spawn(async move {
                if let Ok(Ok(started)) = job.await
                    && let Site::Local(data) = started.site
                {
                    daemon::close_temporary(data, projects).await;
                }
            });
            track(&self.cleanups, handle);
        }
    }
}

fn track(
    cleanups: &std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    job: tokio::task::JoinHandle<()>,
) {
    if let Ok(mut list) = cleanups.lock() {
        list.retain(|h| !h.is_finished());
        list.push(job);
    }
}

fn check_pack(path: &Path) -> Result<(), String> {
    if path.extension().is_some_and(|e| e == "kpack") && path.is_file() {
        Ok(())
    } else {
        Err("Choose an existing .kpack file.".into())
    }
}

/// Where the launcher's file and folder choosers report a failure.
fn pick_error(app: &mut Desktop, e: String) {
    app.launcher.error = Some(e.into());
}

/// `listed`: the row is of this app's list and can be taken off it.
fn project_menu(menu: PopupMenu, view: WeakEntity<Desktop>, site: Site, listed: bool) -> PopupMenu {
    let open_view = view.clone();
    let open_site = site.clone();
    let command = site.cli_command();
    let local = site
        .local()
        .map(|data| project::project_root(data).to_owned());
    let remove_view = view;
    let menu = menu
        .item(
            PopupMenuItem::new("Open")
                .icon(IconName::FolderOpen)
                .on_click(move |_, window, cx| {
                    let _ = open_view.update(cx, |app, cx| {
                        app.start_project(LaunchAction::Existing(open_site.clone()), window, cx);
                    });
                }),
        )
        .when_some(local, |menu, folder| {
            menu.item(
                PopupMenuItem::new(by_os!("Reveal in Finder", "Show in file manager"))
                    .icon(IconName::Folder)
                    .on_click(move |_, _, cx| cx.reveal_path(&folder)),
            )
        })
        .item(
            PopupMenuItem::new(match site.ssh() {
                Some(ssh) => format!("Copy CLI command for {}", ssh.host),
                None => "Copy CLI command".to_owned(),
            })
            .icon(IconName::Copy)
            .on_click(move |_, _, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(command.clone()));
            }),
        );
    if !listed {
        return menu;
    }
    menu.separator().item(
        PopupMenuItem::new("Remove from list")
            .icon(IconName::Delete)
            .danger()
            .on_click(move |_, window, cx| {
                let _ = remove_view.update(cx, |app, cx| {
                    app.remove_project_from_list(&site, window, cx);
                });
            }),
    )
}

/// `site` with its control token, which a recent project has only in a file.
fn with_token(env: &Env, site: Site) -> Result<Site, Failure> {
    let Some(Via::Port(port)) = site.via() else {
        return Ok(site);
    };
    let Some(file) = port
        .token_file
        .clone()
        .filter(|_| port.auth == Auth::default())
    else {
        return Ok(site);
    };
    let token = std::fs::read_to_string(&file).map_err(|e| {
        Failure::from(format!(
            "Cannot read the control token in {}: {e}. Choose the file again under Connect to a remote daemon….",
            file.display()
        ))
    })?;
    let port = Port::new(&port.addr, &token, Some(file))?;
    Ok(Site::remote(
        env,
        Via::Port(port.into()),
        site.data().to_owned(),
    ))
}

impl RemoteForm {
    fn new(window: &mut Window, cx: &mut Context<Desktop>) -> Self {
        let form = Self {
            open: false,
            port: false,
            host: field("box, user@host or ssh://user@host:port", window, cx),
            kage: field("found automatically", window, cx),
            address: field("127.0.0.1:9000", window, cx),
            token: secret_field("from _kaged/control.token of the project", window, cx),
            token_file: None,
            token_read: None,
            hosts: Vec::new(),
            hosts_task: None,
            machine: None,
            folder: field("~/work/acme", window, cx),
        };
        for input in [
            &form.host,
            &form.kage,
            &form.address,
            &form.token,
            &form.folder,
        ] {
            cx.subscribe_in(input, window, |app, input, e: &InputEvent, window, cx| {
                if app.overlay != Some(Overlay::Launcher) {
                    return;
                }
                match e {
                    InputEvent::PressEnter { .. } => {
                        if app.launcher.remote.machine.is_some() {
                            app.open_remote_folder(window, cx);
                        } else {
                            app.connect_remote(window, cx);
                        }
                    }
                    InputEvent::Change => {
                        if *input == app.launcher.remote.token {
                            app.launcher.remote.token_read = None;
                            app.launcher.remote.token_file = None;
                        }
                        app.launcher.error = None;
                        cx.notify();
                    }
                    InputEvent::Focus | InputEvent::Blur => (),
                }
            })
            .detach();
        }
        form
    }

    fn clear_token(&mut self, window: &mut Window, cx: &mut App) {
        self.token_read = None;
        self.token_file = None;
        fill(&self.token, "", window, cx);
    }
}

impl Launcher {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Desktop>) -> Self {
        let name = field("kage-project", window, cx);
        let folder = field("Parent folder", window, cx);
        let filter = field("Filter projects…", window, cx);
        let pack = field(".kpack file", window, cx);
        for input in [&name, &folder] {
            cx.subscribe_in(input, window, |app, _, e: &InputEvent, window, cx| {
                if app.overlay != Some(Overlay::Launcher) {
                    return;
                }
                match e {
                    InputEvent::PressEnter { .. } => {
                        app.start_project(LaunchAction::New, window, cx);
                    }
                    InputEvent::Change => {
                        app.launcher.not_project = None;
                        app.launcher.error = None;
                        cx.notify();
                    }
                    InputEvent::Focus | InputEvent::Blur => (),
                }
            })
            .detach();
        }
        cx.subscribe_in(&filter, window, |app, _, e: &InputEvent, _, cx| {
            if app.overlay != Some(Overlay::Launcher) {
                return;
            }
            if matches!(e, InputEvent::Change) {
                app.launcher.filter_changed(cx);
                cx.notify();
            }
        })
        .detach();
        cx.subscribe_in(&pack, window, |app, _, e: &InputEvent, _, cx| {
            if app.overlay != Some(Overlay::Launcher) {
                return;
            }
            if matches!(e, InputEvent::Focus | InputEvent::Change) {
                app.launcher.import = true;
                app.launcher.error = None;
                cx.notify();
            }
        })
        .detach();
        Self {
            name,
            folder,
            filter,
            pack,
            pack_passphrase: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("Passphrase, when the pack has secrets")
                    .masked(true)
            }),
            selected: None,
            rows: Vec::new(),
            home: project::home_dir(),
            recent_scroll: ScrollHandle::new(),
            list_focus: cx.focus_handle().tab_stop(true),
            new_open: false,
            options_open: false,
            import: false,
            enforce: false,
            remember: false,
            kaged: true,
            loading: false,
            warning: None,
            not_project: None,
            error: None,
            remote: RemoteForm::new(window, cx),
            starting: false,
            discovery: None,
            resolution: None,
            cleanups: Arc::default(),
        }
    }

    /// Selects `site` in the launcher (used when `--data` or reopening fails).
    pub(super) fn set_existing(&mut self, site: Site, _window: &mut Window, _cx: &mut App) {
        self.resolution = None;
        self.error = None;
        self.not_project = None;
        self.new_open = false;
        self.selected = Some(site);
    }

    /// Ends the ssh connection to a machine whose projects are listed.
    pub(super) fn close_remote(&mut self) {
        self.remote.machine = None;
    }

    pub(super) fn close(&mut self, window: &mut Window, cx: &mut App) {
        self.resolution = None;
        self.discovery = None;
        self.starting = false;
        self.loading = false;
        self.not_project = None;
        self.close_remote();
        fill(&self.pack_passphrase, "", window, cx);
        self.remote.clear_token(window, cx);
    }

    pub(super) fn abort_start(&mut self) {
        self.resolution = None;
    }

    /// Shutdown waits for `job`, which closes a temporary project.
    pub(super) fn track_cleanup(&self, job: tokio::task::JoinHandle<()>) {
        track(&self.cleanups, job);
    }

    pub(super) fn take_temporary_cleanups(&mut self) -> Vec<tokio::task::JoinHandle<()>> {
        self.cleanups
            .lock()
            .map(|mut list| std::mem::take(&mut *list))
            .unwrap_or_default()
    }

    fn filtered_indices(&self, cx: &App) -> Vec<usize> {
        if self.rows.len() <= 8 {
            return (0..self.rows.len()).collect();
        }
        let q = self.filter.read(cx).value().trim().to_ascii_lowercase();
        if q.is_empty() {
            return (0..self.rows.len()).collect();
        }
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                r.name.to_ascii_lowercase().contains(&q)
                    || r.folder.to_ascii_lowercase().contains(&q)
                    || r.full.to_ascii_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Selects the first listed project when the filter hides the selected one.
    fn filter_changed(&mut self, cx: &App) {
        if self.selected_visible(cx).is_none() {
            self.selected = self
                .filtered_indices(cx)
                .first()
                .map(|&i| self.rows[i].site.clone());
        }
        self.recent_scroll.scroll_to_item(0);
    }

    fn selected_visible(&self, cx: &App) -> Option<Site> {
        let sel = self.selected.as_ref()?;
        self.filtered_indices(cx)
            .into_iter()
            .map(|i| &self.rows[i])
            .find(|r| r.site == *sel)
            .map(|r| r.site.clone())
    }

    fn row_is_live(&self, site: &Site) -> bool {
        self.rows
            .iter()
            .any(|r| r.site == *site && r.live_pid.is_some())
    }

    fn options_summary(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.import {
            parts.push("Import .kpack");
        }
        if self.enforce {
            parts.push("Enforce scope");
        }
        (!parts.is_empty()).then(|| parts.join(" · "))
    }

    /// The data directory of the local project opened last.
    fn newest_local(&self) -> Option<PathBuf> {
        let data = self.rows.iter().find_map(|r| r.site.local())?;
        Some(data.to_owned())
    }

    fn preset_folder(&self, fallback: Option<&Path>, window: &mut Window, cx: &mut App) {
        if !self.folder.read(cx).value().trim().is_empty() {
            return;
        }
        let parent = fallback.and_then(project::default_parent);
        if let Some(parent) = parent {
            fill(&self.folder, parent.display().to_string(), window, cx);
        }
    }
}

impl Desktop {
    pub(super) fn start_launcher(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let startup = self.store.prefs.startup;
        let last_recent = self.store.prefs.recent.first().map(|r| r.path.clone());
        let list = &mut self.launcher;
        list.selected = None;
        list.new_open = false;
        list.options_open = false;
        list.error = None;
        list.not_project = None;
        list.starting = false;
        list.loading = true;
        list.import = false;
        list.remote.open = false;
        list.close_remote();
        list.enforce = startup.is_some_and(|s| s.enforce_scope);
        list.remember = startup.is_some();
        list.rows.clear();
        list.remote.clear_token(window, cx);
        for input in [
            &list.name,
            &list.folder,
            &list.filter,
            &list.pack,
            &list.pack_passphrase,
            &list.remote.folder,
        ] {
            fill(input, "", window, cx);
        }
        list.preset_folder(last_recent.as_deref(), window, cx);
        list.list_focus.focus(window, cx);
        self.refresh(window, cx);
    }

    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let recent = self.store.prefs.recent.clone();
        let (env, remote) = (self.env.clone(), self.store.prefs.remote.clone());
        let home = self.launcher.home.clone();
        let projects = self.projects.clone();
        let job = self.runtime.spawn_blocking(move || {
            let kaged = find_kaged().is_some();
            let (shared, warning) = match projects.map(|p| p.list()) {
                Some(Ok(list)) => (list, None),
                Some(Err(e)) => (
                    Vec::new(),
                    Some(format!("Could not read project list: {e}")),
                ),
                None => (Vec::new(), None),
            };
            let mut rows = rows(shared, recent, home.as_deref());
            rows.extend(recent_rows(&env, remote));
            newest_first(&mut rows);
            (rows, kaged, warning)
        });
        self.launcher.discovery = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await;
            let _ = this.update_in(cx, |app, window, cx| {
                app.launcher.loading = false;
                match result {
                    Ok((rows, kaged, warning)) => {
                        app.launcher.kaged = kaged;
                        app.launcher.warning = warning;
                        app.launcher.rows = rows;
                        let list = &app.launcher;
                        let parent = list.newest_local();
                        list.preset_folder(parent.as_deref(), window, cx);
                        if let Some(first) = list.rows.first().map(|r| r.site.clone()) {
                            let keep = list
                                .selected
                                .as_ref()
                                .is_some_and(|sel| list.rows.iter().any(|r| r.site == *sel));
                            if !keep {
                                app.launcher.selected = Some(first);
                            }
                            if !app.launcher.new_open && !app.launcher.remote.open {
                                app.launcher.list_focus.focus(window, cx);
                            }
                        } else if !app.launcher.new_open
                            && !app.launcher.remote.open
                            && app.launcher.error.is_none()
                        {
                            app.launcher.new_open = true;
                            app.launcher.name.update(cx, |s, cx| s.focus(window, cx));
                        }
                    }
                    Err(e) => {
                        app.launcher.warning = Some(format!("Could not read project list: {e}"));
                    }
                }
                cx.notify();
            });
        }));
    }

    fn move_selection(&mut self, delta: isize, window: &mut Window, cx: &mut Context<Self>) {
        let visible = self.launcher.filtered_indices(cx);
        if visible.is_empty() {
            return;
        }
        let current = self
            .launcher
            .selected
            .as_ref()
            .and_then(|sel| {
                visible
                    .iter()
                    .position(|&i| self.launcher.rows[i].site == *sel)
            })
            .unwrap_or(0);
        let next = current.saturating_add_signed(delta).min(visible.len() - 1);
        self.launcher.selected = Some(self.launcher.rows[visible[next]].site.clone());
        self.launcher.recent_scroll.scroll_to_item(next);
        self.launcher.list_focus.focus(window, cx);
        cx.notify();
    }

    fn jump_selection(&mut self, to_end: bool, window: &mut Window, cx: &mut Context<Self>) {
        let visible = self.launcher.filtered_indices(cx);
        if visible.is_empty() {
            return;
        }
        let pos = if to_end { visible.len() - 1 } else { 0 };
        self.launcher.selected = Some(self.launcher.rows[visible[pos]].site.clone());
        self.launcher.recent_scroll.scroll_to_item(pos);
        self.launcher.list_focus.focus(window, cx);
        cx.notify();
    }

    fn select_recent(
        &mut self,
        site: &Site,
        open: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let visible = self.launcher.filtered_indices(cx);
        let Some(pos) = visible
            .iter()
            .position(|&i| self.launcher.rows[i].site == *site)
        else {
            return;
        };
        self.launcher.selected = Some(site.clone());
        self.launcher.error = None;
        self.launcher.not_project = None;
        self.launcher.recent_scroll.scroll_to_item(pos);
        cx.notify();
        if open {
            self.start_project(LaunchAction::Existing(site.clone()), window, cx);
        }
    }

    fn open_dropped_or_chosen(
        &mut self,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.launcher.starting {
            return;
        }
        self.launcher.error = None;
        self.launcher.not_project = None;
        let probe = path.clone();
        let job =
            self.runtime
                .spawn_blocking(move || match project::open_existing_or_data(&probe) {
                    Ok(data) => Ok(Ok(data)),
                    Err(e) => {
                        if probe.is_dir() {
                            let empty = std::fs::read_dir(&probe)
                                .ok()
                                .is_some_and(|mut it| it.next().is_none());
                            Ok(Err((probe, empty)))
                        } else {
                            Err(e.to_string())
                        }
                    }
                });
        self.launcher.resolution = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update_in(cx, |app, window, cx| {
                match result {
                    Ok(Ok(data)) => {
                        app.start_project(LaunchAction::Existing(data.into()), window, cx)
                    }
                    Ok(Err((dir, empty))) => {
                        app.launcher.not_project = Some((dir, empty));
                        app.launcher.error = None;
                    }
                    Err(e) => app.launcher.error = Some(e.into()),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn create_project_in(
        &mut self,
        dir: PathBuf,
        empty: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (folder, name) =
            if empty && let (Some(parent), Some(base)) = (dir.parent(), dir.file_name()) {
                (parent.to_path_buf(), base.to_string_lossy().into_owned())
            } else {
                (dir, String::new())
            };
        fill(
            &self.launcher.folder,
            folder.display().to_string(),
            window,
            cx,
        );
        fill(&self.launcher.name, name, window, cx);
        self.launcher.not_project = None;
        self.launcher.error = None;
        self.launcher.new_open = true;
        self.launcher.name.update(cx, |s, cx| s.focus(window, cx));
        cx.notify();
    }

    fn remove_project_from_list(
        &mut self,
        site: &Site,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.launcher.rows.iter().position(|r| r.site == *site) else {
            return;
        };
        let visible_pos = self
            .launcher
            .filtered_indices(cx)
            .iter()
            .position(|&i| i == index);
        let row = self.launcher.rows.remove(index);
        for p in &row.forget_paths {
            self.store.prefs.forget(p);
        }
        self.store.prefs.forget_remote(site);
        self.store.queue();
        // Every path: a project that moved and left a symlink is listed under the old one.
        let paths = row.forget_paths;
        if let Some(projects) = self.projects.clone() {
            self.runtime.spawn_blocking(move || {
                for path in paths {
                    let _ = projects.forget(&path);
                }
            });
        }
        if self.launcher.selected.as_ref() == Some(site) {
            let visible = self.launcher.filtered_indices(cx);
            self.launcher.selected = visible_pos
                .and_then(|pos| visible.get(pos.min(visible.len().saturating_sub(1))))
                .or_else(|| visible.first())
                .map(|&i| self.launcher.rows[i].site.clone());
        }
        if self.launcher.rows.is_empty() && !self.launcher.remote.open {
            self.launcher.new_open = true;
            self.launcher.name.update(cx, |s, cx| s.focus(window, cx));
        }
        self.connection.events.push(
            Level::Info,
            "desktop",
            format!("Removed {} from project list (files kept)", row.name),
        );
        cx.notify();
    }

    fn start_project(&mut self, action: LaunchAction, window: &mut Window, cx: &mut Context<Self>) {
        if self.launcher.starting {
            return;
        }
        let remote = match &action {
            LaunchAction::Existing(site) | LaunchAction::Folder(site) => site.host().is_some(),
            LaunchAction::New | LaunchAction::Temporary => false,
        };
        let needs_kaged = match &action {
            LaunchAction::Existing(site) => !remote && !self.launcher.row_is_live(site),
            LaunchAction::Folder(_) => false,
            LaunchAction::New | LaunchAction::Temporary => true,
        };
        if needs_kaged && !self.launcher.kaged {
            self.launcher.error =
                Some("kaged not found — install kaged next to Kage Proxy or set KAGED.".into());
            cx.notify();
            return;
        }
        if let LaunchAction::Existing(site) = &action
            && let Some(Via::Port(port)) = site.via()
            && port.auth == Auth::default()
            && port.token_file.is_none()
        {
            self.ask_token(&port.addr.clone(), window, cx);
            return;
        }
        let list = &mut self.launcher;
        let temporary = matches!(action, LaunchAction::Temporary);
        let tunnel = list
            .remote
            .machine
            .as_mut()
            .filter(|_| remote)
            .and_then(|m| m.tunnel.take());
        let import = list
            .import
            .then(|| PathBuf::from(list.pack.read(cx).value().trim()));
        let enforce = list.enforce;
        let passphrase = Some(list.pack_passphrase.read(cx).value().to_string())
            .filter(|p| !p.is_empty() && list.import);
        let persist_startup = !list.import;
        let remember = list.remember;
        let name = list.name.read(cx).value().to_string();
        let folder = PathBuf::from(list.folder.read(cx).value().trim());
        let pack = import.clone();
        let projects = self.projects.clone();
        let env = self.env.clone();
        let job = self.runtime.spawn(async move {
            let create = matches!(action, LaunchAction::Folder(_));
            let site = tokio::task::spawn_blocking(move || {
                if let Some(pack) = &pack {
                    check_pack(pack)?;
                }
                match action {
                    LaunchAction::Temporary => project::create_temporary(),
                    LaunchAction::New => project::new_project(&folder, &name),
                    LaunchAction::Existing(Site::Local(path)) => {
                        project::open_existing_or_data(&path)
                    }
                    LaunchAction::Existing(site) | LaunchAction::Folder(site) => {
                        return with_token(&env, site).map(|site| (site, env));
                    }
                }
                .map(|data| (Site::Local(data), env))
                .map_err(|e| e.to_string().into())
            })
            .await
            .map_err(|e| Failure::from(e.to_string()))?;
            let (site, env) = site?;
            let Site::Local(data) = &site else {
                return daemon::start(&env, site, tunnel, create).await;
            };
            match daemon::ensure(data.clone(), temporary).await {
                Ok(()) => Ok(Started { site, tunnel: None }),
                Err(e) => {
                    if temporary {
                        daemon::close_temporary(data.clone(), projects).await;
                    }
                    Err(e.into())
                }
            }
        });
        // The last choice wins over a `--data` or linked project still opening.
        self.opening = None;
        self.launcher.starting = true;
        self.launcher.error = None;
        self.launcher.not_project = None;
        let mut job = Abandon {
            job: Some(job),
            temporary,
            remote,
            projects: self.projects.clone(),
            runtime: self.runtime.clone(),
            cleanups: self.launcher.cleanups.clone(),
        };
        self.launcher.resolution = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.wait().await;
            let _ = this.update_in(cx, |app, window, cx| {
                app.launcher.starting = false;
                match result {
                    Ok(started) => {
                        let site = started.site.clone();
                        if persist_startup {
                            app.store.prefs.startup = remember.then_some(StartupChoice {
                                enforce_scope: enforce,
                            });
                        }
                        app.pending = (import.is_some() || enforce).then(|| StartupPlan {
                            site: site.clone(),
                            import,
                            passphrase,
                            enforce,
                        });
                        if !temporary {
                            app.store.prefs.remember_site(&site);
                        }
                        if persist_startup || !temporary {
                            app.store.queue();
                        }
                        if temporary {
                            app.connect(site, temporary, window, cx);
                        } else {
                            app.connect_over(started, window, cx);
                        }
                    }
                    Err(e) => app.launcher.error = Some(e),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    /// Shows or hides "Connect to a remote daemon…".
    fn toggle_remote(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let env = self.env.clone();
        let mut hosts: Vec<String> = Vec::new();
        for recent in &self.store.prefs.remote {
            if let RecentVia::Ssh { host, .. } = &recent.via
                && !hosts.contains(host)
            {
                hosts.push(host.clone());
            }
        }
        let list = &mut self.launcher;
        list.error = None;
        list.not_project = None;
        list.remote.open = !list.remote.open;
        if !list.remote.open {
            self.leave_machine(window, cx);
            return;
        }
        list.new_open = false;
        let first = if list.remote.port {
            &list.remote.address
        } else {
            &list.remote.host
        };
        first.update(cx, |s, cx| s.focus(window, cx));
        let job = self.runtime.spawn_blocking(move || {
            for host in env.config_hosts() {
                if !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
            hosts
        });
        self.launcher.remote.hosts_task = Some(cx.spawn(async move |this, cx| {
            let Ok(hosts) = job.await else { return };
            let _ = this.update(cx, |app, cx| {
                app.launcher.remote.hosts = hosts.into_iter().map(SharedString::from).collect();
                cx.notify();
            });
        }));
        cx.notify();
    }

    /// Ends the connection to the machine listed and shows this computer's list again.
    fn leave_machine(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.launcher.remote.machine.is_some() {
            self.launcher.close_remote();
            self.launcher.rows.clear();
            self.launcher.loading = true;
            self.refresh(window, cx);
        } else {
            self.launcher.list_focus.focus(window, cx);
        }
        cx.notify();
    }

    /// Stops a login, a listing or a start that is still running.
    fn stop_connecting(&mut self, cx: &mut Context<Self>) {
        self.launcher.resolution = None;
        self.launcher.starting = false;
        cx.notify();
    }

    /// Opens the form of the control port `address`, whose token was not kept.
    fn ask_token(&mut self, address: &str, window: &mut Window, cx: &mut Context<Self>) {
        if !self.launcher.remote.open {
            self.toggle_remote(window, cx);
        }
        let form = &mut self.launcher.remote;
        form.port = true;
        // A different recent project must never inherit the previous port's masked token.
        form.clear_token(window, cx);
        fill(&form.address, address.to_owned(), window, cx);
        form.token.update(cx, |s, cx| s.focus(window, cx));
        self.launcher.error = Some(
            format!("Enter the control token of {address}. Kage does not keep it; choose its file to open the project without asking.")
                .into(),
        );
        cx.notify();
    }

    fn pick_token_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.pick(false, window, cx, pick_error, |app, path, window, cx| {
            app.launcher.remote.clear_token(window, cx);
            let read = cx.background_executor().spawn(async move {
                let token = std::fs::read_to_string(&path);
                (path, token)
            });
            app.launcher.remote.token_read = Some(cx.spawn_in(window, async move |this, cx| {
                let (path, result) = read.await;
                let _ = this.update_in(cx, |app, window, cx| {
                    let form = &mut app.launcher.remote;
                    form.token_read = None;
                    match result {
                        Ok(token) => {
                            form.token_file = Some(path);
                            fill(&form.token, token.trim().to_owned(), window, cx);
                            app.launcher.error = None;
                        }
                        Err(e) => {
                            app.launcher.error = Some(
                                format!(
                                    "Cannot read {}: {e}. Choose another file or paste the token.",
                                    path.display()
                                )
                                .into(),
                            );
                        }
                    }
                    cx.notify();
                });
            }));
            cx.notify();
        });
    }

    /// Connect: logs in to the machine and lists its projects, or opens the project behind a
    /// control port.
    fn connect_remote(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.launcher.starting {
            return;
        }
        let form = &self.launcher.remote;
        let text = |input: &Entity<InputState>| input.read(cx).value().trim().to_owned();
        if form.port {
            let port = Port::new(
                &text(&form.address),
                &text(&form.token),
                form.token_file.clone(),
            );
            match port {
                Ok(port) => {
                    // Its data directory is what the daemon says.
                    let site = Site::remote(&self.env, Via::Port(port.into()), PathBuf::from("/"));
                    self.start_project(LaunchAction::Existing(site), window, cx);
                }
                Err(e) => self.launcher.error = Some(e),
            }
            cx.notify();
            return;
        }
        let ssh = match Ssh::new(self.env.clone(), &text(&form.host), &text(&form.kage)) {
            Ok(ssh) => Arc::new(ssh),
            Err(e) => {
                self.launcher.error = Some(e);
                cx.notify();
                return;
            }
        };
        let job = self.runtime.spawn(async move {
            let tunnel = Tunnel::open(&ssh).await?;
            let listed = ssh.list().await?;
            Ok::<_, Failure>((tunnel, listed))
        });
        self.launcher.error = None;
        self.launcher.not_project = None;
        self.launcher.starting = true;
        self.launcher.resolution = Some(cx.spawn_in(window, async move |this, cx| {
            let _abort = shared::AbortOnDrop(job.abort_handle());
            let result = job.await.map_err(|e| e.to_string().into()).and_then(|r| r);
            let _ = this.update_in(cx, |app, window, cx| {
                app.launcher.starting = false;
                match result {
                    Ok((tunnel, listed)) => app.show_machine(tunnel, listed, window, cx),
                    Err(e) => app.launcher.error = Some(e),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    /// Lists the projects of the machine at the other end of `tunnel` instead of this one's.
    fn show_machine(
        &mut self,
        tunnel: Tunnel,
        listed: Vec<Listed>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let list = &mut self.launcher;
        let ssh = tunnel.ssh().clone();
        // A listing of this machine still being read must not replace it.
        list.discovery = None;
        list.loading = false;
        list.rows = machine_rows(&self.env, &ssh, listed);
        list.selected = list.rows.first().map(|r| r.site.clone());
        list.remote.machine = Some(Machine {
            ssh,
            tunnel: Some(tunnel),
        });
        fill(&list.filter, "", window, cx);
        if list.rows.is_empty() {
            list.remote.folder.update(cx, |s, cx| s.focus(window, cx));
        } else {
            list.list_focus.focus(window, cx);
        }
        cx.notify();
    }

    /// Open or create: the project in the typed folder of the machine.
    fn open_remote_folder(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let form = &self.launcher.remote;
        let Some(machine) = &form.machine else { return };
        let folder = form.folder.read(cx).value().trim().to_owned();
        if folder.is_empty() {
            self.launcher.error = Some(format!("Enter a folder on {}.", machine.ssh.host).into());
            cx.notify();
            return;
        }
        let site = Site::remote(&self.env, Via::Ssh(machine.ssh.clone()), folder.into());
        self.start_project(LaunchAction::Folder(site), window, cx);
    }

    /// "Connect to a remote daemon…": how to reach it, then a folder there.
    fn remote_form(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let list = &self.launcher;
        let form = &list.remote;
        let panel = v_flex()
            .flex_none()
            .gap_2()
            .p_3()
            .rounded(t.radius)
            .border_1()
            .border_color(t.border)
            .bg(t.secondary);
        let stop = list.starting.then(|| {
            self.button("remote-stop", "Cancel")
                .ghost()
                .accessibility_label("Cancel connecting")
                .on_click(cx.listener(|app, _, _, cx| app.stop_connecting(cx)))
        });
        if let Some(machine) = &form.machine {
            let host = &machine.ssh.host;
            return panel
                .child(self.labeled("Folder", self.input(&form.folder, "Project folder there")))
                .child(
                    self.labeled(
                        "",
                        div()
                            .text_sm()
                            .text_color(t.muted_foreground)
                            .child(format!(
                                "A folder on {host}. Opens its project, or creates one in it."
                            )),
                    ),
                )
                .child(
                    h_flex()
                        .justify_end()
                        .gap_2()
                        .children(stop)
                        .child(
                            self.button("remote-leave", "Disconnect")
                                .ghost()
                                .disabled(list.starting)
                                .on_click(cx.listener(|app, _, w, cx| app.toggle_remote(w, cx))),
                        )
                        .child(
                            self.button("remote-folder-open", "Open or create")
                                .disabled(list.starting)
                                .on_click(
                                    cx.listener(|app, _, w, cx| app.open_remote_folder(w, cx)),
                                ),
                        ),
                );
        }
        let ways: [SharedString; 2] = ["Over ssh".into(), "Control port".into()];
        let panel = panel.child(
            h_flex()
                .gap_1()
                .child(widgets::tabs(
                    "remote-way",
                    &ways,
                    usize::from(form.port),
                    true,
                    cx,
                    |app: &mut Self, i, window, cx| {
                        let form = &mut app.launcher.remote;
                        form.port = i == 1;
                        let first = if form.port { &form.address } else { &form.host };
                        first.update(cx, |s, cx| s.focus(window, cx));
                        app.launcher.error = None;
                        cx.notify();
                    },
                ))
                .child(widgets::help_text(
                    "remote-help",
                    "Projects on another machine",
                    "Over ssh, Kage uses your keys and ~/.ssh/config, starts the daemon there and copies files both ways. The login must work without a password prompt, and Kage must be installed on that machine. A control port (kaged --control-tcp) needs its token and carries no files.",
                )),
        );
        let panel = if form.port {
            panel
                .child(self.labeled("Address", self.input(&form.address, "Control port address")))
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().min_w_0().child(self.labeled(
                            "Token",
                            self.input(&form.token, "Control token").mask_toggle(),
                        )))
                        .child(
                            self.button("remote-token-file", "Choose file…")
                                .accessibility_label("Choose the token file")
                                .on_click(cx.listener(|app, _, w, cx| app.pick_token_file(w, cx))),
                        ),
                )
        } else {
            let mut hosts: Vec<SharedString> = vec!["Known hosts".into()];
            hosts.extend(form.hosts.iter().cloned());
            panel
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(self.labeled("Host", self.input(&form.host, "ssh host"))),
                        )
                        .when(!form.hosts.is_empty(), |el| {
                            el.child(widgets::choice_list(
                                "remote-hosts",
                                hosts.clone(),
                                0,
                                cx,
                                move |app: &mut Self, i, window, cx| {
                                    let form = &app.launcher.remote;
                                    if let Some(host) =
                                        i.checked_sub(1).and_then(|i| form.hosts.get(i))
                                    {
                                        fill(&form.host, host.clone(), window, cx);
                                        form.host.update(cx, |s, cx| s.focus(window, cx));
                                    }
                                    app.launcher.error = None;
                                    cx.notify();
                                },
                            ))
                        }),
                )
                .child(self.labeled("kage there", self.input(&form.kage, "Path of kage there")))
        };
        panel.child(
            h_flex().justify_end().gap_2().children(stop).child(
                self.button(
                    "remote-connect",
                    if list.starting {
                        "Connecting…"
                    } else {
                        "Connect"
                    },
                )
                .primary()
                .disabled(list.starting)
                .on_click(cx.listener(|app, _, w, cx| app.connect_remote(w, cx))),
            ),
        )
    }

    fn labeled(&self, label: &'static str, field: impl IntoElement) -> Div {
        h_flex()
            .gap_2()
            .child(div().w(rems(5.5)).flex_none().text_right().child(label))
            .child(div().flex_1().min_w_0().child(field))
    }

    fn launcher_heading(&self, cx: &App) -> Div {
        h_flex()
            .flex_none()
            .gap_3()
            .mb(cx.theme().spacing_tokens().md)
            .child(self.brand.mark(true))
            .child(
                div()
                    .text_2xl()
                    .line_height(relative(1.25))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Open a project"),
            )
    }

    fn recent_projects(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let list = &self.launcher;
        let view = cx.weak_entity();
        if list.loading {
            return v_flex()
                .flex_1()
                .min_h_0()
                .items_center()
                .justify_center()
                .text_color(t.muted_foreground)
                .child("Loading projects…");
        }
        if let Some(machine) = list
            .remote
            .machine
            .as_ref()
            .filter(|_| list.rows.is_empty())
        {
            return v_flex()
                .flex_1()
                .min_h_0()
                .items_center()
                .justify_center()
                .rounded(t.radius)
                .border_1()
                .border_color(t.border)
                .text_color(t.muted_foreground)
                .child(format!(
                    "No projects on {} yet. Enter a folder below to create one.",
                    machine.ssh.host
                ));
        }
        if list.rows.is_empty() {
            return v_flex()
                .flex_1()
                .min_h_0()
                .rounded(t.radius)
                .border_1()
                .border_color(t.border)
                .child(widgets::empty(
                    "No projects yet",
                    "Create a new project below, start a temporary one, or drop a project folder here.",
                    cx,
                ));
        }
        let visible = list.filtered_indices(cx);
        let body = if visible.is_empty() {
            let query = list.filter.read(cx).value().trim().to_owned();
            v_flex()
                .flex_1()
                .min_h_0()
                .items_center()
                .justify_center()
                .gap_2()
                .p_4()
                .child(
                    div()
                        .text_color(t.muted_foreground)
                        .child(format!("No projects match \"{query}\".")),
                )
                .child(
                    self.button("clear-filter", "Clear filter")
                        .ghost()
                        .on_click(cx.listener(|app, _, window, cx| {
                            // `fill` reports no change.
                            fill(&app.launcher.filter, "", window, cx);
                            app.launcher.filter_changed(cx);
                            cx.notify();
                        })),
                )
                .into_any_element()
        } else {
            let rows = visible.iter().map(|&i| {
                let row = &list.rows[i];
                let selected = list.selected.as_ref() == Some(&row.site);
                let click_site = row.site.clone();
                let menu_site = row.site.clone();
                let ctx_site = row.site.clone();
                let listed = list.remote.machine.is_none();
                let menu_view = view.clone();
                let ctx_view = view.clone();
                let tooltip = row.full.clone();
                let menu_id = row.menu_id.clone();
                let menu_label = format!("Actions for {}", row.name);
                h_flex()
                    .flex_none()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .rounded(t.radius)
                    .border_l_2()
                    .border_color(if selected {
                        t.primary
                    } else {
                        transparent_black()
                    })
                    .when(selected, |r| r.bg(t.list_active))
                    .when(!selected, |r| r.hover(|r| r.bg(t.list_hover)))
                    .child(
                        h_flex()
                            .id(row.id.clone())
                            .role(accesskit::Role::ListBoxOption)
                            .aria_label(format!("{}, {}", row.name, row.full))
                            .aria_selected(selected)
                            .flex_1()
                            .min_w_0()
                            .items_center()
                            .gap_3()
                            .px_1()
                            .py_1()
                            .cursor_pointer()
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        h_flex()
                                            .gap_2()
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .truncate()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .child(row.name.clone()),
                                            )
                                            .when_some(row.running_label.clone(), |el, label| {
                                                el.child(widgets::badge(label, t.success))
                                            }),
                                    )
                                    .child(
                                        div()
                                            .truncate()
                                            .text_sm()
                                            .text_color(t.muted_foreground)
                                            .child(row.folder.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .whitespace_nowrap()
                                    .text_sm()
                                    .text_color(t.muted_foreground)
                                    .child(row.date.clone()),
                            )
                            .tooltip(move |window, cx| {
                                Tooltip::new(tooltip.clone()).build(window, cx)
                            })
                            .on_click(cx.listener(move |app, e: &ClickEvent, window, cx| {
                                app.launcher.list_focus.focus(window, cx);
                                app.select_recent(&click_site, e.click_count() >= 2, window, cx);
                            }))
                            .context_menu(move |menu, _, _| {
                                project_menu(menu, ctx_view.clone(), ctx_site.clone(), listed)
                            }),
                    )
                    .child(
                        Button::new(menu_id)
                            .ghost()
                            .xsmall()
                            .icon(IconName::Ellipsis)
                            .tooltip("Project actions")
                            .accessibility_label(menu_label)
                            .dropdown_menu(move |menu, _, _| {
                                project_menu(menu, menu_view.clone(), menu_site.clone(), listed)
                            }),
                    )
            });
            div()
                .id("recent-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .track_scroll(&list.recent_scroll)
                .child(v_flex().gap_1().p_1().children(rows))
                .into_any_element()
        };
        v_flex()
            .flex_1()
            .min_h_0()
            .gap_2()
            .when(list.rows.len() > 8, |el| {
                el.child(self.input(&list.filter, "Filter projects"))
            })
            .child(
                v_flex()
                    .id("recent-list")
                    .role(accesskit::Role::ListBox)
                    .aria_label("Projects")
                    .flex_1()
                    .min_h_0()
                    .rounded(t.radius)
                    .border_1()
                    .border_color(t.border)
                    .focus_visible(|s| s.border_color(t.ring))
                    .track_focus(&list.list_focus)
                    .on_key_down(cx.listener(|app, e: &KeyDownEvent, window, cx| {
                        if e.keystroke.modifiers.modified() {
                            return;
                        }
                        match e.keystroke.key.as_str() {
                            "down" => app.move_selection(1, window, cx),
                            "up" => app.move_selection(-1, window, cx),
                            "home" => app.jump_selection(false, window, cx),
                            "end" => app.jump_selection(true, window, cx),
                            "enter" if !e.is_held => {
                                if let Some(site) = app.launcher.selected_visible(cx) {
                                    app.start_project(LaunchAction::Existing(site), window, cx);
                                }
                            }
                            _ => return,
                        }
                        cx.stop_propagation();
                        window.prevent_default();
                    }))
                    .child(
                        h_flex()
                            .flex_none()
                            .justify_between()
                            .px_3()
                            .py_1()
                            .bg(t.table_head)
                            .border_b_1()
                            .border_color(t.border)
                            .text_sm()
                            .text_color(t.muted_foreground)
                            .child(match &list.remote.machine {
                                Some(machine) => format!("Projects on {}", machine.ssh.host),
                                None => "Projects".to_owned(),
                            })
                            .child("Last opened"),
                    )
                    .child(body),
            )
    }

    fn new_project_form(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let list = &self.launcher;
        let name = list.name.read(cx).value();
        let folder = list.folder.read(cx).value();
        let (name, folder) = (name.trim(), folder.trim());
        let choose_folder = self
            .button("choose-new-folder", "Choose…")
            .accessibility_label("Choose parent folder")
            .on_click(cx.listener(|app, _, w, cx| {
                app.pick(true, w, cx, pick_error, |app, path, w, cx| {
                    app.launcher.new_open = true;
                    app.launcher.not_project = None;
                    app.launcher.error = None;
                    fill(&app.launcher.folder, path.display().to_string(), w, cx);
                    cx.notify();
                });
            }));
        v_flex()
            .flex_none()
            .gap_2()
            .p_3()
            .rounded(t.radius)
            .border_1()
            .border_color(t.border)
            .bg(t.secondary)
            .child(self.labeled("Name", self.input(&list.name, "Project name")))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        div().flex_1().min_w_0().child(
                            self.labeled("Folder", self.input(&list.folder, "Parent folder")),
                        ),
                    )
                    .child(choose_folder),
            )
            .when(!name.is_empty() && !folder.is_empty(), |el| {
                let target = Path::new(folder).join(name).join(projects::DATA_DIR);
                let shown = format!(
                    "Creates {}/{}",
                    project::folder_label(&target, list.home.as_deref()),
                    projects::DATA_DIR
                );
                el.child(
                    self.labeled(
                        "",
                        div()
                            .truncate()
                            .text_sm()
                            .text_color(t.muted_foreground)
                            .child(shown),
                    ),
                )
            })
            .child(
                h_flex().justify_end().gap_2().child(
                    self.button(
                        "create-project",
                        if list.starting {
                            "Creating…"
                        } else {
                            "Create project"
                        },
                    )
                    .primary()
                    .disabled(list.starting)
                    .on_click(cx.listener(|app, _, w, cx| {
                        app.start_project(LaunchAction::New, w, cx);
                    })),
                ),
            )
    }

    fn options_section(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let list = &self.launcher;
        let icon = if list.options_open {
            IconName::ChevronDown
        } else {
            IconName::ChevronRight
        };
        let label = match (!list.options_open, list.options_summary()) {
            (true, Some(summary)) => format!("Options · {summary}"),
            _ => "Options".to_owned(),
        };
        let choose_pack = self
            .button("choose-pack", "Choose file…")
            .on_click(cx.listener(|app, _, w, cx| {
                app.pick(false, w, cx, pick_error, |app, path, w, cx| {
                    app.launcher.import = true;
                    app.launcher.error = None;
                    fill(&app.launcher.pack, path.display().to_string(), w, cx);
                    cx.notify();
                });
            }));
        v_flex()
            .flex_none()
            .gap_2()
            .child(
                h_flex().child(
                    Button::new("options-toggle")
                        .ghost()
                        .small()
                        .icon(icon)
                        .label(label)
                        .accessibility_label("Launch options")
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.launcher.options_open = !app.launcher.options_open;
                            cx.notify();
                        })),
                ),
            )
            .when(list.options_open, |el| {
                el.child(
                    v_flex()
                        .gap_2()
                        .p_3()
                        .rounded(t.radius)
                        .border_1()
                        .border_color(t.border)
                        .bg(t.secondary)
                        .child(
                            Checkbox::new("import-pack")
                                .label("Import traffic, issues and scope rules from a .kpack file")
                                .checked(list.import)
                                .on_click(cx.listener(|app, checked: &bool, window, cx| {
                                    app.launcher.import = *checked;
                                    if !app.launcher.import {
                                        fill(&app.launcher.pack_passphrase, "", window, cx);
                                    }
                                    app.launcher.error = None;
                                    cx.notify();
                                })),
                        )
                        .when(list.import, |el| {
                            el.child(
                                h_flex()
                                    .gap_2()
                                    .child(div().flex_1().min_w_0().child(
                                        self.labeled("File", self.input(&list.pack, "Pack file")),
                                    ))
                                    .child(choose_pack),
                            )
                            .child(
                                self.labeled(
                                    "Passphrase",
                                    self.input(&list.pack_passphrase, "Pack passphrase")
                                        .mask_toggle(),
                                ),
                            )
                        })
                        .child(
                            Checkbox::new("enforce")
                                .label("Enforce target scope immediately")
                                .checked(list.enforce)
                                .on_click(cx.listener(|app, checked: &bool, _, cx| {
                                    app.launcher.enforce = *checked;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Checkbox::new("remember")
                                .label("Remember these choices for future launches")
                                .checked(list.remember && !list.import)
                                .disabled(list.import)
                                .on_click(cx.listener(|app, checked: &bool, _, cx| {
                                    app.launcher.remember = *checked;
                                    cx.notify();
                                })),
                        ),
                )
            })
    }

    fn launcher_footer(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let space = t.spacing_tokens();
        let quit = self.connection.project.is_none() && !self.launcher.starting;
        let status = if let Some(machine) = &self.launcher.remote.machine {
            h_flex()
                .gap_2()
                .child(shell::dot(t.success))
                .child(format!("Showing the projects of {}", machine.ssh.host))
        } else if self.launcher.kaged {
            h_flex()
                .gap_2()
                .child(shell::dot(t.success))
                .child("kaged: auto-managed")
        } else {
            h_flex()
                .gap_2()
                .child(shell::dot(t.danger))
                .child("kaged not found — install kaged next to Kage Proxy or set KAGED")
        };
        h_flex()
            .mt(space.md)
            .pt(space.sm)
            .border_t_1()
            .border_color(t.border)
            .flex_none()
            .justify_end()
            .gap_2()
            .child(div().flex_1().min_w_0().child(status))
            .child(
                self.button("cancel", if quit { "Quit" } else { "Cancel" })
                    .min_w(rems(6.))
                    .on_click(cx.listener(|app, _, w, cx| {
                        if app.launcher.starting && app.connection.project.is_none() {
                            app.stop_connecting(cx);
                        } else {
                            app.dismiss(w, cx);
                        }
                    })),
            )
    }

    pub(super) fn launcher(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let list = &self.launcher;
        let space = t.spacing_tokens();
        let selected = list.selected_visible(cx);
        let open_site = selected.clone();
        let open_enabled = selected.is_some() && !list.starting;
        let asking = list.remote.open && list.remote.machine.is_none();
        let open_primary = selected.is_some() && !list.new_open && !asking;
        let mut open_btn = self
            .button(
                "open-project",
                if list.starting { "Opening…" } else { "Open" },
            )
            .disabled(!open_enabled)
            .on_click(cx.listener(move |app, _, w, cx| {
                if let Some(site) = open_site.clone() {
                    app.start_project(LaunchAction::Existing(site), w, cx);
                }
            }));
        if open_primary {
            open_btn = open_btn.primary();
        }
        let mut new_btn = self
            .button("new-project-toggle", "New project…")
            .disabled(list.starting)
            .on_click(cx.listener(|app, _, window, cx| {
                app.launcher.new_open = !app.launcher.new_open;
                app.launcher.not_project = None;
                app.launcher.error = None;
                if app.launcher.new_open && app.launcher.remote.open {
                    app.toggle_remote(window, cx);
                }
                if app.launcher.new_open {
                    let fallback = app.launcher.newest_local();
                    app.launcher.preset_folder(fallback.as_deref(), window, cx);
                    app.launcher.name.update(cx, |s, cx| s.focus(window, cx));
                } else {
                    app.launcher.list_focus.focus(window, cx);
                }
                cx.notify();
            }));
        if !list.new_open && !list.remote.open && list.rows.is_empty() {
            new_btn = new_btn.primary();
        }
        let temp_btn = self
            .button("temporary-project", "Temporary project")
            .disabled(list.starting)
            .on_click(cx.listener(|app, _, w, cx| {
                app.start_project(LaunchAction::Temporary, w, cx);
            }));
        let choose_btn = self
            .button("choose-project", "Choose folder…")
            .disabled(list.starting)
            .on_click(cx.listener(|app, _, w, cx| {
                app.pick(true, w, cx, pick_error, |app, path, w, cx| {
                    app.open_dropped_or_chosen(path, w, cx);
                });
            }));
        let actions = h_flex()
            .flex_none()
            .gap_2()
            .child(open_btn)
            .child(new_btn)
            .child(temp_btn)
            .when(list.starting && !list.remote.open, |el| {
                el.child(
                    self.button("stop-opening", "Stop")
                        .ghost()
                        .accessibility_label("Stop opening the project")
                        .on_click(cx.listener(|app, _, _, cx| app.stop_connecting(cx))),
                )
            })
            .child(div().flex_1())
            .child(choose_btn)
            .child(
                self.button("remote-toggle", "Connect to a remote daemon…")
                    .disabled(list.starting)
                    .when(asking, |b| b.selected(true))
                    .on_click(cx.listener(|app, _, w, cx| app.toggle_remote(w, cx))),
            );
        v_flex()
            .size_full()
            .px(space.xl)
            .py(space.lg)
            .gap(space.sm)
            .border_1()
            .border_color(transparent_black())
            .drag_over::<ExternalPaths>(|style, _, _, cx| style.border_color(cx.theme().ring))
            .on_drop(cx.listener(|app, paths: &ExternalPaths, window, cx| {
                if let Some(dir) = paths.paths().first().cloned() {
                    app.open_dropped_or_chosen(dir, window, cx);
                }
            }))
            .child(self.launcher_heading(cx))
            .when_some(list.warning.clone(), |el, w| {
                el.child(widgets::banner(w, t.warning))
            })
            .child(self.recent_projects(cx))
            .child(actions)
            .when_some(list.not_project.clone(), |el, (dir, empty)| {
                let create_dir = dir.clone();
                let message = if empty {
                    format!("{} is empty. Create a project there?", dir.display())
                } else {
                    format!("{} is not a Kage project yet.", dir.display())
                };
                el.child(
                    h_flex()
                        .flex_none()
                        .gap_2()
                        .px_3()
                        .py_2()
                        .rounded(t.radius)
                        .bg(t.warning.alpha(0.13))
                        .child(div().flex_1().min_w_0().truncate().child(message))
                        .child(
                            self.button("create-here", "Create project here")
                                .primary()
                                .on_click(cx.listener(move |app, _, window, cx| {
                                    app.create_project_in(create_dir.clone(), empty, window, cx);
                                })),
                        ),
                )
            })
            .when_some(list.error.as_ref(), |el, e| {
                el.child(
                    widgets::banner(e.message.clone(), t.danger).when(!e.detail.is_empty(), |el| {
                        el.child(shell::ssh_output(&e.detail, cx))
                    }),
                )
            })
            .when(list.new_open, |el| el.child(self.new_project_form(cx)))
            .when(list.remote.open, |el| el.child(self.remote_form(cx)))
            .child(self.options_section(cx))
            .child(self.launcher_footer(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Abandon, Arc, Desktop, Env, Handle, LaunchAction, Overlay, Project, Projects, Recent, Site,
        Ssh, Started, Startup, Store, Task, Tunnel, Via, check_pack, project, recent_rows, rows,
    };
    use gpui_kit::test::TestWindowExt;
    use gpui_kit::{AppContext, TestAppContext, WindowOptions, px, size};
    use std::path::Path;

    fn startup() -> Startup {
        Startup {
            store: Store::load(None),
            dir: None,
            projects: None,
            env: Env::at(Path::new("/nonexistent")).into(),
            custom: None,
            project: None,
        }
    }

    fn make_project(root: &Path, rel: &str) -> std::path::PathBuf {
        let data = root.join(rel);
        std::fs::create_dir_all(data.join("_kaged")).expect("create fixture project");
        data
    }

    #[test]
    fn rows_merge_shared_and_recent_newest_first_and_distinguish_same_names() {
        let dir = project::Fixture::new("rows");
        let a_data = make_project(&dir.0, "team-a/shop/kage-data");
        let b_data = make_project(&dir.0, "team-b/shop/kage-data");
        let legacy = make_project(&dir.0, "legacy");
        let temp = project::create_temporary().expect("create temp");
        std::fs::create_dir_all(temp.join("_kaged")).expect("temp marker");

        let shared = vec![
            Project {
                data: a_data.clone(),
                opened_at: 20,
                running: Some(kage_rpc::paths::Record {
                    pid: 4242,
                    socket: "unused".into(),
                    version: String::new(),
                    protocol: 1,
                    started_at: 20,
                    managed: false,
                    proxy_addr: String::new(),
                    data_dir: a_data.clone(),
                }),
            },
            Project {
                data: b_data.clone(),
                opened_at: 10,
                running: None,
            },
        ];
        // Refer to `team-a/shop` by its parent directory and include a missing + temp path.
        let recent = vec![
            Recent {
                path: dir.0.join("team-a/shop"),
                opened_at: 50,
            },
            Recent {
                path: legacy.clone(),
                opened_at: 30,
            },
            Recent {
                path: dir.0.join("gone"),
                opened_at: 99,
            },
            Recent {
                path: temp.clone(),
                opened_at: 100,
            },
        ];

        let got = rows(shared, recent, Some(&dir.0));
        let paths: Vec<_> = got.iter().map(|r| r.site.data()).collect();
        assert_eq!(
            paths,
            [a_data.as_path(), legacy.as_path(), b_data.as_path()],
            "deduped union sorted newest first without missing or temporary entries"
        );
        assert_eq!(got[0].name, "shop");
        assert_eq!(got[0].folder, "~/team-a/shop");
        assert_eq!(got[0].live_pid, Some(4242));
        assert_eq!(got[0].running_label.as_deref(), Some("Running · PID 4242"));
        assert_eq!(got[2].name, "shop");
        assert_eq!(got[2].folder, "~/team-b/shop");
        assert_ne!(
            got[0].folder, got[2].folder,
            "same-named projects are distinct"
        );
        assert!(
            got[0].forget_paths.contains(&dir.0.join("team-a/shop")),
            "raw recent alias is retained for removal"
        );
        assert!(
            check_pack(&a_data).is_err(),
            "a directory is not a .kpack file"
        );
        std::fs::remove_dir_all(temp).expect("clean temp fixture");
    }

    #[gpui_kit::test]
    async fn launcher_keyboard_selection_and_options(cx: &mut TestAppContext) {
        let dir = project::Fixture::new("recent-focus");
        let paths = [
            make_project(&dir.0, "x/shop/kage-data"),
            make_project(&dir.0, "y/shop/kage-data"),
        ];
        let shared: Vec<Project> = paths
            .iter()
            .enumerate()
            .map(|(i, p)| Project {
                data: p.clone(),
                opened_at: 100 - i as i64,
                running: None,
            })
            .collect();
        let projects = rows(shared, Vec::new(), Some(&dir.0));
        let first = paths[0].clone();
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        let handle = runtime.handle().clone();
        cx.update(gpui_kit::init);
        let (window, desktop) = cx
            .update(|cx| {
                cx.set_reduce_motion(true);
                gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
                    cx.new(|cx| {
                        let mut app = Desktop::new(handle, startup(), window, cx);
                        app.launcher.discovery = None;
                        app.launcher.loading = false;
                        app.launcher.rows = projects;
                        app.launcher.selected = Some(first.into());
                        app.launcher.list_focus.focus(window, cx);
                        app
                    })
                })
            })
            .await
            .expect("open test window");
        cx.simulate_window_resize(window, size(px(900.), px(600.)));
        cx.update_window(window, |_, window, cx| {
            window.render_frame(cx);
            assert!(
                desktop.read(cx).launcher.list_focus.is_focused(window),
                "the project list has the focus when there are projects"
            );
            assert!(!desktop.read(cx).launcher.new_open);
            assert!(!desktop.read(cx).launcher.options_open);
            assert_eq!(
                desktop.read(cx).launcher.selected.as_ref().map(Site::data),
                Some(paths[0].as_path())
            );

            window.press("down", cx);
            assert_eq!(
                desktop.read(cx).launcher.selected.as_ref().map(Site::data),
                Some(paths[1].as_path())
            );
            window.press("up", cx);
            assert_eq!(
                desktop.read(cx).launcher.selected.as_ref().map(Site::data),
                Some(paths[0].as_path())
            );
            window.press("end", cx);
            assert_eq!(
                desktop.read(cx).launcher.selected.as_ref().map(Site::data),
                Some(paths[1].as_path())
            );
            window.press("home", cx);
            assert_eq!(
                desktop.read(cx).launcher.selected.as_ref().map(Site::data),
                Some(paths[0].as_path())
            );

            // Collapsed Options expand cleanly and disable Remember when importing a pack.
            window.click("options-toggle", cx);
            assert!(desktop.read(cx).launcher.options_open);
            window.click("import-pack", cx);
            assert!(desktop.read(cx).launcher.import);
            assert_eq!(window.find("remember").disabled(), Some(true));
            window.click("import-pack", cx);
            assert!(!desktop.read(cx).launcher.import);

            // New project opens inline without leaving the single page.
            window.click("new-project-toggle", cx);
            assert!(desktop.read(cx).launcher.new_open);
            assert!(
                window.try_find("create-project").is_some(),
                "create-project button should be visible when inline New project form opens"
            );

            // Cancel during the first start must leave the chooser open, not quit the app.
            desktop.update(cx, |app, cx| {
                app.launcher.starting = true;
                cx.notify();
            });
            window.render_frame(cx);
            window.click("cancel", cx);
            assert!(!desktop.read(cx).launcher.starting);
            assert!(desktop.read(cx).overlay == Some(Overlay::Launcher));
        })
        .expect("run window assertions");
    }

    #[gpui_kit::test]
    async fn launcher_shows_filter_when_more_than_eight_projects(cx: &mut TestAppContext) {
        let dir = project::Fixture::new("filter");
        let shared: Vec<Project> = (0..9)
            .map(|i| {
                let data = make_project(&dir.0, &format!("client-{i}/kage-data"));
                Project {
                    data,
                    opened_at: 100 - i,
                    running: None,
                }
            })
            .collect();
        let projects = rows(shared, Vec::new(), Some(&dir.0));
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        let handle = runtime.handle().clone();
        cx.update(gpui_kit::init);
        let (window, desktop) = cx
            .update(|cx| {
                cx.set_reduce_motion(true);
                gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
                    cx.new(|cx| {
                        let mut app = Desktop::new(handle, startup(), window, cx);
                        app.launcher.discovery = None;
                        app.launcher.loading = false;
                        app.launcher.rows = projects;
                        app.launcher.selected = app.launcher.rows.first().map(|r| r.site.clone());
                        app
                    })
                })
            })
            .await
            .expect("open test window");
        cx.simulate_window_resize(window, size(px(900.), px(600.)));
        cx.update_window(window, |_, window, cx| {
            window.render_frame(cx);
            assert_eq!(desktop.read(cx).launcher.filtered_indices(cx).len(), 9);
            let filter = desktop.read(cx).launcher.filter.clone();
            filter.update(cx, |s, cx| s.set_value("client-7", window, cx));
            window.render_frame(cx);
            let matched = desktop.read(cx).launcher.filtered_indices(cx);
            assert_eq!(matched.len(), 1);
            assert_eq!(desktop.read(cx).launcher.rows[matched[0]].name, "client-7");

            // Removing a selected row while filtered selects within the filtered slice.
            filter.update(cx, |s, cx| s.set_value("client-", window, cx));
            let matched = desktop.read(cx).launcher.filtered_indices(cx);
            assert_eq!(matched.len(), 9);
            let remove_path = desktop.read(cx).launcher.rows[matched[8]].site.clone();
            desktop.update(cx, |app, cx| {
                app.launcher.selected = Some(remove_path.clone());
                app.remove_project_from_list(&remove_path, window, cx);
            });
            let remaining = desktop.read(cx).launcher.rows.len();
            assert_eq!(remaining, 8);
            assert_eq!(
                desktop.read(cx).launcher.selected.as_ref().map(Site::data),
                Some(desktop.read(cx).launcher.rows[7].site.data()),
                "selection moves to the last remaining visible item"
            );
        })
        .expect("run filter assertions");
    }

    #[gpui_kit::test]
    async fn starts_switches_and_restarts_do_not_undo_each_other(cx: &mut TestAppContext) {
        let dir = project::Fixture::new("orders");
        let first = make_project(&dir.0, "first/kage-data");
        let temp = dir.0.join("temp-1-7");
        std::fs::create_dir_all(temp.join("_kaged")).expect("create temp project");
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        let handle = runtime.handle().clone();
        cx.update(gpui_kit::init);
        let (window, desktop) = cx
            .update(|cx| {
                cx.set_reduce_motion(true);
                gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
                    cx.new(|cx| Desktop::new(handle, startup(), window, cx))
                })
            })
            .await
            .expect("open test window");
        cx.update_window(window, |_, window, cx| {
            desktop.update(cx, |app, cx| {
                app.launcher.kaged = true;
                app.connect(temp.clone().into(), true, window, cx);
                assert!(
                    app.overlay.is_none(),
                    "an opened project closes the launcher"
                );

                // A Restart that ends leaves the launcher to the start it runs.
                app.show(Overlay::Launcher, window, cx);
                app.opening = Some(Task::ready(()));
                app.launcher.import = true;
                app.start_project(LaunchAction::Existing(first.clone().into()), window, cx);
                assert!(app.opening.is_none(), "the last choice wins");
                app.connect(temp.clone().into(), true, window, cx);
                assert!(app.overlay == Some(Overlay::Launcher) && app.launcher.starting);
                assert!(app.launcher.resolution.is_some(), "the start goes on");

                // Quit waits for the temporary project a switch closes.
                app.launcher.starting = false;
                app.pending = Some(super::StartupPlan {
                    site: temp.clone().into(),
                    import: Some(temp.join("old.kpack")),
                    passphrase: None,
                    enforce: false,
                });
                app.settings.config = Some(crate::desktop::kage_settings::KageConfig::default());
                let input = app.settings.fields[0].1.clone();
                super::fill(&input, "previous", window, cx);
                app.connect(first.clone().into(), false, window, cx);
                assert!(app.temporary.is_none() && app.overlay.is_none());
                assert!(app.settings.config.is_none() && input.read(cx).value().is_empty());
                assert!(
                    app.pending.is_none(),
                    "returning must not import the old pack"
                );
                let closing = app.launcher.take_temporary_cleanups();
                assert_eq!(closing.len(), 1);
                for job in closing {
                    app.runtime
                        .block_on(job)
                        .expect("close the temporary project");
                }
            });
        })
        .expect("run the sequence");
        assert!(!temp.exists(), "the temporary project is deleted");
        assert!(first.exists());
    }

    #[gpui_kit::test]
    async fn a_remote_project_shows_its_machine_and_is_never_the_front_one(
        cx: &mut TestAppContext,
    ) {
        let dir = project::Fixture::new("remote-rows");
        let local = make_project(&dir.0, "shop/kage-data");
        // `@gui` names only a project a daemon serves.
        let lock = kage_rpc::paths::open_lock(&kage_rpc::paths::DaemonPaths::new(&local).lock)
            .expect("daemon lock");
        lock.lock().expect("hold it");
        let list = Projects::at(dir.0.join("state"));
        let env = Arc::new(Env::at(&dir.0));
        let ssh = Ssh::new(env.clone(), "box", "").expect("host");
        let remote = Site::remote(&env, Via::Ssh(ssh.into()), "/work/acme/kage-data".into());
        let mut start = startup();
        start.projects = Some(list.clone());
        start.env = env.clone();
        start.store.prefs.remember(&local);
        start.store.prefs.remember_site(&remote);

        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        let handle = runtime.handle().clone();
        cx.update(gpui_kit::init);
        let (window, desktop) = cx
            .update(|cx| {
                cx.set_reduce_motion(true);
                gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
                    cx.new(|cx| Desktop::new(handle, start, window, cx))
                })
            })
            .await
            .expect("open test window");
        cx.simulate_window_resize(window, size(px(900.), px(600.)));
        cx.update_window(window, |_, window, cx| {
            desktop.update(cx, |app, cx| {
                app.launcher.discovery = None;
                app.launcher.loading = false;
                app.launcher.rows = recent_rows(&env, app.store.prefs.remote.clone());
                let row = &app.launcher.rows[0];
                assert_eq!(row.name, "acme on box");
                assert_eq!(row.folder, "box:/work/acme");
                assert!(!app.launcher.row_is_live(&remote));
                cx.notify();
            });
            window.render_frame(cx);
            window.click("remote-toggle", cx);
            assert!(desktop.read(cx).launcher.remote.open);
            window.render_frame(cx);
            window.click("remote-connect", cx);
            let error = desktop
                .read(cx)
                .launcher
                .error
                .clone()
                .expect("no host typed");
            assert!(error.message.contains("user@host"), "{error}");
            assert!(!desktop.read(cx).launcher.starting);

            desktop.update(cx, |app, cx| {
                let form = &mut app.launcher.remote;
                form.token_file = Some("/previous/token".into());
                super::fill(&form.token, "previous-token", window, cx);
                app.ask_token("127.0.0.1:9010", window, cx);
                let form = &app.launcher.remote;
                assert!(form.token.read(cx).value().is_empty());
                assert!(form.token_file.is_none());

                let front = || {
                    app.runtime.block_on(async {
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    });
                    list.front()
                };
                app.connection.select(Site::Local(local.clone()));
                app.publish_front();
                assert_eq!(front().as_deref(), Some(local.as_path()));
                app.connection.select(remote.clone());
                app.publish_front();
                assert_eq!(front(), None, "a remote project is not published here");
                cx.notify();
            });
        })
        .expect("run window assertions");
    }

    #[gpui_kit::test]
    async fn connecting_lists_the_projects_of_the_machine(cx: &mut TestAppContext) {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = project::Fixture::new_in(Path::new("/tmp"), "machine");
        let program = |name: &str, text: &str| {
            let path = dir.0.join(name);
            std::fs::write(&path, text).expect("write a program");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("make it executable");
            path
        };
        // An ssh that runs the command here.
        program(
            "ssh",
            "#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done\nexec /bin/sh -c \"$3\"\n",
        );
        let kage = program(
            "kage",
            "#!/bin/sh\necho '{\"name\":\"acme\",\"data\":\"/w/acme/kage-data\",\"opened\":5,\"running\":true}'\n",
        );
        let mut start = startup();
        start.env = Env::at(&dir.0).into();
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        let handle = runtime.handle().clone();
        cx.update(gpui_kit::init);
        let (window, desktop) = cx
            .update(|cx| {
                cx.set_reduce_motion(true);
                gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
                    cx.new(|cx| Desktop::new(handle, start, window, cx))
                })
            })
            .await
            .expect("open test window");
        cx.simulate_window_resize(window, size(px(900.), px(600.)));
        cx.update_window(window, |_, window, cx| {
            desktop.update(cx, |app, cx| {
                app.toggle_remote(window, cx);
                let ssh = Ssh::new(app.env.clone(), "box", &kage.to_string_lossy())
                    .expect("host")
                    .into();
                let (tunnel, listed) = app.runtime.block_on(async {
                    let tunnel = Tunnel::open(&ssh).await.expect("log in");
                    (tunnel, ssh.list().await.expect("list"))
                });
                app.show_machine(tunnel, listed, window, cx);
            });
            window.render_frame(cx);
            let list = &desktop.read(cx).launcher;
            assert_eq!(list.error, None);
            assert_eq!(list.rows.len(), 1);
            assert_eq!(
                (&*list.rows[0].name, &*list.rows[0].folder),
                ("acme", "box:/w/acme")
            );
            assert!(list.selected.is_some() && list.remote.machine.is_some());
            window.click("remote-folder-open", cx);
            let error = desktop
                .read(cx)
                .launcher
                .error
                .clone()
                .expect("no folder typed");
            assert_eq!(error.message, "Enter a folder on box.");
            window.click("remote-leave", cx);
            let list = &desktop.read(cx).launcher;
            assert!(list.remote.machine.is_none() && !list.remote.open);
            assert!(
                list.rows.is_empty(),
                "the other machine's projects are gone"
            );
        })
        .expect("list and leave");
    }

    #[tokio::test]
    async fn abandon_records_cleanup_handle_for_temporary_start() {
        let dir = project::Fixture::new("abandon-cleanup");
        let temp = dir.0.join("temp-1-9");
        std::fs::create_dir_all(temp.join("_kaged")).expect("create temp project");
        let cleanups = Arc::new(std::sync::Mutex::new(Vec::new()));
        let job = tokio::spawn({
            let temp = temp.clone();
            async move {
                Ok(Started {
                    site: Site::Local(temp),
                    tunnel: None,
                })
            }
        });
        drop(Abandon {
            job: Some(job),
            temporary: true,
            remote: false,
            projects: None,
            runtime: Handle::current(),
            cleanups: cleanups.clone(),
        });
        let handles = cleanups
            .lock()
            .map(|mut list| std::mem::take(&mut *list))
            .expect("lock cleanups");
        assert_eq!(handles.len(), 1, "cleanup handle recorded on drop");
        for handle in handles {
            handle.await.expect("cleanup task completes");
        }
        assert!(!temp.exists(), "temporary directory removed by cleanup");
    }

    #[gpui_kit::test]
    async fn remove_selected_row_under_active_filter_uses_visible_index(cx: &mut TestAppContext) {
        let dir = project::Fixture::new("remove-filtered");
        let mut shared = Vec::new();
        for i in 0..10 {
            let prefix = if i == 1 || i == 5 || i == 9 {
                "hit"
            } else {
                "other"
            };
            let data = make_project(&dir.0, &format!("{prefix}-{i}/kage-data"));
            shared.push(Project {
                data,
                opened_at: 100 - i,
                running: None,
            });
        }
        let projects = rows(shared, Vec::new(), Some(&dir.0));
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        let handle = runtime.handle().clone();
        cx.update(gpui_kit::init);
        let (window, desktop) = cx
            .update(|cx| {
                cx.set_reduce_motion(true);
                gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
                    cx.new(|cx| {
                        let mut app = Desktop::new(handle, startup(), window, cx);
                        app.launcher.discovery = None;
                        app.launcher.loading = false;
                        app.launcher.rows = projects;
                        app
                    })
                })
            })
            .await
            .expect("open test window");
        cx.update_window(window, |_, window, cx| {
            desktop.update(cx, |app, cx| {
                app.launcher
                    .filter
                    .update(cx, |s, cx| s.set_value("hit-", window, cx));
                let visible = app.launcher.filtered_indices(cx);
                assert_eq!(visible.len(), 3);
                // Select the middle hit (hit-5, row index 5, visible index 1) and remove it.
                let hit5 = app.launcher.rows[visible[1]].site.clone();
                let hit9 = app.launcher.rows[visible[2]].site.clone();
                app.launcher.selected = Some(hit5.clone());
                app.remove_project_from_list(&hit5, window, cx);
                assert_eq!(
                    app.launcher.selected.as_ref().map(Site::data),
                    Some(hit9.data()),
                    "selection stays at visible position 1 (hit-9), not row index 5"
                );
            });
        })
        .expect("run filtered remove assertions");
    }
}

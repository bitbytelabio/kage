use super::*;
use gpui::{
    base::{self, RadioGroup},
    component::{
        checkbox::Checkbox,
        radio::{self, Radio},
    },
};
use kage_rpc::{
    paths::{DaemonPaths, Record},
    spawn::{find_kaged, lock_held},
};
use preferences::{Recent, StartupChoice};

#[derive(Clone, Copy, Default, PartialEq)]
pub(super) enum Mode {
    #[default]
    Temporary,
    New,
    Existing,
}

#[derive(Clone, Copy, Default, PartialEq)]
pub(super) enum Step {
    #[default]
    Project,
    Configuration,
}

/// What `Start Kage` asked for, run once the live feed of `data` is ready.
pub(super) struct StartupPlan {
    pub data: PathBuf,
    pub import: Option<PathBuf>,
    /// The pack's passphrase, for packs with encrypted secrets.
    pub passphrase: Option<String>,
    pub enforce: bool,
}

struct Row {
    path: Arc<Path>,
    name: SharedString,
    full: SharedString,
    date: SharedString,
    opened_at: i64,
    live_pid: Option<u32>,
}

pub(super) struct Launcher {
    pub mode: Mode,
    pub step: Step,
    name: Entity<InputState>,
    folder: Entity<InputState>,
    path: Entity<InputState>,
    pack: Entity<InputState>,
    /// The pack's passphrase (secrets are imported only with it).
    pack_passphrase: Entity<InputState>,
    selected: Option<PathBuf>,
    rows: Vec<Row>,
    recent_scroll: ScrollHandle,
    next_focus: FocusHandle,
    start_focus: FocusHandle,
    import: bool,
    enforce: bool,
    remember: bool,
    kaged: bool,
    warning: Option<String>,
    pub error: Option<String>,
    starting: bool,
    discovery: Option<Task<()>>,
    resolution: Option<Task<()>>,
}

/// Recent projects merged with running ones, newest first.
fn rows(recent: Vec<Recent>, running: Vec<PathBuf>) -> Vec<Row> {
    let mut out: Vec<Row> = Vec::with_capacity(recent.len() + running.len());
    let found = running
        .into_iter()
        .map(|path| Recent { path, opened_at: 0 });
    for entry in recent.into_iter().chain(found) {
        if out.iter().any(|r| r.path.as_ref() == entry.path) || !entry.path.is_dir() {
            continue;
        }
        let paths = DaemonPaths::new(&entry.path);
        let record = Record::read(&paths.record).ok();
        let opened_at = if entry.opened_at > 0 {
            entry.opened_at
        } else {
            record.as_ref().map_or(0, |r| r.started_at)
        };
        let live_pid = record.filter(|_| lock_held(&paths)).map(|r| r.pid);
        out.push(Row {
            name: project::display_name(&entry.path).into(),
            full: entry.path.display().to_string().into(),
            path: entry.path.into(),
            date: events::local_time(opened_at, "%b %-d, %Y").into(),
            opened_at,
            live_pid,
        });
    }
    out.sort_by_key(|r| std::cmp::Reverse(r.opened_at));
    out
}

/// A Start in progress. Dropped before it finished (Cancel, quit), it closes the temporary
/// project the job creates, so no unmanaged kaged outlives the launcher.
struct Abandon {
    job: Option<tokio::task::JoinHandle<Result<PathBuf, String>>>,
    temporary: bool,
    runtime: Handle,
}

impl Abandon {
    async fn wait(&mut self) -> Result<PathBuf, String> {
        let job = self.job.as_mut().expect("a Start is awaited once");
        let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
        self.job = None;
        result
    }
}

impl Drop for Abandon {
    fn drop(&mut self) {
        if let Some(job) = self.job.take().filter(|_| self.temporary) {
            self.runtime.spawn(async move {
                if let Ok(Ok(data)) = job.await {
                    daemon::close_temporary(data).await;
                }
            });
        }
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
    app.launcher.error = Some(e);
}

impl Launcher {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Desktop>) -> Self {
        let name = field("kage-project", window, cx);
        let folder = field("Parent folder", window, cx);
        let path = field("Existing project directory", window, cx);
        let pack = field(".kpack file", window, cx);
        for (input, mode) in [
            (&name, Some(Mode::New)),
            (&folder, Some(Mode::New)),
            (&path, Some(Mode::Existing)),
            (&pack, None),
        ] {
            let is_path = mode == Some(Mode::Existing);
            cx.subscribe_in(input, window, move |app, _, e: &InputEvent, window, cx| {
                if app.overlay != Some(Overlay::Launcher) {
                    return;
                }
                let list = &mut app.launcher;
                match e {
                    InputEvent::PressEnter { .. } => match list.step {
                        Step::Project => app.next(window, cx),
                        Step::Configuration => app.start_project(window, cx),
                    },
                    InputEvent::Focus => {
                        if let Some(mode) = mode {
                            list.mode = mode;
                        } else {
                            list.import = true;
                        }
                        cx.notify();
                    }
                    InputEvent::Change => {
                        if let Some(mode) = mode {
                            list.mode = mode;
                        } else {
                            list.import = true;
                        }
                        if is_path {
                            list.selected = None;
                        }
                        // Dropping a Start in progress would lose the project it creates.
                        if !list.starting {
                            list.resolution = None;
                        }
                        list.error = None;
                        cx.notify();
                    }
                    InputEvent::Blur => (),
                }
            })
            .detach();
        }
        Self {
            mode: Mode::Temporary,
            step: Step::Project,
            name,
            folder,
            path,
            pack,
            pack_passphrase: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("Passphrase, when the pack has secrets")
                    .masked(true)
            }),
            selected: None,
            rows: Vec::new(),
            recent_scroll: ScrollHandle::new(),
            next_focus: cx.focus_handle(),
            start_focus: cx.focus_handle(),
            import: false,
            enforce: false,
            remember: false,
            kaged: true,
            warning: None,
            error: None,
            starting: false,
            discovery: None,
            resolution: None,
        }
    }

    /// Opens step 1 on `Open existing project` with `path` filled in.
    pub(super) fn set_existing(&mut self, path: PathBuf, window: &mut Window, cx: &mut App) {
        self.resolution = None;
        self.error = None;
        self.mode = Mode::Existing;
        fill(&self.path, path.display().to_string(), window, cx);
        self.selected = Some(path);
    }

    pub(super) fn close(&mut self, window: &mut Window, cx: &mut App) {
        self.resolution = None;
        self.discovery = None;
        self.starting = false;
        fill(&self.pack_passphrase, "", window, cx);
    }

    fn live_selected(&self) -> Option<u32> {
        let selected = self.selected.as_ref()?;
        self.rows
            .iter()
            .find(|r| r.path.as_ref() == selected)
            .and_then(|r| r.live_pid)
    }

    fn can_continue(&self) -> bool {
        self.kaged || (self.mode == Mode::Existing && self.live_selected().is_some())
    }

    fn existing_path(&self, cx: &App) -> PathBuf {
        self.selected
            .clone()
            .unwrap_or_else(|| PathBuf::from(self.path.read(cx).value().trim()))
    }
}

impl Desktop {
    pub(super) fn start_launcher(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let startup = self.store.prefs.startup;
        let list = &mut self.launcher;
        list.step = Step::Project;
        list.mode = Mode::Temporary;
        list.selected = None;
        list.error = None;
        list.starting = false;
        list.import = false;
        list.enforce = startup.is_some_and(|s| s.enforce_scope);
        list.remember = startup.is_some();
        list.rows.clear();
        for input in [&list.path, &list.pack, &list.pack_passphrase] {
            fill(input, "", window, cx);
        }
        list.next_focus.focus(window, cx);
        self.refresh(cx);
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        let recent = self.store.prefs.recent.clone();
        let job = self.runtime.spawn_blocking(move || {
            let kaged = find_kaged().is_some();
            project::discover(kage_rpc::paths::user_index_dir().as_deref())
                .map(|running| (rows(recent, running), kaged))
        });
        self.launcher.discovery = Some(cx.spawn(async move |this, cx| {
            let result = job.await.map_err(std::io::Error::other).and_then(|r| r);
            let _ = this.update(cx, |app, cx| {
                match result {
                    Ok((rows, kaged)) => {
                        app.launcher.rows = rows;
                        app.launcher.kaged = kaged;
                        app.launcher.warning = None;
                    }
                    Err(e) => {
                        app.launcher.warning = Some(format!("Could not read project list: {e}"))
                    }
                }
                cx.notify();
            });
        }));
    }

    /// Step 1 → step 2: validates the choice without creating anything.
    fn next(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let list = &self.launcher;
        if !list.can_continue() {
            return;
        }
        let mode = list.mode;
        let name = list.name.read(cx).value().to_string();
        let folder = PathBuf::from(list.folder.read(cx).value().trim());
        let existing = list.existing_path(cx);
        let job = self.runtime.spawn_blocking(move || match mode {
            Mode::Temporary => Ok(()),
            Mode::New => project::check_new(&folder, &name).map(drop),
            Mode::Existing => project::open_existing(&existing).map(drop),
        });
        self.launcher.resolution = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await.map_err(std::io::Error::other).and_then(|r| r);
            let _ = this.update_in(cx, |app, window, cx| {
                match result {
                    Ok(()) => {
                        app.launcher.error = None;
                        app.launcher.step = Step::Configuration;
                        app.launcher.start_focus.focus(window, cx);
                    }
                    Err(e) => app.launcher.error = Some(e.to_string()),
                }
                cx.notify();
            });
        }));
    }

    /// `Start Kage`: creates or opens the project, starts its daemon and connects.
    fn start_project(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let list = &self.launcher;
        if list.starting {
            return;
        }
        let mode = list.mode;
        let temporary = mode == Mode::Temporary;
        let import = list
            .import
            .then(|| PathBuf::from(list.pack.read(cx).value().trim()));
        let enforce = list.enforce;
        let passphrase = Some(list.pack_passphrase.read(cx).value().to_string())
            .filter(|p| !p.is_empty() && list.import);
        if !list.import {
            self.store.prefs.startup = list.remember.then_some(StartupChoice {
                enforce_scope: enforce,
            });
            self.store.queue();
        }
        let name = list.name.read(cx).value().to_string();
        let folder = PathBuf::from(list.folder.read(cx).value().trim());
        let existing = list.existing_path(cx);
        let pack = import.clone();
        let job = self.runtime.spawn(async move {
            let data = tokio::task::spawn_blocking(move || {
                if let Some(pack) = &pack {
                    check_pack(pack)?;
                }
                match mode {
                    Mode::Temporary => project::create_temporary(),
                    Mode::New => project::new_project(&folder, &name),
                    Mode::Existing => project::open_existing(&existing),
                }
                .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())??;
            match daemon::ensure(data.clone(), temporary).await {
                Ok(()) => Ok(data),
                Err(e) => {
                    if temporary {
                        daemon::close_temporary(data).await;
                    }
                    Err(e)
                }
            }
        });
        self.launcher.starting = true;
        self.launcher.error = None;
        let mut job = Abandon {
            job: Some(job),
            temporary,
            runtime: self.runtime.clone(),
        };
        self.launcher.resolution = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.wait().await;
            let _ = this.update_in(cx, |app, window, cx| {
                app.launcher.starting = false;
                match result {
                    Ok(data) => {
                        app.pending = (import.is_some() || enforce).then(|| StartupPlan {
                            data: data.clone(),
                            import,
                            passphrase,
                            enforce,
                        });
                        if !temporary {
                            app.store.prefs.remember(&data);
                            app.store.queue();
                        }
                        app.connect(data, temporary, window, cx);
                    }
                    Err(e) => app.launcher.error = Some(e),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn labeled(&self, label: &'static str, field: impl IntoElement) -> Div {
        h_flex()
            .gap_2()
            .child(div().w(rems(5.5)).flex_none().text_right().child(label))
            .child(div().flex_1().min_w_0().child(field))
    }

    fn launcher_heading(&self, title: &'static str, cx: &App) -> Div {
        h_flex()
            .flex_none()
            .gap_3()
            .mb(cx.theme().spacing_tokens().lg)
            .child(self.brand.mark(true))
            .child(
                div()
                    .text_2xl()
                    .line_height(relative(1.25))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title),
            )
    }

    fn error_line(&self, mode: Mode, cx: &App) -> Option<Div> {
        let list = &self.launcher;
        (list.mode == mode)
            .then(|| list.error.clone())
            .flatten()
            .map(|e| self.labeled("", div().text_color(cx.theme().danger).child(e)))
    }

    fn select_mode(&mut self, mode: Mode, cx: &mut Context<Self>) {
        if self.launcher.mode != mode {
            self.launcher.mode = mode;
            self.launcher.error = None;
            self.launcher.resolution = None;
        }
        cx.notify();
    }

    fn select_recent(
        &mut self,
        path: &Path,
        advance: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let list = &mut self.launcher;
        // Discovery can replace the list between drawing a row and activating it.
        let Some(index) = list.rows.iter().position(|row| row.path.as_ref() == path) else {
            return;
        };
        if list.mode != Mode::Existing || list.selected.as_deref() != Some(path) {
            list.set_existing(path.to_path_buf(), window, cx);
            list.recent_scroll.scroll_to_item(index);
            cx.notify();
        }
        if advance {
            self.next(window, cx);
        }
    }

    fn recent_projects(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let list = &self.launcher;
        if list.rows.is_empty() {
            return v_flex()
                .min_h(self.metrics.control)
                .justify_center()
                .text_color(t.muted_foreground)
                .child("No recent projects. Choose a folder below.");
        }
        let rows = list.rows.iter().enumerate().map(|(i, row)| {
            let selected =
                list.mode == Mode::Existing && list.selected.as_deref() == Some(row.path.as_ref());
            let full = row.full.clone();
            let path = row.path.clone();
            let select = cx.listener(move |app, _: &ClickEvent, window, cx| {
                app.select_recent(&path, false, window, cx);
            });
            let path = row.path.clone();
            base::Radio::new(path.clone())
                .accessibility_label(full.clone())
                .set_position(i + 1, list.rows.len())
                .checked(selected)
                .flex()
                .flex_none()
                .items_center()
                .gap_3()
                .px_3()
                .py_2()
                .rounded(t.radius)
                .border_1()
                .border_color(transparent_black())
                .focus_visible(|r| r.border_color(t.ring))
                .when(selected, |r| r.bg(t.list_active))
                .when(!selected, |r| r.hover(|r| r.bg(t.list_hover)))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(
                            div()
                                .truncate()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(row.name.clone()),
                        )
                        .child(
                            div()
                                .truncate()
                                .text_sm()
                                .text_color(t.muted_foreground)
                                .child(full.clone()),
                        ),
                )
                .child(
                    div()
                        .flex_none()
                        .whitespace_nowrap()
                        .text_color(t.muted_foreground)
                        .child(row.date.clone()),
                )
                .tooltip(move |window, cx| Tooltip::new(full.clone()).build(window, cx))
                .on_change(move |_, event, window, cx| select(event, window, cx))
                .on_click(cx.listener(move |app, e: &ClickEvent, window, cx| {
                    if e.click_count() >= 2
                        || matches!(e, ClickEvent::Keyboard(k) if k.button == KeyboardButton::Enter)
                    {
                        app.select_recent(&path, true, window, cx);
                    }
                }))
        });
        v_flex()
            .flex_1()
            .min_h_0()
            .child(
                h_flex()
                    .flex_none()
                    .justify_between()
                    .px_3()
                    .py_1()
                    .text_color(t.muted_foreground)
                    .child("Recent projects")
                    .child("Last opened"),
            )
            .child(
                RadioGroup::new("recent")
                    .aria_label("Recent projects")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&list.recent_scroll)
                    .children(rows),
            )
    }

    fn launcher_footer(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let space = t.spacing_tokens();
        h_flex()
            .mt(space.lg)
            .pt(space.md)
            .border_t_1()
            .border_color(t.border)
            .flex_none()
            .justify_end()
            .gap_2()
            .when(self.launcher.step == Step::Project, |el| {
                let status = if self.launcher.kaged {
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
                el.child(div().flex_1().min_w_0().child(status))
            })
            .child(
                self.button("cancel", "Cancel")
                    .min_w(rems(6.))
                    .min_h(rems(2.))
                    .on_click(cx.listener(|app, _, w, cx| app.dismiss(w, cx))),
            )
    }

    fn project_step(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let list = &self.launcher;
        let space = t.spacing_tokens();
        let divider = || div().flex_none().h(px(1.)).my(space.lg).bg(t.border);
        let section = |radio: Radio, body: Div| {
            h_flex()
                .items_start()
                .gap_4()
                .child(
                    h_flex()
                        .w(rems(14.))
                        .min_h(self.metrics.control)
                        .flex_none()
                        .child(radio),
                )
                .child(body.flex_1().min_w_0())
        };
        let mode_radio = |id: &'static str, label: &'static str, mode: Mode| {
            Radio::new(id)
                .label(label)
                .text_base()
                .font_weight(FontWeight::SEMIBOLD)
                .checked(list.mode == mode)
                .on_change(cx.listener(move |app, _, _, cx| app.select_mode(mode, cx)))
                .on_key_down(cx.listener(move |app, e: &KeyDownEvent, window, cx| {
                    if e.keystroke.key == "enter" && !e.keystroke.modifiers.modified() {
                        cx.stop_propagation();
                        window.prevent_default();
                        if !e.is_held {
                            app.select_mode(mode, cx);
                            app.next(window, cx);
                        }
                    }
                }))
        };
        let temporary = section(
            mode_radio("temporary", "Temporary project", Mode::Temporary),
            v_flex()
                .min_h(self.metrics.control)
                .justify_center()
                .child(widgets::help_text(
                    "temporary-help",
                    "Temporary project",
                    "Deleted when you close the project or quit Kage.",
                )),
        );
        let name = list.name.read(cx).value();
        let folder = list.folder.read(cx).value();
        let (name, folder) = (name.trim(), folder.trim());
        let choose_folder = self
            .button("choose-folder", "Choose…")
            .accessibility_label("Choose parent folder")
            .min_w(rems(7.))
            .min_h(rems(2.))
            .on_click(cx.listener(|app, _, w, cx| {
                app.launcher.mode = Mode::New;
                app.pick(true, w, cx, pick_error, |app, path, w, cx| {
                    app.launcher.mode = Mode::New;
                    app.launcher.error = None;
                    fill(&app.launcher.folder, path.display().to_string(), w, cx);
                    cx.notify();
                });
            }));
        let new = section(
            mode_radio("new", "New project on disk", Mode::New),
            v_flex()
                .gap_2()
                .child(self.labeled("Name", self.input(&list.name, "Project name")))
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().min_w_0().child(
                            self.labeled("Folder", self.input(&list.folder, "Parent folder")),
                        ))
                        .child(choose_folder),
                )
                .when(!name.is_empty() && !folder.is_empty(), |el| {
                    el.child(
                        self.labeled(
                            "",
                            div()
                                .truncate()
                                .text_color(t.muted_foreground)
                                .child(format!(
                                    "Data directory: {}",
                                    Path::new(folder).join(name).display()
                                )),
                        ),
                    )
                })
                .children(self.error_line(Mode::New, cx)),
        );
        let choose_path = self
            .button("choose-path", "Choose…")
            .accessibility_label("Choose existing project")
            .min_w(rems(7.))
            .min_h(rems(2.))
            .on_click(cx.listener(|app, _, w, cx| {
                app.launcher.mode = Mode::Existing;
                app.pick(true, w, cx, pick_error, |app, path, w, cx| {
                    app.launcher.set_existing(path, w, cx);
                    app.launcher.selected = None;
                    cx.notify();
                });
            }));
        let existing =
            section(
                mode_radio("existing", "Open existing project", Mode::Existing),
                v_flex()
                    .h_full()
                    .min_h_0()
                    .gap_2()
                    .child(self.recent_projects(cx))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1().min_w_0().child(
                                self.labeled("Path", self.input(&list.path, "Project path")),
                            ))
                            .child(choose_path),
                    )
                    .when_some(
                        list.live_selected().filter(|_| list.mode == Mode::Existing),
                        |el, pid| {
                            el.child(self.labeled(
                                "",
                                div().text_color(t.success).child(format!(
                                    "Kage will use the running kaged session (PID {pid})."
                                )),
                            ))
                        },
                    )
                    .children(self.error_line(Mode::Existing, cx))
                    .when_some(list.warning.clone(), |el, w| {
                        el.child(self.labeled("", div().text_color(t.warning).child(w)))
                    }),
            )
            .flex_1()
            .min_h_0();
        v_flex()
            .size_full()
            .px(space.xl)
            .py(space.lg)
            .child(self.launcher_heading("Choose a project", cx))
            .child(
                RadioGroup::new("project-mode")
                    .aria_label("Project type")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .child(temporary)
                    .child(divider())
                    .child(new)
                    .child(divider())
                    .child(existing),
            )
            .child(
                self.launcher_footer(cx).child(
                    self.button("next", "Next")
                        .min_w(rems(6.))
                        .min_h(rems(2.))
                        .primary()
                        .track_focus(&list.next_focus)
                        .disabled(!list.can_continue())
                        .on_click(cx.listener(|app, _, w, cx| app.next(w, cx))),
                ),
            )
    }

    fn configuration_step(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let list = &self.launcher;
        let space = t.spacing_tokens();
        let choose_pack = self
            .button("choose-pack", "Choose file…")
            .min_w(rems(7.))
            .min_h(rems(2.))
            .on_click(cx.listener(|app, _, w, cx| {
                app.pick(false, w, cx, pick_error, |app, path, w, cx| {
                    app.launcher.import = true;
                    app.launcher.error = None;
                    fill(&app.launcher.pack, path.display().to_string(), w, cx);
                    cx.notify();
                });
            }));
        v_flex()
            .size_full()
            .px(space.xl)
            .py(space.lg)
            .child(self.launcher_heading("Session configuration", cx))
            .child(
                radio::RadioGroup::vertical("configuration")
                    .flex_none()
                    .selected_index(Some(usize::from(list.import)))
                    .child(
                        Radio::new("project-settings")
                            .text_base()
                            .label("Use project settings from kage.toml and scope.toml"),
                    )
                    .child(
                        Radio::new("import")
                            .text_base()
                            .label("Import traffic, issues and scope rules from a .kpack file"),
                    )
                    .on_change(cx.listener(|app, index: &usize, window, cx| {
                        app.launcher.import = *index == 1;
                        if !app.launcher.import {
                            fill(&app.launcher.pack_passphrase, "", window, cx);
                        }
                        app.launcher.error = None;
                        cx.notify();
                    })),
            )
            .child(
                h_flex()
                    .mt(space.md)
                    .gap_2()
                    .child(div().flex_1().min_w_0().child(self.labeled(
                        "File",
                        self.input(&list.pack, "Pack file").disabled(!list.import),
                    )))
                    .child(choose_pack),
            )
            .when(list.import, |el| {
                el.child(
                    div().mt(space.sm).child(
                        self.labeled(
                            "Passphrase",
                            self.input(&list.pack_passphrase, "Pack passphrase")
                                .mask_toggle(),
                        ),
                    ),
                )
            })
            .child(div().flex_none().h(px(1.)).my(space.lg).bg(t.border))
            .child(
                v_flex()
                    .gap_3()
                    .child(
                        Checkbox::new("enforce")
                            .text_base()
                            .label("Enforce target scope immediately")
                            .checked(list.enforce)
                            .on_click(cx.listener(|app, checked: &bool, _, cx| {
                                app.launcher.enforce = *checked;
                                cx.notify();
                            })),
                    )
                    .child(
                        Checkbox::new("remember")
                            .text_base()
                            .label("Remember these choices for future launches")
                            .checked(list.remember && !list.import)
                            .disabled(list.import)
                            .on_click(cx.listener(|app, checked: &bool, _, cx| {
                                app.launcher.remember = *checked;
                                cx.notify();
                            })),
                    ),
            )
            .when_some(list.error.clone(), |el, e| {
                el.child(div().mt_3().text_color(t.danger).child(e))
            })
            .child(div().flex_1())
            .child(
                self.launcher_footer(cx)
                    .child(
                        self.button("back", "Back")
                            .min_w(rems(6.))
                            .min_h(rems(2.))
                            .disabled(list.starting)
                            .on_click(cx.listener(|app, _, window, cx| {
                                app.launcher.step = Step::Project;
                                app.launcher.error = None;
                                app.launcher.next_focus.focus(window, cx);
                                cx.notify();
                            })),
                    )
                    .child(
                        self.button(
                            "start",
                            if list.starting {
                                "Starting…"
                            } else {
                                "Start Kage"
                            },
                        )
                        .min_w(rems(7.))
                        .min_h(rems(2.))
                        .primary()
                        .track_focus(&list.start_focus)
                        .disabled(list.starting)
                        .on_click(cx.listener(|app, _, w, cx| app.start_project(w, cx))),
                    ),
            )
    }

    pub(super) fn launcher(&self, cx: &Context<Self>) -> Div {
        match self.launcher.step {
            Step::Project => self.project_step(cx),
            Step::Configuration => self.configuration_step(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Desktop, Mode, Recent, Startup, Step, Store, check_pack, project, rows};
    use gpui_kit::{
        AppContext, InputEvent, KeyUpEvent, Keystroke, TestAppContext, WindowOptions, px, size,
        test::{TestEventExt, TestWindowExt},
    };

    #[test]
    fn rows_merge_recent_and_running_newest_first() {
        let dir = project::Fixture::new("rows");
        for p in ["a", "b", "c"] {
            std::fs::create_dir(dir.0.join(p)).unwrap();
        }
        let recent = vec![
            Recent {
                path: dir.0.join("a"),
                opened_at: 10,
            },
            Recent {
                path: dir.0.join("gone"),
                opened_at: 30,
            },
            Recent {
                path: dir.0.join("b"),
                opened_at: 20,
            },
        ];
        let got = rows(recent, vec![dir.0.join("a"), dir.0.join("c")]);
        let paths: Vec<_> = got.iter().map(|r| r.path.as_ref()).collect();
        assert_eq!(paths, [dir.0.join("b"), dir.0.join("a"), dir.0.join("c")]);
        assert!(got.iter().all(|r| r.live_pid.is_none()), "no daemon runs");
        assert!(
            check_pack(&dir.0.join("a")).is_err(),
            "a directory is no pack"
        );
    }

    #[gpui_kit::test]
    async fn launcher_keyboard_selection_and_back_navigation(cx: &mut TestAppContext) {
        let dir = project::Fixture::new("recent-focus");
        let paths = [dir.0.join("a"), dir.0.join("b")];
        for path in &paths {
            std::fs::create_dir(path).unwrap();
        }
        let projects = rows(Vec::new(), paths.to_vec());
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let handle = runtime.handle().clone();
        cx.update(gpui_kit::init);
        let (window, desktop) = cx
            .update(|cx| {
                cx.set_reduce_motion(true);
                gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
                    cx.new(|cx| {
                        let startup = Startup {
                            store: Store::load(None),
                            custom: None,
                            project: None,
                        };
                        let mut app = Desktop::new(handle, startup, window, cx);
                        app.launcher.discovery = None;
                        app.launcher.rows = projects;
                        app.launcher.step = Step::Configuration;
                        app.launcher.start_focus.focus(window, cx);
                        app
                    })
                })
            })
            .await
            .unwrap();
        cx.simulate_window_resize(window, size(px(900.), px(600.)));
        cx.update_window(window, |_, window, cx| {
            window.render_frame(cx);
            window.press("tab", cx);
            assert_eq!(window.find("project-settings").focused(), Some(true));
            window.press("down", cx);
            assert!(desktop.read(cx).launcher.import);
            assert_eq!(window.find("remember").disabled(), Some(true));
            window.press("up", cx);
            assert!(!desktop.read(cx).launcher.import);
            window.click("back", cx);
            assert_eq!(window.find("next").focused(), Some(true));
            window.press("tab", cx);
            assert_eq!(window.find("temporary").focused(), Some(true));
            window.press("down", cx);
            assert!(desktop.read(cx).launcher.mode == Mode::New);
            window.press("down", cx);
            assert_eq!(window.find("existing").selected(), Some(true));
            window.press("tab", cx);
            let [first, second] = paths
                .each_ref()
                .map(|p| std::sync::Arc::<std::path::Path>::from(p.as_path()));
            assert_eq!(window.find(first.clone()).focused(), Some(true));
            window.key_down("space", false, cx);
            // Release against the displayed frame, before the refreshed order is painted.
            desktop.update(cx, |app, _| app.launcher.rows.reverse());
            let release = KeyUpEvent {
                keystroke: Keystroke::parse("space").unwrap(),
            };
            window.dispatch_event(release.to_platform_input(), cx);
            window.render_frame(cx);
            assert_eq!(desktop.read(cx).launcher.existing_path(cx), paths[0]);
            assert_eq!(window.find(first.clone()).selected(), Some(true));
            window.press("down", cx);
            assert_eq!(window.find(second.clone()).focused(), Some(true));
            assert_eq!(window.find(second).selected(), Some(true));
            assert_eq!(window.find(first.clone()).selected(), Some(false));
            let list = &desktop.read(cx).launcher;
            assert!(list.mode == Mode::Existing);
            assert_eq!(list.existing_path(cx), paths[1]);
            assert_eq!(
                list.path.read(cx).value().as_ref(),
                paths[1].to_str().unwrap()
            );
            window.click(first, cx);
            assert_eq!(desktop.read(cx).launcher.existing_path(cx), paths[0]);
        })
        .unwrap();
    }
}

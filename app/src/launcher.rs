use super::*;
use gpui::component::checkbox::Checkbox;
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
    pub enforce: bool,
}

pub(super) struct Row {
    pub path: PathBuf,
    pub opened_at: i64,
    pub live_pid: Option<u32>,
}

pub(super) struct Launcher {
    pub mode: Mode,
    pub step: Step,
    name: Entity<InputState>,
    folder: Entity<InputState>,
    path: Entity<InputState>,
    pack: Entity<InputState>,
    selected: Option<PathBuf>,
    rows: Vec<Row>,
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
        if out.iter().any(|r| r.path == entry.path) || !entry.path.is_dir() {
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
            path: entry.path,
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
            selected: None,
            rows: Vec::new(),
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

    pub(super) fn close(&mut self) {
        self.resolution = None;
        self.discovery = None;
        self.starting = false;
    }

    fn live_selected(&self) -> Option<u32> {
        let selected = self.selected.as_ref()?;
        self.rows
            .iter()
            .find(|r| &r.path == selected)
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
        for input in [&list.path, &list.pack] {
            fill(input, "", window, cx);
        }
        self.modal.focus(window, cx);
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
                        app.modal.focus(window, cx);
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
                        app.pending = Some(StartupPlan {
                            data: data.clone(),
                            import,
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

    fn radio(&self, id: &'static str, label: &'static str, active: bool, cx: &App) -> Button {
        let t = cx.theme();
        Button::new(id)
            .ghost()
            .small()
            .px(px(2.))
            .accessibility_label(label)
            .child(
                h_flex()
                    .gap(px(10.))
                    .child(
                        div()
                            .flex()
                            .flex_none()
                            .items_center()
                            .justify_center()
                            .size(px(15.))
                            .rounded_full()
                            .border(px(1.5))
                            .border_color(if active { t.ring } else { t.input })
                            .when(active, |el| {
                                el.child(div().size(px(8.)).rounded_full().bg(t.ring))
                            }),
                    )
                    .child(
                        div()
                            .text_size(t.font_size)
                            .font_weight(FontWeight::BOLD)
                            .child(label),
                    ),
            )
    }

    fn labeled(&self, label: &'static str, field: impl IntoElement) -> Div {
        h_flex()
            .gap(px(5.))
            .child(div().w(px(56.)).flex_none().text_right().child(label))
            .child(div().flex_1().min_w_0().child(field))
    }

    fn header(&self, text: &'static str, cx: &App) -> Div {
        let t = cx.theme();
        let welcome = h_flex()
            .gap(px(11.))
            .flex_1()
            .min_w_0()
            .child(
                div()
                    .size(px(20.))
                    .flex_none()
                    .rounded_full()
                    .border(px(1.5))
                    .border_color(t.foreground)
                    .text_center()
                    .line_height(px(17.))
                    .font_weight(FontWeight::BOLD)
                    .child("?"),
            )
            .child(div().flex_1().child(text));
        let wordmark = h_flex()
            .items_start()
            .gap(px(7.))
            .mr(px(8.))
            .child(self.brand.mark(true))
            .child(
                v_flex()
                    .child(
                        div()
                            .typeset(DISPLAY)
                            .font_weight(FontWeight::MEDIUM)
                            .child("KAGE"),
                    )
                    .child(
                        div()
                            .typeset(TITLE1)
                            .font_weight(FontWeight::LIGHT)
                            .child("Proxy"),
                    ),
            );
        h_flex()
            .justify_between()
            .items_start()
            .h(px(76.))
            .flex_none()
            .child(welcome)
            .child(wordmark)
    }

    fn error_line(&self, mode: Mode, cx: &App) -> Option<Div> {
        let list = &self.launcher;
        (list.mode == mode)
            .then(|| list.error.clone())
            .flatten()
            .map(|e| div().ml(px(61.)).text_color(cx.theme().danger).child(e))
    }

    fn select_mode(&mut self, mode: Mode, cx: &mut Context<Self>) {
        if self.launcher.mode != mode {
            self.launcher.mode = mode;
            self.launcher.error = None;
            self.launcher.resolution = None;
        }
        cx.notify();
    }

    fn project_step(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let list = &self.launcher;
        let divider = || div().flex_none().h(px(1.)).my(px(12.)).bg(t.border);
        let section = |radio: Button, body: Div| {
            h_flex()
                .items_start()
                .child(h_flex().w(px(250.)).flex_none().child(radio))
                .child(body.flex_1().min_w_0())
        };
        let mode_radio = |id: &'static str, label: &'static str, mode: Mode| {
            self.radio(id, label, list.mode == mode, cx)
                .on_click(cx.listener(move |app, _, _, cx| app.select_mode(mode, cx)))
        };
        let temporary = section(
            mode_radio("temporary", "Temporary project", Mode::Temporary),
            v_flex().pt(px(5.)).child(
                div()
                    .text_color(t.muted_foreground)
                    .child("Scratch data directory, deleted when you close the project or quit."),
            ),
        );
        let name = list.name.read(cx).value().trim().to_owned();
        let folder = list.folder.read(cx).value().trim().to_owned();
        let choose_folder = self
            .button("choose-folder", "Choose…")
            .w(px(122.))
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
                .child(self.labeled("Name:", self.input(&list.name, "Project name")))
                .child(
                    h_flex()
                        .gap(px(5.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(self.labeled("Folder:", self.input(&list.folder, "Folder"))),
                        )
                        .child(choose_folder),
                )
                .when(!name.is_empty() && !folder.is_empty(), |el| {
                    el.child(
                        div()
                            .ml(px(61.))
                            .truncate()
                            .text_color(t.muted_foreground)
                            .child(format!(
                                "Data directory: {}",
                                Path::new(&folder).join(&name).display()
                            )),
                    )
                })
                .children(self.error_line(Mode::New, cx)),
        );
        let hover = t.list_hover;
        let table_rows = list.rows.iter().enumerate().map(|(i, row)| {
            let selected = list.mode == Mode::Existing && list.selected.as_ref() == Some(&row.path);
            let full = row.path.display().to_string();
            h_flex()
                .id(("project", i))
                .flex_none()
                .h(self.metrics.row)
                .when(i % 2 == 1, |r| r.bg(t.table_even))
                .cursor_pointer()
                .when(selected, |r| r.bg(t.list_active))
                .when(!selected, |r| r.hover(move |r| r.bg(hover)))
                .child(
                    div()
                        .w(px(150.))
                        .flex_none()
                        .px(px(8.))
                        .truncate()
                        .child(project::display_name(&row.path)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .px(px(6.))
                        .child(full.clone()),
                )
                .child(
                    div()
                        .w(px(120.))
                        .flex_none()
                        .px(px(6.))
                        .child(events::local_time(row.opened_at, "%b %-d, %Y")),
                )
                .tooltip(move |window, cx| Tooltip::new(full.clone()).build(window, cx))
                .on_click(cx.listener(move |app, e: &ClickEvent, window, cx| {
                    let Some(path) = app.launcher.rows.get(i).map(|r| r.path.clone()) else {
                        return;
                    };
                    app.launcher.set_existing(path, window, cx);
                    if e.click_count() >= 2 {
                        app.next(window, cx);
                    }
                    cx.notify();
                }))
        });
        let head = |label: &'static str| {
            div()
                .px(px(6.))
                .border_r_1()
                .border_color(t.input)
                .child(label)
        };
        let table = v_flex()
            .flex_1()
            .min_h(px(90.))
            .bg(t.background)
            .border_1()
            .border_color(t.border)
            .child(
                h_flex()
                    .h(px(26.))
                    .flex_none()
                    .bg(t.table_head)
                    .child(head("Name").w(px(150.)).flex_none().px(px(8.)))
                    .child(head("Path").flex_1())
                    .child(
                        div()
                            .w(px(120.))
                            .flex_none()
                            .px(px(6.))
                            .child("Last Opened ⌄"),
                    ),
            )
            .when(list.rows.is_empty(), |el| {
                el.child(
                    div()
                        .p_3()
                        .text_color(t.muted_foreground)
                        .child("No recent projects. Choose a project directory."),
                )
            })
            .child(
                v_flex()
                    .id("recent")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .children(table_rows),
            );
        let choose_path = self
            .button("choose-path", "Choose…")
            .w(px(122.))
            .on_click(cx.listener(|app, _, w, cx| {
                app.launcher.mode = Mode::Existing;
                app.pick(true, w, cx, pick_error, |app, path, w, cx| {
                    app.launcher.set_existing(path, w, cx);
                    app.launcher.selected = None;
                    cx.notify();
                });
            }));
        let existing = section(
            mode_radio("existing", "Open existing project", Mode::Existing),
            v_flex()
                .h_full()
                .min_h_0()
                .gap(px(6.))
                .child(table)
                .child(
                    h_flex()
                        .gap(px(5.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(self.labeled("Path:", self.input(&list.path, "Path"))),
                        )
                        .child(choose_path),
                )
                .when_some(
                    list.live_selected().filter(|_| list.mode == Mode::Existing),
                    |el, pid| {
                        el.child(div().ml(px(61.)).text_color(t.success).child(format!(
                            "Live kaged session detected (PID {pid}) — attaching without restarting."
                        )))
                    },
                )
                .children(self.error_line(Mode::Existing, cx))
                .when_some(list.warning.clone(), |el, w| {
                    el.child(div().ml(px(61.)).text_color(t.warning).child(w))
                }),
        )
        .flex_1()
        .min_h_0();
        let kaged = if list.kaged {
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
        v_flex()
            .size_full()
            .p(px(15.))
            .child(self.header(
                "Welcome to Kage Proxy. Choose a project directory or start a temporary project.",
                cx,
            ))
            .child(temporary)
            .child(divider())
            .child(new)
            .child(divider())
            .child(existing)
            .child(
                h_flex()
                    .mt(px(16.))
                    .flex_none()
                    .gap(px(10.))
                    .child(div().flex_1().min_w_0().truncate().child(kaged))
                    .child(
                        self.button("cancel", "Cancel")
                            .w(px(84.))
                            .on_click(cx.listener(|app, _, w, cx| app.dismiss(w, cx))),
                    )
                    .child(
                        self.button("next", "Next")
                            .min_w(px(84.))
                            .primary()
                            .disabled(!list.can_continue())
                            .on_click(cx.listener(|app, _, w, cx| app.next(w, cx))),
                    ),
            )
    }

    fn configuration_step(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let list = &self.launcher;
        let divider = || div().flex_none().h(px(1.)).my(px(14.)).bg(t.border);
        let choose_pack = self
            .button("choose-pack", "Choose file…")
            .w(px(122.))
            .on_click(cx.listener(|app, _, w, cx| {
                app.launcher.import = true;
                app.pick(false, w, cx, pick_error, |app, path, w, cx| {
                    app.launcher.import = true;
                    app.launcher.error = None;
                    fill(&app.launcher.pack, path.display().to_string(), w, cx);
                    cx.notify();
                });
            }));
        let set_import = |import: bool| {
            cx.listener(move |app: &mut Self, _: &ClickEvent, _, cx| {
                app.launcher.import = import;
                app.launcher.error = None;
                cx.notify();
            })
        };
        v_flex()
            .size_full()
            .p(px(15.))
            .child(self.header("Select the startup configuration for this project.", cx))
            .child(
                h_flex().child(
                    self.radio(
                        "project-settings",
                        "Use project settings saved in kage.toml & scope.toml",
                        !list.import,
                        cx,
                    )
                    .on_click(set_import(false)),
                ),
            )
            .child(
                h_flex()
                    .mt(px(10.))
                    .items_start()
                    .child(
                        h_flex().w(px(360.)).flex_none().child(
                            self.radio(
                                "import",
                                "Import a .kpack (traffic, issues, scope rules)",
                                list.import,
                                cx,
                            )
                            .on_click(set_import(true)),
                        ),
                    )
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(5.))
                            .child(
                                div().flex_1().min_w_0().child(
                                    self.labeled("File:", self.input(&list.pack, "Pack file")),
                                ),
                            )
                            .child(choose_pack),
                    ),
            )
            .child(divider())
            .child(
                v_flex()
                    .gap_3()
                    .pl(px(4.))
                    .child(
                        Checkbox::new("enforce")
                            .label("Enforce target scope immediately (scope.enforce = on)")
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
            .child(div().flex_1())
            .when_some(list.error.clone(), |el, e| {
                el.child(div().mb_2().text_color(t.danger).child(e))
            })
            .child(
                h_flex()
                    .flex_none()
                    .justify_end()
                    .gap(px(10.))
                    .child(
                        self.button("cancel", "Cancel")
                            .w(px(84.))
                            .on_click(cx.listener(|app, _, w, cx| app.dismiss(w, cx))),
                    )
                    .child(
                        self.button("back", "Back")
                            .w(px(84.))
                            .disabled(list.starting)
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.launcher.step = Step::Project;
                                app.launcher.error = None;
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
                        .min_w(px(100.))
                        .primary()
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
    use super::{Recent, check_pack, project, rows};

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
        let paths: Vec<_> = got.iter().map(|r| r.path.clone()).collect();
        assert_eq!(paths, [dir.0.join("b"), dir.0.join("a"), dir.0.join("c")]);
        assert!(got.iter().all(|r| r.live_pid.is_none()), "no daemon runs");
        assert!(
            check_pack(&dir.0.join("a")).is_err(),
            "a directory is no pack"
        );
    }
}

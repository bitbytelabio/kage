use super::*;

pub(super) struct Launcher {
    input: Entity<InputState>,
    selected: Option<PathBuf>,
    registered: bool,
    projects: Vec<PathBuf>,
    warning: Option<String>,
    pub error: Option<String>,
    discovery: Option<Task<()>>,
    resolution: Option<Task<()>>,
}

impl Launcher {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Desktop>) -> Self {
        let input = field("Existing data directory", window, cx);
        cx.subscribe_in(&input, window, |app, _, e: &InputEvent, window, cx| {
            if app.overlay != Some(Overlay::Launcher) {
                return;
            }
            match e {
                InputEvent::PressEnter { .. } => app.resolve(window, cx),
                InputEvent::Change => {
                    app.launcher.registered = false;
                    app.launcher.selected = None;
                    app.launcher.resolution = None;
                    app.launcher.error = None;
                    cx.notify();
                }
                _ => (),
            }
        })
        .detach();
        Self {
            input,
            selected: None,
            registered: false,
            projects: Vec::new(),
            warning: None,
            error: None,
            discovery: None,
            resolution: None,
        }
    }

    pub(super) fn set_path(&mut self, path: PathBuf, window: &mut Window, cx: &mut App) {
        self.resolution = None;
        self.error = None;
        fill(&self.input, path.display().to_string(), window, cx);
        self.selected = Some(path);
        self.input.focus_handle(cx).focus(window, cx);
    }

    pub(super) fn close(&mut self) {
        self.resolution = None;
        self.discovery = None;
    }
}

impl Desktop {
    pub(super) fn start_launcher(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.launcher.selected = None;
        self.launcher.registered = false;
        self.launcher.error = None;
        self.launcher.projects.clear();
        fill(&self.launcher.input, "", window, cx);
        self.launcher.input.focus_handle(cx).focus(window, cx);
        self.refresh(cx);
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        let job = self
            .runtime
            .spawn_blocking(|| project::discover(kage_rpc::paths::user_index_dir().as_deref()));
        self.launcher.discovery = Some(cx.spawn(async move |this, cx| {
            let result = job.await.map_err(std::io::Error::other).and_then(|r| r);
            let _ = this.update(cx, |app, cx| {
                match result {
                    Ok(paths) => {
                        app.launcher.projects = paths;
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

    fn resolve(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.launcher.registered && self.launcher.selected.is_none() {
            self.launcher.error = Some("Select a registered project or enter a path.".into());
            cx.notify();
            return;
        }
        let path = self
            .launcher
            .selected
            .clone()
            .unwrap_or_else(|| PathBuf::from(self.launcher.input.read(cx).value().as_ref()));
        let job = self
            .runtime
            .spawn_blocking(move || project::resolve_project(&path));
        self.launcher.resolution = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await.map_err(std::io::Error::other).and_then(|r| r);
            let _ = this.update_in(cx, |app, window, cx| match result {
                Ok(path) => app.connect(path, window, cx),
                Err(e) => {
                    app.launcher.error = Some(format!("Choose an existing directory. {e}"));
                    app.launcher.input.focus_handle(cx).focus(window, cx);
                    cx.notify();
                }
            });
        }));
    }

    pub(super) fn launcher(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let list = &self.launcher;
        let mode = |registered: bool, label: &'static str| {
            let active = registered == list.registered;
            Button::new(label)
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
                .on_click(cx.listener(move |app, _, w, cx| {
                    if app.launcher.registered != registered {
                        app.launcher.registered = registered;
                        app.launcher.selected = None;
                        app.launcher.error = None;
                        app.launcher.resolution = None;
                        fill(&app.launcher.input, "", w, cx);
                    }
                    app.launcher.input.focus_handle(cx).focus(w, cx);
                    cx.notify();
                }))
        };
        let rows = list.projects.iter().enumerate().map(|(i, path)| {
            let selected = list.registered && list.selected.as_ref() == Some(path);
            let hover = t.list_hover;
            let full = path.display().to_string();
            h_flex()
                .id(("project", i))
                .flex_none()
                .h(self.metrics.row)
                .when(i % 2 == 1, |row| row.bg(t.table_even))
                .cursor_pointer()
                .when(selected, |row| row.bg(t.list_active))
                .when(!selected, |row| row.hover(move |r| r.bg(hover)))
                .child(
                    div()
                        .w(px(132.))
                        .px(px(8.))
                        .truncate()
                        .child(project::name(path)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .px(px(6.))
                        .child(full.clone()),
                )
                .tooltip(move |window, cx| Tooltip::new(full.clone()).build(window, cx))
                .on_click(cx.listener(move |app, e: &ClickEvent, window, cx| {
                    let Some(path) = app.launcher.projects.get(i).cloned() else {
                        return;
                    };
                    app.launcher.registered = true;
                    app.launcher.set_path(path, window, cx);
                    if e.click_count() >= 2 {
                        app.resolve(window, cx);
                    }
                    cx.notify();
                }))
        });
        let welcome = h_flex()
            .gap(px(11.))
            .flex_1()
            .min_w_0()
            .child(
                div()
                    .size(px(20.))
                    .rounded_full()
                    .border(px(1.5))
                    .border_color(t.foreground)
                    .text_center()
                    .line_height(px(17.))
                    .font_weight(FontWeight::BOLD)
                    .child("?"),
            )
            .child(div().flex_1().child(
                "Welcome to Kage Desktop. Choose a data directory or open a registered project.",
            ));
        let wordmark = h_flex()
            .items_start()
            .gap(px(7.))
            .mr(px(8.))
            .child(self.brand.mark(self.metrics, true))
            .child(
                v_flex()
                    .child(
                        div()
                            .text_size(px(39.))
                            .line_height(px(40.))
                            .font_weight(FontWeight::MEDIUM)
                            .child("KAGE"),
                    )
                    .child(
                        div()
                            .text_size(px(22.))
                            .line_height(px(26.))
                            .font_weight(FontWeight::LIGHT)
                            .child("Desktop"),
                    ),
            );
        let choose = self
            .button("choose", "Choose…")
            .w(px(122.))
            .on_click(cx.listener(|app, _, w, cx| {
                app.pick(true, w, cx, |app, path, w, cx| {
                    app.launcher.registered = false;
                    app.launcher.set_path(path, w, cx);
                    cx.notify();
                });
            }));
        let path = h_flex()
            .gap(px(5.))
            .child(div().w(px(50.)).text_right().child("Path:"))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(self.input(&list.input, "Path")),
            )
            .child(choose);
        let header = h_flex()
            .h(px(26.))
            .flex_none()
            .bg(t.table_head)
            .child(
                div()
                    .w(px(132.))
                    .px(px(8.))
                    .border_r_1()
                    .border_color(t.input)
                    .child("Name"),
            )
            .child(div().px(px(6.)).child("Data directory"));
        let table = v_flex()
            .flex_1()
            .min_h_0()
            .bg(t.background)
            .border_1()
            .border_color(t.border)
            .child(header)
            .when(list.projects.is_empty(), |el| {
                el.child(
                    div()
                        .p_3()
                        .text_color(t.muted_foreground)
                        .child("No registered projects. Choose a data directory."),
                )
            })
            .child(
                v_flex()
                    .id("registered")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .children(rows),
            );
        let refresh = h_flex()
            .justify_between()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_color(t.warning)
                    .children(list.warning.clone()),
            )
            .child(
                self.button("refresh", "Refresh")
                    .w(px(122.))
                    .on_click(cx.listener(|app, _, _, cx| app.refresh(cx))),
            );
        v_flex()
            .size_full()
            .p(px(15.))
            .child(
                h_flex()
                    .justify_between()
                    .items_start()
                    .h(px(76.))
                    .flex_none()
                    .child(welcome)
                    .child(wordmark),
            )
            .child(
                h_flex()
                    .items_start()
                    .pb(px(18.))
                    .border_b_1()
                    .border_color(t.border)
                    .child(
                        h_flex()
                            .w(px(250.))
                            .child(mode(false, "Open project from disk")),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_2()
                            .child(path)
                            .when_some(list.error.clone(), |el, e| {
                                el.child(div().ml(px(55.)).text_color(t.danger).child(e))
                            }),
                    ),
            )
            .child(
                h_flex()
                    .items_stretch()
                    .pt(px(20.))
                    .flex_1()
                    .min_h_0()
                    .child(
                        h_flex()
                            .items_start()
                            .w(px(305.))
                            .child(mode(true, "Open registered project")),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .gap(px(6.))
                            .child(table)
                            .child(refresh),
                    ),
            )
            .child(
                h_flex()
                    .mt(px(30.))
                    .justify_end()
                    .gap(px(10.))
                    .child(
                        self.button("cancel", "Cancel")
                            .w(px(84.))
                            .on_click(cx.listener(|app, _, w, cx| app.dismiss(w, cx))),
                    )
                    .child(
                        self.button("connect", "Connect")
                            .min_w(px(84.))
                            .primary()
                            .on_click(cx.listener(|app, _, w, cx| app.resolve(w, cx))),
                    ),
            )
    }
}

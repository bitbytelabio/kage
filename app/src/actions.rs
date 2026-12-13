use super::*;
use gpui::component::input;

gpui::actions!(
    kage,
    [
        SwitchProject,
        Reconnect,
        GoDashboard,
        GoTarget,
        GoProxy,
        GoBrowser,
        GoIdentity,
        GoIntruder,
        GoRepeater,
        GoCollaborator,
        GoSequencer,
        GoDecoder,
        GoComparer,
        GoLogger,
        GoOrganizer,
        GoDiscover,
        GoScripts,
        RunScript,
        SendToRepeater,
        SendToIntruder,
        SendRequest,
        ToggleLog,
        ToggleIssues,
        RefreshLive,
        RestartDaemon,
        StopDaemon,
        OpenSettings,
        About,
        Flare,
        Palette,
        Health,
        Dismiss,
        OpenBrowser,
        Hide,
        HideOthers,
        ShowAll,
        Minimize,
        Zoom,
        OpenHelp,
        ReportIssue,
        ImportHar,
        ImportSpec,
        ExportHar,
        ToggleIntercept,
        DetachTool,
        Quit
    ]
);

/// Hosts and issues the palette lists at most.
const PALETTE_DYNAMIC: usize = 500;

/// ⌘1…⌘9 go to the first nine tools of `Tool::ALL` (the Go menu's order): the keystroke and
/// the palette's hint.
const GO_KEYS: [(&str, &str); 9] = [
    ("cmd-1", "⌘1"),
    ("cmd-2", "⌘2"),
    ("cmd-3", "⌘3"),
    ("cmd-4", "⌘4"),
    ("cmd-5", "⌘5"),
    ("cmd-6", "⌘6"),
    ("cmd-7", "⌘7"),
    ("cmd-8", "⌘8"),
    ("cmd-9", "⌘9"),
];

/// The Go menu's action that shows `tool`.
fn go_action(tool: Tool) -> Box<dyn Action> {
    match tool {
        Tool::Dashboard => Box::new(GoDashboard),
        Tool::Target => Box::new(GoTarget),
        Tool::Proxy => Box::new(GoProxy),
        Tool::Browser => Box::new(GoBrowser),
        Tool::Identity => Box::new(GoIdentity),
        Tool::Intruder => Box::new(GoIntruder),
        Tool::Repeater => Box::new(GoRepeater),
        Tool::Collaborator => Box::new(GoCollaborator),
        Tool::Sequencer => Box::new(GoSequencer),
        Tool::Decoder => Box::new(GoDecoder),
        Tool::Comparer => Box::new(GoComparer),
        Tool::Logger => Box::new(GoLogger),
        Tool::Organizer => Box::new(GoOrganizer),
        Tool::Discover => Box::new(GoDiscover),
        Tool::Scripts => Box::new(GoScripts),
    }
}

/// `tool`'s entry in [`GO_KEYS`]; `None` past the ninth tool.
fn go_keys(tool: Tool) -> Option<(&'static str, &'static str)> {
    let i = Tool::ALL.iter().position(|&t| t == tool)?;
    GO_KEYS.get(i).copied()
}

/// The actions [`Desktop::shell_actions`] handles, except Open Current Tool in New Window: a
/// tool's own window forwards these to the main window. Keep the two in step.
pub(super) fn forwarded() -> impl Iterator<Item = Box<dyn Action>> {
    let shell: [Box<dyn Action>; 17] = [
        Box::new(Palette),
        Box::new(SwitchProject),
        Box::new(OpenSettings),
        Box::new(About),
        Box::new(Flare),
        Box::new(Health),
        Box::new(Reconnect),
        Box::new(ToggleLog),
        Box::new(ToggleIssues),
        Box::new(OpenBrowser),
        Box::new(ImportHar),
        Box::new(ImportSpec),
        Box::new(ExportHar),
        Box::new(ToggleIntercept),
        Box::new(RefreshLive),
        Box::new(RestartDaemon),
        Box::new(StopDaemon),
    ];
    Tool::ALL.into_iter().map(go_action).chain(shell)
}

/// Whether `action` works unseen: a tool window forwarding it leaves the main window behind.
pub(super) fn background(action: &dyn Action) -> bool {
    let name = action.name();
    [
        OpenBrowser.name(),
        ToggleIntercept.name(),
        RefreshLive.name(),
    ]
    .contains(&name)
}

/// What a palette row does.
pub(super) enum PaletteRun {
    Action(Box<dyn Action>),
    Host(String),
    Issue(i64),
    Job(i64),
    RepeaterTab(usize),
    Detach(Tool),
    /// Target › Issue definitions.
    IssueDefinitions,
    /// A Scripts sub-tab (Exec, Jobs, Snippets, Hooks …).
    Scripts(usize),
}

/// A palette row: its label, its shortcut, what it runs.
pub(super) struct PaletteEntry {
    label: String,
    keys: Option<&'static str>,
    run: PaletteRun,
}

const HELP: &str = concat!(env!("CARGO_PKG_REPOSITORY"), "#readme");
const NEW_ISSUE: &str = concat!(env!("CARGO_PKG_REPOSITORY"), "/issues/new");

/// Runs `f` on the active window (Window menu items work wherever focus is). Global actions
/// run while the dispatching window is borrowed, so this waits until it is handed back.
fn on_window(cx: &mut App, f: fn(&Window)) {
    cx.defer(move |cx| {
        if let Some(handle) = cx.active_window() {
            let _ = handle.update(cx, |_, window, _| f(window));
        }
    });
}

/// The macOS menu bar, laid out like Firefox's: app, File, Edit, View, Go, Tools, Window, Help.
/// Items whose action no focused view handles are disabled by GPUI. AppKit adds Enter Full
/// Screen to View, Dictation and Emoji to Edit, window tiling to Window and the search field
/// to Help. Send Request (⌘↩) stays out: GPUI turns `enter` into an "E" key equivalent.
fn menus() -> Vec<Menu> {
    vec![
        Menu::new("Kage").items([
            MenuItem::action("About Kage", About),
            MenuItem::separator(),
            MenuItem::action("Settings…", OpenSettings),
            MenuItem::separator(),
            MenuItem::os_submenu("Services", SystemMenuType::Services),
            MenuItem::separator(),
            MenuItem::action("Hide Kage", Hide),
            MenuItem::action("Hide Others", HideOthers),
            MenuItem::action("Show All", ShowAll),
            MenuItem::separator(),
            MenuItem::action("Quit Kage", Quit),
        ]),
        Menu::new("File").items([
            MenuItem::action("Switch Project…", SwitchProject),
            MenuItem::action("Reconnect", Reconnect),
            MenuItem::separator(),
            MenuItem::action("Open Browser", OpenBrowser),
            MenuItem::separator(),
            MenuItem::action("Import HAR…", ImportHar),
            MenuItem::action("Import API Definition…", ImportSpec),
            MenuItem::action("Export HAR…", ExportHar),
        ]),
        Menu::new("Edit").items([
            MenuItem::os_action("Undo", input::Undo, OsAction::Undo),
            MenuItem::os_action("Redo", input::Redo, OsAction::Redo),
            MenuItem::separator(),
            MenuItem::os_action("Cut", input::Cut, OsAction::Cut),
            MenuItem::os_action("Copy", input::Copy, OsAction::Copy),
            MenuItem::os_action("Paste", input::Paste, OsAction::Paste),
            MenuItem::os_action("Select All", input::SelectAll, OsAction::SelectAll),
        ]),
        Menu::new("View").items([
            MenuItem::action("Command Palette…", Palette),
            MenuItem::separator(),
            MenuItem::action("Event Log", ToggleLog),
            MenuItem::action("All Issues", ToggleIssues),
        ]),
        Menu::new("Go").items([
            MenuItem::action("Dashboard", GoDashboard),
            MenuItem::action("Target", GoTarget),
            MenuItem::action("Proxy", GoProxy),
            MenuItem::action("Browser", GoBrowser),
            MenuItem::action("Identity", GoIdentity),
            MenuItem::action("Intruder", GoIntruder),
            MenuItem::action("Repeater", GoRepeater),
            MenuItem::action("Collaborator", GoCollaborator),
            MenuItem::action("Sequencer", GoSequencer),
            MenuItem::action("Decoder", GoDecoder),
            MenuItem::action("Comparer", GoComparer),
            MenuItem::action("Logger", GoLogger),
            MenuItem::action("Organizer", GoOrganizer),
            MenuItem::action("Discover", GoDiscover),
            MenuItem::action("Scripts", GoScripts),
        ]),
        Menu::new("Tools").items([
            MenuItem::action("Send to Repeater", SendToRepeater),
            MenuItem::action("Send to Intruder", SendToIntruder),
            MenuItem::separator(),
            MenuItem::submenu(Menu::new("Daemon").items([
                MenuItem::action("Daemon Details", Health),
                MenuItem::action("Refresh Live Data", RefreshLive),
                MenuItem::separator(),
                MenuItem::action("Restart Daemon", RestartDaemon),
                MenuItem::action("Stop Daemon", StopDaemon),
            ])),
        ]),
        Menu::new("Window").items([
            MenuItem::action("Minimize", Minimize),
            MenuItem::action("Zoom", Zoom),
            MenuItem::separator(),
            MenuItem::action("Open Current Tool in New Window", DetachTool),
        ]),
        Menu::new("Help").items([
            MenuItem::action("Kage Help", OpenHelp),
            MenuItem::action("Report an Issue…", ReportIssue),
        ]),
    ]
}

pub(super) fn bind(cx: &mut App) {
    let shell = Some("KageShell");
    let predicate = KeyBindingContextPredicate::parse("KageShell")
        .ok()
        .map(Rc::new);
    let go: Vec<KeyBinding> = Tool::ALL
        .into_iter()
        .zip(GO_KEYS)
        .map(|(tool, (keys, _))| {
            KeyBinding::load(keys, go_action(tool), predicate.clone(), false, None, cx)
                .expect("GO_KEYS holds valid keystrokes")
        })
        .collect();
    // The menu bar shows an action's first binding: ⌘1 before ⌘⇧D for Dashboard.
    cx.bind_keys(go);
    cx.bind_keys([
        KeyBinding::new("cmd-k", Palette, shell),
        KeyBinding::new("cmd-shift-d", GoDashboard, shell),
        KeyBinding::new("cmd-alt-i", ToggleIntercept, shell),
        KeyBinding::new("cmd-r", SendToRepeater, Some("KageHistory")),
        KeyBinding::new("cmd-i", SendToIntruder, Some("KageHistory")),
        KeyBinding::new("cmd-r", SendToRepeater, Some("KageIntercept")),
        KeyBinding::new("cmd-i", SendToIntruder, Some("KageIntercept")),
        KeyBinding::new("cmd-enter", SendRequest, Some("KageRepeater")),
        KeyBinding::new("cmd-enter", RunScript, Some("KageScripts")),
        KeyBinding::new("cmd-f", message::FindInEditor, Some("KageMessage")),
        KeyBinding::new("escape", message::CloseFind, Some("KageFind")),
        KeyBinding::new("cmd-shift-e", ToggleLog, shell),
        KeyBinding::new("cmd-shift-i", ToggleIssues, shell),
        KeyBinding::new("cmd-,", OpenSettings, shell),
        KeyBinding::new("cmd-o", SwitchProject, shell),
        KeyBinding::new("cmd-shift-b", OpenBrowser, shell),
        KeyBinding::new("cmd-shift-n", DetachTool, shell),
        KeyBinding::new("escape", Dismiss, Some("KageDialog")),
        KeyBinding::new("cmd-h", Hide, None),
        KeyBinding::new("alt-cmd-h", HideOthers, None),
        KeyBinding::new("cmd-m", Minimize, None),
        KeyBinding::new("cmd-q", Quit, None),
    ]);
    cx.on_action(|_: &Quit, cx| cx.quit());
    cx.on_action(|_: &Hide, cx| cx.hide());
    cx.on_action(|_: &HideOthers, cx| cx.hide_other_apps());
    cx.on_action(|_: &ShowAll, cx| cx.unhide_other_apps());
    cx.on_action(|_: &Minimize, cx| on_window(cx, Window::minimize_window));
    cx.on_action(|_: &Zoom, cx| on_window(cx, Window::zoom_window));
    cx.on_action(|_: &OpenHelp, cx| cx.open_url(HELP));
    cx.on_action(|_: &ReportIssue, cx| cx.open_url(NEW_ISSUE));
    cx.set_menus(menus());
}

pub(super) fn dispatch(action: impl Action) -> impl Fn(&ClickEvent, &mut Window, &mut App) {
    move |_, window, cx| window.dispatch_action(action.boxed_clone(), cx)
}

impl Desktop {
    pub(super) fn show(&mut self, overlay: Overlay, window: &mut Window, cx: &mut Context<Self>) {
        self.previous = window.focused(cx);
        self.overlay = Some(overlay);
        match overlay {
            Overlay::Launcher => self.start_launcher(window, cx),
            Overlay::Settings => self.start_settings(window, cx),
            Overlay::Palette => {
                self.command.update(cx, |cmd, cx| {
                    cmd.set_query("", window, cx);
                    cmd.focus(window, cx);
                });
            }
            Overlay::Health if self.daemon_task.is_none() => {
                self.health_notice = None;
                self.health_force = None;
                self.modal.focus(window, cx);
            }
            _ => self.modal.focus(window, cx),
        }
        cx.notify();
    }

    pub(super) fn dismiss(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.overlay.take() == Some(Overlay::Launcher) {
            self.launcher.close();
            if self.connection.project.is_none() {
                cx.quit();
                return;
            }
        }
        self.picker = None;
        self.previous
            .take()
            .unwrap_or_else(|| self.root.clone())
            .focus(window, cx);
        cx.notify();
    }

    /// The main window's shell actions; a tool's own window forwards [`forwarded`] here.
    pub(super) fn shell_actions(&self, el: Div, cx: &Context<Self>) -> Div {
        let el = Tool::ALL.into_iter().fold(el, |el, tool| {
            el.on_boxed_action(
                &*go_action(tool),
                cx.listener(move |app, _: &dyn Action, w, cx| app.select_tool(tool, w, cx)),
            )
        });
        el.key_context("KageShell")
            .track_focus(&self.root)
            .on_action(cx.listener(|app, _: &Palette, w, cx| app.show(Overlay::Palette, w, cx)))
            .on_action(
                cx.listener(|app, _: &SwitchProject, w, cx| app.show(Overlay::Launcher, w, cx)),
            )
            .on_action(
                cx.listener(|app, _: &OpenSettings, w, cx| app.show(Overlay::Settings, w, cx)),
            )
            .on_action(cx.listener(|app, _: &About, w, cx| app.show(Overlay::About, w, cx)))
            .on_action(cx.listener(|app, _: &Flare, _, cx| {
                app.brand.flare += 1;
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &Health, w, cx| app.show(Overlay::Health, w, cx)))
            .on_action(cx.listener(|app, _: &Reconnect, w, cx| {
                if let Some(path) = app.connection.project.clone() {
                    let temporary = app.temporary.as_ref() == Some(&path);
                    app.connect(path, temporary, w, cx);
                }
            }))
            .on_action(
                cx.listener(|app, _: &ToggleLog, w, cx| app.toggle_drawer(Drawer::Events, w, cx)),
            )
            .on_action(
                cx.listener(|app, _: &ToggleIssues, w, cx| {
                    app.toggle_drawer(Drawer::Issues, w, cx)
                }),
            )
            .on_action(cx.listener(|app, _: &OpenBrowser, w, cx| app.views.open_browser(w, cx)))
            .on_action(cx.listener(|app, _: &ImportHar, w, cx| app.import_har(w, cx)))
            .on_action(cx.listener(|app, _: &ImportSpec, w, cx| app.open_import_spec(w, cx)))
            .on_action(cx.listener(|app, _: &ExportHar, w, cx| app.export_har(None, w, cx)))
            .on_action(cx.listener(|app, _: &ToggleIntercept, w, cx| app.toggle_intercept(w, cx)))
            .on_action(cx.listener(|app, _: &DetachTool, w, cx| {
                let tool = app.store.prefs.tool;
                app.detach(tool, None, w, cx)
            }))
            .on_action(cx.listener(|app, _: &RefreshLive, _, cx| app.restart_live(cx)))
            .on_action(cx.listener(|app, _: &RestartDaemon, w, cx| {
                app.daemon_op(HealthOp::Restart, false, w, cx)
            }))
            .on_action(
                cx.listener(|app, _: &StopDaemon, w, cx| {
                    app.daemon_op(HealthOp::Stop, false, w, cx)
                }),
            )
    }

    /// Hides the Event log or All issues drawer (Settings' resets).
    pub(super) fn close_drawer(&mut self) {
        self.drawer = None;
        self.connection.events.set_open(false);
    }

    fn toggle_drawer(&mut self, drawer: Drawer, window: &mut Window, cx: &mut Context<Self>) {
        let open = self.drawer != Some(drawer);
        self.drawer = open.then_some(drawer);
        self.connection
            .events
            .set_open(self.drawer == Some(Drawer::Events));
        match self.drawer {
            Some(Drawer::Events) => self.filter.focus_handle(cx).focus(window, cx),
            Some(Drawer::Issues) => self.issue_filter.focus_handle(cx).focus(window, cx),
            None => self.root.focus(window, cx),
        }
        cx.notify();
    }

    fn commands(&self, cx: &App) -> Vec<PaletteEntry> {
        let action =
            |label: &str, keys: Option<&'static str>, action: Box<dyn Action>| PaletteEntry {
                label: label.to_owned(),
                keys,
                run: PaletteRun::Action(action),
            };
        let mut commands = vec![
            action("Switch project…", Some("⌘O"), Box::new(SwitchProject)),
            action("Reconnect", None, Box::new(Reconnect)),
        ];
        commands.extend(Tool::ALL.into_iter().map(|tool| {
            action(
                &format!("Go to {}", tool.label()),
                go_keys(tool).map(|(_, hint)| hint),
                go_action(tool),
            )
        }));
        commands.extend([
            action("Open browser", Some("⌘⇧B"), Box::new(OpenBrowser)),
            action("Toggle intercept", Some("⌘⌥I"), Box::new(ToggleIntercept)),
            action("Toggle Event log", Some("⌘⇧E"), Box::new(ToggleLog)),
            action("Toggle All issues", Some("⌘⇧I"), Box::new(ToggleIssues)),
            action("Import HAR…", None, Box::new(ImportHar)),
            action("Import API definition…", None, Box::new(ImportSpec)),
            action("Export HAR…", None, Box::new(ExportHar)),
            action(
                "Open current tool in new window",
                Some("⌘⇧N"),
                Box::new(DetachTool),
            ),
        ]);
        commands.extend(tools::DETACHABLE.iter().map(|&tool| PaletteEntry {
            label: format!("Open {} in new window", tool.label()),
            keys: None,
            run: PaletteRun::Detach(tool),
        }));
        commands.push(action("Restart daemon", None, Box::new(RestartDaemon)));
        if self.temporary.is_none() {
            commands.push(action("Stop daemon", None, Box::new(StopDaemon)));
        }
        commands.push(PaletteEntry {
            label: "Issue definitions".to_owned(),
            keys: None,
            run: PaletteRun::IssueDefinitions,
        });
        commands.extend(
            scripts::TAB_NAMES
                .iter()
                .enumerate()
                .map(|(i, tab)| PaletteEntry {
                    label: format!("Scripts › {tab}"),
                    keys: None,
                    run: PaletteRun::Scripts(i),
                }),
        );
        commands.push(action("Settings", Some("⌘,"), Box::new(OpenSettings)));
        commands.push(action("About Kage", None, Box::new(About)));
        commands.extend(
            self.traffic
                .read(cx)
                .hosts()
                .into_iter()
                .take(PALETTE_DYNAMIC)
                .map(|host| PaletteEntry {
                    label: format!("Host: {host}"),
                    keys: None,
                    run: PaletteRun::Host(host.to_owned()),
                }),
        );
        commands.extend(
            self.issues
                .iter()
                .take(PALETTE_DYNAMIC)
                .map(|i| PaletteEntry {
                    label: format!("Issue: {} {} — {}", i.sev.to_uppercase(), i.title, i.host),
                    keys: None,
                    run: PaletteRun::Issue(i.id),
                }),
        );
        commands.extend(self.jobs.iter().map(|j| PaletteEntry {
            label: format!("Task #{}: {} {} ({})", j.id, j.kind, j.label, j.state),
            keys: None,
            run: PaletteRun::Job(j.id),
        }));
        commands.extend(
            self.views
                .repeater_tab_names(cx)
                .into_iter()
                .enumerate()
                .map(|(i, name)| PaletteEntry {
                    label: format!("Repeater tab: {name}"),
                    keys: None,
                    run: PaletteRun::RepeaterTab(i),
                }),
        );
        commands
    }

    fn run_palette(&mut self, run: &PaletteRun, window: &mut Window, cx: &mut Context<Self>) {
        match run {
            PaletteRun::Action(action) => window.dispatch_action(action.boxed_clone(), cx),
            PaletteRun::Host(host) => {
                self.select_tool(Tool::Proxy, window, cx);
                self.views.proxy_filter(&format!("host:{host}"), window, cx);
            }
            PaletteRun::Issue(id) => {
                self.select_issue(*id, window, cx);
                if self.drawer != Some(Drawer::Issues) {
                    self.toggle_drawer(Drawer::Issues, window, cx);
                }
            }
            PaletteRun::Job(id) => {
                self.select_tool(Tool::Dashboard, window, cx);
                self.select_task(TaskRef::Job(*id), cx);
            }
            PaletteRun::RepeaterTab(i) => {
                self.select_tool(Tool::Repeater, window, cx);
                self.views.repeater_activate(*i, window, cx);
            }
            PaletteRun::Detach(tool) => self.detach(*tool, None, window, cx),
            PaletteRun::IssueDefinitions => self.show_issue_definitions(window, cx),
            PaletteRun::Scripts(tab) => {
                self.select_tool(Tool::Scripts, window, cx);
                self.views.scripts_tab(*tab, cx);
            }
        }
    }

    fn palette(&self, cx: &Context<Self>) -> Div {
        let commands = Rc::new(self.commands(cx));
        let owner = cx.weak_entity();
        let items: Vec<CommandItem> = commands
            .iter()
            .map(|entry| {
                let label = SharedString::from(entry.label.clone());
                let keys = entry.keys;
                CommandItem::new()
                    .label(label.clone())
                    .keywords(keys)
                    .child(move |_, cx| {
                        h_flex()
                            .w_full()
                            .gap_2()
                            .child(div().flex_1().min_w_0().truncate().child(label.clone()))
                            .children(keys.map(|k| shell::meta(cx).child(k)))
                    })
            })
            .collect();
        div().w_full().child(
            Command::new(&self.command)
                .max_h(px(372.))
                .bordered(false)
                .placeholder("Search commands…")
                .aria_label("Command Palette")
                .items(items)
                .on_confirm(move |index, window, cx| {
                    let commands = commands.clone();
                    let _ = owner.update(cx, |app, cx| {
                        app.dismiss(window, cx);
                        if let Some(entry) = commands.get(index.row) {
                            app.run_palette(&entry.run, window, cx);
                        }
                    });
                }),
        )
    }

    pub(super) fn overlay(&self, overlay: Overlay, window: &Window, cx: &Context<Self>) -> Div {
        let size = window.viewport_size();
        let t = cx.theme();
        let (width, height, body) = match overlay {
            Overlay::Launcher => (900., 600., self.launcher(cx)),
            Overlay::Settings => (1120., 740., self.settings(cx)),
            Overlay::Palette => (620., 440., self.palette(cx)),
            Overlay::About => (460., 560., self.about(cx)),
            Overlay::ImportSpec => (560., 380., self.import_spec_view(cx)),
            Overlay::Health => (
                580.,
                520.,
                v_flex()
                    .size_full()
                    .p_5()
                    .gap_3()
                    .child(
                        div()
                            .flex_none()
                            .typeset(TITLE)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Daemon details"),
                    )
                    .child(
                        div()
                            .id("health-scroll")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .child(self.daemon_data(cx)),
                    )
                    .when_some(self.health_notice.clone(), |el, notice| {
                        el.child(
                            div()
                                .flex_none()
                                .rounded(px(6.))
                                .p_2()
                                .bg(t.warning.alpha(0.13))
                                .child(notice),
                        )
                    })
                    .child(self.health_footer(cx)),
            ),
        };
        let palette = overlay == Overlay::Palette;
        let startup = overlay == Overlay::Launcher && self.connection.project.is_none();
        let inset = if overlay == Overlay::Launcher {
            px(0.)
        } else {
            px(32.)
        };
        let panel = v_flex()
            .w(px(width).min(size.width - inset))
            .when(!palette, |el| {
                el.h(px(height).min(size.height - self.metrics.title - inset))
            })
            .bg(t.popover)
            .text_color(t.popover_foreground)
            .when(startup, |el| el.size_full())
            .when(!startup, |el| {
                el.max_h(px(height))
                    .border_1()
                    .border_color(t.input)
                    .rounded(px(5.))
                    .shadow_lg()
            })
            .overflow_hidden()
            .child(body);
        let content = animate(panel, "modal-enter", cx);
        div()
            .absolute()
            .top(self.metrics.title)
            .left_0()
            .right_0()
            .bottom_0()
            .occlude()
            .bg(self.metrics.shade)
            .child(
                v_flex()
                    .size_full()
                    .items_center()
                    .when(palette, |el| el.pt(size.height * 0.14 - self.metrics.title))
                    .when(!palette, |el| el.justify_center())
                    .key_context("KageDialog")
                    .on_action(cx.listener(|app, _: &Dismiss, w, cx| app.dismiss(w, cx)))
                    .capture_key_down(cx.listener(|app, e: &KeyDownEvent, w, cx| {
                        if e.keystroke.key == "escape" {
                            cx.stop_propagation();
                            app.dismiss(w, cx);
                        }
                    }))
                    .child(content)
                    .focus_trap("kage-dialog", &self.modal),
            )
    }

    /// Help › About Kage: version, credits and links.
    fn about(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let daemon = self
            .connection
            .info
            .as_ref()
            .map_or("Not connected".into(), |i| {
                format!("{} · protocol {}", i.version, i.protocol)
            });
        let version: [(&'static str, String); 3] = [
            ("Desktop client", env!("CARGO_PKG_VERSION").into()),
            ("Daemon", daemon),
            ("License", "GNU AGPL-3.0".into()),
        ];
        // Labels fit the 110 px label column of `property_row`.
        let credits: [(&'static str, &'static str); 11] = [
            ("Kage", "Dat Nguyen · bitbytelab"),
            ("GPUI", "UI framework by Zed Industries"),
            ("gpui-component", "Components by Longbridge (gpui-kit)"),
            ("ShardX", "Fingerprinted Chromium engine"),
            ("BoringSSL", "btls: browser-fingerprinted TLS upstream"),
            ("rustls · quinn", "TLS, QUIC and HTTP/3"),
            ("hyper · Tokio", "HTTP/1-2 and async runtime"),
            ("SQLite · rusqlite", "Traffic store"),
            ("Rhai", "Scripting"),
            ("syntect", "Syntax highlighting"),
            ("Inter", "Typeface by Rasmus Andersson (SIL OFL 1.1)"),
        ];
        let heading = |label: &'static str| {
            div()
                .pt_3()
                .pb_1()
                .font_weight(FontWeight::SEMIBOLD)
                .child(label)
        };
        v_flex()
            .size_full()
            .child(
                v_flex()
                    .flex_none()
                    .items_center()
                    .gap_2()
                    .pt_5()
                    .px_5()
                    .child(self.lockup())
                    .child(
                        div()
                            .text_color(t.muted_foreground)
                            .child("A Rust toolkit for capturing and testing HTTP traffic."),
                    )
                    .child(
                        div()
                            .typeset(CAPTION)
                            .text_color(t.muted_foreground)
                            .child("影 · shadow"),
                    ),
            )
            .child(
                div()
                    .id("about-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .px_5()
                    .py_3()
                    .child(heading("Version"))
                    .children(
                        version
                            .into_iter()
                            .enumerate()
                            .map(|(i, (label, value))| self.property_row(i, label, value, cx)),
                    )
                    .child(heading("Credits"))
                    .children(
                        credits
                            .into_iter()
                            .enumerate()
                            .map(|(i, (label, value))| self.property_row(i, label, value, cx)),
                    )
                    .child(heading("Thanks"))
                    .child(div().text_color(t.muted_foreground).child(
                        "Inspired by Burp Suite, mitmproxy and Caido. Thanks to everyone who \
                         reports issues and sends fixes.",
                    )),
            )
            .child(
                h_flex()
                    .flex_none()
                    .px_5()
                    .py_3()
                    .gap_2()
                    .border_t_1()
                    .border_color(t.border)
                    .child(
                        self.button("about-repo", "GitHub")
                            .ghost()
                            .on_click(|_, _, cx| cx.open_url(env!("CARGO_PKG_REPOSITORY"))),
                    )
                    .child(
                        self.button("about-issue", "Report an issue")
                            .ghost()
                            .on_click(dispatch(ReportIssue)),
                    )
                    .child(div().flex_1())
                    .child(self.close_button(cx)),
            )
    }

    fn health_footer(&self, cx: &Context<Self>) -> Div {
        let busy = self.daemon_task.is_some();
        let force = self.health_force;
        let op_button = |op: HealthOp, label: &'static str, forced: &'static str| {
            let forcing = force == Some(op);
            self.button(label, if forcing { forced } else { label })
                .when(forcing, |b| b.danger())
                .disabled(busy || self.connection.project.is_none())
                .on_click(cx.listener(move |app, _, w, cx| app.daemon_op(op, forcing, w, cx)))
        };
        h_flex()
            .flex_none()
            .justify_end()
            .gap(px(10.))
            .child(op_button(
                HealthOp::Restart,
                "Restart daemon",
                "Force restart",
            ))
            .when(self.temporary.is_none(), |el| {
                el.child(op_button(HealthOp::Stop, "Stop daemon", "Force stop"))
            })
            .child(self.close_button(cx).primary())
    }

    /// Restart or Stop from the Health overlay or the palette. Without `force` a busy daemon
    /// refuses; the overlay then offers to force it.
    pub(super) fn daemon_op(
        &mut self,
        op: HealthOp,
        force: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(data) = self.connection.project.clone() else {
            return;
        };
        let temporary = self.temporary.as_ref() == Some(&data);
        if self.daemon_task.is_some() || (op == HealthOp::Stop && temporary) {
            return;
        }
        self.health_force = None;
        self.health_notice = Some(
            match op {
                HealthOp::Restart => "Restarting kaged…",
                HealthOp::Stop => "Stopping kaged…",
            }
            .into(),
        );
        let reason = match op {
            HealthOp::Restart => "restart from Kage Proxy",
            HealthOp::Stop => "stop from Kage Proxy",
        };
        let dir = data.clone();
        let ops = self.ops.clone();
        let job = self.runtime.spawn(async move {
            // Closing a temporary project waits for this Restart instead of racing it.
            let _op = ops.lock_owned().await;
            let busy = daemon::stop(&dir, force, reason).await?;
            if !busy.is_empty() {
                return Ok(busy);
            }
            if op == HealthOp::Restart {
                daemon::ensure(dir, temporary).await?;
            }
            Ok::<_, String>(Vec::new())
        });
        self.daemon_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update_in(cx, |app, window, cx| {
                app.daemon_task = None;
                if app.connection.project.as_ref() != Some(&data) {
                    return;
                }
                match result {
                    Ok(busy) if !busy.is_empty() => {
                        // `show` clears stale notices: open first, then set this one.
                        if app.overlay != Some(Overlay::Health) {
                            app.show(Overlay::Health, window, cx);
                        }
                        app.health_notice = Some(format!("kaged is busy: {}", busy.join("; ")));
                        app.health_force = Some(op);
                    }
                    Ok(_) => {
                        app.health_notice = None;
                        match op {
                            HealthOp::Restart => app.connect(data, temporary, window, cx),
                            HealthOp::Stop => {
                                app.connection.events.push(
                                    Level::Info,
                                    "connection",
                                    "kaged stopped",
                                );
                                // The monitor now reports "Waiting for kaged…".
                                app.connection.info = None;
                                app.sync_clock(cx);
                            }
                        }
                    }
                    Err(e) => app.health_notice = Some(e),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    pub(super) fn close_button(&self, cx: &Context<Self>) -> Button {
        self.button("done", "Done")
            .on_click(cx.listener(|app, _, w, cx| app.dismiss(w, cx)))
    }
}

pub(super) fn animate(el: Div, id: &'static str, cx: &App) -> AnyElement {
    if cx.reduce_motion() {
        return el.into_any_element();
    }
    el.with_animation(
        id,
        Animation::new(Duration::from_millis(110)).with_easing(|p| 1. - (1. - p).powi(3)),
        |el, p| el.opacity(0.8 + 0.2 * p),
    )
    .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn background_actions_skip_activation() {
        let unseen: [Box<dyn Action>; 3] = [
            Box::new(OpenBrowser),
            Box::new(ToggleIntercept),
            Box::new(RefreshLive),
        ];
        for action in &unseen {
            assert!(background(&**action), "{}", action.name());
            assert!(
                forwarded().any(|f| f.name() == action.name()),
                "{} is forwarded",
                action.name()
            );
        }
        assert!(!background(&Palette));
        assert!(!background(&ImportHar));
    }

    #[test]
    fn go_shortcuts_follow_the_go_menu() {
        let numbered = [
            Tool::Dashboard,
            Tool::Target,
            Tool::Proxy,
            Tool::Browser,
            Tool::Identity,
            Tool::Intruder,
            Tool::Repeater,
            Tool::Collaborator,
            Tool::Sequencer,
        ];
        assert_eq!(Tool::ALL[..9], numbered);
        for (i, tool) in numbered.into_iter().enumerate() {
            let n = i + 1;
            let (keys, hint) = go_keys(tool).expect("numbered tools have a shortcut");
            assert_eq!(hint, format!("⌘{n}"));
            let keystroke = Keystroke::parse(keys).expect("valid keystroke");
            assert!(keystroke.modifiers.platform);
            assert_eq!(keystroke.key, n.to_string());
        }
        for tool in &Tool::ALL[9..] {
            assert_eq!(go_keys(*tool), None);
        }
        for tool in Tool::ALL {
            assert_eq!(go_action(tool).name(), format!("kage::Go{}", tool.label()));
        }
    }
}

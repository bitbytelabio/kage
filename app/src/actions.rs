use super::*;
use gpui::component::input;
use preferences::Preferences;

/// The primary shortcut modifier: ⌘ on macOS, Ctrl on Linux.
pub(super) const PRIMARY: &str = if cfg!(target_os = "macos") {
    "cmd"
} else {
    "ctrl"
};
/// The OS keystrokes are parsed and recorded for.
pub(super) const HOST_OS: OperatingSystem = if cfg!(target_os = "macos") {
    OperatingSystem::Mac
} else {
    OperatingSystem::Linux
};
/// A literal per OS: the macOS text, else the Linux one (for `&'static str` UI text). In scope
/// for every module declared after `actions` (`#[macro_use]`).
macro_rules! by_os {
    ($mac:expr, $other:expr) => {
        if cfg!(target_os = "macos") {
            $mac
        } else {
            $other
        }
    };
}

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
        SelectAllRows,
        DeleteRows,
        GlobalSearch,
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
        OpenBrowserHeadless,
        Hide,
        HideOthers,
        ShowAll,
        Minimize,
        Zoom,
        OpenHelp,
        ReportIssue,
        ImportHar,
        ImportBurp,
        ImportMitm,
        ImportSpec,
        ExportHar,
        ExportReport,
        ExportPack,
        NewIssue,
        ToggleIntercept,
        DetachTool,
        Quit
    ]
);

/// Hosts and issues the palette lists at most.
const PALETTE_DYNAMIC: usize = 500;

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

/// The default Go keystroke of the tab at `pos` (visible order): ⌘1…⌘9, then ⌘⌥1…⌘⌥6 (Ctrl on
/// Linux).
fn go_default(pos: usize) -> Option<String> {
    match pos {
        0..9 => Some(format!("{PRIMARY}-{}", pos + 1)),
        9..15 => Some(format!("{PRIMARY}-alt-{}", pos - 8)),
        _ => None,
    }
}

/// A shortcut the Shortcuts page lists: the action, its label and default keystroke.
pub(super) struct Shortcut {
    pub action: Box<dyn Action>,
    pub label: String,
    pub default: Option<String>,
}

impl Shortcut {
    pub(super) fn name(&self) -> &'static str {
        self.action.name()
    }

    /// The keystroke in effect: the keymap's (`""`: none), else the default.
    pub(super) fn keys(
        &self,
        keymap: &std::collections::BTreeMap<String, String>,
    ) -> Option<String> {
        match keymap.get(self.name()) {
            Some(k) if k.is_empty() => None,
            Some(k) => Some(k.clone()),
            None => self.default.clone(),
        }
    }
}

/// Every rebindable shortcut: Go to each tool (defaults by visible tab order; hidden tabs
/// none), then the shell's.
pub(super) fn shortcuts(prefs: &Preferences) -> Vec<Shortcut> {
    let visible = prefs.visible_tools();
    let mut out: Vec<Shortcut> = preferences::ordered_tools(&prefs.tool_order)
        .into_iter()
        .map(|tool| Shortcut {
            action: go_action(tool),
            label: format!("Go to {}", tool.label()),
            default: visible.iter().position(|&t| t == tool).and_then(go_default),
        })
        .collect();
    let fixed: [(Box<dyn Action>, &str, String); 9] = [
        (Box::new(Palette), "Command palette", format!("{PRIMARY}-k")),
        (
            Box::new(GlobalSearch),
            "Search everything",
            format!("{PRIMARY}-shift-f"),
        ),
        (
            Box::new(ToggleIntercept),
            "Toggle intercept",
            format!("{PRIMARY}-alt-i"),
        ),
        (
            Box::new(ToggleLog),
            "Toggle Event log",
            format!("{PRIMARY}-shift-e"),
        ),
        (
            Box::new(ToggleIssues),
            "Toggle All issues",
            format!("{PRIMARY}-shift-i"),
        ),
        (Box::new(OpenSettings), "Settings", format!("{PRIMARY}-,")),
        (
            Box::new(SwitchProject),
            "Switch project",
            format!("{PRIMARY}-o"),
        ),
        (
            Box::new(OpenBrowser),
            "Open browser",
            format!("{PRIMARY}-shift-b"),
        ),
        (
            Box::new(DetachTool),
            "Open current tool in new window",
            format!("{PRIMARY}-shift-n"),
        ),
    ];
    out.extend(fixed.into_iter().map(|(action, label, keys)| Shortcut {
        action,
        label: label.to_owned(),
        default: Some(keys),
    }));
    out
}

/// A keystroke chord as the OS shows it. macOS: menu glyphs in ⌃⌥⇧⌘ order (`cmd-alt-1` →
/// `⌥⌘1`, `cmd-k cmd-s` → `⌘K ⌘S`). Linux: `Ctrl+Alt+Shift+Super+Fn+Key` (`ctrl-shift-f` →
/// `Ctrl+Shift+F`).
pub(super) fn hint(keys: &str) -> String {
    keys.split_whitespace()
        .map(hint_stroke)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn hint_stroke(stroke: &str) -> String {
    let parts: Vec<&str> = stroke.split('-').collect();
    let (key, mods) = match parts.split_last() {
        // `cmd--`: the minus key.
        Some((k, rest)) if k.is_empty() && !rest.is_empty() => ("-", &rest[..rest.len() - 1]),
        Some((k, rest)) => (*k, rest),
        None => return String::new(),
    };
    let has = |names: &[&str]| {
        mods.iter()
            .any(|m| names.iter().any(|n| m.eq_ignore_ascii_case(n)))
    };
    let enter = key.eq_ignore_ascii_case("enter");
    if cfg!(target_os = "macos") {
        let mut out = String::new();
        for (name, sign) in [
            ("fn", "fn "),
            ("ctrl", "⌃"),
            ("alt", "⌥"),
            ("shift", "⇧"),
            ("cmd", "⌘"),
        ] {
            if has(&[name]) {
                out.push_str(sign);
            }
        }
        out.push_str(&if enter {
            "↩".to_owned()
        } else {
            key.to_uppercase()
        });
        out
    } else {
        let mut out: Vec<String> = [
            (&["ctrl"][..], "Ctrl"),
            (&["alt"], "Alt"),
            (&["shift"], "Shift"),
            (&["cmd", "super"], "Super"),
            (&["fn"], "Fn"),
        ]
        .into_iter()
        .filter(|(names, _)| has(names))
        .map(|(_, label)| label.to_owned())
        .collect();
        out.push(if enter {
            "Enter".to_owned()
        } else {
            key.to_uppercase()
        });
        out.join("+")
    }
}

/// Whether the fallback `cmd-shift-d` → Dashboard binding should be registered: skipped when
/// Dashboard is explicitly customised/unbound in `prefs.keymap`, or when any resolved shortcut
/// already binds `⌘⇧D` (regardless of modifier order or case).
fn bind_dashboard_fallback(prefs: &Preferences) -> bool {
    if prefs.keymap.contains_key(GoDashboard.name()) {
        return false;
    }
    let fallback = hint(&format!("{PRIMARY}-shift-d"));
    !shortcuts(prefs)
        .iter()
        .filter_map(|s| s.keys(&prefs.keymap))
        .any(|k| hint(&k) == fallback)
}

/// The palette hint of each bound shortcut, by action name.
fn shortcut_hints(prefs: &Preferences) -> std::collections::HashMap<&'static str, SharedString> {
    shortcuts(prefs)
        .iter()
        .filter_map(|s| Some((s.name(), SharedString::from(hint(&s.keys(&prefs.keymap)?)))))
        .collect()
}

/// Binds the shortcuts in effect (and the fixed per-view keys). Call again after
/// `cx.clear_key_bindings()` when the keymap or the tab order changes.
pub(super) fn bind_keys(cx: &mut App, prefs: &Preferences) {
    let predicate = KeyBindingContextPredicate::parse("KageShell")
        .ok()
        .map(Rc::new);
    let shell = Some("KageShell");
    // The menu bar shows an action's first binding: ⌘1 before ⌘⇧D for Dashboard.
    let custom: Vec<KeyBinding> = shortcuts(prefs)
        .into_iter()
        .filter_map(|s| {
            let keys = s.keys(&prefs.keymap)?;
            KeyBinding::load(&keys, s.action, predicate.clone(), false, None, cx).ok()
        })
        .collect();
    cx.bind_keys(custom);
    if bind_dashboard_fallback(prefs) {
        cx.bind_keys([KeyBinding::new(
            by_os!("cmd-shift-d", "ctrl-shift-d"),
            GoDashboard,
            shell,
        )]);
    }
    cx.bind_keys([
        KeyBinding::new(
            by_os!("cmd-r", "ctrl-r"),
            SendToRepeater,
            Some("KageHistory"),
        ),
        KeyBinding::new(
            by_os!("cmd-i", "ctrl-i"),
            SendToIntruder,
            Some("KageHistory"),
        ),
        KeyBinding::new(
            by_os!("cmd-a", "ctrl-a"),
            SelectAllRows,
            Some("KageHistoryTable"),
        ),
        KeyBinding::new("delete", DeleteRows, Some("KageHistoryTable")),
        KeyBinding::new("backspace", DeleteRows, Some("KageHistoryTable")),
        KeyBinding::new(
            by_os!("cmd-r", "ctrl-r"),
            SendToRepeater,
            Some("KageIntercept"),
        ),
        KeyBinding::new(
            by_os!("cmd-i", "ctrl-i"),
            SendToIntruder,
            Some("KageIntercept"),
        ),
        KeyBinding::new(
            by_os!("cmd-enter", "ctrl-enter"),
            SendRequest,
            Some("KageRepeater"),
        ),
        KeyBinding::new(
            by_os!("cmd-enter", "ctrl-enter"),
            RunScript,
            Some("KageScripts"),
        ),
        KeyBinding::new(
            by_os!("cmd-f", "ctrl-f"),
            message::FindInEditor,
            Some("KageMessage"),
        ),
        KeyBinding::new("escape", message::CloseFind, Some("KageFind")),
        KeyBinding::new("escape", Dismiss, Some("KageDialog")),
        KeyBinding::new(by_os!("cmd-m", "ctrl-m"), Minimize, None),
        KeyBinding::new(by_os!("cmd-q", "ctrl-q"), Quit, None),
    ]);
    #[cfg(target_os = "macos")]
    cx.bind_keys([
        KeyBinding::new("cmd-h", Hide, None),
        KeyBinding::new("alt-cmd-h", HideOthers, None),
    ]);
}

/// The key bindings registered before Kage's (the toolkit's).
struct BaseKeys(Vec<KeyBinding>);

impl Global for BaseKeys {}

/// Replaces Kage's bindings after the keymap or the tab order changed, keeping the
/// toolkit's.
pub(super) fn rebind_keys(cx: &mut App, prefs: &Preferences) {
    let base = cx.global::<BaseKeys>().0.clone();
    cx.clear_key_bindings();
    cx.bind_keys(base);
    bind_keys(cx, prefs);
    cx.set_menus(menus());
}

/// Whether `keys` is a keystroke a shortcut can use.
pub(super) fn valid_keys(keys: &str) -> bool {
    !keys.is_empty()
        && keys
            .split(' ')
            .all(|k| Keystroke::parse_with_os(k, HOST_OS).is_ok())
}

/// The actions [`Desktop::shell_actions`] handles, except Open Current Tool in New Window: a
/// tool's own window forwards these to the main window. Keep the two in step.
pub(super) fn forwarded() -> impl Iterator<Item = Box<dyn Action>> {
    let shell: [Box<dyn Action>; 24] = [
        Box::new(ExportPack),
        Box::new(ImportBurp),
        Box::new(ImportMitm),
        Box::new(GlobalSearch),
        Box::new(ExportReport),
        Box::new(NewIssue),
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
        Box::new(OpenBrowserHeadless),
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
        OpenBrowserHeadless.name(),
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
    keys: Option<SharedString>,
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

/// The app menu: About, Settings, then (macOS) Services and Hide/Show, then Quit.
fn app_menu() -> Vec<MenuItem> {
    let mut items = vec![
        MenuItem::action("About Kage", About),
        MenuItem::separator(),
        MenuItem::action("Settings…", OpenSettings),
        MenuItem::separator(),
    ];
    #[cfg(target_os = "macos")]
    items.extend([
        MenuItem::os_submenu("Services", SystemMenuType::Services),
        MenuItem::separator(),
        MenuItem::action("Hide Kage", Hide),
        MenuItem::action("Hide others", HideOthers),
        MenuItem::action("Show all", ShowAll),
        MenuItem::separator(),
    ]);
    items.push(MenuItem::action("Quit Kage", Quit));
    items
}

/// The macOS menu bar, laid out like Firefox's: app, File, Edit, View, Go, Tools, Window, Help.
/// Items whose action no focused view handles are disabled by GPUI. AppKit adds Enter Full
/// Screen to View, Dictation and Emoji to Edit, window tiling to Window and the search field
/// to Help. Send Request (⌘↩) stays out: GPUI turns `enter` into an "E" key equivalent.
/// Linux keeps the menus for gpui but draws no menu bar; the command palette reaches every
/// action.
fn menus() -> Vec<Menu> {
    vec![
        Menu::new("Kage").items(app_menu()),
        Menu::new("File").items([
            MenuItem::action("Switch project…", SwitchProject),
            MenuItem::action("Reconnect", Reconnect),
            MenuItem::separator(),
            MenuItem::action("Open browser", OpenBrowser),
            MenuItem::action("Open browser headless", OpenBrowserHeadless),
            MenuItem::separator(),
            MenuItem::action("Import HAR…", ImportHar),
            MenuItem::action("Import Burp items…", ImportBurp),
            MenuItem::action("Import mitmproxy flows…", ImportMitm),
            MenuItem::action("Import API definition…", ImportSpec),
            MenuItem::action("Export HAR…", ExportHar),
            MenuItem::action("Export report…", ExportReport),
            MenuItem::action("Export pack…", ExportPack),
        ]),
        Menu::new("Edit").items([
            MenuItem::os_action("Undo", input::Undo, OsAction::Undo),
            MenuItem::os_action("Redo", input::Redo, OsAction::Redo),
            MenuItem::separator(),
            MenuItem::os_action("Cut", input::Cut, OsAction::Cut),
            MenuItem::os_action("Copy", input::Copy, OsAction::Copy),
            MenuItem::os_action("Paste", input::Paste, OsAction::Paste),
            MenuItem::os_action("Select all", input::SelectAll, OsAction::SelectAll),
        ]),
        Menu::new("View").items([
            MenuItem::action("Command palette…", Palette),
            MenuItem::separator(),
            MenuItem::action("Toggle Event log", ToggleLog),
            MenuItem::action("Toggle All issues", ToggleIssues),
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
                MenuItem::action("Daemon details", Health),
                MenuItem::action("Refresh live data", RefreshLive),
                MenuItem::separator(),
                MenuItem::action("Restart daemon", RestartDaemon),
                MenuItem::action("Stop daemon", StopDaemon),
            ])),
        ]),
        Menu::new("Window").items([
            MenuItem::action("Minimize", Minimize),
            MenuItem::action("Zoom", Zoom),
            MenuItem::separator(),
            MenuItem::action("Open current tool in new window", DetachTool),
        ]),
        Menu::new("Help").items([
            MenuItem::action("Kage help", OpenHelp),
            MenuItem::action("Report an issue…", ReportIssue),
        ]),
    ]
}

pub(super) fn bind(cx: &mut App, prefs: &Preferences) {
    // The toolkit's own bindings (inputs, tables, menus), restored by every rebind.
    let base: Vec<KeyBinding> = cx.key_bindings().borrow().bindings().cloned().collect();
    cx.set_global(BaseKeys(base));
    bind_keys(cx, prefs);
    cx.on_action(|_: &Quit, cx| cx.quit());
    #[cfg(target_os = "macos")]
    {
        cx.on_action(|_: &Hide, cx| cx.hide());
        cx.on_action(|_: &HideOthers, cx| cx.hide_other_apps());
        cx.on_action(|_: &ShowAll, cx| cx.unhide_other_apps());
    }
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
        // A shortcut being recorded is abandoned once Settings › Shortcuts is no longer shown.
        self.settings.project.recording = None;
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
            Overlay::Report => self.report.update(cx, |r, cx| r.open(window, cx)),
            Overlay::Search => {
                let issues = self.issues.clone();
                let scope = self.scope.clone();
                self.global_search
                    .update(cx, |s, cx| s.open(issues, scope.as_ref(), window, cx));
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
        self.settings.project.recording = None;
        if self.overlay.take() == Some(Overlay::Launcher) {
            self.launcher.close(window, cx);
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
            .on_action(cx.listener(|app, _: &GlobalSearch, w, cx| app.show(Overlay::Search, w, cx)))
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
                if let Some(site) = app.connection.project.clone() {
                    let temporary = app
                        .temporary
                        .as_deref()
                        .is_some_and(|t| site.local() == Some(t));
                    app.connect(site, temporary, w, cx);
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
            .on_action(cx.listener(|app, _: &OpenBrowser, w, cx| {
                app.views.open_browser(browser::WindowMode::Headed, w, cx)
            }))
            .on_action(cx.listener(|app, _: &OpenBrowserHeadless, w, cx| {
                app.views.open_browser(browser::WindowMode::Headless, w, cx)
            }))
            .on_action(cx.listener(|app, _: &ImportHar, w, cx| app.import_har(w, cx)))
            .on_action(cx.listener(|app, _: &ImportBurp, w, cx| {
                app.import_traffic("import.burp", "Burp item", w, cx)
            }))
            .on_action(cx.listener(|app, _: &ImportMitm, w, cx| {
                app.import_traffic("import.mitm", "mitmproxy flow", w, cx)
            }))
            .on_action(cx.listener(|app, _: &ImportSpec, w, cx| app.open_import_spec(w, cx)))
            .on_action(cx.listener(|app, _: &ExportHar, w, cx| app.export_har(None, w, cx)))
            .on_action(cx.listener(|app, _: &ExportReport, w, cx| app.show(Overlay::Report, w, cx)))
            .on_action(cx.listener(|app, _: &NewIssue, w, cx| app.open_new_issue(None, w, cx)))
            .on_action(cx.listener(|app, _: &ExportPack, w, cx| {
                app.open_export_pack(pack_export::PackTarget::default(), w, cx)
            }))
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

    pub(super) fn toggle_drawer(
        &mut self,
        drawer: Drawer,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let open = self.drawer != Some(drawer);
        self.drawer = open.then_some(drawer);
        self.connection
            .events
            .set_open(self.drawer == Some(Drawer::Events));
        match self.drawer {
            Some(Drawer::Events) => self.filter.focus_handle(cx).focus(window, cx),
            Some(Drawer::Issues) => self.issue_filter[1].focus_handle(cx).focus(window, cx),
            None => self.root.focus(window, cx),
        }
        cx.notify();
    }

    fn commands(&self, cx: &App) -> Vec<PaletteEntry> {
        let hints = shortcut_hints(&self.store.prefs);
        let action = |label: &str, action: Box<dyn Action>| PaletteEntry {
            label: label.to_owned(),
            keys: hints.get(action.name()).cloned(),
            run: PaletteRun::Action(action),
        };
        let mut commands = vec![
            action("Switch project…", Box::new(SwitchProject)),
            action("Reconnect", Box::new(Reconnect)),
        ];
        commands.extend(
            Tool::ALL
                .into_iter()
                .map(|tool| action(&format!("Go to {}", tool.label()), go_action(tool))),
        );
        commands.extend([
            action("Search everything…", Box::new(GlobalSearch)),
            action("Open browser", Box::new(OpenBrowser)),
            action("Open browser headless", Box::new(OpenBrowserHeadless)),
            action("Toggle intercept", Box::new(ToggleIntercept)),
            action("Toggle Event log", Box::new(ToggleLog)),
            action("Toggle All issues", Box::new(ToggleIssues)),
            action("Import HAR…", Box::new(ImportHar)),
            action("Import Burp items…", Box::new(ImportBurp)),
            action("Import mitmproxy flows…", Box::new(ImportMitm)),
            action("Import API definition…", Box::new(ImportSpec)),
            action("Export HAR…", Box::new(ExportHar)),
            action("Export report…", Box::new(ExportReport)),
            action("New issue…", Box::new(NewIssue)),
            action("Export pack…", Box::new(ExportPack)),
            action("Open current tool in new window", Box::new(DetachTool)),
        ]);
        commands.extend(tools::DETACHABLE.iter().map(|&tool| PaletteEntry {
            label: format!("Open {} in new window", tool.label()),
            keys: None,
            run: PaletteRun::Detach(tool),
        }));
        commands.push(action("Restart daemon", Box::new(RestartDaemon)));
        if self.temporary.is_none() {
            commands.push(action("Stop daemon", Box::new(StopDaemon)));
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
        commands.push(action("Settings…", Box::new(OpenSettings)));
        commands.push(action("About Kage", Box::new(About)));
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
                let keys = entry.keys.clone();
                CommandItem::new()
                    .label(label.clone())
                    .keywords(keys.clone())
                    .child(move |_, cx| {
                        h_flex()
                            .w_full()
                            .gap_2()
                            .child(div().flex_1().min_w_0().truncate().child(label.clone()))
                            .children(keys.clone().map(|k| shell::meta(cx).child(k)))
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
            Overlay::Search => (
                860.,
                620.,
                div().size_full().child(self.global_search.clone()),
            ),
            Overlay::ScanLaunch => (
                760.,
                640.,
                div().size_full().child(self.scan_launch.clone()),
            ),
            Overlay::NewIssue => (680., 640., div().size_full().child(self.new_issue.clone())),
            Overlay::Report => (520., 360., div().size_full().child(self.report.clone())),
            Overlay::ExportPack => (
                600.,
                520.,
                div().size_full().child(self.pack_export.clone()),
            ),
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
            ("License", "Apache-2.0".into()),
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
        let Some(site) = self.connection.project.clone() else {
            return;
        };
        let temporary = self
            .temporary
            .as_deref()
            .is_some_and(|t| site.local() == Some(t));
        if self.daemon_task.is_some() || (op == HealthOp::Stop && temporary) {
            return;
        }
        if let (HealthOp::Restart, Some(remote::Via::Port(port))) = (op, site.via()) {
            let notice = format!(
                "A daemon behind a control port is started on its own machine. Restart the kaged that serves {} there.",
                port.addr
            );
            if self.overlay != Some(Overlay::Health) {
                self.show(Overlay::Health, window, cx);
            }
            self.health_notice = Some(notice);
            cx.notify();
            return;
        }
        // The endpoint of a stopped remote daemon leads nowhere: a restart only starts it.
        let endpoint = (self.connection.state == ConnectionState::Connected)
            .then(|| self.connection.info.as_ref().map(|i| i.endpoint.clone()))
            .flatten();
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
        let asked = site.clone();
        let ops = self.ops.clone();
        let job = self.runtime.spawn(async move {
            // Closing a temporary project waits for this Restart instead of racing it.
            let _op = ops.lock_owned().await;
            let busy = match (asked.local(), &endpoint) {
                (Some(data), _) => daemon::stop(data, force, reason).await?,
                (None, Some(endpoint)) => {
                    daemon::stop_remote(&asked, endpoint, force, reason).await?
                }
                (None, None) if op == HealthOp::Restart => Vec::new(),
                (None, None) => return Err("There is no connection to stop it over.".into()),
            };
            if !busy.is_empty() {
                return Ok(busy);
            }
            // The reconnect below starts the daemon of a remote project.
            if let (HealthOp::Restart, Some(data)) = (op, asked.local()) {
                daemon::ensure(data.to_owned(), temporary).await?;
            }
            Ok::<_, String>(Vec::new())
        });
        // Its monitor would start the daemon again at once.
        let stopping_remote = op == HealthOp::Stop && site.host().is_some();
        let hold = self.monitor_hold.clone();
        hold.store(stopping_remote, Ordering::Release);
        self.daemon_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update_in(cx, |app, window, cx| {
                app.daemon_task = None;
                hold.store(false, Ordering::Release);
                if app.connection.project.as_ref() != Some(&site) {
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
                            HealthOp::Restart => app.connect(site, temporary, window, cx),
                            HealthOp::Stop if stopping_remote => {
                                if let Some(task) = app.monitor.take() {
                                    task.abort();
                                }
                                // What it still had to say is out of date.
                                app.connection.generation += 1;
                                app.sync_shared(cx);
                                let generation = app.connection.generation;
                                app.connection
                                    .accept((generation, Err(connection::ConnectError::Stopped)));
                                app.connection.info = None;
                                app.sync_clock(cx);
                            }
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
                    Err(e) => {
                        app.connection
                            .events
                            .push(Level::Error, "connection", e.clone());
                        if app.overlay != Some(Overlay::Health) {
                            app.show(Overlay::Health, window, cx);
                        }
                        app.health_notice = Some(e);
                    }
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
        let unseen: [Box<dyn Action>; 4] = [
            Box::new(OpenBrowser),
            Box::new(OpenBrowserHeadless),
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
    fn shortcuts_follow_the_tab_order_and_the_keymap() {
        assert_eq!(go_default(0), Some(format!("{PRIMARY}-1")));
        assert_eq!(go_default(8), Some(format!("{PRIMARY}-9")));
        assert_eq!(go_default(9), Some(format!("{PRIMARY}-alt-1")));
        assert_eq!(go_default(14), Some(format!("{PRIMARY}-alt-6")));
        assert_eq!(go_default(15), None);
        let mut prefs = Preferences::default();
        let keys = |prefs: &Preferences, name: &str| -> Option<String> {
            shortcuts(prefs)
                .into_iter()
                .find(|s| s.name() == name)?
                .keys(&prefs.keymap)
        };
        assert_eq!(
            keys(&prefs, "kage::GoDecoder"),
            Some(format!("{PRIMARY}-alt-1"))
        );
        assert_eq!(
            keys(&prefs, "kage::GoScripts"),
            Some(format!("{PRIMARY}-alt-6"))
        );
        prefs.move_tool(Tool::Scripts, isize::MIN);
        assert_eq!(
            keys(&prefs, "kage::GoScripts"),
            Some(format!("{PRIMARY}-1")),
            "Go keys follow the tabs"
        );
        assert_eq!(
            keys(&prefs, "kage::GoDashboard"),
            Some(format!("{PRIMARY}-2"))
        );
        prefs.hidden_tools.push(Tool::Proxy);
        assert_eq!(
            keys(&prefs, "kage::GoProxy"),
            None,
            "a hidden tab has no Go key"
        );
        prefs
            .keymap
            .insert("kage::Palette".into(), "cmd-shift-p".into());
        prefs
            .keymap
            .insert("kage::OpenBrowser".into(), String::new());
        assert_eq!(
            keys(&prefs, "kage::Palette").as_deref(),
            Some("cmd-shift-p")
        );
        assert_eq!(keys(&prefs, "kage::OpenBrowser"), None, "\"\" unbinds");
        for s in shortcuts(&Preferences::default()) {
            let k = s
                .default
                .expect("every default tab and shell action has a key");
            assert!(valid_keys(&k), "{k}");
        }
        assert!(!valid_keys("cmd-nonsense-key-x"));
        for tool in Tool::ALL {
            assert_eq!(go_action(tool).name(), format!("kage::Go{}", tool.label()));
        }

        // Fallback `cmd-shift-d -> GoDashboard` respects unbinds and custom ⌘⇧D bindings.
        let mut p = Preferences::default();
        assert!(bind_dashboard_fallback(&p));
        p.keymap.insert(GoDashboard.name().into(), String::new());
        assert!(
            !bind_dashboard_fallback(&p),
            "explicit unbind drops fallback"
        );
        let mut p = Preferences::default();
        p.keymap.insert(
            Palette.name().into(),
            format!("{}-SHIFT-D", PRIMARY.to_uppercase()),
        );
        assert!(
            !bind_dashboard_fallback(&p),
            "custom cmd-shift-d on another action drops fallback"
        );
        let mut p = Preferences::default();
        p.keymap
            .insert(Palette.name().into(), format!("shift-{PRIMARY}-d"));
        assert!(
            !bind_dashboard_fallback(&p),
            "recorded shift-cmd-d modifier order drops fallback"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn hints_use_mac_glyphs() {
        assert_eq!(hint("cmd-alt-1"), "⌥⌘1");
        assert_eq!(hint("alt-cmd-y"), "⌥⌘Y", "recorded and default order agree");
        assert_eq!(hint("cmd-shift-f"), "⇧⌘F");
        assert_eq!(hint("cmd-,"), "⌘,");
        assert_eq!(hint("cmd-k cmd-s"), "⌘K ⌘S", "chords format every stroke");
        assert_eq!(hint("cmd-enter"), "⌘↩");
        assert_eq!(
            hint("CMD-SHIFT-D"),
            "⇧⌘D",
            "modifier matching is case-insensitive"
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn hints_spell_out_modifiers() {
        assert_eq!(hint("ctrl-alt-1"), "Ctrl+Alt+1");
        assert_eq!(
            hint("alt-ctrl-y"),
            "Ctrl+Alt+Y",
            "recorded and default order agree"
        );
        assert_eq!(hint("ctrl-shift-f"), "Ctrl+Shift+F");
        assert_eq!(
            hint("ctrl-k ctrl-s"),
            "Ctrl+K Ctrl+S",
            "chords format every stroke"
        );
        assert_eq!(hint("ctrl-enter"), "Ctrl+Enter");
        assert_eq!(hint("super-k"), "Super+K");
    }
}

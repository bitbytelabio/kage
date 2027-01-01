#[path = "actions.rs"]
#[macro_use]
mod actions;
#[path = "api_client.rs"]
mod api_client;
#[path = "brand.rs"]
mod brand;
#[path = "browser.rs"]
mod browser;
#[path = "collaborator.rs"]
mod collaborator;
#[path = "comparer.rs"]
mod comparer;
#[path = "connection.rs"]
mod connection;
#[path = "daemon.rs"]
mod daemon;
#[path = "dashboard.rs"]
mod dashboard;
#[path = "decoder.rs"]
mod decoder;
#[path = "discover.rs"]
mod discover;
#[path = "events.rs"]
mod events;
#[path = "find.rs"]
mod find;
#[path = "global_search.rs"]
mod global_search;
#[path = "grid.rs"]
mod grid;
#[path = "highlight.rs"]
mod highlight;
#[path = "history/mod.rs"]
mod history;
#[path = "hooks.rs"]
mod hooks;
#[path = "identity/mod.rs"]
mod identity;
#[path = "intruder.rs"]
mod intruder;
#[path = "issue_defs.rs"]
mod issue_defs;
#[path = "issue_forms.rs"]
mod issue_forms;
#[path = "kage_settings.rs"]
mod kage_settings;
#[path = "launcher.rs"]
mod launcher;
#[path = "live.rs"]
mod live;
#[path = "logger.rs"]
mod logger;
#[path = "match_replace.rs"]
mod match_replace;
#[path = "message.rs"]
mod message;
#[path = "net_settings.rs"]
mod net_settings;
#[path = "organizer.rs"]
mod organizer;
#[path = "pack_export.rs"]
mod pack_export;
#[path = "preferences.rs"]
mod preferences;
#[path = "project.rs"]
mod project;
#[path = "project_settings.rs"]
mod project_settings;
#[path = "proxy.rs"]
mod proxy;
#[path = "remote.rs"]
mod remote;
#[path = "repeater.rs"]
mod repeater;
#[path = "rhai_filter.rs"]
mod rhai_filter;
#[path = "scan_launch.rs"]
mod scan_launch;
#[path = "scripts.rs"]
mod scripts;
#[path = "sequencer.rs"]
mod sequencer;
#[path = "settings.rs"]
mod settings;
#[path = "shared.rs"]
mod shared;
#[path = "shell.rs"]
mod shell;
#[path = "sitemap.rs"]
mod sitemap;
#[path = "tab_strip.rs"]
mod tab_strip;
#[path = "theme.rs"]
mod theme;
#[path = "tool_window.rs"]
mod tool_window;
#[path = "tools.rs"]
mod tools;
#[path = "traffic.rs"]
mod traffic;
#[path = "transfer.rs"]
mod transfer;
#[path = "versions.rs"]
mod versions;
#[path = "websocket.rs"]
mod websocket;
#[path = "widgets.rs"]
mod widgets;
#[path = "wireguard.rs"]
mod wireguard;
#[path = "ws_repeater.rs"]
mod ws_repeater;
#[path = "ws_transcript.rs"]
mod ws_transcript;

use std::{
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use clap::Parser;
use gpui::{
    component::{
        ActiveTheme, Disableable, FocusTrapElement, Icon, IconName, Selectable, Sizable, TitleBar,
        button::{Button, ButtonVariants},
        command::{Command, CommandItem, CommandState},
        h_flex,
        input::{Input, InputEvent, InputState},
        table::{TableEvent, TableState},
        tooltip::Tooltip,
        v_flex,
    },
    prelude::*,
    *,
};
use kage_rpc::projects::Projects;
use tokio::{
    runtime::{Builder, Handle},
    sync::mpsc,
    task::JoinHandle,
};

use actions::*;
use brand::Brand;
use connection::{Connection, ConnectionState};
use dashboard::{DashTab, TaskRef};
use events::{Level, now};
use launcher::{Launcher, StartupPlan};
use live::{Api, Issue, IssueDetail, Job, LiveUpdate, ScopeInfo};
use message::{MessageView, Part};
use preferences::{Store, Tool, ViewPrefs};
use remote::{Site, Tunnel};
use serde_json::{Value, json};
use settings::Settings;
use shared::{Handoff, Shared, ToolEvent};
use shell::{IssueTab, TargetTab, Uptime};
use theme::{CALLOUT, CAPTION, Metrics, TITLE, TITLE2, Typeset};
use tools::Views;
use traffic::Traffic;

#[derive(Parser)]
#[command(name = "Kage Proxy", version)]
struct Args {
    /// Open an existing project directory instead of the project chooser.
    #[arg(long)]
    data: Option<PathBuf>,
}

pub(super) fn run() -> anyhow::Result<()> {
    let args = Args::parse();
    let runtime = Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    let handle = runtime.handle().clone();
    let projects = Projects::of_user();
    let env = Arc::new(remote::Env::of_user());
    // Temporary projects and ssh sockets of crashed or killed app instances.
    handle.spawn(daemon::sweep_temporary(projects.clone()));
    let sweep = env.clone();
    handle.spawn_blocking(move || sweep.sweep());
    let startup = runtime.block_on(handle.spawn_blocking(move || {
        let dir = preferences::directory();
        let store = Store::load(dir.as_deref());
        let custom = store.prefs.theme_path.as_ref().map(std::fs::read_to_string);
        let project = args.data.map(|path| {
            let result = project::open_existing_or_data(&path);
            (path, result)
        });
        Startup {
            store,
            dir,
            projects,
            env,
            custom,
            project,
        }
    }))?;
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx| {
            gpui_kit::init(cx);
            theme::load_fonts(cx);
            actions::bind(cx, &startup.store.prefs);
            let initial = if matches!(&startup.project, Some((_, Ok(_)))) {
                size(px(1440.), px(900.))
            } else {
                size(px(902.), px(605.))
            };
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::centered(None, initial, cx)),
                window_min_size: Some(size(px(900.), px(600.))),
                ..TitleBar::window_options()
            };
            let open = gpui_kit::open_window(options, cx, move |window, cx| {
                window.set_window_title("Kage");
                // Linux WM_CLASS / Wayland app_id: matches StartupWMClass in kage.desktop.
                window.set_app_id("kage-desktop");
                cx.new(|cx| Desktop::new(handle, startup, window, cx))
            });
            cx.spawn(async move |cx| {
                if let Err(e) = open.await {
                    eprintln!("Cannot open Kage: {e:#}");
                    std::process::exit(1);
                }
                cx.update(|cx| cx.activate(true));
            })
            .detach();
        });
    Ok(())
}

struct Startup {
    store: Store,
    /// Where `store` is saved; `None` keeps it in memory.
    dir: Option<PathBuf>,
    /// Shared project registry for discovery, cleanup and `@gui`; absent in test windows.
    projects: Option<Projects>,
    /// What projects on other machines need here.
    env: Arc<remote::Env>,
    custom: Option<std::io::Result<String>>,
    project: Option<(PathBuf, std::io::Result<PathBuf>)>,
}

#[derive(Clone, Copy, PartialEq)]
enum Overlay {
    Launcher,
    Palette,
    Settings,
    About,
    Health,
    ImportSpec,
    Search,
    ScanLaunch,
    NewIssue,
    Report,
    ExportPack,
}

#[derive(Clone, Copy, PartialEq)]
enum Drawer {
    Events,
    Issues,
}

#[derive(Clone, Copy, PartialEq)]
enum HealthOp {
    Restart,
    Stop,
}

/// The local project `--data @gui` names and when a window of this app was last activated;
/// `None` withdraws it.
type Front = Option<(PathBuf, SystemTime)>;

/// Minimum time a live feed must stay up after `Ready` before another immediate retry runs.
const LIVE_STABLE: Duration = Duration::from_secs(5);

/// Allows one immediate reconnect after a `Watch`-only drop, then falls back to the
/// `connection::monitor` tick so a missing or broken stream never spins.
#[derive(Default)]
struct LiveRetry {
    immediate_spent: bool,
    ready_at: Option<Instant>,
}

impl LiveRetry {
    fn on_ready(&mut self, now: Instant) {
        self.ready_at = Some(now);
    }

    /// Returns `true` when `Lost` may trigger an immediate reconnect attempt.
    fn on_lost(&mut self, now: Instant) -> bool {
        let stayed_up = self
            .ready_at
            .take()
            .is_some_and(|t| now.saturating_duration_since(t) >= LIVE_STABLE);
        if stayed_up {
            self.immediate_spent = false;
        }
        if self.immediate_spent {
            return false;
        }
        self.immediate_spent = true;
        true
    }

    fn reset(&mut self) {
        self.immediate_spent = false;
        self.ready_at = None;
    }
}

struct Desktop {
    runtime: Handle,
    projects: Option<Projects>,
    env: Arc<remote::Env>,
    connection: Connection,
    monitor: Option<JoinHandle<()>>,
    /// The sessions of the project just left, closing over the connection `monitor` holds.
    closing: Option<JoinHandle<()>>,
    /// Keeps `monitor` from starting a remote daemon that is being stopped.
    monitor_hold: Arc<AtomicBool>,
    tx: mpsc::Sender<connection::Update>,
    _updates: Task<()>,
    /// When a window of this app last became active: `@gui` is the app used last.
    active_at: SystemTime,
    front_tx: Option<mpsc::UnboundedSender<Front>>,
    front_worker: Option<JoinHandle<()>>,
    /// The open project when it is temporary (closed on switch and quit).
    temporary: Option<PathBuf>,
    live: Option<JoinHandle<()>>,
    /// Even on the same connection, a replaced Watch may still have updates queued.
    live_generation: u64,
    live_pid: u32,
    live_retry: LiveRetry,
    live_tx: mpsc::Sender<(u64, LiveUpdate)>,
    _live_updates: Task<()>,
    api: Option<Api>,
    jobs: Vec<Job>,
    issues: Vec<Issue>,
    scope: Option<ScopeInfo>,
    task: TaskRef,
    task_detail: Option<Value>,
    /// Summary › Result shows the job result's JSON instead of its fields.
    job_result_raw: bool,
    /// Dashboard › Audit items of the selected scan job: its rows (`job.rows`, read
    /// incrementally after `audit_after`), the items they make, the two tables, and the
    /// picked item's exchange.
    audit_rows: Vec<shared::JobRow>,
    audit_after: Option<i64>,
    audit_list: Vec<dashboard::AuditItem>,
    audit_items: Entity<TableState<grid::Grid>>,
    audit_checks: Entity<TableState<grid::Grid>>,
    audit_selected: Option<String>,
    /// The picked check (its row's index in `audit_rows`), the requests it sent
    /// (`job.sent`, read when picked) and their table, and the picked request's
    /// Request / Response.
    audit_check: Option<usize>,
    audit_sent_list: Vec<Value>,
    audit_sent_task: Option<Task<()>>,
    audit_sent: Entity<TableState<grid::Grid>>,
    audit_messages: (Entity<MessageView>, Entity<MessageView>),
    audit_task: Option<Task<()>>,
    /// A row read was asked for while one ran: read again when it ends.
    audit_reload: bool,
    dash_tab: DashTab,
    task_filter: Entity<InputState>,
    /// Index into the Dashboard's job state filter.
    task_state: usize,
    /// A pending job.pause / resume / cancel / restart.
    job_op: Option<Task<()>>,
    /// The live tasks' settings (`config.show`), once read.
    live_cfg: Option<dashboard::LiveCfg>,
    /// A pending config.show / config.set of the live tasks.
    cfg_task: Option<Task<()>>,
    issue: Option<i64>,
    issue_detail: Option<IssueDetail>,
    issue_tab: IssueTab,
    /// Request and Response of the selected issue's exchange: one pair for the main view
    /// (Dashboard or Target) and one for the drawer, which can show at the same time.
    issue_messages: [(Entity<MessageView>, Entity<MessageView>); 2],
    pending: Option<StartupPlan>,
    drawer: Option<Drawer>,
    severity: Option<&'static str>,
    /// Issue search inputs: slot 0 for the main view (Target/Dashboard), slot 1 for the drawer.
    issue_filter: [Entity<InputState>; 2],
    health_notice: Option<String>,
    health_force: Option<HealthOp>,
    task_load: Option<Task<()>>,
    issue_load: Option<Task<()>>,
    /// Held by Restart/Stop and by closing a temporary project, so they never interleave.
    ops: Arc<tokio::sync::Mutex<()>>,
    daemon_task: Option<Task<()>>,
    /// `--data` or a linked project being opened; a start from the launcher replaces it.
    opening: Option<Task<()>>,
    uptime: Entity<Uptime>,
    store: Store,
    writer: Option<JoinHandle<()>>,
    _receipts: Option<Task<()>>,
    fonts: Vec<String>,
    custom: Option<String>,
    brand: Brand,
    metrics: Metrics,
    overlay: Option<Overlay>,
    root: FocusHandle,
    modal: FocusHandle,
    previous: Option<FocusHandle>,
    launcher: Launcher,
    settings: Settings,
    command: Entity<CommandState>,
    filter: Entity<InputState>,
    level: Option<Level>,
    /// The Event log's selected row (`Event::seq`).
    event: Option<u64>,
    picker: Option<Task<()>>,
    logo_task: Option<Task<()>>,
    _blink: Task<()>,
    theme_task: Option<Task<()>>,
    traffic: Entity<Traffic>,
    views: Views,
    _tool_events: Vec<Subscription>,
    target_tab: TargetTab,
    scope_rule: Entity<InputState>,
    /// Target › Scope's Test URL input, its verdict, and the recent scope edits.
    scope_test: Entity<InputState>,
    scope_test_task: Option<Task<()>>,
    scope_verdict: Option<(bool, String)>,
    scope_audit: Vec<Value>,
    scope_audit_task: Option<Task<()>>,
    scope_exclude: bool,
    scope_task: Option<Task<()>>,
    scope_error: Option<String>,
    /// Intercept on, and how many items it holds (status bar, title bar).
    intercept: (bool, usize),
    /// OAST interactions since Collaborator was last shown.
    oast_unseen: usize,
    /// Traffic import in flight (HAR, Burp, mitmproxy); Export HAR has its own slot.
    har_import_task: Option<Task<()>>,
    har_import_active: Option<transfer::ActiveImport>,
    har_export_task: Option<Task<()>>,
    import_spec: transfer::SpecDialog,
    global_search: Entity<global_search::GlobalSearch>,
    scan_launch: Entity<scan_launch::ScanLauncher>,
    new_issue: Entity<issue_forms::NewIssueForm>,
    report: Entity<issue_forms::ReportForm>,
    pack_export: Entity<pack_export::PackExportForm>,
    /// Issue triage (`issue.set`) in flight, and the detail's note inputs (slot 0 main, slot 1 drawer).
    triage_task: Option<Task<()>>,
    triage_note: [Entity<InputState>; 2],
    /// Issues ⌘-clicked in the list; "Set state" acts on them.
    issue_marked: std::collections::BTreeSet<i64>,
    /// The All issues state filter (`None`: any).
    issue_state: Option<&'static str>,
    /// Tools open in windows of their own.
    detached: Vec<Detached>,
}

/// A tool open in a window of its own; its events reach `Desktop` in the main window.
struct Detached {
    view: tools::ToolEntity,
    handle: AnyWindowHandle,
    _subscriptions: Vec<Subscription>,
}

/// Plays the logo's blink patterns while the window lives; reduced motion keeps the eyes open.
fn blink(cx: &mut Context<Desktop>) -> Task<()> {
    cx.spawn(async move |this, cx| {
        for frames in brand::BLINKS.iter().cycle() {
            for &(lid, ms) in *frames {
                let alive = this.update(cx, |app, cx| {
                    let lid = if cx.reduce_motion() { 1. } else { lid };
                    if app.brand.lid != lid {
                        app.brand.lid = lid;
                        cx.notify();
                    }
                });
                if alive.is_err() {
                    return;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(ms))
                    .await;
            }
        }
    })
}

fn field(placeholder: &'static str, window: &mut Window, cx: &mut App) -> Entity<InputState> {
    cx.new(|cx| InputState::new(window, cx).placeholder(placeholder))
}

/// A text field whose value is shown as dots until its reveal toggle is pressed (render it with
/// `.mask_toggle()`).
fn secret_field(
    placeholder: &'static str,
    window: &mut Window,
    cx: &mut App,
) -> Entity<InputState> {
    cx.new(|cx| {
        InputState::new(window, cx)
            .placeholder(placeholder)
            .masked(true)
    })
}

fn fill(
    field: &Entity<InputState>,
    text: impl Into<SharedString>,
    window: &mut Window,
    cx: &mut App,
) {
    field.update(cx, |state, cx| state.set_value(text.into(), window, cx));
}

impl Desktop {
    fn new(runtime: Handle, startup: Startup, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let Startup {
            mut store,
            dir,
            projects,
            env,
            custom,
            project,
        } = startup;
        let mut settings = Settings::new(window, cx);
        let custom = custom.and_then(|text| {
            match text.map_err(anyhow::Error::from).and_then(|s| {
                theme::validate_custom(&s, cx.theme())?;
                Ok(s)
            }) {
                Ok(s) => Some(s),
                Err(e) => {
                    settings.theme_error = Some(format!("Using the default theme: {e}"));
                    store.prefs.theme_path = None;
                    None
                }
            }
        });
        let fonts = cx.text_system().all_font_names();
        let metrics = theme::apply(&store.prefs, custom.as_deref(), &fonts, cx);
        // `theme::apply` keeps `metrics` and `ui_size` current from now on.
        cx.set_global(store.prefs.view.clone());
        cx.set_global(Shared {
            runtime: runtime.clone(),
            api: None,
            generation: 0,
            site: None,
            metrics,
            ui_size: store.prefs.ui_size,
        });
        let renderer = cx.svg_renderer();
        let scale = window.scale_factor();
        let mut brand = runtime
            .block_on(runtime.spawn_blocking(move || Brand::load(&renderer, scale)))
            .expect("logo worker")
            .expect("embedded Kage mark");
        brand.tint(metrics.ink, metrics.glow);

        let (front_tx, mut front_rx) = mpsc::unbounded_channel::<Front>();
        let registry = projects.clone();
        let front_worker = runtime.spawn(async move {
            while let Some(front) = front_rx.recv().await {
                let Some(projects) = registry.clone() else {
                    break;
                };
                let _ = tokio::task::spawn_blocking(move || match front {
                    Some((data, active_at)) => projects.set_front_at(Some(&data), active_at),
                    None => projects.set_front(None),
                })
                .await;
            }
        });
        let (tx, mut rx) = mpsc::channel(16);
        let updates = cx.spawn(async move |this, cx| {
            while let Some(update) = rx.recv().await {
                if this
                    .update(cx, |app, cx| {
                        if app.connection.accept(update) {
                            if app.connection.state == ConnectionState::Connected {
                                app.live_retry.reset();
                            }
                            app.sync_clock(cx);
                            cx.notify();
                        }
                        app.ensure_live(cx);
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let (live_tx, mut live_rx) = mpsc::channel(64);
        let live_updates = cx.spawn_in(window, async move |this, cx| {
            while let Some((generation, update)) = live_rx.recv().await {
                if this
                    .update_in(cx, |app, window, cx| {
                        if app.live.is_some() && generation == app.live_generation {
                            app.apply_live(update, window, cx);
                            cx.notify();
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let (writer, receipts) = if let Some(dir) = dir {
            let (mut rx, writer) = store.start(&runtime, dir);
            let task = cx.spawn(async move |this, cx| {
                while rx.changed().await.is_ok() {
                    let r = rx.borrow_and_update().clone();
                    if this
                        .update(cx, |app, cx| {
                            app.store.receipt(r);
                            cx.notify();
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            });
            (Some(writer), Some(task))
        } else {
            (None, None)
        };
        cx.on_app_quit(|app, cx| {
            app.shutdown(cx);
            async {}
        })
        .detach();
        cx.on_release(|app, cx| app.shutdown(cx)).detach();
        // A focused element that leaves the tree (a tab switch, a closed panel) leaves nothing
        // focused, and actions then dispatch from the window root, outside the KageShell key
        // context: shortcuts and `dispatch` buttons stop working. Give focus back to the shell.
        cx.on_focus_lost(window, |app, window, cx| {
            if app.overlay.is_some() {
                app.modal.focus(window, cx);
            } else {
                app.root.focus(window, cx);
            }
        })
        .detach();
        cx.observe_window_bounds(window, |app, window, cx| {
            if window.scale_factor() != app.brand.scale {
                app.load_logo(window, cx);
            }
        })
        .detach();
        cx.observe_window_activation(window, |app, window, _| {
            if window.is_window_active() {
                app.window_activated();
            }
        })
        .detach();
        let filter = field("Search events…", window, cx);
        cx.subscribe(&filter, |_, _, e: &InputEvent, cx| {
            if matches!(e, InputEvent::Change) {
                cx.notify()
            }
        })
        .detach();
        let task_filter = field("Search tasks", window, cx);
        cx.subscribe(&task_filter, |_, _, e: &InputEvent, cx| {
            if matches!(e, InputEvent::Change) {
                cx.notify()
            }
        })
        .detach();
        let issue_filter = [(); 2].map(|()| {
            let input = field("Search issues…", window, cx);
            cx.subscribe(&input, |_, _, e: &InputEvent, cx| {
                if matches!(e, InputEvent::Change) {
                    cx.notify()
                }
            })
            .detach();
            input
        });
        let traffic = cx.new(|_| Traffic::default());
        let (views, mut tool_events) = Views::new(&traffic, &store.prefs, window, cx);
        let global_search = cx.new(|cx| global_search::GlobalSearch::new(window, cx));
        let scan_launch = cx.new(|cx| scan_launch::ScanLauncher::new(window, cx));
        let new_issue = cx.new(|cx| issue_forms::NewIssueForm::new(window, cx));
        let triage_note = [(); 2].map(|()| {
            let input = field("Note (Enter saves)", window, cx);
            tool_events.push(cx.subscribe_in(
                &input,
                window,
                |app, input, event: &InputEvent, window, cx| {
                    if matches!(event, InputEvent::PressEnter { .. })
                        && let Some(id) = app.issue
                    {
                        let note = input.read(cx).value().to_string();
                        app.triage(vec![id], json!({"note": note}), window, cx);
                    }
                },
            ));
            input
        });
        let report = cx.new(|cx| issue_forms::ReportForm::new(window, cx));
        let pack_export = cx.new(|cx| pack_export::PackExportForm::new(window, cx));
        tool_events.push(cx.subscribe_in(
            &pack_export,
            window,
            |app, _, event: &ToolEvent, window, cx| {
                if app.overlay == Some(Overlay::ExportPack) {
                    app.dismiss(window, cx);
                }
                app.tool_event(None, event, window, cx)
            },
        ));
        tool_events.push(cx.subscribe_in(
            &new_issue,
            window,
            |app, _, event: &ToolEvent, window, cx| {
                if app.overlay == Some(Overlay::NewIssue) {
                    app.dismiss(window, cx);
                }
                app.tool_event(None, event, window, cx)
            },
        ));
        tool_events.push(cx.subscribe_in(
            &report,
            window,
            |app, _, event: &ToolEvent, window, cx| {
                if app.overlay == Some(Overlay::Report) {
                    app.dismiss(window, cx);
                }
                app.tool_event(None, event, window, cx)
            },
        ));
        tool_events.push(cx.subscribe_in(
            &scan_launch,
            window,
            |app, _, event: &ToolEvent, window, cx| {
                if app.overlay == Some(Overlay::ScanLaunch) {
                    app.dismiss(window, cx);
                }
                app.tool_event(None, event, window, cx)
            },
        ));
        tool_events.push(cx.subscribe_in(
            &global_search,
            window,
            |app, _, event: &ToolEvent, window, cx| {
                if app.overlay == Some(Overlay::Search) {
                    app.dismiss(window, cx);
                }
                app.tool_event(None, event, window, cx)
            },
        ));
        tool_events.push(cx.subscribe_in(
            &global_search,
            window,
            |app, _, event: &global_search::SearchEvent, window, cx| {
                if app.overlay == Some(Overlay::Search) {
                    app.dismiss(window, cx);
                }
                match event {
                    global_search::SearchEvent::OpenIssue(id) => {
                        if app.drawer != Some(Drawer::Issues) {
                            app.toggle_drawer(Drawer::Issues, window, cx);
                        }
                        app.select_issue(*id, window, cx);
                    }
                    global_search::SearchEvent::ShowOrganizer => {
                        app.select_tool(Tool::Organizer, window, cx)
                    }
                }
            },
        ));
        let audit_items = grid::state(
            grid::Grid::new(&[
                ("#", 48.),
                ("Host", 180.),
                ("Path", 320.),
                ("Checks", 70.),
                ("Issues", 70.),
                ("Errors", 70.),
                ("Time (ms)", 90.),
                ("Status", 110.),
            ]),
            window,
            cx,
        );
        let audit_checks = grid::state(
            grid::Grid::new(&[
                ("Check", 150.),
                ("Issues", 60.),
                ("Time (ms)", 80.),
                ("Status", 70.),
                ("Error", 360.),
            ]),
            window,
            cx,
        );
        tool_events.push(cx.subscribe(
            &audit_items,
            |app: &mut Self, table, e: &TableEvent, cx| {
                if let TableEvent::SelectRow(row) = e
                    && let Some(ix) = table.read(cx).delegate().key(*row)
                    && let Some(item) = app.audit_list.get(ix)
                {
                    app.audit_selected = Some(item.x.clone());
                    app.refill_audit_checks(cx);
                    cx.notify();
                }
            },
        ));
        let audit_sent = grid::state(
            grid::Grid::new(&[
                ("#", 40.),
                ("Method", 70.),
                ("URL", 340.),
                ("Status", 60.),
                ("Length", 70.),
                ("Time (ms)", 80.),
            ]),
            window,
            cx,
        );
        // A reload re-selects the same check row: only a different pick resets the requests.
        tool_events.push(cx.subscribe_in(
            &audit_checks,
            window,
            |app: &mut Self, table, e: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(row) = e {
                    let check = table.read(cx).delegate().key(*row);
                    if check != app.audit_check {
                        app.pick_audit_check(check, cx);
                        app.load_audit_exchange(None, window, cx);
                        cx.notify();
                    }
                }
            },
        ));
        tool_events.push(cx.subscribe_in(
            &audit_sent,
            window,
            |app: &mut Self, table, e: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(row) = e
                    && let Some(i) = table.read(cx).delegate().key(*row)
                    && let Some(sent) = app.audit_sent_list.get(i)
                {
                    // An unrecorded request has no exchange to show.
                    let x = sent["x"]
                        .as_str()
                        .filter(|x| !x.is_empty())
                        .map(str::to_owned);
                    app.load_audit_exchange(x, window, cx);
                }
            },
        ));
        let scope_rule = field("Rule: host, *.suffix, CIDR or URL prefix", window, cx);
        let scope_test = field("https://host/path to test", window, cx);
        tool_events.push(cx.subscribe_in(
            &scope_test,
            window,
            |app, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    app.test_scope(window, cx);
                }
            },
        ));
        cx.subscribe_in(&scope_rule, window, |app, _, e: &InputEvent, window, cx| {
            if matches!(e, InputEvent::PressEnter { .. }) {
                app.add_scope_rule(window, cx);
            }
        })
        .detach();
        let mut app = Self {
            runtime,
            connection: Connection::default(),
            projects,
            env,
            monitor: None,
            closing: None,
            monitor_hold: Arc::default(),
            tx,
            _updates: updates,
            active_at: SystemTime::now(),
            front_tx: Some(front_tx),
            front_worker: Some(front_worker),
            temporary: None,
            live: None,
            live_generation: 0,
            live_pid: 0,
            live_retry: LiveRetry::default(),
            live_tx,
            _live_updates: live_updates,
            api: None,
            jobs: Vec::new(),
            issues: Vec::new(),
            scope: None,
            task: TaskRef::default(),
            task_detail: None,
            job_result_raw: false,
            audit_rows: Vec::new(),
            audit_after: None,
            audit_list: Vec::new(),
            audit_items,
            audit_checks,
            audit_selected: None,
            audit_check: None,
            audit_sent_list: Vec::new(),
            audit_sent_task: None,
            audit_sent,
            audit_messages: Self::message_pair(window, cx),
            audit_task: None,
            audit_reload: false,
            dash_tab: DashTab::default(),
            task_filter,
            task_state: 0,
            job_op: None,
            live_cfg: None,
            cfg_task: None,
            issue: None,
            issue_detail: None,
            issue_tab: IssueTab::Advisory,
            issue_messages: [(); 2].map(|()| Self::message_pair(window, cx)),
            pending: None,
            drawer: None,
            severity: None,
            issue_filter,
            health_notice: None,
            health_force: None,
            task_load: None,
            issue_load: None,
            ops: Arc::default(),
            daemon_task: None,
            opening: None,
            uptime: cx.new(|_| Uptime::default()),
            store,
            writer,
            _receipts: receipts,
            fonts,
            custom,
            brand,
            metrics,
            overlay: None,
            root: cx.focus_handle(),
            modal: cx.focus_handle(),
            previous: None,
            launcher: Launcher::new(window, cx),
            settings,
            command: cx.new(|cx| CommandState::new(window, cx)),
            filter,
            level: None,
            event: None,
            picker: None,
            logo_task: None,
            _blink: blink(cx),
            theme_task: None,
            traffic,
            views,
            _tool_events: tool_events,
            target_tab: TargetTab::default(),
            scope_rule,
            scope_test,
            scope_test_task: None,
            scope_verdict: None,
            scope_audit: Vec::new(),
            scope_audit_task: None,
            scope_exclude: false,
            scope_task: None,
            scope_error: None,
            intercept: (false, 0),
            oast_unseen: 0,
            har_import_task: None,
            har_import_active: None,
            har_export_task: None,
            import_spec: transfer::SpecDialog::new(window, cx),
            global_search,
            scan_launch,
            new_issue,
            report,
            pack_export,
            triage_task: None,
            triage_note,
            issue_marked: std::collections::BTreeSet::new(),
            issue_state: None,
            detached: Vec::new(),
        };
        app.root.focus(window, cx);
        match project {
            Some((_, Ok(data))) => app.open_site(data.into(), window, cx),
            invalid => {
                app.show(Overlay::Launcher, window, cx);
                if let Some((path, Err(e))) = invalid {
                    app.launcher.set_existing(path.into(), window, cx);
                    app.launcher.error = Some(e.to_string().into());
                }
            }
        }
        app
    }

    /// `--data` and linked projects: starts the project's daemon when none runs (like Open
    /// existing), then connects.
    fn open_site(&mut self, site: Site, window: &mut Window, cx: &mut Context<Self>) {
        let (env, asked) = (self.env.clone(), site.clone());
        let job = self.runtime.spawn(async move {
            daemon::start(&env, asked, None, /* create= */ false).await
        });
        self.opening = Some(cx.spawn_in(window, async move |this, cx| {
            let _abort = shared::AbortOnDrop(job.abort_handle());
            let result = job.await.map_err(|e| e.to_string().into()).and_then(|r| r);
            let _ = this.update_in(cx, |app, window, cx| match result {
                Ok(started) => {
                    app.opening = None;
                    app.store.prefs.remember_site(&started.site);
                    app.store.queue();
                    app.connect_over(started, window, cx);
                }
                Err(e) => {
                    app.opening = None;
                    app.show(Overlay::Launcher, window, cx);
                    app.launcher.set_existing(site, window, cx);
                    app.launcher.error = Some(e);
                }
            });
        }));
    }

    fn shutdown(&mut self, cx: &mut App) {
        // Drop any in-flight launcher start first so its temporary cleanup runs before exit.
        self.launcher.abort_start();
        // Detached Repeater tabs go to the main Repeater first: one write saves them all.
        self.close_detached(cx);
        self.views.flush_repeater(cx);
        self.views.flush_intruder(cx);
        let quitting = self.front_tx.is_some();
        if let Some(tx) = self.front_tx.take() {
            let _ = tx.send(None);
        }
        if let Some(task) = self.front_worker.take() {
            let flush = async { tokio::time::timeout(Duration::from_secs(2), task).await };
            let _ = self.runtime.block_on(flush);
        }
        self.connection.generation += 1;
        let api = self.api.take();
        self.sync_shared(cx);
        if let Some(task) = self.live.take() {
            task.abort();
        }
        if self.temporary.is_none() && quitting {
            // The file picker may still hold credentials. Remove its remote copies before the
            // tunnel closes, within the same deadline as session cleanup.
            let site = self.connection.project.as_ref();
            let close = async {
                tokio::time::timeout(Duration::from_secs(2), async {
                    tokio::join!(
                        async {
                            if let Some(api) = api {
                                live::close_sessions(api).await;
                            }
                        },
                        async {
                            if let Some(site) = site {
                                transfer::cleanup_remote(site, transfer::Cleanup::Quit).await;
                            }
                        }
                    );
                })
                .await
            };
            let _ = self.runtime.block_on(close);
        }
        // After the sessions: the ssh connection of a remote project ends with this task.
        self.launcher.close_remote();
        if let Some(task) = self.monitor.take() {
            task.abort();
            let ended = async { tokio::time::timeout(Duration::from_secs(2), task).await };
            let _ = self.runtime.block_on(ended);
        }
        if let Some(dir) = self.temporary.take() {
            // The timer needs the runtime's context: build it inside the future.
            let ops = self.ops.clone();
            let projects = self.projects.clone();
            let close = async {
                tokio::time::timeout(Duration::from_secs(12), async {
                    let _op = ops.lock_owned().await;
                    daemon::close_temporary(dir, projects).await
                })
                .await
            };
            if self.runtime.block_on(close).is_err() {
                eprintln!("Kage: temporary project cleanup timed out");
            }
        }
        let cleanups = self.launcher.take_temporary_cleanups();
        if !cleanups.is_empty() {
            let close = async {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
                for job in cleanups {
                    if tokio::time::timeout_at(deadline, job).await.is_err() {
                        eprintln!("Kage: temporary project cleanup timed out");
                        break;
                    }
                }
            };
            self.runtime.block_on(close);
        }
        self.store.close();
        // GPUI limits async quit handlers. Drain the sole writer before returning to AppKit.
        if let Some(task) = self.writer.take()
            && let Err(e) = self.runtime.block_on(task)
        {
            eprintln!("Preferences writer: {e}");
        }
    }

    fn sync_clock(&self, cx: &mut App) {
        self.uptime
            .update(cx, |clock, cx| clock.sync(&self.connection, cx));
    }

    /// The main window or a tool's own window became active.
    pub(super) fn window_activated(&mut self) {
        self.active_at = SystemTime::now();
        self.publish_front();
    }

    /// Publishes the open project for `--data @gui`. It stays published while its daemon is
    /// away: `Projects::front` checks the daemon itself. A project on another machine is none
    /// that `@gui` could name here, and withdraws the one shown before.
    fn publish_front(&self) {
        if let (Some(site), Some(tx)) = (&self.connection.project, &self.front_tx) {
            let _ = tx.send(site.local().map(|data| (data.to_owned(), self.active_at)));
        }
    }

    /// Publishes the connection to the tool views (`Shared`).
    fn sync_shared(&self, cx: &mut App) {
        let shared = cx.global_mut::<Shared>();
        shared.api = self.api.clone();
        shared.generation = self.connection.generation;
        shared.site = self.connection.project.clone();
    }

    pub(super) fn select_tool(&mut self, tool: Tool, window: &mut Window, cx: &mut Context<Self>) {
        if tool == Tool::Collaborator {
            self.oast_unseen = 0;
        }
        self.store.prefs.tool = tool;
        self.store.queue();
        self.root.focus(window, cx);
        cx.notify();
    }

    /// Proxy › Intercept (status bar, title bar).
    fn show_intercept(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.select_tool(Tool::Proxy, window, cx);
        self.views.show_intercept(window, cx);
    }

    /// Target › Scope (the title bar's scope pill, the Dashboard's Scope settings link).
    pub(super) fn show_scope(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.target_tab = TargetTab::Scope;
        self.select_tool(Tool::Target, window, cx);
    }

    /// Target › Issue definitions (palette, Settings › Scanner).
    pub(super) fn show_issue_definitions(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.target_tab = TargetTab::IssueDefs;
        self.select_tool(Tool::Target, window, cx);
    }

    /// "Toggle intercept" (palette, ⌘⌥I). Every Proxy view, detached ones too, shows the new
    /// state; `icpt.on` and `icpt.off` are idempotent, so repeating them is harmless.
    fn toggle_intercept(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let on = !self.intercept.0;
        self.views.set_intercept(on, window, cx);
        self.each_detached(cx, |v, w, cx| v.set_intercept(on, w, cx));
    }

    /// A tool view's event; `from` is the emitting view (`None` for Desktop's own views).
    fn tool_event(
        &mut self,
        from: Option<EntityId>,
        event: &ToolEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            ToolEvent::SendTo(tool, handoff) => self.route(*tool, handoff.clone(), window, cx),
            ToolEvent::Info(line) => {
                self.connection
                    .events
                    .push(Level::Info, "desktop", line.clone());
                cx.notify();
            }
            ToolEvent::Error(line) => {
                self.connection
                    .events
                    .push(Level::Error, "desktop", line.clone());
                cx.notify();
            }
            ToolEvent::DefaultBrowser(name) => {
                self.store.prefs.default_browser = name.clone();
                self.store.queue();
                self.sync_default_browser(cx);
            }
            ToolEvent::InterceptSettings(prefs) => {
                self.store.prefs.intercept = (**prefs).clone();
                self.store.queue();
                self.sync_proxy_prefs(from, window, cx);
            }
            ToolEvent::HistoryFilter(settings) => {
                self.store.prefs.history_filter = settings.clone();
                self.store.queue();
                self.sync_proxy_prefs(from, window, cx);
            }
            ToolEvent::Intercept { on, held } => {
                let flipped = self.intercept.0 != *on;
                if self.intercept != (*on, *held) {
                    self.intercept = (*on, *held);
                    cx.notify();
                }
                // The other Proxy views reload; they report the same state, which ends here.
                if flipped {
                    self.views.intercept_changed(from, window, cx);
                    self.each_detached(cx, |v, w, cx| v.intercept_changed(from, w, cx));
                }
            }
            ToolEvent::Detach(tool, handoff) => self.detach(*tool, handoff.clone(), window, cx),
            ToolEvent::Show(tool) => {
                window.activate_window();
                self.select_tool(*tool, window, cx);
            }
            ToolEvent::ExportHar { host } => self.export_har(host.clone(), window, cx),
            ToolEvent::RevealExchange(id) => {
                window.activate_window();
                self.select_tool(Tool::Proxy, window, cx);
                if !self.views.reveal_exchange(id, window, cx) {
                    self.connection.events.push(
                        Level::Info,
                        "desktop",
                        "Not in the current Proxy view: clear the filter".to_owned(),
                    );
                    cx.notify();
                }
            }
            ToolEvent::Scan(target) => self.open_scan((**target).clone(), window, cx),
            ToolEvent::NewIssue(exchange) => self.open_new_issue(exchange.clone(), window, cx),
            ToolEvent::ExportPack(target) => self.open_export_pack((**target).clone(), window, cx),
            ToolEvent::OpenIssue(id) => {
                if self.drawer != Some(Drawer::Issues) {
                    self.toggle_drawer(Drawer::Issues, window, cx);
                }
                self.select_issue(*id, window, cx);
            }
            ToolEvent::OpenEventStream(id) => {
                window.activate_window();
                self.select_tool(Tool::Proxy, window, cx);
                self.views.open_event_stream(id, window, cx);
            }
            ToolEvent::ViewPrefs => {
                self.store.prefs.view = cx.global::<ViewPrefs>().clone();
                self.store.queue();
            }
        }
    }

    /// Shows the stored default browser profile in every view.
    fn sync_default_browser(&self, cx: &mut App) {
        let name = &self.store.prefs.default_browser;
        self.views.default_browser(name, cx);
        self.each_detached(cx, |v, _, cx| v.default_browser(name, cx));
    }

    /// Shows the stored intercept rules and history filter in every Proxy view but `from`,
    /// the one that changed them.
    fn sync_proxy_prefs(
        &mut self,
        from: Option<EntityId>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let prefs = &self.store.prefs;
        self.views.apply_prefs(from, prefs, window, cx);
        self.each_detached(cx, |v, w, cx| v.apply_prefs(from, prefs, w, cx));
    }

    /// "Send to …": hands `handoff` to `tool`, then shows it, except for the collecting
    /// tools (Burp keeps the current tab for those).
    /// Export pack… of `target`.
    pub(super) fn open_export_pack(
        &mut self,
        target: pack_export::PackTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.activate_window();
        self.show(Overlay::ExportPack, window, cx);
        self.pack_export
            .update(cx, |f, cx| f.open(target, window, cx));
    }

    /// New issue…, on `exchange` when filed from History.
    pub(super) fn open_new_issue(
        &mut self,
        exchange: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.activate_window();
        self.show(Overlay::NewIssue, window, cx);
        self.new_issue
            .update(cx, |f, cx| f.open(exchange, window, cx));
    }

    /// New scan… on `target`.
    pub(super) fn open_scan(
        &mut self,
        target: scan_launch::ScanTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.activate_window();
        self.show(Overlay::ScanLaunch, window, cx);
        self.scan_launch
            .update(cx, |s, cx| s.open(target, window, cx));
    }

    fn route(&mut self, tool: Tool, handoff: Handoff, window: &mut Window, cx: &mut Context<Self>) {
        self.views.deliver(tool, handoff, window, cx);
        window.activate_window();
        match tool {
            Tool::Organizer | Tool::Comparer | Tool::Sequencer => {
                self.connection.events.push(
                    Level::Info,
                    "desktop",
                    format!("Sent to {}", tool.label()),
                );
                cx.notify();
            }
            _ => self.select_tool(tool, window, cx),
        }
    }

    fn connect(
        &mut self,
        site: Site,
        temporary: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.connect_inner(site, None, temporary, true, window, cx);
    }

    /// Connects to a project whose daemon was just started, over its ssh connection if it has
    /// one.
    fn connect_over(
        &mut self,
        started: daemon::Started,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let daemon::Started { site, tunnel } = started;
        self.connect_inner(site, tunnel, false, true, window, cx);
    }

    pub(super) fn connect_inner(
        &mut self,
        site: Site,
        tunnel: Option<Tunnel>,
        temporary: bool,
        dismiss_overlay: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let switched = self.connection.project.as_ref() != Some(&site);
        if switched {
            self.pending.take_if(|plan| plan.site != site);
            self.level = None;
            self.severity = None;
            fill(&self.filter, "", window, cx);
            for input in &self.issue_filter {
                fill(input, "", window, cx);
            }
            self.close_detached(cx);
            self.reset_live(window, cx);
            if let Some(previous) = self
                .temporary
                .take_if(|p| Some(p.as_path()) != site.local())
            {
                let ops = self.ops.clone();
                let projects = self.projects.clone();
                let (closed, done) = tokio::sync::oneshot::channel();
                let job = self.runtime.spawn(async move {
                    let _op = ops.lock_owned().await;
                    daemon::close_temporary(previous, projects).await;
                    let _ = closed.send(());
                });
                // A quit right after the switch waits for it: its kaged never exits by itself.
                self.launcher.track_cleanup(job);
                cx.spawn(async move |this, cx| {
                    if done.await.is_ok() {
                        let _ = this.update(cx, |app, cx| {
                            app.connection.events.push(
                                Level::Info,
                                "connection",
                                "Closed temporary project",
                            );
                            cx.notify();
                        });
                    }
                })
                .detach();
            }
        }
        if temporary {
            self.temporary = site.local().map(Path::to_path_buf);
        }
        if self.connection.project.is_none()
            && self.overlay == Some(Overlay::Launcher)
            && window.viewport_size().width <= px(902.)
        {
            let bounds = Bounds::centered(None, size(px(1440.), px(900.)), cx);
            window.resize(bounds.size);
        }
        window.set_window_title(&format!("{} — Kage", site.title()));
        self.connection.select(site.clone());
        self.publish_front();
        // A Restart can end while another dialog is open: it closes none but its own, and never
        // the launcher while that starts another project.
        let dismiss = match self.overlay {
            Some(Overlay::Launcher) => !self.launcher.starting,
            Some(Overlay::Health) => true,
            Some(_) => switched,
            None => false,
        };
        if dismiss_overlay && dismiss {
            self.dismiss(window, cx);
        }
        self.sync_clock(cx);
        let mut old = self.monitor.take();
        if let Some(closing) = self.closing.take()
            && let Some(left) = old.take()
        {
            // Without the connection, traffic held for this app's Intercept would stay held.
            let job = self.runtime.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(3), closing).await;
                left.abort();
                let _ = left.await;
            });
            self.launcher.track_cleanup(job);
        }
        if let Some(handle) = &old {
            handle.abort();
        }
        let generation = self.connection.generation;
        let tx = self.tx.clone();
        self.monitor_hold = Arc::default();
        let hold = self.monitor_hold.clone();
        self.monitor = Some(self.runtime.spawn(async move {
            if let Some(task) = old {
                let _ = task.await;
            }
            connection::monitor(site, tunnel, hold, generation, tx).await;
        }));
        // The feed of the previous generation is dropped; ensure_live restarts it.
        if let Some(task) = self.live.take() {
            task.abort();
        }
        self.api = None;
        self.sync_shared(cx);
        cx.notify();
    }

    /// Forgets the live state of the previous project.
    fn reset_live(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(task) = self.live.take() {
            task.abort();
        }
        self.live_retry.reset();
        if let Some(api) = self.api.take() {
            self.closing = Some(self.runtime.spawn(live::close_sessions(api)));
        }
        self.sync_shared(cx);
        self.traffic.update(cx, |t, cx| t.clear(cx));
        self.views.reset(window, cx);
        self.scope_task = None;
        self.scope_error = None;
        fill(&self.scope_rule, "", window, cx);
        self.jobs.clear();
        self.issues.clear();
        self.scope = None;
        self.task = TaskRef::LiveAudit;
        self.dash_tab = DashTab::Summary;
        self.job_op = None;
        self.task_detail = None;
        self.clear_audit(cx);
        self.issue = None;
        self.issue_detail = None;
        self.issue_tab = IssueTab::Advisory;
        self.load_issue_exchange(None, window, cx);
        self.task_load = None;
        self.issue_load = None;
        self.health_notice = None;
        self.health_force = None;
        self.intercept = (false, 0);
        self.oast_unseen = 0;
        self.live_cfg = None;
        self.cfg_task = None;
        self.scope_test_task = None;
        self.scope_verdict = None;
        self.scope_audit.clear();
        self.scope_audit_task = None;
        if let Some(active) = self.har_import_active.take() {
            active.cancel();
        }
        self.har_import_task = None;
        self.har_export_task = None;
        self.import_spec.clear(window, cx);
        self.issue_marked.clear();
        self.issue_state = None;
        self.triage_task = None;
        fill(&self.scope_test, "", window, cx);
        for input in &self.triage_note {
            fill(input, "", window, cx);
        }
        if self.connection.project.is_some() {
            self.settings.clear_project(window, cx);
        }
        self.global_search.update(cx, |v, cx| v.clear(window, cx));
        self.scan_launch.update(cx, |v, cx| v.clear(window, cx));
        self.new_issue.update(cx, |v, cx| v.clear(window, cx));
        self.report.update(cx, |v, cx| v.clear(window, cx));
        self.pack_export.update(cx, |v, cx| v.clear(window, cx));
    }

    /// (Re)starts the live feed once the daemon answers, and whenever it stopped or the
    /// daemon was replaced.
    fn ensure_live(&mut self, _cx: &mut Context<Self>) {
        if self.connection.state != ConnectionState::Connected {
            return;
        }
        let (Some(info), Some(site)) = (&self.connection.info, &self.connection.project) else {
            return;
        };
        if self
            .live
            .as_ref()
            .is_some_and(|t| !t.is_finished() && self.live_pid == info.pid)
        {
            return;
        }
        if let Some(task) = self.live.take() {
            task.abort();
        }
        self.live_pid = info.pid;
        let (endpoint, keys) = (info.endpoint.clone(), daemon::session_keys(site));
        let since = self.connection.seen;
        self.live_generation += 1;
        let generation = self.live_generation;
        let tx = self.live_tx.clone();
        self.live = Some(
            self.runtime
                .spawn(live::run(endpoint, keys, since, generation, tx)),
        );
    }

    fn restart_live(&mut self, cx: &mut Context<Self>) {
        if let Some(task) = self.live.take() {
            task.abort();
        }
        self.live_retry.reset();
        self.api = None;
        self.sync_shared(cx);
        self.ensure_live(cx);
        cx.notify();
    }

    fn apply_live(&mut self, update: LiveUpdate, window: &mut Window, cx: &mut Context<Self>) {
        match update {
            LiveUpdate::Ready(api) => {
                self.live_retry.on_ready(Instant::now());
                self.api = Some(api.clone());
                self.sync_shared(cx);
                if self.overlay == Some(Overlay::Settings) {
                    self.reconnect_settings(window, cx);
                }
                self.views.ready(window, cx);
                self.each_detached(cx, |v, w, cx| v.ready(w, cx));
                if self.task.job().is_some() {
                    self.load_task(cx);
                }
                self.load_live_cfg(window, cx);
                let site = self.connection.project.as_ref();
                if let Some(plan) = self.pending.take_if(|p| Some(&p.site) == site) {
                    self.run_plan(plan, api, cx);
                }
            }
            LiveUpdate::Jobs(jobs) => {
                let changed = self.task.job().is_some_and(|id| {
                    let old = self.jobs.iter().find(|j| j.id == id);
                    let new = jobs.iter().find(|j| j.id == id);
                    old != new
                });
                self.jobs = jobs;
                self.views.jobs(&self.jobs, window, cx);
                let jobs = self.jobs.clone();
                self.each_detached(cx, |v, w, cx| v.jobs(&jobs, w, cx));
                if changed {
                    self.load_task(cx);
                }
            }
            LiveUpdate::History { rows, total } => {
                self.traffic.update(cx, |t, cx| t.push(rows, total, cx))
            }
            LiveUpdate::Backlog { rows, older, total } => self
                .traffic
                .update(cx, |t, cx| t.push_backlog(rows, older, total, cx)),
            // Deletes and notes from any client (the CLI, an agent, this app's own calls).
            LiveUpdate::HistoryRemoved(removal) => {
                self.traffic.update(cx, |t, cx| t.remove(removal, cx))
            }
            LiveUpdate::HistoryAnnotated { ids, hl, note } => self.traffic.update(cx, |t, cx| {
                t.annotate(&ids, hl.as_deref(), note.as_deref(), cx)
            }),
            LiveUpdate::Issues(issues) => {
                let changed = self.issue.is_some_and(|id| {
                    let old = self.issues.iter().find(|i| i.id == id);
                    let new = issues.iter().find(|i| i.id == id);
                    old != new
                });
                self.views
                    .sitemap
                    .update(cx, |v, cx| v.set_issues(&issues, cx));
                self.issues = issues;
                if changed && let Some(id) = self.issue {
                    self.load_issue_detail(id, false, window, cx);
                }
            }
            LiveUpdate::Scope(scope) => {
                self.scope_verdict = None;
                self.scope_test_task = None;
                self.load_scope_audit(window, cx);
                self.views.scope(&scope, window, cx);
                self.each_detached(cx, |v, w, cx| v.scope(&scope, w, cx));
                self.global_search
                    .update(cx, |s, cx| s.set_scope(&scope, cx));
                self.scope = Some(scope);
            }
            LiveUpdate::Event {
                seq,
                kind,
                line,
                ts,
                replayed,
            } => {
                if !replayed {
                    self.views.event(&kind, window, cx);
                    self.each_detached(cx, |v, w, cx| v.event(&kind, w, cx));
                    if matches!(kind.as_str(), "listener-started" | "listener-stopped")
                        && self.overlay == Some(Overlay::Settings)
                    {
                        self.load_net(window, cx);
                    }
                    if kind == "issue-set"
                        && let Some(id) = self.issue
                        && events::issue_ref(&line) == Some(id)
                    {
                        self.load_issue_detail(id, false, window, cx);
                    }
                    let collaborator_open = self
                        .detached
                        .iter()
                        .any(|d| matches!(d.view, tools::ToolEntity::Collaborator(_)));
                    if kind == "oast"
                        && self.store.prefs.tool != Tool::Collaborator
                        && !collaborator_open
                    {
                        self.oast_unseen += 1;
                    }
                }
                self.connection
                    .events
                    .push_at(live::level(&kind), &kind, ts, line);
                // Not the maximum: the numbers start over when the daemon's event log does.
                if seq > 0 {
                    self.connection.seen = seq;
                }
            }
            LiveUpdate::Lost(msg) => {
                self.connection.events.push(
                    Level::Warning,
                    "connection",
                    format!("Live updates stopped: {msg}"),
                );
                self.api = None;
                self.sync_shared(cx);
                if let Some(task) = self.live.take() {
                    task.abort();
                }
                if self.live_retry.on_lost(Instant::now()) {
                    self.ensure_live(cx);
                }
            }
        }
    }

    fn select_task(&mut self, task: TaskRef, cx: &mut Context<Self>) {
        if self.task != task {
            self.task = task;
            self.dash_tab = DashTab::Summary;
            self.task_detail = None;
            self.clear_audit(cx);
        }
        self.load_task(cx);
        cx.notify();
    }

    fn load_task(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.task.job() else { return };
        let Some(mut api) = self.api.clone() else {
            return;
        };
        let generation = self.connection.generation;
        let job = self.runtime.spawn(async move {
            live::call::<Value>(&mut api, true, "job.show", json!({"job": id.to_string()})).await
        });
        self.task_load = Some(cx.spawn(async move |this, cx| {
            let Ok(result) = job.await else { return };
            let _ = this.update(cx, |app, cx| {
                if app.connection.generation != generation || app.task != TaskRef::Job(id) {
                    return;
                }
                match result {
                    Ok(detail) => {
                        // A scan's rows follow every change of the job.
                        if detail["kind"] == "scan" {
                            app.load_audit_rows(cx);
                        }
                        app.task_detail = Some(detail);
                    }
                    Err(e) => app.connection.events.push(
                        Level::Error,
                        "connection",
                        format!("Cannot load task #{id}: {e}"),
                    ),
                }
                cx.notify();
            });
        }));
    }

    /// A read-only Request / Response pair whose Send to … menu opens the tools.
    fn message_pair(
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> (Entity<MessageView>, Entity<MessageView>) {
        let desktop = cx.weak_entity();
        let send: history::table::SendFn = Rc::new(move |event, window, cx| {
            let _ = desktop.update(cx, |app, cx| app.tool_event(None, &event, window, cx));
        });
        let view = |part,
                    title,
                    send: history::table::SendFn,
                    window: &mut Window,
                    cx: &mut Context<Self>| {
            cx.new(|cx| {
                let mut v = MessageView::new(title, part, false, window, cx);
                v.set_sender(send);
                v
            })
        };
        (
            view(Part::Req, "Request", send.clone(), window, cx),
            view(Part::Resp, "Response", send, window, cx),
        )
    }

    /// Shows exchange `x` (a request the picked check sent) in Audit items.
    fn load_audit_exchange(
        &mut self,
        x: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (request, response) = &self.audit_messages;
        request.update(cx, |v, cx| v.load(x.clone(), window, cx));
        response.update(cx, |v, cx| v.load(x, window, cx));
    }

    /// Shows exchange `x` in every Request / Response pair of the issue detail.
    fn load_issue_exchange(
        &mut self,
        x: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        for (request, response) in &self.issue_messages {
            request.update(cx, |v, cx| v.load(x.clone(), window, cx));
            response.update(cx, |v, cx| v.load(x.clone(), window, cx));
        }
    }

    fn select_issue(&mut self, id: i64, window: &mut Window, cx: &mut Context<Self>) {
        self.load_issue_detail(id, true, window, cx);
    }

    /// Loads `issue.show` for `id`. With `clear == false`, refreshes in place without
    /// flashing `"Loading…"` and preserves unsaved edits in `triage_note`.
    fn load_issue_detail(
        &mut self,
        id: i64,
        clear: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.issue = Some(id);
        let loaded_exchange = if clear {
            self.issue_detail = None;
            let listed = self.issue_exchange();
            self.load_issue_exchange(listed.clone(), window, cx);
            listed
        } else {
            self.issue_detail
                .as_ref()
                .filter(|d| d.issue.id == id && !d.issue.x.is_empty())
                .map(|d| d.issue.x.clone())
                .or_else(|| self.issue_exchange())
        };
        let Some(mut api) = self.api.clone() else {
            cx.notify();
            return;
        };
        let generation = self.connection.generation;
        let job = self.runtime.spawn(async move {
            live::call::<IssueDetail>(&mut api, true, "issue.show", json!({"id": id.to_string()}))
                .await
        });
        self.issue_load = Some(cx.spawn_in(window, async move |this, cx| {
            let Ok(result) = job.await else { return };
            let _ = this.update_in(cx, |app, window, cx| {
                if app.connection.generation != generation || app.issue != Some(id) {
                    return;
                }
                match result {
                    Ok(detail) => {
                        // An issue not in the cached list yet (a fresh one opened from the
                        // Event log) names its exchange only here.
                        let x = Some(detail.issue.x.clone()).filter(|x| !x.is_empty());
                        if x.is_some() && x != loaded_exchange {
                            app.load_issue_exchange(x, window, cx);
                        }
                        let prior_note = (!clear)
                            .then(|| {
                                app.issue_detail
                                    .as_ref()
                                    .filter(|d| d.issue.id == id)
                                    .map(|d| d.note.clone())
                            })
                            .flatten();
                        for input in &app.triage_note.clone() {
                            let current = input.read(cx).value();
                            let pristine = clear
                                || prior_note.as_deref().is_none_or(|p| current.as_ref() == p);
                            if pristine && current.as_ref() != detail.note {
                                fill(input, detail.note.clone(), window, cx);
                            }
                        }
                        app.issue_detail = Some(detail);
                    }
                    Err(e) => app.connection.events.push(
                        Level::Error,
                        "connection",
                        format!("Cannot load issue #{id}: {e}"),
                    ),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    /// The Session Configuration chosen in the launcher: scope enforcement and a pack import.
    fn run_plan(&mut self, plan: StartupPlan, api: Api, cx: &mut Context<Self>) {
        let site = plan.site.clone();
        let restart = plan.import.is_some();
        let job = self.runtime.spawn(live::startup(plan, api));
        cx.spawn(async move |this, cx| {
            let Ok(lines) = job.await else { return };
            let _ = this.update(cx, |app, cx| {
                // The plan runs once: a Reconnect meanwhile must not lose its outcome.
                if app.connection.project.as_ref() != Some(&site) {
                    return;
                }
                for (level, line) in lines {
                    app.connection.events.push(level, "startup", line);
                }
                // An import files issues without events: refetch every list.
                if restart {
                    app.restart_live(cx);
                } else {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn button(&self, id: impl Into<ElementId>, label: impl Into<SharedString>) -> Button {
        widgets::sized_button(id, label, self.metrics.control, self.store.prefs.ui_size)
    }

    fn input(&self, field: &Entity<InputState>, name: &'static str) -> Input {
        widgets::sized_input(field, name, self.metrics, self.store.prefs.ui_size)
    }

    /// Asks for one file (or one `directory`), then runs `selected` with it; a chooser that
    /// fails reports through `on_error`, which shows it where the picker was opened.
    fn pick(
        &mut self,
        directory: bool,
        window: &Window,
        cx: &mut Context<Self>,
        on_error: fn(&mut Self, String),
        selected: impl FnOnce(&mut Self, PathBuf, &mut Window, &mut Context<Self>) + 'static,
    ) {
        let choice = cx.prompt_for_paths(PathPromptOptions {
            files: !directory,
            directories: directory,
            multiple: false,
            prompt: Some("Choose".into()),
        });
        self.picker = Some(cx.spawn_in(window, async move |this, cx| {
            let Ok(result) = choice.await else { return };
            let _ = this.update_in(cx, |app, window, cx| match result {
                Ok(Some(paths)) => {
                    if let Some(path) = paths.into_iter().next() {
                        selected(app, path, window, cx)
                    }
                }
                Ok(None) => (),
                Err(e) => {
                    on_error(app, e.to_string());
                    cx.notify();
                }
            });
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn live_retry_tries_once_immediately_then_waits_for_tick() {
        let t0 = Instant::now();
        let mut retry = LiveRetry::default();

        // First drop retries immediately even if Ready never arrived.
        assert!(retry.on_lost(t0), "first drop should retry immediately");
        assert!(
            !retry.on_lost(t0 + Duration::from_millis(50)),
            "repeat drop before Ready must fall back to monitor tick"
        );

        // Quick flap after Ready still stays on the monitor tick.
        retry.on_ready(t0 + Duration::from_millis(100));
        assert!(
            !retry.on_lost(t0 + Duration::from_secs(1)),
            "drop before LIVE_STABLE must not spin"
        );

        // Staying up past LIVE_STABLE restores the immediate retry budget.
        let ready = t0 + Duration::from_secs(10);
        retry.on_ready(ready);
        assert!(
            retry.on_lost(ready + LIVE_STABLE),
            "stable stream should retry immediately when dropped"
        );
        assert!(
            !retry.on_lost(ready + LIVE_STABLE + Duration::from_millis(10)),
            "second drop right after retry must wait for monitor tick"
        );

        // Reconnect / project switch / manual restart resets the budget.
        retry.reset();
        assert!(
            retry.on_lost(ready + LIVE_STABLE + Duration::from_millis(20)),
            "reset should allow an immediate retry again"
        );
    }
}

#[path = "actions.rs"]
mod actions;
#[path = "brand.rs"]
mod brand;
#[path = "connection.rs"]
mod connection;
#[path = "events.rs"]
mod events;
#[path = "launcher.rs"]
mod launcher;
#[path = "preferences.rs"]
mod preferences;
#[path = "project.rs"]
mod project;
#[path = "settings.rs"]
mod settings;
#[path = "shell.rs"]
mod shell;
#[path = "theme.rs"]
mod theme;

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use clap::Parser;
use gpui::{
    component::{
        ActiveTheme, FocusTrapElement, Icon, IconName, Selectable, Sizable, TitleBar,
        button::{Button, ButtonVariants},
        command::{Command, CommandItem, CommandState},
        h_flex,
        input::{Input, InputEvent, InputState},
        tooltip::Tooltip,
        v_flex,
    },
    prelude::*,
    *,
};
use tokio::{
    runtime::{Builder, Handle},
    sync::mpsc,
    task::JoinHandle,
};

use actions::*;
use brand::Brand;
use connection::{Connection, ConnectionState};
use events::{Level, now};
use launcher::Launcher;
use preferences::Store;
use settings::Settings;
use shell::Uptime;
use theme::Metrics;

#[derive(Parser)]
#[command(name = "Kage Desktop", version)]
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
    let startup = runtime.block_on(handle.spawn_blocking(move || {
        let store = Store::load(preferences::directory().as_deref());
        let custom = store.prefs.theme_path.as_ref().map(std::fs::read_to_string);
        let project = args.data.map(|path| {
            let result = project::resolve_project(&path);
            (path, result)
        });
        Startup {
            store,
            custom,
            project,
        }
    }))?;
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx| {
            gpui_kit::init(cx);
            actions::bind(cx);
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
}

struct Desktop {
    runtime: Handle,
    connection: Connection,
    monitor: Option<JoinHandle<()>>,
    tx: mpsc::Sender<connection::Update>,
    _updates: Task<()>,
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
    picker: Option<Task<()>>,
    logo_task: Option<Task<()>>,
    theme_task: Option<Task<()>>,
}

fn field(placeholder: &'static str, window: &mut Window, cx: &mut App) -> Entity<InputState> {
    cx.new(|cx| InputState::new(window, cx).placeholder(placeholder))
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
        let renderer = cx.svg_renderer();
        let path = store.prefs.logo_path.clone();
        let scale = window.scale_factor();
        let (mut brand, warning) = runtime
            .block_on(runtime.spawn_blocking(move || {
                match Brand::load(path.as_deref(), &renderer, scale) {
                    Ok(brand) => (brand, None),
                    Err(e) => (
                        Brand::load(None, &renderer, scale).expect("embedded Kage mark"),
                        Some(format!("Using default mark: {e}")),
                    ),
                }
            }))
            .expect("logo worker");
        if warning.is_some() {
            store.prefs.logo_path = None;
        }
        settings.logo_error = warning;
        brand.tint(store.prefs.auto_tint.then_some(metrics.ink));

        let (tx, mut rx) = mpsc::channel(16);
        let updates = cx.spawn(async move |this, cx| {
            while let Some(update) = rx.recv().await {
                if this
                    .update(cx, |app, cx| {
                        if app.connection.accept(update) {
                            app.sync_clock(cx);
                            cx.notify();
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let (writer, receipts) = if let Some(dir) = preferences::directory() {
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
        cx.on_app_quit(|app, _| {
            app.shutdown();
            async {}
        })
        .detach();
        cx.on_release(|app, _| app.shutdown()).detach();
        cx.observe_window_bounds(window, |app, window, cx| {
            if window.scale_factor() != app.brand.scale {
                app.load_logo(app.store.prefs.logo_path.clone(), window, cx);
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
        let mut app = Self {
            runtime,
            connection: Connection::default(),
            monitor: None,
            tx,
            _updates: updates,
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
            picker: None,
            logo_task: None,
            theme_task: None,
        };
        app.root.focus(window, cx);
        app.connection.events.set_open(true);
        match project {
            Some((_, Ok(data))) => app.connect(data, window, cx),
            invalid => {
                app.show(Overlay::Launcher, window, cx);
                if let Some((path, Err(e))) = invalid {
                    app.launcher.set_path(path, window, cx);
                    app.launcher.error = Some(e.to_string());
                }
            }
        }
        app
    }

    fn shutdown(&mut self) {
        self.connection.generation += 1;
        if let Some(task) = self.monitor.take() {
            task.abort();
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

    fn connect(&mut self, data: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        if self.connection.project.as_ref() != Some(&data) {
            self.level = None;
            fill(&self.filter, "", window, cx);
        }
        if self.connection.project.is_none()
            && self.overlay == Some(Overlay::Launcher)
            && window.viewport_size().width <= px(902.)
        {
            let bounds = Bounds::centered(None, size(px(1440.), px(900.)), cx);
            window.resize(bounds.size);
        }
        self.connection.select(data.clone());
        if self.overlay.is_some() {
            self.dismiss(window, cx);
        }
        self.sync_clock(cx);
        let old = self.monitor.take();
        if let Some(handle) = &old {
            handle.abort();
        }
        let generation = self.connection.generation;
        let tx = self.tx.clone();
        self.monitor = Some(self.runtime.spawn(async move {
            if let Some(task) = old {
                let _ = task.await;
            }
            connection::monitor(data, generation, tx).await;
        }));
        cx.notify();
    }

    fn button(&self, id: impl Into<ElementId>, label: impl Into<SharedString>) -> Button {
        let label = label.into();
        Button::new(id)
            .small()
            .h(self.metrics.control)
            .accessibility_label(label.clone())
            .child(
                div()
                    .text_size(px(self.store.prefs.ui_size))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(label),
            )
    }

    fn input(&self, field: &Entity<InputState>, name: &'static str) -> Input {
        Input::new(field)
            .aria_label(name)
            .small()
            .min_h(self.metrics.control)
            .text_size(px(self.store.prefs.ui_size))
            .bg(self.metrics.input_bg)
    }

    fn pick(
        &mut self,
        directory: bool,
        window: &Window,
        cx: &mut Context<Self>,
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
                    if directory {
                        app.launcher.error = Some(e.to_string())
                    } else {
                        app.settings.error = Some(e.to_string())
                    }
                    cx.notify();
                }
            });
        }));
    }
}

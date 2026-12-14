//! Logger: every exchange from every tool.

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex,
        input::{InputEvent, InputState},
        menu::{DropdownMenu, PopupMenuItem},
        switch::Switch,
        table::TableState,
        v_flex,
    },
    prelude::*,
    *,
};
use kage_query::{TextOpts, filter::combine};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    events, field, fill,
    grid::{self, Grid, GridRow},
    history::{
        filter,
        table::{Col, HistoryPane, ServerQuery, sender},
    },
    live::Row,
    preferences::{self, LoggerCapture, QueryPreset, ViewPrefs},
    proxy::{count_label, rhai_notes},
    rhai_filter::{self, RhaiFilterChanged, RhaiFilterEditor},
    shared::{self, Debounce, ToolEvent},
    traffic::Traffic,
    transfer, widgets,
};

/// `kage_proxy::origin`: the tools an exchange can come from.
const TOOLS: [&str; 11] = [
    "proxy",
    "repeater",
    "intruder",
    "authz",
    "sequencer",
    "scanner",
    "spider",
    "macro",
    "import",
    "api",
    "dns",
];

const CSV_HEADER: &str = "id,time,tool,method,url,status,length,mime,proto,ip,tag,highlight,note";

/// The export columns of one row.
fn export_fields(r: &Row) -> [String; 13] {
    [
        r.id.clone(),
        events::local_time(r.t, "%Y-%m-%d %H:%M:%S"),
        r.o.clone(),
        r.m.clone(),
        r.url.clone(),
        r.s.to_string(),
        r.len.to_string(),
        r.ct.clone(),
        r.proto.clone(),
        r.ip.clone(),
        r.tag.clone(),
        r.hl.clone(),
        r.note.clone(),
    ]
}

fn rows_csv(rows: &[Row]) -> String {
    let mut out = String::from(CSV_HEADER);
    out.push('\n');
    for r in rows {
        let f = export_fields(r);
        out.push_str(&transfer::csv_line(&f.each_ref().map(String::as_str)));
        out.push('\n');
    }
    out
}

fn rows_json(rows: &[Row]) -> String {
    let keys: Vec<&str> = CSV_HEADER.split(',').collect();
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            let f = export_fields(r);
            Value::Object(
                keys.iter()
                    .zip(f)
                    .map(|(k, v)| ((*k).to_owned(), json!(v)))
                    .collect(),
            )
        })
        .collect();
    serde_json::to_string_pretty(&items).unwrap_or_default()
}

/// The All history query clause for the chosen tools, `""` when every tool is chosen.
fn origin_clause(tools: &[bool; 11]) -> String {
    if tools.iter().all(|&on| on) {
        return String::new();
    }
    let terms: Vec<String> = TOOLS
        .iter()
        .zip(tools)
        .filter(|(_, on)| **on)
        .map(|(t, _)| format!("origin:{t}"))
        .collect();
    match terms.len() {
        // Nothing chosen: an origin no exchange has.
        0 => "origin:none".to_owned(),
        _ => format!("({})", terms.join(" OR ")),
    }
}

/// The query the Logger filters with: the capture query (parenthesised) ANDed with the
/// search text.
fn logger_query(capture: &LoggerCapture, needle: &str) -> String {
    let gate = capture.query.trim();
    if gate.is_empty() {
        needle.to_owned()
    } else {
        combine(&format!("({gate})"), needle)
    }
}

/// Whether the capture filter keeps exchanges from tool `origin`.
fn captures(capture: &LoggerCapture, origin: &str) -> bool {
    capture.tools.is_empty() || capture.tools.iter().any(|t| t == origin)
}

/// An `audit.ls` row.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct AuditRow {
    id: i64,
    ts: i64,
    session: String,
    #[serde(rename = "fn")]
    func: String,
    effect: String,
    exec: bool,
    ok: bool,
    code: String,
    ms: i64,
}

#[derive(Deserialize)]
struct AuditPage {
    items: Vec<AuditRow>,
    #[serde(default)]
    meta: Value,
}

const AUDIT_COLS: [(&str, f32); 8] = [
    ("Time", 170.),
    ("Session", 160.),
    ("Function", 200.),
    ("Effect", 90.),
    ("Script", 60.),
    ("OK", 50.),
    ("Code", 140.),
    ("ms", 70.),
];

const COLS: &[Col] = &[
    Col::N,
    Col::Time,
    Col::Tool,
    Col::Method,
    Col::Host,
    Col::Path,
    Col::Query,
    Col::Status,
    Col::Protocol,
    Col::Tls,
    Col::Ip,
    Col::Edited,
    Col::Length,
    Col::Mime,
    Col::Note,
];

pub(super) struct LoggerView {
    pane: Entity<HistoryPane>,
    search: Entity<InputState>,
    search_debounce: Debounce,
    /// Why the search does not compile; the previous filter stays applied.
    search_error: Option<String>,
    logging: bool,
    /// The Rhai filter dialog and the script it applied.
    rhai_filter: Entity<RhaiFilterEditor>,
    /// Search every recorded exchange in kaged, not only this session's.
    all_history: bool,
    /// The tools (`TOOLS`) whose exchanges are listed.
    tools: [bool; 11],
    /// Clear: rows up to this time are hidden (view only); `Show all` resets it.
    cleared_t: i64,
    /// The name "Save current as" saves a query preset under.
    preset_name: Entity<InputState>,
    /// The query preset loaded last (offered for deletion).
    preset: Option<String>,
    /// The Capture panel is open.
    capture_open: bool,
    capture_query: Entity<InputState>,
    save_task: Option<Task<()>>,
    /// The audit log instead of exchanges.
    audit: bool,
    audit_rows: Vec<AuditRow>,
    audit_table: Entity<TableState<Grid>>,
    audit_fn: Entity<InputState>,
    audit_errors: bool,
    audit_next: Option<i64>,
    audit_task: Option<Task<()>>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for LoggerView {}

impl LoggerView {
    pub(super) fn new(
        traffic: Entity<Traffic>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let send = sender(cx);
        let pane = cx.new(|cx| HistoryPane::new("logger", traffic, COLS, send, window, cx));
        let search = field(
            "Search URL, method, MIME, tool, tag, note — or host: status: resp:\"…\"",
            window,
            cx,
        );
        let rhai_filter =
            cx.new(|cx| RhaiFilterEditor::new("Rhai filter", &rhai_filter::RHAI_HELP, window, cx));
        let subscriptions = vec![
            cx.subscribe_in(&search, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) {
                    view.search_debounce
                        .schedule(window, cx, 200, |view: &mut Self, _, cx| {
                            view.apply_filter(cx)
                        });
                }
            }),
            cx.subscribe_in(
                &rhai_filter,
                window,
                |view, _, _: &RhaiFilterChanged, window, cx| view.push_rhai(window, cx),
            ),
            cx.observe(&pane, |_, _, cx| cx.notify()),
        ];
        let audit_fn = field("Function or prefix (http.)", window, cx);
        let mut subscriptions = subscriptions;
        subscriptions.push(cx.subscribe_in(
            &audit_fn,
            window,
            |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) {
                    view.search_debounce.schedule(
                        window,
                        cx,
                        300,
                        |view: &mut Self, window, cx| view.load_audit(false, window, cx),
                    );
                }
            },
        ));
        let mut view = Self {
            pane,
            search,
            search_debounce: Debounce::default(),
            search_error: None,
            logging: true,
            rhai_filter,
            all_history: false,
            tools: [true; 11],
            cleared_t: 0,
            preset_name: field("Preset name", window, cx),
            preset: None,
            capture_open: false,
            capture_query: {
                let q = field("Capture only: host:api.test -status:404 …", window, cx);
                fill(
                    &q,
                    cx.global::<ViewPrefs>().logger_capture.query.clone(),
                    window,
                    cx,
                );
                q
            },
            save_task: None,
            audit: false,
            audit_rows: Vec::new(),
            audit_table: grid::state(Grid::new(&AUDIT_COLS), window, cx),
            audit_fn,
            audit_errors: false,
            audit_next: None,
            audit_task: None,
            error: None,
            _subscriptions: subscriptions,
        };
        view.apply_filter(cx);
        view
    }

    pub(super) fn ready(&mut self, cx: &mut Context<Self>) {
        self.pane.update(cx, |p, cx| p.retry_server(cx));
    }

    /// Syncs table columns and capture filter controls with global [`ViewPrefs`] (e.g. after
    /// Reset preferences).
    pub(super) fn sync_view_prefs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let query = cx.global::<ViewPrefs>().logger_capture.query.clone();
        fill(&self.capture_query, query, window, cx);
        self.preset = None;
        self.pane.update(cx, |p, cx| p.sync_columns(cx));
        self.apply_filter(cx);
    }

    fn apply_filter(&mut self, cx: &mut Context<Self>) {
        let capture = cx.global::<ViewPrefs>().logger_capture.clone();
        let needle = logger_query(&capture, self.search.read(cx).value().trim());
        match filter::build_text(&needle) {
            Ok(f) => {
                self.search_error = None;
                let mut tools = self.tools;
                for (on, t) in tools.iter_mut().zip(TOOLS) {
                    *on &= captures(&capture, t);
                }
                let cleared = self.cleared_t;
                let gate = f.and_gate(move |r| {
                    let origin = if r.o.is_empty() {
                        "proxy"
                    } else {
                        r.o.as_str()
                    };
                    r.t > cleared && TOOLS.iter().zip(tools).any(|(t, on)| on && *t == origin)
                });
                let server = self.all_history.then(|| ServerQuery {
                    q: combine(&origin_clause(&tools), &needle),
                    opts: TextOpts::default(),
                    scope_in: false,
                    scope_rev: 0,
                    since: (cleared > 0).then_some(cleared.saturating_add(1)),
                });
                self.pane.update(cx, |p, cx| {
                    p.set_filter(gate, cx);
                    p.set_server(server, cx);
                });
            }
            Err(e) => self.search_error = Some(e),
        }
        cx.notify();
    }

    fn load_preset(&mut self, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(query) = cx
            .global::<ViewPrefs>()
            .logger_presets
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.query.clone())
        else {
            return;
        };
        fill(&self.search, query, window, cx);
        fill(&self.preset_name, name.to_owned(), window, cx);
        self.preset = Some(name.to_owned());
        self.apply_filter(cx);
    }

    fn save_preset(&mut self, cx: &mut Context<Self>) {
        let name = self.preset_name.read(cx).value().trim().to_owned();
        if name.is_empty() {
            self.error = Some("Name the preset first".into());
            cx.notify();
            return;
        }
        let preset = QueryPreset {
            name: name.clone(),
            query: self.search.read(cx).value().trim().to_owned(),
        };
        cx.update_global::<ViewPrefs, _>(|v, _| {
            preferences::upsert_named(&mut v.logger_presets, preset, |p| &p.name)
        });
        self.preset = Some(name);
        self.error = None;
        cx.emit(ToolEvent::ViewPrefs);
        cx.notify();
    }

    fn delete_preset(&mut self, cx: &mut Context<Self>) {
        let Some(name) = self.preset.take() else {
            return;
        };
        cx.update_global::<ViewPrefs, _>(|v, _| v.logger_presets.retain(|p| p.name != name));
        cx.emit(ToolEvent::ViewPrefs);
        cx.notify();
    }

    /// Changes the persisted capture filter and re-applies it.
    fn set_capture(&mut self, f: impl FnOnce(&mut LoggerCapture), cx: &mut Context<Self>) {
        cx.update_global::<ViewPrefs, _>(|v, _| f(&mut v.logger_capture));
        cx.emit(ToolEvent::ViewPrefs);
        self.apply_filter(cx);
    }

    /// The Capture panel: tools and a query every listed exchange must match.
    fn capture_panel(&self, cx: &Context<Self>) -> Div {
        let capture = cx.global::<ViewPrefs>().logger_capture.clone();
        let t = cx.theme();
        h_flex()
            .flex_none()
            .flex_wrap()
            .gap_3()
            .p_2()
            .bg(t.secondary)
            .border_b_1()
            .border_color(t.border)
            .child(widgets::label("Capture only:", cx))
            .children(TOOLS.iter().enumerate().map(|(i, tool)| {
                let on = capture.tools.iter().any(|t| t == tool);
                Checkbox::new(("logger-capture-tool", i))
                    .label(*tool)
                    .checked(on)
                    .on_click(cx.listener(move |view, on: &bool, _, cx| {
                        let on = *on;
                        view.set_capture(
                            |c| {
                                c.tools.retain(|t| t != tool);
                                if on {
                                    c.tools.push((*tool).to_owned());
                                }
                            },
                            cx,
                        )
                    }))
            }))
            .child(div().w(px(320.)).child(widgets::input(
                &self.capture_query,
                "Capture query",
                cx,
            )))
            .child(
                widgets::button("logger-capture-apply", "Apply", cx).on_click(cx.listener(
                    |view, _, _, cx| {
                        let query = view.capture_query.read(cx).value().trim().to_owned();
                        if let Err(e) = filter::build_text(&query) {
                            view.search_error = Some(format!("Capture: {e}"));
                            cx.notify();
                            return;
                        }
                        view.set_capture(|c| c.query = query, cx);
                    },
                )),
            )
            .child(widgets::help_text(
                "capture-help",
                "Capture",
                "No tool checked: every tool. Exchanges outside the capture are never listed.",
            ))
    }

    /// Export CSV… / Export JSON…: the rows shown.
    fn export(&mut self, csv: bool, window: &mut Window, cx: &mut Context<Self>) {
        let rows = self.pane.read(cx).visible_rows(cx);
        let name = if csv { "logger.csv" } else { "logger.json" };
        self.save_task = Some(shared::save_as(
            window,
            cx,
            name,
            move |_| async move {
                Ok(if csv {
                    rows_csv(&rows)
                } else {
                    rows_json(&rows)
                })
            },
            |view: &mut Self, result, _, _| {
                view.save_task = None;
                if let Err(e) = result {
                    view.error = Some(format!("Export: {e}"));
                }
            },
        ));
    }

    /// The audit log, newest first; `more` appends the next page.
    fn load_audit(&mut self, more: bool, window: &mut Window, cx: &mut Context<Self>) {
        let mut args = json!({"session": "all", "limit": 200, "errors": self.audit_errors});
        let func = self.audit_fn.read(cx).value().trim().to_owned();
        if !func.is_empty() {
            args["fn"] = json!(func);
        }
        if more {
            match self.audit_next {
                Some(before) => args["before"] = json!(before),
                None => return,
            }
        }
        self.audit_task = Some(shared::request(
            window,
            cx,
            false,
            "audit.ls",
            args,
            move |view: &mut Self, result: Result<AuditPage, String>, _, cx| {
                view.audit_task = None;
                match result {
                    Ok(page) => {
                        if !more {
                            view.audit_rows.clear();
                        }
                        view.audit_rows.extend(page.items);
                        view.audit_next = page.meta["next"].as_i64();
                        view.error = None;
                        view.update_audit(cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn update_audit(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .audit_rows
            .iter()
            .enumerate()
            .map(|(i, r)| {
                GridRow::new(
                    i,
                    [
                        events::local_time(r.ts, "%H:%M:%S %-d %b %Y"),
                        r.session.clone(),
                        r.func.clone(),
                        r.effect.clone(),
                        if r.exec { "✓" } else { "" }.to_owned(),
                        if r.ok { "✓" } else { "✗" }.to_owned(),
                        r.code.clone(),
                        r.ms.to_string(),
                    ],
                )
                .sort_key(0, r.id)
                .sort_key(7, r.ms)
            })
            .collect();
        self.audit_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            cx.notify();
        });
        cx.notify();
    }

    /// Sends the applied Rhai script to the pane (none when no script is applied).
    fn push_rhai(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let source = self.rhai_filter.read(cx).applied();
        self.pane.update(cx, |p, cx| p.set_rhai(source, window, cx));
        cx.notify();
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        fill(&self.search, "", window, cx);
        self.logging = true;
        self.all_history = false;
        self.tools = [true; 11];
        self.cleared_t = 0;
        self.save_task = None;
        self.audit = false;
        self.audit_rows.clear();
        self.audit_next = None;
        self.audit_task = None;
        self.error = None;
        self.update_audit(cx);
        self.rhai_filter.update(cx, |r, cx| r.clear(window, cx));
        self.apply_filter(cx);
        self.push_rhai(window, cx);
        self.pane.update(cx, |p, cx| {
            p.set_frozen(false, window, cx);
            p.clear(window, cx);
        });
    }
}

impl Render for LoggerView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let pane = self.pane.read(cx);
        let count = pane.count(cx);
        let rhai = pane.rhai_status();
        let applied = self.rhai_filter.read(cx).applied();
        let t = cx.theme();
        let view = cx.weak_entity();
        let tools = self.tools;
        let chosen = tools.iter().filter(|&&on| on).count();
        let tools_menu = widgets::button(
            "logger-tools",
            if chosen == TOOLS.len() {
                "All tools".to_owned()
            } else {
                format!("{chosen} tools")
            },
            cx,
        )
        .ghost()
        .tooltip("The tools whose exchanges are listed")
        .dropdown_menu(move |mut menu, _, _| {
            for (i, tool) in TOOLS.iter().enumerate() {
                let view = view.clone();
                menu = menu.item(PopupMenuItem::new(*tool).checked(tools[i]).on_click(
                    move |_, _, cx| {
                        let _ = view.update(cx, |v, cx| {
                            v.tools[i] = !v.tools[i];
                            v.apply_filter(cx);
                        });
                    },
                ));
            }
            menu
        });
        let names: Vec<String> = cx
            .global::<ViewPrefs>()
            .logger_presets
            .iter()
            .map(|p| p.name.clone())
            .collect();
        let capture_on = cx.global::<ViewPrefs>().logger_capture != LoggerCapture::default();
        let loaded = self.preset.clone();
        let preset_view = cx.weak_entity();
        let presets = widgets::button("logger-presets", "Presets", cx)
            .ghost()
            .dropdown_caret(true)
            .disabled(names.is_empty() && loaded.is_none())
            .dropdown_menu(move |mut menu, _, _| {
                for name in &names {
                    let (view, name) = (preset_view.clone(), name.clone());
                    menu = menu.item(
                        PopupMenuItem::new(name.clone())
                            .checked(loaded.as_deref() == Some(name.as_str()))
                            .on_click(move |_, window, cx| {
                                let _ = view.update(cx, |v, cx| v.load_preset(&name, window, cx));
                            }),
                    );
                }
                if let Some(name) = &loaded {
                    let view = preset_view.clone();
                    menu = menu.separator().item(
                        PopupMenuItem::new(format!("Delete \"{name}\""))
                            .danger()
                            .on_click(move |_, _, cx| {
                                let _ = view.update(cx, |v, cx| v.delete_preset(cx));
                            }),
                    );
                }
                menu
            });
        let export_view = cx.weak_entity();
        let export = widgets::button("logger-export", "Export", cx)
            .ghost()
            .disabled(self.save_task.is_some() || count == 0)
            .dropdown_menu(move |menu, _, _| {
                let (a, b, c) = (
                    export_view.clone(),
                    export_view.clone(),
                    export_view.clone(),
                );
                menu.item(
                    PopupMenuItem::new("Export CSV…").on_click(move |_, window, cx| {
                        let _ = a.update(cx, |v, cx| v.export(true, window, cx));
                    }),
                )
                .item(
                    PopupMenuItem::new("Export JSON…").on_click(move |_, window, cx| {
                        let _ = b.update(cx, |v, cx| v.export(false, window, cx));
                    }),
                )
                .item(PopupMenuItem::new("Export HAR…").on_click(move |_, _, cx| {
                    let _ = c.update(cx, |_, cx| cx.emit(ToolEvent::ExportHar { host: None }));
                }))
            });
        let toolbar = widgets::toolbar(cx)
            .child(
                Switch::new("logging")
                    .label("Logging on")
                    .checked(self.logging)
                    .tooltip("Off freezes the list; new traffic is still recorded")
                    .on_click(cx.listener(|view, on: &bool, window, cx| {
                        view.logging = *on;
                        view.pane.update(cx, |p, cx| p.set_frozen(!*on, window, cx));
                        cx.notify();
                    })),
            )
            .child(
                widgets::toggle("logger-audit", self.audit, cx)
                    .label("Audit log")
                    .tooltip("Every call that changed or sent something, from any session")
                    .on_click(cx.listener(|view, on: &bool, window, cx| {
                        view.audit = *on;
                        if *on {
                            view.load_audit(false, window, cx);
                        }
                        cx.notify();
                    })),
            );
        let toolbar = if self.audit {
            toolbar
                .child(div().flex_1().min_w_0().child(
                    widgets::input(&self.audit_fn, "Audit function filter", cx).cleanable(true),
                ))
                .child(
                    Checkbox::new("logger-audit-errors")
                        .label("Errors only")
                        .checked(self.audit_errors)
                        .on_click(cx.listener(|view, on: &bool, window, cx| {
                            view.audit_errors = *on;
                            view.load_audit(false, window, cx);
                        })),
                )
                .child(
                    widgets::button("logger-audit-refresh", "Refresh", cx)
                        .ghost()
                        .disabled(self.audit_task.is_some())
                        .on_click(
                            cx.listener(|view, _, window, cx| view.load_audit(false, window, cx)),
                        ),
                )
                .child(widgets::label(
                    format!("{} calls", self.audit_rows.len()),
                    cx,
                ))
        } else {
            toolbar
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(widgets::input(&self.search, "Search Logger", cx).cleanable(true)),
                )
                .child(
                    Checkbox::new("logger-all")
                        .label("All history")
                        .checked(self.all_history)
                        .tooltip("Search every recorded exchange in kaged, not only this session's")
                        .on_click(cx.listener(|view, on: &bool, _, cx| {
                            view.all_history = *on;
                            view.apply_filter(cx);
                        })),
                )
                .child(tools_menu)
                .child(presets)
                .child(div().w(px(110.)).child(widgets::input(
                    &self.preset_name,
                    "Preset name",
                    cx,
                )))
                .child(
                    widgets::button("logger-preset-save", "Save current as", cx)
                        .ghost()
                        .on_click(cx.listener(|view, _, _, cx| view.save_preset(cx))),
                )
                .child(
                    widgets::toggle("logger-capture", capture_on || self.capture_open, cx)
                        .label("Capture")
                        .tooltip("Which exchanges the Logger lists at all (kept across restarts)")
                        .on_click(cx.listener(|view, _: &bool, _, cx| {
                            view.capture_open = !view.capture_open;
                            cx.notify();
                        })),
                )
                .child(
                    widgets::toggle("logger-rhai", applied.is_some(), cx)
                        .label("Rhai")
                        .tooltip("Edit the Rhai filter kaged runs over each exchange")
                        .on_click(cx.listener(|view, _: &bool, window, cx| {
                            view.rhai_filter.update(cx, |r, cx| r.open(window, cx))
                        })),
                )
                .child(
                    widgets::button(
                        "logger-clear",
                        if self.cleared_t > 0 {
                            "Show all"
                        } else {
                            "Clear"
                        },
                        cx,
                    )
                    .ghost()
                    .tooltip(
                        "Clear hides the rows listed now (view only); Show all brings them back",
                    )
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.cleared_t = if view.cleared_t > 0 {
                            0
                        } else {
                            view.pane
                                .read(cx)
                                .visible_rows(cx)
                                .iter()
                                .map(|r| r.t)
                                .max()
                                .unwrap_or(0)
                        };
                        view.apply_filter(cx);
                    })),
                )
                .child(export)
                .child(widgets::label(count_label(count, rhai.as_ref()), cx))
        };
        let body = if self.audit {
            v_flex()
                .size_full()
                .child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .child(grid::table(&self.audit_table, cx).accessibility_label("Audit log")),
                )
                .when(self.audit_next.is_some(), |el| {
                    el.child(
                        h_flex().p_2().child(
                            widgets::button("logger-audit-more", "Load more", cx)
                                .ghost()
                                .disabled(self.audit_task.is_some())
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.load_audit(true, window, cx)
                                })),
                        ),
                    )
                })
                .into_any_element()
        } else {
            self.pane.clone().into_any_element()
        };
        widgets::island(cx)
            .relative()
            .child(toolbar)
            .when(self.capture_open && !self.audit, |el| {
                el.child(self.capture_panel(cx))
            })
            .when_some(self.search_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .when_some(applied.filter(|_| !self.audit), |el, source| {
                let editor = self.rhai_filter.clone();
                el.children(rhai_notes(
                    &source,
                    rhai.as_ref(),
                    move |w, cx| editor.update(cx, |r, cx| r.open(w, cx)),
                    cx,
                ))
            })
            .child(div().flex_1().min_h_0().child(body))
            .child(self.rhai_filter.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn capture_gates_query_and_tools() {
        let mut c = LoggerCapture::default();
        assert_eq!(logger_query(&c, "x"), "x");
        assert!(captures(&c, "proxy"), "no tool chosen: every tool");
        c.query = "host:a OR host:b".into();
        c.tools = vec!["repeater".into()];
        assert_eq!(
            logger_query(&c, "status:200"),
            "(host:a OR host:b) (status:200)"
        );
        assert_eq!(logger_query(&c, ""), "(host:a OR host:b)");
        assert!(captures(&c, "repeater") && !captures(&c, "proxy"));
        assert!(filter::build_text(&logger_query(&c, "status:200")).is_ok());
    }

    #[test]
    fn tool_clause_and_exports() {
        assert_eq!(origin_clause(&[true; 11]), "");
        let mut only = [false; 11];
        only[0] = true;
        only[1] = true;
        assert_eq!(origin_clause(&only), "(origin:proxy OR origin:repeater)");
        assert_eq!(origin_clause(&[false; 11]), "origin:none");
        let row = Row {
            id: "x1".into(),
            m: "GET".into(),
            url: "http://a.test/?q=1,2".into(),
            s: 200,
            o: "proxy".into(),
            ..Row::default()
        };
        let csv = rows_csv(std::slice::from_ref(&row));
        assert!(csv.starts_with(CSV_HEADER), "{csv}");
        assert!(csv.contains("\"http://a.test/?q=1,2\""), "{csv}");
        let json: Value = serde_json::from_str(&rows_json(&[row])).unwrap();
        assert_eq!(json[0]["status"], "200");
        assert_eq!(json[0]["tool"], "proxy");
    }
}

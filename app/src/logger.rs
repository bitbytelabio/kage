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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExportFormat {
    Csv,
    Json,
}

impl ExportFormat {
    fn file_name(self, stem: &str) -> String {
        match self {
            Self::Csv => format!("{stem}.csv"),
            Self::Json => format!("{stem}.json"),
        }
    }
}

const CSV_HEADER: &str = "id,time,tool,method,url,status,length,mime,proto,ip,tag,highlight,note";
const AUDIT_CSV_HEADER: &str = "id,time,session,fn,effect,exec,ok,code,args,ms";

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

fn audit_fields(r: &AuditRow) -> [String; 10] {
    [
        r.id.to_string(),
        events::local_time(r.ts, "%Y-%m-%d %H:%M:%S"),
        r.session.clone(),
        r.func.clone(),
        r.effect.clone(),
        r.exec.to_string(),
        r.ok.to_string(),
        r.code.clone(),
        r.args.clone(),
        r.ms.to_string(),
    ]
}

fn audit_rows_csv(rows: &[AuditRow]) -> String {
    let mut out = String::from(AUDIT_CSV_HEADER);
    out.push('\n');
    for r in rows {
        let f = audit_fields(r);
        out.push_str(&transfer::csv_line(&f.each_ref().map(String::as_str)));
    }
    out
}

fn audit_rows_json(rows: &[AuditRow]) -> String {
    serde_json::to_string_pretty(
        &rows
            .iter()
            .map(|r| {
                json!({
                    "id": r.id,
                    "ts": r.ts,
                    "time": events::local_time(r.ts, "%Y-%m-%d %H:%M:%S"),
                    "session": r.session,
                    "fn": r.func,
                    "effect": r.effect,
                    "exec": r.exec,
                    "ok": r.ok,
                    "code": r.code,
                    "args": r.args,
                    "ms": r.ms,
                })
            })
            .collect::<Vec<_>>(),
    )
    .unwrap_or_default()
}

fn audit_args(session: &str, func: &str, errors: bool, before: Option<i64>) -> Value {
    let session = session.trim();
    let mut args = json!({
        "session": if session.is_empty() { "all" } else { session },
        "limit": 200,
        "errors": errors,
    });
    let func = func.trim();
    if !func.is_empty() {
        args["fn"] = json!(func);
    }
    if let Some(before) = before {
        args["before"] = json!(before);
    }
    args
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
    args: String,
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

const AUDIT_COLS: [(&str, f32); 9] = [
    ("Time", 170.),
    ("Session", 140.),
    ("Function", 190.),
    ("Effect", 80.),
    ("Script", 55.),
    ("OK", 45.),
    ("Code", 130.),
    ("Args hash", 120.),
    ("ms", 65.),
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
    /// The preset awaiting delete confirmation.
    confirm_delete_preset: Option<String>,
    /// The Capture panel is open.
    capture_open: bool,
    capture_query: Entity<InputState>,
    capture_error: Option<String>,
    save_task: Option<Task<()>>,
    export_notice: Option<String>,
    /// The audit log instead of exchanges.
    audit: bool,
    audit_rows: Vec<AuditRow>,
    audit_table: Entity<TableState<Grid>>,
    audit_fn: Entity<InputState>,
    audit_session: Entity<InputState>,
    audit_debounce: Debounce,
    audit_errors: bool,
    audit_next: Option<i64>,
    audit_loaded: bool,
    audit_task: Option<Task<()>>,
    audit_save_task: Option<Task<()>>,
    audit_error: Option<String>,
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
        let preset_name = field("Preset name", window, cx);
        let capture_query = {
            let q = field("Capture only: host:api.test -status:404 …", window, cx);
            fill(
                &q,
                cx.global::<ViewPrefs>().logger_capture.query.clone(),
                window,
                cx,
            );
            q
        };
        let audit_fn = field("Function or prefix (http.)", window, cx);
        let audit_session = field("Session ID (empty: all)", window, cx);
        let mut subscriptions = subscriptions;
        subscriptions.push(cx.subscribe_in(
            &preset_name,
            window,
            |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    view.save_preset(window, cx);
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &capture_query,
            window,
            |view, _, e: &InputEvent, _, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    view.apply_capture(cx);
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &audit_fn,
            window,
            |view, _, e: &InputEvent, window, cx| match e {
                InputEvent::Change => {
                    view.audit_debounce
                        .schedule(window, cx, 300, |view: &mut Self, window, cx| {
                            view.load_audit(false, window, cx)
                        });
                }
                InputEvent::PressEnter { .. } => view.load_audit(false, window, cx),
                _ => {}
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &audit_session,
            window,
            |view, _, e: &InputEvent, window, cx| match e {
                InputEvent::Change => {
                    view.audit_debounce
                        .schedule(window, cx, 300, |view: &mut Self, window, cx| {
                            view.load_audit(false, window, cx)
                        });
                }
                InputEvent::PressEnter { .. } => view.load_audit(false, window, cx),
                _ => {}
            },
        ));
        let audit_menu = cx.weak_entity();
        let audit_table = grid::state(
            Grid::new(&AUDIT_COLS).menu(std::rc::Rc::new(move |key, menu, _, cx| {
                let Some(view) = audit_menu.upgrade() else {
                    return menu;
                };
                let Some(row) = view.read(cx).audit_rows.get(key) else {
                    return menu;
                };
                let (func, session, args_hash) =
                    (row.func.clone(), row.session.clone(), row.args.clone());
                let (f_filter, s_filter) = (audit_menu.clone(), audit_menu.clone());
                let (f_set, s_set) = (func.clone(), session.clone());
                let (f_copy, s_copy, a_copy) = (func, session, args_hash);
                menu.item(PopupMenuItem::new(format!("Filter by {f_set}")).on_click(
                    move |_, window, cx| {
                        let f = f_set.clone();
                        let _ = f_filter.update(cx, |v, cx| {
                            fill(&v.audit_fn, f, window, cx);
                            v.load_audit(false, window, cx);
                        });
                    },
                ))
                .item(
                    PopupMenuItem::new("Filter by session")
                        .disabled(s_set.is_empty())
                        .on_click(move |_, window, cx| {
                            let s = s_set.clone();
                            let _ = s_filter.update(cx, |v, cx| {
                                fill(&v.audit_session, s, window, cx);
                                v.load_audit(false, window, cx);
                            });
                        }),
                )
                .separator()
                .item(
                    PopupMenuItem::new("Copy function").on_click(move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(f_copy.clone()))
                    }),
                )
                .item(
                    PopupMenuItem::new("Copy session")
                        .disabled(s_copy.is_empty())
                        .on_click(move |_, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(s_copy.clone()))
                        }),
                )
                .item(
                    PopupMenuItem::new("Copy args hash")
                        .disabled(a_copy.is_empty())
                        .on_click(move |_, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(a_copy.clone()))
                        }),
                )
            })),
            window,
            cx,
        );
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
            preset_name,
            preset: None,
            confirm_delete_preset: None,
            capture_open: false,
            capture_query,
            capture_error: None,
            save_task: None,
            export_notice: None,
            audit: false,
            audit_rows: Vec::new(),
            audit_table,
            audit_fn,
            audit_session,
            audit_debounce: Debounce::default(),
            audit_errors: false,
            audit_next: None,
            audit_loaded: false,
            audit_task: None,
            audit_save_task: None,
            audit_error: None,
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

    fn save_preset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.preset_name.read(cx).value().trim().to_owned();
        if name.is_empty() {
            self.error = Some("Enter a preset name before saving.".into());
            self.preset_name.focus_handle(cx).focus(window, cx);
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
        self.confirm_delete_preset = None;
        self.error = None;
        cx.emit(ToolEvent::ViewPrefs);
        cx.notify();
    }

    fn delete_preset(&mut self, name: &str, cx: &mut Context<Self>) {
        cx.update_global::<ViewPrefs, _>(|v, _| v.logger_presets.retain(|p| p.name != name));
        if self.preset.as_deref() == Some(name) {
            self.preset = None;
        }
        self.confirm_delete_preset = None;
        cx.emit(ToolEvent::ViewPrefs);
        cx.notify();
    }

    /// Changes the persisted capture filter and re-applies it.
    fn set_capture(&mut self, f: impl FnOnce(&mut LoggerCapture), cx: &mut Context<Self>) {
        cx.update_global::<ViewPrefs, _>(|v, _| f(&mut v.logger_capture));
        cx.emit(ToolEvent::ViewPrefs);
        self.apply_filter(cx);
    }

    fn apply_capture(&mut self, cx: &mut Context<Self>) {
        let query = self.capture_query.read(cx).value().trim().to_owned();
        if let Err(e) = filter::build_text(&query) {
            self.capture_error = Some(format!("Capture query: {e}"));
            cx.notify();
            return;
        }
        self.capture_error = None;
        self.set_capture(|c| c.query = query, cx);
    }

    /// The Capture panel: tools and a query every listed exchange must match.
    fn capture_panel(&self, cx: &Context<Self>) -> Div {
        let capture = cx.global::<ViewPrefs>().logger_capture.clone();
        let active = capture != LoggerCapture::default();
        let t = cx.theme();
        v_flex()
            .flex_none()
            .bg(t.secondary)
            .border_b_1()
            .border_color(t.border)
            .child(
                h_flex()
                    .flex_wrap()
                    .gap_3()
                    .p_2()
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
                    .child(div().w(px(320.)).child(
                        widgets::input(&self.capture_query, "Capture query", cx).cleanable(true),
                    ))
                    .child(
                        widgets::button("logger-capture-apply", "Apply", cx)
                            .on_click(cx.listener(|view, _, _, cx| view.apply_capture(cx))),
                    )
                    .child(
                        widgets::button("logger-capture-reset", "Reset", cx)
                            .ghost()
                            .disabled(!active && self.capture_error.is_none())
                            .when(!active && self.capture_error.is_none(), |b| {
                                b.tooltip("Capture filter is already empty")
                            })
                            .on_click(cx.listener(|view, _, window, cx| {
                                fill(&view.capture_query, "", window, cx);
                                view.capture_error = None;
                                view.set_capture(|c| *c = LoggerCapture::default(), cx);
                            })),
                    )
                    .child(widgets::help_text(
                        "capture-help",
                        "Capture",
                        "No tool checked: every tool. Exchanges outside the capture are never listed.",
                    )),
            )
            .when_some(self.capture_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
    }

    /// Exports the visible traffic rows in `format`.
    fn export(&mut self, format: ExportFormat, window: &mut Window, cx: &mut Context<Self>) {
        let rows = self.pane.read(cx).visible_rows(cx);
        let name = format.file_name("logger");
        self.error = None;
        self.export_notice = None;
        self.save_task = Some(shared::save_as(
            window,
            cx,
            &name,
            move |_| async move {
                Ok(match format {
                    ExportFormat::Csv => rows_csv(&rows),
                    ExportFormat::Json => rows_json(&rows),
                })
            },
            |view: &mut Self, result, _, _| {
                view.save_task = None;
                match result {
                    Ok(Some(path)) => {
                        view.export_notice = Some(format!("Exported to {}", path.display()));
                    }
                    Ok(None) => {}
                    Err(e) => view.error = Some(format!("Export: {e}")),
                }
            },
        ));
        cx.notify();
    }

    /// Exports the loaded audit log rows in `format`.
    fn export_audit(&mut self, format: ExportFormat, window: &mut Window, cx: &mut Context<Self>) {
        let rows = self.audit_rows.clone();
        let name = format.file_name("audit-log");
        self.audit_error = None;
        self.export_notice = None;
        self.audit_save_task = Some(shared::save_as(
            window,
            cx,
            &name,
            move |_| async move {
                Ok(match format {
                    ExportFormat::Csv => audit_rows_csv(&rows),
                    ExportFormat::Json => audit_rows_json(&rows),
                })
            },
            |view: &mut Self, result, _, _| {
                view.audit_save_task = None;
                match result {
                    Ok(Some(path)) => {
                        view.export_notice = Some(format!("Exported to {}", path.display()));
                    }
                    Ok(None) => {}
                    Err(e) => view.audit_error = Some(format!("Export: {e}")),
                }
            },
        ));
        cx.notify();
    }

    /// The audit log, newest first; `more` appends the next page.
    fn load_audit(&mut self, more: bool, window: &mut Window, cx: &mut Context<Self>) {
        let before = if more {
            match self.audit_next {
                Some(before) => Some(before),
                None => return,
            }
        } else {
            None
        };
        let args = audit_args(
            &self.audit_session.read(cx).value(),
            &self.audit_fn.read(cx).value(),
            self.audit_errors,
            before,
        );
        self.audit_error = None;
        self.audit_task = Some(shared::request_abortable(
            window,
            cx,
            false,
            "audit.ls",
            args,
            move |view: &mut Self, result: Result<AuditPage, String>, _, cx| {
                view.audit_task = None;
                view.audit_loaded = true;
                match result {
                    Ok(page) => {
                        if !more {
                            view.audit_rows.clear();
                        }
                        view.audit_rows.extend(page.items);
                        view.audit_next = page.meta["next"].as_i64();
                        view.audit_error = None;
                        view.update_audit(cx);
                    }
                    Err(e) => view.audit_error = Some(e),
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
                        r.args.clone(),
                        r.ms.to_string(),
                    ],
                )
                .sort_key(0, r.id)
                .sort_key(8, r.ms)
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
        fill(&self.preset_name, "", window, cx);
        fill(&self.audit_fn, "", window, cx);
        fill(&self.audit_session, "", window, cx);
        self.search_debounce = Debounce::default();
        self.audit_debounce = Debounce::default();
        self.logging = true;
        self.all_history = false;
        self.tools = [true; 11];
        self.cleared_t = 0;
        self.preset = None;
        self.confirm_delete_preset = None;
        self.capture_error = None;
        self.save_task = None;
        self.export_notice = None;
        self.audit = false;
        self.audit_errors = false;
        self.audit_rows.clear();
        self.audit_next = None;
        self.audit_loaded = false;
        self.audit_task = None;
        self.audit_save_task = None;
        self.audit_error = None;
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
        let capture_on = cx.global::<ViewPrefs>().logger_capture != LoggerCapture::default();
        let tools = self.tools;
        let chosen = tools.iter().filter(|&&on| on).count();
        let (all_v, none_v) = (view.clone(), view.clone());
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
        .tooltip(if capture_on {
            "The tools whose exchanges are listed (also restricted by Capture)"
        } else {
            "The tools whose exchanges are listed"
        })
        .dropdown_menu(move |mut menu, _, _| {
            let (all_v, none_v) = (all_v.clone(), none_v.clone());
            menu = menu
                .item(
                    PopupMenuItem::new("Select all")
                        .disabled(chosen == TOOLS.len())
                        .on_click(move |_, _, cx| {
                            let _ = all_v.update(cx, |v, cx| {
                                v.tools = [true; 11];
                                v.apply_filter(cx);
                            });
                        }),
                )
                .item(
                    PopupMenuItem::new("Clear all")
                        .disabled(chosen == 0)
                        .on_click(move |_, _, cx| {
                            let _ = none_v.update(cx, |v, cx| {
                                v.tools = [false; 11];
                                v.apply_filter(cx);
                            });
                        }),
                )
                .separator();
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
        let loaded = self.preset.clone();
        let no_presets = names.is_empty() && loaded.is_none();
        let preset_view = cx.weak_entity();
        let presets = widgets::button("logger-presets", "Presets", cx)
            .ghost()
            .dropdown_caret(true)
            .disabled(no_presets)
            .tooltip(if no_presets {
                "No saved query presets yet"
            } else {
                "Load or delete a saved query preset"
            })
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
                    let (view, name) = (preset_view.clone(), name.clone());
                    menu = menu.separator().item(
                        PopupMenuItem::new(format!("Delete \"{name}\"…"))
                            .danger()
                            .on_click(move |_, _, cx| {
                                let _ = view.update(cx, |v, cx| {
                                    v.confirm_delete_preset = Some(name.clone());
                                    cx.notify();
                                });
                            }),
                    );
                }
                menu
            });
        let saving = self.save_task.is_some();
        let export_view = cx.weak_entity();
        let export = widgets::button("logger-export", "Export", cx)
            .ghost()
            .disabled(saving || count == 0)
            .tooltip(if saving {
                "Export in progress"
            } else if count == 0 {
                "No visible rows to export"
            } else {
                "Export visible rows (CSV/JSON) or all recorded exchanges (HAR)"
            })
            .dropdown_menu(move |menu, _, _| {
                let (a, b, c) = (
                    export_view.clone(),
                    export_view.clone(),
                    export_view.clone(),
                );
                menu.item(
                    PopupMenuItem::new("Export CSV…").on_click(move |_, window, cx| {
                        let _ = a.update(cx, |v, cx| v.export(ExportFormat::Csv, window, cx));
                    }),
                )
                .item(
                    PopupMenuItem::new("Export JSON…").on_click(move |_, window, cx| {
                        let _ = b.update(cx, |v, cx| v.export(ExportFormat::Json, window, cx));
                    }),
                )
                .item(
                    PopupMenuItem::new("Export HAR… (all recorded)").on_click(move |_, _, cx| {
                        let _ = c.update(cx, |_, cx| cx.emit(ToolEvent::ExportHar { host: None }));
                    }),
                )
            });
        let audit_saving = self.audit_save_task.is_some();
        let audit_export_view = cx.weak_entity();
        let audit_export = widgets::button("logger-audit-export", "Export", cx)
            .ghost()
            .disabled(audit_saving || self.audit_rows.is_empty())
            .tooltip(if audit_saving {
                "Export in progress"
            } else if self.audit_rows.is_empty() {
                "No loaded audit rows to export"
            } else {
                "Export loaded audit log rows"
            })
            .dropdown_menu(move |menu, _, _| {
                let (a, b) = (audit_export_view.clone(), audit_export_view.clone());
                menu.item(
                    PopupMenuItem::new("Export CSV…").on_click(move |_, window, cx| {
                        let _ = a.update(cx, |v, cx| v.export_audit(ExportFormat::Csv, window, cx));
                    }),
                )
                .item(
                    PopupMenuItem::new("Export JSON…").on_click(move |_, window, cx| {
                        let _ =
                            b.update(cx, |v, cx| v.export_audit(ExportFormat::Json, window, cx));
                    }),
                )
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
        let audit_filtered = !self.audit_fn.read(cx).value().trim().is_empty()
            || !self.audit_session.read(cx).value().trim().is_empty()
            || self.audit_errors;
        let toolbar = if self.audit {
            toolbar
                .child(div().flex_1().min_w_0().child(
                    widgets::input(&self.audit_fn, "Audit function filter", cx).cleanable(true),
                ))
                .child(div().w(px(170.)).child(
                    widgets::input(&self.audit_session, "Audit session filter", cx).cleanable(true),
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
                        .when(self.audit_task.is_some(), |b| {
                            b.tooltip("Loading audit log…")
                        })
                        .on_click(
                            cx.listener(|view, _, window, cx| view.load_audit(false, window, cx)),
                        ),
                )
                .child(audit_export)
                .child(widgets::label(
                    format!("{} calls", self.audit_rows.len()),
                    cx,
                ))
        } else {
            let mut label = count_label(count, rhai.as_ref());
            if !self.logging {
                label.push_str(" · Paused");
            }
            let clear_disabled = self.cleared_t == 0 && count == 0;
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
                        .on_click(cx.listener(|view, _, window, cx| view.save_preset(window, cx))),
                )
                .child(
                    widgets::toggle("logger-capture", capture_on || self.capture_open, cx)
                        .label(if capture_on {
                            "Capture (filtered)"
                        } else {
                            "Capture"
                        })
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
                    .disabled(clear_disabled)
                    .tooltip(if clear_disabled {
                        "No rows to clear"
                    } else {
                        "Clear hides the rows listed now (view only); Show all brings them back"
                    })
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
                .child(widgets::label(label, cx))
        };
        let body = if self.audit {
            let content = if self.audit_rows.is_empty() {
                if self.audit_task.is_some() {
                    widgets::empty(
                        "Loading audit log…",
                        "Reading mutating and sending calls from kaged.",
                        cx,
                    )
                    .into_any_element()
                } else if audit_filtered && self.audit_loaded {
                    widgets::empty(
                        "No matching audit calls",
                        "Adjust the function, session, or error filters to see other calls.",
                        cx,
                    )
                    .child(
                        widgets::button("logger-audit-clear", "Clear filters", cx)
                            .ghost()
                            .on_click(cx.listener(|view, _, window, cx| {
                                fill(&view.audit_fn, "", window, cx);
                                fill(&view.audit_session, "", window, cx);
                                view.audit_errors = false;
                                view.load_audit(false, window, cx);
                            })),
                    )
                    .into_any_element()
                } else {
                    widgets::empty(
                        "No audited calls yet",
                        "Calls that mutate state or send traffic (CLI, MCP, or scripts) appear here.",
                        cx,
                    )
                    .child(
                        widgets::button("logger-audit-empty-refresh", "Refresh", cx)
                            .ghost()
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.load_audit(false, window, cx)
                            })),
                    )
                    .into_any_element()
                }
            } else {
                grid::table(&self.audit_table, cx)
                    .accessibility_label("Audit log")
                    .into_any_element()
            };
            v_flex()
                .size_full()
                .child(div().flex_1().min_h_0().child(content))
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
        let active_error = if self.audit {
            self.audit_error.clone()
        } else {
            self.error.clone()
        };
        let exporting = if self.audit { audit_saving } else { saving };
        widgets::island(cx)
            .relative()
            .child(toolbar)
            .when(self.capture_open && !self.audit, |el| {
                el.child(self.capture_panel(cx))
            })
            .when_some(self.confirm_delete_preset.clone(), |el, name| {
                let confirm_name = name.clone();
                el.child(
                    h_flex()
                        .flex_none()
                        .mx_2()
                        .my_1()
                        .px_3()
                        .py_1()
                        .gap_2()
                        .rounded(t.radius)
                        .border_1()
                        .border_color(t.danger.alpha(0.5))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(format!("Delete preset \"{name}\"?")),
                        )
                        .child(
                            widgets::button("logger-preset-del-cancel", "Cancel", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.confirm_delete_preset = None;
                                    cx.notify();
                                })),
                        )
                        .child(
                            widgets::button("logger-preset-del-confirm", "Delete", cx)
                                .danger()
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    view.delete_preset(&confirm_name, cx);
                                })),
                        ),
                )
            })
            .when(self.audit && self.audit_task.is_some(), |el| {
                el.child(
                    h_flex()
                        .flex_none()
                        .px_3()
                        .py_1()
                        .gap_2()
                        .child(widgets::label("Loading audit log…", cx))
                        .child(
                            widgets::button("logger-audit-cancel", "Cancel", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.audit_task = None;
                                    view.audit_loaded = true;
                                    cx.notify();
                                })),
                        ),
                )
            })
            .when(exporting, |el| {
                el.child(
                    h_flex()
                        .flex_none()
                        .px_3()
                        .py_1()
                        .gap_2()
                        .child(widgets::label("Exporting…", cx))
                        .child(
                            widgets::button("logger-export-cancel", "Cancel", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    if view.audit {
                                        view.audit_save_task = None;
                                    } else {
                                        view.save_task = None;
                                    }
                                    view.export_notice =
                                        Some("Export cancelled in the UI.".to_owned());
                                    cx.notify();
                                })),
                        ),
                )
            })
            .when_some(self.export_notice.clone(), |el, n| {
                el.child(
                    h_flex()
                        .flex_none()
                        .gap_2()
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(widgets::banner(n, t.muted_foreground)),
                        )
                        .child(
                            widgets::button("logger-notice-dismiss", "Dismiss", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.export_notice = None;
                                    cx.notify();
                                })),
                        ),
                )
            })
            .when_some(
                self.search_error.clone().filter(|_| !self.audit),
                |el, e| el.child(widgets::banner(e, t.danger)),
            )
            .when_some(active_error, |el, e| {
                el.child(
                    h_flex()
                        .flex_none()
                        .gap_2()
                        .items_center()
                        .child(div().flex_1().min_w_0().child(widgets::banner(e, t.danger)))
                        .when(self.audit, |el| {
                            el.child(
                                widgets::button("logger-audit-retry", "Retry", cx)
                                    .ghost()
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.load_audit(false, window, cx)
                                    })),
                            )
                        })
                        .child(
                            widgets::button("logger-error-dismiss", "Dismiss", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    if view.audit {
                                        view.audit_error = None;
                                    } else {
                                        view.error = None;
                                    }
                                    cx.notify();
                                })),
                        ),
                )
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
        assert!(
            !csv.contains("\n\n"),
            "no blank lines between rows: {csv:?}"
        );
        assert_eq!(csv.lines().count(), 2);
        assert!(csv.ends_with('\n'));
        assert!(csv.contains("\"http://a.test/?q=1,2\""), "{csv}");
        let json: Value = serde_json::from_str(&rows_json(&[row])).expect("valid json");
        assert_eq!(json[0]["status"], "200");
        assert_eq!(json[0]["tool"], "proxy");
    }

    #[test]
    fn audit_args_and_exports() {
        assert_eq!(
            audit_args("  ", "  ", false, None),
            json!({"session": "all", "limit": 200, "errors": false})
        );
        assert_eq!(
            audit_args(" s1 ", " http. ", true, Some(42)),
            json!({"session": "s1", "limit": 200, "errors": true, "fn": "http.", "before": 42})
        );
        let row = AuditRow {
            id: 7,
            ts: 1_700_000_000,
            session: "s1".into(),
            func: "http.send".into(),
            effect: "sends".into(),
            exec: true,
            args: "deadbeef01234567".into(),
            ok: false,
            code: "err,1".into(),
            ms: 12,
        };
        let csv = audit_rows_csv(std::slice::from_ref(&row));
        assert!(csv.starts_with(AUDIT_CSV_HEADER), "{csv}");
        assert!(
            !csv.contains("\n\n"),
            "no blank lines in audit csv: {csv:?}"
        );
        assert_eq!(csv.lines().count(), 2);
        assert!(csv.contains("\"err,1\""), "{csv}");
        assert!(csv.contains("deadbeef01234567"), "{csv}");
        let json: Value = serde_json::from_str(&audit_rows_json(&[row])).expect("valid audit json");
        assert_eq!(json[0]["args"], "deadbeef01234567");
        assert_eq!(json[0]["ok"], false);
        assert_eq!(json[0]["ms"], 12);
    }
}

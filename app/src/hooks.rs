//! Scripts › Hooks: Rhai tamper hooks that rewrite live traffic (`hook.*`, active) and live taps
//! that only report matches to the Event log (`tap.*`, passive).

use std::{collections::VecDeque, rc::Rc};

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputState},
        menu::{DropdownMenu, PopupMenuItem},
        resizable_panel,
        scroll::ScrollableElement,
        table::{TableEvent, TableState},
        v_flex,
    },
    prelude::*,
    *,
};
use kage_hook::{Program, examples::EXAMPLES};
use kage_rewrite::form::{DIRECTIONS, SCOPES};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    field, fill,
    grid::{self, Grid, GridRow},
    highlight,
    identity::confirm_box,
    rhai_filter,
    shared::{self, Debounce, Items},
    theme::{CAPTION, Typeset},
    widgets::{self, Help},
};

/// What a tap's filter sees and does.
static TAP_HELP: Help = Help {
    title: "Tap filter",
    text: &[
        "Every exchange kaged records (proxy traffic, replays, Intruder rows, …) runs through each tap's filter; a match alerts in the Event log.",
        "Per minute caps the matches one tap reports in a minute; the rest are counted as suppressed.",
        "Taps live in memory and end when Kage closes.",
        "Write a bare expression, or define fn filter(f) { … } to use helper functions and several statements.",
        "Anything but true — false, an error or a timeout — counts as no match.",
        "Helpers: regex_is_match(pattern, text), regex_find, json_decode, jwt_decode, base64_decode, url_decode, sha256_hex and the other hook codec helpers.",
    ],
    terms: rhai_filter::FLOW_TERMS,
    example: Some("f.status == 500"),
};

const PHASES: [(&str, &str); 3] = [
    ("Request", "request"),
    ("Response", "response"),
    ("WebSocket message", "ws_message"),
];

/// The source a new hook of `phase` starts with.
fn template(phase: &str) -> &'static str {
    match phase {
        "response" => {
            "fn on_response(req, resp) {\n    // resp.set_header(\"X-Kage\", \"1\");\n}\n"
        }
        "ws_message" => {
            "fn on_ws_message(req, msg) {\n    // if msg.direction == \"c2s\" { let t = msg.body_text; t.replace(\"a\", \"b\"); msg.body_text = t; }\n}\n"
        }
        _ => {
            "fn on_request(req) {\n    // req.set_header(\"X-Kage\", \"1\");\n    // With kaged --hook-rpc: let sig = local_rpc(\"sign\", req.body_text); req.set_header(\"X-Sig\", sig);\n}\n"
        }
    }
}

/// `hook.ls`: the hooks and whether the `--hook-rpc` bridge is on (DR-5: shown, never set).
#[derive(Deserialize)]
struct HookList {
    items: Vec<Hook>,
    #[serde(default)]
    meta: HookMeta,
}

#[derive(Default, Deserialize)]
struct HookMeta {
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    local_rpc: Option<LocalRpc>,
}

/// Counts live and errored hooks and formats the summary line shown above the hook table.
fn hook_summary_line(hooks: &[Hook], active: Option<bool>) -> (String, usize, usize) {
    let total = hooks.len();
    let enabled = hooks.iter().filter(|h| h.enabled).count();
    let errors = hooks
        .iter()
        .filter(|h| h.load_error.is_some() || h.last_error.is_some())
        .count();
    let line = if total == 0 {
        "No hooks configured".to_owned()
    } else if errors > 0 {
        let noun = if errors == 1 { "error" } else { "errors" };
        format!("{enabled} of {total} live · {errors} {noun}")
    } else if active == Some(false) && enabled > 0 {
        format!("{enabled} of {total} enabled · inactive")
    } else {
        format!("{enabled} of {total} live")
    };
    (line, enabled, errors)
}

/// The load error of hook `id` in a `hook.add`/`hook.set` reply, which lists those of every hook.
fn reply_load_error(reply: &Value, id: Option<i64>) -> Option<String> {
    reply["hook_load_errors"][id?.to_string()]
        .as_str()
        .map(str::to_owned)
}

#[derive(Clone, Default, Deserialize)]
struct LocalRpc {
    #[serde(default)]
    socket: String,
}

/// The status line of the `local_rpc` bridge.
fn local_rpc_line(rpc: Option<&LocalRpc>) -> String {
    match rpc {
        Some(r) => format!("local_rpc: on ({})", r.socket),
        None => "local_rpc: off — start kaged with --hook-rpc unix:///PATH".to_owned(),
    }
}

/// A `hook.ls` row (with `source`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Hook {
    id: i64,
    name: String,
    enabled: bool,
    phase: String,
    priority: i64,
    matchers: HookMatchers,
    note: String,
    source: String,
    last_error: Option<String>,
    load_error: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct HookMatchers {
    methods: Vec<String>,
    host: String,
    url_regex: String,
    status: Vec<String>,
    headers: Vec<Value>,
    body_regex: String,
    resp_headers: Vec<Value>,
    resp_body_regex: String,
    direction: String,
    scope: String,
}

/// Header matchers as the `Name` / `Name: regex` lines `hook.add` takes.
fn header_lines(matchers: &[Value]) -> Vec<String> {
    matchers
        .iter()
        .map(|m| {
            let name = m["name"].as_str().unwrap_or_default();
            match m["value_regex"].as_str().filter(|r| !r.is_empty()) {
                Some(re) => format!("{name}: {re}"),
                None => name.to_owned(),
            }
        })
        .collect()
}

/// The matcher fields of the hook editor.
#[derive(Clone, Debug, Default)]
struct MatcherArgs {
    host: String,
    methods: Vec<String>,
    url_regex: String,
    status: Vec<String>,
    headers: Vec<String>,
    body_regex: String,
    resp_header: Vec<String>,
    resp_body_regex: String,
    direction: String,
    scope: String,
}

impl HookMatchers {
    fn summary(&self) -> String {
        let mut parts = Vec::new();
        match self.scope.as_str() {
            "in" => parts.push("in scope".to_owned()),
            "out" => parts.push("out of scope".to_owned()),
            _ => (),
        }
        match self.direction.as_str() {
            "c2s" => parts.push("to server".to_owned()),
            "s2c" => parts.push("to client".to_owned()),
            _ => (),
        }
        if !self.headers.is_empty() {
            parts.push(format!(
                "headers {}",
                header_lines(&self.headers).join(", ")
            ));
        }
        if !self.body_regex.is_empty() {
            parts.push(format!("body /{}/", self.body_regex));
        }
        if !self.resp_headers.is_empty() {
            parts.push(format!(
                "response headers {}",
                header_lines(&self.resp_headers).join(", ")
            ));
        }
        if !self.resp_body_regex.is_empty() {
            parts.push(format!("response body /{}/", self.resp_body_regex));
        }
        if !self.host.is_empty() {
            parts.push(format!("host {}", self.host));
        }
        if !self.methods.is_empty() {
            parts.push(self.methods.join(","));
        }
        if !self.status.is_empty() {
            parts.push(self.status.join(","));
        }
        if !self.url_regex.is_empty() {
            parts.push(format!("URL /{}/", self.url_regex));
        }
        if parts.is_empty() {
            "Always".to_owned()
        } else {
            parts.join(" · ")
        }
    }
}

/// A `tap.ls` row.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Tap {
    id: i64,
    name: String,
    filter: String,
    per_minute: i64,
    matched: i64,
    suppressed: i64,
    errors: i64,
}

/// Comma or whitespace separated values.
fn list(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Adds the matcher fields of `m` valid for `phase` to `args`. When `update` is true, empty
/// and inapplicable matchers are included so `hook.set` clears them.
fn add_matchers(args: &mut Value, phase: &str, m: &MatcherArgs, update: bool) {
    let text = |args: &mut Value, key: &str, v: &str| {
        if update || !v.is_empty() {
            args[key] = json!(v);
        }
    };
    let many = |args: &mut Value, key: &str, v: &[String], applies: bool| {
        if applies && (update || !v.is_empty()) {
            args[key] = json!(v);
        } else if update {
            // A hook moved to a phase without this matcher drops it.
            args[key] = json!([]);
        }
    };
    text(args, "host", &m.host);
    many(args, "methods", &m.methods, true);
    text(args, "url_regex", &m.url_regex);
    text(args, "scope", &m.scope);
    text(
        args,
        "direction",
        if phase == "ws_message" {
            &m.direction
        } else {
            ""
        },
    );
    many(args, "status", &m.status, phase == "response");
    many(args, "header", &m.headers, true);
    // WebSocket hooks match the handshake only: no body.
    text(
        args,
        "body_regex",
        if phase == "ws_message" {
            ""
        } else {
            &m.body_regex
        },
    );
    many(args, "resp_header", &m.resp_header, phase == "response");
    text(
        args,
        "resp_body_regex",
        if phase == "response" {
            &m.resp_body_regex
        } else {
            ""
        },
    );
}

/// `hook.add` / `hook.set` arguments of the editor. `update` sends every matcher (an empty
/// one clears it); a new hook leaves empty ones out.
#[allow(clippy::too_many_arguments)]
fn hook_args(
    name: &str,
    phase: &str,
    source: &str,
    priority: i64,
    enabled: bool,
    note: &str,
    m: &MatcherArgs,
    update: bool,
) -> Value {
    let mut args = json!({
        "name": name,
        "phase": phase,
        "source": source,
        "priority": priority,
        "disabled": !enabled,
        "note": note,
    });
    add_matchers(&mut args, phase, m, update);
    args
}

/// `hook.test` arguments of the editor, including all phase-applicable matchers.
fn hook_test_args(
    from: &str,
    phase: &str,
    source: &str,
    m: &MatcherArgs,
    ws: Option<(Option<i64>, String, bool)>,
) -> Value {
    let mut args = json!({
        "from": from,
        "phase": phase,
        "source": source,
    });
    add_matchers(&mut args, phase, m, false);
    if phase == "ws_message"
        && let Some((seq, message, from_server)) = ws
    {
        match seq {
            Some(n) => args["seq"] = json!(n),
            None => args["message"] = json!(message),
        }
        args["from_server"] = json!(from_server);
    }
    args
}

/// A `hook.test` reply's headline: changed, dropped (a WebSocket message) and the new message.
fn test_summary(v: &Value) -> String {
    let mut parts = vec![
        if v["changed"].as_bool() == Some(true) {
            "Changed"
        } else {
            "No change"
        }
        .to_owned(),
    ];
    if v["dropped"].as_bool() == Some(true) {
        parts.push("message dropped".to_owned());
    }
    if let Some(m) = v["message"].as_str() {
        parts.push(format!(
            "message: {}",
            m.chars().take(200).collect::<String>()
        ));
    }
    parts.join(" · ")
}

pub(super) struct HooksView {
    /// 0 tamper hooks, 1 live taps.
    tab: usize,
    hooks: Vec<Hook>,
    hook_table: Entity<TableState<Grid>>,
    /// The hook the editor shows (`None`: a new one).
    editing: Option<i64>,
    /// Counts what the editor was filled with: a save that returns after the user moved on
    /// must not name what it shows now.
    form: u64,
    name: Entity<InputState>,
    phase: usize,
    priority: Entity<InputState>,
    host: Entity<InputState>,
    methods: Entity<InputState>,
    url_regex: Entity<InputState>,
    status: Entity<InputState>,
    note: Entity<InputState>,
    /// Matchers: header lines, body regexes, scope, WebSocket direction.
    req_headers: Entity<EditorState>,
    body_regex: Entity<InputState>,
    resp_headers: Entity<EditorState>,
    resp_body_regex: Entity<InputState>,
    scope: usize,
    direction: usize,
    test_seq: Entity<InputState>,
    test_summary: Option<String>,
    test_error: Option<String>,
    enabled: bool,
    source: Entity<EditorState>,
    test_open: bool,
    test_exchange: Entity<InputState>,
    test_message: Entity<InputState>,
    test_from_server: bool,
    test_result: Entity<EditorState>,
    taps: Vec<Tap>,
    tap_table: Entity<TableState<Grid>>,
    selected_tap: Option<i64>,
    tap_name: Entity<InputState>,
    tap_filter: Entity<EditorState>,
    tap_rate: Entity<InputState>,
    /// Hook waiting for delete confirmation.
    confirm_delete: Option<i64>,
    /// Tap waiting for delete confirmation.
    confirm_rm_tap: Option<i64>,
    /// `hook.ls`; separate so refreshing never disables Save or cancels a mutation.
    hooks_list_task: Option<Task<()>>,
    task: Option<Task<()>>,
    queue: VecDeque<(&'static str, Value)>,
    taps_task: Option<Task<()>>,
    /// `tap.ls`; separate so a refresh never cancels an add or remove.
    taps_list_task: Option<Task<()>>,
    test_task: Option<Task<()>>,
    taps_debounce: Debounce,
    error: Option<String>,
    /// `hook.ls` meta: whether the proxy has compiled hooks installed.
    hooks_active: Option<bool>,
    /// `hook.ls` meta: the `--hook-rpc` bridge, once read.
    local_rpc: Option<Option<LocalRpc>>,
    _subscriptions: Vec<Subscription>,
}

pub(super) fn code_editor<V: 'static>(
    lang: &'static str,
    window: &mut Window,
    cx: &mut Context<V>,
) -> Entity<EditorState> {
    cx.new(|cx| {
        let mut editor = EditorState::new(window, cx)
            .line_number(true)
            .searchable(false)
            .soft_wrap(true);
        highlight::install(&mut editor, lang, cx);
        editor
    })
}

impl HooksView {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let hook_view = cx.weak_entity();
        let hook_table = grid::state(
            Grid::new(&[
                ("Enabled", 92.),
                ("Priority", 70.),
                ("Name", 160.),
                ("Phase", 130.),
                ("When", 220.),
                ("Error", 220.),
            ])
            .menu(Rc::new(move |key, menu, _, cx| {
                let Some((id, enabled)) = hook_view
                    .upgrade()
                    .and_then(|v| v.read(cx).hooks.get(key).map(|h| (h.id, h.enabled)))
                else {
                    return menu;
                };
                let toggle_view = hook_view.clone();
                let delete_view = hook_view.clone();
                menu.item(
                    PopupMenuItem::new(if enabled { "Turn off" } else { "Turn on" }).on_click(
                        move |_, window, cx| {
                            let _ = toggle_view
                                .update(cx, |v, cx| v.toggle_hook(id, !enabled, window, cx));
                        },
                    ),
                )
                .item(
                    PopupMenuItem::new("Delete…")
                        .danger()
                        .on_click(move |_, _, cx| {
                            let _ = delete_view.update(cx, |v, cx| {
                                v.confirm_delete = Some(id);
                                cx.notify();
                            });
                        }),
                )
            })),
            window,
            cx,
        );
        let view = cx.weak_entity();
        let tap_table = grid::state(
            Grid::new(&[
                ("Name", 140.),
                ("Filter", 320.),
                ("Per min", 70.),
                ("Matched", 80.),
                ("Suppressed", 90.),
                ("Errors", 70.),
            ])
            .menu(Rc::new(move |key, menu, _, cx| {
                let Some(id) = view
                    .upgrade()
                    .and_then(|v| v.read(cx).taps.get(key).map(|t| t.id))
                else {
                    return menu;
                };
                let view = view.clone();
                menu.item(
                    PopupMenuItem::new("Remove…")
                        .danger()
                        .on_click(move |_, _, cx| {
                            let _ = view.update(cx, |v, cx| {
                                v.confirm_rm_tap = Some(id);
                                cx.notify();
                            });
                        }),
                )
            })),
            window,
            cx,
        );
        let source = code_editor("rhai", window, cx);
        source.update(cx, |e, cx| e.set_value(template("request"), window, cx));
        let tap_filter = code_editor("rhai", window, cx);
        let subscriptions = vec![
            cx.subscribe_in(
                &hook_table,
                window,
                |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(ix) = e
                        && let Some(key) = table.read(cx).delegate().key(*ix)
                    {
                        view.load_hook(key, window, cx);
                    }
                },
            ),
            cx.subscribe_in(&tap_table, window, |view, table, e: &TableEvent, _, cx| {
                if let TableEvent::SelectRow(ix) = e {
                    view.selected_tap = table
                        .read(cx)
                        .delegate()
                        .key(*ix)
                        .and_then(|k| view.taps.get(k).map(|t| t.id));
                    cx.notify();
                }
            }),
        ];
        let tap_rate = field("120", window, cx);
        fill(&tap_rate, "120", window, cx);
        Self {
            tab: 0,
            hooks: Vec::new(),
            hook_table,
            editing: None,
            form: 0,
            name: field("Name", window, cx),
            phase: 0,
            priority: field("0", window, cx),
            host: field("example.com or *.example.com", window, cx),
            methods: field("GET, POST", window, cx),
            url_regex: field("URL regex", window, cx),
            status: field("404, 5xx", window, cx),
            note: field("Comment", window, cx),
            req_headers: widgets::lines_field("Header or Header: regex, one per line", window, cx),
            body_regex: field("Request body regex", window, cx),
            resp_headers: widgets::lines_field("Header or Header: regex, one per line", window, cx),
            resp_body_regex: field("Response body regex", window, cx),
            scope: 0,
            direction: 0,
            test_seq: field("Message seq", window, cx),
            test_summary: None,
            test_error: None,
            enabled: true,
            source,
            test_open: false,
            test_exchange: field("Exchange id", window, cx),
            test_message: field("Message text", window, cx),
            test_from_server: false,
            test_result: code_editor("json", window, cx),
            taps: Vec::new(),
            tap_table,
            selected_tap: None,
            tap_name: field("Name", window, cx),
            tap_filter,
            tap_rate,
            confirm_delete: None,
            confirm_rm_tap: None,
            hooks_list_task: None,
            task: None,
            queue: VecDeque::new(),
            taps_task: None,
            taps_list_task: None,
            test_task: None,
            taps_debounce: Debounce::default(),
            error: None,
            hooks_active: None,
            local_rpc: None,
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh_hooks(window, cx);
        self.refresh_taps(window, cx);
    }

    /// Opens the Tamper hooks tab on a new hook populated from `source` (for example from a
    /// saved `hook` snippet).
    pub(super) fn load_source(
        &mut self,
        name: String,
        source: String,
        note: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.tab = 0;
        self.new_hook(window, cx);
        fill(&self.name, name, window, cx);
        fill(&self.note, note, window, cx);
        self.source
            .update(cx, |e, cx| e.set_value(source, window, cx));
        cx.notify();
    }

    /// Opens the Tamper hooks dry-run panel filled in with exchange `id`.
    pub(super) fn suggest_exchange(
        &mut self,
        id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return;
        }
        self.tab = 0;
        self.test_open = true;
        if self.test_exchange.read(cx).value().trim() != trimmed {
            self.test_task = None;
            self.test_summary = None;
            self.test_error = None;
            self.test_result
                .update(cx, |e, cx| e.set_value("", window, cx));
        }
        fill(&self.test_exchange, id, window, cx);
        cx.notify();
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.hooks.clear();
        self.taps.clear();
        self.selected_tap = None;
        self.confirm_delete = None;
        self.confirm_rm_tap = None;
        self.hooks_list_task = None;
        self.task = None;
        self.queue.clear();
        self.taps_task = None;
        self.taps_list_task = None;
        self.test_task = None;
        self.taps_debounce.cancel();
        self.error = None;
        self.hooks_active = None;
        self.local_rpc = None;
        self.test_summary = None;
        self.test_error = None;
        self.test_from_server = false;
        for input in [
            &self.test_exchange,
            &self.test_seq,
            &self.test_message,
            &self.tap_name,
        ] {
            fill(input, "", window, cx);
        }
        fill(&self.tap_rate, "120", window, cx);
        self.test_result
            .update(cx, |e, cx| e.set_value("", window, cx));
        self.tap_filter
            .update(cx, |e, cx| e.set_value("", window, cx));
        self.new_hook(window, cx);
        self.update_tables(cx);
    }

    /// A `tap` event: the counters changed.
    pub(super) fn taps_changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.taps_debounce
            .schedule(window, cx, 500, |view: &mut Self, window, cx| {
                view.refresh_taps(window, cx)
            });
    }

    fn refresh_hooks(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.hooks_list_task = Some(shared::request(
            window,
            cx,
            false,
            "hook.ls",
            json!({"source": true}),
            |view: &mut Self, result: Result<HookList, String>, _, cx| {
                view.hooks_list_task = None;
                match result {
                    Ok(list) => {
                        view.hooks = list.items;
                        // Deleted elsewhere: the editor keeps the script, to save as a new hook.
                        if view
                            .editing
                            .is_some_and(|id| view.hooks.iter().all(|h| h.id != id))
                        {
                            view.editing = None;
                        }
                        view.hooks_active = list.meta.active;
                        view.local_rpc = Some(list.meta.local_rpc);
                    }
                    Err(e) => view.error = Some(e),
                }
                view.update_tables(cx);
            },
        ));
    }

    fn refresh_taps(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.taps_list_task = Some(shared::request(
            window,
            cx,
            false,
            "tap.ls",
            json!({}),
            |view: &mut Self, result: Result<Items<Tap>, String>, _, cx| {
                view.taps_list_task = None;
                match result {
                    Ok(list) => {
                        view.taps = list.items;
                        if view
                            .selected_tap
                            .is_some_and(|id| view.taps.iter().all(|t| t.id != id))
                        {
                            view.selected_tap = None;
                        }
                    }
                    Err(e) => view.error = Some(e),
                }
                view.update_tables(cx);
            },
        ));
    }

    fn update_tables(&mut self, cx: &mut Context<Self>) {
        let hooks: Vec<GridRow> = self
            .hooks
            .iter()
            .enumerate()
            .map(|(i, h)| {
                let phase = PHASES
                    .iter()
                    .find(|(_, p)| *p == h.phase)
                    .map_or(h.phase.as_str(), |(l, _)| l);
                let has_error = h.load_error.is_some() || h.last_error.is_some();
                let status = match (h.enabled, has_error) {
                    (true, true) => "On · Error",
                    (true, false) => "On",
                    (false, true) => "Off · Error",
                    (false, false) => "Off",
                };
                GridRow::new(
                    i,
                    [
                        status.to_owned(),
                        h.priority.to_string(),
                        h.name.clone(),
                        phase.to_owned(),
                        h.matchers.summary(),
                        h.load_error
                            .clone()
                            .or_else(|| h.last_error.clone())
                            .unwrap_or_default(),
                    ],
                )
            })
            .collect();
        let selected = self
            .editing
            .and_then(|id| self.hooks.iter().position(|h| h.id == id));
        self.hook_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(hooks);
            let row = selected.and_then(|key| t.delegate().index_of(key));
            grid::sync_selection(t, row, cx);
        });
        let taps: Vec<GridRow> = self
            .taps
            .iter()
            .enumerate()
            .map(|(i, t)| {
                GridRow::new(
                    i,
                    [
                        t.name.clone(),
                        rhai_filter::one_line(&t.filter),
                        t.per_minute.to_string(),
                        t.matched.to_string(),
                        t.suppressed.to_string(),
                        t.errors.to_string(),
                    ],
                )
            })
            .collect();
        let tap_selected = self
            .selected_tap
            .and_then(|id| self.taps.iter().position(|t| t.id == id));
        self.tap_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(taps);
            match tap_selected.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    fn phase_value(&self) -> &'static str {
        PHASES[self.phase].1
    }

    /// The source is empty or a phase template nobody edited.
    fn source_untouched(&self, cx: &App) -> bool {
        let source = self.source.read(cx).value();
        source.trim().is_empty() || PHASES.iter().any(|(_, p)| source.as_str() == template(p))
    }

    fn set_phase(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let untouched = self.source_untouched(cx);
        self.phase = i;
        if untouched {
            let text = template(self.phase_value());
            self.source
                .update(cx, |e, cx| e.set_value(text, window, cx));
        }
        cx.notify();
    }

    fn new_hook(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.editing = None;
        self.form += 1;
        self.confirm_delete = None;
        self.phase = 0;
        self.scope = 0;
        self.direction = 0;
        self.enabled = true;
        self.test_summary = None;
        self.test_error = None;
        self.test_result
            .update(cx, |e, cx| e.set_value("", window, cx));
        for input in [
            &self.name,
            &self.host,
            &self.methods,
            &self.url_regex,
            &self.status,
            &self.note,
            &self.body_regex,
            &self.resp_body_regex,
        ] {
            fill(input, "", window, cx);
        }
        for state in [&self.req_headers, &self.resp_headers] {
            widgets::fill_lines(state, "", window, cx);
        }
        fill(&self.priority, "0", window, cx);
        self.source
            .update(cx, |e, cx| e.set_value(template("request"), window, cx));
        self.hook_table.update(cx, |t, cx| t.clear_selection(cx));
        cx.notify();
    }

    /// Starts a new hook from bundled example `i`.
    fn load_example(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(ex) = EXAMPLES.get(i) else {
            return;
        };
        self.new_hook(window, cx);
        self.phase = PHASES.iter().position(|(_, p)| *p == ex.phase).unwrap_or(0);
        fill(&self.name, ex.name, window, cx);
        fill(&self.note, ex.description(), window, cx);
        self.source
            .update(cx, |e, cx| e.set_value(ex.source, window, cx));
        cx.notify();
    }

    fn load_hook(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(h) = self.hooks.get(key).cloned() else {
            return;
        };
        if self.editing == Some(h.id) {
            return;
        }
        self.editing = Some(h.id);
        self.form += 1;
        self.confirm_delete = None;
        self.error = None;
        self.test_summary = None;
        self.test_error = None;
        self.test_result
            .update(cx, |e, cx| e.set_value("", window, cx));
        self.phase = PHASES.iter().position(|(_, p)| *p == h.phase).unwrap_or(0);
        self.scope = SCOPES
            .iter()
            .position(|(_, s)| *s == h.matchers.scope)
            .unwrap_or(0);
        self.direction = DIRECTIONS
            .iter()
            .position(|(_, d)| *d == h.matchers.direction)
            .unwrap_or(0);
        self.enabled = h.enabled;
        let values = [
            (&self.name, h.name.clone()),
            (&self.priority, h.priority.to_string()),
            (&self.host, h.matchers.host.clone()),
            (&self.methods, h.matchers.methods.join(", ")),
            (&self.url_regex, h.matchers.url_regex.clone()),
            (&self.status, h.matchers.status.join(", ")),
            (&self.note, h.note.clone()),
            (&self.body_regex, h.matchers.body_regex.clone()),
            (&self.resp_body_regex, h.matchers.resp_body_regex.clone()),
        ];
        for (input, value) in values {
            fill(input, value, window, cx);
        }
        let header_text = |m: &[Value]| header_lines(m).join("\n");
        widgets::fill_lines(
            &self.req_headers,
            header_text(&h.matchers.headers),
            window,
            cx,
        );
        widgets::fill_lines(
            &self.resp_headers,
            header_text(&h.matchers.resp_headers),
            window,
            cx,
        );
        self.source
            .update(cx, |e, cx| e.set_value(h.source, window, cx));
        cx.notify();
    }

    fn run_ops(
        &mut self,
        calls: impl IntoIterator<Item = (&'static str, Value)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        self.queue.extend(calls);
        if self.task.is_none() {
            self.next_op(window, cx);
        }
        cx.notify();
    }

    fn next_op(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((f, args)) = self.queue.pop_front() else {
            self.refresh_hooks(window, cx);
            return;
        };
        let target_id = args["id"].as_i64();
        let form = self.form;
        self.task = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(v) => {
                        let id = v["id"].as_i64().or(target_id);
                        match f {
                            "hook.add" if view.form == form => view.editing = v["id"].as_i64(),
                            "hook.rm" => {
                                if view.editing == target_id {
                                    view.new_hook(window, cx);
                                }
                            }
                            "hook.set" => {
                                if let Some(enabled) = v["hook"]["enabled"].as_bool()
                                    && view.editing == id
                                {
                                    view.enabled = enabled;
                                }
                            }
                            _ => (),
                        }
                        if matches!(f, "hook.add" | "hook.set")
                            && let Some(msg) = reply_load_error(&v, id)
                        {
                            view.error = Some(format!(
                                "Saved, but the hook failed to load: {msg}. Fix the script and save, or turn the hook off."
                            ));
                        }
                        view.next_op(window, cx);
                    }
                    Err(e) => {
                        view.queue.clear();
                        view.error = Some(e);
                        view.refresh_hooks(window, cx);
                    }
                }
            },
        ));
    }

    fn mutate(
        &mut self,
        f: &'static str,
        args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.run_ops([(f, args)], window, cx);
    }

    fn toggle_hook(&mut self, id: i64, enabled: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.mutate(
            "hook.set",
            json!({"id": id, "enabled": enabled}),
            window,
            cx,
        );
    }

    fn disable_all(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let calls: Vec<(&'static str, Value)> = self
            .hooks
            .iter()
            .filter(|h| h.enabled)
            .map(|h| ("hook.set", json!({"id": h.id, "enabled": false})))
            .collect();
        if !calls.is_empty() {
            self.run_ops(calls, window, cx);
        }
    }

    /// The editor's current matcher fields.
    fn matcher_args(&self, cx: &App) -> MatcherArgs {
        let text = |input: &Entity<InputState>| input.read(cx).value().trim().to_owned();
        let methods: Vec<String> = list(&text(&self.methods))
            .into_iter()
            .map(|m| m.to_ascii_uppercase())
            .collect();
        let status = list(&text(&self.status));
        MatcherArgs {
            host: text(&self.host),
            methods,
            url_regex: text(&self.url_regex),
            status,
            headers: widgets::field_lines(&self.req_headers, cx),
            body_regex: text(&self.body_regex),
            resp_header: widgets::field_lines(&self.resp_headers, cx),
            resp_body_regex: text(&self.resp_body_regex),
            direction: DIRECTIONS[self.direction].1.to_owned(),
            scope: SCOPES[self.scope].1.to_owned(),
        }
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = |input: &Entity<InputState>| input.read(cx).value().trim().to_owned();
        let priority = match text(&self.priority) {
            p if p.is_empty() => 0,
            p => match p.parse::<i64>() {
                Ok(p) => p,
                Err(_) => {
                    self.error = Some("Priority must be a whole number".into());
                    cx.notify();
                    return;
                }
            },
        };
        let mut name = text(&self.name);
        if name.is_empty() {
            name = format!("{} hook", self.phase_value());
        }
        let source = self.source.read(cx).value().to_string();
        if self.enabled
            && let Err(e) = Program::compile(self.phase_value(), source.as_bytes())
        {
            self.error = Some(format!(
                "Hook compile error: {e}. Fix the script or uncheck Enabled to save as a draft."
            ));
            cx.notify();
            return;
        }
        let matchers = self.matcher_args(cx);
        let mut args = hook_args(
            &name,
            self.phase_value(),
            &source,
            priority,
            self.enabled,
            &text(&self.note),
            &matchers,
            self.editing.is_some(),
        );
        let f = match self.editing {
            Some(id) => {
                args["id"] = json!(id);
                "hook.set"
            }
            None => "hook.add",
        };
        self.mutate(f, args, window, cx);
    }

    fn delete_id(&mut self, id: i64, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm_delete = None;
        self.mutate("hook.rm", json!({"id": id}), window, cx);
    }

    fn run_test(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let from = self.test_exchange.read(cx).value().trim().to_owned();
        if from.is_empty() {
            self.test_error = Some("Enter the exchange to test on".into());
            cx.notify();
            return;
        }
        let phase = self.phase_value();
        let ws = if phase == "ws_message" {
            let seq = match self.test_seq.read(cx).value().trim() {
                "" => None,
                seq => match seq.parse::<i64>() {
                    Ok(n) => Some(n),
                    Err(_) => {
                        self.test_error = Some("Seq must be a whole number".into());
                        cx.notify();
                        return;
                    }
                },
            };
            Some((
                seq,
                self.test_message.read(cx).value().to_string(),
                self.test_from_server,
            ))
        } else {
            None
        };
        let args = hook_test_args(
            &from,
            phase,
            self.source.read(cx).value().as_ref(),
            &self.matcher_args(cx),
            ws,
        );
        self.test_summary = None;
        self.test_error = None;
        self.test_result
            .update(cx, |e, cx| e.set_value("Running…", window, cx));
        self.test_task = Some(shared::request_abortable(
            window,
            cx,
            true,
            "hook.test",
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.test_task = None;
                let text = match result {
                    Ok(v) => {
                        view.test_summary = Some(test_summary(&v));
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    }
                    Err(e) => {
                        view.test_error = Some(e.clone());
                        e
                    }
                };
                view.test_result
                    .update(cx, |e, cx| e.set_value(text, window, cx));
            },
        ));
        cx.notify();
    }

    fn add_tap(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let filter = self.tap_filter.read(cx).value().trim().to_owned();
        if filter.is_empty() {
            self.error = Some("Enter the tap's Rhai filter".into());
            cx.notify();
            return;
        }
        let rate = self.tap_rate.read(cx).value().trim().to_owned();
        let per_minute = match rate.parse::<i64>() {
            Ok(n) if (1..=10_000).contains(&n) => n,
            _ if rate.is_empty() => 120,
            _ => {
                self.error = Some("Per minute must be a whole number from 1 to 10000".into());
                cx.notify();
                return;
            }
        };
        let mut args = json!({"filter": filter, "per_minute": per_minute});
        let name = self.tap_name.read(cx).value().trim().to_owned();
        if !name.is_empty() {
            args["name"] = json!(name);
        }
        self.tap_call("tap.add", args, window, cx);
    }

    fn remove_tap(&mut self, id: i64, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm_rm_tap = None;
        self.tap_call("tap.rm", json!({"id": id}), window, cx);
    }

    fn tap_call(
        &mut self,
        f: &'static str,
        args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        self.taps_task = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.taps_task = None;
                match result {
                    Ok(_) => {
                        if f == "tap.add" {
                            fill(&view.tap_name, "", window, cx);
                            view.tap_filter
                                .update(cx, |e, cx| e.set_value("", window, cx));
                        }
                        view.refresh_taps(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn hook_editor(&self, cx: &mut Context<Self>) -> Div {
        let t = cx.theme();
        let phase = self.phase_value();
        let busy = self.task.is_some();
        let labels: Vec<SharedString> = PHASES.iter().map(|(l, _)| (*l).into()).collect();
        let scope_labels: Vec<SharedString> = SCOPES.iter().map(|(l, _)| (*l).into()).collect();
        let dir_labels: Vec<SharedString> = DIRECTIONS.iter().map(|(l, _)| (*l).into()).collect();
        let selected_hook = self
            .editing
            .and_then(|id| self.hooks.iter().find(|h| h.id == id));
        let hook_error = selected_hook
            .and_then(|h| h.load_error.as_deref().or(h.last_error.as_deref()))
            .map(|e| {
                format!("{e} — fix the script and save, or turn the hook off to stop errors on live traffic.")
            });
        let confirm = self.confirm_delete.map(|id| {
            let name = self
                .hooks
                .iter()
                .find(|h| h.id == id)
                .map_or_else(|| format!("#{id}"), |h| h.name.clone());
            confirm_box(
                format!("Delete hook \u{201c}{name}\u{201d}?"),
                "This hook stops running on live traffic and its script is deleted.",
                widgets::button("hook-rm-cancel", "Cancel", cx).on_click(cx.listener(
                    |v, _, _, cx| {
                        v.confirm_delete = None;
                        cx.notify();
                    },
                )),
                widgets::button("hook-rm-confirm", "Delete", cx)
                    .danger()
                    .disabled(busy)
                    .on_click(cx.listener(move |v, _, window, cx| v.delete_id(id, window, cx))),
                cx,
            )
        });
        let rpc_on = matches!(self.local_rpc, Some(Some(_)));
        let test_running = self.test_task.is_some();
        let row = |label: &'static str, input: &Entity<InputState>, w: f32| {
            h_flex()
                .gap_2()
                .child(widgets::prop_label(label, cx))
                .child(div().w(px(w)).child(widgets::input(input, label, cx)))
        };
        let field = |label: &'static str, input: &Entity<InputState>| {
            h_flex()
                .gap_2()
                .child(widgets::prop_label(label, cx))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(widgets::input(input, label, cx)),
                )
        };
        let lines = |label: &'static str, state: &Entity<EditorState>| {
            h_flex()
                .gap_2()
                .items_start()
                .child(widgets::prop_label(label, cx).pt_1())
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(widgets::lines_input(state, label, 0., cx).w_full()),
                )
        };
        let caption = |text: &'static str| {
            div()
                .pt_2()
                .typeset(CAPTION)
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(cx.theme().muted_foreground)
                .child(text)
        };
        v_flex()
            .size_full()
            .gap_2()
            .p_3()
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::heading(
                        if self.editing.is_some() {
                            "Edit hook"
                        } else {
                            "New hook"
                        },
                        cx,
                    ))
                    .child(div().flex_1())
                    .child({
                        let view = cx.weak_entity();
                        widgets::button("hook-templates", "Templates", cx)
                            .ghost()
                            .dropdown_caret(true)
                            .dropdown_menu(move |mut menu, _, _| {
                                for (i, ex) in EXAMPLES.iter().enumerate() {
                                    if i > 0 && EXAMPLES[i - 1].phase != ex.phase {
                                        menu = menu.separator();
                                    }
                                    let view = view.clone();
                                    menu = menu.item(PopupMenuItem::new(ex.name).on_click(
                                        move |_, window, cx| {
                                            let _ = view
                                                .update(cx, |v, cx| v.load_example(i, window, cx));
                                        },
                                    ));
                                }
                                menu
                            })
                    })
                    .child(
                        widgets::button("hook-new", "New", cx)
                            .ghost()
                            .on_click(cx.listener(|v, _, window, cx| v.new_hook(window, cx))),
                    )
                    .when_some(selected_hook, |el, h| {
                        let id = h.id;
                        let live = h.enabled;
                        el.child(
                            widgets::button(
                                "hook-toggle",
                                if live { "Turn off" } else { "Turn on" },
                                cx,
                            )
                            .ghost()
                            .disabled(busy)
                            .tooltip("Change the live state of this hook immediately")
                            .on_click(cx.listener(
                                move |v, _, window, cx| v.toggle_hook(id, !live, window, cx),
                            )),
                        )
                    })
                    .child(
                        widgets::button("hook-delete", "Delete…", cx)
                            .ghost()
                            .disabled(busy || self.editing.is_none())
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.confirm_delete = v.editing;
                                cx.notify();
                            })),
                    )
                    .child(
                        widgets::button("hook-save", "Save", cx)
                            .primary()
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, window, cx| v.save(window, cx))),
                    ),
            )
            .children(confirm)
            .when_some(hook_error, |el, e| el.child(widgets::banner(e, t.danger)))
            .child(
                v_flex()
                    .flex_none()
                    // The scrollbar wrapper is full height unless told otherwise: auto keeps the
                    // form as tall as its fields, up to the cap.
                    .h_auto()
                    .max_h(relative(0.55))
                    .gap_2()
                    .overflow_y_scrollbar()
                    .child(field("Name", &self.name))
                    .child(
                        h_flex()
                            .flex_wrap()
                            .gap_2()
                            .child(widgets::prop_label("Phase", cx))
                            .child(widgets::choice_list(
                                "hook-phase",
                                labels,
                                self.phase,
                                cx,
                                |v: &mut Self, i, window, cx| v.set_phase(i, window, cx),
                            ))
                            .child(div().w_2())
                            .child(widgets::label("Priority", cx))
                            .child(div().w(px(80.)).child(widgets::input(
                                &self.priority,
                                "Priority",
                                cx,
                            )))
                            .child(div().flex_1())
                            .child(
                                Checkbox::new("hook-enabled")
                                    .label("Enabled")
                                    .checked(self.enabled)
                                    .on_click(cx.listener(|v, on: &bool, _, cx| {
                                        v.enabled = *on;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(caption("Match"))
                    .child(
                        h_flex()
                            .flex_wrap()
                            .gap_2()
                            .child(widgets::prop_label("Scope", cx))
                            .child(widgets::choice_list(
                                "hook-scope",
                                scope_labels,
                                self.scope,
                                cx,
                                |v: &mut Self, i, _, cx| {
                                    v.scope = i;
                                    cx.notify();
                                },
                            ))
                            .when(phase == "ws_message", |el| {
                                el.child(div().w_2())
                                    .child(widgets::label("Direction", cx))
                                    .child(widgets::choice_list(
                                        "hook-direction",
                                        dir_labels,
                                        self.direction,
                                        cx,
                                        |v: &mut Self, i, _, cx| {
                                            v.direction = i;
                                            cx.notify();
                                        },
                                    ))
                            }),
                    )
                    .child(field("Host", &self.host))
                    .child(field("Methods", &self.methods))
                    .when(phase == "response", |el| {
                        el.child(field("Status", &self.status))
                    })
                    .child(field("URL regex", &self.url_regex))
                    .child(lines("Request headers", &self.req_headers))
                    .when(phase != "ws_message", |el| {
                        el.child(field("Request body regex", &self.body_regex))
                    })
                    .when(phase == "response", |el| {
                        el.child(lines("Response headers", &self.resp_headers))
                            .child(field("Response body regex", &self.resp_body_regex))
                    })
                    .child(caption("Notes"))
                    .child(field("Comment", &self.note)),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(160.))
                    .border_1()
                    .border_color(t.border)
                    .rounded(px(4.))
                    .overflow_hidden()
                    .child(
                        Editor::new(&self.source)
                            .bordered(false)
                            .aria_label("Hook source")
                            .h(relative(1.)),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Checkbox::new("hook-test-open")
                            .label("Test panel")
                            .checked(self.test_open)
                            .on_click(cx.listener(|v, on: &bool, _, cx| {
                                v.test_open = *on;
                                cx.notify();
                            })),
                    )
                    .when(self.test_open && rpc_on, |el| {
                        el.child(
                            div()
                                .typeset(CAPTION)
                                .text_color(t.muted_foreground)
                                .child("Dry runs redact credentials and throw on local_rpc()."),
                        )
                    }),
            )
            .when(self.test_open, |el| {
                el.child(
                    h_flex()
                        .flex_wrap()
                        .gap_2()
                        .child(row("Exchange", &self.test_exchange, 220.))
                        .when(phase == "ws_message", |el| {
                            el.child(row("Seq", &self.test_seq, 80.))
                                .child(row("Message", &self.test_message, 220.))
                                .child(
                                    Checkbox::new("hook-test-server")
                                        .label("From server")
                                        .checked(self.test_from_server)
                                        .on_click(cx.listener(|v, on: &bool, _, cx| {
                                            v.test_from_server = *on;
                                            cx.notify();
                                        })),
                                )
                        })
                        .child(
                            widgets::button("hook-test-run", "Run test", cx)
                                .loading(test_running)
                                .disabled(test_running)
                                .on_click(cx.listener(|v, _, window, cx| v.run_test(window, cx))),
                        )
                        .when(test_running, |el| {
                            el.child(
                                widgets::button("hook-test-cancel", "Cancel", cx)
                                    .ghost()
                                    .on_click(cx.listener(|v, _, window, cx| {
                                        v.test_task = None;
                                        v.test_result.update(cx, |e, cx| {
                                            e.set_value("Cancelled.", window, cx)
                                        });
                                        cx.notify();
                                    })),
                            )
                        })
                        .when_some(self.test_summary.clone(), |el, s| {
                            el.child(widgets::label(s, cx))
                        }),
                )
                .when_some(self.test_error.clone(), |el, e| {
                    el.child(widgets::banner(e, t.danger))
                })
                .child(
                    div()
                        .h(px(180.))
                        .border_1()
                        .border_color(t.border)
                        .rounded(px(4.))
                        .overflow_hidden()
                        .child(
                            Editor::new(&self.test_result)
                                .bordered(false)
                                .readonly(true)
                                .aria_label("Test result")
                                .h(relative(1.)),
                        ),
                )
            })
    }

    fn hooks_tab(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let t = cx.theme();
        let width = window.viewport_size().width;
        let busy = self.task.is_some();
        let (summary, enabled_count, error_count) =
            hook_summary_line(&self.hooks, self.hooks_active);
        let left = v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .child(widgets::badge(
                        summary,
                        if error_count > 0 {
                            t.danger
                        } else if enabled_count > 0 {
                            t.success
                        } else {
                            t.muted_foreground
                        },
                    ))
                    .child(div().flex_1())
                    .when(enabled_count > 0, |el| {
                        el.child(
                            widgets::button("hooks-disable-all", "Disable all", cx)
                                .ghost()
                                .disabled(busy)
                                .on_click(cx.listener(|v, _, window, cx| {
                                    v.disable_all(window, cx)
                                })),
                        )
                    })
                    .child(
                        widgets::button("hooks-refresh", "Refresh", cx)
                            .ghost()
                            .disabled(self.hooks_list_task.is_some())
                            .on_click(cx.listener(|v, _, window, cx| v.refresh_hooks(window, cx))),
                    ),
            )
            .child(div().flex_1().min_h_0().child(if self.hooks.is_empty() {
                widgets::empty(
                    "No tamper hooks",
                    "Hooks are Rhai scripts that rewrite live requests, responses and WebSocket messages.",
                    cx,
                )
                .child(
                    widgets::button("hook-empty-example", "Load example", cx)
                        .primary()
                        .on_click(cx.listener(|v, _, window, cx| v.load_example(0, window, cx))),
                )
                .into_any_element()
            } else {
                grid::table(&self.hook_table, cx)
                    .accessibility_label("Tamper hooks")
                    .into_any_element()
            }));
        h_resizable("hooks-split")
            .child(resizable_panel().size(width * 0.4).child(left))
            .child(
                resizable_panel().child(
                    div()
                        .size_full()
                        .border_l_1()
                        .border_color(t.border)
                        .child(self.hook_editor(cx)),
                ),
            )
            .into_any_element()
    }

    fn taps_tab(&self, cx: &mut Context<Self>) -> AnyElement {
        let busy = self.taps_task.is_some();
        let confirm = self.confirm_rm_tap.map(|id| {
            let name = self
                .taps
                .iter()
                .find(|t| t.id == id)
                .map_or_else(|| format!("#{id}"), |t| t.name.clone());
            div().px_3().pb_2().child(confirm_box(
                format!("Remove tap \u{201c}{name}\u{201d}?"),
                "This tap stops reporting matches to the Event log.",
                widgets::button("tap-rm-cancel", "Cancel", cx).on_click(cx.listener(
                    |v, _, _, cx| {
                        v.confirm_rm_tap = None;
                        cx.notify();
                    },
                )),
                widgets::button("tap-rm-confirm", "Remove", cx)
                    .danger()
                    .disabled(busy)
                    .on_click(cx.listener(move |v, _, window, cx| v.remove_tap(id, window, cx))),
                cx,
            ))
        });
        v_flex()
            .size_full()
            .child(
                v_flex()
                    .flex_none()
                    .gap_2()
                    .p_3()
                    .child(
                        h_flex()
                            .flex_wrap()
                            .gap_2()
                            .child(widgets::prop_label("Name", cx))
                            .child(div().w(px(180.)).child(widgets::input(&self.tap_name, "Name", cx)))
                            .child(widgets::label("Per minute", cx))
                            .child(
                                div()
                                    .w(px(80.))
                                    .child(widgets::input(&self.tap_rate, "Per minute", cx)),
                            )
                            .child(
                                widgets::button("tap-add", "Add", cx)
                                    .primary()
                                    .disabled(busy)
                                    .on_click(cx.listener(|v, _, window, cx| v.add_tap(window, cx))),
                            )
                            .child(div().flex_1())
                            .child(
                                widgets::button("tap-remove", "Remove…", cx)
                                    .ghost()
                                    .disabled(busy || self.selected_tap.is_none())
                                    .on_click(cx.listener(|v, _, _, cx| {
                                        v.confirm_rm_tap = v.selected_tap;
                                        cx.notify();
                                    })),
                            )
                            .child(
                                widgets::button("tap-refresh", "Refresh", cx)
                                    .ghost()
                                    .disabled(self.taps_list_task.is_some())
                                    .on_click(cx.listener(|v, _, window, cx| v.refresh_taps(window, cx))),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .items_start()
                            .child(widgets::prop_label_help(
                                "Filter",
                                widgets::help("tap-help", &TAP_HELP),
                                cx,
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .h(px(72.))
                                    .border_1()
                                    .border_color(cx.theme().border)
                                    .rounded(px(4.))
                                    .overflow_hidden()
                                    .child(
                                        Editor::new(&self.tap_filter)
                                            .bordered(false)
                                            .aria_label("Tap filter")
                                            .h(relative(1.)),
                                    ),
                            ),
                    )

            )
            .children(confirm)
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .child(if self.taps.is_empty() {
                        widgets::empty(
                            "No live taps",
                            "A tap reports each exchange its filter matches to the Event log, without changing traffic.",
                            cx,
                        )
                        .child(
                            widgets::button("tap-empty-example", "Try 5xx example", cx)
                                .primary()
                                .on_click(cx.listener(|v, _, window, cx| {
                                    fill(&v.tap_name, "5xx-errors", window, cx);
                                    v.tap_filter
                                        .update(cx, |e, cx| e.set_value("f.status >= 500", window, cx));
                                    cx.notify();
                                })),
                        )
                        .into_any_element()
                    } else {
                        grid::table(&self.tap_table, cx)
                            .accessibility_label("Live taps")
                            .into_any_element()
                    }),
            )
            .into_any_element()
    }
}

impl Render for HooksView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let labels: Vec<SharedString> =
            vec!["Tamper hooks (active)".into(), "Live taps (passive)".into()];
        let body = if self.tab == 0 {
            self.hooks_tab(window, cx)
        } else {
            self.taps_tab(cx)
        };
        let danger = cx.theme().danger;
        let rpc = self.local_rpc.as_ref().map(|r| {
            let on = r.is_some();
            div()
                .px_2()
                .rounded_full()
                .typeset(CAPTION)
                .text_color(if on {
                    cx.theme().success
                } else {
                    cx.theme().muted_foreground
                })
                .bg(cx.theme().secondary)
                .child(local_rpc_line(r.as_ref()))
        });
        v_flex()
            .size_full()
            .child(
                h_flex()
                    .flex_none()
                    .px_2()
                    .py_1()
                    .gap_2()
                    .child(widgets::tabs(
                        "hooks-tab",
                        &labels,
                        self.tab,
                        true,
                        cx,
                        |v: &mut Self, i, _, cx| {
                            v.tab = i;
                            cx.notify();
                        },
                    ))
                    .child(div().flex_1())
                    .children(rpc),
            )
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, danger))
            })
            .child(div().flex_1().min_h_0().child(body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn hook_arguments() {
        let add = hook_args(
            "h",
            "request",
            "src",
            5,
            false,
            "",
            &MatcherArgs::default(),
            false,
        );
        assert_eq!(add["disabled"], true);
        assert_eq!(add["priority"], 5);
        for key in [
            "host",
            "methods",
            "url_regex",
            "status",
            "header",
            "body_regex",
        ] {
            assert!(add.get(key).is_none(), "{key} left out of a new hook");
        }
        let m = MatcherArgs {
            host: "a.test".into(),
            methods: vec!["GET".into()],
            status: vec!["5xx".into()],
            body_regex: "tok".into(),
            headers: vec!["Authorization".into(), "X-Role: admin".into()],
            resp_header: vec!["Content-Type: json".into()],
            resp_body_regex: "err".into(),
            ..MatcherArgs::default()
        };
        let set = hook_args("h", "response", "src", 0, true, "n", &m, true);
        assert_eq!(set["host"], "a.test");
        assert_eq!(set["url_regex"], "", "an update clears an emptied matcher");
        assert_eq!(set["status"], json!(["5xx"]));
        assert_eq!(set["header"], json!(["Authorization", "X-Role: admin"]));
        assert_eq!(set["resp_header"], json!(["Content-Type: json"]));
        assert_eq!(set["body_regex"], "tok");
        let ws = hook_args("h", "ws_message", "src", 0, true, "", &m, true);
        assert_eq!(ws["body_regex"], "", "WebSocket hooks take no body regex");
        let moved = hook_args("h", "request", "src", 0, true, "", &m, true);
        assert_eq!(moved["status"], json!([]), "a request hook keeps no status");
        assert_eq!(moved["resp_header"], json!([]));
        assert_eq!(moved["resp_body_regex"], "");
        let h: HookMatchers = serde_json::from_value(
            json!({"headers": [{"name": "A"}, {"name": "B", "value_regex": "x"}]}),
        )
        .unwrap();
        assert_eq!(header_lines(&h.headers), ["A", "B: x"]);
        assert_eq!(h.summary(), "headers A, B: x");
        assert_eq!(
            test_summary(&json!({"changed": true, "dropped": true, "message": "hi"})),
            "Changed · message dropped · message: hi"
        );
        assert!(template("ws_message").starts_with("fn on_ws_message(req, msg)"));

        // `hook_test_args` forwards all phase-applicable matchers to `hook.test`.
        let req_test = hook_test_args("1-2", "request", "src", &m, None);
        assert_eq!(req_test["from"], "1-2");
        assert_eq!(req_test["host"], "a.test");
        assert_eq!(req_test["methods"], json!(["GET"]));
        assert_eq!(
            req_test["header"],
            json!(["Authorization", "X-Role: admin"])
        );
        assert_eq!(req_test["body_regex"], "tok");
        assert!(req_test.get("status").is_none());
        assert!(req_test.get("resp_header").is_none());
        assert!(req_test.get("resp_body_regex").is_none());

        let resp_test = hook_test_args("1-2", "response", "src", &m, None);
        assert_eq!(resp_test["status"], json!(["5xx"]));
        assert_eq!(resp_test["resp_header"], json!(["Content-Type: json"]));
        assert_eq!(resp_test["resp_body_regex"], "err");
        assert_eq!(resp_test["body_regex"], "tok");

        let ws_test = hook_test_args(
            "1-2",
            "ws_message",
            "src",
            &m,
            Some((Some(7), "ignored".into(), true)),
        );
        assert_eq!(ws_test["host"], "a.test");
        assert_eq!(ws_test["header"], json!(["Authorization", "X-Role: admin"]));
        assert!(ws_test.get("body_regex").is_none());
        assert_eq!(ws_test["seq"], 7);
        assert_eq!(ws_test["from_server"], true);

        let scoped = MatcherArgs {
            scope: "in".into(),
            direction: "s2c".into(),
            ..MatcherArgs::default()
        };
        let scoped_ws = hook_args("h", "ws_message", "src", 0, true, "", &scoped, true);
        assert_eq!(scoped_ws["scope"], "in");
        assert_eq!(scoped_ws["direction"], "s2c");
        let scoped_req = hook_args("h", "request", "src", 0, true, "", &scoped, true);
        assert_eq!(scoped_req["scope"], "in");
        assert_eq!(
            scoped_req["direction"], "",
            "moving off ws_message clears direction"
        );
        let m_summary: HookMatchers =
            serde_json::from_value(json!({"scope": "in", "direction": "c2s"})).unwrap();
        assert_eq!(m_summary.summary(), "in scope · to server");
    }

    #[test]
    fn hook_summary_and_load_error_helpers() {
        let mk = |enabled: bool, err: Option<&str>| Hook {
            enabled,
            load_error: err.map(str::to_owned),
            ..Hook::default()
        };
        assert_eq!(
            hook_summary_line(&[], None),
            ("No hooks configured".into(), 0, 0)
        );
        assert_eq!(
            hook_summary_line(&[mk(true, None), mk(false, None)], Some(true)),
            ("1 of 2 live".into(), 1, 0)
        );
        assert_eq!(
            hook_summary_line(&[mk(true, None)], Some(false)),
            ("1 of 1 enabled · inactive".into(), 1, 0)
        );
        assert_eq!(
            hook_summary_line(&[mk(true, Some("parse")), mk(false, None)], Some(true)),
            ("1 of 2 live · 1 error".into(), 1, 1)
        );
        assert_eq!(
            reply_load_error(
                &json!({"hook_load_errors": {"7": "missing entry", "8": "other"}}),
                Some(7)
            ),
            Some("missing entry".into())
        );
        assert_eq!(
            reply_load_error(&json!({"hook_load_errors": {"8": "other"}}), Some(7)),
            None,
            "another hook's error is not this one's"
        );
        assert_eq!(reply_load_error(&json!({}), Some(7)), None);
    }
}

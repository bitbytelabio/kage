//! Scripts › Hooks: Rhai tamper hooks that rewrite live traffic (`hook.*`, active) and live taps
//! that only report matches to the Event log (`tap.*`, passive).

use std::rc::Rc;

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputState},
        menu::PopupMenuItem,
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    field, fill,
    grid::{self, Grid, GridRow},
    highlight,
    rhai_filter::{self, RHAI_HINT},
    shared::{self, Debounce, Items},
    theme::{CAPTION, Typeset},
    widgets,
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
    local_rpc: Option<LocalRpc>,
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
    scope: String,
    direction: String,
    headers: Vec<Value>,
    body_regex: String,
    resp_headers: Vec<Value>,
    resp_body_regex: String,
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

const HOOK_SCOPES: [(&str, &str); 3] = [("Any", ""), ("In scope", "in"), ("Out of scope", "out")];
const HOOK_DIRECTIONS: [(&str, &str); 3] =
    [("Both", ""), ("To server", "c2s"), ("To client", "s2c")];

/// The matcher fields of the hook editor.
#[derive(Clone, Debug, Default)]
struct MatcherArgs {
    host: String,
    methods: Vec<String>,
    url_regex: String,
    status: Vec<String>,
    scope: &'static str,
    direction: &'static str,
    headers: Vec<String>,
    body_regex: String,
    resp_header: Vec<String>,
    resp_body_regex: String,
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
    text(&mut args, "host", &m.host);
    many(&mut args, "methods", &m.methods, true);
    text(&mut args, "url_regex", &m.url_regex);
    many(&mut args, "status", &m.status, phase == "response");
    text(&mut args, "scope", m.scope);
    text(
        &mut args,
        "direction",
        if phase == "ws_message" {
            m.direction
        } else {
            ""
        },
    );
    many(&mut args, "header", &m.headers, true);
    text(&mut args, "body_regex", &m.body_regex);
    many(
        &mut args,
        "resp_header",
        &m.resp_header,
        phase == "response",
    );
    text(
        &mut args,
        "resp_body_regex",
        if phase == "response" {
            &m.resp_body_regex
        } else {
            ""
        },
    );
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
    name: Entity<InputState>,
    phase: usize,
    priority: Entity<InputState>,
    host: Entity<InputState>,
    methods: Entity<InputState>,
    url_regex: Entity<InputState>,
    status: Entity<InputState>,
    note: Entity<InputState>,
    /// Matchers: scope and direction (indexes), header lines, body regexes.
    hook_scope: usize,
    hook_direction: usize,
    req_headers: Entity<InputState>,
    body_regex: Entity<InputState>,
    resp_headers: Entity<InputState>,
    resp_body_regex: Entity<InputState>,
    test_seq: Entity<InputState>,
    test_summary: Option<String>,
    enabled: bool,
    source: Entity<EditorState>,
    test_open: bool,
    test_exchange: Entity<InputState>,
    test_message: Entity<InputState>,
    test_from_server: bool,
    test_result: Entity<EditorState>,
    taps: Vec<Tap>,
    tap_table: Entity<TableState<Grid>>,
    tap_name: Entity<InputState>,
    tap_filter: Entity<EditorState>,
    tap_rate: Entity<InputState>,
    task: Option<Task<()>>,
    taps_task: Option<Task<()>>,
    /// `tap.ls`; separate so a refresh never cancels an add or remove.
    taps_list_task: Option<Task<()>>,
    test_task: Option<Task<()>>,
    taps_debounce: Debounce,
    error: Option<String>,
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
        let hook_table = grid::state(
            Grid::new(&[
                ("Enabled", 70.),
                ("Priority", 70.),
                ("Name", 160.),
                ("Phase", 130.),
                ("When", 220.),
                ("Error", 220.),
            ]),
            window,
            cx,
        );
        let view = cx.weak_entity();
        let tap_table =
            grid::state(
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
                    menu.item(PopupMenuItem::new("Remove").danger().on_click(
                        move |_, window, cx| {
                            let _ = view.update(cx, |v, cx| v.remove_tap(id, window, cx));
                        },
                    ))
                })),
                window,
                cx,
            );
        let source = code_editor("rhai", window, cx);
        source.update(cx, |e, cx| e.set_value(template("request"), window, cx));
        let tap_filter = code_editor("rhai", window, cx);
        let subscriptions = vec![cx.subscribe_in(
            &hook_table,
            window,
            |view, table, e: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(ix) = e
                    && let Some(key) = table.read(cx).delegate().key(*ix)
                {
                    view.load_hook(key, window, cx);
                }
            },
        )];
        let tap_rate = field("120", window, cx);
        fill(&tap_rate, "120", window, cx);
        Self {
            tab: 0,
            hooks: Vec::new(),
            hook_table,
            editing: None,
            name: field("Name", window, cx),
            phase: 0,
            priority: field("0", window, cx),
            host: field("example.com or *.example.com", window, cx),
            methods: field("GET, POST", window, cx),
            url_regex: field("URL regex", window, cx),
            status: field("404, 5xx", window, cx),
            note: field("Comment", window, cx),
            hook_scope: 0,
            hook_direction: 0,
            req_headers: field("Header or Header: regex (; between)", window, cx),
            body_regex: field("Request body regex", window, cx),
            resp_headers: field("Header or Header: regex (; between)", window, cx),
            resp_body_regex: field("Response body regex", window, cx),
            test_seq: field("Message seq", window, cx),
            test_summary: None,
            enabled: true,
            source,
            test_open: false,
            test_exchange: field("Exchange id", window, cx),
            test_message: field("Message text", window, cx),
            test_from_server: false,
            test_result: code_editor("json", window, cx),
            taps: Vec::new(),
            tap_table,
            tap_name: field("Name", window, cx),
            tap_filter,
            tap_rate,
            task: None,
            taps_task: None,
            taps_list_task: None,
            test_task: None,
            taps_debounce: Debounce::default(),
            error: None,
            local_rpc: None,
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh_hooks(window, cx);
        self.refresh_taps(window, cx);
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.hooks.clear();
        self.taps.clear();
        self.task = None;
        self.taps_task = None;
        self.taps_list_task = None;
        self.test_task = None;
        self.taps_debounce.cancel();
        self.error = None;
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
        self.task = Some(shared::request(
            window,
            cx,
            false,
            "hook.ls",
            json!({"source": true}),
            |view: &mut Self, result: Result<HookList, String>, _, cx| {
                view.task = None;
                match result {
                    Ok(list) => {
                        view.hooks = list.items;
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
                    Ok(list) => view.taps = list.items,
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
                GridRow::new(
                    i,
                    [
                        if h.enabled { "✓" } else { "" }.to_owned(),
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
            match selected.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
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
        self.tap_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(taps);
            cx.notify();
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
        self.phase = 0;
        self.enabled = true;
        self.hook_scope = 0;
        self.hook_direction = 0;
        for input in [
            &self.name,
            &self.host,
            &self.methods,
            &self.url_regex,
            &self.status,
            &self.note,
            &self.req_headers,
            &self.body_regex,
            &self.resp_headers,
            &self.resp_body_regex,
        ] {
            fill(input, "", window, cx);
        }
        fill(&self.priority, "0", window, cx);
        self.source
            .update(cx, |e, cx| e.set_value(template("request"), window, cx));
        self.hook_table.update(cx, |t, cx| t.clear_selection(cx));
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
        self.phase = PHASES.iter().position(|(_, p)| *p == h.phase).unwrap_or(0);
        self.enabled = h.enabled;
        let values = [
            (&self.name, h.name.clone()),
            (&self.priority, h.priority.to_string()),
            (&self.host, h.matchers.host.clone()),
            (&self.methods, h.matchers.methods.join(", ")),
            (&self.url_regex, h.matchers.url_regex.clone()),
            (&self.status, h.matchers.status.join(", ")),
            (&self.note, h.note.clone()),
            (
                &self.req_headers,
                header_lines(&h.matchers.headers).join("; "),
            ),
            (&self.body_regex, h.matchers.body_regex.clone()),
            (
                &self.resp_headers,
                header_lines(&h.matchers.resp_headers).join("; "),
            ),
            (&self.resp_body_regex, h.matchers.resp_body_regex.clone()),
        ];
        self.hook_scope = HOOK_SCOPES
            .iter()
            .position(|(_, s)| *s == h.matchers.scope)
            .unwrap_or(0);
        self.hook_direction = HOOK_DIRECTIONS
            .iter()
            .position(|(_, d)| *d == h.matchers.direction)
            .unwrap_or(0);
        for (input, value) in values {
            fill(input, value, window, cx);
        }
        self.source
            .update(cx, |e, cx| e.set_value(h.source, window, cx));
        cx.notify();
    }

    fn mutate(
        &mut self,
        f: &'static str,
        args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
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
                        match f {
                            "hook.add" => view.editing = v["id"].as_i64(),
                            "hook.rm" => view.new_hook(window, cx),
                            _ => (),
                        }
                        view.refresh_hooks(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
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
        let methods: Vec<String> = list(&text(&self.methods))
            .into_iter()
            .map(|m| m.to_ascii_uppercase())
            .collect();
        let status = list(&text(&self.status));
        let source = self.source.read(cx).value().to_string();
        let lines = |input: &Entity<InputState>| -> Vec<String> {
            text(input)
                .split(';')
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let matchers = MatcherArgs {
            host: text(&self.host),
            methods,
            url_regex: text(&self.url_regex),
            status,
            scope: HOOK_SCOPES[self.hook_scope].1,
            direction: HOOK_DIRECTIONS[self.hook_direction].1,
            headers: lines(&self.req_headers),
            body_regex: text(&self.body_regex),
            resp_header: lines(&self.resp_headers),
            resp_body_regex: text(&self.resp_body_regex),
        };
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

    fn delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = self.editing {
            self.mutate("hook.rm", json!({"id": id}), window, cx);
        }
    }

    fn run_test(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let from = self.test_exchange.read(cx).value().trim().to_owned();
        if from.is_empty() {
            self.error = Some("Enter the exchange to test on".into());
            cx.notify();
            return;
        }
        let phase = self.phase_value();
        let mut args = json!({
            "from": from,
            "phase": phase,
            "source": self.source.read(cx).value().to_string(),
        });
        if phase == "ws_message" {
            match self.test_seq.read(cx).value().trim() {
                "" => args["message"] = json!(self.test_message.read(cx).value().to_string()),
                seq => match seq.parse::<i64>() {
                    Ok(n) => args["seq"] = json!(n),
                    Err(_) => {
                        self.error = Some("Seq must be a whole number".into());
                        cx.notify();
                        return;
                    }
                },
            }
            args["from_server"] = json!(self.test_from_server);
        }
        self.test_summary = None;
        self.error = None;
        self.test_result
            .update(cx, |e, cx| e.set_value("Running…", window, cx));
        self.test_task = Some(shared::request(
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
                    Err(e) => e,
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
            Ok(n) if n > 0 => n,
            _ if rate.is_empty() => 120,
            _ => {
                self.error = Some("Per minute must be a positive whole number".into());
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
        let phase = self.phase_value();
        let busy = self.task.is_some();
        let labels: Vec<SharedString> = PHASES.iter().map(|(l, _)| (*l).into()).collect();
        let row = |label: &'static str, input: &Entity<InputState>, w: f32| {
            h_flex()
                .gap_2()
                .child(widgets::prop_label(label, cx))
                .child(div().w(px(w)).child(widgets::input(input, label, cx)))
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
                    .child(
                        widgets::button("hook-new", "New", cx)
                            .ghost()
                            .on_click(cx.listener(|v, _, window, cx| v.new_hook(window, cx))),
                    )
                    .child(
                        widgets::button("hook-delete", "Delete", cx)
                            .ghost()
                            .disabled(busy || self.editing.is_none())
                            .on_click(cx.listener(|v, _, window, cx| v.delete(window, cx))),
                    )
                    .child(
                        widgets::button("hook-save", "Save", cx)
                            .primary()
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, window, cx| v.save(window, cx))),
                    ),
            )
            .child(
                h_flex()
                    .flex_wrap()
                    .gap_x_4()
                    .gap_y_2()
                    .child(row("Name", &self.name, 180.))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(widgets::prop_label("Phase", cx))
                            .child(widgets::choice_list(
                                "hook-phase",
                                labels,
                                self.phase,
                                cx,
                                |v: &mut Self, i, window, cx| v.set_phase(i, window, cx),
                            )),
                    )
                    .child(row("Priority", &self.priority, 80.))
                    .child(row("Host", &self.host, 180.))
                    .child(row("Methods", &self.methods, 120.))
                    .child(row("URL regex", &self.url_regex, 180.))
                    .when(phase == "response", |el| {
                        el.child(row("Status", &self.status, 120.))
                    })
                    .child(
                        h_flex()
                            .gap_2()
                            .child(widgets::prop_label("Scope", cx))
                            .child(widgets::choice_list(
                                "hook-scope",
                                HOOK_SCOPES
                                    .iter()
                                    .map(|(l, _)| SharedString::from(*l))
                                    .collect(),
                                self.hook_scope,
                                cx,
                                |v: &mut Self, i, _, cx| {
                                    v.hook_scope = i;
                                    cx.notify();
                                },
                            )),
                    )
                    .when(phase == "ws_message", |el| {
                        el.child(
                            h_flex()
                                .gap_2()
                                .child(widgets::prop_label("Direction", cx))
                                .child(widgets::choice_list(
                                    "hook-direction",
                                    HOOK_DIRECTIONS
                                        .iter()
                                        .map(|(l, _)| SharedString::from(*l))
                                        .collect(),
                                    self.hook_direction,
                                    cx,
                                    |v: &mut Self, i, _, cx| {
                                        v.hook_direction = i;
                                        cx.notify();
                                    },
                                )),
                        )
                    })
                    .child(row("Headers", &self.req_headers, 220.))
                    .child(row("Body regex", &self.body_regex, 160.))
                    .when(phase == "response", |el| {
                        el.child(row("Response headers", &self.resp_headers, 220.))
                            .child(row("Response body regex", &self.resp_body_regex, 160.))
                    })
                    .child(
                        Checkbox::new("hook-enabled")
                            .label("Enabled")
                            .checked(self.enabled)
                            .on_click(cx.listener(|v, on: &bool, _, cx| {
                                v.enabled = *on;
                                cx.notify();
                            })),
                    )
                    .child(row("Comment", &self.note, 260.)),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(160.))
                    .border_1()
                    .border_color(cx.theme().border)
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
                Checkbox::new("hook-test-open")
                    .label("Test panel")
                    .checked(self.test_open)
                    .on_click(cx.listener(|v, on: &bool, _, cx| {
                        v.test_open = *on;
                        cx.notify();
                    })),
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
                                .disabled(self.test_task.is_some())
                                .on_click(cx.listener(|v, _, window, cx| v.run_test(window, cx))),
                        )
                        .when_some(self.test_summary.clone(), |el, s| {
                            el.child(widgets::label(s, cx))
                        }),
                )
                .child(
                    div()
                        .h(px(180.))
                        .border_1()
                        .border_color(cx.theme().border)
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
        let width = window.viewport_size().width;
        h_resizable("hooks-split")
            .child(
                resizable_panel()
                    .size(width * 0.4)
                    .child(if self.hooks.is_empty() {
                        widgets::empty(
                            "No tamper hooks",
                            "Hooks are Rhai scripts that rewrite live requests, responses and WebSocket messages.",
                            cx,
                        )
                        .into_any_element()
                    } else {
                        grid::table(&self.hook_table, cx)
                            .accessibility_label("Tamper hooks")
                            .into_any_element()
                    }),
            )
            .child(
                resizable_panel().child(
                    div()
                        .size_full()
                        .border_l_1()
                        .border_color(cx.theme().border)
                        .child(self.hook_editor(cx)),
                ),
            )
            .into_any_element()
    }

    fn taps_tab(&self, cx: &mut Context<Self>) -> AnyElement {
        let muted = cx.theme().muted_foreground;
        v_flex()
            .size_full()
            .child(
                v_flex()
                    .flex_none()
                    .gap_2()
                    .p_3()
                    .child(
                        h_flex()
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
                                    .disabled(self.taps_task.is_some())
                                    .on_click(cx.listener(|v, _, window, cx| v.add_tap(window, cx))),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .items_start()
                            .child(widgets::prop_label("Filter", cx))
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
                    .child(div().text_color(muted).child(RHAI_HINT))
                    .child(
                        div()
                            .text_color(muted)
                            .child("Taps alert in the Event log and last until Kage closes."),
                    ),
            )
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
            "scope",
            "header",
            "body_regex",
        ] {
            assert!(add.get(key).is_none(), "{key} left out of a new hook");
        }
        let m = MatcherArgs {
            host: "a.test".into(),
            methods: vec!["GET".into()],
            status: vec!["5xx".into()],
            scope: "in",
            headers: vec!["Authorization".into(), "X-Role: admin".into()],
            resp_header: vec!["Content-Type: json".into()],
            resp_body_regex: "err".into(),
            ..MatcherArgs::default()
        };
        let set = hook_args("h", "response", "src", 0, true, "n", &m, true);
        assert_eq!(set["host"], "a.test");
        assert_eq!(set["url_regex"], "", "an update clears an emptied matcher");
        assert_eq!(set["status"], json!(["5xx"]));
        assert_eq!(set["scope"], "in");
        assert_eq!(set["header"], json!(["Authorization", "X-Role: admin"]));
        assert_eq!(set["resp_header"], json!(["Content-Type: json"]));
        assert_eq!(
            set["direction"], "",
            "only WebSocket hooks have a direction"
        );
        let moved = hook_args("h", "request", "src", 0, true, "", &m, true);
        assert_eq!(moved["status"], json!([]), "a request hook keeps no status");
        assert_eq!(moved["resp_header"], json!([]));
        assert_eq!(moved["resp_body_regex"], "");
        let h: HookMatchers = serde_json::from_value(
            json!({"headers": [{"name": "A"}, {"name": "B", "value_regex": "x"}], "scope": "out"}),
        )
        .unwrap();
        assert_eq!(header_lines(&h.headers), ["A", "B: x"]);
        assert_eq!(h.summary(), "out of scope · headers A, B: x");
        assert_eq!(
            test_summary(&json!({"changed": true, "dropped": true, "message": "hi"})),
            "Changed · message dropped · message: hi"
        );
        assert!(template("ws_message").starts_with("fn on_ws_message(req, msg)"));
    }
}

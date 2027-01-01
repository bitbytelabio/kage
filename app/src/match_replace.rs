//! Proxy › Match and replace: rewrite rules (`rewrite.*`) as a form for the common shapes
//! (one action, simple conditions), a JSON editor for the rest, in priority order.

use std::collections::VecDeque;

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName, Sizable,
        button::{Button, ButtonVariants},
        checkbox::Checkbox,
        h_flex,
        input::{Editor, EditorState, InputEvent, InputState},
        menu::{DropdownMenu, PopupMenuItem},
        table::TableState,
        tooltip::Tooltip,
        v_flex,
    },
    prelude::*,
    *,
};
use kage_rewrite::{
    RewriteRule,
    form::{
        DIRECTIONS, PHASES, PRESETS, RuleForm, SCOPES, action_summary, form_of, is_header,
        is_replace, label_of, list, matcher_summary, reorder, respond_value, rule_json, types_of,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    field, fill,
    grid::{self, Grid, GridRow},
    highlight,
    hooks::code_editor,
    identity::confirm_box,
    shared::{self, Debounce, Items, Shared},
    widgets,
};

/// Largest local file accepted for a `respond` rule body (matches `kage_rewrite`).
const MAX_RESPOND_BODY: u64 = 10 << 20;

/// Whether a rule JSON buffer selects the WebSocket message phase.
fn is_ws_phase_json(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .ok()
        .is_some_and(|v| v["phase"] == "ws_message")
}

/// Validates a `respond` rule's optional HTTP status code (blank defaults to 200).
fn validate_respond_status(raw: &str) -> Result<(), String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(());
    }
    match raw.parse::<u16>() {
        Ok(100..=599) => Ok(()),
        _ => Err("Status must be blank (200) or an HTTP code from 100 to 599".into()),
    }
}

/// Reads and base64-encodes a `respond` body file with a size bound checked before allocation.
fn read_respond_body_file(path: &std::path::Path) -> Result<(String, String), String> {
    use base64::Engine as _;
    use std::io::Read as _;
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > MAX_RESPOND_BODY {
        return Err("The body file is over 10 MiB".into());
    }
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_RESPOND_BODY + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_RESPOND_BODY {
        return Err("The body file is over 10 MiB".into());
    }
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    Ok((
        name,
        base64::engine::general_purpose::STANDARD.encode(bytes),
    ))
}

/// Counts live and errored rules and formats the summary line shown above the table.
fn rule_summary_line(rules: &[Rule]) -> (String, usize, usize) {
    let total = rules.len();
    let enabled = rules.iter().filter(|r| r.rule.enabled).count();
    let errors = rules
        .iter()
        .filter(|r| r.load_error.is_some() || r.last_error.is_some())
        .count();
    let line = if total == 0 {
        "No rules configured".to_owned()
    } else if errors == 0 {
        format!("{enabled} of {total} live")
    } else if errors == 1 {
        format!("{enabled} of {total} live · 1 error")
    } else {
        format!("{enabled} of {total} live · {errors} errors")
    };
    (line, enabled, errors)
}

/// Whether `rule`'s actions still hold a `rewrite.ls` redacted placeholder (`<sensitive>` or
/// a `respond` action's `<N bytes>`).
fn has_placeholder(rule: &Value) -> bool {
    rule["actions"].as_array().is_some_and(|actions| {
        actions.iter().any(|a| {
            let Some(value) = a["value"].as_str() else {
                return false;
            };
            value == "<sensitive>"
                || (a["type"].as_str() == Some("respond")
                    && value
                        .strip_prefix('<')
                        .and_then(|v| v.strip_suffix(" bytes>"))
                        .is_some_and(|n| n.parse::<usize>().is_ok()))
        })
    })
}

/// Parses the optional WebSocket `Seq` input: empty → `Ok(None)`, integer → `Ok(Some(n))`,
/// non-numeric → `Err`.
fn parse_test_seq(raw: &str) -> Result<Option<i64>, String> {
    match raw.trim() {
        "" => Ok(None),
        seq => seq
            .parse::<i64>()
            .map(Some)
            .map_err(|_| "Seq must be a whole number".into()),
    }
}

fn attach_ws_test_args(
    args: &mut Value,
    ws: Option<(Option<i64>, String, bool)>,
) -> Result<(), String> {
    match ws {
        None => {}
        Some((Some(seq), _, _)) => args["seq"] = json!(seq),
        Some((None, message, _)) if message.is_empty() => {
            return Err("Enter a recorded message's seq, or a message to test".into());
        }
        Some((None, message, from_server)) => {
            args["message"] = json!(message);
            args["from_server"] = json!(from_server);
        }
    }
    Ok(())
}

/// The arguments of `rewrite.test` for a stored rule tested directly from its row.
fn stored_test_args(
    id: i64,
    from: &str,
    ws: Option<(Option<i64>, String, bool)>,
) -> Result<Value, String> {
    if from.trim().is_empty() {
        return Err("Enter the exchange to test on".into());
    }
    let mut args = json!({"from": from.trim(), "id": id});
    attach_ws_test_args(&mut args, ws)?;
    Ok(args)
}

/// The arguments of `rewrite.test`: the stored `id` when `rule` holds a redacted placeholder,
/// else the inline `rule`; the exchange it runs on; and for a `ws_message` rule
/// `(seq, message, from_server)`: a recorded message, else the typed one.
fn test_args(
    rule: Value,
    stored_id: Option<i64>,
    from: &str,
    ws: Option<(Option<i64>, String, bool)>,
) -> Result<Value, String> {
    if from.trim().is_empty() {
        return Err("Enter the exchange to test on".into());
    }
    let mut args = if has_placeholder(&rule) {
        let Some(id) = stored_id else {
            return Err(
                "Replace <sensitive> or <N bytes> placeholders with actual values to test an unsaved rule"
                    .into(),
            );
        };
        json!({"from": from.trim(), "id": id})
    } else {
        json!({"from": from.trim(), "rule": rule})
    };
    attach_ws_test_args(&mut args, ws)?;
    Ok(args)
}

/// One `rewrite.test` trace line.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct TestLine {
    kind: String,
    rule: i64,
    hook: i64,
    action: String,
    field: String,
    outcome: String,
    reason: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct TestReply {
    changed: bool,
    trace: Vec<TestLine>,
}

/// A `rewrite.ls` rule, with its last run-time error and load error.
#[derive(Clone, Debug, Deserialize)]
struct Rule {
    #[serde(flatten)]
    rule: RewriteRule,
    last_error: Option<String>,
    load_error: Option<String>,
}

pub(super) struct MatchReplaceView {
    rules: Vec<Rule>,
    name: Entity<InputState>,
    header: Entity<InputState>,
    pattern: Entity<InputState>,
    value: Entity<InputState>,
    host: Entity<InputState>,
    methods: Entity<InputState>,
    status: Entity<InputState>,
    url_regex: Entity<InputState>,
    note: Entity<InputState>,
    sensitive: bool,
    req_headers: Entity<EditorState>,
    body_regex: Entity<InputState>,
    resp_headers: Entity<EditorState>,
    resp_body_regex: Entity<InputState>,
    /// Respond locally: status, header lines (`;`-separated) and the body file (base64).
    respond_status: Entity<InputState>,
    respond_headers: Entity<EditorState>,
    respond_body: Option<(String, String)>,
    file_task: Option<Task<()>>,
    /// Index into [`PHASES`].
    phase: usize,
    /// Index into the phase's types.
    kind: usize,
    regex: bool,
    scope: usize,
    direction: usize,
    enabled: bool,
    /// The id of the rule the form edits (`None`: a new rule).
    editing: Option<i64>,
    /// The JSON editor and the id of the rule it edits (`None`: a new rule).
    json: Option<(Option<i64>, Entity<EditorState>)>,
    /// Cached phase check for the open JSON editor so `render` never parses JSON.
    json_is_ws: bool,
    json_sub: Option<Subscription>,
    json_debounce: Debounce,
    /// Rule waiting for delete confirmation.
    confirm_delete: Option<i64>,
    /// `rewrite.ls`; kept separate so refreshing never disables form controls.
    list_task: Option<Task<()>>,
    task: Option<Task<()>>,
    queue: VecDeque<(&'static str, Value)>,
    /// The call in flight saves the form or the JSON editor.
    closes: bool,
    error: Option<String>,
    // The Test panel: a dry run of the form's (or JSON editor's) rule on a recorded exchange.
    test_open: bool,
    /// When set, the Test panel runs against this stored rule `(id, name, is_ws)` instead of the
    /// editor contents.
    test_stored: Option<(i64, String, bool)>,
    test_exchange: Entity<InputState>,
    test_seq: Entity<InputState>,
    test_message: Entity<InputState>,
    test_from_server: bool,
    test_task: Option<Task<()>>,
    /// `Some(changed)` once a test ran.
    test_changed: Option<bool>,
    test_error: Option<String>,
    test_json: Entity<EditorState>,
    trace_table: Entity<TableState<Grid>>,
}

impl MatchReplaceView {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            rules: Vec::new(),
            name: field("Name", window, cx),
            header: field("Header name", window, cx),
            pattern: field("Match", window, cx),
            value: field("Replace with ($1, ${name} with Regex)", window, cx),
            host: field("example.com or *.example.com", window, cx),
            methods: field("GET, POST", window, cx),
            status: field("404, 5xx", window, cx),
            url_regex: field("URL regex", window, cx),
            note: field("Comment", window, cx),
            sensitive: false,
            req_headers: widgets::lines_field("Header or Header: regex, one per line", window, cx),
            body_regex: field("Request body regex", window, cx),
            resp_headers: widgets::lines_field("Header or Header: regex, one per line", window, cx),
            resp_body_regex: field("Response body regex", window, cx),
            respond_status: field("200", window, cx),
            respond_headers: widgets::lines_field(
                "Content-Type: text/html, one per line",
                window,
                cx,
            ),
            respond_body: None,
            file_task: None,
            phase: 0,
            kind: 0,
            regex: false,
            scope: 0,
            direction: 0,
            enabled: true,
            editing: None,
            json: None,
            json_is_ws: false,
            json_sub: None,
            json_debounce: Debounce::default(),
            confirm_delete: None,
            list_task: None,
            task: None,
            queue: VecDeque::new(),
            closes: false,
            error: None,
            test_open: false,
            test_stored: None,
            test_exchange: field("Exchange id", window, cx),
            test_seq: field("Message seq (recorded)", window, cx),
            test_message: field("Or a message to test", window, cx),
            test_from_server: false,
            test_task: None,
            test_changed: None,
            test_error: None,
            test_json: code_editor("json", window, cx),
            trace_table: grid::state(
                Grid::new(&[
                    ("Kind", 70.),
                    ("Rule", 80.),
                    ("Action", 120.),
                    ("Field", 120.),
                    ("Outcome", 80.),
                    ("Reason", 240.),
                ]),
                window,
                cx,
            ),
        }
    }

    /// The Proxy history selection, for the test panel's Exchange when it is empty.
    pub(super) fn suggest_exchange(
        &mut self,
        id: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(id) = id
            && self.test_exchange.read(cx).value().trim().is_empty()
        {
            fill(&self.test_exchange, id, window, cx);
        }
    }

    /// The rule the Test panel runs: the JSON editor's while it is open, else the form's.
    fn test_rule(&self, cx: &App) -> Result<Value, String> {
        match &self.json {
            Some((_, editor)) => {
                let text = editor.read(cx).value().to_string();
                match serde_json::from_str::<Value>(&text) {
                    Ok(rule) if rule.is_object() => Ok(rule),
                    Ok(_) => Err("The rule must be a JSON object".into()),
                    Err(e) => Err(format!("Invalid JSON: {e}")),
                }
            }
            None => Ok(rule_json(&self.form_rule(cx), 0)),
        }
    }

    /// The stored rule's id when the form or JSON editor is editing an existing rule.
    fn test_stored_id(&self) -> Option<i64> {
        match &self.json {
            Some((id, _)) => *id,
            None => self.editing,
        }
    }

    fn ws_test_input(
        &self,
        is_ws: bool,
        cx: &App,
    ) -> Result<Option<(Option<i64>, String, bool)>, String> {
        if !is_ws {
            return Ok(None);
        }
        let seq = parse_test_seq(&self.test_seq.read(cx).value())?;
        let message = self.test_message.read(cx).value().to_string();
        Ok(Some((seq, message, self.test_from_server)))
    }

    fn run_test(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let from = self.test_exchange.read(cx).value().to_string();
        let args = if let Some((id, _, is_ws)) = &self.test_stored {
            let is_ws = *is_ws;
            let id = *id;
            self.ws_test_input(is_ws, cx)
                .and_then(|ws| stored_test_args(id, &from, ws))
        } else {
            let stored_id = self.test_stored_id();
            match self.test_rule(cx) {
                Ok(rule) => {
                    let is_ws = rule["phase"] == "ws_message";
                    if self.json.is_some() {
                        self.json_is_ws = is_ws;
                    }
                    self.ws_test_input(is_ws, cx)
                        .and_then(|ws| test_args(rule, stored_id, &from, ws))
                }
                Err(e) => Err(e),
            }
        };
        let args = match args {
            Ok(a) => a,
            Err(e) => {
                self.test_error = Some(e);
                cx.notify();
                return;
            }
        };
        self.test_error = None;
        self.test_task = Some(shared::request_abortable(
            window,
            cx,
            true,
            "rewrite.test",
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.test_task = None;
                match result {
                    Ok(v) => {
                        let reply: TestReply =
                            serde_json::from_value(v.clone()).unwrap_or_default();
                        view.test_changed = Some(reply.changed);
                        let rows = reply
                            .trace
                            .iter()
                            .enumerate()
                            .map(|(i, l)| {
                                let id = if l.hook != 0 { l.hook } else { l.rule };
                                GridRow::new(
                                    i,
                                    [
                                        l.kind.clone(),
                                        if id == 0 {
                                            String::new()
                                        } else {
                                            id.to_string()
                                        },
                                        l.action.clone(),
                                        l.field.clone(),
                                        l.outcome.clone(),
                                        l.reason.clone(),
                                    ],
                                )
                            })
                            .collect();
                        view.trace_table.update(cx, |t, cx| {
                            t.delegate_mut().set_rows(rows);
                            cx.notify();
                        });
                        let text = serde_json::to_string_pretty(&v).unwrap_or_default();
                        view.test_json
                            .update(cx, |e, cx| e.set_value(text, window, cx));
                    }
                    Err(e) => {
                        view.test_changed = None;
                        view.test_error = Some(e);
                    }
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// The Test panel under the form or the JSON editor.
    fn test_panel(&self, cx: &mut Context<Self>) -> Div {
        let ws = match (&self.test_stored, &self.json) {
            (Some((_, _, is_ws)), _) => *is_ws,
            (None, Some(_)) => self.json_is_ws,
            (None, None) => self.phase_value() == "ws_message",
        };
        let t = cx.theme().clone();
        let row = |label: &'static str, input: &Entity<InputState>, w: f32| {
            h_flex()
                .gap_2()
                .child(widgets::label(label, cx))
                .child(div().w(px(w)).child(widgets::input(input, label, cx)))
        };
        let target_chip = self.test_stored.as_ref().map(|(id, name, _)| {
            h_flex()
                .gap_2()
                .child(widgets::badge(format!("Rule #{id}: {name}"), t.info))
                .child(
                    widgets::button("mr-test-editor", "Use editor", cx)
                        .ghost()
                        .on_click(cx.listener(|v, _, _, cx| {
                            v.test_stored = None;
                            v.test_changed = None;
                            v.test_error = None;
                            cx.notify();
                        })),
                )
        });
        let running = self.test_task.is_some();
        v_flex()
            .flex_none()
            .gap_2()
            .px_3()
            .py_2()
            .border_b_1()
            .border_color(t.border)
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Checkbox::new("mr-test-open")
                            .label("Test panel")
                            .checked(self.test_open)
                            .on_click(cx.listener(|v, on: &bool, _, cx| {
                                v.test_open = *on;
                                cx.notify();
                            })),
                    )
                    .children(target_chip),
            )
            .when(self.test_open, |el| {
                el.child(
                    h_flex()
                        .flex_wrap()
                        .gap_2()
                        .child(row("Exchange", &self.test_exchange, 220.))
                        .when(ws, |el| {
                            el.child(row("Seq", &self.test_seq, 90.))
                                .child(row("Message", &self.test_message, 220.))
                                .child(
                                    Checkbox::new("mr-test-server")
                                        .label("From server")
                                        .checked(self.test_from_server)
                                        .on_click(cx.listener(|v, on: &bool, _, cx| {
                                            v.test_from_server = *on;
                                            cx.notify();
                                        })),
                                )
                        })
                        .child(
                            widgets::button("mr-test-run", "Run test", cx)
                                .loading(running)
                                .disabled(running)
                                .on_click(cx.listener(|v, _, window, cx| v.run_test(window, cx))),
                        )
                        .when(running, |el| {
                            el.child(
                                widgets::button("mr-test-cancel", "Cancel", cx)
                                    .ghost()
                                    .on_click(cx.listener(|v, _, _, cx| {
                                        v.test_task = None;
                                        cx.notify();
                                    })),
                            )
                        })
                        .when_some(self.test_changed, |el, changed| {
                            el.child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if changed {
                                        t.success
                                    } else {
                                        t.muted_foreground
                                    })
                                    .child(if changed { "Changed" } else { "No change" }),
                            )
                        }),
                )
                .when_some(self.test_error.clone(), |el, e| {
                    el.child(widgets::banner(e, t.danger))
                })
                .when(self.test_changed.is_some(), |el| {
                    el.child(div().h(px(160.)).child(grid::table(&self.trace_table, cx)))
                        .child(
                            div()
                                .h(px(180.))
                                .border_1()
                                .border_color(t.border)
                                .rounded(px(4.))
                                .overflow_hidden()
                                .child(
                                    Editor::new(&self.test_json)
                                        .bordered(false)
                                        .readonly(true)
                                        .aria_label("Test result")
                                        .h(relative(1.)),
                                ),
                        )
                })
            })
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh(window, cx);
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.rules.clear();
        self.list_task = None;
        self.task = None;
        self.queue.clear();
        self.closes = false;
        self.error = None;
        self.clear_json();
        self.confirm_delete = None;
        self.file_task = None;
        self.test_task = None;
        self.test_stored = None;
        self.test_from_server = false;
        self.test_changed = None;
        self.test_error = None;
        for input in [&self.test_exchange, &self.test_seq, &self.test_message] {
            fill(input, "", window, cx);
        }
        self.test_json
            .update(cx, |e, cx| e.set_value("", window, cx));
        self.trace_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(Vec::new());
            cx.notify();
        });
        self.phase = 0;
        self.clear_form(window, cx);
        cx.notify();
    }

    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.list_task = Some(shared::request(
            window,
            cx,
            false,
            "rewrite.ls",
            json!({}),
            |view: &mut Self, result: Result<Items<Rule>, String>, _, _| {
                view.list_task = None;
                match result {
                    Ok(list) => view.rules = list.items,
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    fn clear_json(&mut self) {
        self.json = None;
        self.json_sub = None;
        self.json_is_ws = false;
        self.json_debounce.cancel();
    }

    fn watch_json_editor(
        &mut self,
        editor: &Entity<EditorState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.json_debounce.cancel();
        self.json_is_ws = is_ws_phase_json(editor.read(cx).value().as_ref());
        self.json_sub =
            Some(
                cx.subscribe_in(editor, window, |view, _, e: &InputEvent, window, cx| {
                    if matches!(e, InputEvent::Change) {
                        view.json_debounce
                            .schedule(window, cx, 150, Self::refresh_json_ws);
                    }
                }),
            );
    }

    fn refresh_json_ws(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        let Some((_, editor)) = &self.json else {
            self.json_is_ws = false;
            return;
        };
        let is_ws = is_ws_phase_json(editor.read(cx).value().as_ref());
        if self.json_is_ws != is_ws {
            self.json_is_ws = is_ws;
            cx.notify();
        }
    }

    fn test_rule_row(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(Rule { rule, .. }) = self.rules.get(ix) else {
            return;
        };
        self.test_stored = Some((rule.id, rule.name.clone(), rule.phase == "ws_message"));
        self.test_open = true;
        self.test_changed = None;
        self.test_error = None;
        if !self.test_exchange.read(cx).value().trim().is_empty() {
            self.run_test(window, cx);
        } else {
            self.test_exchange.update(cx, |i, cx| i.focus(window, cx));
            cx.notify();
        }
    }

    fn disable_all(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let calls: Vec<(&'static str, Value)> = self
            .rules
            .iter()
            .filter(|r| r.rule.enabled)
            .map(|r| ("rewrite.set", json!({"id": r.rule.id, "enabled": false})))
            .collect();
        if !calls.is_empty() {
            self.run(calls, window, cx);
        }
    }

    /// Runs `calls` in order, stopping at the first error, then lists the rules again.
    fn run(
        &mut self,
        calls: impl IntoIterator<Item = (&'static str, Value)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        self.queue.extend(calls);
        if self.task.is_none() {
            self.next(window, cx);
        }
        cx.notify();
    }

    fn next(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((f, args)) = self.queue.pop_front() else {
            self.refresh(window, cx);
            return;
        };
        self.task = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(_) => {
                        // A form or JSON save went through: the editors close.
                        if std::mem::take(&mut view.closes) && view.queue.is_empty() {
                            view.clear_form(window, cx);
                            view.clear_json();
                        }
                        view.next(window, cx);
                    }
                    Err(e) => {
                        view.closes = false;
                        view.queue.clear();
                        view.error = Some(e);
                        view.refresh(window, cx);
                    }
                }
            },
        ));
    }

    fn clear_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        for input in [
            &self.name,
            &self.header,
            &self.pattern,
            &self.value,
            &self.host,
            &self.methods,
            &self.status,
            &self.url_regex,
            &self.note,
            &self.body_regex,
            &self.resp_body_regex,
            &self.respond_status,
        ] {
            fill(input, "", window, cx);
        }
        for state in [&self.req_headers, &self.resp_headers, &self.respond_headers] {
            widgets::fill_lines(state, "", window, cx);
        }
        self.sensitive = false;
        self.respond_body = None;
        self.editing = None;
        self.enabled = true;
        self.regex = false;
        self.scope = 0;
        self.direction = 0;
        self.kind = 0;
    }

    fn phase_value(&self) -> &'static str {
        PHASES[self.phase].1
    }

    fn kind_value(&self) -> &'static str {
        let types = types_of(self.phase_value());
        types[self.kind.min(types.len() - 1)].1
    }

    /// The form's values.
    fn form(&self, cx: &App) -> RuleForm {
        let text = |input: &Entity<InputState>| input.read(cx).value().trim().to_owned();
        RuleForm {
            name: text(&self.name),
            phase: self.phase_value(),
            kind: self.kind_value(),
            header: text(&self.header),
            pattern: self.pattern.read(cx).value().to_string(),
            value: self.value.read(cx).value().to_string(),
            regex: self.regex,
            scope: SCOPES[self.scope].1,
            host: text(&self.host),
            methods: list(&text(&self.methods))
                .into_iter()
                .map(|m| m.to_ascii_uppercase())
                .collect(),
            status: list(&text(&self.status)),
            url_regex: text(&self.url_regex),
            direction: DIRECTIONS[self.direction].1,
            enabled: self.enabled,
            note: text(&self.note),
            sensitive: self.sensitive,
            req_headers: widgets::field_lines(&self.req_headers, cx).join("\n"),
            body_regex: text(&self.body_regex),
            resp_headers: widgets::field_lines(&self.resp_headers, cx).join("\n"),
            resp_body_regex: text(&self.resp_body_regex),
        }
    }

    /// The form's rule; Respond locally builds its value from the status, headers and body.
    fn form_rule(&self, cx: &App) -> RuleForm {
        let mut form = self.form(cx);
        if form.kind == "respond" {
            form.value = respond_value(
                &self.respond_status.read(cx).value(),
                &widgets::field_lines(&self.respond_headers, cx).join("\n"),
                self.respond_body.as_ref().map_or("", |(_, b)| b.as_str()),
            );
        }
        form
    }

    /// Opens the JSON editor on preset `i`, saved as a new rule.
    fn load_preset(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some((_, text)) = PRESETS.get(i) else {
            return;
        };
        let pretty = serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|v| serde_json::to_string_pretty(&v).ok())
            .unwrap_or_else(|| (*text).to_owned());
        let editor = cx.new(|cx| {
            let mut editor = EditorState::new(window, cx)
                .line_number(true)
                .searchable(false)
                .soft_wrap(true);
            highlight::install(&mut editor, "json", cx);
            editor
        });
        editor.update(cx, |e, cx| e.set_value(pretty, window, cx));
        self.watch_json_editor(&editor, window, cx);
        self.json = Some((None, editor));
        self.editing = None;
        self.test_stored = None;
        self.error = None;
        cx.notify();
    }

    /// Respond locally: reads the picked body file off the UI thread with a 10 MiB bound.
    fn pick_respond_body(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let runtime = cx.global::<Shared>().runtime.clone();
        self.file_task = Some(shared::pick_path(
            window,
            cx,
            "Choose",
            move |view: &mut Self, path, window, cx| {
                let Some(path) = path else {
                    view.file_task = None;
                    return;
                };
                let task = runtime.spawn_blocking(move || read_respond_body_file(&path));
                view.file_task = Some(cx.spawn_in(window, async move |this, cx| {
                    let result = task.await.map_err(|e| e.to_string()).and_then(|r| r);
                    let _ = this.update_in(cx, |view, _, cx| {
                        view.file_task = None;
                        match result {
                            Ok(body) => {
                                view.error = None;
                                view.respond_body = Some(body);
                            }
                            Err(e) => view.error = Some(e),
                        }
                        cx.notify();
                    });
                }));
            },
        ));
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let form = self.form_rule(cx);
        if is_header(form.kind) && form.header.is_empty() {
            self.error = Some("Enter the header name (for example, X-Test)".into());
            cx.notify();
            return;
        }
        if is_replace(form.kind) && form.pattern.is_empty() {
            self.error = Some("Enter the text or regex to match".into());
            cx.notify();
            return;
        }
        if form.kind == "respond"
            && let Err(e) = validate_respond_status(&self.respond_status.read(cx).value())
        {
            self.error = Some(e);
            cx.notify();
            return;
        }
        let call = match self.editing {
            Some(id) => {
                let priority = self
                    .rules
                    .iter()
                    .find(|r| r.rule.id == id)
                    .map_or(0, |r| r.rule.priority);
                (
                    "rewrite.set",
                    json!({"id": id, "rule": rule_json(&form, priority)}),
                )
            }
            None => {
                let priority = self
                    .rules
                    .iter()
                    .map(|r| r.rule.priority)
                    .max()
                    .unwrap_or(0)
                    + 10;
                ("rewrite.add", json!({"rule": rule_json(&form, priority)}))
            }
        };
        self.closes = true;
        self.run([call], window, cx);
    }

    /// Edit: the form when it can show the rule, else the JSON editor.
    fn edit(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(rule) = self.rules.get(ix).cloned() else {
            return;
        };
        self.error = None;
        let Some(form) = form_of(&rule.rule) else {
            return self.edit_json(ix, window, cx);
        };
        self.clear_json();
        self.test_stored = None;
        self.phase = PHASES
            .iter()
            .position(|(_, p)| *p == form.phase)
            .unwrap_or(0);
        self.kind = types_of(form.phase)
            .iter()
            .position(|(_, k)| *k == form.kind)
            .unwrap_or(0);
        self.regex = form.regex;
        self.scope = SCOPES
            .iter()
            .position(|(_, s)| *s == form.scope)
            .unwrap_or(0);
        self.direction = DIRECTIONS
            .iter()
            .position(|(_, d)| *d == form.direction)
            .unwrap_or(0);
        self.enabled = form.enabled;
        self.sensitive = form.sensitive;
        self.respond_body = None;
        if form.kind == "respond"
            && let Ok(v) = serde_json::from_str::<Value>(&form.value)
        {
            let headers: Vec<String> = v["headers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|h| Some(format!("{}: {}", h[0].as_str()?, h[1].as_str()?)))
                .collect();
            fill(&self.respond_status, v["status"].to_string(), window, cx);
            widgets::fill_lines(&self.respond_headers, headers.join("\n"), window, cx);
            if let Some(b) = v["body_b64"].as_str().filter(|b| !b.is_empty()) {
                self.respond_body = Some(("current body".to_owned(), b.to_owned()));
            }
        }
        let extra = [
            (&self.body_regex, form.body_regex.clone()),
            (&self.resp_body_regex, form.resp_body_regex.clone()),
        ];
        for (input, value) in extra {
            fill(input, value, window, cx);
        }
        widgets::fill_lines(&self.req_headers, form.req_headers.clone(), window, cx);
        widgets::fill_lines(&self.resp_headers, form.resp_headers.clone(), window, cx);
        let values = [
            (&self.name, form.name),
            (&self.header, form.header),
            (&self.pattern, form.pattern),
            (&self.value, form.value),
            (&self.host, form.host),
            (&self.methods, form.methods.join(", ")),
            (&self.status, form.status.join(", ")),
            (&self.url_regex, form.url_regex),
            (&self.note, form.note),
        ];
        for (input, value) in values {
            fill(input, value, window, cx);
        }
        self.editing = Some(rule.rule.id);
        cx.notify();
    }

    fn edit_json(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(Rule { rule, .. }) = self.rules.get(ix) else {
            return;
        };
        let id = rule.id;
        let text = serde_json::to_string_pretty(&json!({
            "name": rule.name,
            "enabled": rule.enabled,
            "phase": rule.phase,
            "priority": rule.priority,
            "matchers": rule.matchers,
            "actions": rule.actions,
            "note": rule.note,
        }))
        .unwrap_or_default();
        let editor = cx.new(|cx| {
            let mut editor = EditorState::new(window, cx)
                .line_number(true)
                .searchable(false)
                .soft_wrap(true);
            highlight::install(&mut editor, "json", cx);
            editor
        });
        editor.update(cx, |e, cx| e.set_value(text, window, cx));
        self.watch_json_editor(&editor, window, cx);
        self.json = Some((Some(id), editor));
        self.editing = None;
        self.test_stored = None;
        self.error = None;
        cx.notify();
    }

    fn save_json(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((id, editor)) = &self.json else {
            return;
        };
        let text = editor.read(cx).value().to_string();
        match serde_json::from_str::<Value>(&text) {
            Ok(mut rule) if rule.is_object() => {
                let call = match id {
                    Some(id) => ("rewrite.set", json!({"id": id, "rule": rule})),
                    None => {
                        if rule.get("priority").is_none() {
                            rule["priority"] = json!(
                                self.rules
                                    .iter()
                                    .map(|r| r.rule.priority)
                                    .max()
                                    .unwrap_or(0)
                                    + 10
                            );
                        }
                        ("rewrite.add", json!({"rule": rule}))
                    }
                };
                self.closes = true;
                self.run([call], window, cx);
            }
            Ok(_) => self.error = Some("The rule must be a JSON object".into()),
            Err(e) => self.error = Some(format!("Invalid JSON: {e}")),
        }
        cx.notify();
    }

    /// Moves rule `ix` up (`-1`) or down (`1`) in the execution order.
    fn shift(&mut self, ix: usize, step: isize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(to) = ix
            .checked_add_signed(step)
            .filter(|&t| t < self.rules.len())
        else {
            return;
        };
        let priorities: Vec<i64> = self.rules.iter().map(|r| r.rule.priority).collect();
        let calls: Vec<(&'static str, Value)> = reorder(&priorities, ix, to)
            .into_iter()
            .map(|(old, priority)| {
                (
                    "rewrite.set",
                    json!({"id": self.rules[old].rule.id, "priority": priority}),
                )
            })
            .collect();
        self.run(calls, window, cx);
    }

    fn form_panel(&self, cx: &mut Context<Self>) -> Div {
        let phase = self.phase_value();
        let kind = self.kind_value();
        let busy = self.task.is_some();
        let types: Vec<SharedString> = types_of(phase).iter().map(|(l, _)| (*l).into()).collect();
        let labels = |table: &[(&'static str, &'static str)]| -> Vec<SharedString> {
            table.iter().map(|(l, _)| (*l).into()).collect()
        };
        let input = |state: &Entity<InputState>, name: &'static str, w: f32| {
            div().w(px(w)).child(widgets::input(state, name, cx))
        };
        let value_label = if is_replace(kind) {
            "Replace with"
        } else {
            "Value"
        };
        v_flex()
            .flex_none()
            .gap_2()
            .p_3()
            .bg(cx.theme().secondary)
            .border_b_1()
            .border_color(cx.theme().border)
            .child(
                h_flex()
                    .flex_wrap()
                    .gap_2()
                    .child(widgets::label("Name", cx))
                    .child(input(&self.name, "Name", 180.))
                    .child(widgets::label("Phase", cx))
                    .child(widgets::choice_list(
                        "mr-phase",
                        labels(&PHASES),
                        self.phase,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.phase = i;
                            view.kind = 0;
                            cx.notify();
                        },
                    ))
                    .child(widgets::label("Type", cx))
                    .child(widgets::choice_list(
                        "mr-type",
                        types,
                        self.kind,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.kind = i;
                            cx.notify();
                        },
                    ))
                    .when(is_header(kind), |el| {
                        el.child(widgets::label("Header name", cx)).child(input(
                            &self.header,
                            "Header name",
                            160.,
                        ))
                    })
                    .when(is_replace(kind), |el| {
                        el.child(widgets::label("Match", cx))
                            .child(input(&self.pattern, "Match", 200.))
                            .child(
                                Checkbox::new("mr-regex")
                                    .label("Regex")
                                    .checked(self.regex)
                                    .on_click(cx.listener(|view, on: &bool, _, cx| {
                                        view.regex = *on;
                                        cx.notify();
                                    })),
                            )
                    })
                    .when(kind != "delete_header" && kind != "respond", |el| {
                        el.child(widgets::label(value_label, cx)).child(input(
                            &self.value,
                            value_label,
                            200.,
                        ))
                    })
                    .when(kind == "respond", |el| {
                        el.child(widgets::label("Status", cx))
                            .child(input(&self.respond_status, "Respond status", 60.))
                            .child(widgets::label("Headers", cx))
                            .child(widgets::lines_input(
                                &self.respond_headers,
                                "Respond headers",
                                260.,
                                cx,
                            ))
                            .child(
                                widgets::button("mr-respond-body", "Body from file…", cx)
                                    .ghost()
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.pick_respond_body(window, cx)
                                    })),
                            )
                            .when_some(self.respond_body.as_ref(), |el, (name, _)| {
                                el.child(widgets::label(name.clone(), cx)).child(
                                    widgets::button("mr-respond-body-clear", "Clear body", cx)
                                        .ghost()
                                        .on_click(cx.listener(|view, _, _, cx| {
                                            view.respond_body = None;
                                            cx.notify();
                                        })),
                                )
                            })
                    })
                    .when(kind != "delete_header", |el| {
                        el.child(
                            Checkbox::new("mr-sensitive")
                                .label("Sensitive")
                                .tooltip("Keep the value out of the API, traces and snapshots")
                                .checked(self.sensitive)
                                .on_click(cx.listener(|view, on: &bool, _, cx| {
                                    view.sensitive = *on;
                                    cx.notify();
                                })),
                        )
                    }),
            )
            .when(phase != "ws_message", |el| {
                el.child(
                    h_flex()
                        .flex_wrap()
                        .gap_2()
                        .child(widgets::label("Request headers", cx))
                        .child(widgets::lines_input(
                            &self.req_headers,
                            "Request header matchers",
                            260.,
                            cx,
                        ))
                        .child(widgets::label("Request body", cx))
                        .child(input(&self.body_regex, "Request body regex", 160.))
                        .when(phase == "response", |el| {
                            el.child(widgets::label("Response headers", cx))
                                .child(widgets::lines_input(
                                    &self.resp_headers,
                                    "Response header matchers",
                                    260.,
                                    cx,
                                ))
                                .child(widgets::label("Response body", cx))
                                .child(input(&self.resp_body_regex, "Response body regex", 160.))
                        }),
                )
            })
            .child(
                h_flex()
                    .flex_wrap()
                    .gap_2()
                    .child(widgets::label("Scope", cx))
                    .child(widgets::choice_list(
                        "mr-scope",
                        labels(&SCOPES),
                        self.scope,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.scope = i;
                            cx.notify();
                        },
                    ))
                    .child(widgets::label("Host", cx))
                    .child(input(&self.host, "Host", 180.))
                    .when(phase != "response", |el| {
                        el.child(widgets::label("Methods", cx)).child(input(
                            &self.methods,
                            "Methods",
                            120.,
                        ))
                    })
                    .when(phase == "response", |el| {
                        el.child(widgets::label("Status", cx)).child(input(
                            &self.status,
                            "Status",
                            120.,
                        ))
                    })
                    .child(widgets::label("URL regex", cx))
                    .child(input(&self.url_regex, "URL regex", 180.))
                    .when(phase == "ws_message", |el| {
                        el.child(widgets::label("Direction", cx))
                            .child(widgets::choice_list(
                                "mr-direction",
                                labels(&DIRECTIONS),
                                self.direction,
                                cx,
                                |view: &mut Self, i, _, cx| {
                                    view.direction = i;
                                    cx.notify();
                                },
                            ))
                    }),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Checkbox::new("mr-enabled")
                            .label("Enabled")
                            .checked(self.enabled)
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                view.enabled = *on;
                                cx.notify();
                            })),
                    )
                    .child(widgets::label("Comment", cx))
                    .child(
                        div()
                            .flex_1()
                            .child(widgets::input(&self.note, "Comment", cx)),
                    )
                    .child({
                        let view = cx.weak_entity();
                        widgets::button("mr-presets", "Presets", cx)
                            .ghost()
                            .dropdown_caret(true)
                            .dropdown_menu(move |mut menu, _, _| {
                                for (i, (label, _)) in PRESETS.iter().enumerate() {
                                    let view = view.clone();
                                    menu = menu.item(PopupMenuItem::new(*label).on_click(
                                        move |_, window, cx| {
                                            let _ = view
                                                .update(cx, |v, cx| v.load_preset(i, window, cx));
                                        },
                                    ));
                                }
                                menu
                            })
                    })
                    .child(
                        widgets::button(
                            "mr-submit",
                            if self.editing.is_some() {
                                "Save"
                            } else {
                                "Add"
                            },
                            cx,
                        )
                        .primary()
                        .disabled(busy)
                        .on_click(cx.listener(|view, _, window, cx| view.submit(window, cx))),
                    )
                    .when(self.editing.is_some(), |el| {
                        el.child(widgets::button("mr-cancel", "Cancel", cx).ghost().on_click(
                            cx.listener(|view, _, window, cx| {
                                view.clear_form(window, cx);
                                cx.notify();
                            }),
                        ))
                        .child(
                            widgets::button("mr-as-json", "Edit as JSON", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, window, cx| {
                                    let ix = view.editing.and_then(|id| {
                                        view.rules.iter().position(|r| r.rule.id == id)
                                    });
                                    if let Some(ix) = ix {
                                        view.edit_json(ix, window, cx);
                                    }
                                })),
                        )
                    }),
            )
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, cx.theme().danger))
            })
    }

    fn json_panel(&self, editor: &Entity<EditorState>, cx: &mut Context<Self>) -> Div {
        v_flex()
            .flex_none()
            .h(px(260.))
            .gap_2()
            .p_3()
            .bg(cx.theme().secondary)
            .border_b_1()
            .border_color(cx.theme().border)
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .child(Editor::new(editor).aria_label("Rule JSON").h(relative(1.))),
            )
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, cx.theme().danger))
            })
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button("mr-json-save", "Save", cx)
                            .primary()
                            .disabled(self.task.is_some())
                            .on_click(
                                cx.listener(|view, _, window, cx| view.save_json(window, cx)),
                            ),
                    )
                    .child(
                        widgets::button("mr-json-cancel", "Cancel", cx)
                            .ghost()
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.clear_json();
                                cx.notify();
                            })),
                    ),
            )
    }
}

impl Render for MatchReplaceView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme().clone();
        let m = widgets::metrics(cx);
        let busy = self.task.is_some();
        let head = |label: &'static str, w: Option<f32>| {
            div()
                .when_some(w, |d, w| d.w(px(w)).flex_none())
                .when(w.is_none(), |d| d.flex_1().min_w_0())
                .truncate()
                .child(label)
        };
        let count = self.rules.len();
        let (summary, enabled_count, error_count) = rule_summary_line(&self.rules);
        let confirm = self.confirm_delete.and_then(|id| {
            let rule = self.rules.iter().find(|r| r.rule.id == id)?;
            Some(
                div().px_3().py_2().child(confirm_box(
                    format!("Remove rule \u{201c}{}\u{201d}?", rule.rule.name),
                    "This rule stops running on live traffic and is deleted. Past trace entries stay.",
                    widgets::button("mr-rm-cancel", "Cancel", cx).on_click(cx.listener(
                        |view, _, _, cx| {
                            view.confirm_delete = None;
                            cx.notify();
                        },
                    )),
                    widgets::button("mr-rm-confirm", "Remove", cx)
                        .danger()
                        .disabled(busy)
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.confirm_delete = None;
                            // Stop pointing at the removed rule so Save never targets a deleted id.
                            if view.editing == Some(id) {
                                view.clear_form(window, cx);
                            }
                            if view.json.as_ref().is_some_and(|(j, _)| *j == Some(id)) {
                                view.clear_json();
                            }
                            if view.test_stored.as_ref().is_some_and(|(tid, _, _)| *tid == id) {
                                view.test_stored = None;
                            }
                            view.run([("rewrite.rm", json!({"id": id}))], window, cx);
                        })),
                    cx,
                )),
            )
        });
        let rows: Vec<Div> = self
            .rules
            .iter()
            .enumerate()
            .map(
                |(
                    i,
                    Rule {
                        rule,
                        last_error,
                        load_error,
                    },
                )| {
                    let id = rule.id;
                    let what = rule
                        .actions
                        .iter()
                        .flatten()
                        .map(action_summary)
                        .collect::<Vec<_>>()
                        .join("; ");
                    let error = load_error
                        .clone()
                        .or_else(|| last_error.clone())
                        .unwrap_or_default();
                    let err_tip = error.clone();
                    h_flex()
                        .h(m.row)
                        .px_3()
                        .gap_3()
                        .when(i % 2 == 1, |el| el.bg(t.table_even))
                        .child(
                            div().w(px(76.)).flex_none().child(
                                Checkbox::new(("rule-enabled", i))
                                    .label(if rule.enabled { "On" } else { "Off" })
                                    .checked(rule.enabled)
                                    .disabled(busy)
                                    .on_click(cx.listener(move |view, on: &bool, window, cx| {
                                        view.run(
                                            [("rewrite.set", json!({"id": id, "enabled": *on}))],
                                            window,
                                            cx,
                                        )
                                    })),
                            ),
                        )
                        .child(div().w(px(32.)).flex_none().child((i + 1).to_string()))
                        .child(
                            div()
                                .w(px(160.))
                                .flex_none()
                                .truncate()
                                .child(rule.name.clone()),
                        )
                        .child(
                            div()
                                .w(px(90.))
                                .flex_none()
                                .child(label_of(&PHASES, &rule.phase).to_owned()),
                        )
                        .child(div().flex_1().min_w_0().truncate().child(what))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .child(matcher_summary(&rule.matchers)),
                        )
                        .child(
                            div()
                                .id(("rule-err", i))
                                .w(px(140.))
                                .flex_none()
                                .truncate()
                                .text_color(t.danger)
                                .when(!err_tip.is_empty(), |el| {
                                    el.tooltip(move |w, cx| {
                                        Tooltip::new(err_tip.clone()).build(w, cx)
                                    })
                                })
                                .child(error),
                        )
                        .child(
                            widgets::button(("rule-test", i), "Test", cx)
                                .ghost()
                                .tooltip("Dry-run this rule on a recorded exchange")
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.test_rule_row(i, window, cx)
                                })),
                        )
                        .child(
                            widgets::button(("rule-edit", i), "Edit", cx)
                                .ghost()
                                // kaged keeps the values its placeholders stand for.
                                .disabled(busy)
                                .on_click(
                                    cx.listener(move |view, _, window, cx| {
                                        view.edit(i, window, cx)
                                    }),
                                ),
                        )
                        .child(
                            Button::new(("rule-up", i))
                                .ghost()
                                .xsmall()
                                .icon(IconName::ArrowUp)
                                .tooltip("Move rule up")
                                .accessibility_label("Move rule up")
                                .disabled(busy || i == 0)
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.shift(i, -1, window, cx)
                                })),
                        )
                        .child(
                            Button::new(("rule-down", i))
                                .ghost()
                                .xsmall()
                                .icon(IconName::ArrowDown)
                                .tooltip("Move rule down")
                                .accessibility_label("Move rule down")
                                .disabled(busy || i + 1 >= count)
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.shift(i, 1, window, cx)
                                })),
                        )
                        .child(
                            widgets::button(("rule-rm", i), "Remove…", cx)
                                .ghost()
                                .disabled(busy)
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    view.confirm_delete = Some(id);
                                    cx.notify();
                                })),
                        )
                },
            )
            .collect();
        let json = self.json.as_ref().map(|(_, editor)| editor.clone());
        v_flex()
            .size_full()
            .map(|el| match &json {
                Some(editor) => el.child(self.json_panel(editor, cx)),
                None => el.child(self.form_panel(cx)),
            })
            .child(self.test_panel(cx))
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
                            widgets::button("mr-disable-all", "Disable all", cx)
                                .ghost()
                                .disabled(busy)
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.disable_all(window, cx)
                                })),
                        )
                    })
                    .child(
                        widgets::button("mr-refresh", "Refresh", cx)
                            .ghost()
                            .disabled(self.list_task.is_some())
                            .on_click(cx.listener(|view, _, window, cx| view.refresh(window, cx))),
                    ),
            )
            .children(confirm)
            .child(
                h_flex()
                    .flex_none()
                    .h(m.row)
                    .px_3()
                    .gap_3()
                    .bg(t.table_head)
                    .child(head("Enabled", Some(76.)))
                    .child(head("#", Some(32.)))
                    .child(head("Name", Some(160.)))
                    .child(head("Phase", Some(90.)))
                    .child(head("What", None))
                    .child(head("When", None))
                    .child(head("Error", Some(140.)))
                    .child(div().w(px(290.)).flex_none()),
            )
            .child(
                v_flex()
                    .id("rules")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .when(self.rules.is_empty(), |el| {
                        el.child(
                            widgets::empty(
                                "No match and replace rules",
                                "Rules rewrite proxied requests, responses and WebSocket messages live, for example to strip a security header.",
                                cx,
                            )
                            .child(
                                widgets::button("mr-empty-preset", "Try Strip CSP preset", cx)
                                    .primary()
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.load_preset(0, window, cx)
                                    })),
                            ),
                        )
                    })
                    .children(rows),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn test_args_carry_the_rule_and_ws_fields() {
        let rule = json!({"name": "r", "phase": "request"});
        assert_eq!(
            test_args(rule.clone(), None, " 1-2 ", None).expect("args"),
            json!({"from": "1-2", "rule": rule})
        );
        assert_eq!(
            test_args(rule.clone(), None, "", None).expect_err("no exchange"),
            "Enter the exchange to test on"
        );
        let ws = json!({"name": "w", "phase": "ws_message"});
        let recorded = test_args(
            ws.clone(),
            None,
            "1-2",
            Some((Some(4), "ignored".into(), true)),
        )
        .expect("seq");
        assert_eq!(recorded["seq"], 4);
        assert_eq!(recorded["message"], Value::Null, "a recorded message wins");
        let typed =
            test_args(ws.clone(), None, "1-2", Some((None, "{}".into(), true))).expect("typed");
        assert_eq!(
            (typed["message"].clone(), typed["from_server"].clone()),
            (json!("{}"), json!(true))
        );
        assert!(test_args(ws, None, "1-2", Some((None, String::new(), false))).is_err());

        // Sensitive and >1 KiB respond placeholders use the stored rule id.
        let sensitive = json!({
            "phase": "request",
            "actions": [{"type": "set_header", "name": "Authorization", "value": "<sensitive>", "sensitive": true}]
        });
        assert!(has_placeholder(&sensitive));
        assert_eq!(
            test_args(sensitive.clone(), Some(42), "1-2", None).expect("stored sensitive"),
            json!({"from": "1-2", "id": 42})
        );
        assert!(test_args(sensitive, None, "1-2", None).is_err());

        let big_respond = json!({
            "phase": "request",
            "actions": [{"type": "respond", "value": "<4096 bytes>"}]
        });
        assert!(has_placeholder(&big_respond));
        assert_eq!(
            test_args(big_respond, Some(42), "1-2", None).expect("stored respond"),
            json!({"from": "1-2", "id": 42})
        );

        // Non-respond rule whose value happens to look like `<4096 bytes>` is not a respond placeholder.
        let non_respond = json!({
            "phase": "request",
            "actions": [{"type": "set_header", "name": "X-Note", "value": "<4096 bytes>"}]
        });
        assert!(!has_placeholder(&non_respond));

        // Strict WS seq parsing rejects non-integers instead of silently dropping them.
        assert_eq!(parse_test_seq("").unwrap(), None);
        assert_eq!(parse_test_seq("  ").unwrap(), None);
        assert_eq!(parse_test_seq(" 12 ").unwrap(), Some(12));
        assert!(parse_test_seq("abc").is_err());
        assert!(parse_test_seq("1.5").is_err());
    }

    #[test]
    fn listed_rules_keep_their_errors() {
        let rule: Rule = serde_json::from_value(json!({
            "id": 7, "name": "r", "enabled": true, "phase": "request", "priority": 10,
            "matchers": {"host": "a.test"},
            "actions": [{"type": "set_header", "name": "A", "value": "1"}],
            "last_error": "boom"
        }))
        .expect("a listed rule");
        assert_eq!((rule.rule.id, rule.rule.priority), (7, 10));
        assert_eq!(rule.rule.matchers.host, "a.test");
        assert_eq!(rule.last_error.as_deref(), Some("boom"));
        assert_eq!(rule.load_error, None);
    }

    #[test]
    fn respond_status_and_ws_json_and_summary_helpers() {
        assert!(validate_respond_status("").is_ok());
        assert!(validate_respond_status("  ").is_ok());
        assert!(validate_respond_status("204").is_ok());
        assert!(validate_respond_status("599").is_ok());
        assert!(validate_respond_status("99").is_err());
        assert!(validate_respond_status("abc").is_err());

        assert!(is_ws_phase_json(r#"{"phase": "ws_message"}"#));
        assert!(!is_ws_phase_json(r#"{"phase": "request"}"#));
        assert!(!is_ws_phase_json("{bad json"));

        assert_eq!(
            stored_test_args(9, " 1-2 ", None).expect("stored"),
            json!({"from": "1-2", "id": 9})
        );
        assert_eq!(
            stored_test_args(9, "1-2", Some((Some(3), "".into(), false))).expect("ws seq"),
            json!({"from": "1-2", "id": 9, "seq": 3})
        );
        assert!(stored_test_args(9, "", None).is_err());

        let mk = |enabled: bool, err: Option<&str>| Rule {
            rule: RewriteRule {
                enabled,
                ..RewriteRule::default()
            },
            last_error: err.map(str::to_owned),
            load_error: None,
        };
        assert_eq!(rule_summary_line(&[]), ("No rules configured".into(), 0, 0));
        assert_eq!(
            rule_summary_line(&[mk(true, None), mk(false, Some("boom"))]),
            ("1 of 2 live · 1 error".into(), 1, 1)
        );
        assert_eq!(
            rule_summary_line(&[mk(true, Some("a")), mk(true, Some("b"))]),
            ("2 of 2 live · 2 errors".into(), 2, 2)
        );
    }

    #[test]
    fn read_respond_body_file_encodes_and_rejects_oversized() {
        let dir = std::env::temp_dir().join(format!("kage-mr-body-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let ok_path = dir.join("ok.txt");
        std::fs::write(&ok_path, b"hi").expect("write ok");
        let (name, b64) = read_respond_body_file(&ok_path).expect("read ok");
        assert_eq!((name.as_str(), b64.as_str()), ("ok.txt", "aGk="));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! Proxy › Match and replace: rewrite rules (`rewrite.*`) as a form for the common shapes
//! (one action, simple conditions), a JSON editor for the rest, in priority order.

use std::collections::VecDeque;

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex,
        input::{Editor, EditorState, InputState},
        menu::{DropdownMenu, PopupMenuItem},
        table::TableState,
        v_flex,
    },
    prelude::*,
    *,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{
    field, fill,
    grid::{self, Grid, GridRow},
    highlight,
    hooks::code_editor,
    shared::{self, Items},
    widgets,
};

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

/// The arguments of `rewrite.test`: the stored `id` when `rule` holds a redacted placeholder,
/// else the inline `rule`; the exchange it runs on; and for a `ws_message` rule
/// `(seq, message, from_server)`: a recorded message, else the typed one.
fn test_args(
    rule: Value,
    stored_id: Option<&Value>,
    from: &str,
    ws: Option<(Option<i64>, String, bool)>,
) -> Result<Value, String> {
    if from.trim().is_empty() {
        return Err("Enter the exchange to test on".into());
    }
    let mut args = if has_placeholder(&rule) {
        let Some(id) = stored_id.filter(|id| !id.is_null()) else {
            return Err(
                "Replace <sensitive> or <N bytes> placeholders with actual values to test an unsaved rule"
                    .into(),
            );
        };
        json!({"from": from.trim(), "id": id})
    } else {
        json!({"from": from.trim(), "rule": rule})
    };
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

const PHASES: [(&str, &str); 3] = [
    ("Request", "request"),
    ("Response", "response"),
    ("WebSocket", "ws_message"),
];

const REQUEST_TYPES: &[(&str, &str)] = &[
    ("Replace in header", "replace_header"),
    ("Add header", "add_header"),
    ("Set header", "set_header"),
    ("Remove header", "delete_header"),
    ("Replace in body", "replace_body"),
    ("Replace in URL", "replace_url"),
    ("Replace in first line", "replace_first_line"),
    ("Set body", "set_body"),
    ("Set method", "set_method"),
    ("Set path and query", "set_path_query"),
    ("Respond locally (map local)", "respond"),
    ("Send to another origin (map remote)", "set_target"),
];

const RESPONSE_TYPES: &[(&str, &str)] = &[
    ("Replace in header", "replace_header"),
    ("Add header", "add_header"),
    ("Set header", "set_header"),
    ("Remove header", "delete_header"),
    ("Replace in body", "replace_body"),
    ("Replace in status line", "replace_status_line"),
    ("Set body", "set_body"),
    ("Set status", "set_status"),
];

/// Presets: rules the JSON editor opens with (saved as new rules).
const PRESETS: &[(&str, &str)] = &[
    (
        "Strip CSP",
        r#"{"name": "Strip CSP", "enabled": true, "phase": "response", "matchers": {}, "actions": [{"type": "delete_header", "name": "Content-Security-Policy"}, {"type": "delete_header", "name": "Content-Security-Policy-Report-Only"}]}"#,
    ),
    (
        "Strip HSTS",
        r#"{"name": "Strip HSTS", "enabled": true, "phase": "response", "matchers": {}, "actions": [{"type": "delete_header", "name": "Strict-Transport-Security"}]}"#,
    ),
    (
        "Set User-Agent",
        r#"{"name": "Set User-Agent", "enabled": true, "phase": "request", "matchers": {}, "actions": [{"type": "set_header", "name": "User-Agent", "value": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"}]}"#,
    ),
    (
        "Disable caching",
        r#"{"name": "Disable caching", "enabled": true, "phase": "request", "matchers": {}, "actions": [{"type": "delete_header", "name": "If-None-Match"}, {"type": "delete_header", "name": "If-Modified-Since"}, {"type": "set_header", "name": "Cache-Control", "value": "no-cache"}]}"#,
    ),
    (
        "Unhide hidden inputs",
        r#"{"name": "Unhide hidden inputs", "enabled": true, "phase": "response", "matchers": {"resp_headers": [{"name": "Content-Type", "value_regex": "html"}]}, "actions": [{"type": "replace_body", "regex": "type=[\"']hidden[\"']", "value": "type=\"text\""}]}"#,
    ),
    (
        "Map local (template)",
        r#"{"name": "Map local", "enabled": false, "phase": "request", "matchers": {"host": "example.com", "url_regex": "^/path$"}, "actions": [{"type": "respond", "value": "{\"status\": 200, \"headers\": [[\"Content-Type\", \"text/plain\"]], \"body_b64\": \"aGVsbG8K\"}"}]}"#,
    ),
    (
        "Map remote (template)",
        r#"{"name": "Map remote", "enabled": false, "phase": "request", "matchers": {"host": "example.com"}, "actions": [{"type": "set_target", "value": "https://staging.example.com"}]}"#,
    ),
];

const WS_TYPES: &[(&str, &str)] = &[("Replace in message", "replace_body")];

const SCOPES: [(&str, &str); 3] = [("Any", ""), ("In scope", "in"), ("Out of scope", "out")];
const DIRECTIONS: [(&str, &str); 3] = [("Both", ""), ("To server", "c2s"), ("To client", "s2c")];

fn types_of(phase: &str) -> &'static [(&'static str, &'static str)] {
    match phase {
        "response" => RESPONSE_TYPES,
        "ws_message" => WS_TYPES,
        _ => REQUEST_TYPES,
    }
}

fn is_header(kind: &str) -> bool {
    matches!(
        kind,
        "replace_header" | "add_header" | "set_header" | "delete_header"
    )
}

fn is_replace(kind: &str) -> bool {
    kind.starts_with("replace_")
}

/// Header matcher lines: `Name` (present) or `Name: regex` (a value matches).
fn header_matchers(text: &str) -> Vec<Value> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| match l.split_once(':') {
            Some((name, re)) if !re.trim().is_empty() => {
                json!({"name": name.trim(), "value_regex": re.trim()})
            }
            Some((name, _)) => json!({"name": name.trim()}),
            None => json!({"name": l}),
        })
        .collect()
}

fn header_lines(matchers: &[Value]) -> String {
    matchers
        .iter()
        .map(|m| {
            let name = m["name"].as_str().unwrap_or_default();
            match m["value_regex"].as_str().filter(|r| !r.is_empty()) {
                Some(re) => format!("{name}: {re}"),
                None => name.to_owned(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A `respond` action's value: `{"status", "headers": [[name, value]], "body_b64"}`.
fn respond_value(status: &str, headers: &str, body_b64: &str) -> String {
    let headers: Vec<[&str; 2]> = headers
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| [k.trim(), v.trim()])
        .collect();
    json!({
        "status": status.trim().parse::<u16>().unwrap_or(200),
        "headers": headers,
        "body_b64": body_b64,
    })
    .to_string()
}

/// A `rewrite.ls` rule.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Rule {
    id: Value,
    name: String,
    enabled: bool,
    phase: String,
    priority: i64,
    matchers: RuleMatchers,
    actions: Option<Vec<RuleAction>>,
    note: String,
    last_error: Option<String>,
    load_error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
struct RuleMatchers {
    methods: Vec<String>,
    host: String,
    url_regex: String,
    status: Vec<String>,
    scope: String,
    direction: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    headers: Vec<Value>,
    body_regex: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    resp_headers: Vec<Value>,
    resp_body_regex: String,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
struct RuleAction {
    r#type: String,
    name: String,
    regex: String,
    value: String,
    literal: bool,
    sensitive: bool,
}

/// What the form edits: one action and the simple conditions.
#[derive(Clone, Debug, Default, PartialEq)]
struct Form {
    name: String,
    phase: &'static str,
    kind: &'static str,
    header: String,
    pattern: String,
    value: String,
    /// The pattern is a regex (else literal text).
    regex: bool,
    scope: &'static str,
    host: String,
    methods: Vec<String>,
    status: Vec<String>,
    url_regex: String,
    direction: &'static str,
    enabled: bool,
    note: String,
    /// The value stays out of the API and the trace.
    sensitive: bool,
    /// Matchers: request header lines, request body regex, response header lines, response
    /// body regex.
    req_headers: String,
    body_regex: String,
    resp_headers: String,
    resp_body_regex: String,
}

fn label_of(table: &[(&'static str, &'static str)], value: &str) -> &'static str {
    table
        .iter()
        .find(|(_, v)| *v == value)
        .map_or("", |(l, _)| l)
}

fn static_of(table: &[(&'static str, &'static str)], value: &str) -> Option<&'static str> {
    table.iter().find(|(_, v)| *v == value).map(|(_, v)| *v)
}

/// The rule JSON (`rewrite.add` / `rewrite.set` `rule`) of `form`.
fn rule_json(form: &Form, priority: i64) -> Value {
    let mut action = Map::new();
    action.insert("type".into(), json!(form.kind));
    if is_header(form.kind) {
        action.insert("name".into(), json!(form.header));
    }
    if is_replace(form.kind) {
        action.insert("regex".into(), json!(form.pattern));
        if !form.regex {
            action.insert("literal".into(), json!(true));
        }
    }
    if form.kind != "delete_header" {
        action.insert("value".into(), json!(form.value));
    }
    if form.sensitive {
        action.insert("sensitive".into(), json!(true));
    }
    let mut matchers = Map::new();
    let req_headers = header_matchers(&form.req_headers);
    if form.phase != "ws_message" && !req_headers.is_empty() {
        matchers.insert("headers".into(), json!(req_headers));
    }
    if form.phase != "ws_message" && !form.body_regex.is_empty() {
        matchers.insert("body_regex".into(), json!(form.body_regex));
    }
    let resp_headers = header_matchers(&form.resp_headers);
    if form.phase == "response" && !resp_headers.is_empty() {
        matchers.insert("resp_headers".into(), json!(resp_headers));
    }
    if form.phase == "response" && !form.resp_body_regex.is_empty() {
        matchers.insert("resp_body_regex".into(), json!(form.resp_body_regex));
    }
    if !form.scope.is_empty() {
        matchers.insert("scope".into(), json!(form.scope));
    }
    if !form.host.is_empty() {
        matchers.insert("host".into(), json!(form.host));
    }
    if form.phase != "response" && !form.methods.is_empty() {
        matchers.insert("methods".into(), json!(form.methods));
    }
    if form.phase == "response" && !form.status.is_empty() {
        matchers.insert("status".into(), json!(form.status));
    }
    if !form.url_regex.is_empty() {
        matchers.insert("url_regex".into(), json!(form.url_regex));
    }
    if form.phase == "ws_message" && !form.direction.is_empty() {
        matchers.insert("direction".into(), json!(form.direction));
    }
    let name = if form.name.trim().is_empty() {
        format!(
            "{} {}",
            label_of(&PHASES, form.phase),
            label_of(types_of(form.phase), form.kind).to_lowercase()
        )
    } else {
        form.name.trim().to_owned()
    };
    json!({
        "name": name,
        "enabled": form.enabled,
        "phase": form.phase,
        "priority": priority,
        "matchers": matchers,
        "actions": [action],
        "note": form.note,
    })
}

/// The form of `rule` when the form can show all of it.
fn form_of(rule: &Rule) -> Option<Form> {
    let [action] = rule.actions.as_deref()? else {
        return None;
    };
    let m = &rule.matchers;
    let phase = static_of(&PHASES, &rule.phase)?;
    let kind = static_of(types_of(phase), &action.r#type)?;
    let representable = (phase != "ws_message"
        || (m.headers.is_empty() && m.body_regex.is_empty()))
        && (phase == "response" || (m.resp_headers.is_empty() && m.resp_body_regex.is_empty()))
        && (phase != "response" || m.methods.is_empty())
        && (phase == "response" || m.status.is_empty())
        && (phase == "ws_message" || m.direction.is_empty())
        // A canned response listed redacted (`<sensitive>`, `<N bytes>`) cannot be rebuilt
        // from the form: the JSON editor keeps the placeholder.
        && (kind != "respond" || serde_json::from_str::<Value>(&action.value).is_ok());
    if !representable {
        return None;
    }
    Some(Form {
        name: rule.name.clone(),
        phase,
        kind,
        header: if is_header(kind) {
            action.name.clone()
        } else {
            String::new()
        },
        pattern: if is_replace(kind) {
            action.regex.clone()
        } else {
            String::new()
        },
        value: action.value.clone(),
        regex: is_replace(kind) && !action.literal,
        scope: static_of(&SCOPES, &m.scope)?,
        host: m.host.clone(),
        methods: m.methods.clone(),
        status: m.status.clone(),
        url_regex: m.url_regex.clone(),
        direction: static_of(&DIRECTIONS, &m.direction)?,
        enabled: rule.enabled,
        note: rule.note.clone(),
        sensitive: action.sensitive,
        req_headers: header_lines(&m.headers),
        body_regex: m.body_regex.clone(),
        resp_headers: header_lines(&m.resp_headers),
        resp_body_regex: m.resp_body_regex.clone(),
    })
}

/// The pattern as shown: `"text"` when literal, `/regex/` otherwise.
fn shown_pattern(a: &RuleAction) -> String {
    if a.literal {
        format!("\"{}\"", a.regex)
    } else {
        format!("/{}/", a.regex)
    }
}

fn shown_value(a: &RuleAction) -> String {
    if a.literal {
        format!("\"{}\"", a.value)
    } else {
        a.value.clone()
    }
}

/// One action on one line, e.g. `Header User-Agent: /bot/ → x`.
fn action_summary(a: &RuleAction) -> String {
    let value = if a.sensitive {
        "<sensitive>".to_owned()
    } else {
        shown_value(a)
    };
    match a.r#type.as_str() {
        "replace_header" => format!("Header {}: {} → {value}", a.name, shown_pattern(a)),
        "add_header" => format!("Add header {}: {value}", a.name),
        "set_header" => format!("Set header {}: {value}", a.name),
        "delete_header" => format!("Remove header {}", a.name),
        "replace_body" => format!("Body {} → {value}", shown_pattern(a)),
        "replace_url" => format!("URL {} → {value}", shown_pattern(a)),
        "replace_first_line" => format!("First line {} → {value}", shown_pattern(a)),
        "replace_status_line" => format!("Status line {} → {value}", shown_pattern(a)),
        "set_body" => "Set body".to_owned(),
        "set_status" => format!("Set status {value}"),
        "set_method" => format!("Set method {value}"),
        "set_path_query" => format!("Set path {value}"),
        "set_target" => format!("Send to {value}"),
        "respond" => "Respond locally".to_owned(),
        other => other.to_owned(),
    }
}

/// The conditions on one line, e.g. `in scope · host *.a.com · POST · 5xx`; `Always` when
/// there are none.
fn matcher_summary(m: &RuleMatchers) -> String {
    let mut parts = Vec::new();
    match m.scope.as_str() {
        "in" => parts.push("in scope".to_owned()),
        "out" => parts.push("out of scope".to_owned()),
        _ => (),
    }
    if !m.host.is_empty() {
        parts.push(format!("host {}", m.host));
    }
    if !m.methods.is_empty() {
        parts.push(m.methods.join(","));
    }
    if !m.status.is_empty() {
        parts.push(m.status.join(","));
    }
    if !m.url_regex.is_empty() {
        parts.push(format!("URL /{}/", m.url_regex));
    }
    match m.direction.as_str() {
        "c2s" => parts.push("to server".to_owned()),
        "s2c" => parts.push("to client".to_owned()),
        _ => (),
    }
    if !m.headers.is_empty() {
        parts.push("request headers".to_owned());
    }
    if !m.body_regex.is_empty() {
        parts.push(format!("body /{}/", m.body_regex));
    }
    if !m.resp_headers.is_empty() {
        parts.push("response headers".to_owned());
    }
    if !m.resp_body_regex.is_empty() {
        parts.push(format!("response body /{}/", m.resp_body_regex));
    }
    if parts.is_empty() {
        "Always".to_owned()
    } else {
        parts.join(" · ")
    }
}

/// The new priorities after moving the rule at `from` to `to` in `order` (rule priorities in
/// execution order): `(index in the new order, priority)` of each rule whose priority changes,
/// numbering `10, 20, 30…`.
fn reorder(priorities: &[i64], from: usize, to: usize) -> Vec<(usize, i64)> {
    let mut order: Vec<usize> = (0..priorities.len()).collect();
    if from >= order.len() || to >= order.len() {
        return Vec::new();
    }
    let moved = order.remove(from);
    order.insert(to, moved);
    order
        .into_iter()
        .enumerate()
        .filter_map(|(pos, old)| {
            let priority = (pos as i64 + 1) * 10;
            (priorities[old] != priority).then_some((old, priority))
        })
        .collect()
}

/// Comma or whitespace separated values.
fn list(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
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
    /// The rule the form edits (`None`: a new rule).
    editing: Option<Value>,
    /// The JSON editor and the rule it edits.
    json: Option<(Value, Entity<EditorState>)>,
    task: Option<Task<()>>,
    queue: VecDeque<(&'static str, Value)>,
    /// The call in flight saves the form or the JSON editor.
    closes: bool,
    error: Option<String>,
    // The Test panel: a dry run of the form's (or JSON editor's) rule on a recorded exchange.
    test_open: bool,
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
            task: None,
            queue: VecDeque::new(),
            closes: false,
            error: None,
            test_open: false,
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
    fn test_stored_id(&self) -> Option<&Value> {
        match &self.json {
            Some((id, _)) => (!id.is_null()).then_some(id),
            None => self.editing.as_ref().filter(|id| !id.is_null()),
        }
    }

    fn run_test(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let stored_id = self.test_stored_id().cloned();
        let args = self.test_rule(cx).and_then(|rule| {
            let ws = if rule["phase"] == "ws_message" {
                let seq = parse_test_seq(&self.test_seq.read(cx).value())?;
                let message = self.test_message.read(cx).value().to_string();
                Some((seq, message, self.test_from_server))
            } else {
                None
            };
            test_args(
                rule,
                stored_id.as_ref(),
                &self.test_exchange.read(cx).value(),
                ws,
            )
        });
        let args = match args {
            Ok(a) => a,
            Err(e) => {
                self.test_error = Some(e);
                cx.notify();
                return;
            }
        };
        self.test_error = None;
        self.test_task = Some(shared::request(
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
        let ws = self
            .test_rule(cx)
            .is_ok_and(|rule| rule["phase"] == "ws_message");
        let t = cx.theme().clone();
        let row = |label: &'static str, input: &Entity<InputState>, w: f32| {
            h_flex()
                .gap_2()
                .child(widgets::label(label, cx))
                .child(div().w(px(w)).child(widgets::input(input, label, cx)))
        };
        v_flex()
            .flex_none()
            .gap_2()
            .px_3()
            .py_2()
            .border_b_1()
            .border_color(t.border)
            .child(
                Checkbox::new("mr-test-open")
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
                                .disabled(self.test_task.is_some())
                                .on_click(cx.listener(|v, _, window, cx| v.run_test(window, cx))),
                        )
                        .when(self.test_task.is_some(), |el| {
                            el.child(widgets::label("Running…", cx))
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
        self.task = None;
        self.queue.clear();
        self.closes = false;
        self.error = None;
        self.json = None;
        self.file_task = None;
        self.test_task = None;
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
        self.task = Some(shared::request(
            window,
            cx,
            false,
            "rewrite.ls",
            json!({}),
            |view: &mut Self, result: Result<Items<Rule>, String>, _, _| {
                view.task = None;
                match result {
                    Ok(list) => view.rules = list.items,
                    Err(e) => view.error = Some(e),
                }
            },
        ));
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
                            view.json = None;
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
    fn form(&self, cx: &App) -> Form {
        let text = |input: &Entity<InputState>| input.read(cx).value().trim().to_owned();
        Form {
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
    fn form_rule(&self, cx: &App) -> Form {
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
        self.json = Some((Value::Null, editor));
        self.editing = None;
        cx.notify();
    }

    /// Respond locally: the body from a picked file.
    fn pick_respond_body(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.file_task = Some(shared::pick_path(
            window,
            cx,
            "Choose",
            |view: &mut Self, path, _, cx| {
                view.file_task = None;
                let Some(path) = path else {
                    return;
                };
                match std::fs::read(&path) {
                    Ok(bytes) if bytes.len() <= 10 << 20 => {
                        use base64::Engine as _;
                        let name = path
                            .file_name()
                            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
                        view.respond_body = Some((
                            name,
                            base64::engine::general_purpose::STANDARD.encode(bytes),
                        ));
                    }
                    Ok(_) => view.error = Some("The body file is over 10 MiB".into()),
                    Err(e) => view.error = Some(format!("{}: {e}", path.display())),
                }
                cx.notify();
            },
        ));
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let form = self.form_rule(cx);
        if is_header(form.kind) && form.header.is_empty() {
            self.error = Some("Enter the header name".into());
            cx.notify();
            return;
        }
        if is_replace(form.kind) && form.pattern.is_empty() {
            self.error = Some("Enter what to match".into());
            cx.notify();
            return;
        }
        let call = match &self.editing {
            Some(id) => {
                let priority = self
                    .rules
                    .iter()
                    .find(|r| &r.id == id)
                    .map_or(0, |r| r.priority);
                (
                    "rewrite.set",
                    json!({"id": id, "rule": rule_json(&form, priority)}),
                )
            }
            None => {
                let priority = self.rules.iter().map(|r| r.priority).max().unwrap_or(0) + 10;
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
        let Some(form) = form_of(&rule) else {
            return self.edit_json(ix, window, cx);
        };
        self.json = None;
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
        self.editing = Some(rule.id);
        cx.notify();
    }

    fn edit_json(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(rule) = self.rules.get(ix) else {
            return;
        };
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
        self.json = Some((rule.id.clone(), editor));
        self.editing = None;
        cx.notify();
    }

    fn save_json(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((id, editor)) = &self.json else {
            return;
        };
        let text = editor.read(cx).value().to_string();
        match serde_json::from_str::<Value>(&text) {
            Ok(mut rule) if rule.is_object() => {
                let call = if id.is_null() {
                    if rule.get("priority").is_none() {
                        rule["priority"] =
                            json!(self.rules.iter().map(|r| r.priority).max().unwrap_or(0) + 10);
                    }
                    ("rewrite.add", json!({"rule": rule}))
                } else {
                    ("rewrite.set", json!({"id": id, "rule": rule}))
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
        let priorities: Vec<i64> = self.rules.iter().map(|r| r.priority).collect();
        let calls: Vec<(&'static str, Value)> = reorder(&priorities, ix, to)
            .into_iter()
            .map(|(old, priority)| {
                (
                    "rewrite.set",
                    json!({"id": self.rules[old].id, "priority": priority}),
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
                                el.child(widgets::label(name.clone(), cx))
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
                                    let ix = view
                                        .editing
                                        .as_ref()
                                        .and_then(|id| view.rules.iter().position(|r| &r.id == id));
                                    if let Some(ix) = ix {
                                        view.edit_json(ix, window, cx);
                                    }
                                })),
                        )
                    }),
            )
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
                                view.json = None;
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
        let rows: Vec<Div> =
            self.rules
                .iter()
                .enumerate()
                .map(|(i, rule)| {
                    let id = rule.id.clone();
                    let rm_id = id.clone();
                    let what = rule
                        .actions
                        .iter()
                        .flatten()
                        .map(action_summary)
                        .collect::<Vec<_>>()
                        .join("; ");
                    let error = rule
                        .load_error
                        .clone()
                        .or_else(|| rule.last_error.clone())
                        .unwrap_or_default();
                    h_flex()
                        .h(m.row)
                        .px_3()
                        .gap_3()
                        .when(i % 2 == 1, |el| el.bg(t.table_even))
                        .child(
                            div().w(px(64.)).flex_none().child(
                                Checkbox::new(("rule-enabled", i))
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
                                .w(px(140.))
                                .flex_none()
                                .truncate()
                                .text_color(t.danger)
                                .child(error),
                        )
                        .child(
                            div().id(("rule-edit-tip", i)).flex_none().child(
                                widgets::button(("rule-edit", i), "Edit", cx)
                                    .ghost()
                                    // kaged keeps the values its placeholders stand for.
                                    .disabled(busy)
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        view.edit(i, window, cx)
                                    })),
                            ),
                        )
                        .child(
                            widgets::button(("rule-up", i), "↑", cx)
                                .ghost()
                                .disabled(busy || i == 0)
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.shift(i, -1, window, cx)
                                })),
                        )
                        .child(
                            widgets::button(("rule-down", i), "↓", cx)
                                .ghost()
                                .disabled(busy || i + 1 >= count)
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.shift(i, 1, window, cx)
                                })),
                        )
                        .child(
                            widgets::button(("rule-rm", i), "Remove", cx)
                                .ghost()
                                .disabled(busy)
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    // The form and the JSON editor stop pointing at the
                                    // removed rule, else Save would set a deleted id.
                                    if view.editing.as_ref() == Some(&rm_id) {
                                        view.clear_form(window, cx);
                                    }
                                    if view.json.as_ref().is_some_and(|(id, _)| *id == rm_id) {
                                        view.json = None;
                                    }
                                    view.run([("rewrite.rm", json!({"id": rm_id}))], window, cx)
                                })),
                        )
                })
                .collect();
        let json = self.json.as_ref().map(|(_, editor)| editor.clone());
        v_flex()
            .size_full()
            .map(|el| match &json {
                Some(editor) => el.child(self.json_panel(editor, cx)),
                None => el.child(self.form_panel(cx)),
            })
            .child(self.test_panel(cx))
            .when_some(self.error.clone(), |el, e| el.child(widgets::banner(e, t.danger)))
            .child(
                h_flex()
                    .flex_none()
                    .h(m.row)
                    .px_3()
                    .gap_3()
                    .bg(t.table_head)
                    .child(head("Enabled", Some(64.)))
                    .child(head("#", Some(32.)))
                    .child(head("Name", Some(160.)))
                    .child(head("Phase", Some(90.)))
                    .child(head("What", None))
                    .child(head("When", None))
                    .child(head("Error", Some(140.)))
                    .child(div().w(px(260.)).flex_none()),
            )
            .child(
                v_flex()
                    .id("rules")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .when(self.rules.is_empty(), |el| {
                        el.child(widgets::empty(
                            "No match and replace rules",
                            "Rules rewrite proxied requests, responses and WebSocket messages live, for example to strip a security header.",
                            cx,
                        ))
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
        let id = json!(42);
        assert_eq!(
            test_args(sensitive.clone(), Some(&id), "1-2", None).expect("stored sensitive"),
            json!({"from": "1-2", "id": 42})
        );
        assert!(test_args(sensitive, None, "1-2", None).is_err());

        let big_respond = json!({
            "phase": "request",
            "actions": [{"type": "respond", "value": "<4096 bytes>"}]
        });
        assert!(has_placeholder(&big_respond));
        assert_eq!(
            test_args(big_respond, Some(&id), "1-2", None).expect("stored respond"),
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

    fn action(kind: &str, name: &str, regex: &str, value: &str, literal: bool) -> RuleAction {
        RuleAction {
            r#type: kind.into(),
            name: name.into(),
            regex: regex.into(),
            value: value.into(),
            literal,
            sensitive: false,
        }
    }

    #[test]
    fn summaries() {
        assert_eq!(
            action_summary(&action("replace_header", "User-Agent", "bot", "x", false)),
            "Header User-Agent: /bot/ → x"
        );
        assert_eq!(
            action_summary(&action("add_header", "X-A", "", "1", false)),
            "Add header X-A: 1"
        );
        assert_eq!(
            action_summary(&action("delete_header", "Cookie", "", "", false)),
            "Remove header Cookie"
        );
        assert_eq!(
            action_summary(&action("replace_body", "", "a", "b", true)),
            "Body \"a\" → \"b\""
        );
        let m = RuleMatchers {
            scope: "in".into(),
            host: "*.a.com".into(),
            methods: vec!["POST".into()],
            status: vec!["5xx".into()],
            ..RuleMatchers::default()
        };
        assert_eq!(matcher_summary(&m), "in scope · host *.a.com · POST · 5xx");
        assert_eq!(matcher_summary(&RuleMatchers::default()), "Always");
    }

    fn rule_of(value: Value) -> Rule {
        serde_json::from_value(value).expect("a rule")
    }

    #[test]
    fn forms_round_trip_through_rule_json() {
        let forms = [
            Form {
                name: "lit".into(),
                phase: "response",
                kind: "replace_body",
                pattern: "a.b".into(),
                value: "X".into(),
                scope: "in",
                status: vec!["404".into(), "5xx".into()],
                direction: "",
                enabled: true,
                ..Form::default()
            },
            Form {
                name: "hdr".into(),
                phase: "request",
                kind: "set_header",
                header: "X-A".into(),
                value: "1".into(),
                scope: "",
                methods: vec!["POST".into()],
                host: "*.a.test".into(),
                direction: "",
                note: "n".into(),
                ..Form::default()
            },
            Form {
                name: "ws".into(),
                phase: "ws_message",
                kind: "replace_body",
                pattern: "(\\d+)".into(),
                value: "<$1>".into(),
                regex: true,
                scope: "out",
                direction: "c2s",
                enabled: true,
                ..Form::default()
            },
        ];
        for form in forms {
            let mut json = rule_json(&form, 20);
            json["id"] = json!(3);
            let rule = rule_of(json);
            assert_eq!(rule.priority, 20);
            assert_eq!(form_of(&rule), Some(form));
        }
        let unnamed = Form {
            phase: "request",
            kind: "replace_first_line",
            scope: "",
            direction: "",
            ..Form::default()
        };
        assert_eq!(
            rule_json(&unnamed, 10)["name"],
            "Request replace in first line"
        );
        assert_eq!(rule_json(&unnamed, 10)["actions"][0]["literal"], true);
    }

    #[test]
    fn complex_rules_go_to_json() {
        let two = rule_of(json!({"phase": "request", "actions": [
            {"type": "set_header", "name": "A", "value": "1"},
            {"type": "set_header", "name": "B", "value": "2"}
        ]}));
        assert_eq!(form_of(&two), None);
        let body = rule_of(json!({"phase": "request", "matchers": {"body_regex": "x"},
            "actions": [{"type": "set_header", "name": "A", "value": "1"}]}));
        let json = serde_json::to_value(&body.matchers).expect("matchers");
        assert!(
            json.get("headers").is_none() && json.get("resp_headers").is_none(),
            "empty header matchers are left out, not null: {json}"
        );
        let ws_body = rule_of(
            json!({"phase": "ws_message", "matchers": {"body_regex": "x"},
            "actions": [{"type": "replace_body", "regex": "a", "value": "b"}]}),
        );
        assert_eq!(form_of(&ws_body), None);
    }

    #[test]
    fn sensitive_values_matchers_and_new_types_stay_in_the_form() {
        let secret = rule_of(json!({"id": 1, "phase": "request",
            "actions": [{"type": "set_header", "name": "A", "value": "<sensitive>", "sensitive": true}]}));
        let form = form_of(&secret).expect("a sensitive rule is a form");
        assert!(form.sensitive);
        assert_eq!(form.value, "<sensitive>", "the placeholder is kept as is");
        assert_eq!(rule_json(&form, 10)["actions"][0]["sensitive"], true);
        let matched = Form {
            name: "st".into(),
            phase: "response",
            kind: "set_status",
            value: "200".into(),
            req_headers: "Authorization\nX-Role: admin".into(),
            resp_headers: "Content-Type: json".into(),
            resp_body_regex: "error".into(),
            ..Form::default()
        };
        let json = rule_json(&matched, 10);
        assert_eq!(
            json["matchers"]["headers"],
            json!([{"name": "Authorization"}, {"name": "X-Role", "value_regex": "admin"}])
        );
        let mut with_id = json;
        with_id["id"] = json!(2);
        assert_eq!(form_of(&rule_of(with_id)), Some(matched));
        let respond = respond_value("404", "Content-Type: text/plain", "aGk=");
        assert_eq!(
            serde_json::from_str::<Value>(&respond).unwrap(),
            json!({"status": 404, "headers": [["Content-Type", "text/plain"]], "body_b64": "aGk="})
        );
        for (name, text) in PRESETS {
            let rule: Value = serde_json::from_str(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(
                rule["actions"].as_array().is_some_and(|a| !a.is_empty()),
                "{name}"
            );
        }
    }

    #[test]
    fn reorder_numbers_by_tens() {
        assert_eq!(reorder(&[10, 20, 30], 2, 1), vec![(2, 20), (1, 30)]);
        assert_eq!(reorder(&[0, 0, 0], 0, 1), vec![(1, 10), (0, 20), (2, 30)]);
        assert!(reorder(&[10, 20], 0, 5).is_empty());
    }
}

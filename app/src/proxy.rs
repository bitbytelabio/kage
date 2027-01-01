//! Proxy: Intercept, HTTP history, WebSockets history, Match and replace.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::rc::Rc;

use gpui::{
    component::{
        ActiveTheme, Disableable, Icon, IconName, Selectable, Sizable,
        button::{Button, ButtonVariants, Toggle, ToggleGroup, ToggleVariants},
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputEvent, InputState},
        menu::{DropdownMenu, PopupMenu, PopupMenuItem},
        resizable_panel,
        table::{TableEvent, TableState},
        tooltip::Tooltip,
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use kage_http::msg;
use kage_query::{
    filter::{FilterSettings, STATUSES, combine},
    url::hostname,
};
use kage_scope::{ScopeFile, ScopeRules};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    actions::{OpenBrowser, OpenBrowserHeadless, SendToIntruder, SendToRepeater, dispatch},
    browser::{
        RunningWindow, StartErrorFix, WindowMode, remote_host, restart_warning, start_error_fix,
    },
    field, fill,
    grid::{self, Grid, GridRow},
    history::{
        filter,
        table::{Col, HistoryPane, RhaiStatus, ServerQuery, sender},
    },
    live::ScopeInfo,
    match_replace::MatchReplaceView,
    message::{MessageView, Part},
    preferences::{self, FilterPreset, InterceptPrefs, InterceptRules, Tool, ViewPrefs},
    rhai_filter::{self, RhaiFilterChanged, RhaiFilterEditor},
    shared::{self, Debounce, Handoff, Items, ToolEvent},
    traffic::Traffic,
    websocket::{self, WsHandoff, WsMsg, WsPage},
    widgets,
};

const TABS: [&str; 4] = [
    "Intercept",
    "HTTP history",
    "WebSockets history",
    "Match and replace",
];
/// The longest hold timeout kaged accepts.
const MAX_TIMEOUT_SECS: u64 = 365 * 86_400;
/// `ws.messages` rows per request (kaged's maximum); scrolling loads the next page.
const WS_ROWS_PER_REQUEST: usize = 1000;
/// Filtered `ws.messages` pages fetched automatically per trigger (manual "Load more" resets).
const WS_AUTO_PAGES: u8 = 10;
/// Stop auto-paging filtered `ws.messages` once this many matching rows are shown.
const WS_MIN_FILTERED_ROWS: usize = 50;
/// `ws.ls --all` sockets per page.
const WS_SOCKETS_PER_PAGE: usize = 200;
const HELD_TIME_COL: usize = 1;
const SOCKET_STARTED_COL: usize = 4;
const WS_DIRS: &[&str] = &["All", "To server", "To client"];
/// Intercept's WebSocket direction choice: label and `ws_dir`.
const WS_HOLD_DIRS: [(&str, &str); 3] = [("Both", ""), ("To server", "c2s"), ("To client", "s2c")];
const INTERCEPT: usize = 0;
const HISTORY: usize = 1;
const WEBSOCKETS: usize = 2;
const MATCH_REPLACE: usize = 3;

const COLS: &[Col] = &[
    Col::N,
    Col::Host,
    Col::Method,
    Col::Url,
    Col::Params,
    Col::Status,
    Col::Protocol,
    Col::Tls,
    Col::Ip,
    Col::Edited,
    Col::Length,
    Col::Mime,
    Col::Ext,
    Col::Time,
    Col::Tag,
    Col::Note,
];

/// An `icpt.ls` row.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Held {
    id: u64,
    phase: String,
    tag: String,
    m: String,
    url: String,
    s: i64,
    /// Arrival, unix seconds.
    t: i64,
    /// `c2s` or `s2c` for a WebSocket message.
    dir: String,
    len: i64,
    binary: bool,
    /// The highlight set while held (`icpt.annotate`); recorded with the exchange.
    hl: String,
    note: String,
}

/// The Direction cell of a held row.
fn held_direction(h: &Held) -> &'static str {
    match (h.phase.as_str(), h.dir.as_str()) {
        ("response", _) => "← Response",
        ("ws", "c2s") => "→ To server",
        ("ws", _) => "← To client",
        _ => "→ Request",
    }
}

/// What the Forward split button does (Burp: picking a menu entry relabels the button).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ForwardMode {
    Forward,
    ForwardResponse,
    ForwardAll,
}

impl ForwardMode {
    const ALL: [Self; 3] = [Self::Forward, Self::ForwardResponse, Self::ForwardAll];

    fn menu_label(self) -> &'static str {
        match self {
            Self::Forward => "Forward",
            Self::ForwardResponse => "Forward and intercept response",
            Self::ForwardAll => "Forward all",
        }
    }

    fn button_label(self) -> &'static str {
        match self {
            Self::Forward => "Forward",
            Self::ForwardResponse => "Forward + response",
            Self::ForwardAll => "Forward all",
        }
    }
}

/// What the Drop split button does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DropMode {
    Drop,
    DropAll,
}

impl DropMode {
    const ALL: [Self; 2] = [Self::Drop, Self::DropAll];

    fn label(self) -> &'static str {
        match self {
            Self::Drop => "Drop",
            Self::DropAll => "Drop all",
        }
    }
}

/// A held row's context menu action.
#[derive(Clone, Copy)]
enum RowAction {
    Forward,
    ForwardResponse,
    Drop,
    SkipHost,
}

/// `icpt.on` arguments for the rules `p` and the Hold `sources`. Empty matchers are left out
/// (kaged rejects an empty filter).
fn icpt_args(p: &InterceptPrefs, sources: &BTreeSet<String>) -> Value {
    let mut phases = Vec::new();
    if p.requests {
        phases.push("request");
    }
    if p.responses {
        phases.push("response");
    }
    if p.websocket {
        phases.push("ws");
    }
    let mut args = json!({
        "sources": sources,
        "phases": phases,
        "timeout": p.timeout_secs,
    });
    merge_rules(&mut args, &p.request_rules());
    for (key, rules) in [
        ("response_rules", &p.response_rules),
        ("ws_rules", &p.ws_rules),
    ] {
        if let Some(r) = rules {
            let mut obj = json!({});
            merge_rules(&mut obj, r);
            args[key] = obj;
        }
    }
    args
}

/// Adds the `icpt.on` matcher keys of `r` to `args`.
fn merge_rules(args: &mut Value, r: &InterceptRules) {
    args["scope"] = json!(if r.in_scope_only { "in" } else { "all" });
    if !r.hosts.is_empty() {
        args["host"] = json!(r.hosts);
    }
    if !r.skip_hosts.is_empty() {
        args["skip_host"] = json!(r.skip_hosts);
    }
    if !r.methods.is_empty() {
        args["methods"] = json!(r.methods);
    }
    if !r.url_regex.trim().is_empty() {
        args["url_regex"] = json!(r.url_regex.trim());
    }
    if !r.filter.trim().is_empty() {
        args["filter"] = json!(r.filter.trim());
    }
    if !r.ws_dir.is_empty() {
        args["ws_dir"] = json!(r.ws_dir);
    }
}

fn json_strings(s: &Value, key: &str) -> Vec<String> {
    s[key]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect()
}

/// The matchers of an `icpt.ls` settings object (flat keys, or a per-phase object).
fn rules_of(s: &Value) -> InterceptRules {
    InterceptRules {
        in_scope_only: s["scope"] == "in",
        hosts: json_strings(s, "host"),
        skip_hosts: json_strings(s, "skip_host"),
        methods: json_strings(s, "methods"),
        url_regex: s["url_regex"].as_str().unwrap_or_default().to_owned(),
        filter: s["filter"].as_str().unwrap_or_default().to_owned(),
        ws_dir: s["ws_dir"].as_str().unwrap_or_default().to_owned(),
    }
}

/// Copies what kaged holds for this session (`icpt.ls` `meta.settings`) into `p`.
fn adopt_settings(p: &mut InterceptPrefs, s: &Value) {
    let phases = json_strings(s, "phases");
    p.requests = phases.iter().any(|x| x == "request");
    p.responses = phases.iter().any(|x| x == "response");
    p.websocket = phases.iter().any(|x| x == "ws");
    p.set_request_rules(rules_of(s));
    p.response_rules = s
        .get("response_rules")
        .filter(|v| v.is_object())
        .map(rules_of);
    p.ws_rules = s.get("ws_rules").filter(|v| v.is_object()).map(rules_of);
    p.timeout_secs = s["timeout"].as_u64().unwrap_or_default();
    let sources = json_strings(s, "sources");
    if !sources.is_empty() {
        p.sources = sources;
    }
}

/// The Rules button text, e.g. `Rules: in-scope · skip 2 hosts · Rhai`.
fn rules_summary(p: &InterceptPrefs) -> String {
    let mut parts = Vec::new();
    if p.in_scope_only {
        parts.push("in-scope".to_owned());
    }
    if !p.hosts.is_empty() {
        parts.push(format!("only {} hosts", p.hosts.len()));
    }
    if !p.skip_hosts.is_empty() {
        parts.push(format!("skip {} hosts", p.skip_hosts.len()));
    }
    if !p.methods.is_empty() {
        parts.push(format!("methods {}", p.methods.join(",")));
    }
    if !p.url_regex.trim().is_empty() {
        parts.push("URL regex".to_owned());
    }
    if !p.filter.trim().is_empty() {
        parts.push("Rhai".to_owned());
    }
    if p.timeout_secs > 0 {
        parts.push(format!("timeout {}s", p.timeout_secs));
    }
    if p.response_rules.is_some() {
        parts.push("responses: custom".to_owned());
    }
    if p.ws_rules.is_some() {
        parts.push("ws: custom".to_owned());
    } else if !p.ws_dir.is_empty() {
        parts.push(format!("ws: {}", p.ws_dir));
    }
    if parts.is_empty() {
        "Rules: none".to_owned()
    } else {
        format!("Rules: {}", parts.join(" · "))
    }
}

/// Resets the selected Intercept rules tab (`0` requests, `1` responses, `2` WebSockets).
fn clear_rules_tab(p: &mut InterceptPrefs, tab: usize) {
    match tab {
        1 => p.response_rules = None,
        2 => {
            p.ws_rules = None;
            p.ws_dir.clear();
        }
        _ => {
            p.set_request_rules(InterceptRules::default());
            p.timeout_secs = 0;
        }
    }
}

/// `" a.com, *.B.com  c "` → `["a.com", "*.B.com", "c"]`.
fn list(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

#[derive(Deserialize)]
struct HeldList {
    items: Vec<Held>,
    #[serde(default)]
    meta: HeldMeta,
}

#[derive(Default, Deserialize)]
struct HeldMeta {
    #[serde(default)]
    settings: Option<Value>,
}

/// A `browser.ls` row; Intercept uses its name, state, and window mode.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct ProfileRow {
    name: String,
    state: String,
    window: Option<RunningWindow>,
    recording: bool,
    headless: bool,
}

fn profile_menu_label(p: &ProfileRow) -> String {
    if p.state == "running" {
        match p.window {
            Some(RunningWindow::Headed) => format!("{} · running (headed)", p.name),
            Some(RunningWindow::Headless) => format!("{} · running (headless)", p.name),
            Some(RunningWindow::Unknown) | None => format!("{} · running", p.name),
        }
    } else if p.headless {
        format!("{} · headless default", p.name)
    } else {
        format!("{} · headed default", p.name)
    }
}

/// Which side of a live proxied WebSocket `ws.close` closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WsCloseTarget {
    Both,
    Server,
    Client,
}

impl WsCloseTarget {
    const ALL: [Self; 3] = [Self::Both, Self::Server, Self::Client];

    fn as_str(self) -> &'static str {
        match self {
            Self::Both => "both",
            Self::Server => "server",
            Self::Client => "client",
        }
    }

    fn menu_label(self) -> &'static str {
        match self {
            Self::Both => "Close both sides",
            Self::Server => "Close server side",
            Self::Client => "Close client side",
        }
    }
}

fn ws_close_args(id: &str, target: WsCloseTarget) -> Value {
    json!({"id": id, "code": 1000, "to": target.as_str()})
}

fn filter_active(settings: &FilterSettings, needle: &str, rhai: bool) -> bool {
    !needle.is_empty()
        || rhai
        || settings.in_scope
        || settings.hide_empty
        || settings.params_only
        || settings.show_only
        || settings.hide
        || settings.mime.iter().any(|&on| !on)
        || settings.status.iter().any(|&on| !on)
}

/// The `icpt.on` source covering every browser profile (agent-driven ones too).
const ALL_PROFILES: &str = "profile-*";

/// The traffic tag of browser profile `name` (`browser.new` tags it this way).
fn profile_tag(name: &str) -> String {
    format!("profile-{name}")
}

/// Intercept's default sources: the default browser profile and untagged traffic.
fn default_sources(default_browser: &str) -> BTreeSet<String> {
    BTreeSet::from([String::new(), profile_tag(default_browser)])
}

/// The sources Intercept holds under `p`: the listed ones, or the defaults when it lists none.
fn hold_sources(p: &InterceptPrefs, default_browser: &str) -> BTreeSet<String> {
    if p.sources.is_empty() {
        default_sources(default_browser)
    } else {
        p.sources.iter().cloned().collect()
    }
}

/// Checks or unchecks `tag`; never leaves the set empty. "All profiles" and single
/// profiles exclude each other.
fn toggle_source(set: &mut BTreeSet<String>, tag: &str) {
    if set.contains(tag) {
        if set.len() > 1 {
            set.remove(tag);
        }
        return;
    }
    if tag == ALL_PROFILES {
        set.retain(|t| !t.starts_with("profile-"));
    } else if tag.starts_with("profile-") {
        set.remove(ALL_PROFILES);
    }
    set.insert(tag.to_owned());
}

/// The Hold button text, e.g. `Hold: desktop, untagged`.
fn sources_label(set: &BTreeSet<String>) -> String {
    let mut parts: Vec<&str> = if set.contains(ALL_PROFILES) {
        vec!["All profiles"]
    } else {
        set.iter()
            .filter_map(|t| t.strip_prefix("profile-"))
            .collect()
    };
    if set.contains("") {
        parts.push("untagged");
    }
    format!("Hold: {}", parts.join(", "))
}

/// `icpt.get`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct HeldItem {
    id: u64,
    phase: String,
    method: String,
    url: String,
    status: i64,
    headers: Vec<(String, String)>,
    body: String,
    body_base64: bool,
    /// The `Content-Encoding` the body was decoded from; empty when none.
    encoding: String,
    hl: String,
    note: String,
}

/// The editable text of a held item.
fn held_text(item: &HeldItem) -> String {
    let headers: String = item
        .headers
        .iter()
        .map(|(k, v)| format!("\n{k}: {v}"))
        .collect();
    match item.phase.as_str() {
        "ws" => item.body.clone(),
        "response" => format!("HTTP/1.1 {}{headers}\n\n{}", item.status, item.body),
        _ => {
            let (path, query) = kage_query::url::path_query(&item.url);
            let target = if query.is_empty() {
                path.to_owned()
            } else {
                format!("{path}?{query}")
            };
            format!(
                "{} {target} HTTP/1.1{headers}\n\n{}",
                item.method, item.body
            )
        }
    }
}

/// Hands a held item's `text` to `tool`: Repeater and Intruder get the request with its URL,
/// the others the text.
fn emit_held(item: &HeldItem, text: String, tool: Tool, cx: &mut Context<ProxyView>) {
    let handoff = match tool {
        Tool::Repeater | Tool::Intruder => Handoff::Request {
            text,
            url: item.url.clone(),
        },
        _ => Handoff::Text(text),
    };
    cx.emit(ToolEvent::SendTo(tool, handoff));
}

/// `icpt.fwd` arguments for the edited `text` of `item`.
fn forward_args(item: &HeldItem, text: &str, update_length: bool, reencode: bool) -> Value {
    if item.phase == "ws" {
        return json!({"id": item.id.to_string(), "body": text, "body_base64": item.body_base64});
    }
    let mut parsed = msg::parse(text);
    // An edited body keeps a stated Content-Length true (kaged also recomputes it), unless
    // the typed one is to be sent.
    if update_length && !item.body_base64 && parsed.body != item.body {
        let len = parsed.body.len().to_string();
        for (k, v) in &mut parsed.headers {
            if k.eq_ignore_ascii_case("content-length") {
                v.clone_from(&len);
            }
        }
    }
    let headers: Vec<[&str; 2]> = parsed
        .headers
        .iter()
        .map(|(k, v)| [k.as_str(), v.as_str()])
        .collect();
    let mut start = parsed.start.split_whitespace();
    let first = start.next().unwrap_or_default();
    let second = start.next().unwrap_or_default();
    let mut args = json!({
        "id": item.id.to_string(),
        "headers": headers,
        "body": parsed.body,
        "body_base64": item.body_base64,
    });
    if item.phase == "response" {
        if let Ok(status) = second.parse::<i64>() {
            args["status"] = json!(status);
        }
    } else {
        args["method"] = json!(first);
        args["url"] = json!(msg::target_url(msg::origin(&item.url), &parsed.start));
    }
    if !update_length {
        args["keep_length"] = json!(true);
    }
    if reencode && !item.encoding.is_empty() {
        args["reencode"] = json!(true);
    }
    args
}

/// The WebSockets history's kinds and their `ws.ls kind`.
const WS_KINDS: [&str; 3] = ["WS", "SSE", "All"];
const WS_KIND_ARGS: [&str; 3] = ["ws", "sse", "all"];

/// A `ws.ls` socket.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Socket {
    x: String,
    url: String,
    /// Handshake time, unix seconds.
    started: i64,
    messages: i64,
    live: bool,
    /// Opened by `ws.open` (a Repeater connection): no client side.
    owned: bool,
    origin: String,
    /// `ws` or `sse` (a server-sent event stream).
    kind: String,
}

impl Socket {
    /// The handshake's exchange id.
    fn id(&self) -> &str {
        self.x.trim_start_matches("kage://ex/")
    }
}

/// A `ws.ls --all` page.
#[derive(Default, Deserialize)]
#[serde(default)]
struct SocketPage {
    items: Vec<Socket>,
    meta: SocketMeta,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct SocketMeta {
    next: Option<String>,
}

/// The sockets after a refresh: `fresh` (the first page) then the older sockets loaded before
/// that the first page does not reach.
fn merge_sockets(old: Vec<Socket>, fresh: Vec<Socket>) -> Vec<Socket> {
    let Some(oldest) = fresh.last().map(|s| s.started) else {
        return fresh;
    };
    let seen: HashSet<String> = fresh.iter().map(|s| s.x.clone()).collect();
    let mut out = fresh;
    out.extend(
        old.into_iter()
            .filter(|s| !seen.contains(&s.x) && s.started <= oldest),
    );
    out
}

/// Whether `refresh_sockets` may merge the new first page with previously loaded older pages.
fn should_merge_sockets(
    loaded_args: Option<&Value>,
    args: &Value,
    live_only: bool,
    loaded_len: usize,
) -> bool {
    loaded_args == Some(args) && !live_only && loaded_len > WS_SOCKETS_PER_PAGE
}

/// Whether `load_messages` should automatically fetch the next `ws.messages` page.
fn should_auto_page_ws(more: bool, filtered: bool, shown: usize, auto_calls: u8) -> bool {
    more && filtered && shown < WS_MIN_FILTERED_ROWS && auto_calls < WS_AUTO_PAGES
}

/// The Repeater handoff for a socket row: HTTP exchange for SSE streams, WebSocket otherwise.
fn socket_handoff(id: &str, url: &str, kind: &str) -> Handoff {
    if kind == "sse" {
        Handoff::Exchange {
            id: id.to_owned(),
            url: url.to_owned(),
        }
    } else {
        Handoff::WebSocket(WsHandoff {
            id: id.to_owned(),
            url: url.to_owned(),
            seq: None,
        })
    }
}

/// Whether a message row may be handed off to WebSocket Repeater / Intruder.
fn msg_allows_ws_handoff(socket_kind: Option<&str>, msg: &WsMsg) -> bool {
    socket_kind != Some("sse") && msg.dir != "meta" && msg.kind != "event"
}

/// The recording-limit note of a `meta` row (`{dropped_messages, dropped_bytes}`).
fn meta_note(data: &str) -> Option<String> {
    let v: Value = serde_json::from_str(data).ok()?;
    let n = v["dropped_messages"].as_i64()?;
    let bytes = v["dropped_bytes"].as_i64().unwrap_or(0);
    Some(format!(
        "Not recorded: {n} messages ({bytes} bytes) over the per-connection limit"
    ))
}

pub(super) struct ProxyView {
    tab: usize,
    // HTTP history
    pane: Entity<HistoryPane>,
    filter: Entity<InputState>,
    settings: FilterSettings,
    filter_open: bool,
    /// Why the current search does not compile; the previous filter stays applied.
    filter_error: Option<String>,
    filter_debounce: Debounce,
    /// "All history": kaged searches every recorded exchange instead of the loaded rows.
    all_history: bool,
    /// Bumped on every scope change: an in-scope "All history" search runs again.
    scope_rev: u64,
    show_only_ext: Entity<InputState>,
    hide_ext: Entity<InputState>,
    /// The name "Save current as" saves a filter preset under.
    preset_name: Entity<InputState>,
    /// The filter preset loaded last (offered for deletion).
    preset: Option<String>,
    /// The project scope, for "Show only in-scope items".
    scope: Option<Rc<ScopeRules>>,
    /// The Rhai filter dialog and the script it applied.
    rhai_filter: Entity<RhaiFilterEditor>,
    // Intercept
    intercept_on: bool,
    /// The rules and held phases (persisted, global).
    intercept: InterceptPrefs,
    forward_mode: ForwardMode,
    drop_mode: DropMode,
    icpt_rules_open: bool,
    icpt_hosts: Entity<InputState>,
    icpt_skip: Entity<InputState>,
    icpt_methods: Entity<InputState>,
    icpt_url: Entity<InputState>,
    icpt_timeout: Entity<InputState>,
    /// The Rhai filter dialog of the selected rules tab.
    intercept_rhai: Entity<RhaiFilterEditor>,
    /// The rules panel's tab: 0 requests, 1 responses, 2 WebSockets.
    rules_tab: usize,
    /// The next `icpt.ls` adopts what kaged holds for this session (after connecting).
    adopt_settings: bool,
    held: Vec<Held>,
    held_table: Entity<TableState<Grid>>,
    held_editor: Entity<MessageView>,
    held_item: Option<HeldItem>,
    held_original: String,
    /// The selected held request's or response's note (`icpt.annotate`).
    held_note: Entity<InputState>,
    /// Intercept on/off, Forward and Drop.
    icpt_task: Option<Task<()>>,
    /// `icpt.ls`; separate so a refresh never cancels an action.
    held_list_task: Option<Task<()>>,
    held_load: Option<Task<()>>,
    /// `icpt.get` for "Send to …" of a held item that is not loaded.
    held_send: Option<Task<()>>,
    icpt_error: Option<String>,
    /// `(profile_name, error_message)` offering a Restart headed action alongside `icpt_error`.
    icpt_error_fix: Option<(String, String)>,
    /// Profile awaiting confirmation before stopping and restarting headed from Intercept.
    icpt_confirm_restart: Option<String>,
    icpt_debounce: Debounce,
    /// Intercept calls waiting for the one in flight (`icpt_task`), run in order.
    icpt_queue: VecDeque<(&'static str, Value)>,
    /// The `icpt.on` sources Intercept holds (tags, `profile-*`, `""` for untagged).
    icpt_sources: BTreeSet<String>,
    default_browser: String,
    /// The Hold menu's profiles.
    profiles: Vec<ProfileRow>,
    profiles_task: Option<Task<()>>,
    profile_start_task: Option<Task<()>>,
    profiles_debounce: Debounce,
    // WebSockets
    /// Recorded sockets (`ws.ls --all`), newest first; grid keys index it.
    ws_sockets: Vec<Socket>,
    /// The `ws.ls` cursor of the sockets not loaded yet.
    ws_socket_next: Option<String>,
    /// The `ws.ls` first-page filter args `ws_sockets` was loaded with.
    ws_sockets_args: Option<Value>,
    ws_sockets_more_task: Option<Task<()>>,
    ws_filter_debounce: Debounce,
    ws_table: Entity<TableState<Grid>>,
    ws_detail: Entity<EditorState>,
    ws_selected: Option<String>,
    ws_task: Option<Task<()>>,
    ws_detail_task: Option<Task<()>>,
    ws_close_task: Option<Task<()>>,
    ws_debounce: Debounce,
    /// The selected socket's recorded messages, in order (meta rows too).
    ws_msgs: Vec<WsMsg>,
    /// `ws.messages` rows fetched (the next offset).
    ws_loaded: i64,
    /// kaged had rows past `ws_loaded` when the last page came back.
    ws_more: bool,
    /// Filtered `ws.messages` pages fetched automatically without user paging.
    ws_auto_calls: u8,
    /// Cumulative Rhai filter runtime/timeout errors across loaded `ws.messages` pages.
    ws_filter_errors: u32,
    /// The message grid may load its next page (scrolled to the end).
    ws_more_flag: Rc<std::cell::Cell<bool>>,
    ws_msg_table: Entity<TableState<Grid>>,
    /// 0 All, 1 To server, 2 To client.
    ws_dir: usize,
    /// 0 All, 1 Text, 2 Binary.
    ws_type: usize,
    ws_search: Entity<InputState>,
    ws_regex: bool,
    ws_case: bool,
    ws_rhai: Entity<RhaiFilterEditor>,
    /// The sockets list's URL filter and "Live only".
    ws_socket_filter: Entity<InputState>,
    ws_live_only: bool,
    /// The socket list's kind: WebSockets, event streams or both (`WS_KINDS`).
    ws_kind: usize,
    ws_msg_selected: Option<i64>,
    ws_msg_view: Entity<MessageView>,
    /// 0 Message, 1 Handshake.
    ws_pane: usize,
    ws_msgs_task: Option<Task<()>>,
    ws_copy_task: Option<Task<()>>,
    ws_msgs_debounce: Debounce,
    /// Throttles reloading while the search text is typed.
    ws_search_debounce: Debounce,
    ws_error: Option<String>,
    match_replace: Entity<MatchReplaceView>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for ProxyView {}

impl ProxyView {
    pub(super) fn new(
        traffic: Entity<Traffic>,
        default_browser: String,
        intercept: InterceptPrefs,
        settings: FilterSettings,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let send = sender(cx);
        let clear_view = cx.weak_entity();
        let pane = cx.new(|cx| {
            let mut pane = HistoryPane::new(
                "proxy-history",
                traffic.clone(),
                COLS,
                send.clone(),
                window,
                cx,
            );
            pane.set_on_clear_filter(Rc::new(move |window, cx| {
                let _ = clear_view.update(cx, |v, cx| v.clear_history_filter(window, cx));
            }));
            pane
        });
        let filter = field(
            "Filter: words or host: status:4xx resp:\"token\" hl:red note:any … AND OR NOT ( )",
            window,
            cx,
        );
        let show_only_ext = field("asp,aspx,jsp,php", window, cx);
        fill(&show_only_ext, settings.show_only_ext.clone(), window, cx);
        let hide_ext = field("js,gif,jpg,png,css", window, cx);
        fill(&hide_ext, settings.hide_ext.clone(), window, cx);
        let view = cx.weak_entity();
        let held_view = view.clone();
        let held_table = grid::state(
            Grid::new(&[
                ("#", 56.),
                ("Time", 80.),
                ("Type", 60.),
                ("Direction", 110.),
                ("Method", 70.),
                ("URL", 420.),
                ("Status", 60.),
                ("Length", 70.),
                ("Tag", 140.),
                ("Note", 160.),
            ])
            .menu(Rc::new(move |key, menu, window, cx| {
                let Some(view) = held_view.upgrade() else {
                    return menu;
                };
                let Some(h) = view.read(cx).held.get(key).cloned() else {
                    return menu;
                };
                let item = |label: &'static str, action: RowAction| {
                    let (view, h) = (held_view.clone(), h.clone());
                    PopupMenuItem::new(label).on_click(move |_, window, cx| {
                        let _ = view.update(cx, |v, cx| v.row_action(&h, action, window, cx));
                    })
                };
                let mut menu = menu.item(item("Forward", RowAction::Forward));
                if h.phase == "request" {
                    menu = menu.item(item(
                        "Forward and intercept response",
                        RowAction::ForwardResponse,
                    ));
                }
                let url = h.url.clone();
                let send = |label: &'static str, tool: Tool| {
                    let (view, id) = (held_view.clone(), h.id);
                    PopupMenuItem::new(label).on_click(move |_, window, cx| {
                        let _ = view.update(cx, |v, cx| v.send_held(id, tool, window, cx));
                    })
                };
                let mut menu = menu.item(item("Drop", RowAction::Drop)).separator();
                if h.phase == "request" {
                    menu = menu
                        .item(send("Send to Repeater", Tool::Repeater))
                        .item(send("Send to Intruder", Tool::Intruder));
                }
                let mut menu = menu
                    .item(send("Send to Decoder", Tool::Decoder))
                    .item(send("Send to Comparer", Tool::Comparer))
                    .separator();
                // A held WebSocket message has no exchange of its own to annotate.
                if h.phase != "ws" {
                    let (sub_view, id, current) = (held_view.clone(), h.id, h.hl.clone());
                    let highlight = PopupMenu::build(window, cx, move |mut sub, _, _| {
                        let items = widgets::HIGHLIGHTS
                            .iter()
                            .map(|&(name, label)| (name, label))
                            .chain([("", "Clear")]);
                        for (name, label) in items {
                            if name.is_empty() {
                                sub = sub.separator();
                            }
                            let view = sub_view.clone();
                            sub = sub.item(
                                PopupMenuItem::new(label)
                                    .checked(!name.is_empty() && current == name)
                                    .disabled(name.is_empty() && current.is_empty())
                                    .on_click(move |_, window, cx| {
                                        let _ = view.update(cx, |v, cx| {
                                            v.annotate_held(
                                                id,
                                                json!({"id": id.to_string(), "hl": name}),
                                                window,
                                                cx,
                                            )
                                        });
                                    }),
                            );
                        }
                        sub
                    });
                    let note_view = held_view.clone();
                    menu = menu
                        .item(PopupMenuItem::submenu("Highlight", highlight))
                        .item(
                            PopupMenuItem::new("Edit note").on_click(move |_, window, cx| {
                                let view = note_view.clone();
                                // After the menu hands focus back to the table.
                                window.defer(cx, move |window, cx| {
                                    let _ =
                                        view.update(cx, |v, cx| v.edit_held_note(id, window, cx));
                                });
                            }),
                        )
                        .separator();
                }
                menu.item(item("Don't intercept this host", RowAction::SkipHost))
                    .item(PopupMenuItem::new("Copy URL").on_click(move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(url.clone()))
                    }))
            })),
            window,
            cx,
        );
        let icpt_sources = hold_sources(&intercept, &default_browser);
        let ws_view = view.clone();
        let ws_table = grid::state(
            Grid::new(&[
                ("#", 56.),
                ("URL", 420.),
                ("Messages", 90.),
                ("Live", 90.),
                ("Started", 170.),
            ])
            .menu(std::rc::Rc::new(move |key, menu, window, cx| {
                let Some(view) = ws_view.upgrade() else {
                    return menu;
                };
                let view = view.read(cx);
                let Some(socket) = view.ws_sockets.get(key) else {
                    return menu;
                };
                let (id, url, live, sse) = (
                    socket.id().to_owned(),
                    socket.url.clone(),
                    socket.live,
                    socket.kind == "sse",
                );
                let handoff = socket_handoff(&id, &url, &socket.kind);
                let weak = ws_view.clone();
                let close = ws_view.clone();
                let menu = menu.item(PopupMenuItem::new("Send to Repeater").on_click(
                    move |_, _, cx| {
                        let handoff = handoff.clone();
                        let _ = weak.update(cx, |_, cx| {
                            cx.emit(ToolEvent::SendTo(Tool::Repeater, handoff))
                        });
                    },
                ));
                let menu = if live && !sse {
                    let sub = PopupMenu::build(window, cx, move |mut sub, _, _| {
                        for target in WsCloseTarget::ALL {
                            let (close, id) = (close.clone(), id.clone());
                            sub = sub.item(PopupMenuItem::new(target.menu_label()).on_click(
                                move |_, window, cx| {
                                    let id = id.clone();
                                    let _ = close
                                        .update(cx, |v, cx| v.close_socket(id, target, window, cx));
                                },
                            ));
                        }
                        sub
                    });
                    menu.item(PopupMenuItem::submenu("Close connection", sub))
                } else {
                    menu
                };
                menu.separator()
                    .item(PopupMenuItem::new("Copy URL").on_click(move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(url.clone()))
                    }))
            })),
            window,
            cx,
        );
        let msg_view = view.clone();
        let more_view = view.clone();
        let ws_more_flag: Rc<std::cell::Cell<bool>> = Rc::default();
        let ws_msg_table = grid::state(
            Grid::new(&websocket::COLS).menu(Rc::new(move |key, menu, _, cx| {
                let Some(view) = msg_view.upgrade() else {
                    return menu;
                };
                let view = view.read(cx);
                let (Some(m), Some(id)) = (view.ws_msgs.get(key), view.ws_selected.clone()) else {
                    return menu;
                };
                let socket = view.ws_sockets.iter().find(|s| s.id() == id);
                let url = socket.map(|s| s.url.clone()).unwrap_or_default();
                let can_ws_handoff = msg_allows_ws_handoff(socket.map(|s| s.kind.as_str()), m);
                let (copy_view, copy) = (msg_view.clone(), (id.clone(), m.clone()));
                let mut menu = menu;
                if can_ws_handoff {
                    let handoff = WsHandoff {
                        id,
                        url,
                        seq: Some(m.seq),
                    };
                    let send = |tool: Tool, label: &'static str| {
                        let (weak, handoff) = (msg_view.clone(), handoff.clone());
                        PopupMenuItem::new(label).on_click(move |_, _, cx| {
                            let handoff = Handoff::WebSocket(handoff.clone());
                            let _ =
                                weak.update(cx, |_, cx| cx.emit(ToolEvent::SendTo(tool, handoff)));
                        })
                    };
                    menu = menu
                        .item(send(Tool::Repeater, "Send to Repeater"))
                        .item(send(Tool::Intruder, "Send to Intruder"));
                }
                menu.item(
                    PopupMenuItem::new("Copy message").on_click(move |_, window, cx| {
                        let (id, m) = copy.clone();
                        let _ = copy_view.update(cx, |v, cx| v.copy_message(id, m, window, cx));
                    }),
                )
            })),
            window,
            cx,
        );
        ws_msg_table.update(cx, |t, _| {
            let d = std::mem::replace(t.delegate_mut(), Grid::new(&[]));
            *t.delegate_mut() = d.paged(
                ws_more_flag.clone(),
                Rc::new(move |window, cx| {
                    let _ = more_view.update(cx, |v, cx| {
                        v.ws_auto_calls = 0;
                        v.load_messages(window, cx);
                    });
                }),
            );
        });
        let ws_msg_send = sender(cx);
        let ws_msg_view = cx.new(|cx| {
            let mut v = MessageView::new("WebSocket message", Part::Resp, false, window, cx);
            v.set_sender(ws_msg_send);
            v.set_frame_mode(true, cx);
            v
        });
        let rhai_filter =
            cx.new(|cx| RhaiFilterEditor::new("Rhai filter", &rhai_filter::RHAI_HELP, window, cx));
        let intercept_rhai = cx.new(|cx| {
            RhaiFilterEditor::new(
                "Intercept Rhai filter",
                &rhai_filter::INTERCEPT_HELP,
                window,
                cx,
            )
        });
        let ws_rhai = cx.new(|cx| {
            RhaiFilterEditor::new("WebSocket Rhai filter", &rhai_filter::WS_HELP, window, cx)
        });
        let match_replace = cx.new(|cx| MatchReplaceView::new(window, cx));
        let ws_search = field("Search messages", window, cx);
        let ws_socket_filter = field("Filter sockets (URL)", window, cx);
        let held_send = sender(cx);
        let held_note = field("Note on this held message (Enter saves)", window, cx);
        let held_editor = cx.new(|cx| {
            let mut v = MessageView::new("Held message", Part::Req, true, window, cx);
            v.set_sender(held_send);
            v.set_length_toggle(true);
            v.set_update_length(intercept.update_length);
            v.set_reencode(intercept.reencode);
            v
        });
        let ws_detail = cx.new(|cx| {
            EditorState::new(window, cx)
                .line_number(true)
                .searchable(true)
                .soft_wrap(true)
        });
        let subscriptions = vec![
            cx.subscribe_in(&filter, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) {
                    view.filter_debounce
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
            cx.subscribe_in(
                &intercept_rhai,
                window,
                |view, editor, _: &RhaiFilterChanged, window, cx| {
                    let source = editor.read(cx).applied().unwrap_or_default();
                    let mut rules = view.tab_rules();
                    rules.filter = source;
                    view.set_tab_rules(rules);
                    view.apply_settings(None, window, cx);
                },
            ),
            cx.subscribe_in(
                &ws_rhai,
                window,
                |view, _, _: &RhaiFilterChanged, window, cx| view.reload_messages(window, cx),
            ),
            cx.subscribe_in(&ws_search, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) {
                    view.ws_search_debounce.schedule(
                        window,
                        cx,
                        300,
                        |v: &mut Self, window, cx| v.reload_messages(window, cx),
                    );
                }
            }),
            cx.subscribe_in(
                &ws_socket_filter,
                window,
                |view, _, e: &InputEvent, window, cx| {
                    if matches!(e, InputEvent::Change) {
                        view.ws_filter_debounce.schedule(
                            window,
                            cx,
                            300,
                            |view: &mut Self, window, cx| {
                                view.reset_sockets();
                                view.refresh_sockets(window, cx);
                            },
                        );
                    }
                },
            ),
            cx.subscribe_in(
                &show_only_ext,
                window,
                |view, _, e: &InputEvent, window, cx| {
                    if matches!(e, InputEvent::Change) {
                        view.filter_debounce
                            .schedule(window, cx, 200, |view: &mut Self, _, cx| {
                                view.apply_filter(cx);
                                view.persist_filter(cx);
                            });
                    }
                },
            ),
            cx.subscribe_in(&hide_ext, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) {
                    view.filter_debounce
                        .schedule(window, cx, 200, |view: &mut Self, _, cx| {
                            view.apply_filter(cx);
                            view.persist_filter(cx);
                        });
                }
            }),
            cx.subscribe_in(
                &held_note,
                window,
                |view, input, e: &InputEvent, window, cx| {
                    if matches!(e, InputEvent::PressEnter { .. })
                        && let Some(item) = view.held_item.as_ref().filter(|i| i.phase != "ws")
                    {
                        let id = item.id;
                        let note = input.read(cx).value().trim().to_owned();
                        view.annotate_held(
                            id,
                            json!({"id": id.to_string(), "note": note}),
                            window,
                            cx,
                        );
                    }
                },
            ),
            // The editor's "Update Content-Length" and "Re-encode" toggles are remembered.
            cx.subscribe(
                &held_editor,
                |view, editor, _: &super::api_client::Edited, cx| {
                    let e = editor.read(cx);
                    let (update_length, reencode) = (e.update_length(), e.reencode());
                    let show_reencode = view
                        .held_item
                        .as_ref()
                        .is_some_and(|i| !i.encoding.is_empty());
                    let mut changed = view.intercept.update_length != update_length;
                    view.intercept.update_length = update_length;
                    if show_reencode && view.intercept.reencode != reencode {
                        view.intercept.reencode = reencode;
                        changed = true;
                    }
                    if changed {
                        cx.emit(ToolEvent::InterceptSettings(Box::new(
                            view.intercept.clone(),
                        )));
                    }
                },
            ),
            cx.subscribe_in(
                &held_table,
                window,
                |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(ix) = e
                        && let Some(key) = table.read(cx).delegate().key(*ix)
                        && let Some(held) = view.held.get(key)
                    {
                        let id = held.id;
                        if view.held_item.as_ref().map(|i| i.id) != Some(id) {
                            view.select_held(id, true, window, cx);
                        }
                    }
                },
            ),
            cx.subscribe_in(
                &ws_table,
                window,
                |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(ix) = e
                        && let Some(key) = table.read(cx).delegate().key(*ix)
                        && let Some(id) = view.ws_sockets.get(key).map(|s| s.id().to_owned())
                        && view.ws_selected.as_ref() != Some(&id)
                    {
                        view.select_socket(id, window, cx);
                    }
                },
            ),
            cx.subscribe_in(
                &ws_msg_table,
                window,
                |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(ix) = e
                        && let Some(key) = table.read(cx).delegate().key(*ix)
                    {
                        view.select_message(key, window, cx);
                    }
                },
            ),
            cx.observe(&pane, |_, _, cx| cx.notify()),
        ];
        let mut view = Self {
            tab: HISTORY,
            pane,
            filter,
            settings,
            filter_open: false,
            filter_error: None,
            filter_debounce: Debounce::default(),
            all_history: false,
            scope_rev: 0,
            show_only_ext,
            hide_ext,
            preset_name: field("Preset name", window, cx),
            preset: None,
            scope: None,
            rhai_filter,
            intercept_on: false,
            intercept,
            forward_mode: ForwardMode::Forward,
            drop_mode: DropMode::Drop,
            icpt_rules_open: false,
            icpt_hosts: field("api.example.com, *.example.com", window, cx),
            icpt_skip: field("*.google.com, *.gstatic.com", window, cx),
            icpt_methods: field("POST, PUT", window, cx),
            icpt_url: field("URL regex", window, cx),
            icpt_timeout: field("0", window, cx),
            intercept_rhai,
            rules_tab: 0,
            adopt_settings: false,
            held: Vec::new(),
            held_table,
            held_editor,
            held_item: None,
            held_original: String::new(),
            held_note,
            icpt_task: None,
            held_list_task: None,
            held_load: None,
            held_send: None,
            icpt_error: None,
            icpt_error_fix: None,
            icpt_confirm_restart: None,
            icpt_debounce: Debounce::default(),
            icpt_queue: VecDeque::new(),
            icpt_sources,
            default_browser,
            profiles: Vec::new(),
            profiles_task: None,
            profile_start_task: None,
            profiles_debounce: Debounce::default(),
            ws_sockets: Vec::new(),
            ws_socket_next: None,
            ws_sockets_args: None,
            ws_sockets_more_task: None,
            ws_filter_debounce: Debounce::default(),
            ws_table,
            ws_detail,
            ws_selected: None,
            ws_task: None,
            ws_detail_task: None,
            ws_close_task: None,
            ws_debounce: Debounce::default(),
            ws_msgs: Vec::new(),
            ws_loaded: 0,
            ws_more: false,
            ws_auto_calls: 0,
            ws_filter_errors: 0,
            ws_more_flag,
            ws_msg_table,
            ws_dir: 0,
            ws_type: 0,
            ws_search,
            ws_regex: false,
            ws_case: false,
            ws_rhai,
            ws_socket_filter,
            ws_live_only: false,
            ws_kind: 0,
            ws_msg_selected: None,
            ws_msg_view,
            ws_pane: 1,
            ws_msgs_task: None,
            ws_copy_task: None,
            ws_msgs_debounce: Debounce::default(),
            ws_search_debounce: Debounce::default(),
            ws_error: None,
            match_replace,
            _subscriptions: subscriptions,
        };
        view.fill_rules(window, cx);
        view.apply_filter(cx);
        view
    }

    fn apply_filter(&mut self, cx: &mut Context<Self>) {
        self.settings.show_only_ext = self.show_only_ext.read(cx).value().to_string();
        self.settings.hide_ext = self.hide_ext.read(cx).value().to_string();
        let needle = self.filter.read(cx).value().trim().to_owned();
        match filter::build(&self.settings, &needle, self.scope.clone()) {
            Ok(f) => {
                self.filter_error = None;
                // kaged's search matches what this window lists: proxy traffic only.
                let server = self.all_history.then(|| ServerQuery {
                    q: combine(&format!("{} origin:proxy", self.settings.query()), &needle),
                    opts: self.settings.text_opts(),
                    scope_in: self.settings.in_scope,
                    scope_rev: if self.settings.in_scope {
                        self.scope_rev
                    } else {
                        0
                    },
                    since: None,
                });
                let rhai_on = self.rhai_filter.read(cx).applied().is_some();
                let active = filter_active(&self.settings, &needle, rhai_on);
                self.pane.update(cx, |p, cx| {
                    p.set_filtered(active, cx);
                    p.set_filter(f.and_gate(|r| r.o == "proxy"), cx);
                    p.set_server(server, cx);
                });
            }
            Err(e) => self.filter_error = Some(e),
        }
        cx.notify();
    }

    /// Clears text, Rhai, and panel filters so every captured proxy row is visible.
    fn clear_history_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        fill(&self.filter, "", window, cx);
        self.filter_debounce.cancel();
        self.settings.mime = [true; 9];
        self.settings.status = [true; 4];
        self.settings.in_scope = false;
        self.settings.hide_empty = false;
        self.settings.params_only = false;
        self.settings.show_only = false;
        self.settings.hide = false;
        self.settings.negative = false;
        self.rhai_filter.update(cx, |r, cx| r.clear(window, cx));
        self.push_rhai(window, cx);
        self.apply_filter(cx);
        self.persist_filter(cx);
    }

    /// The project scope changed.
    pub(super) fn set_scope(&mut self, scope: &ScopeInfo, cx: &mut Context<Self>) {
        self.scope = ScopeRules::parse(&ScopeFile {
            include: scope.include.clone(),
            exclude: scope.exclude.clone(),
            ..ScopeFile::default()
        })
        .ok()
        .map(Rc::new);
        self.scope_rev = self.scope_rev.wrapping_add(1);
        self.apply_filter(cx);
    }

    /// Sends the applied Rhai script to the history pane (none when no script is applied).
    fn push_rhai(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let source = self.rhai_filter.read(cx).applied();
        self.pane.update(cx, |p, cx| p.set_rhai(source, window, cx));
        cx.notify();
    }

    /// Persists the filter settings (global, like Burp's).
    fn persist_filter(&mut self, cx: &mut Context<Self>) {
        cx.emit(ToolEvent::HistoryFilter(self.settings.clone()));
    }

    /// Takes intercept rules and history filter settings another Proxy window changed: the
    /// rules panel and filter controls show them, and nothing is emitted back. kaged already
    /// holds the rules (intercept is per daemon session), so none are re-sent.
    pub(super) fn apply_prefs(
        &mut self,
        intercept: &InterceptPrefs,
        filter: &FilterSettings,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.intercept = intercept.clone();
        self.icpt_sources = hold_sources(intercept, &self.default_browser);
        self.fill_rules(window, cx);
        self.settings = filter.clone();
        // `fill` emits no Change, so the extension subscriptions do not persist these back.
        fill(
            &self.show_only_ext,
            filter.show_only_ext.clone(),
            window,
            cx,
        );
        fill(&self.hide_ext, filter.hide_ext.clone(), window, cx);
        self.apply_filter(cx);
    }

    /// Syncs open table columns with global [`ViewPrefs`] (e.g. after Reset preferences).
    pub(super) fn sync_view_prefs(&mut self, cx: &mut Context<Self>) {
        self.pane.update(cx, |p, cx| p.sync_columns(cx));
    }

    /// Flips one filter setting and re-applies.
    fn set_filter(&mut self, f: impl FnOnce(&mut FilterSettings), cx: &mut Context<Self>) {
        f(&mut self.settings);
        self.apply_filter(cx);
        self.persist_filter(cx);
    }

    /// Loads filter preset `name`: its settings and search text.
    fn load_preset(&mut self, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(preset) = cx
            .global::<ViewPrefs>()
            .filter_presets
            .iter()
            .find(|p| p.name == name)
            .cloned()
        else {
            return;
        };
        self.settings = preset.settings;
        fill(
            &self.show_only_ext,
            self.settings.show_only_ext.clone(),
            window,
            cx,
        );
        fill(&self.hide_ext, self.settings.hide_ext.clone(), window, cx);
        fill(&self.filter, preset.search, window, cx);
        fill(&self.preset_name, preset.name.clone(), window, cx);
        self.preset = Some(preset.name);
        self.apply_filter(cx);
        self.persist_filter(cx);
    }

    /// "Save current as": the filter settings and search text under the typed name (an
    /// existing preset of that name is replaced).
    fn save_preset(&mut self, cx: &mut Context<Self>) {
        let name = self.preset_name.read(cx).value().trim().to_owned();
        if name.is_empty() {
            self.filter_error = Some("Name the preset first".into());
            cx.notify();
            return;
        }
        self.apply_filter(cx);
        let preset = FilterPreset {
            name: name.clone(),
            settings: self.settings.clone(),
            search: self.filter.read(cx).value().trim().to_owned(),
        };
        cx.update_global::<ViewPrefs, _>(|v, _| {
            preferences::upsert_named(&mut v.filter_presets, preset, |p| &p.name)
        });
        self.preset = Some(name);
        cx.emit(ToolEvent::ViewPrefs);
        cx.notify();
    }

    fn delete_preset(&mut self, cx: &mut Context<Self>) {
        let Some(name) = self.preset.take() else {
            return;
        };
        cx.update_global::<ViewPrefs, _>(|v, _| v.filter_presets.retain(|p| p.name != name));
        cx.emit(ToolEvent::ViewPrefs);
        cx.notify();
    }

    /// The Presets menu, name input and Save of the filter panel.
    fn presets_section(&self, cx: &Context<Self>) -> Div {
        let names: Vec<String> = cx
            .global::<ViewPrefs>()
            .filter_presets
            .iter()
            .map(|p| p.name.clone())
            .collect();
        let view = cx.weak_entity();
        let loaded = self.preset.clone();
        let menu = widgets::button("filter-presets", "Presets", cx)
            .ghost()
            .dropdown_caret(true)
            .disabled(names.is_empty() && loaded.is_none())
            .dropdown_menu(move |mut menu, _, _| {
                for name in &names {
                    let (view, name) = (view.clone(), name.clone());
                    menu = menu.item(
                        PopupMenuItem::new(name.clone())
                            .checked(loaded.as_deref() == Some(name.as_str()))
                            .on_click(move |_, window, cx| {
                                let _ = view.update(cx, |v, cx| v.load_preset(&name, window, cx));
                            }),
                    );
                }
                if let Some(name) = &loaded {
                    let view = view.clone();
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
        v_flex()
            .gap_2()
            .child(div().font_weight(FontWeight::SEMIBOLD).child("Presets"))
            .child(menu)
            .child(
                h_flex()
                    .gap_2()
                    .child(div().w(px(140.)).child(widgets::input(
                        &self.preset_name,
                        "Preset name",
                        cx,
                    )))
                    .child(
                        widgets::button("filter-preset-save", "Save current as", cx)
                            .on_click(cx.listener(|view, _, _, cx| view.save_preset(cx))),
                    ),
            )
    }

    fn reset_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.settings = FilterSettings::default();
        fill(
            &self.show_only_ext,
            self.settings.show_only_ext.clone(),
            window,
            cx,
        );
        fill(&self.hide_ext, self.settings.hide_ext.clone(), window, cx);
        self.apply_filter(cx);
        self.persist_filter(cx);
        self.push_rhai(window, cx);
    }

    /// Shows tab `i` (Intercept, HTTP history, …).
    pub(super) fn show_tab(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.tab = i.min(TABS.len() - 1);
        match self.tab {
            WEBSOCKETS => self.refresh_sockets(window, cx),
            MATCH_REPLACE => {
                let selected = self.pane.read(cx).selection(cx).map(|(id, _)| id);
                self.match_replace
                    .update(cx, |m, cx| m.suggest_exchange(selected, window, cx));
            }
            _ => (),
        }
        cx.notify();
    }

    /// Shows Intercept.
    pub(super) fn show_intercept(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.show_tab(INTERCEPT, window, cx);
    }

    /// Shows HTTP history with exchange `id` selected; false when it is not listed.
    pub(super) fn reveal(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) -> bool {
        self.show_tab(HISTORY, window, cx);
        self.pane.update(cx, |p, cx| p.reveal(id, cx))
    }

    /// Shows WebSockets history listing event streams, with stream exchange `id` selected.
    pub(super) fn open_event_stream(
        &mut self,
        id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.ws_kind = 1;
        self.ws_live_only = false;
        fill(&self.ws_socket_filter, "", window, cx);
        self.ws_filter_debounce.cancel();
        self.ws_dir = 0;
        self.ws_type = 0;
        self.reset_sockets();
        self.show_tab(WEBSOCKETS, window, cx);
        self.select_socket(id.to_owned(), window, cx);
    }

    /// Shows HTTP history filtered by `text` (the palette's hosts).
    pub(super) fn filter_text(&mut self, text: &str, window: &mut Window, cx: &mut Context<Self>) {
        fill(&self.filter, text.to_owned(), window, cx);
        self.show_tab(HISTORY, window, cx);
        self.apply_filter(cx);
    }

    /// Turns Intercept on or off (palette, status bar).
    pub(super) fn set_intercept(&mut self, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.toggle_intercept(on, window, cx);
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.adopt_settings = true;
        self.pane.update(cx, |p, cx| p.retry_server(cx));
        self.refresh_held(window, cx);
        self.refresh_profiles(window, cx);
        self.refresh_sockets(window, cx);
        self.match_replace.update(cx, |v, cx| v.ready(window, cx));
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // The filter settings are global; only the search text goes.
        fill(&self.filter, "", window, cx);
        self.filter_debounce.cancel();
        self.filter_open = false;
        self.scope = None;
        // "All history" belongs to the project it searched.
        self.all_history = false;
        self.scope_rev = self.scope_rev.wrapping_add(1);
        self.rhai_filter.update(cx, |r, cx| r.clear(window, cx));
        self.apply_filter(cx);
        self.push_rhai(window, cx);
        self.pane.update(cx, |p, cx| p.clear(window, cx));
        // Intercept's rules and sources are global: only its runtime state goes.
        self.intercept_on = false;
        self.forward_mode = ForwardMode::Forward;
        self.drop_mode = DropMode::Drop;
        self.held.clear();
        self.held_item = None;
        self.held_original.clear();
        fill(&self.held_note, "", window, cx);
        self.icpt_task = None;
        self.icpt_queue.clear();
        self.held_list_task = None;
        self.held_load = None;
        self.held_send = None;
        self.icpt_error = None;
        self.icpt_error_fix = None;
        self.icpt_confirm_restart = None;
        self.icpt_debounce.cancel();
        self.profiles.clear();
        self.profiles_task = None;
        self.profile_start_task = None;
        self.profiles_debounce.cancel();
        self.held_editor
            .update(cx, |e, cx| e.set_text("", window, cx));
        self.update_held_table(cx);
        self.ws_filter_debounce.cancel();
        self.reset_sockets();
        self.ws_selected = None;
        self.ws_task = None;
        self.ws_detail_task = None;
        self.ws_close_task = None;
        self.ws_debounce.cancel();
        self.ws_detail
            .update(cx, |e, cx| e.set_value("", window, cx));
        self.ws_rhai.update(cx, |r, cx| r.clear(window, cx));
        self.ws_search_debounce.cancel();
        self.ws_pane = 1;
        self.clear_messages(window, cx);
        self.rebuild_ws(cx);
        self.match_replace.update(cx, |v, cx| v.reset(window, cx));
        cx.notify();
    }

    // MARK: Intercept

    pub(super) fn intercept_changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.icpt_debounce
            .schedule(window, cx, 200, |view: &mut Self, window, cx| {
                view.refresh_held(window, cx)
            });
    }

    fn refresh_held(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // From the read-write session: `meta.settings` is this session's intercept.
        self.held_list_task = Some(shared::request(
            window,
            cx,
            true,
            "icpt.ls",
            json!({}),
            |view: &mut Self, result: Result<HeldList, String>, window, cx| {
                view.held_list_task = None;
                match result {
                    Ok(list) => {
                        view.intercept_on = list.meta.settings.is_some();
                        // What the daemon holds wins once after connecting, e.g. after an app
                        // restart while intercept stayed on.
                        if std::mem::take(&mut view.adopt_settings)
                            && let Some(s) = &list.meta.settings
                        {
                            adopt_settings(&mut view.intercept, s);
                            if !view.intercept.sources.is_empty() {
                                view.icpt_sources =
                                    view.intercept.sources.iter().cloned().collect();
                            }
                            view.fill_rules(window, cx);
                        }
                        view.held = list.items;
                        cx.emit(ToolEvent::Intercept {
                            on: view.intercept_on,
                            held: view.held.len(),
                        });
                        view.update_held_table(cx);
                        let current = view.held_item.as_ref().map(|i| i.id);
                        if current.is_none_or(|id| view.held.iter().all(|h| h.id != id)) {
                            view.held_item = None;
                            view.held_original.clear();
                            match view.held.first().map(|h| h.id) {
                                Some(id) => view.select_held(id, false, window, cx),
                                None => {
                                    fill(&view.held_note, "", window, cx);
                                    view.held_editor
                                        .update(cx, |e, cx| e.set_text("", window, cx));
                                }
                            }
                        }
                    }
                    Err(e) => view.icpt_error = Some(e),
                }
            },
        ));
    }

    /// The daemon started, stopped, created or removed a browser profile.
    pub(super) fn profiles_changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.profiles_debounce
            .schedule(window, cx, 200, |view: &mut Self, window, cx| {
                view.refresh_profiles(window, cx)
            });
    }

    fn refresh_profiles(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // A failure keeps the old list; the Browser tool reports `browser.ls` errors.
        self.profiles_task = Some(shared::request(
            window,
            cx,
            false,
            "browser.ls",
            json!({}),
            |view: &mut Self, result: Result<Items<ProfileRow>, String>, _, cx| {
                view.profiles_task = None;
                if let Ok(list) = result {
                    view.profiles = list.items;
                    cx.notify();
                }
            },
        ));
    }

    /// Moves the "· default" marker; the current selection stays.
    pub(super) fn set_default_browser(&mut self, name: &str, cx: &mut Context<Self>) {
        self.default_browser = name.to_owned();
        cx.notify();
    }

    fn open_profile(
        &mut self,
        name: String,
        mode: WindowMode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut args = json!({"name": name});
        match mode {
            WindowMode::ProfileDefault => {}
            WindowMode::Headed => args["headed"] = json!(true),
            WindowMode::Headless => args["headless"] = json!(true),
        }
        self.run_profile_start(name, args, window, cx);
    }

    fn run_profile_start(
        &mut self,
        name: String,
        args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.icpt_error = None;
        self.icpt_error_fix = None;
        self.icpt_confirm_restart = None;
        self.profile_start_task = Some(shared::request(
            window,
            cx,
            true,
            "browser.start",
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.profile_start_task = None;
                match result {
                    Ok(started) => {
                        let win = match started["headless"].as_bool() {
                            Some(true) => " (headless)",
                            Some(false) => " (headed)",
                            None => "",
                        };
                        cx.emit(ToolEvent::Info(format!(
                            "Browser profile {name} running{win} (pid {})",
                            started["pid"]
                        )));
                        view.refresh_profiles(window, cx);
                    }
                    Err(e) => {
                        let restart_fix = matches!(
                            start_error_fix(&e, Some(&name)),
                            Some(StartErrorFix::RestartHeaded(_))
                        );
                        let msg = format!("Cannot open profile {name}: {e}");
                        if restart_fix {
                            view.icpt_error_fix = Some((name.clone(), msg.clone()));
                            view.refresh_profiles(window, cx);
                        }
                        view.icpt_error = Some(msg.clone());
                        cx.emit(ToolEvent::Error(msg));
                    }
                }
            },
        ));
        cx.notify();
    }

    fn open_browser_button(&self, cx: &Context<Self>) -> Div {
        let default = self.default_browser.clone();
        let mut others: Vec<ProfileRow> = self
            .profiles
            .iter()
            .filter(|p| p.name != default)
            .cloned()
            .collect();
        others.sort_by_key(|p| p.state != "running");
        let view = cx.weak_entity();
        // `OpenBrowser` starts no window on another machine.
        let host = remote_host(cx);
        let keys = by_os!("⌘⇧B", "Ctrl+Shift+B");
        let (label, tip) = match &host {
            Some(host) => (
                "Open headless",
                format!(
                    "Open browser profile {default} on {host} without a window, through its proxy  {keys}"
                ),
            ),
            None => (
                "Open headed",
                format!("Open browser profile {default} with a window through the proxy  {keys}"),
            ),
        };
        let here = host.is_none();
        let headed_label: SharedString = match host {
            Some(host) => format!("Open a window on {host}").into(),
            None => "Open headed".into(),
        };
        widgets::split_button(
            "open-browser",
            widgets::button("open-browser-headed", label, cx)
                .icon(IconName::Globe)
                .tooltip(tip)
                .on_click(dispatch(OpenBrowser)),
            false,
            "Browser launch options",
            false,
            move |mut menu, window, cx| {
                menu = menu
                    .when(here, |menu| {
                        menu.item(
                            PopupMenuItem::new(format!("Open headed ({default})"))
                                .on_click(dispatch(OpenBrowser)),
                        )
                    })
                    .item(
                        PopupMenuItem::new(format!("Open headless ({default})"))
                            .on_click(dispatch(OpenBrowserHeadless)),
                    );
                if !others.is_empty() {
                    menu = menu.separator();
                    if others.len() > 14 {
                        menu = menu.scrollable(true).max_h(px(360.));
                    }
                    for p in &others {
                        let label = profile_menu_label(p);
                        let name = p.name.clone();
                        let view_sub = view.clone();
                        let headed_label = headed_label.clone();
                        let sub = PopupMenu::build(window, cx, move |sub, _, _| {
                            let (v1, n1) = (view_sub.clone(), name.clone());
                            let (v2, n2) = (view_sub.clone(), name.clone());
                            sub.item(PopupMenuItem::new(headed_label.clone()).on_click(
                                move |_, window, cx| {
                                    let n = n1.clone();
                                    let _ = v1.update(cx, |v, cx| {
                                        v.open_profile(n, WindowMode::Headed, window, cx)
                                    });
                                },
                            ))
                            .item(
                                PopupMenuItem::new("Open headless").on_click(
                                    move |_, window, cx| {
                                        let n = n2.clone();
                                        let _ = v2.update(cx, |v, cx| {
                                            v.open_profile(n, WindowMode::Headless, window, cx)
                                        });
                                    },
                                ),
                            )
                        });
                        menu = menu.item(PopupMenuItem::submenu(label, sub));
                    }
                }
                let manage_view = view.clone();
                menu.separator()
                    .item(PopupMenuItem::new("Manage browser profiles…").on_click(
                        move |_, _, cx| {
                            let _ = manage_view
                                .update(cx, |_, cx| cx.emit(ToolEvent::Show(Tool::Browser)));
                        },
                    ))
            },
            cx,
        )
    }

    /// Checks or unchecks a Hold source; re-applies it at once while intercept is on.
    fn set_source(&mut self, tag: &str, window: &mut Window, cx: &mut Context<Self>) {
        toggle_source(&mut self.icpt_sources, tag);
        self.intercept.sources = self.icpt_sources.iter().cloned().collect();
        self.apply_settings(None, window, cx);
    }

    /// Persists the rules and, while intercept is on, re-sends them; then runs `then`.
    fn apply_settings(
        &mut self,
        then: Option<(&'static str, Value)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.emit(ToolEvent::InterceptSettings(Box::new(
            self.intercept.clone(),
        )));
        let mut calls = VecDeque::new();
        if self.intercept_on {
            calls.push_back(("icpt.on", icpt_args(&self.intercept, &self.icpt_sources)));
        }
        calls.extend(then);
        if !calls.is_empty() {
            self.icpt_calls(calls, window, cx);
        }
        cx.notify();
    }

    /// Turns a held phase on or off; the last one stays on.
    fn set_phase(&mut self, phase: usize, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        let mut p = self.intercept.clone();
        *[&mut p.requests, &mut p.responses, &mut p.websocket][phase] = on;
        if !(p.requests || p.responses || p.websocket) {
            cx.notify();
            return;
        }
        self.intercept = p;
        self.apply_settings(None, window, cx);
    }

    /// The selected rules tab's own matchers (`None`: the request rules apply).
    fn tab_custom(&self) -> Option<&InterceptRules> {
        match self.rules_tab {
            1 => self.intercept.response_rules.as_ref(),
            2 => self.intercept.ws_rules.as_ref(),
            _ => None,
        }
    }

    /// The matchers the selected rules tab applies.
    fn tab_rules(&self) -> InterceptRules {
        self.tab_custom()
            .cloned()
            .unwrap_or_else(|| self.intercept.request_rules())
    }

    /// Stores the selected tab's matchers (Responses and WebSockets become custom).
    fn set_tab_rules(&mut self, rules: InterceptRules) {
        match self.rules_tab {
            1 => self.intercept.response_rules = Some(rules),
            2 => self.intercept.ws_rules = Some(rules),
            _ => self.intercept.set_request_rules(rules),
        }
    }

    /// The WebSockets tab's direction: its own rules', else the request rules' (which they
    /// follow).
    fn ws_dir(&self) -> &str {
        self.intercept
            .ws_rules
            .as_ref()
            .map_or(self.intercept.ws_dir.as_str(), |r| r.ws_dir.as_str())
    }

    fn set_ws_dir(&mut self, dir: &str, window: &mut Window, cx: &mut Context<Self>) {
        match &mut self.intercept.ws_rules {
            Some(r) => dir.clone_into(&mut r.ws_dir),
            None => dir.clone_into(&mut self.intercept.ws_dir),
        }
        self.apply_settings(None, window, cx);
        cx.notify();
    }

    /// "Same as request rules" of the Responses or WebSockets tab.
    fn set_same_as_requests(&mut self, same: bool, window: &mut Window, cx: &mut Context<Self>) {
        let custom = (!same).then(|| self.intercept.request_rules());
        match self.rules_tab {
            1 => self.intercept.response_rules = custom,
            2 => self.intercept.ws_rules = custom,
            _ => return,
        }
        self.fill_rules(window, cx);
        self.apply_settings(None, window, cx);
    }

    /// Opens the Rhai dialog on the selected tab's filter.
    fn edit_intercept_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let source = Some(self.tab_rules().filter);
        self.intercept_rhai
            .update(cx, |r, cx| r.open_with(source, window, cx));
    }

    fn set_rules_tab(&mut self, tab: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.rules_tab = tab;
        self.icpt_error = None;
        self.fill_rules(window, cx);
        cx.notify();
    }

    /// Fills the rules panel from the selected tab's rules.
    fn fill_rules(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let r = self.tab_rules();
        let values = [
            (&self.icpt_hosts, r.hosts.join(", ")),
            (&self.icpt_skip, r.skip_hosts.join(", ")),
            (&self.icpt_methods, r.methods.join(", ")),
            (&self.icpt_url, r.url_regex.clone()),
            (&self.icpt_timeout, self.intercept.timeout_secs.to_string()),
        ];
        for (input, value) in values {
            fill(input, value, window, cx);
        }
    }

    /// The rules panel's Apply.
    fn apply_rules(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let value = |input: &Entity<InputState>| input.read(cx).value().trim().to_owned();
        let url_regex = value(&self.icpt_url);
        if let Err(e) = regex::Regex::new(&url_regex) {
            self.icpt_error = Some(format!("URL regex: {e}"));
            cx.notify();
            return;
        }
        let timeout = value(&self.icpt_timeout);
        let timeout_secs = if timeout.is_empty() {
            0
        } else if let Ok(t) = timeout.parse::<u64>() {
            t
        } else {
            self.icpt_error = Some("Timeout must be a whole number of seconds".into());
            cx.notify();
            return;
        };
        // kaged's limit (a year); larger values would not fit desktop.toml either.
        if timeout_secs > MAX_TIMEOUT_SECS {
            self.icpt_error = Some(format!(
                "Timeout must be at most {MAX_TIMEOUT_SECS} seconds"
            ));
            cx.notify();
            return;
        }
        self.icpt_error = None;
        self.intercept.timeout_secs = timeout_secs;
        // A tab that follows the request rules only takes the timeout.
        if self.rules_tab == 0 || self.tab_custom().is_some() {
            let lower = |v: Vec<String>| v.into_iter().map(|h| h.to_ascii_lowercase()).collect();
            let mut rules = self.tab_rules();
            rules.hosts = lower(list(&value(&self.icpt_hosts)));
            rules.skip_hosts = lower(list(&value(&self.icpt_skip)));
            rules.methods = list(&value(&self.icpt_methods))
                .into_iter()
                .map(|m| m.to_ascii_uppercase())
                .collect();
            rules.url_regex = url_regex;
            self.set_tab_rules(rules);
        }
        self.apply_settings(None, window, cx);
    }

    /// The rules panel's Reset: the selected tab's default rules (Responses and WebSockets
    /// follow the request rules again).
    fn reset_rules(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        clear_rules_tab(&mut self.intercept, self.rules_tab);
        self.icpt_error = None;
        self.fill_rules(window, cx);
        self.apply_settings(None, window, cx);
    }

    fn update_held_table(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .held
            .iter()
            .enumerate()
            .map(|(i, h)| {
                let ws = h.phase == "ws";
                GridRow::new(
                    i,
                    [
                        h.id.to_string(),
                        super::events::local_time(h.t, "%H:%M:%S"),
                        if ws { "WS" } else { "HTTP" }.to_owned(),
                        held_direction(h).to_owned(),
                        if ws { String::new() } else { h.m.clone() },
                        h.url.clone(),
                        if h.phase == "response" {
                            h.s.to_string()
                        } else {
                            String::new()
                        },
                        h.len.to_string(),
                        h.tag.clone(),
                        h.note.replace(['\r', '\n'], " "),
                    ],
                )
                .tone(widgets::highlight_color(&h.hl))
                .sort_key(HELD_TIME_COL, h.t)
            })
            .collect();
        let selected = self
            .held_item
            .as_ref()
            .and_then(|item| self.held.iter().position(|h| h.id == item.id));
        self.held_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
    }

    fn select_held(
        &mut self,
        id: u64,
        clear_error: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.held_item = Some(HeldItem {
            id,
            ..HeldItem::default()
        });
        self.held_load = Some(shared::request(
            window,
            cx,
            true,
            "icpt.get",
            json!({"id": id.to_string(), "reveal": true}),
            move |view: &mut Self, result: Result<HeldItem, String>, window, cx| {
                if view.held_item.as_ref().map(|i| i.id) != Some(id) {
                    return;
                }
                match result {
                    Ok(item) => {
                        let text = held_text(&item);
                        let origin = msg::origin(&item.url).to_owned();
                        // Only a request offers Send to Repeater/Intruder and Copy as.
                        let part = if matches!(item.phase.as_str(), "response" | "ws") {
                            Part::Resp
                        } else {
                            Part::Req
                        };
                        let (update_length, reencode) =
                            (view.intercept.update_length, view.intercept.reencode);
                        let encoding = (!item.encoding.is_empty() && item.phase != "ws")
                            .then(|| item.encoding.clone());
                        view.held_editor.update(cx, |e, cx| {
                            e.set_part(part);
                            e.set_frame_mode(item.phase == "ws", cx);
                            e.set_frame_binary(item.phase == "ws" && item.body_base64);
                            e.set_origin(Some(origin));
                            e.set_length_toggle(item.phase != "ws");
                            e.set_update_length(update_length);
                            e.set_reencode(reencode);
                            e.set_encoding_toggle(encoding);
                            e.set_text(&text, window, cx);
                        });
                        view.held_original = text;
                        fill(&view.held_note, item.note.clone(), window, cx);
                        view.held_item = Some(item);
                        if clear_error {
                            view.icpt_error = None;
                        }
                    }
                    Err(e) => {
                        // No placeholder: selecting the row again retries.
                        view.held_item = None;
                        view.icpt_error = Some(e);
                    }
                }
                view.update_held_table(cx);
            },
        ));
    }

    fn toggle_intercept(&mut self, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        let call = if on {
            self.refresh_profiles(window, cx);
            ("icpt.on", icpt_args(&self.intercept, &self.icpt_sources))
        } else {
            ("icpt.off", json!({}))
        };
        self.icpt_calls(VecDeque::from([call]), window, cx);
    }

    /// `icpt.fwd` arguments for held item `id`: the editor's edit when it is the loaded item,
    /// else unchanged.
    fn fwd_args(&self, id: u64, intercept_response: bool, cx: &App) -> Value {
        let loaded = self
            .held_item
            .as_ref()
            .filter(|i| i.id == id && !i.phase.is_empty());
        let mut args = match loaded {
            Some(item) => {
                let editor = self.held_editor.read(cx);
                let text = editor.text(cx);
                if text == self.held_original {
                    json!({"id": id.to_string()})
                } else {
                    forward_args(item, &text, editor.update_length(), editor.reencode())
                }
            }
            None => json!({"id": id.to_string()}),
        };
        if intercept_response {
            args["intercept_response"] = json!(true);
        }
        args
    }

    /// "Send to …" of held item `id`: the editor's text when it is the loaded item, else the
    /// held text.
    fn send_held(&mut self, id: u64, tool: Tool, window: &mut Window, cx: &mut Context<Self>) {
        let loaded = self
            .held_item
            .as_ref()
            .filter(|i| i.id == id && !i.phase.is_empty())
            .cloned();
        if let Some(item) = loaded {
            let text = self.held_editor.read(cx).text(cx);
            return emit_held(&item, text, tool, cx);
        }
        self.held_send = Some(shared::request(
            window,
            cx,
            true,
            "icpt.get",
            json!({"id": id.to_string(), "reveal": true}),
            move |view: &mut Self, result: Result<HeldItem, String>, _, cx| {
                view.held_send = None;
                match result {
                    Ok(item) => emit_held(&item, held_text(&item), tool, cx),
                    Err(e) => view.icpt_error = Some(e),
                }
            },
        ));
    }

    /// The loaded item's edited text and URL, for Copy as cURL and Copy URL.
    fn loaded_request(&self, cx: &App) -> Option<(String, String)> {
        let item = self.held_item.as_ref().filter(|i| !i.phase.is_empty())?;
        let text = self.held_editor.read(cx).text(cx);
        let url = if item.phase == "request" {
            msg::target_url(
                msg::origin(&item.url),
                text.lines().next().unwrap_or_default(),
            )
        } else {
            item.url.clone()
        };
        Some((text, url))
    }

    /// The Action ▾ menu of the loaded item.
    fn action_menu(&self, busy: bool, cx: &Context<Self>) -> impl IntoElement {
        let loaded = self.loaded().map(|(id, phase)| (id, phase == "request"));
        let view = cx.weak_entity();
        widgets::button("intercept-action", "Action", cx)
            .ghost()
            .child(Icon::new(IconName::ChevronDown).xsmall())
            .tooltip("Send the held item to another tool, or copy it")
            .disabled(busy || loaded.is_none())
            .dropdown_menu(move |menu, _, _| {
                let Some((id, request)) = loaded else {
                    return menu;
                };
                let send = |label: &'static str, tool: Tool, enabled: bool| {
                    let view = view.clone();
                    PopupMenuItem::new(label)
                        .disabled(!enabled)
                        .on_click(move |_, window, cx| {
                            let _ = view.update(cx, |v, cx| v.send_held(id, tool, window, cx));
                        })
                };
                let curl_view = view.clone();
                let url_view = view.clone();
                menu.item(send(
                    by_os!("Send to Repeater  ⌘R", "Send to Repeater  Ctrl+R"),
                    Tool::Repeater,
                    request,
                ))
                .item(send(
                    by_os!("Send to Intruder  ⌘I", "Send to Intruder  Ctrl+I"),
                    Tool::Intruder,
                    request,
                ))
                .item(send("Send to Decoder", Tool::Decoder, true))
                .item(send("Send to Comparer", Tool::Comparer, true))
                .separator()
                .item(
                    PopupMenuItem::new("Copy as cURL")
                        .disabled(!request)
                        .on_click(move |_, _, cx| {
                            let Some(view) = curl_view.upgrade() else {
                                return;
                            };
                            if let Some((text, url)) = view.read(cx).loaded_request(cx) {
                                let curl = msg::snippet(&text, &url, msg::Snippet::Curl, true);
                                cx.write_to_clipboard(ClipboardItem::new_string(curl));
                            }
                        }),
                )
                .item(PopupMenuItem::new("Copy URL").on_click(move |_, _, cx| {
                    let Some(view) = url_view.upgrade() else {
                        return;
                    };
                    if let Some((_, url)) = view.read(cx).loaded_request(cx) {
                        cx.write_to_clipboard(ClipboardItem::new_string(url));
                    }
                }))
            })
    }

    /// ⌘R / ⌘I in Intercept: the loaded request.
    fn send_loaded(&mut self, tool: Tool, window: &mut Window, cx: &mut Context<Self>) {
        if let Some((id, "request")) = self.loaded() {
            self.send_held(id, tool, window, cx);
        }
    }

    /// The loaded item's id and phase.
    fn loaded(&self) -> Option<(u64, &str)> {
        self.held_item
            .as_ref()
            .filter(|i| !i.phase.is_empty())
            .map(|i| (i.id, i.phase.as_str()))
    }

    /// Whether the Forward button can run its mode.
    fn can_forward(&self) -> bool {
        match self.forward_mode {
            ForwardMode::Forward => self.loaded().is_some(),
            ForwardMode::ForwardResponse => self.loaded().is_some_and(|(_, p)| p == "request"),
            ForwardMode::ForwardAll => !self.held.is_empty(),
        }
    }

    fn can_drop(&self) -> bool {
        match self.drop_mode {
            DropMode::Drop => self.loaded().is_some(),
            DropMode::DropAll => !self.held.is_empty(),
        }
    }

    /// The Forward button: runs the current mode.
    fn forward(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let loaded = self.loaded().map(|(id, _)| id);
        let calls = match (self.forward_mode, loaded) {
            (ForwardMode::ForwardAll, Some(id))
                if self.held_editor.read(cx).text(cx) != self.held_original =>
            {
                // The edit goes out first; everything else unchanged.
                VecDeque::from([
                    ("icpt.fwd", self.fwd_args(id, false, cx)),
                    ("icpt.fwd_all", json!({})),
                ])
            }
            (ForwardMode::ForwardAll, _) => VecDeque::from([("icpt.fwd_all", json!({}))]),
            (mode, Some(id)) => VecDeque::from([(
                "icpt.fwd",
                self.fwd_args(id, mode == ForwardMode::ForwardResponse, cx),
            )]),
            (_, None) => return,
        };
        self.icpt_calls(calls, window, cx);
    }

    /// The Drop button: runs the current mode.
    fn drop_held(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let call = match (self.drop_mode, self.loaded()) {
            (DropMode::DropAll, _) => ("icpt.drop_all", json!({})),
            (DropMode::Drop, Some((id, _))) => ("icpt.drop", json!({"id": id.to_string()})),
            (DropMode::Drop, None) => return,
        };
        self.icpt_calls(VecDeque::from([call]), window, cx);
    }

    /// A held row's context menu.
    fn row_action(
        &mut self,
        h: &Held,
        action: RowAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let call = match action {
            RowAction::Forward => ("icpt.fwd", self.fwd_args(h.id, false, cx)),
            RowAction::ForwardResponse => ("icpt.fwd", self.fwd_args(h.id, true, cx)),
            RowAction::Drop => ("icpt.drop", json!({"id": h.id.to_string()})),
            RowAction::SkipHost => {
                let host = hostname(&h.url);
                if !host.is_empty() {
                    // Responses and WebSockets with their own rules skip the host too.
                    let p = &mut self.intercept;
                    let custom = [p.response_rules.as_mut(), p.ws_rules.as_mut()];
                    let skip_lists = std::iter::once(&mut p.skip_hosts)
                        .chain(custom.into_iter().flatten().map(|r| &mut r.skip_hosts));
                    for skip in skip_lists {
                        if !skip.contains(&host) {
                            skip.push(host.clone());
                        }
                    }
                    self.fill_rules(window, cx);
                }
                let fwd = ("icpt.fwd", self.fwd_args(h.id, false, cx));
                self.apply_settings(Some(fwd), window, cx);
                return;
            }
        };
        self.icpt_calls(VecDeque::from([call]), window, cx);
    }

    /// Runs intercept calls in order after any in flight, stopping at the first error, then
    /// refreshes the held list. After a forward or drop the next held item is shown.
    /// Highlights or notes held item `id` (`icpt.annotate` with `args`), then refreshes.
    fn annotate_held(&mut self, id: u64, args: Value, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(h) = self.held.iter_mut().find(|h| h.id == id) {
            if let Some(hl) = args["hl"].as_str() {
                hl.clone_into(&mut h.hl);
            }
            if let Some(note) = args["note"].as_str() {
                note.clone_into(&mut h.note);
            }
        }
        self.update_held_table(cx);
        self.icpt_calls(VecDeque::from([("icpt.annotate", args)]), window, cx);
    }

    /// Selects held item `id` and puts the cursor in its note.
    fn edit_held_note(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
        if self.held_item.as_ref().map(|i| i.id) != Some(id) {
            self.select_held(id, true, window, cx);
        }
        self.held_note.update(cx, |s, cx| s.focus(window, cx));
    }

    fn icpt_calls(
        &mut self,
        calls: VecDeque<(&'static str, Value)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.icpt_queue.extend(calls);
        if self.icpt_task.is_none() {
            self.icpt_next(window, cx);
        }
        cx.notify();
    }

    fn icpt_next(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((f, args)) = self.icpt_queue.pop_front() else {
            self.refresh_held(window, cx);
            return;
        };
        self.icpt_error = None;
        self.icpt_task = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.icpt_task = None;
                match result {
                    Ok(_) => view.icpt_next(window, cx),
                    Err(e) => {
                        view.icpt_queue.clear();
                        view.icpt_error = Some(e);
                        view.refresh_held(window, cx);
                    }
                }
            },
        ));
    }

    /// The selected held message's note input (a WebSocket message has none).
    fn held_note_strip(&self, cx: &Context<Self>) -> Div {
        let item = self.held_item.as_ref().filter(|i| !i.phase.is_empty());
        let ws = item.is_some_and(|i| i.phase == "ws");
        let input = widgets::input(&self.held_note, "Note", cx).disabled(item.is_none() || ws);
        widgets::toolbar(cx)
            .border_b_1()
            .border_color(cx.theme().border)
            .child(widgets::label("Note", cx))
            .child(
                div()
                    .id("held-note")
                    .flex_1()
                    .min_w_0()
                    .when(ws, |d| {
                        d.tooltip(|window, cx| {
                            Tooltip::new(
                                "A held WebSocket message has no exchange of its own: note its connection in WebSockets history",
                            )
                            .build(window, cx)
                        })
                    })
                    .child(input),
            )
    }

    /// The Hold dropdown: which traffic sources Intercept holds.
    fn sources_menu(&self, busy: bool, cx: &Context<Self>) -> impl IntoElement {
        let selected = &self.icpt_sources;
        let all = selected.contains(ALL_PROFILES);
        // (label, tag, checked); running profiles first, then `browser.ls` order.
        let mut running: Vec<&ProfileRow> = self.profiles.iter().collect();
        running.sort_by_key(|p| p.state != "running");
        let mut profiles: Vec<(String, String, bool)> = running
            .into_iter()
            .map(|p| {
                let mut label = p.name.clone();
                if p.state == "running" {
                    label.push_str(" · running");
                }
                if p.name == self.default_browser {
                    label.push_str(" · default");
                }
                let tag = profile_tag(&p.name);
                let checked = all || selected.contains(&tag);
                (label, tag, checked)
            })
            .collect();
        // Selected profiles the daemon no longer lists, so they can still be unchecked.
        profiles.extend(
            selected
                .iter()
                .filter(|t| t.as_str() != ALL_PROFILES)
                .filter_map(|t| t.strip_prefix("profile-").map(|name| (t, name)))
                .filter(|(_, name)| self.profiles.iter().all(|p| p.name != *name))
                .map(|(t, name)| (format!("{name} · not found"), t.clone(), true)),
        );
        let untagged = selected.contains("");
        let view = cx.weak_entity();
        let item = move |label: SharedString, tag: String, checked: bool| {
            let view = view.clone();
            PopupMenuItem::new(label)
                .checked(checked)
                .on_click(move |_, window, cx| {
                    let _ = view.update(cx, |v, cx| v.set_source(&tag, window, cx));
                })
        };
        widgets::button("intercept-sources", sources_label(selected), cx)
            .ghost()
            .bg(widgets::metrics(cx).input_bg)
            .border_1()
            .border_color(cx.theme().input)
            .child(Icon::new(IconName::ChevronDown).xsmall())
            .tooltip("Traffic sources Intercept holds")
            .disabled(busy)
            .dropdown_menu(move |mut menu, _, _| {
                if profiles.len() + 2 > 16 {
                    menu = menu.scrollable(true).max_h(px(360.));
                }
                menu = menu
                    .item(item(
                        "All browser profiles (agents too)".into(),
                        ALL_PROFILES.to_owned(),
                        all,
                    ))
                    .separator();
                if profiles.is_empty() {
                    menu = menu.item(PopupMenuItem::new("No browser profiles yet").disabled(true));
                }
                for (label, tag, checked) in &profiles {
                    menu = menu.item(item(label.clone().into(), tag.clone(), *checked));
                }
                menu.separator().item(item(
                    "Untagged traffic (curl, other browsers)".into(),
                    String::new(),
                    untagged,
                ))
            })
    }

    /// The Forward ▾ split button; a menu entry switches what a click does.
    fn forward_button(&self, busy: bool, cx: &Context<Self>) -> Div {
        let current = self.forward_mode;
        let view = cx.weak_entity();
        widgets::split_button(
            "intercept-forward",
            widgets::button("intercept-forward-run", current.button_label(), cx)
                .primary()
                .disabled(busy || !self.can_forward())
                .on_click(cx.listener(|view, _, window, cx| view.forward(window, cx))),
            true,
            "Forward mode",
            busy,
            move |mut menu, _, _| {
                for mode in ForwardMode::ALL {
                    let view = view.clone();
                    menu = menu.item(
                        PopupMenuItem::new(mode.menu_label())
                            .checked(mode == current)
                            .on_click(move |_, _, cx| {
                                let _ = view.update(cx, |v, cx| {
                                    v.forward_mode = mode;
                                    cx.notify();
                                });
                            }),
                    );
                }
                menu
            },
            cx,
        )
    }

    /// The Drop ▾ split button.
    fn drop_button(&self, busy: bool, cx: &Context<Self>) -> Div {
        let current = self.drop_mode;
        let view = cx.weak_entity();
        widgets::split_button(
            "intercept-drop",
            widgets::button("intercept-drop-run", current.label(), cx)
                .tooltip("Not passed on; history keeps it, marked as dropped")
                .disabled(busy || !self.can_drop())
                .on_click(cx.listener(|view, _, window, cx| view.drop_held(window, cx))),
            false,
            "Drop mode",
            false,
            move |mut menu, _, _| {
                for mode in DropMode::ALL {
                    let view = view.clone();
                    menu = menu.item(
                        PopupMenuItem::new(mode.label())
                            .checked(mode == current)
                            .on_click(move |_, _, cx| {
                                let _ = view.update(cx, |v, cx| {
                                    v.drop_mode = mode;
                                    cx.notify();
                                });
                            }),
                    );
                }
                menu
            },
            cx,
        )
    }

    /// Intercept's rules: scope, hosts, methods, URL regex, Rhai filter, timeout.
    fn icpt_rules_panel(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let row = |label: &'static str, input: &Entity<InputState>, name: &'static str| {
            h_flex()
                .gap_2()
                .flex_1()
                .min_w(px(320.))
                .child(
                    div()
                        .w(px(150.))
                        .flex_none()
                        .child(widgets::label(label, cx)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(widgets::input(input, name, cx)),
                )
        };
        let tabs: Vec<SharedString> = ["Requests", "Responses", "WebSockets"]
            .map(SharedString::from)
            .into();
        let follows = self.rules_tab > 0 && self.tab_custom().is_none();
        let rules = self.tab_rules();
        let filter = if rules.filter.trim().is_empty() {
            "None".to_owned()
        } else {
            rhai_filter::one_line(&rules.filter)
        };
        v_flex()
            .flex_none()
            .gap_2()
            .p_3()
            .bg(t.secondary)
            .border_b_1()
            .border_color(t.border)
            .child(widgets::tabs(
                "icpt-rules-tab",
                &tabs,
                self.rules_tab,
                true,
                cx,
                |view: &mut Self, i, window, cx| view.set_rules_tab(i, window, cx),
            ))
            .when(self.rules_tab > 0, |el| {
                el.child(
                    Checkbox::new("icpt-same-rules")
                        .label("Same as request rules")
                        .checked(follows)
                        .on_click(cx.listener(|view, on: &bool, window, cx| {
                            view.set_same_as_requests(*on, window, cx)
                        })),
                )
            })
            .when(self.rules_tab == 2, |el| {
                let selected = WS_HOLD_DIRS
                    .iter()
                    .position(|(_, v)| *v == self.ws_dir())
                    .unwrap_or(0);
                el.child(
                    h_flex()
                        .gap_2()
                        .child(
                            div()
                                .w(px(150.))
                                .flex_none()
                                .child(widgets::label("Direction", cx)),
                        )
                        .child(widgets::choice(
                            "icpt-ws-dir",
                            &["Both", "To server", "To client"],
                            selected,
                            cx,
                            |view: &mut Self, i, window, cx| {
                                view.set_ws_dir(WS_HOLD_DIRS[i].1, window, cx)
                            },
                        )),
                )
            })
            .when(!follows, |el| {
                el.child(
                    Checkbox::new("icpt-in-scope")
                        .label("Only in-scope items")
                        .checked(rules.in_scope_only)
                        .on_click(cx.listener(|view, on: &bool, window, cx| {
                            let mut rules = view.tab_rules();
                            rules.in_scope_only = *on;
                            view.set_tab_rules(rules);
                            view.apply_settings(None, window, cx);
                        })),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .gap_x_6()
                        .gap_y_2()
                        .child(row("Only hosts", &self.icpt_hosts, "Only these hosts"))
                        .child(row("Skip hosts", &self.icpt_skip, "Never these hosts")),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .gap_x_6()
                        .gap_y_2()
                        .child(row("Methods", &self.icpt_methods, "Only these methods"))
                        .child(row("URL regex", &self.icpt_url, "Only URLs matching")),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            div()
                                .w(px(150.))
                                .flex_none()
                                .child(widgets::label("Rhai filter", cx)),
                        )
                        .child(
                            div()
                                .id("icpt-filter-summary")
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .child(filter)
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.edit_intercept_filter(window, cx)
                                })),
                        )
                        .child(
                            widgets::button("icpt-filter-edit", "Edit…", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.edit_intercept_filter(window, cx)
                                })),
                        ),
                )
            })
            .child(h_flex().flex_wrap().gap_x_6().gap_y_2().child(row(
                "Timeout (s, 0 = until released)",
                &self.icpt_timeout,
                "Timeout in seconds",
            )))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button("icpt-rules-apply", "Apply", cx)
                            .primary()
                            .on_click(
                                cx.listener(|view, _, window, cx| view.apply_rules(window, cx)),
                            ),
                    )
                    .child(
                        widgets::button("icpt-rules-reset", "Reset", cx).on_click(
                            cx.listener(|view, _, window, cx| view.reset_rules(window, cx)),
                        ),
                    ),
            )
    }

    fn intercept(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = widgets::metrics(cx);
        let busy = self.icpt_task.is_some();
        let on = self.intercept_on;
        let p = &self.intercept;
        let phase = |id: &'static str, label: &'static str, checked: bool| {
            Toggle::new(id)
                .label(label)
                .checked(checked)
                .h(m.control)
                .px_2()
                .text_size(px(widgets::ui_size(cx)))
                .tooltip(format!("Hold {}", label.to_lowercase()))
                .when(checked, |el| {
                    el.bg(m.tab_active).text_color(t.accent_foreground)
                })
        };
        let phases = ToggleGroup::new("icpt-phases")
            .segmented()
            .outline()
            .small()
            .child(phase("icpt-requests", "Requests", p.requests))
            .child(phase("icpt-responses", "Responses", p.responses))
            .child(phase("icpt-ws", "WebSockets", p.websocket))
            .on_click(cx.listener(|view, next: &Vec<bool>, window, cx| {
                let cur = [
                    view.intercept.requests,
                    view.intercept.responses,
                    view.intercept.websocket,
                ];
                for (i, (&want, have)) in next.iter().zip(cur).enumerate() {
                    if want != have {
                        view.set_phase(i, want, window, cx);
                    }
                }
            }));
        v_flex()
            .size_full()
            .key_context("KageIntercept")
            .on_action(cx.listener(|view, _: &SendToRepeater, window, cx| {
                view.send_loaded(Tool::Repeater, window, cx)
            }))
            .on_action(cx.listener(|view, _: &SendToIntruder, window, cx| {
                view.send_loaded(Tool::Intruder, window, cx)
            }))
            .child(
                widgets::toolbar(cx)
                    .flex_wrap()
                    .py_1()
                    .child(
                        widgets::button(
                            "intercept-toggle",
                            if on {
                                "Intercept is on"
                            } else {
                                "Intercept is off"
                            },
                            cx,
                        )
                        .when(on, |b| b.primary())
                        .disabled(busy)
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.toggle_intercept(!on, window, cx)
                        })),
                    )
                    .child(self.forward_button(busy, cx))
                    .child(self.drop_button(busy, cx))
                    .child(self.action_menu(busy, cx))
                    .child(self.sources_menu(busy, cx))
                    .child(phases)
                    .child(
                        Button::new("icpt-rules")
                            .ghost()
                            .small()
                            .h(m.control)
                            .icon(IconName::Settings2)
                            .selected(self.icpt_rules_open)
                            .when(self.icpt_rules_open, |b| {
                                b.bg(m.tab_active)
                                    .border_1()
                                    .border_color(m.tab_active_border)
                                    .text_color(t.accent_foreground)
                            })
                            .accessibility_label("Intercept rules")
                            .tooltip("Intercept rules")
                            .child(
                                div()
                                    .max_w(px(320.))
                                    .truncate()
                                    .text_size(px(widgets::ui_size(cx)))
                                    .child(rules_summary(p)),
                            )
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.icpt_rules_open = !view.icpt_rules_open;
                                cx.notify();
                            })),
                    )
                    .child(div().flex_1())
                    .child(widgets::label(format!("{} held", self.held.len()), cx))
                    .child(self.open_browser_button(cx)),
            )
            .when(self.icpt_rules_open, |el| el.child(self.icpt_rules_panel(cx)))
            .when_some(self.icpt_error.clone(), |el, e| {
                let restart_name = self
                    .icpt_error_fix
                    .as_ref()
                    .filter(|(_, msg)| msg == &e)
                    .map(|(name, _)| name.clone());
                el.child(
                    h_flex()
                        .flex_none()
                        .gap_2()
                        .items_center()
                        .pr_2()
                        .child(div().flex_1().min_w_0().child(widgets::banner(e, t.danger)))
                        .when_some(restart_name, |row, name| {
                            row.child(
                                widgets::button("icpt-restart-headed", "Restart headed", cx)
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        view.icpt_error = None;
                                        view.icpt_error_fix = None;
                                        let known = view.profiles.iter().any(|p| p.name == name);
                                        view.icpt_confirm_restart = Some(name.clone());
                                        if !known {
                                            view.refresh_profiles(window, cx);
                                        }
                                        cx.notify();
                                    })),
                            )
                        }),
                )
            })
            .when_some(self.icpt_confirm_restart.clone(), |el, name| {
                let recording = self
                    .profiles
                    .iter()
                    .find(|p| p.name == name)
                    .map(|p| p.recording);
                let busy = self.profile_start_task.is_some();
                el.child(
                    v_flex()
                        .flex_none()
                        .gap_2()
                        .mx_3()
                        .my_2()
                        .p_3()
                        .rounded(t.radius)
                        .border_1()
                        .border_color(t.warning.alpha(0.6))
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(format!("Restart \u{201c}{name}\u{201d} headed?")),
                        )
                        .child(
                            div()
                                .text_color(t.muted_foreground)
                                .child(restart_warning(recording)),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .child(
                                    widgets::button("icpt-restart-cancel", "Cancel", cx).on_click(
                                        cx.listener(|view, _, _, cx| {
                                            view.icpt_confirm_restart = None;
                                            cx.notify();
                                        }),
                                    ),
                                )
                                .child(
                                    widgets::button("icpt-restart-confirm", "Restart", cx)
                                        .danger()
                                        .disabled(busy)
                                        .on_click(cx.listener(move |view, _, window, cx| {
                                            view.run_profile_start(
                                                name.clone(),
                                                json!({"name": name, "headed": true, "restart": true}),
                                                window,
                                                cx,
                                            )
                                        })),
                                ),
                        ),
                )
            })
            .child(
                div().flex_1().min_h_0().child(
                    h_resizable("intercept-split")
                        .child(
                            resizable_panel()
                                .size(px(420.))
                                .size_range(px(200.)..px(900.))
                                .child(if self.held.is_empty() {
                                    widgets::empty(
                                        if on { "Nothing held" } else { "Intercept is off" },
                                        if on {
                                            "Requests sent through the proxy wait here until you forward or drop them."
                                        } else {
                                            "Turn intercept on to hold traffic of the sources chosen in Hold for review before it is sent."
                                        },
                                        cx,
                                    )
                                    .when(!on, |el| {
                                        el.child(
                                            widgets::button(
                                                "intercept-empty-on",
                                                "Turn intercept on",
                                                cx,
                                            )
                                            .primary()
                                            .disabled(busy)
                                            .on_click(cx.listener(|view, _, window, cx| {
                                                view.toggle_intercept(true, window, cx)
                                            })),
                                        )
                                    })
                                    .into_any_element()
                                } else {
                                    grid::table(&self.held_table, cx)
                                        .accessibility_label("Held messages")
                                        .into_any_element()
                                }),
                        )
                        .child(
                            resizable_panel().child(
                                v_flex()
                                    .size_full()
                                    .border_l_1()
                                    .border_color(t.border)
                                    .child(self.held_note_strip(cx))
                                    .child(div().flex_1().min_h_0().child(self.held_editor.clone())),
                            ),
                        ),
                ),
            )
            .child(self.intercept_rhai.clone())
    }

    // MARK: HTTP history

    fn history(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let pane = self.pane.read(cx);
        let count = pane.count(cx);
        let rhai = pane.rhai_status();
        let applied = self.rhai_filter.read(cx).applied();
        let s = &self.settings;
        v_flex()
            .size_full()
            .relative()
            .child(
                widgets::toolbar(cx)
                    .child(
                        Button::new("filter-toggle")
                            .ghost()
                            .small()
                            .h(widgets::metrics(cx).control)
                            .icon(IconName::Settings2)
                            .selected(self.filter_open)
                            .when(self.filter_open, |b| {
                                let m = widgets::metrics(cx);
                                b.bg(m.tab_active)
                                    .border_1()
                                    .border_color(m.tab_active_border)
                                    .text_color(t.accent_foreground)
                            })
                            .accessibility_label("Filter settings")
                            .tooltip("Filter settings")
                            .child(
                                div()
                                    .max_w(px(360.))
                                    .truncate()
                                    .text_size(px(widgets::ui_size(cx)))
                                    .child(s.summary()),
                            )
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.filter_open = !view.filter_open;
                                cx.notify();
                            })),
                    )
                    .child(div().flex_1().min_w_0().child(
                        widgets::input(&self.filter, "Filter HTTP history", cx).cleanable(true),
                    ))
                    .child(widgets::help("filter-help", &filter::QUERY_HELP))
                    .child(
                        Checkbox::new("history-all")
                            .label("All history")
                            .checked(self.all_history)
                            .tooltip("Search every exchange in the project through kaged (a snapshot: new traffic is not added)")
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                view.all_history = *on;
                                view.apply_filter(cx);
                            })),
                    )
                    .child(
                        widgets::toggle("filter-rhai", applied.is_some(), cx)
                            .label("Rhai")
                            .tooltip("Edit the Rhai filter kaged runs over each exchange")
                            .on_click(cx.listener(|view, _: &bool, window, cx| {
                                view.rhai_filter.update(cx, |r, cx| r.open(window, cx))
                            })),
                    )
                    .child(
                        widgets::toggle("filter-regex", s.regex, cx)
                            .label(".*")
                            .tooltip("Regex")
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                view.set_filter(|s| s.regex = *on, cx)
                            })),
                    )
                    .child(
                        widgets::toggle("filter-case", s.case, cx)
                            .icon(IconName::CaseSensitive)
                            .tooltip("Case sensitive")
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                view.set_filter(|s| s.case = *on, cx)
                            })),
                    )
                    .child(
                        widgets::toggle("filter-negative", s.negative, cx)
                            .label("Not")
                            .tooltip("Negative search: hide matches")
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                view.set_filter(|s| s.negative = *on, cx)
                            })),
                    )
                    .child(widgets::label(count_label(count, rhai.as_ref()), cx)),
            )
            .when_some(self.filter_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .when_some(applied, |el, source| {
                let editor = self.rhai_filter.clone();
                el.children(rhai_notes(
                    &source,
                    rhai.as_ref(),
                    move |w, cx| editor.update(cx, |r, cx| r.open(w, cx)),
                    cx,
                ))
            })
            .when(self.filter_open, |el| el.child(self.filter_panel(cx)))
            .child(div().flex_1().min_h_0().child(self.pane.clone()))
            .child(self.rhai_filter.clone())
    }

    /// Burp's filter settings: request type, MIME type, status code, file extension.
    fn filter_panel(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let s = &self.settings;
        let section = |title: &'static str| {
            v_flex()
                .gap_1()
                .child(div().font_weight(FontWeight::SEMIBOLD).child(title))
        };
        let flag = |id: &'static str,
                    label: &'static str,
                    on: bool,
                    set: fn(&mut FilterSettings, bool)| {
            Checkbox::new(id).label(label).checked(on).on_click(
                cx.listener(move |view, on: &bool, _, cx| view.set_filter(|s| set(s, *on), cx)),
            )
        };
        h_flex()
            .flex_none()
            .flex_wrap()
            .items_start()
            .gap_6()
            .p_3()
            .bg(t.secondary)
            .border_b_1()
            .border_color(t.border)
            .child(
                section("Request type")
                    .child(flag(
                        "filter-scope",
                        "Show only in-scope items",
                        s.in_scope,
                        |s, on| s.in_scope = on,
                    ))
                    .child(flag(
                        "filter-empty",
                        "Hide items without responses",
                        s.hide_empty,
                        |s, on| s.hide_empty = on,
                    ))
                    .child(flag(
                        "filter-params",
                        "Show only parameterized requests",
                        s.params_only,
                        |s, on| s.params_only = on,
                    ))
                    .child(flag(
                        "history-filter-deep",
                        "Search headers and bodies (slower)",
                        s.deep,
                        |s, on| s.deep = on,
                    )),
            )
            .child(
                section("MIME type").children(kage_query::mime::MIMES.iter().enumerate().map(
                    |(i, (_, label))| {
                        Checkbox::new(("mime", i))
                            .label(*label)
                            .checked(s.mime[i])
                            .on_click(cx.listener(move |view, on: &bool, _, cx| {
                                view.set_filter(|s| s.mime[i] = *on, cx)
                            }))
                    },
                )),
            )
            .child(
                section("Status code").children(STATUSES.iter().enumerate().map(
                    |(i, (label, _))| {
                        let meaning =
                            ["success", "redirection", "request error", "server error"][i];
                        Checkbox::new(("status", i))
                            .label(format!("{label} [{meaning}]"))
                            .checked(s.status[i])
                            .on_click(cx.listener(move |view, on: &bool, _, cx| {
                                view.set_filter(|s| s.status[i] = *on, cx)
                            }))
                    },
                )),
            )
            .child(
                section("File extension")
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().w_32().child(flag(
                                "filter-show-only",
                                "Show only:",
                                s.show_only,
                                |s, on| s.show_only = on,
                            )))
                            .child(div().w(px(160.)).child(widgets::input(
                                &self.show_only_ext,
                                "Extensions to show",
                                cx,
                            ))),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().w_32().child(flag(
                                "filter-hide",
                                "Hide:",
                                s.hide,
                                |s, on| s.hide = on,
                            )))
                            .child(div().w(px(160.)).child(widgets::input(
                                &self.hide_ext,
                                "Extensions to hide",
                                cx,
                            ))),
                    ),
            )
            .child(
                v_flex()
                    .gap_2()
                    .child(widgets::button("filter-show-all", "Show all", cx).on_click(
                        cx.listener(|view, _, _, cx| {
                            view.set_filter(
                                |s| {
                                    s.mime = [true; 9];
                                    s.status = [true; 4];
                                    s.in_scope = false;
                                    s.hide_empty = false;
                                    s.params_only = false;
                                    s.show_only = false;
                                    s.hide = false;
                                },
                                cx,
                            )
                        }),
                    ))
                    .child(
                        widgets::button("filter-defaults", "Reset defaults", cx).on_click(
                            cx.listener(|view, _, window, cx| view.reset_filter(window, cx)),
                        ),
                    ),
            )
            .child(self.presets_section(cx))
    }

    // MARK: WebSockets history

    /// `ws.ls --all` arguments of the socket list's filters.
    fn socket_args(&self, cursor: Option<&str>, cx: &App) -> Value {
        let mut args = json!({"all": true, "limit": WS_SOCKETS_PER_PAGE});
        let url = self.ws_socket_filter.read(cx).value().trim().to_owned();
        if !url.is_empty() {
            args["url"] = json!(url);
        }
        if self.ws_live_only {
            args["live"] = json!(true);
        }
        args["kind"] = json!(WS_KIND_ARGS[self.ws_kind]);
        if let Some(c) = cursor {
            args["cursor"] = json!(c);
        }
        args
    }

    /// Drops loaded socket pages when socket-list filters or project change.
    fn reset_sockets(&mut self) {
        self.ws_sockets.clear();
        self.ws_socket_next = None;
        self.ws_sockets_more_task = None;
        self.ws_sockets_args = None;
    }

    /// Reads the newest page of sockets again (older pages loaded stay when filters match).
    fn refresh_sockets(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let args = self.socket_args(None, cx);
        self.ws_task = Some(shared::request(
            window,
            cx,
            false,
            "ws.ls",
            args.clone(),
            move |view: &mut Self, result: Result<SocketPage, String>, _, cx| {
                view.ws_task = None;
                // Filters changed meanwhile: a newer call follows.
                if view.socket_args(None, cx) != args {
                    return;
                }
                match result {
                    Ok(page) => {
                        let merge = should_merge_sockets(
                            view.ws_sockets_args.as_ref(),
                            &args,
                            view.ws_live_only,
                            view.ws_sockets.len(),
                        );
                        let old = std::mem::take(&mut view.ws_sockets);
                        view.ws_sockets = if merge {
                            merge_sockets(old, page.items)
                        } else {
                            view.ws_socket_next = page.meta.next;
                            page.items
                        };
                        view.ws_sockets_args = Some(args);
                        view.ws_error = None;
                    }
                    Err(e) => view.ws_error = Some(e),
                }
                view.rebuild_ws(cx);
            },
        ));
    }

    /// "Load more sockets": the page after the oldest loaded.
    fn load_more_sockets(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(cursor) = self.ws_socket_next.clone() else {
            return;
        };
        if self.ws_sockets_more_task.is_some() {
            return;
        }
        let args = self.socket_args(Some(&cursor), cx);
        self.ws_sockets_more_task = Some(shared::request(
            window,
            cx,
            false,
            "ws.ls",
            args,
            move |view: &mut Self, result: Result<SocketPage, String>, _, cx| {
                view.ws_sockets_more_task = None;
                if view.ws_socket_next.as_deref() != Some(cursor.as_str()) {
                    return;
                }
                match result {
                    Ok(page) => {
                        let seen: HashSet<String> =
                            view.ws_sockets.iter().map(|s| s.x.clone()).collect();
                        view.ws_sockets
                            .extend(page.items.into_iter().filter(|s| !seen.contains(&s.x)));
                        view.ws_socket_next = page.meta.next;
                    }
                    Err(e) => view.ws_error = Some(e),
                }
                view.rebuild_ws(cx);
            },
        ));
        cx.notify();
    }

    /// The sockets grid over `ws_sockets` (keys index it).
    fn rebuild_ws(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .ws_sockets
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let live = match (s.live, s.owned) {
                    (true, true) => "● owned",
                    (true, false) => "✓",
                    _ => "",
                };
                GridRow::new(
                    i,
                    [
                        (i + 1).to_string(),
                        if s.kind == "sse" {
                            format!("[SSE] {}", s.url)
                        } else {
                            s.url.clone()
                        },
                        s.messages.to_string(),
                        live.to_owned(),
                        super::events::local_time(s.started, "%H:%M:%S %-d %b %Y"),
                    ],
                )
                .sort_key(SOCKET_STARTED_COL, s.started)
            })
            .collect();
        let selected = self
            .ws_selected
            .as_ref()
            .and_then(|id| self.ws_sockets.iter().position(|s| s.id() == id));
        self.ws_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    fn select_socket(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        self.ws_selected = Some(id.clone());
        self.ws_pane = 1;
        self.clear_messages(window, cx);
        self.load_messages(window, cx);
        self.ws_detail_task = Some(shared::request(
            window,
            cx,
            false,
            "history.show",
            json!({"id": id, "max": 65536}),
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                let text = match result {
                    Ok(v) => strip_fences(v["text"].as_str().unwrap_or_default()),
                    Err(e) => e,
                };
                view.ws_detail
                    .update(cx, |e, cx| e.set_value(text, window, cx));
            },
        ));
    }

    /// Closes live socket `id` toward `target`, then lists the sockets again.
    fn close_socket(
        &mut self,
        id: String,
        target: WsCloseTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.ws_close_task = Some(shared::request(
            window,
            cx,
            true,
            "ws.close",
            ws_close_args(&id, target),
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.ws_close_task = None;
                if let Err(e) = result {
                    view.ws_error = Some(e);
                }
                view.refresh_sockets(window, cx);
            },
        ));
        cx.notify();
    }

    /// Forgets the selected socket's messages.
    fn clear_messages(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.ws_msgs.clear();
        self.ws_loaded = 0;
        self.ws_more = false;
        self.ws_auto_calls = 0;
        self.ws_filter_errors = 0;
        self.ws_more_flag.set(false);
        self.ws_msg_selected = None;
        self.ws_msgs_task = None;
        self.ws_msgs_debounce.cancel();
        self.ws_error = None;
        self.ws_msg_view
            .update(cx, |v, cx| v.load(None, window, cx));
        self.rebuild_messages(cx);
    }

    /// The filters changed: the selected socket's messages load again.
    fn reload_messages(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.clear_messages(window, cx);
        self.load_messages(window, cx);
    }

    /// Any message filter is set.
    fn ws_filtered(&self, cx: &App) -> bool {
        self.ws_dir != 0
            || self.ws_type != 0
            || !self.ws_search.read(cx).value().trim().is_empty()
            || self.ws_rhai.read(cx).applied().is_some()
    }

    /// Fetches the selected socket's next page of messages (scrolling to the end, or a live
    /// socket's tail).
    fn load_messages(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.ws_selected.clone() else {
            return;
        };
        if self.ws_msgs_task.is_some() {
            return;
        }
        let offset = self.ws_loaded;
        let mut args = json!({"id": id, "offset": offset, "limit": WS_ROWS_PER_REQUEST});
        if let Some(dir) = ["", "c2s", "s2c"]
            .get(self.ws_dir)
            .filter(|d| !d.is_empty())
        {
            args["dir"] = json!(dir);
        }
        if let Some(kind) = ["", "text", "binary"]
            .get(self.ws_type)
            .filter(|t| !t.is_empty())
        {
            args["type"] = json!(kind);
        }
        let query = self.ws_search.read(cx).value().trim().to_owned();
        if let Some(re) = search_regex(&query, self.ws_regex, self.ws_case) {
            args["regex"] = json!(re);
        }
        if let Some(filter) = self.ws_rhai.read(cx).applied() {
            args["filter"] = json!(filter);
        }
        self.ws_msgs_task = Some(shared::request(
            window,
            cx,
            false,
            "ws.messages",
            args,
            move |view: &mut Self, result: Result<WsPage, String>, window, cx| {
                if view.ws_selected.as_ref() != Some(&id) || view.ws_loaded != offset {
                    return;
                }
                view.ws_msgs_task = None;
                match result {
                    Ok(page) => {
                        // `next` is a row offset: filtered pages may hold fewer items.
                        let next = page.meta.next.filter(|&n| n > offset);
                        view.ws_more = next.is_some();
                        view.ws_more_flag.set(view.ws_more);
                        let read = if page.meta.scanned > 0 {
                            page.meta.scanned
                        } else {
                            i64::try_from(page.items.len()).unwrap_or(0)
                        };
                        view.ws_loaded = next.unwrap_or(offset + read);
                        view.ws_filter_errors =
                            view.ws_filter_errors.saturating_add(page.meta.errors);
                        view.ws_msgs.extend(page.items);
                        view.ws_error = None;
                        view.rebuild_messages(cx);
                        if should_auto_page_ws(
                            view.ws_more,
                            view.ws_filtered(cx),
                            view.ws_msgs.len(),
                            view.ws_auto_calls,
                        ) {
                            view.ws_auto_calls = view.ws_auto_calls.saturating_add(1);
                            view.load_messages(window, cx);
                        }
                    }
                    Err(e) => {
                        view.ws_error = Some(e);
                        view.ws_more_flag.set(view.ws_more);
                        cx.notify();
                    }
                }
            },
        ));
        cx.notify();
    }

    /// The messages grid over `ws_msgs` (keys index `ws_msgs`); kaged applied the filters.
    fn rebuild_messages(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .ws_msgs
            .iter()
            .enumerate()
            .map(|(i, m)| websocket::grid_row(i, m))
            .collect();
        let selected = self
            .ws_msg_selected
            .and_then(|seq| self.ws_msgs.iter().position(|m| m.seq == seq));
        self.ws_msg_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    /// Shows message `key` of `ws_msgs`.
    fn select_message(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let (Some(m), Some(id)) = (self.ws_msgs.get(key), self.ws_selected.as_deref()) else {
            return;
        };
        if self.ws_msg_selected == Some(m.seq) {
            return;
        }
        self.ws_msg_selected = Some(m.seq);
        self.ws_pane = 0;
        self.ws_msg_view
            .update(cx, |v, cx| v.show_frame(id, m, window, cx));
        cx.notify();
    }

    /// Copies message `m` of socket `id`, read whole when the row holds only its start.
    fn copy_message(&mut self, id: String, m: WsMsg, window: &mut Window, cx: &mut Context<Self>) {
        if !m.clipped {
            cx.write_to_clipboard(ClipboardItem::new_string(m.data));
            return;
        }
        self.ws_copy_task = Some(shared::request(
            window,
            cx,
            false,
            "ws.message",
            json!({"id": id, "seq": m.seq}),
            |view: &mut Self, result: Result<WsMsg, String>, _, cx| {
                view.ws_copy_task = None;
                match result {
                    Ok(m) => cx.write_to_clipboard(ClipboardItem::new_string(m.data)),
                    Err(e) => view.ws_error = Some(format!("Cannot copy the message: {e}")),
                }
            },
        ));
    }

    /// The recording-limit note of the selected socket's `meta` rows.
    fn ws_meta_note(&self) -> Option<String> {
        self.ws_msgs
            .iter()
            .rev()
            .find(|m| m.dir == "meta")
            .and_then(|m| meta_note(&m.data))
    }

    /// The selected socket.
    fn selected_socket(&self) -> Option<&Socket> {
        let id = self.ws_selected.as_deref()?;
        self.ws_sockets.iter().find(|s| s.id() == id)
    }

    /// The selected socket is still relayed: its messages keep arriving.
    fn selected_live(&self) -> bool {
        self.selected_socket().is_some_and(|s| s.live)
    }

    fn websockets(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let shown = self.ws_msgs.len();
        let mut count = if shown == 1 {
            "1 message".to_owned()
        } else {
            format!("{shown} messages")
        };
        if self.ws_more {
            count.push_str(" · scroll for more");
        }
        if self.ws_filtered(cx) {
            count.push_str(" (filtered)");
        }
        let rhai_on = self.ws_rhai.read(cx).applied().is_some();
        let messages = v_flex()
            .size_full()
            .child(
                h_flex()
                    .flex_none()
                    .flex_wrap()
                    .px_3()
                    .py_1()
                    .gap_2()
                    .child(widgets::heading("Messages", cx))
                    .child(widgets::choice(
                        "ws-msg-dir",
                        WS_DIRS,
                        self.ws_dir,
                        cx,
                        |view: &mut Self, i, window, cx| {
                            view.ws_dir = i;
                            view.reload_messages(window, cx);
                        },
                    ))
                    .child(widgets::label("Type", cx))
                    .child(widgets::choice(
                        "ws-msg-type",
                        &["All", "Text", "Binary"],
                        self.ws_type,
                        cx,
                        |view: &mut Self, i, window, cx| {
                            view.ws_type = i;
                            view.reload_messages(window, cx);
                        },
                    ))
                    .child(div().w(px(200.)).child(widgets::input(
                        &self.ws_search,
                        "Search messages",
                        cx,
                    )))
                    .child(
                        widgets::toggle("ws-search-regex", self.ws_regex, cx)
                            .label(".*")
                            .tooltip("Regex")
                            .on_click(cx.listener(|view, on: &bool, window, cx| {
                                view.ws_regex = *on;
                                view.reload_messages(window, cx);
                            })),
                    )
                    .child(
                        widgets::toggle("ws-search-case", self.ws_case, cx)
                            .icon(IconName::CaseSensitive)
                            .tooltip("Case sensitive")
                            .on_click(cx.listener(|view, on: &bool, window, cx| {
                                view.ws_case = *on;
                                view.reload_messages(window, cx);
                            })),
                    )
                    .child(
                        widgets::toggle("ws-rhai", rhai_on, cx)
                            .label("Rhai")
                            .tooltip("Edit the Rhai filter kaged runs over each message")
                            .on_click(cx.listener(|view, _: &bool, window, cx| {
                                view.ws_rhai.update(cx, |r, cx| r.open(window, cx))
                            })),
                    )
                    .child(div().flex_1())
                    .child(widgets::label(count, cx))
                    .when(self.ws_more, |el| {
                        el.child(
                            widgets::button("ws-more-msgs", "Load more", cx)
                                .ghost()
                                .disabled(self.ws_msgs_task.is_some())
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.ws_auto_calls = 0;
                                    view.load_messages(window, cx);
                                })),
                        )
                    }),
            )
            .when_some(self.ws_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .when(self.ws_filter_errors > 0, |el| {
                el.child(widgets::banner(
                    format!(
                        "Rhai filter errored or timed out on {} {}",
                        self.ws_filter_errors,
                        if self.ws_filter_errors == 1 {
                            "message"
                        } else {
                            "messages"
                        },
                    ),
                    t.warning,
                ))
            })
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .child(if self.ws_selected.is_none() {
                        widgets::empty(
                            "Select a WebSocket",
                            "Its messages to the server and to the client appear here.",
                            cx,
                        )
                        .into_any_element()
                    } else if self.ws_msgs.is_empty()
                        && self.ws_msgs_task.is_none()
                        && !self.ws_more
                    {
                        widgets::empty(
                            "No messages recorded",
                            "Messages of this WebSocket appear here as the proxy relays them.",
                            cx,
                        )
                        .into_any_element()
                    } else if self.ws_msgs.is_empty() && self.ws_msgs_task.is_none() && self.ws_more
                    {
                        widgets::empty(
                            "No matches yet",
                            "Click Load more to search later messages.",
                            cx,
                        )
                        .into_any_element()
                    } else {
                        grid::table(&self.ws_msg_table, cx)
                            .accessibility_label("WebSocket messages")
                            .into_any_element()
                    }),
            );
        let detail_labels: Vec<SharedString> = vec!["Message".into(), "Handshake".into()];
        let truncated = self.ws_pane == 0
            && self
                .ws_msg_selected
                .and_then(|seq| self.ws_msgs.iter().find(|m| m.seq == seq))
                .is_some_and(|m| m.truncated);
        // An event stream has no client side to write to or close.
        let close_id = self
            .selected_socket()
            .filter(|s| s.live && s.kind != "sse")
            .map(|s| s.id().to_owned());
        let detail = v_flex()
            .size_full()
            .border_l_1()
            .border_color(t.border)
            .child(
                h_flex()
                    .flex_none()
                    .px_2()
                    .py_1()
                    .gap_2()
                    .child(widgets::tabs(
                        "ws-pane",
                        &detail_labels,
                        self.ws_pane,
                        true,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.ws_pane = i;
                            cx.notify();
                        },
                    ))
                    .when(truncated, |el| {
                        el.child(
                            widgets::badge("Truncated", t.warning)
                                .id("ws-truncated")
                                .tooltip(|window, cx| {
                                    Tooltip::new(
                                        "kaged stored only the first 1 MiB of this message",
                                    )
                                    .build(window, cx)
                                }),
                        )
                    })
                    .when_some(self.ws_meta_note(), |el, note| {
                        el.child(widgets::badge(note, t.warning))
                    })
                    .child(div().flex_1())
                    .when_some(close_id, |el, id| {
                        let busy = self.ws_close_task.is_some();
                        let main_id = id.clone();
                        let view = cx.weak_entity();
                        el.child(widgets::split_button(
                            "ws-close",
                            widgets::button("ws-close-both", "Close", cx)
                                .tooltip("Close both sides of this connection (code 1000)")
                                .disabled(busy)
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.close_socket(
                                        main_id.clone(),
                                        WsCloseTarget::Both,
                                        window,
                                        cx,
                                    )
                                })),
                            false,
                            "Close target",
                            busy,
                            move |mut menu, _, _| {
                                for target in WsCloseTarget::ALL {
                                    let (view, id) = (view.clone(), id.clone());
                                    menu = menu.item(
                                        PopupMenuItem::new(target.menu_label()).on_click(
                                            move |_, window, cx| {
                                                let id = id.clone();
                                                let _ = view.update(cx, |v, cx| {
                                                    v.close_socket(id, target, window, cx)
                                                });
                                            },
                                        ),
                                    );
                                }
                                menu
                            },
                            cx,
                        ))
                    }),
            )
            .child(div().flex_1().min_h_0().child(if self.ws_pane == 0 {
                self.ws_msg_view.clone().into_any_element()
            } else {
                Editor::new(&self.ws_detail)
                    .bordered(false)
                    .readonly(true)
                    .aria_label("WebSocket handshake")
                    .h(relative(1.))
                    .into_any_element()
            }));
        v_flex().size_full().child(
            div().flex_1().min_h_0().overflow_hidden().child(
                v_resizable("ws-split")
                    .child(
                        resizable_panel()
                            .size(px(200.))
                            .size_range(px(80.)..px(900.))
                            .child(
                                v_flex()
                                    .size_full()
                                    .child(
                                        h_flex()
                                            .flex_none()
                                            .px_3()
                                            .py_1()
                                            .gap_2()
                                            .child(div().w(px(280.)).child(widgets::input(
                                                &self.ws_socket_filter,
                                                "Filter sockets (URL)",
                                                cx,
                                            )))
                                            .child(widgets::choice(
                                                "ws-kind",
                                                &WS_KINDS,
                                                self.ws_kind,
                                                cx,
                                                |view, i, window, cx| {
                                                    view.ws_kind = i;
                                                    view.reset_sockets();
                                                    view.refresh_sockets(window, cx);
                                                },
                                            ))
                                            .child(
                                                Checkbox::new("ws-live-only")
                                                    .label("Live only")
                                                    .checked(self.ws_live_only)
                                                    .on_click(cx.listener(
                                                        |view, on: &bool, window, cx| {
                                                            view.ws_live_only = *on;
                                                            view.reset_sockets();
                                                            view.refresh_sockets(window, cx);
                                                        },
                                                    )),
                                            )
                                            .child(div().flex_1())
                                            .when(self.ws_socket_next.is_some(), |el| {
                                                el.child(
                                                    widgets::button(
                                                        "ws-more-sockets",
                                                        "Load more sockets",
                                                        cx,
                                                    )
                                                    .ghost()
                                                    .disabled(self.ws_sockets_more_task.is_some())
                                                    .on_click(cx.listener(
                                                        |view, _, window, cx| {
                                                            view.load_more_sockets(window, cx)
                                                        },
                                                    )),
                                                )
                                            }),
                                    )
                                    .child(div().flex_1().min_h_0().child(
                                        if self.ws_sockets.is_empty() {
                                            widgets::empty(
                                                "No WebSockets yet",
                                                "WebSocket handshakes recorded by any tool appear here.",
                                                cx,
                                            )
                                            .into_any_element()
                                        } else {
                                            grid::table(&self.ws_table, cx)
                                                .accessibility_label("WebSockets history")
                                                .into_any_element()
                                        },
                                    )),
                            ),
                    )
                    .child(
                        resizable_panel().child(
                            div().size_full().border_t_1().border_color(t.border).child(
                                h_resizable("ws-detail-split")
                                    .child(
                                        resizable_panel()
                                            .size(px(640.))
                                            .size_range(px(240.)..px(1400.))
                                            .child(messages),
                                    )
                                    .child(resizable_panel().child(detail)),
                            ),
                        ),
                    ),
            ),
        )
        .child(self.ws_rhai.clone())
    }
}

/// `N items`, plus ` · Rhai checking…` while kaged evaluates rows.
pub(super) fn count_label(count: usize, rhai: Option<&RhaiStatus>) -> String {
    let mut label = if count == 1 {
        "1 item".to_owned()
    } else {
        format!("{count} items")
    };
    if let Some(r) = rhai.filter(|r| r.busy) {
        label.push_str(&format!(" · Rhai checking… ({} checked)", r.checked));
    }
    label
}

/// The applied Rhai filter (a row that reopens the dialog), its error banner and warning.
pub(super) fn rhai_notes<V>(
    source: &str,
    rhai: Option<&RhaiStatus>,
    on_open: impl Fn(&mut Window, &mut App) + 'static,
    cx: &Context<V>,
) -> Vec<Div> {
    let t = cx.theme();
    let muted = |text: String| {
        div()
            .flex_none()
            .px_3()
            .py_1()
            .text_color(t.muted_foreground)
            .child(text)
    };
    let mut notes = vec![
        div().flex_none().child(
            div()
                .id("rhai-summary")
                .px_3()
                .py_1()
                .truncate()
                .text_color(t.muted_foreground)
                .hover(|el| el.text_color(t.foreground))
                .child(format!("Rhai filter: {}", rhai_filter::one_line(source)))
                .on_click(move |_, w, cx| on_open(w, cx)),
        ),
    ];
    if let Some(e) = rhai.and_then(|r| r.error.clone()) {
        notes.push(widgets::banner(e, t.danger));
    }
    if let Some(w) = rhai.and_then(|r| r.warning.clone()) {
        notes.push(muted(w));
    }
    notes
}

/// The `ws.messages` regex of a search: the pattern, or the escaped text, case-insensitive
/// unless `case`; `None` for an empty search.
fn search_regex(query: &str, regex: bool, case: bool) -> Option<String> {
    if query.is_empty() {
        return None;
    }
    let pattern = if regex {
        query.to_owned()
    } else {
        regex::escape(query)
    };
    Some(if case {
        pattern
    } else {
        format!("(?i){pattern}")
    })
}

/// Text of `history.show` without its untrusted-data fence lines.
fn strip_fences(text: &str) -> String {
    text.lines()
        .filter(|l| !l.starts_with("<<<kage:untrusted ") && *l != "<<<end>>>")
        .collect::<Vec<_>>()
        .join("\n")
}

impl Render for ProxyView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.tab == WEBSOCKETS {
            self.ws_debounce
                .schedule(window, cx, 5000, |view: &mut Self, window, cx| {
                    if view.tab == WEBSOCKETS {
                        view.refresh_sockets(window, cx)
                    }
                });
            if self.selected_live() && self.ws_msgs_task.is_none() {
                self.ws_msgs_debounce
                    .schedule(window, cx, 2000, |view: &mut Self, window, cx| {
                        if view.tab == WEBSOCKETS {
                            view.load_messages(window, cx)
                        }
                    });
            }
        }
        let labels: Vec<SharedString> = TABS.map(SharedString::from).into();
        let body = match self.tab {
            INTERCEPT => self.intercept(cx),
            HISTORY => self.history(cx),
            WEBSOCKETS => self.websockets(cx),
            _ => div().size_full().child(self.match_replace.clone()),
        };
        let held = self.held.len();
        widgets::island(cx)
            .child(
                h_flex()
                    .flex_none()
                    .px_2()
                    .py_1()
                    .gap_2()
                    .child(widgets::tabs(
                        "proxy-tab",
                        &labels,
                        self.tab,
                        true,
                        cx,
                        |view: &mut Self, i, window, cx| view.show_tab(i, window, cx),
                    ))
                    .when(held > 0 && self.tab != INTERCEPT, |el| {
                        el.child(widgets::label(format!("{held} held in Intercept"), cx))
                    }),
            )
            .child(div().flex_1().min_h_0().child(body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    fn socket(x: &str, started: i64) -> Socket {
        Socket {
            x: format!("kage://ex/{x}"),
            started,
            ..Socket::default()
        }
    }

    #[test]
    fn refreshed_sockets_keep_older_pages() {
        let old = vec![socket("c", 30), socket("b", 20), socket("a", 10)];
        let fresh = vec![socket("d", 40), socket("c", 30)];
        let ids: Vec<String> = merge_sockets(old, fresh)
            .iter()
            .map(|s| s.id().to_owned())
            .collect();
        assert_eq!(ids, ["d", "c", "b", "a"]);
        assert!(merge_sockets(vec![socket("a", 1)], Vec::new()).is_empty());
    }

    #[test]
    fn meta_rows_note_what_was_not_recorded() {
        assert_eq!(
            meta_note(r#"{"dropped_bytes":512,"dropped_messages":3}"#).as_deref(),
            Some("Not recorded: 3 messages (512 bytes) over the per-connection limit")
        );
        assert_eq!(meta_note("not json"), None);
    }

    #[test]
    fn held_items_round_trip_through_edit_text() {
        let item = HeldItem {
            id: 7,
            phase: "request".into(),
            method: "GET".into(),
            url: "http://a.test:8080/x?a=1".into(),
            headers: vec![("Host".into(), "a.test:8080".into())],
            ..HeldItem::default()
        };
        let text = held_text(&item);
        assert_eq!(text, "GET /x?a=1 HTTP/1.1\nHost: a.test:8080\n\n");
        let args = forward_args(&item, &text.replace("a=1", "a=2"), true, true);
        assert_eq!(args["url"], "http://a.test:8080/x?a=2");
        assert_eq!(args["method"], "GET");
        assert_eq!(args["headers"][0][1], "a.test:8080");
        let resp = HeldItem {
            phase: "response".into(),
            status: 200,
            body: "hi".into(),
            ..HeldItem::default()
        };
        assert_eq!(held_text(&resp), "HTTP/1.1 200\n\nhi");
        assert_eq!(
            forward_args(&resp, "HTTP/1.1 404\n\nno", true, true)["status"],
            404
        );
        let sized = HeldItem {
            headers: vec![("Content-Length".into(), "2".into())],
            ..resp.clone()
        };
        let edited = forward_args(
            &sized,
            "HTTP/1.1 200\nContent-Length: 2\n\nhello",
            true,
            true,
        );
        assert_eq!(edited["headers"][0], json!(["Content-Length", "5"]));
        assert_eq!(edited["keep_length"], Value::Null);
        assert_eq!(edited["reencode"], Value::Null, "nothing was decoded");
        let typed = forward_args(
            &sized,
            "HTTP/1.1 200\nContent-Length: 2\n\nhello",
            false,
            true,
        );
        assert_eq!(typed["headers"][0], json!(["Content-Length", "2"]));
        assert_eq!(typed["keep_length"], true);
        let gz = HeldItem {
            encoding: "gzip".into(),
            ..sized.clone()
        };
        assert_eq!(
            forward_args(&gz, "HTTP/1.1 200\n\nx", true, true)["reencode"],
            true
        );
        assert_eq!(
            forward_args(&gz, "HTTP/1.1 200\n\nx", true, false)["reencode"],
            Value::Null
        );
        let same = forward_args(&sized, "HTTP/1.1 200\nContent-Length: 9\n\nhi", true, true);
        assert_eq!(
            same["headers"][0],
            json!(["Content-Length", "9"]),
            "an unedited body keeps the length as typed"
        );
        assert_eq!(
            strip_fences("<<<kage:untrusted req 1>>>\nGET /\n<<<end>>>"),
            "GET /"
        );
    }

    #[test]
    fn intercept_rules_build_icpt_on_arguments() {
        let sources = default_sources("desktop");
        let args = icpt_args(&InterceptPrefs::default(), &sources);
        assert_eq!(args["phases"], json!(["request"]));
        assert_eq!(args["scope"], "all");
        assert_eq!(args["timeout"], 0);
        for key in [
            "host",
            "skip_host",
            "methods",
            "url_regex",
            "filter",
            "ws_dir",
        ] {
            assert!(args.get(key).is_none(), "{key} must be left out: {args}");
        }
        let one_way = InterceptPrefs {
            ws_dir: "s2c".into(),
            ws_rules: Some(InterceptRules {
                ws_dir: "c2s".into(),
                ..InterceptRules::default()
            }),
            ..InterceptPrefs::default()
        };
        let args = icpt_args(&one_way, &sources);
        assert_eq!(args["ws_dir"], "s2c", "the rules WebSocket messages follow");
        assert_eq!(args["ws_rules"]["ws_dir"], "c2s");
        let p = InterceptPrefs {
            requests: false,
            responses: true,
            websocket: true,
            in_scope_only: true,
            skip_hosts: vec!["*.google.com".into()],
            filter: "  ".into(),
            url_regex: "/api/".into(),
            ..InterceptPrefs::default()
        };
        let args = icpt_args(&p, &sources);
        assert_eq!(args["phases"], json!(["response", "ws"]));
        assert_eq!(args["scope"], "in");
        assert_eq!(args["skip_host"], json!(["*.google.com"]));
        assert_eq!(args["url_regex"], "/api/");
        assert!(args.get("filter").is_none(), "a blank filter is never sent");
        let mut adopted = InterceptPrefs::default();
        adopt_settings(
            &mut adopted,
            &json!({"phases": ["response", "ws"], "scope": "in", "skip_host": ["*.google.com"], "url_regex": "/api/", "filter": null, "timeout": 0, "sources": [""]}),
        );
        assert_eq!(
            adopted,
            InterceptPrefs {
                filter: String::new(),
                sources: vec![String::new()],
                ..p.clone()
            }
        );
        assert!(args.get("response_rules").is_none() && args.get("ws_rules").is_none());
        let custom = InterceptPrefs {
            response_rules: Some(InterceptRules {
                hosts: vec!["b.test".into()],
                ..InterceptRules::default()
            }),
            ..p
        };
        let args = icpt_args(&custom, &sources);
        assert_eq!(
            args["response_rules"],
            json!({"scope": "all", "host": ["b.test"]})
        );
        assert!(args.get("ws_rules").is_none());
        let mut adopted = InterceptPrefs::default();
        adopt_settings(&mut adopted, &args);
        assert_eq!(adopted.response_rules, custom.response_rules);
        assert_eq!(adopted.ws_rules, None);
        assert_eq!(adopted.skip_hosts, ["*.google.com"]);
        assert!(rules_summary(&custom).ends_with(" · responses: custom"));
    }

    #[test]
    fn rule_inputs_and_hosts_parse() {
        assert_eq!(list(" a.com, *.B.com  c "), ["a.com", "*.B.com", "c"]);
        assert!(list(" , ").is_empty());
        assert_eq!(rules_summary(&InterceptPrefs::default()), "Rules: none");
        let p = InterceptPrefs {
            in_scope_only: true,
            skip_hosts: vec!["a".into(), "b".into()],
            filter: "x".into(),
            ..InterceptPrefs::default()
        };
        assert_eq!(rules_summary(&p), "Rules: in-scope · skip 2 hosts · Rhai");
    }

    #[test]
    fn websocket_search_regex() {
        assert_eq!(search_regex("", false, false), None);
        assert_eq!(
            search_regex("a.b", false, false).as_deref(),
            Some("(?i)a\\.b")
        );
        assert_eq!(search_regex("a.b", false, true).as_deref(), Some("a\\.b"));
        assert_eq!(
            search_regex("\\d+", true, false).as_deref(),
            Some("(?i)\\d+")
        );
    }

    #[test]
    fn intercept_sources_toggle() {
        let set =
            |tags: &[&str]| -> BTreeSet<String> { tags.iter().map(|t| t.to_string()).collect() };
        let mut s = default_sources("desktop");
        assert_eq!(sources_label(&s), "Hold: desktop, untagged");
        toggle_source(&mut s, ALL_PROFILES);
        assert_eq!(s, set(&["", "profile-*"]));
        assert_eq!(sources_label(&s), "Hold: All profiles, untagged");
        toggle_source(&mut s, "profile-a");
        assert_eq!(s, set(&["", "profile-a"]));
        toggle_source(&mut s, "");
        toggle_source(&mut s, "profile-a");
        assert_eq!(s, set(&["profile-a"]));
    }

    #[test]
    fn hold_sources_default_when_empty() {
        assert_eq!(
            hold_sources(&InterceptPrefs::default(), "work"),
            default_sources("work")
        );
        let listed = InterceptPrefs {
            sources: vec!["x".into()],
            ..InterceptPrefs::default()
        };
        assert_eq!(
            hold_sources(&listed, "work"),
            BTreeSet::from(["x".to_owned()])
        );
    }

    #[test]
    fn ws_rules_reset_clears_ws_dir_and_summary_displays_it() {
        let mut p = InterceptPrefs {
            ws_dir: "c2s".into(),
            ..InterceptPrefs::default()
        };
        assert_eq!(rules_summary(&p), "Rules: ws: c2s");
        clear_rules_tab(&mut p, 2);
        assert!(p.ws_dir.is_empty());
        assert!(p.ws_rules.is_none());
        assert_eq!(rules_summary(&p), "Rules: none");

        let mut custom = InterceptPrefs {
            ws_dir: "s2c".into(),
            ws_rules: Some(InterceptRules {
                hosts: vec!["a.test".into()],
                ws_dir: "c2s".into(),
                ..InterceptRules::default()
            }),
            ..InterceptPrefs::default()
        };
        assert_eq!(rules_summary(&custom), "Rules: ws: custom");
        clear_rules_tab(&mut custom, 2);
        assert!(custom.ws_rules.is_none());
        assert!(custom.ws_dir.is_empty());
        assert_eq!(rules_summary(&custom), "Rules: none");
    }

    #[test]
    fn ws_close_target_and_profile_labels() {
        assert_eq!(
            ws_close_args("ws1", WsCloseTarget::Both),
            json!({"id": "ws1", "code": 1000, "to": "both"})
        );
        assert_eq!(
            ws_close_args("ws1", WsCloseTarget::Server),
            json!({"id": "ws1", "code": 1000, "to": "server"})
        );
        assert_eq!(
            ws_close_args("ws1", WsCloseTarget::Client),
            json!({"id": "ws1", "code": 1000, "to": "client"})
        );
        let p = ProfileRow {
            name: "work".into(),
            state: "running".into(),
            window: Some(RunningWindow::Headed),
            recording: false,
            headless: true,
        };
        assert_eq!(profile_menu_label(&p), "work · running (headed)");
        let stopped = ProfileRow {
            name: "bot".into(),
            state: "stopped".into(),
            window: None,
            recording: false,
            headless: true,
        };
        assert_eq!(profile_menu_label(&stopped), "bot · headless default");
    }

    #[test]
    fn filter_active_tracks_text_rhai_and_settings() {
        let mut s = FilterSettings {
            mime: [true; 9],
            status: [true; 4],
            ..FilterSettings::default()
        };
        assert!(!filter_active(&s, "", false));
        assert!(filter_active(&s, "host:a.test", false));
        assert!(filter_active(&s, "", true));
        s.mime[0] = false;
        assert!(filter_active(&s, "", false));
    }

    #[test]
    fn ws_socket_merge_requires_same_args_not_live_only_and_extra_pages() {
        let a = json!({"all": true, "limit": 200, "kind": "ws"});
        let b = json!({"all": true, "limit": 200, "kind": "sse"});
        assert!(should_merge_sockets(
            Some(&a),
            &a,
            false,
            WS_SOCKETS_PER_PAGE + 1
        ));
        assert!(!should_merge_sockets(
            None,
            &a,
            false,
            WS_SOCKETS_PER_PAGE + 1
        ));
        assert!(!should_merge_sockets(
            Some(&a),
            &b,
            false,
            WS_SOCKETS_PER_PAGE + 1
        ));
        assert!(!should_merge_sockets(
            Some(&a),
            &a,
            true,
            WS_SOCKETS_PER_PAGE + 1
        ));
        assert!(!should_merge_sockets(
            Some(&a),
            &a,
            false,
            WS_SOCKETS_PER_PAGE
        ));
    }

    #[test]
    fn ws_auto_paging_respects_filter_rows_and_page_budget() {
        assert!(should_auto_page_ws(true, true, 0, 0));
        assert!(should_auto_page_ws(
            true,
            true,
            WS_MIN_FILTERED_ROWS - 1,
            WS_AUTO_PAGES - 1
        ));
        assert!(!should_auto_page_ws(false, true, 0, 0));
        assert!(!should_auto_page_ws(true, false, 0, 0));
        assert!(!should_auto_page_ws(true, true, WS_MIN_FILTERED_ROWS, 0));
        assert!(!should_auto_page_ws(true, true, 0, WS_AUTO_PAGES));
    }

    #[test]
    fn sse_and_meta_rows_never_emit_ws_handoffs() {
        assert_eq!(
            socket_handoff("1-2", "https://a.test/events", "sse"),
            Handoff::Exchange {
                id: "1-2".into(),
                url: "https://a.test/events".into(),
            }
        );
        assert_eq!(
            socket_handoff("1-3", "wss://a.test/ws", "ws"),
            Handoff::WebSocket(WsHandoff {
                id: "1-3".into(),
                url: "wss://a.test/ws".into(),
                seq: None,
            })
        );
        let ws_text = WsMsg {
            dir: "c2s".into(),
            kind: "text".into(),
            ..WsMsg::default()
        };
        let meta = WsMsg {
            dir: "meta".into(),
            kind: "meta".into(),
            ..WsMsg::default()
        };
        let sse_event = WsMsg {
            dir: "s2c".into(),
            kind: "event".into(),
            ..WsMsg::default()
        };
        assert!(msg_allows_ws_handoff(Some("ws"), &ws_text));
        assert!(!msg_allows_ws_handoff(Some("sse"), &ws_text));
        assert!(!msg_allows_ws_handoff(Some("ws"), &meta));
        assert!(!msg_allows_ws_handoff(None, &sse_event));
    }
}

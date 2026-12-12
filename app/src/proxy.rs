//! Proxy: Intercept, HTTP history, WebSockets history, Match and replace.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::rc::Rc;

use gpui::{
    component::{
        ActiveTheme, Disableable, Icon, IconName, Selectable, Sizable,
        button::{Button, ButtonVariants, Toggle, ToggleGroup, ToggleVariants},
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputEvent, InputState},
        menu::{DropdownMenu, PopupMenuItem},
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use kage_scope::{ScopeFile, ScopeRules};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    actions::{OpenBrowser, dispatch},
    field, fill,
    grid::{self, Grid, GridRow},
    highlight,
    history::{
        filter::{self, FilterSettings, MIMES, STATUSES},
        table::{Col, HistoryPane, RhaiStatus, sender},
    },
    httpx,
    live::ScopeInfo,
    message::{MessageView, Part},
    preferences::{InterceptPrefs, Tool},
    rhai_filter::{self, RhaiFilterChanged, RhaiFilterEditor},
    shared::{self, Debounce, Handoff, Items, ToolEvent},
    traffic::{self, Traffic},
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
/// Recorded messages WebSockets history loads per socket.
const WS_MSG_CAP: i64 = 5000;
const WS_DIRS: &[&str] = &["All", "To server", "To client"];
const INTERCEPT: usize = 0;
const HISTORY: usize = 1;
const WEBSOCKETS: usize = 2;

const COLS: &[Col] = &[
    Col::N,
    Col::Host,
    Col::Method,
    Col::Url,
    Col::Params,
    Col::Status,
    Col::Length,
    Col::Mime,
    Col::Ext,
    Col::Time,
    Col::Tag,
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
        "scope": if p.in_scope_only { "in" } else { "all" },
        "timeout": p.timeout_secs,
    });
    if !p.hosts.is_empty() {
        args["host"] = json!(p.hosts);
    }
    if !p.skip_hosts.is_empty() {
        args["skip_host"] = json!(p.skip_hosts);
    }
    if !p.methods.is_empty() {
        args["methods"] = json!(p.methods);
    }
    if !p.url_regex.trim().is_empty() {
        args["url_regex"] = json!(p.url_regex.trim());
    }
    if !p.filter.trim().is_empty() {
        args["filter"] = json!(p.filter.trim());
    }
    args
}

/// Copies what kaged holds for this session (`icpt.ls` `meta.settings`) into `p`.
fn adopt_settings(p: &mut InterceptPrefs, s: &Value) {
    let strings = |key: &str| -> Vec<String> {
        s[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    let phases = strings("phases");
    p.requests = phases.iter().any(|x| x == "request");
    p.responses = phases.iter().any(|x| x == "response");
    p.websocket = phases.iter().any(|x| x == "ws");
    p.in_scope_only = s["scope"] == "in";
    p.hosts = strings("host");
    p.skip_hosts = strings("skip_host");
    p.methods = strings("methods");
    p.url_regex = s["url_regex"].as_str().unwrap_or_default().to_owned();
    p.filter = s["filter"].as_str().unwrap_or_default().to_owned();
    p.timeout_secs = s["timeout"].as_u64().unwrap_or_default();
    let sources = strings("sources");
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
    if parts.is_empty() {
        "Rules: none".to_owned()
    } else {
        format!("Rules: {}", parts.join(" · "))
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

/// The lower-case host name of `url`, without userinfo, port or IPv6 brackets.
fn hostname(url: &str) -> String {
    let host = traffic::host_of(url);
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = match host.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or(rest, |(h, _)| h),
        None => match host.rsplit_once(':') {
            Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => host,
        },
    };
    host.to_ascii_lowercase()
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

/// A `browser.ls` row; Intercept needs only the name and state.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct ProfileRow {
    name: String,
    state: String,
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
            let (path, query) = traffic::path_query(&item.url);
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

/// `icpt.fwd` arguments for the edited `text` of `item`.
fn forward_args(item: &HeldItem, text: &str) -> Value {
    if item.phase == "ws" {
        return json!({"id": item.id.to_string(), "body": text, "body_base64": item.body_base64});
    }
    let parsed = httpx::parse(text);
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
        args["url"] = json!(httpx::target_url(httpx::origin(&item.url), &parsed.start));
    }
    args
}

/// A `rewrite.ls` rule.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Rule {
    id: Value,
    name: String,
    enabled: bool,
    phase: String,
    matchers: Value,
    actions: Value,
}

fn id_text(id: &Value) -> String {
    match id {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn compact(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// A `ws.ls` socket.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Socket {
    x: String,
    messages: i64,
    live: bool,
}

const PHASES: &[&str] = &["request", "response"];
const TARGETS: &[&str] = &["body", "url", "header"];

pub(super) struct ProxyView {
    tab: usize,
    traffic: Entity<Traffic>,
    // HTTP history
    pane: Entity<HistoryPane>,
    filter: Entity<InputState>,
    settings: FilterSettings,
    filter_open: bool,
    /// Why the current search does not compile; the previous filter stays applied.
    filter_error: Option<String>,
    show_only_ext: Entity<InputState>,
    hide_ext: Entity<InputState>,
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
    icpt_filter: Entity<InputState>,
    icpt_timeout: Entity<InputState>,
    /// The next `icpt.ls` adopts what kaged holds for this session (after connecting).
    adopt_settings: bool,
    held: Vec<Held>,
    held_table: Entity<TableState<Grid>>,
    held_editor: Entity<MessageView>,
    held_item: Option<HeldItem>,
    held_original: String,
    /// Intercept on/off, Forward and Drop.
    icpt_task: Option<Task<()>>,
    /// `icpt.ls`; separate so a refresh never cancels an action.
    held_list_task: Option<Task<()>>,
    held_load: Option<Task<()>>,
    icpt_error: Option<String>,
    icpt_debounce: Debounce,
    /// Intercept calls waiting for the one in flight (`icpt_task`), run in order.
    icpt_queue: VecDeque<(&'static str, Value)>,
    /// A queued call forwarded or dropped an item: the next held item shows afterwards.
    icpt_released: bool,
    /// The `icpt.on` sources Intercept holds (tags, `profile-*`, `""` for untagged).
    icpt_sources: BTreeSet<String>,
    default_browser: String,
    /// The Hold menu's profiles.
    profiles: Vec<ProfileRow>,
    profiles_task: Option<Task<()>>,
    profiles_debounce: Debounce,
    // WebSockets
    sockets: HashMap<String, Socket>,
    ws_rows: Vec<String>,
    ws_table: Entity<TableState<Grid>>,
    ws_detail: Entity<EditorState>,
    ws_selected: Option<String>,
    ws_task: Option<Task<()>>,
    ws_detail_task: Option<Task<()>>,
    ws_debounce: Debounce,
    ws_revision: u64,
    /// The selected socket's recorded messages, in order (meta rows too).
    ws_msgs: Vec<WsMsg>,
    /// `ws.messages` rows fetched (the next offset).
    ws_loaded: i64,
    ws_msg_table: Entity<TableState<Grid>>,
    /// 0 All, 1 To server, 2 To client.
    ws_dir: usize,
    ws_msg_selected: Option<i64>,
    ws_msg_view: Entity<EditorState>,
    /// 0 Message, 1 Handshake.
    ws_pane: usize,
    ws_msgs_task: Option<Task<()>>,
    ws_msg_task: Option<Task<()>>,
    ws_msgs_debounce: Debounce,
    ws_error: Option<String>,
    // Match and replace
    rules: Vec<Rule>,
    rule_name: Entity<InputState>,
    rule_phase: usize,
    rule_target: usize,
    rule_header: Entity<InputState>,
    rule_match: Entity<InputState>,
    rule_replace: Entity<InputState>,
    rules_task: Option<Task<()>>,
    rules_error: Option<String>,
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
        let pane = cx.new(|cx| {
            HistoryPane::new(
                "proxy-history",
                traffic.clone(),
                COLS,
                send.clone(),
                window,
                cx,
            )
        });
        let filter = field(
            "Filter: text, or host: method: status:4xx ext: mime: tag: path: len:>1000 (-key: excludes)",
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
            ])
            .menu(Rc::new(move |key, menu, _, cx| {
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
                menu.item(item("Drop", RowAction::Drop))
                    .separator()
                    .item(item("Don't intercept this host", RowAction::SkipHost))
                    .item(PopupMenuItem::new("Copy URL").on_click(move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(url.clone()))
                    }))
            })),
            window,
            cx,
        );
        let icpt_sources = if intercept.sources.is_empty() {
            default_sources(&default_browser)
        } else {
            intercept.sources.iter().cloned().collect()
        };
        let ws_view = view.clone();
        let ws_table = grid::state(
            Grid::new(&[
                ("#", 56.),
                ("URL", 420.),
                ("Messages", 90.),
                ("Live", 60.),
                ("Started", 170.),
            ])
            .menu(std::rc::Rc::new(move |key, menu, _, cx| {
                let Some(view) = ws_view.upgrade() else {
                    return menu;
                };
                let view = view.read(cx);
                let Some(id) = view.ws_rows.get(key) else {
                    return menu;
                };
                let url = view
                    .traffic
                    .read(cx)
                    .find(id)
                    .map(|r| r.url.clone())
                    .unwrap_or_default();
                let handoff = WsHandoff {
                    id: id.clone(),
                    url: url.clone(),
                    seq: None,
                };
                let weak = ws_view.clone();
                menu.item(
                    PopupMenuItem::new("Send to Repeater").on_click(move |_, _, cx| {
                        let handoff = Handoff::WebSocket(handoff.clone());
                        let _ = weak.update(cx, |_, cx| {
                            cx.emit(ToolEvent::SendTo(Tool::Repeater, handoff))
                        });
                    }),
                )
                .separator()
                .item(PopupMenuItem::new("Copy URL").on_click(move |_, _, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(url.clone()))
                }))
            })),
            window,
            cx,
        );
        let msg_view = view.clone();
        let ws_msg_table = grid::state(
            Grid::new(&[
                ("#", 56.),
                ("Direction", 110.),
                ("Type", 70.),
                ("Length", 80.),
                ("Time", 80.),
                ("Message", 600.),
            ])
            .menu(Rc::new(move |key, menu, _, cx| {
                let Some(view) = msg_view.upgrade() else {
                    return menu;
                };
                let view = view.read(cx);
                let (Some(m), Some(id)) = (view.ws_msgs.get(key), view.ws_selected.clone()) else {
                    return menu;
                };
                let url = view
                    .traffic
                    .read(cx)
                    .find(&id)
                    .map(|r| r.url.clone())
                    .unwrap_or_default();
                let handoff = WsHandoff {
                    id,
                    url,
                    seq: Some(m.seq),
                };
                let data = m.data.clone();
                let weak = msg_view.clone();
                menu.item(
                    PopupMenuItem::new("Send to Repeater").on_click(move |_, _, cx| {
                        let handoff = Handoff::WebSocket(handoff.clone());
                        let _ = weak.update(cx, |_, cx| {
                            cx.emit(ToolEvent::SendTo(Tool::Repeater, handoff))
                        });
                    }),
                )
                .item(
                    PopupMenuItem::new(if m.clipped {
                        "Copy message preview"
                    } else {
                        "Copy message"
                    })
                    .on_click(move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(data.clone()))
                    }),
                )
            })),
            window,
            cx,
        );
        let ws_msg_view = cx.new(|cx| {
            let mut editor = EditorState::new(window, cx)
                .searchable(true)
                .soft_wrap(true);
            highlight::install(&mut editor, "json", cx);
            editor
        });
        let rhai_filter = cx.new(|cx| RhaiFilterEditor::new(window, cx));
        let held_editor =
            cx.new(|cx| MessageView::new("Held message", Part::Req, true, window, cx));
        let ws_detail = cx.new(|cx| {
            EditorState::new(window, cx)
                .line_number(true)
                .searchable(true)
                .soft_wrap(true)
        });
        let subscriptions = vec![
            cx.subscribe(&filter, |view, _, e: &InputEvent, cx| {
                if matches!(e, InputEvent::Change) {
                    view.apply_filter(cx);
                }
            }),
            cx.subscribe_in(
                &rhai_filter,
                window,
                |view, _, _: &RhaiFilterChanged, window, cx| view.push_rhai(window, cx),
            ),
            cx.subscribe(&show_only_ext, |view, _, e: &InputEvent, cx| {
                if matches!(e, InputEvent::Change) {
                    view.apply_filter(cx);
                    view.persist_filter(cx);
                }
            }),
            cx.subscribe(&hide_ext, |view, _, e: &InputEvent, cx| {
                if matches!(e, InputEvent::Change) {
                    view.apply_filter(cx);
                    view.persist_filter(cx);
                }
            }),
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
                            view.select_held(id, window, cx);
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
                        && let Some(id) = view.ws_rows.get(key).cloned()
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
            cx.observe(&traffic, |view, _, cx| {
                if view.tab == WEBSOCKETS {
                    view.rebuild_ws(cx);
                }
            }),
            cx.observe(&pane, |_, _, cx| cx.notify()),
        ];
        let mut view = Self {
            tab: HISTORY,
            traffic,
            pane,
            filter,
            settings,
            filter_open: false,
            filter_error: None,
            show_only_ext,
            hide_ext,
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
            icpt_filter: field(
                "f.method == \"POST\" && f.path.starts_with(\"/api/\")",
                window,
                cx,
            ),
            icpt_timeout: field("0", window, cx),
            adopt_settings: false,
            held: Vec::new(),
            held_table,
            held_editor,
            held_item: None,
            held_original: String::new(),
            icpt_task: None,
            held_list_task: None,
            held_load: None,
            icpt_error: None,
            icpt_debounce: Debounce::default(),
            icpt_queue: VecDeque::new(),
            icpt_released: false,
            icpt_sources,
            default_browser,
            profiles: Vec::new(),
            profiles_task: None,
            profiles_debounce: Debounce::default(),
            sockets: HashMap::new(),
            ws_rows: Vec::new(),
            ws_table,
            ws_detail,
            ws_selected: None,
            ws_task: None,
            ws_detail_task: None,
            ws_debounce: Debounce::default(),
            ws_revision: 0,
            ws_msgs: Vec::new(),
            ws_loaded: 0,
            ws_msg_table,
            ws_dir: 0,
            ws_msg_selected: None,
            ws_msg_view,
            ws_pane: 1,
            ws_msgs_task: None,
            ws_msg_task: None,
            ws_msgs_debounce: Debounce::default(),
            ws_error: None,
            rules: Vec::new(),
            rule_name: field("Name", window, cx),
            rule_phase: 0,
            rule_target: 0,
            rule_header: field("Header name", window, cx),
            rule_match: field("Match (regex)", window, cx),
            rule_replace: field("Replace ($1, ${name})", window, cx),
            rules_task: None,
            rules_error: None,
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
                self.pane.update(cx, |p, cx| {
                    p.set_filter(Box::new(move |r| r.o == "proxy" && f(r)), cx)
                });
            }
            Err(e) => self.filter_error = Some(e),
        }
        cx.notify();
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

    /// Flips one filter setting and re-applies.
    fn set_filter(&mut self, f: impl FnOnce(&mut FilterSettings), cx: &mut Context<Self>) {
        f(&mut self.settings);
        self.apply_filter(cx);
        self.persist_filter(cx);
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

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.adopt_settings = true;
        self.refresh_held(window, cx);
        self.refresh_profiles(window, cx);
        self.refresh_sockets(window, cx);
        self.refresh_rules(window, cx);
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // The filter settings are global; only the search text goes.
        fill(&self.filter, "", window, cx);
        self.filter_open = false;
        self.scope = None;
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
        self.icpt_task = None;
        self.icpt_queue.clear();
        self.icpt_released = false;
        self.held_list_task = None;
        self.held_load = None;
        self.icpt_error = None;
        self.icpt_debounce.cancel();
        self.profiles.clear();
        self.profiles_task = None;
        self.profiles_debounce.cancel();
        self.held_editor
            .update(cx, |e, cx| e.set_text("", window, cx));
        self.update_held_table(cx);
        self.sockets.clear();
        self.ws_rows.clear();
        self.ws_selected = None;
        self.ws_task = None;
        self.ws_detail_task = None;
        self.ws_debounce.cancel();
        self.ws_detail
            .update(cx, |e, cx| e.set_value("", window, cx));
        self.clear_messages(window, cx);
        self.rebuild_ws(cx);
        self.rules.clear();
        self.rules_task = None;
        self.rules_error = None;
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
                        view.update_held_table(cx);
                        let current = view.held_item.as_ref().map(|i| i.id);
                        if current.is_none_or(|id| view.held.iter().all(|h| h.id != id)) {
                            view.held_item = None;
                            view.held_original.clear();
                            match view.held.first().map(|h| h.id) {
                                Some(id) => view.select_held(id, window, cx),
                                None => view
                                    .held_editor
                                    .update(cx, |e, cx| e.set_text("", window, cx)),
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
        cx.emit(ToolEvent::InterceptSettings(self.intercept.clone()));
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

    /// Fills the rules panel from `intercept`.
    fn fill_rules(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let p = &self.intercept;
        let values = [
            (&self.icpt_hosts, p.hosts.join(", ")),
            (&self.icpt_skip, p.skip_hosts.join(", ")),
            (&self.icpt_methods, p.methods.join(", ")),
            (&self.icpt_url, p.url_regex.clone()),
            (&self.icpt_filter, p.filter.clone()),
            (&self.icpt_timeout, p.timeout_secs.to_string()),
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
        let lower = |v: Vec<String>| v.into_iter().map(|h| h.to_ascii_lowercase()).collect();
        self.intercept.hosts = lower(list(&value(&self.icpt_hosts)));
        self.intercept.skip_hosts = lower(list(&value(&self.icpt_skip)));
        self.intercept.methods = list(&value(&self.icpt_methods))
            .into_iter()
            .map(|m| m.to_ascii_uppercase())
            .collect();
        self.intercept.url_regex = url_regex;
        self.intercept.filter = value(&self.icpt_filter);
        self.intercept.timeout_secs = timeout_secs;
        self.apply_settings(None, window, cx);
    }

    /// The rules panel's Reset: default rules, same sources.
    fn reset_rules(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.intercept = InterceptPrefs {
            sources: std::mem::take(&mut self.intercept.sources),
            ..InterceptPrefs::default()
        };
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
                    ],
                )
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

    fn select_held(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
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
                        view.held_editor
                            .update(cx, |e, cx| e.set_text(&text, window, cx));
                        view.held_original = text;
                        view.held_item = Some(item);
                        view.icpt_error = None;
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
                let text = self.held_editor.read(cx).text(cx);
                if text == self.held_original {
                    json!({"id": id.to_string()})
                } else {
                    forward_args(item, &text)
                }
            }
            None => json!({"id": id.to_string()}),
        };
        if intercept_response {
            args["intercept_response"] = json!(true);
        }
        args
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
                if !host.is_empty() && !self.intercept.skip_hosts.contains(&host) {
                    self.intercept.skip_hosts.push(host);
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
            if std::mem::take(&mut self.icpt_released) {
                self.held_item = None;
            }
            self.refresh_held(window, cx);
            return;
        };
        self.icpt_released |= matches!(
            f,
            "icpt.fwd" | "icpt.drop" | "icpt.fwd_all" | "icpt.drop_all"
        );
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
                        if std::mem::take(&mut view.icpt_released) {
                            view.held_item = None;
                        }
                        view.icpt_error = Some(e);
                        view.refresh_held(window, cx);
                    }
                }
            },
        ));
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
        v_flex()
            .flex_none()
            .gap_2()
            .p_3()
            .bg(t.secondary)
            .border_b_1()
            .border_color(t.border)
            .child(
                Checkbox::new("icpt-in-scope")
                    .label("Only in-scope items")
                    .checked(self.intercept.in_scope_only)
                    .on_click(cx.listener(|view, on: &bool, window, cx| {
                        view.intercept.in_scope_only = *on;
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
                    .flex_wrap()
                    .gap_x_6()
                    .gap_y_2()
                    .child(row("Rhai filter", &self.icpt_filter, "Rhai filter over f"))
                    .child(row(
                        "Timeout (s, 0 = until released)",
                        &self.icpt_timeout,
                        "Timeout in seconds",
                    )),
            )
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
                    .child(
                        widgets::button("open-browser", "Open browser", cx)
                            .icon(IconName::Globe)
                            .tooltip("Open the default browser profile through the proxy  ⌘⇧B")
                            .on_click(dispatch(OpenBrowser)),
                    ),
            )
            .when(self.icpt_rules_open, |el| el.child(self.icpt_rules_panel(cx)))
            .when_some(self.icpt_error.clone(), |el, e| el.child(widgets::banner(e, t.danger)))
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
                                    .into_any_element()
                                } else {
                                    grid::table(&self.held_table, cx)
                                        .accessibility_label("Held messages")
                                        .into_any_element()
                                }),
                        )
                        .child(
                            resizable_panel().child(
                                div()
                                    .size_full()
                                    .border_l_1()
                                    .border_color(t.border)
                                    .child(self.held_editor.clone()),
                            ),
                        ),
                ),
            )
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
                    )),
            )
            .child(section("MIME type").children(MIMES.iter().enumerate().map(
                |(i, (_, label))| {
                    Checkbox::new(("mime", i))
                        .label(*label)
                        .checked(s.mime[i])
                        .on_click(cx.listener(move |view, on: &bool, _, cx| {
                            view.set_filter(|s| s.mime[i] = *on, cx)
                        }))
                },
            )))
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
    }

    // MARK: WebSockets history

    fn refresh_sockets(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.ws_task = Some(shared::request(
            window,
            cx,
            false,
            "ws.ls",
            json!({}),
            |view: &mut Self, result: Result<Items<Socket>, String>, _, cx| {
                view.ws_task = None;
                if let Ok(list) = result {
                    view.sockets = list
                        .items
                        .into_iter()
                        .map(|s| (s.x.trim_start_matches("kage://ex/").to_owned(), s))
                        .collect();
                    view.rebuild_ws(cx);
                }
            },
        ));
    }

    fn rebuild_ws(&mut self, cx: &mut Context<Self>) {
        let traffic = self.traffic.read(cx);
        self.ws_revision = traffic.revision;
        let sockets: Vec<_> = traffic.rows.iter().filter(|r| r.s == 101).collect();
        self.ws_rows = sockets.iter().map(|r| r.id.clone()).collect();
        let rows: Vec<GridRow> = sockets
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let live = self.sockets.get(&r.id);
                GridRow::new(
                    i,
                    [
                        r.n.to_string(),
                        r.url.clone(),
                        live.map(|s| s.messages.to_string()).unwrap_or_default(),
                        if live.is_some_and(|s| s.live) {
                            "✓"
                        } else {
                            ""
                        }
                        .to_owned(),
                        super::events::local_time(r.t, "%H:%M:%S %-d %b %Y"),
                    ],
                )
            })
            .collect();
        let selected = self
            .ws_selected
            .as_ref()
            .and_then(|id| self.ws_rows.iter().position(|x| x == id));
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

    /// Forgets the selected socket's messages.
    fn clear_messages(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.ws_msgs.clear();
        self.ws_loaded = 0;
        self.ws_msg_selected = None;
        self.ws_pane = 1;
        self.ws_msgs_task = None;
        self.ws_msg_task = None;
        self.ws_msgs_debounce.cancel();
        self.ws_error = None;
        self.ws_msg_view
            .update(cx, |e, cx| e.set_value("", window, cx));
        self.rebuild_messages(cx);
    }

    /// Fetches the selected socket's next messages, page after page up to [`WS_MSG_CAP`].
    fn load_messages(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.ws_selected.clone() else {
            return;
        };
        if self.ws_msgs_task.is_some() || self.ws_loaded >= WS_MSG_CAP {
            return;
        }
        let offset = self.ws_loaded;
        let args = json!({"id": id, "offset": offset, "limit": 200});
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
                        let more = page.meta.next.is_some() && !page.items.is_empty();
                        view.ws_loaded += i64::try_from(page.items.len()).unwrap_or(0);
                        view.ws_msgs.extend(page.items);
                        view.ws_error = None;
                        view.rebuild_messages(cx);
                        if more {
                            view.load_messages(window, cx);
                        }
                    }
                    Err(e) => view.ws_error = Some(e),
                }
            },
        ));
    }

    /// The messages grid over `ws_msgs`, filtered by direction (keys index `ws_msgs`).
    fn rebuild_messages(&mut self, cx: &mut Context<Self>) {
        let dir = ["", "c2s", "s2c"][self.ws_dir];
        let rows: Vec<GridRow> = self
            .ws_msgs
            .iter()
            .enumerate()
            .filter(|(_, m)| dir.is_empty() || m.dir == dir)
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

    /// Shows message `key` of `ws_msgs`; a clipped one is read whole.
    fn select_message(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let (Some(m), Some(id)) = (self.ws_msgs.get(key), self.ws_selected.clone()) else {
            return;
        };
        if self.ws_msg_selected == Some(m.seq) {
            return;
        }
        let (seq, clipped, text) = (m.seq, m.clipped, websocket::body_text(m));
        self.ws_msg_selected = Some(seq);
        self.ws_pane = 0;
        self.ws_msg_view
            .update(cx, |e, cx| e.set_value(text, window, cx));
        self.ws_msg_task = clipped.then(|| {
            shared::request(
                window,
                cx,
                false,
                "ws.message",
                json!({"id": id, "seq": seq}),
                move |view: &mut Self, result: Result<WsMsg, String>, window, cx| {
                    if view.ws_msg_selected != Some(seq) {
                        return;
                    }
                    view.ws_msg_task = None;
                    match result {
                        Ok(full) => {
                            let text = websocket::body_text(&full);
                            view.ws_msg_view
                                .update(cx, |e, cx| e.set_value(text, window, cx));
                            if let Some(m) = view.ws_msgs.get_mut(key).filter(|m| m.seq == seq) {
                                *m = full;
                            }
                        }
                        Err(e) => view.ws_error = Some(e),
                    }
                },
            )
        });
        cx.notify();
    }

    /// The selected socket is still relayed: its messages keep arriving.
    fn selected_live(&self) -> bool {
        self.ws_selected
            .as_ref()
            .and_then(|id| self.sockets.get(id))
            .is_some_and(|s| s.live)
    }

    fn websockets(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let dir = ["", "c2s", "s2c"][self.ws_dir];
        let shown = self
            .ws_msgs
            .iter()
            .filter(|m| dir.is_empty() || m.dir == dir)
            .count();
        let mut count = if shown == 1 {
            "1 message".to_owned()
        } else {
            format!("{shown} messages")
        };
        if self.ws_loaded >= WS_MSG_CAP {
            count.push_str(" (first 5000)");
        }
        let messages = v_flex()
            .size_full()
            .child(
                h_flex()
                    .flex_none()
                    .px_3()
                    .py_1()
                    .gap_2()
                    .child(widgets::heading("Messages", cx))
                    .child(widgets::choice(
                        "ws-msg-dir",
                        WS_DIRS,
                        self.ws_dir,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.ws_dir = i;
                            view.rebuild_messages(cx);
                        },
                    ))
                    .child(div().flex_1())
                    .child(widgets::label(count, cx)),
            )
            .when_some(self.ws_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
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
                    } else if self.ws_msgs.is_empty() && self.ws_msgs_task.is_none() {
                        widgets::empty(
                            "No messages recorded",
                            "Messages of this WebSocket appear here as the proxy relays them.",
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
        let (editor, label) = if self.ws_pane == 0 {
            (&self.ws_msg_view, "WebSocket message")
        } else {
            (&self.ws_detail, "WebSocket handshake")
        };
        let detail = v_flex()
            .size_full()
            .border_l_1()
            .border_color(t.border)
            .child(h_flex().flex_none().px_2().py_1().child(widgets::tabs(
                "ws-pane",
                &detail_labels,
                self.ws_pane,
                true,
                cx,
                |view: &mut Self, i, _, cx| {
                    view.ws_pane = i;
                    cx.notify();
                },
            )))
            .child(
                div().flex_1().min_h_0().child(
                    Editor::new(editor)
                        .bordered(false)
                        .readonly(true)
                        .aria_label(label)
                        .h(relative(1.)),
                ),
            );
        v_flex().size_full().child(
            div().flex_1().min_h_0().overflow_hidden().child(
                v_resizable("ws-split")
                    .child(
                        resizable_panel()
                            .size(px(200.))
                            .size_range(px(80.)..px(900.))
                            .child(if self.ws_rows.is_empty() {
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
                            }),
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
    }

    // MARK: Match and replace

    fn refresh_rules(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.rules_task = Some(shared::request(
            window,
            cx,
            false,
            "rewrite.ls",
            json!({}),
            |view: &mut Self, result: Result<Items<Rule>, String>, _, _| {
                view.rules_task = None;
                match result {
                    Ok(list) => view.rules = list.items,
                    Err(e) => view.rules_error = Some(e),
                }
            },
        ));
    }

    fn rule_call(
        &mut self,
        f: &'static str,
        args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.rules_error = None;
        self.rules_task = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.rules_task = None;
                match result {
                    Ok(_) => {
                        if f == "rewrite.add" {
                            for input in [&view.rule_name, &view.rule_match, &view.rule_replace] {
                                fill(input, "", window, cx);
                            }
                        }
                        view.refresh_rules(window, cx);
                    }
                    Err(e) => view.rules_error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn add_rule(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let value = |input: &Entity<InputState>| input.read(cx).value().trim().to_owned();
        let pattern = value(&self.rule_match);
        if pattern.is_empty() {
            self.rules_error = Some("Enter a regex to match.".into());
            cx.notify();
            return;
        }
        let target = match TARGETS[self.rule_target] {
            "header" => {
                let name = value(&self.rule_header);
                if name.is_empty() {
                    self.rules_error = Some("Enter the header name.".into());
                    cx.notify();
                    return;
                }
                format!("header:{name}")
            }
            other => other.to_owned(),
        };
        let mut name = value(&self.rule_name);
        if name.is_empty() {
            name = format!("{} {pattern}", PHASES[self.rule_phase]);
        }
        let args = json!({
            "name": name,
            "phase": PHASES[self.rule_phase],
            "replace": pattern,
            "with": value(&self.rule_replace),
            "in": target,
        });
        self.rule_call("rewrite.add", args, window, cx);
    }

    fn match_replace(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = widgets::metrics(cx);
        let busy = self.rules_task.is_some();
        let head = |label: &'static str, w: Option<f32>| {
            div()
                .when_some(w, |d, w| d.w(px(w)).flex_none())
                .when(w.is_none(), |d| d.flex_1().min_w_0())
                .truncate()
                .child(label)
        };
        let rows = self.rules.iter().enumerate().map(|(i, rule)| {
            let id = id_text(&rule.id);
            let rm_id = id.clone();
            let enabled = rule.enabled;
            h_flex()
                .h(m.row)
                .px_3()
                .gap_3()
                .when(i % 2 == 1, |el| el.bg(t.table_even))
                .child(
                    div().w(px(64.)).flex_none().child(
                        Checkbox::new(("rule-enabled", i))
                            .checked(enabled)
                            .disabled(busy)
                            .on_click(cx.listener(move |view, on: &bool, window, cx| {
                                view.rule_call(
                                    "rewrite.set",
                                    json!({"id": id, "enabled": *on}),
                                    window,
                                    cx,
                                )
                            })),
                    ),
                )
                .child(
                    div()
                        .w(px(160.))
                        .flex_none()
                        .truncate()
                        .child(rule.name.clone()),
                )
                .child(div().w(px(80.)).flex_none().child(rule.phase.clone()))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family(t.mono_font_family.clone())
                        .child(compact(&rule.matchers)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family(t.mono_font_family.clone())
                        .child(compact(&rule.actions)),
                )
                .child(
                    widgets::button(("rule-rm", i), "Remove", cx)
                        .ghost()
                        .disabled(busy)
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.rule_call("rewrite.rm", json!({"id": rm_id}), window, cx)
                        })),
                )
        });
        v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .flex_wrap()
                    .py_1()
                    .child(div().w(px(140.)).child(widgets::input(&self.rule_name, "Rule name", cx)))
                    .child(widgets::choice(
                        "rule-phase",
                        PHASES,
                        self.rule_phase,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.rule_phase = i;
                            cx.notify();
                        },
                    ))
                    .child(widgets::label("in", cx))
                    .child(widgets::choice(
                        "rule-target",
                        TARGETS,
                        self.rule_target,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.rule_target = i;
                            cx.notify();
                        },
                    ))
                    .when(TARGETS[self.rule_target] == "header", |el| {
                        el.child(div().w(px(130.)).child(widgets::input(&self.rule_header, "Header name", cx)))
                    })
                    .child(div().flex_1().min_w(px(140.)).child(widgets::input(&self.rule_match, "Match regex", cx)))
                    .child(div().flex_1().min_w(px(140.)).child(widgets::input(&self.rule_replace, "Replacement", cx)))
                    .child(
                        widgets::button("rule-add", "Add", cx)
                            .primary()
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| view.add_rule(window, cx))),
                    ),
            )
            .when_some(self.rules_error.clone(), |el, e| el.child(widgets::banner(e, t.danger)))
            .child(
                h_flex()
                    .flex_none()
                    .h(m.row)
                    .px_3()
                    .gap_3()
                    .bg(t.table_head)
                    .child(head("Enabled", Some(64.)))
                    .child(head("Name", Some(160.)))
                    .child(head("Phase", Some(80.)))
                    .child(head("Match", None))
                    .child(head("Actions", None))
                    .child(div().w(px(70.)).flex_none()),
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
                            "Rules rewrite proxied requests and responses live, for example to strip a security header.",
                            cx,
                        ))
                    })
                    .children(rows),
            )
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
                .cursor_pointer()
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
            if self.traffic.read(cx).revision != self.ws_revision {
                self.rebuild_ws(cx);
            }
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
            _ => self.match_replace(cx),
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
                        |view: &mut Self, i, window, cx| {
                            view.tab = i;
                            if i == WEBSOCKETS {
                                view.rebuild_ws(cx);
                                view.refresh_sockets(window, cx);
                            }
                            cx.notify();
                        },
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
        let args = forward_args(&item, &text.replace("a=1", "a=2"));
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
        assert_eq!(forward_args(&resp, "HTTP/1.1 404\n\nno")["status"], 404);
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
        for key in ["host", "skip_host", "methods", "url_regex", "filter"] {
            assert!(args.get(key).is_none(), "{key} must be left out: {args}");
        }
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
                ..p
            }
        );
    }

    #[test]
    fn rule_inputs_and_hosts_parse() {
        assert_eq!(list(" a.com, *.B.com  c "), ["a.com", "*.B.com", "c"]);
        assert!(list(" , ").is_empty());
        assert_eq!(hostname("https://[::1]:8443/x"), "::1");
        assert_eq!(hostname("http://A.test:80/"), "a.test");
        assert_eq!(hostname("https://u:p@Example.org/x?y"), "example.org");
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
}

//! Repeater: edit a request, send it, read the response; tabs renamed, coloured and
//! reordered from their menu, and saved with the project (main window). WebSocket tabs
//! (`WS n`) send messages into a WebSocket (see `ws_repeater`); gRPC and GraphQL tabs are API
//! clients (see `api_client`).

use std::{
    collections::HashSet,
    io,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
};

use gpui::{
    component::{
        ActiveTheme, Disableable, Icon, IconName, Selectable, Sizable,
        button::{Button, ButtonVariants},
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{InputEvent, InputState},
        menu::{ContextMenuExt, DropdownMenu, PopupMenu, PopupMenuItem},
        resizable_panel,
        tooltip::Tooltip,
        v_flex,
    },
    prelude::*,
    *,
};
use kage_http::msg;
use kage_query::url::hostname;
use kage_rpc::paths::{create_dir_0700, write_atomic_0600};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    actions::SendRequest,
    api_client::{Edited, GraphqlClient, GraphqlForm, GrpcClient, GrpcForm},
    comparer::{DiffView, diff_lines, diff_view},
    events, field, fill,
    history::table::sender,
    identity, live,
    message::{Message, MessageView, Part, raw_text},
    preferences::Tool,
    shared::{self, Debounce, Handoff, RepeaterTab, SendOptions, SentSummary, Shared, ToolEvent},
    websocket::WsHandoff,
    widgets::{self, HIGHLIGHTS},
    ws_repeater::{WsForm, WsRepeater},
};

/// The Protocol dropdown, and the `http.send` `http` value of each choice.
const PROTOCOLS: &[&str] = &["Auto", "HTTP/1.1", "HTTP/2", "HTTP/3"];
const PROTOCOL_VALUES: [&str; 4] = ["", "1.1", "2", "3"];
/// The Redirects dropdown, and the `http.send` `follow_redirects` value of each choice.
const REDIRECTS: &[&str] = &["Redirects: never", "On-site", "In-scope", "Always"];
const REDIRECT_VALUES: [&str; 4] = ["", "on_site", "in_scope", "always"];

/// The saved tabs, under the project's data directory.
const TABS_FILE: &str = "_desktop/repeater.json";
const TABS_VERSION: u64 = 1;

/// Shortest request value (trimmed, in characters) Reflections looks for.
const REFLECT_MIN: usize = 3;
/// Most request values Reflections counts.
const REFLECT_MAX: usize = 200;

/// `http.send`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Sent {
    id: String,
    s: i64,
    len: i64,
    ms: i64,
    note: String,
    /// Similarity (0..1) of the response to the `diff` exchange's.
    sim: Option<f64>,
    warning: Option<String>,
    /// The comparison with the `diff` exchange: `status_equal`, `changed`, ….
    diff: Option<Value>,
    /// With follow_redirects: every hop, the original first.
    redirects: Vec<Value>,
}

/// The tabs file: `{"version":1,"active","next","tabs":[…]}`.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct SavedTabs {
    version: u64,
    #[serde(default)]
    active: usize,
    #[serde(default)]
    next: u64,
    #[serde(default)]
    tabs: Vec<SavedTab>,
}

/// A tab of any kind, as saved with the project or moved to another window.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub(super) enum SavedTab {
    Http(RepeaterTab),
    Ws(Named<WsForm>),
    Grpc(Named<GrpcForm>),
    Graphql(Named<GraphqlForm>),
}

/// A client tab's name and colour beside its form.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Named<T> {
    name: String,
    #[serde(default)]
    color: String,
    #[serde(default)]
    group: String,
    #[serde(flatten)]
    form: T,
}

/// Reads a tabs file; another version is an error.
fn parse_tabs(bytes: &[u8]) -> Result<SavedTabs, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    match value.get("version").and_then(Value::as_u64) {
        Some(TABS_VERSION) => serde_json::from_value(value).map_err(|e| e.to_string()),
        Some(v) => Err(format!("unknown version {v}")),
        None => Err("no version".into()),
    }
}

/// The tabs saved at `path`; `None` when nothing was saved yet.
fn read_tabs(path: &Path) -> Result<Option<SavedTabs>, String> {
    match std::fs::read(path) {
        Ok(bytes) => parse_tabs(&bytes).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Writes snapshot `generation` of the tabs to `path`; `written` holds the last generation
/// written, so a writer that ran late never replaces a newer snapshot.
fn write_tabs(
    path: &Path,
    tabs: &SavedTabs,
    generation: u64,
    written: &Mutex<u64>,
) -> Result<(), String> {
    let mut last = written
        .lock()
        .map_err(|_| "an earlier save of the tabs failed".to_owned())?;
    if generation <= *last {
        return Ok(());
    }
    let bytes = serde_json::to_vec_pretty(tabs).map_err(|e| e.to_string())?;
    if let Some(dir) = path.parent() {
        create_dir_0700(dir).map_err(|e| e.to_string())?;
    }
    write_atomic_0600(path, &bytes).map_err(|e| e.to_string())?;
    *last = generation;
    Ok(())
}

/// `wanted`, or `wanted (2)`, `wanted (3)`, … when `taken` has it.
fn unique_name(wanted: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(wanted) {
        return wanted.to_owned();
    }
    (2..)
        .map(|n| format!("{wanted} ({n})"))
        .find(|name| !taken(name))
        .unwrap_or_default()
}

/// The number a tab name ends with (`"7"`, `"WS 7"`): new tabs are numbered past it.
fn name_number(name: &str) -> Option<u64> {
    name.rsplit(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// The lowest number new tabs may take next to a tab named `name`.
fn number_after(name: &str) -> u64 {
    name_number(name).map_or(0, |n| n.saturating_add(1))
}

/// The `http.send` arguments of a send of `raw` (wire form) to `url`: its options, and the
/// earlier send whose response the reply compares with (`sim`, `diff`). `source` is the
/// recorded exchange the request came from (`""`: none), whose fingerprint "Browser
/// fingerprint" uses.
fn send_args(
    raw: String,
    url: String,
    opts: &SendOptions,
    source: &str,
    previous: Option<&str>,
) -> Value {
    let mut args = if opts.hooks {
        // Hooks run in proxy mode, which re-frames the request: kaged takes its parts, not
        // verbatim bytes.
        let parsed = msg::parse(&raw);
        let method = parsed.start.split_whitespace().next().unwrap_or("GET");
        json!({
            "method": method,
            "url": url,
            "set_header": hook_headers(&parsed.headers),
            "body": parsed.body,
            "timeout": opts.timeout,
            "hooks": true,
        })
    } else {
        json!({"raw": raw, "url": url, "timeout": opts.timeout})
    };
    // The proxy picks the protocol of a hooked send.
    if !opts.http.is_empty() && !opts.hooks {
        args["http"] = json!(opts.http);
    }
    // Hooks send through the proxy, which presents its own TLS hello.
    if !opts.hooks {
        match opts.fingerprint.as_str() {
            "source" if !source.is_empty() => {
                args["fingerprint"] = json!("source");
                args["from"] = json!(source);
            }
            f if f.starts_with("profile:") => args["fingerprint"] = json!(f),
            _ => {}
        }
    }
    if !opts.follow_redirects.is_empty() {
        args["follow_redirects"] = json!(opts.follow_redirects);
        args["max_redirects"] = json!(opts.max_redirects.clamp(1, 10));
    }
    if !opts.persona.is_empty() {
        args["persona"] = json!(opts.persona);
    }
    if let Some(id) = previous {
        args["diff"] = json!(id);
    }
    args
}

/// `set_header` lines of a hooked send: framing and `Host` dropped (the proxy sets them), and
/// repeated names merged into one line in first-seen order with the first spelling, as kaged
/// keeps one value per name (`Cookie` values joined with `; `, others with `, `).
fn hook_headers(headers: &[(String, String)]) -> Vec<String> {
    const DROPPED: [&str; 4] = [
        "host",
        "content-length",
        "transfer-encoding",
        "proxy-connection",
    ];
    let mut merged: Vec<(&str, String)> = Vec::new();
    for (k, v) in headers {
        if DROPPED.iter().any(|h| k.eq_ignore_ascii_case(h)) {
            continue;
        }
        match merged.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(k)) {
            Some((n, joined)) => {
                joined.push_str(if n.eq_ignore_ascii_case("cookie") {
                    "; "
                } else {
                    ", "
                });
                joined.push_str(v);
            }
            None => merged.push((k, v.clone())),
        }
    }
    merged
        .into_iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect()
}

/// Why a hooked send of `raw` to `url` cannot go: the proxy sets `Host` from the target and
/// refuses another one.
fn hooks_host_conflict(raw: &str, url: &str) -> Option<String> {
    let parsed = msg::parse(raw);
    let (_, host) = parsed
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))?;
    let host = host.trim();
    (!host.is_empty() && hostname(&format!("http://{host}/")) != hostname(url))
        .then(|| {
        format!(
            "Hooks send through the proxy, which sets Host from the target: set the target to {host} or turn Hooks off."
        )
    })
}

/// A timeout field's seconds, when within 1..=300.
fn parse_timeout(text: &str) -> Option<u32> {
    text.trim().parse().ok().filter(|s| (1..=300).contains(s))
}

fn send_summary(sent: &SentSummary) -> String {
    format!("{} · {} bytes · {} ms", sent.s, sent.len, sent.ms)
}

/// Request headers whose values are not worth looking for in a response.
const PLAIN_HEADERS: [&str; 14] = [
    "host",
    "content-length",
    "content-type",
    "cookie",
    "connection",
    "accept",
    "accept-encoding",
    "accept-language",
    "user-agent",
    "cache-control",
    "pragma",
    "upgrade-insecure-requests",
    "te",
    "priority",
];

static XML_TEXT: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r">([^<]+)<").expect("xml text regex"));
static XML_ATTR: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r#"="([^"]*)""#).expect("xml attribute regex"));

fn decoded(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

/// The values of `request` a response may reflect, with where each came from: query
/// parameters, the URL-encoded, JSON, multipart or XML body, cookies, headers and path
/// segments. Each value once (its first source), decoded, at least [`REFLECT_MIN`]
/// characters.
fn reflection_values(request: &str) -> Vec<(String, &'static str)> {
    let parsed = msg::parse(request);
    let mut values: Vec<(String, &'static str)> = Vec::new();
    let mut tagged = |found: Vec<String>, source: &'static str| {
        values.extend(found.into_iter().map(|v| (v, source)));
    };
    let target = parsed.start.split_whitespace().nth(1).unwrap_or_default();
    let target = target.split('#').next().unwrap_or_default();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut found = Vec::new();
    form_values(query, &mut found);
    tagged(found, "query");
    let content_type = parsed
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str())
        .unwrap_or_default();
    let ct = content_type.to_ascii_lowercase();
    let body = parsed.body.trim();
    let mut found = Vec::new();
    if ct.contains("x-www-form-urlencoded") {
        form_values(body, &mut found);
        tagged(found, "form");
    } else if ct.contains("multipart/form-data") {
        multipart_values(content_type, body, &mut found);
        tagged(found, "multipart");
    } else if (ct.contains("json") || body.starts_with(['{', '[']))
        && let Ok(json) = serde_json::from_str::<Value>(body)
    {
        json_values(&json, &mut found);
        tagged(found, "json");
    } else if ct.contains("xml") || body.starts_with('<') {
        found.extend(XML_TEXT.captures_iter(body).map(|c| c[1].trim().to_owned()));
        found.extend(XML_ATTR.captures_iter(body).map(|c| c[1].to_owned()));
        tagged(found, "xml");
    }
    let mut cookies = Vec::new();
    let mut headers = Vec::new();
    for (k, v) in &parsed.headers {
        let name = k.to_ascii_lowercase();
        if name == "cookie" {
            cookies.extend(
                v.split(';')
                    .filter_map(|c| c.split_once('='))
                    .map(|(_, value)| decoded(value.trim())),
            );
        } else if !name.starts_with("sec-") && !PLAIN_HEADERS.contains(&name.as_str()) {
            headers.push(v.trim().to_owned());
        }
    }
    tagged(cookies, "cookie");
    tagged(headers, "header");
    tagged(
        path.split('/')
            .filter(|seg| !seg.is_empty())
            .map(decoded)
            .collect(),
        "path",
    );
    let mut seen = HashSet::new();
    values.retain(|(v, _)| v.trim().chars().count() >= REFLECT_MIN && seen.insert(v.clone()));
    values.truncate(REFLECT_MAX);
    values
}

/// The decoded values of `a=1&b=2`.
fn form_values(pairs: &str, out: &mut Vec<String>) {
    for (_, value) in pairs.split('&').filter_map(|p| p.split_once('=')) {
        out.push(decoded(&value.replace('+', " ")));
    }
}

/// The text fields (no `filename`) of a `multipart/form-data` body.
fn multipart_values(content_type: &str, body: &str, out: &mut Vec<String>) {
    let Some(boundary) = content_type.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("boundary")
            .then(|| v.trim().trim_matches('"'))
    }) else {
        return;
    };
    let delimiter = format!("--{boundary}");
    for part in body.split(delimiter.as_str()).skip(1) {
        let part = part.trim_start_matches(['\r', '\n']);
        let Some((head, value)) = part
            .split_once("\r\n\r\n")
            .or_else(|| part.split_once("\n\n"))
        else {
            continue;
        };
        if head.to_ascii_lowercase().contains("filename=") {
            continue;
        }
        out.push(value.trim_end_matches(['\r', '\n']).to_owned());
    }
}

/// The string and number leaves of `json`.
fn json_values(json: &Value, out: &mut Vec<String>) {
    match json {
        Value::String(s) => out.push(s.clone()),
        Value::Number(n) => out.push(n.to_string()),
        Value::Array(items) => {
            for v in items {
                json_values(v, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                json_values(v, out);
            }
        }
        Value::Bool(_) | Value::Null => (),
    }
}

/// A request value the response contains.
#[derive(Clone, Debug, PartialEq)]
struct Reflection {
    value: String,
    count: usize,
    /// Where in the request it came from: `query`, `form`, `json`, `cookie`, ….
    source: &'static str,
}

/// Each value `response` contains and how often, in `values` order.
fn count_reflections(values: Vec<(String, &'static str)>, response: &str) -> Vec<Reflection> {
    values
        .into_iter()
        .filter_map(|(value, source)| {
            let count = response.matches(value.as_str()).count();
            (count > 0).then_some(Reflection {
                value,
                count,
                source,
            })
        })
        .collect()
}

/// A case-sensitive regex matching every reflected value, longest first (so a value that
/// contains another is matched whole).
fn reflection_pattern(reflections: &[Reflection]) -> String {
    let mut values: Vec<&str> = reflections.iter().map(|r| r.value.as_str()).collect();
    values.sort_by_key(|v| std::cmp::Reverse(v.len()));
    let alternation: Vec<String> = values.into_iter().map(regex::escape).collect();
    format!("(?:{})", alternation.join("|"))
}

/// A history message as text to search: head and body, the head only when binary.
fn searchable(msg: &Message) -> String {
    if msg.binary {
        msg.head.clone()
    } else {
        raw_text(msg)
    }
}

/// Fetches the persona keys (`persona.ls`) for a Persona dropdown; `done` gets them, `None`
/// when the call failed.
pub(super) fn load_personas<V: 'static>(
    window: &Window,
    cx: &mut Context<V>,
    done: fn(&mut V, Option<Vec<String>>),
) -> Task<()> {
    shared::spawn(
        window,
        cx,
        |mut api| async move { identity::names(&mut api, "persona.ls", "key").await },
        move |view, result, _, _| done(view, result.ok()),
    )
}

/// The Persona dropdown: "No persona" and `names`. Opening it refreshes the names
/// (`refresh`); picking one calls `pick` with the key, `""` for none.
pub(super) fn persona_menu<V: 'static>(
    id: &'static str,
    names: &[String],
    current: &str,
    cx: &Context<V>,
    refresh: fn(&mut V, &mut Window, &mut Context<V>),
    pick: fn(&mut V, String, &mut Window, &mut Context<V>),
) -> impl IntoElement {
    let view = cx.weak_entity();
    let opened = view.clone();
    let mut options = names.to_vec();
    // A persona deleted since it was picked stays visible as the choice.
    if !current.is_empty() && !options.iter().any(|n| n == current) {
        options.insert(0, current.to_owned());
    }
    let label = if current.is_empty() {
        "No persona".to_owned()
    } else {
        current.to_owned()
    };
    let current = current.to_owned();
    widgets::button(id, label, cx)
        .ghost()
        .bg(widgets::metrics(cx).input_bg)
        .border_1()
        .border_color(cx.theme().input)
        .tooltip("Send as this persona (its headers and cookies)")
        .child(Icon::new(IconName::ChevronDown).xsmall())
        .dropdown_menu(move |mut menu, _, _| {
            if options.len() > 15 {
                menu = menu.scrollable(true).max_h(px(360.));
            }
            let item = |label: &str, key: &str| {
                let view = view.clone();
                let key = key.to_owned();
                PopupMenuItem::new(label.to_owned())
                    .checked(key == current)
                    .on_click(move |_, window, cx| {
                        let _ = view.update(cx, |v, cx| pick(v, key.clone(), window, cx));
                    })
            };
            menu = menu.item(item("No persona", ""));
            for name in &options {
                menu = menu.item(item(name, name));
            }
            menu
        })
        .on_open_change(move |open, window, cx| {
            if *open {
                let _ = opened.update(cx, |v, cx| refresh(v, window, cx));
            }
        })
}

struct Tab {
    /// Finds the tab in callbacks: indexes shift and names change.
    key: usize,
    name: String,
    /// A `widgets::HIGHLIGHTS` name, `""` for none.
    color: String,
    /// The tab group, `""` for none; a group's tabs sit together in the strip.
    group: String,
    body: Body,
    /// Saves the tabs when a client tab's form changes.
    _edited: Option<Subscription>,
}

enum Body {
    Http(Box<HttpTab>),
    Ws(Entity<WsRepeater>),
    Grpc(Entity<GrpcClient>),
    Graphql(Entity<GraphqlClient>),
}

/// What `http.send` said of one send beyond its status.
struct Outcome {
    id: String,
    url: String,
    warning: Option<String>,
    /// The earlier send compared with, and the similarity of the responses.
    compare: Option<(String, f64)>,
    /// Status equality and changed JSON entries of the comparison.
    detail: String,
}

struct HttpTab {
    target: Entity<InputState>,
    request: Entity<MessageView>,
    response: Entity<MessageView>,
    /// Every send from this tab, oldest first.
    history: Vec<SentSummary>,
    at: usize,
    opts: SendOptions,
    /// The recorded exchange the request came from, `""` for none.
    source: String,
    /// Seconds; `opts.timeout` follows it while valid.
    timeout: Entity<InputState>,
    /// `history[at]`'s response is loaded once the tab shows (restored tabs).
    pending: bool,
    /// The latest send's warning and comparison.
    outcome: Option<Outcome>,
    /// Request values the shown response contains, and how often.
    reflections: Vec<Reflection>,
    reflect: Option<Task<()>>,
    /// The response panel shows the line diff against the previous send.
    diff_on: bool,
    diff: Option<DiffView>,
    diff_task: Option<Task<()>>,
    sending: Option<Task<()>>,
    load: Option<Task<()>>,
    summary: Option<String>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl HttpTab {
    /// The tab as moved to another window or saved.
    fn state(&self, name: &str, color: &str, cx: &App) -> RepeaterTab {
        let request = self.request.read(cx);
        RepeaterTab {
            name: name.to_owned(),
            color: color.to_owned(),
            target: self.target.read(cx).value().to_string(),
            request: request.text(cx),
            update_length: request.update_length(),
            sends: self.history.clone(),
            at: self.at,
            opts: self.opts.clone(),
            source: self.source.clone(),
            group: String::new(),
        }
    }
}

/// `tab` as saved with the project or moved to another window.
fn saved_tab(tab: &Tab, cx: &App) -> SavedTab {
    fn named<T>(tab: &Tab, form: T) -> Named<T> {
        Named {
            name: tab.name.clone(),
            color: tab.color.clone(),
            group: tab.group.clone(),
            form,
        }
    }
    match &tab.body {
        Body::Http(http) => SavedTab::Http(RepeaterTab {
            group: tab.group.clone(),
            ..http.state(&tab.name, &tab.color, cx)
        }),
        Body::Ws(ws) => SavedTab::Ws(named(tab, ws.read(cx).form(cx))),
        Body::Grpc(c) => SavedTab::Grpc(named(tab, c.read(cx).form(cx))),
        Body::Graphql(c) => SavedTab::Graphql(named(tab, c.read(cx).form(cx))),
    }
}

/// The tab whose name (or, with `group`, new group name) is being edited.
struct Rename {
    key: usize,
    input: Entity<InputState>,
    group: bool,
    _subscription: Subscription,
}

/// A Repeater tab being dragged to a new place in the strip.
#[derive(Clone)]
struct DraggedTab {
    key: usize,
    name: SharedString,
}

/// What follows the pointer while a tab is dragged.
struct DragLabel(SharedString);

impl Render for DragLabel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px_3()
            .py_1()
            .rounded(px(6.))
            .bg(cx.theme().secondary)
            .border_1()
            .border_color(cx.theme().border)
            .child(self.0.clone())
    }
}

/// `http.send_group` modes, as the Send group menu names them.
const GROUP_MODES: [(&str, &str); 3] = [
    ("Sequence", "sequence"),
    ("Parallel", "parallel"),
    ("Single packet", "single_packet"),
];

/// One `http.send_group` item.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GroupItem {
    i: usize,
    id: String,
    s: i64,
    ms: i64,
    len: i64,
    error: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GroupSent {
    items: Vec<GroupItem>,
}

/// `tabs` reordered so each group's tabs are contiguous, at its first tab's place; ungrouped
/// tabs keep their order. Returns the new order as indexes into `groups`.
fn grouped_order(groups: &[&str]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..groups.len()).collect();
    let first = |i: usize| {
        if groups[i].is_empty() {
            i
        } else {
            groups.iter().position(|g| *g == groups[i]).unwrap_or(i)
        }
    };
    order.sort_by_key(|&i| (first(i), i));
    order
}

/// Reorders `groups` when moving tab `ix` one place left (`step < 0`) or right (`step > 0`),
/// keeping every group's tabs contiguous: moving inside a group (or between two ungrouped tabs)
/// swaps the pair; crossing a group boundary swaps the two adjacent contiguous group units.
fn move_tab_order(groups: &[&str], ix: usize, step: isize) -> Option<Vec<usize>> {
    if step == 0 || ix >= groups.len() {
        return None;
    }
    let dir = step.signum();
    let to = ix.checked_add_signed(dir).filter(|&j| j < groups.len())?;
    let mut order: Vec<usize> = (0..groups.len()).collect();
    if groups[ix] == groups[to] {
        order.swap(ix, to);
        return Some(order);
    }
    let unit = |i: usize| {
        if groups[i].is_empty() {
            return i..i + 1;
        }
        let mut start = i;
        while start > 0 && groups[start - 1] == groups[i] {
            start -= 1;
        }
        let mut end = i + 1;
        while end < groups.len() && groups[end] == groups[i] {
            end += 1;
        }
        start..end
    };
    let a = unit(ix);
    let b = unit(to);
    let (left, right) = if a.start < b.start { (a, b) } else { (b, a) };
    debug_assert_eq!(left.end, right.start);
    order[left.start..right.end].rotate_left(left.len());
    Some(order)
}

pub(super) struct RepeaterView {
    tabs: Vec<Tab>,
    active: usize,
    /// New tabs are numbered from here.
    next: u64,
    next_key: usize,
    renaming: Option<Rename>,
    /// The Persona dropdown's keys (`persona.ls`).
    personas: Vec<String>,
    personas_task: Option<Task<()>>,
    /// Browser profiles the Fingerprint dropdown lists (`http.profiles`).
    profiles: Vec<shared::Profile>,
    profiles_task: Option<Task<()>>,
    /// Saves the tabs with the project (the main window's Repeater).
    persist: bool,
    /// The tabs file the tabs were loaded from and are saved to.
    file: Option<PathBuf>,
    /// The tabs changed since they were last saved.
    dirty: bool,
    save_debounce: Debounce,
    load_task: Option<Task<()>>,
    save_task: Option<Task<()>>,
    /// Numbers the saved snapshots.
    generation: u64,
    /// The snapshot last written.
    written: Arc<Mutex<u64>>,
    /// The tabs file could not be read or written.
    notice: Option<String>,
    /// Tabs of Repeater windows closed with no window to show them in (quit, project
    /// switch): saved after the shown tabs.
    adopted: Vec<SavedTab>,
    /// Groups whose tabs the strip hides.
    collapsed: HashSet<String>,
    group_mode: usize,
    group_task: Option<Task<()>>,
    group_error: Option<String>,
}

impl EventEmitter<ToolEvent> for RepeaterView {}

impl RepeaterView {
    pub(super) fn new(_: &mut Window, _: &mut Context<Self>) -> Self {
        Self {
            tabs: Vec::new(),
            active: 0,
            next: 1,
            next_key: 0,
            renaming: None,
            personas: Vec::new(),
            personas_task: None,
            profiles: Vec::new(),
            profiles_task: None,
            persist: false,
            file: None,
            dirty: false,
            save_debounce: Debounce::default(),
            load_task: None,
            save_task: None,
            generation: 0,
            written: Arc::new(Mutex::new(0)),
            notice: None,
            adopted: Vec::new(),
            collapsed: HashSet::new(),
            group_mode: 0,
            group_task: None,
            group_error: None,
        }
    }

    /// Saves the tabs in the project and restores them when it opens (the main window's
    /// Repeater only: two views must not write one file).
    pub(super) fn set_persist(&mut self, on: bool) {
        self.persist = on;
    }

    /// Once the daemon answers: the persona keys, then the project's saved tabs.
    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh_personas(window, cx);
        if self.profiles.is_empty() {
            self.profiles_task = Some(shared::load_profiles(window, cx, |view: &mut Self, p| {
                view.profiles_task = None;
                view.profiles = p;
            }));
        }
        if self.persist {
            self.load(window, cx);
        }
    }

    pub(super) fn reset(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.flush(cx);
        self.adopted.clear();
        self.tabs.clear();
        self.active = 0;
        self.next = 1;
        self.renaming = None;
        self.personas.clear();
        self.personas_task = None;
        self.profiles_task = None;
        self.file = None;
        self.load_task = None;
        self.notice = None;
        self.collapsed.clear();
        self.group_task = None;
        self.group_error = None;
        cx.notify();
    }

    fn refresh_personas(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.personas_task.is_none() {
            self.personas_task = Some(load_personas(window, cx, |view: &mut Self, names| {
                view.personas_task = None;
                if let Some(names) = names {
                    view.personas = names;
                }
            }));
        }
    }

    /// Restores the tabs saved in the project, once per project; tabs opened before stay,
    /// after them.
    fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let shared = cx.global::<Shared>();
        let Some(path) = shared.data.as_ref().map(|d| d.join(TABS_FILE)) else {
            return;
        };
        if self.file.as_ref() == Some(&path) || self.load_task.is_some() {
            return;
        }
        let read = path.clone();
        let job = shared.runtime.spawn_blocking(move || read_tabs(&read));
        self.load_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update_in(cx, |view, window, cx| {
                view.load_task = None;
                view.file = Some(path);
                // Tabs opened while the file loaded were not marked to save then.
                let opened = !view.tabs.is_empty();
                match result {
                    Ok(Some(saved)) => view.restore(saved, window, cx),
                    Ok(None) => (),
                    Err(e) => {
                        view.notice = Some(format!(
                            "Couldn't load the saved Repeater tabs: {e}. Changing the tabs here replaces that file."
                        ))
                    }
                }
                if opened {
                    view.changed(window, cx);
                }
                cx.notify();
            });
        }));
    }

    fn restore(&mut self, saved: SavedTabs, window: &mut Window, cx: &mut Context<Self>) {
        let opened = self.tabs.len();
        let active = self.active;
        for tab in saved.tabs {
            self.restore_tab(tab, window, cx);
        }
        self.next = self.next.max(saved.next);
        if opened == 0 {
            self.active = saved.active.min(self.tabs.len().saturating_sub(1));
            // Restoring is no change to save.
            self.dirty = false;
        } else {
            self.active = active;
        }
        self.regroup();
    }

    fn restore_tab(&mut self, tab: SavedTab, window: &mut Window, cx: &mut Context<Self>) {
        match tab {
            SavedTab::Http(state) => {
                self.restore_http(state, window, cx);
            }
            SavedTab::Ws(Named {
                name,
                color,
                group,
                form,
            }) => {
                let ws = cx.new(|cx| WsRepeater::restored(form, window, cx));
                let ix = self.push_tab(name, color, Body::Ws(ws), window, cx);
                self.tabs[ix].group = group;
            }
            SavedTab::Grpc(Named {
                name,
                color,
                group,
                form,
            }) => {
                let client = cx.new(|cx| {
                    let mut client = GrpcClient::new(window, cx);
                    client.restore(form, window, cx);
                    client
                });
                let ix = self.push_tab(name, color, Body::Grpc(client), window, cx);
                self.tabs[ix].group = group;
            }
            SavedTab::Graphql(Named {
                name,
                color,
                group,
                form,
            }) => {
                let client = cx.new(|cx| {
                    let mut client = GraphqlClient::new(window, cx);
                    client.restore(form, window, cx);
                    client
                });
                let ix = self.push_tab(name, color, Body::Graphql(client), window, cx);
                self.tabs[ix].group = group;
            }
        }
    }

    /// A tab from `state` (a saved tab, or one moved from another window); the response of
    /// the send it shows loads once the tab shows.
    fn restore_http(
        &mut self,
        state: RepeaterTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> usize {
        let tab = self.http_tab(&state.target, window, cx);
        let ix = self.push_tab(
            state.name,
            state.color,
            Body::Http(Box::new(tab)),
            window,
            cx,
        );
        self.tabs[ix].group = state.group;
        if let Some(Tab {
            body: Body::Http(tab),
            ..
        }) = self.tabs.get_mut(ix)
        {
            tab.request.update(cx, |r, cx| {
                r.set_text(&state.request, window, cx);
                r.set_update_length(state.update_length);
            });
            tab.opts = state.opts;
            tab.source = state.source;
            tab.opts.timeout = tab.opts.timeout.clamp(1, 300);
            fill(&tab.timeout, tab.opts.timeout.to_string(), window, cx);
            tab.at = state.at.min(state.sends.len().saturating_sub(1));
            tab.history = state.sends;
            tab.summary = tab.history.get(tab.at).map(send_summary);
            tab.pending = !tab.history.is_empty();
        }
        ix
    }

    /// An HTTP tab sending to `target`.
    fn http_tab(&mut self, target: &str, window: &mut Window, cx: &mut Context<Self>) -> HttpTab {
        let input = field("https://host:443", window, cx);
        fill(&input, target.to_owned(), window, cx);
        let timeout = field("30", window, cx);
        fill(&timeout, "30", window, cx);
        let send = sender(cx);
        let request = cx.new(|cx| {
            let mut v = MessageView::new("Request", Part::Req, true, window, cx);
            v.set_sender(send.clone());
            v.set_length_toggle(true);
            v.set_origin(Some(target.to_owned()));
            v
        });
        let response = cx.new(|cx| {
            let mut v = MessageView::new("Response", Part::Resp, false, window, cx);
            v.set_sender(send);
            v
        });
        let editor = request.clone();
        let text = request.read(cx).editor().clone();
        let subscriptions = vec![
            // Keeps the request editor's origin in step with the target.
            cx.subscribe_in(
                &input,
                window,
                move |view, input, e: &InputEvent, window, cx| {
                    if matches!(e, InputEvent::Change) {
                        let origin = input.read(cx).value().trim().to_owned();
                        editor.update(cx, |r, _| r.set_origin(Some(origin)));
                        view.changed(window, cx);
                    }
                },
            ),
            cx.subscribe_in(&text, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) {
                    view.changed(window, cx);
                }
            }),
            // "Update Content-Length" toggled.
            cx.subscribe_in(&request, window, |view, _, _: &Edited, window, cx| {
                view.changed(window, cx)
            }),
            cx.subscribe_in(
                &timeout,
                window,
                |view, input, e: &InputEvent, window, cx| {
                    if !matches!(e, InputEvent::Change) {
                        return;
                    }
                    let seconds = parse_timeout(&input.read(cx).value());
                    let tab = view.tabs.iter_mut().find_map(|t| match &mut t.body {
                        Body::Http(tab) if tab.timeout == *input => Some(tab),
                        _ => None,
                    });
                    if let (Some(tab), Some(seconds)) = (tab, seconds) {
                        tab.opts.timeout = seconds;
                        view.changed(window, cx);
                    }
                },
            ),
        ];
        HttpTab {
            target: input,
            request,
            response,
            history: Vec::new(),
            at: 0,
            opts: SendOptions::default(),
            source: String::new(),
            timeout,
            pending: false,
            outcome: None,
            reflections: Vec::new(),
            reflect: None,
            diff_on: false,
            diff: None,
            diff_task: None,
            sending: None,
            load: None,
            summary: None,
            error: None,
            _subscriptions: subscriptions,
        }
    }

    fn new_tab(&mut self, target: &str, window: &mut Window, cx: &mut Context<Self>) -> usize {
        let tab = self.http_tab(target, window, cx);
        self.push_tab(
            self.next.to_string(),
            String::new(),
            Body::Http(Box::new(tab)),
            window,
            cx,
        )
    }

    /// A WebSocket tab for `h`'s socket (one that connects on its own without an id).
    fn new_ws_tab(&mut self, h: WsHandoff, window: &mut Window, cx: &mut Context<Self>) {
        let ws = cx.new(|cx| WsRepeater::new(h, window, cx));
        self.push_tab(
            format!("WS {}", self.next),
            String::new(),
            Body::Ws(ws),
            window,
            cx,
        );
    }

    fn new_blank_ws_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ws = cx.new(|cx| WsRepeater::blank(window, cx));
        self.push_tab(
            format!("WS {}", self.next),
            String::new(),
            Body::Ws(ws),
            window,
            cx,
        );
    }

    fn new_grpc_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let client = cx.new(|cx| GrpcClient::new(window, cx));
        let name = format!("gRPC {}", self.next);
        self.push_tab(name, String::new(), Body::Grpc(client), window, cx);
    }

    fn new_graphql_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let client = cx.new(|cx| GraphqlClient::new(window, cx));
        let name = format!("GraphQL {}", self.next);
        self.push_tab(name, String::new(), Body::Graphql(client), window, cx);
    }

    fn new_http_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ix = self.new_tab("", window, cx);
        if let Some(request) = self.request_of(ix) {
            request.update(cx, |r, cx| {
                r.set_text("GET / HTTP/1.1\nHost: \n\n", window, cx)
            });
        }
    }

    /// The tab names, in order (the palette's "Repeater tab: …").
    pub(super) fn tab_names(&self) -> Vec<String> {
        self.tabs.iter().map(|t| t.name.clone()).collect()
    }

    /// Shows tab `ix`.
    pub(super) fn activate(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        if ix < self.tabs.len() {
            self.active = ix;
            self.changed(window, cx);
            cx.notify();
        }
    }

    /// Adds a tab named `name` (made unique) and shows it.
    fn push_tab(
        &mut self,
        name: String,
        color: String,
        body: Body,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> usize {
        fn watch<E: EventEmitter<Edited>>(
            client: &Entity<E>,
            window: &Window,
            cx: &mut Context<RepeaterView>,
        ) -> Option<Subscription> {
            Some(
                cx.subscribe_in(client, window, |view, _, _: &Edited, window, cx| {
                    view.changed(window, cx)
                }),
            )
        }
        let edited = match &body {
            Body::Http(_) => None,
            Body::Ws(e) => watch(e, window, cx),
            Body::Grpc(e) => watch(e, window, cx),
            Body::Graphql(e) => watch(e, window, cx),
        };
        let name = unique_name(&name, |n| self.tabs.iter().any(|t| t.name == n));
        self.next = self.next.max(number_after(&name));
        self.tabs.push(Tab {
            key: self.next_key,
            name,
            color,
            group: String::new(),
            body,
            _edited: edited,
        });
        self.next_key += 1;
        self.active = self.tabs.len() - 1;
        self.changed(window, cx);
        cx.notify();
        self.active
    }

    /// HTTP tab `ix`'s request editor.
    fn request_of(&self, ix: usize) -> Option<Entity<MessageView>> {
        match self.tabs.get(ix).map(|t| &t.body) {
            Some(Body::Http(tab)) => Some(tab.request.clone()),
            _ => None,
        }
    }

    /// A new tab from another tool.
    pub(super) fn open(&mut self, handoff: Handoff, window: &mut Window, cx: &mut Context<Self>) {
        match handoff {
            Handoff::Text(text) => {
                let ix = self.new_tab("", window, cx);
                if let Some(request) = self.request_of(ix) {
                    request.update(cx, |r, cx| r.set_text(&text, window, cx));
                }
            }
            Handoff::Request { text, url } => {
                let ix = self.new_tab(msg::origin(&url), window, cx);
                if let Some(request) = self.request_of(ix) {
                    request.update(cx, |r, cx| r.set_text(&text, window, cx));
                }
            }
            Handoff::Exchange { id, url } => {
                let ix = self.new_tab(msg::origin(&url), window, cx);
                if let Some(key) = self.tabs.get(ix).map(|t| t.key) {
                    self.load_request(key, id, window, cx);
                }
            }
            Handoff::WebSocket(h) => self.new_ws_tab(h, window, cx),
            Handoff::RepeaterTab(saved) => {
                self.restore_tab(*saved, window, cx);
                self.regroup();
            }
            Handoff::Bytes(_) => {}
        }
    }

    /// Tabs of a Repeater window that closed: shown here, after the others.
    pub(super) fn adopt(
        &mut self,
        tabs: Vec<SavedTab>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        for tab in tabs {
            self.restore_tab(tab, window, cx);
        }
        self.regroup();
    }

    /// Tabs of a Repeater window closed with no window to show them in (quit, project switch):
    /// saved with the others.
    pub(super) fn adopt_unshown(&mut self, tabs: Vec<SavedTab>, _: &mut Context<Self>) {
        self.adopted.extend(tabs);
        self.dirty |= self.file.is_some();
    }

    /// Makes exchange `id` tab `key`'s source and fills its request with that exchange's.
    fn load_request(
        &mut self,
        key: usize,
        id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self.http_mut(key) else {
            return;
        };
        tab.source.clone_from(&id);
        self.fill_request(key, id, window, cx);
    }

    /// Fills tab `key`'s request with exchange `id`'s (credentials revealed: it is resent).
    fn fill_request(
        &mut self,
        key: usize,
        id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self.http_mut(key) else {
            return;
        };
        let request = tab.request.clone();
        request.update(cx, |r, cx| r.set_status(Some("Loading…".into()), cx));
        let task = shared::request(
            window,
            cx,
            true,
            "history.message",
            json!({"id": id, "part": "req", "reveal": true}),
            move |view: &mut Self, result: Result<Message, String>, window, cx| {
                match result {
                    Ok(msg) => request.update(cx, |r, cx| r.set_text(&raw_text(&msg), window, cx)),
                    Err(e) => request.update(cx, |r, cx| r.set_status(Some(e), cx)),
                }
                if let Some(tab) = view.http_mut(key) {
                    tab.load = None;
                }
            },
        );
        if let Some(tab) = self.http_mut(key) {
            tab.load = Some(task);
        }
    }

    fn http_mut(&mut self, key: usize) -> Option<&mut HttpTab> {
        self.tabs.iter_mut().find_map(|t| match &mut t.body {
            Body::Http(tab) if t.key == key => Some(&mut **tab),
            _ => None,
        })
    }

    fn active_http(&mut self) -> Option<&mut HttpTab> {
        match self.tabs.get_mut(self.active).map(|t| &mut t.body) {
            Some(Body::Http(tab)) => Some(&mut **tab),
            _ => None,
        }
    }

    fn close_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.close_tab_at(self.active, window, cx);
    }

    fn close_tab_at(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        if ix < self.tabs.len() {
            let tab = self.tabs.remove(ix);
            if self.renaming.as_ref().is_some_and(|r| r.key == tab.key) {
                self.renaming = None;
            }
            if self.active > ix {
                self.active -= 1;
            }
            self.active = self.active.min(self.tabs.len().saturating_sub(1));
            self.changed(window, cx);
            cx.notify();
        }
    }

    /// Moves tab `ix` one place left (`-1`) or right (`1`), moving whole groups across group
    /// boundaries; the shown tab stays shown.
    fn move_by(&mut self, ix: usize, step: isize, window: &mut Window, cx: &mut Context<Self>) {
        let order = {
            let groups: Vec<&str> = self.tabs.iter().map(|t| t.group.as_str()).collect();
            move_tab_order(&groups, ix, step)
        };
        let Some(order) = order else {
            return;
        };
        let active = self.tabs.get(self.active).map(|t| t.key);
        let mut old: Vec<Option<Tab>> = std::mem::take(&mut self.tabs)
            .into_iter()
            .map(Some)
            .collect();
        self.tabs = order.into_iter().filter_map(|i| old[i].take()).collect();
        if let Some(key) = active {
            self.active = self.tabs.iter().position(|t| t.key == key).unwrap_or(0);
        }
        self.changed(window, cx);
        cx.notify();
    }

    /// A copy of HTTP tab `ix` beside it: target, request, group and options, no sends.
    fn duplicate(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(Tab {
            name,
            color,
            group,
            body: Body::Http(tab),
            ..
        }) = self.tabs.get(ix)
        else {
            return;
        };
        let mut state = tab.state(name, color, cx);
        state.group = group.clone();
        state.sends.clear();
        state.at = 0;
        let copy = self.restore_http(state, window, cx);
        let tab = self.tabs.remove(copy);
        self.tabs.insert(ix + 1, tab);
        self.active = ix + 1;
        self.regroup();
        self.changed(window, cx);
        cx.notify();
    }

    fn set_color(&mut self, ix: usize, color: &str, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get_mut(ix) {
            tab.color = color.to_owned();
            self.changed(window, cx);
            cx.notify();
        }
    }

    /// Edits tab `ix`'s name in place of its label.
    fn start_rename(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(ix) else {
            return;
        };
        let key = tab.key;
        let input = cx.new(|cx| InputState::new(window, cx));
        fill(&input, tab.name.clone(), window, cx);
        input.update(cx, |s, cx| {
            s.focus(window, cx);
            s.select_all(window, cx);
        });
        let subscription =
            cx.subscribe_in(&input, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                    view.finish_rename(true, window, cx);
                }
            });
        self.renaming = Some(Rename {
            key,
            input,
            group: false,
            _subscription: subscription,
        });
        cx.notify();
    }

    /// Asks for a new group name for tab `ix` in place of its label.
    fn start_new_group(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(ix) else {
            return;
        };
        let key = tab.key;
        let input = cx.new(|cx| InputState::new(window, cx).placeholder("Group name"));
        input.update(cx, |s, cx| s.focus(window, cx));
        let subscription =
            cx.subscribe_in(&input, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                    view.finish_rename(true, window, cx);
                }
            });
        self.renaming = Some(Rename {
            key,
            input,
            group: true,
            _subscription: subscription,
        });
        cx.notify();
    }

    /// Puts tab `ix` in `group` (`""`: none), beside the group's other tabs.
    fn set_group(&mut self, ix: usize, group: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get_mut(ix) else {
            return;
        };
        tab.group = group.to_owned();
        self.regroup();
        self.changed(window, cx);
        cx.notify();
    }

    /// Keeps each group's tabs together; the shown tab stays shown.
    fn regroup(&mut self) {
        let active = self.tabs.get(self.active).map(|t| t.key);
        let order = {
            let groups: Vec<&str> = self.tabs.iter().map(|t| t.group.as_str()).collect();
            grouped_order(&groups)
        };
        let mut old: Vec<Option<Tab>> = std::mem::take(&mut self.tabs)
            .into_iter()
            .map(Some)
            .collect();
        self.tabs = order.into_iter().filter_map(|i| old[i].take()).collect();
        if let Some(key) = active {
            self.active = self.tabs.iter().position(|t| t.key == key).unwrap_or(0);
        }
    }

    /// The groups the tabs use, in strip order.
    fn groups(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for t in &self.tabs {
            if !t.group.is_empty() && !out.contains(&t.group) {
                out.push(t.group.clone());
            }
        }
        out
    }

    /// Drops dragged tab `key` at tab `to`'s place, taking `to`'s group.
    fn drop_tab(&mut self, key: usize, to: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(from) = self.tabs.iter().position(|t| t.key == key) else {
            return;
        };
        let Some(target_key) = self.tabs.get(to).map(|t| t.key) else {
            return;
        };
        if target_key == key {
            return;
        }
        let active = self.tabs.get(self.active).map(|t| t.key);
        let mut tab = self.tabs.remove(from);
        tab.group = self
            .tabs
            .iter()
            .find(|t| t.key == target_key)
            .map(|t| t.group.clone())
            .unwrap_or_default();
        let at = self
            .tabs
            .iter()
            .position(|t| t.key == target_key)
            .unwrap_or(self.tabs.len());
        let at = if from <= at { at + 1 } else { at };
        self.tabs.insert(at.min(self.tabs.len()), tab);
        self.regroup();
        if let Some(k) = active {
            self.active = self.tabs.iter().position(|t| t.key == k).unwrap_or(0);
        }
        self.changed(window, cx);
        cx.notify();
    }

    /// Shows or hides the tabs of `group` in the strip.
    fn toggle_group(&mut self, group: String, cx: &mut Context<Self>) {
        if !self.collapsed.remove(&group) {
            self.collapsed.insert(group);
        }
        cx.notify();
    }

    /// Sends the HTTP tabs of the shown tab's group together (`mode`: `http.send_group`'s).
    fn send_group(&mut self, mode: &'static str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(group) = self
            .tabs
            .get(self.active)
            .map(|t| t.group.clone())
            .filter(|g| !g.is_empty())
        else {
            return;
        };
        if self.group_task.is_some() {
            return;
        }
        let mut keys = Vec::new();
        let mut requests = Vec::new();
        let mut opts = None;
        for tab in &self.tabs {
            let Body::Http(http) = &tab.body else {
                continue;
            };
            if tab.group != group {
                continue;
            }
            let target = http.target.read(cx).value().trim().to_owned();
            if !target.starts_with("http://") && !target.starts_with("https://") {
                self.group_error = Some(format!(
                    "{}: enter the target as http(s)://host[:port].",
                    tab.name
                ));
                cx.notify();
                return;
            }
            let request = http.request.read(cx);
            let raw = msg::to_wire_with(&request.text(cx), request.update_length());
            let url = msg::target_url(&target, raw.lines().next().unwrap_or_default());
            requests.push(json!({"raw": raw, "url": url}));
            keys.push(tab.key);
            if self.tabs.get(self.active).is_some_and(|a| a.key == tab.key) || opts.is_none() {
                opts = Some(http.opts.clone());
            }
        }
        if requests.len() < 2 {
            self.group_error = Some(format!("Group {group} needs at least 2 HTTP tabs."));
            cx.notify();
            return;
        }
        let opts = opts.unwrap_or_default();
        let mut args = json!({"requests": requests, "mode": mode, "timeout": opts.timeout});
        if !opts.http.is_empty() {
            args["http"] = json!(opts.http);
        }
        if !opts.persona.is_empty() {
            args["persona"] = json!(opts.persona);
        }
        self.group_error = None;
        self.group_task = Some(shared::request_abortable(
            window,
            cx,
            true,
            "http.send_group",
            args,
            move |view: &mut Self, result: Result<GroupSent, String>, window, cx| {
                view.group_task = None;
                let sent = match result {
                    Ok(s) => s,
                    Err(e) => {
                        view.group_error = Some(e);
                        cx.notify();
                        return;
                    }
                };
                for item in sent.items {
                    let Some(&key) = keys.get(item.i) else {
                        continue;
                    };
                    let Some(tab) = view.http_mut(key) else {
                        continue;
                    };
                    if let Some(e) = item.error.filter(|e| !e.is_empty()) {
                        tab.error = Some(e);
                        continue;
                    }
                    if item.id.is_empty() {
                        continue;
                    }
                    let summary = SentSummary {
                        id: item.id.clone(),
                        s: u16::try_from(item.s).unwrap_or_default(),
                        len: u64::try_from(item.len).unwrap_or_default(),
                        ms: u64::try_from(item.ms).unwrap_or_default(),
                        t: events::now(),
                    };
                    tab.error = None;
                    tab.outcome = None;
                    tab.diff = None;
                    tab.diff_task = None;
                    tab.summary = Some(send_summary(&summary));
                    tab.history.push(summary);
                    tab.at = tab.history.len() - 1;
                    tab.pending = true;
                }
                // The shown tab loads its new response now; the others when shown.
                if let Some(Tab {
                    key,
                    body: Body::Http(tab),
                    ..
                }) = view.tabs.get_mut(view.active)
                    && tab.pending
                    && let Some(id) = tab.history.get(tab.at).map(|s| s.id.clone())
                {
                    let key = *key;
                    tab.pending = false;
                    tab.response
                        .update(cx, |r, cx| r.load(Some(id.clone()), window, cx));
                    view.reflect(key, id, window, cx);
                    view.refresh_diff(key, window, cx);
                }
                view.changed(window, cx);
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// Ends the rename: `commit` takes the typed name (made unique; blank keeps the old).
    fn finish_rename(&mut self, commit: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(rename) = self.renaming.take() else {
            return;
        };
        let wanted = rename.input.read(cx).value().trim().to_owned();
        let ix = self.tabs.iter().position(|t| t.key == rename.key);
        if rename.group {
            if let Some(ix) = ix
                && commit
                && !wanted.is_empty()
            {
                self.set_group(ix, &wanted, window, cx);
            }
            cx.notify();
            return;
        }
        if let Some(ix) = ix
            && commit
            && !wanted.is_empty()
            && wanted != self.tabs[ix].name
        {
            let name = unique_name(&wanted, |n| {
                self.tabs.iter().any(|t| t.key != rename.key && t.name == n)
            });
            self.next = self.next.max(number_after(&name));
            self.tabs[ix].name = name;
            self.changed(window, cx);
        }
        cx.notify();
    }

    /// What reopens tab `ix` in another Repeater.
    fn tab_handoff(&self, ix: usize, cx: &App) -> Option<Handoff> {
        let tab = self.tabs.get(ix)?;
        Some(Handoff::RepeaterTab(Box::new(saved_tab(tab, cx))))
    }

    /// Every tab, as saved (a Repeater window closing hands them to the main one).
    pub(super) fn saved_tabs(&self, cx: &App) -> Vec<SavedTab> {
        self.tabs.iter().map(|tab| saved_tab(tab, cx)).collect()
    }

    /// "Move to new window": the tab reopens in a new Repeater window.
    fn move_tab(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(handoff) = self.tab_handoff(ix, cx) {
            cx.emit(ToolEvent::Detach(Tool::Repeater, Some(handoff)));
            self.close_tab_at(ix, window, cx);
        }
    }

    /// The tabs changed: saved within a second (when saved with the project).
    fn changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.file.is_some() {
            self.dirty = true;
            self.save_debounce.schedule(window, cx, 1000, Self::save);
        }
    }

    fn snapshot(&self, cx: &App) -> SavedTabs {
        let mut tabs = self.saved_tabs(cx);
        tabs.extend(self.adopted.iter().cloned());
        SavedTabs {
            version: TABS_VERSION,
            active: self.active,
            next: self.next,
            tabs,
        }
    }

    /// Writes the tabs off the UI thread.
    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.dirty {
            return;
        }
        let Some(path) = self.file.clone() else {
            return;
        };
        self.dirty = false;
        self.generation += 1;
        let (tabs, generation, written) =
            (self.snapshot(cx), self.generation, self.written.clone());
        let job = cx
            .global::<Shared>()
            .runtime
            .spawn_blocking(move || write_tabs(&path, &tabs, generation, &written));
        self.save_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update(cx, |view, cx| {
                view.save_task = None;
                match result {
                    Ok(()) => view.notice = None,
                    Err(e) => view.notice = Some(format!("Couldn't save the Repeater tabs: {e}")),
                }
                cx.notify();
            });
        }));
    }

    /// Writes unsaved tabs now (the project is closing).
    pub(super) fn flush(&mut self, cx: &mut Context<Self>) {
        self.save_debounce.cancel();
        self.save_task = None;
        if !std::mem::take(&mut self.dirty) {
            return;
        }
        let Some(path) = self.file.clone() else {
            return;
        };
        self.generation += 1;
        if let Err(e) = write_tabs(&path, &self.snapshot(cx), self.generation, &self.written) {
            cx.emit(ToolEvent::Error(format!(
                "Couldn't save the Repeater tabs: {e}"
            )));
        }
    }

    fn send(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(Tab {
            key,
            body: Body::Http(tab),
            ..
        }) = self.tabs.get_mut(self.active)
        else {
            return;
        };
        if tab.sending.is_some() {
            return;
        }
        let key = *key;
        let target = tab.target.read(cx).value().trim().to_owned();
        if !target.starts_with("http://") && !target.starts_with("https://") {
            tab.error = Some("Enter the target as http(s)://host[:port].".into());
            cx.notify();
            return;
        }
        let Some(timeout) = parse_timeout(&tab.timeout.read(cx).value()) else {
            tab.error = Some("Enter a timeout of 1 to 300 seconds.".into());
            cx.notify();
            return;
        };
        tab.opts.timeout = timeout;
        let origin = target.clone();
        tab.request.update(cx, |r, _| r.set_origin(Some(origin)));
        let text = tab.request.read(cx).text(cx);
        let raw = msg::to_wire_with(&text, tab.request.read(cx).update_length());
        let url = msg::target_url(&target, raw.lines().next().unwrap_or_default());
        if tab.opts.hooks
            && let Some(e) = hooks_host_conflict(&raw, &url)
        {
            tab.error = Some(e);
            cx.notify();
            return;
        }
        let previous = tab.history.last().map(|s| s.id.clone());
        let args = send_args(
            raw,
            url.clone(),
            &tab.opts,
            &tab.source,
            previous.as_deref(),
        );
        tab.error = None;
        tab.summary = Some("Sending…".into());
        // Cancel (dropping the task) stops the call itself, not only its reply.
        tab.sending = Some(shared::request_abortable(
            window,
            cx,
            true,
            "http.send",
            args,
            move |view: &mut Self, result: Result<Sent, String>, window, cx| {
                let Some(tab) = view.http_mut(key) else {
                    return;
                };
                tab.sending = None;
                tab.summary = None;
                let sent = match result {
                    Ok(sent) if sent.id.is_empty() => {
                        tab.error = Some(if sent.note.is_empty() {
                            "The daemon recorded no exchange.".into()
                        } else {
                            sent.note
                        });
                        return;
                    }
                    Ok(sent) => sent,
                    Err(e) => {
                        tab.error = Some(e);
                        return;
                    }
                };
                let summary = SentSummary {
                    id: sent.id.clone(),
                    s: u16::try_from(sent.s).unwrap_or_default(),
                    len: u64::try_from(sent.len).unwrap_or_default(),
                    ms: u64::try_from(sent.ms).unwrap_or_default(),
                    t: events::now(),
                };
                tab.summary = Some(match sent.redirects.len() {
                    0 | 1 => send_summary(&summary),
                    2 => format!("↪ 1 redirect · {}", send_summary(&summary)),
                    n => format!("↪ {} redirects · {}", n - 1, send_summary(&summary)),
                });
                tab.history.push(summary);
                tab.at = tab.history.len() - 1;
                tab.pending = false;
                tab.outcome = Some(Outcome {
                    id: sent.id.clone(),
                    url,
                    warning: sent.warning,
                    compare: previous.zip(sent.sim),
                    detail: diff_detail(sent.diff.as_ref()),
                });
                let id = sent.id;
                tab.response
                    .update(cx, |r, cx| r.load(Some(id.clone()), window, cx));
                view.reflect(key, id, window, cx);
                view.refresh_diff(key, window, cx);
                view.changed(window, cx);
            },
        ));
        cx.notify();
    }

    fn cancel(&mut self, cx: &mut Context<Self>) {
        // Dropping the group request aborts it.
        let group = self.group_task.take().is_some();
        if let Some(tab) = self.active_http() {
            let single = tab.sending.take().is_some();
            if single || group {
                tab.summary = Some("Cancelled".into());
            }
        }
        cx.notify();
    }

    /// Counts the request values of send `id` in its response, off the UI thread.
    fn reflect(&mut self, key: usize, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let task = shared::spawn(
            window,
            cx,
            move |mut api| async move {
                // Cookies and credential headers are redacted unless revealed (a mutating,
                // audited read: the read-write session): their values are reflections too.
                let request = live::call::<Message>(
                    &mut api,
                    false,
                    "history.message",
                    json!({"id": &id, "part": "req", "reveal": true}),
                )
                .await?;
                let response = live::call::<Message>(
                    &mut api,
                    true,
                    "history.message",
                    json!({"id": &id, "part": "resp"}),
                )
                .await?;
                tokio::task::spawn_blocking(move || {
                    let values = reflection_values(&searchable(&request));
                    count_reflections(values, &searchable(&response))
                })
                .await
                .map_err(|e| e.to_string())
            },
            move |view: &mut Self, result, _, _| {
                if let Some(tab) = view.http_mut(key) {
                    tab.reflect = None;
                    tab.reflections = result.unwrap_or_default();
                }
            },
        );
        if let Some(tab) = self.http_mut(key) {
            tab.reflections.clear();
            tab.reflect = Some(task);
        }
    }

    /// Diffs the shown send's response against the previous send's, while the Diff toggle is
    /// on.
    fn refresh_diff(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.http_mut(key) else {
            return;
        };
        tab.diff = None;
        tab.diff_task = None;
        let ids = tab.at.checked_sub(1).and_then(|prev| {
            Some((
                tab.history.get(prev)?.id.clone(),
                tab.history.get(tab.at)?.id.clone(),
            ))
        });
        let Some((a, b)) = ids.filter(|_| tab.diff_on) else {
            return;
        };
        let task = shared::request(
            window,
            cx,
            false,
            "diff",
            json!({"a": a, "b": b, "side": "res", "text_diff": "line", "context": 3}),
            move |view: &mut Self, result: Result<Value, String>, _, cx| {
                let Some(tab) = view.http_mut(key) else {
                    return;
                };
                tab.diff_task = None;
                match result {
                    Ok(v) => tab.diff = Some(diff_view(&v)),
                    Err(e) => tab.error = Some(e),
                }
                cx.notify();
            },
        );
        if let Some(tab) = self.http_mut(key) {
            tab.diff_task = Some(task);
        }
        cx.notify();
    }

    fn toggle_diff(&mut self, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return;
        };
        let key = tab.key;
        if let Body::Http(tab) = &mut tab.body {
            tab.diff_on = on;
            self.refresh_diff(key, window, cx);
        }
    }

    /// Shows send `at` of the shown tab: its response and request.
    fn go_to(&mut self, at: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(Tab {
            key,
            body: Body::Http(tab),
            ..
        }) = self.tabs.get_mut(self.active)
        else {
            return;
        };
        let Some(sent) = tab.history.get(at) else {
            return;
        };
        let (key, id) = (*key, sent.id.clone());
        tab.summary = Some(send_summary(sent));
        tab.at = at;
        tab.error = None;
        tab.pending = false;
        tab.response
            .update(cx, |r, cx| r.load(Some(id.clone()), window, cx));
        // A send's request: the source exchange (Browser fingerprint) stays.
        self.fill_request(key, id.clone(), window, cx);
        self.reflect(key, id, window, cx);
        self.refresh_diff(key, window, cx);
        self.changed(window, cx);
        cx.notify();
    }

    /// Shows the previous (`-1`) or next (`1`) send of this tab.
    fn navigate(&mut self, step: isize, window: &mut Window, cx: &mut Context<Self>) {
        let at = match self.tabs.get(self.active).map(|t| &t.body) {
            Some(Body::Http(tab)) => tab.at.checked_add_signed(step),
            _ => None,
        };
        if let Some(at) = at {
            self.go_to(at, window, cx);
        }
    }

    /// Loads the shown restored tab's response.
    fn load_pending(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(Tab {
            key,
            body: Body::Http(tab),
            ..
        }) = self.tabs.get_mut(self.active)
        else {
            return;
        };
        if !std::mem::take(&mut tab.pending) {
            return;
        }
        let Some(id) = tab.history.get(tab.at).map(|s| s.id.clone()) else {
            return;
        };
        let key = *key;
        tab.response
            .update(cx, |r, cx| r.load(Some(id.clone()), window, cx));
        self.reflect(key, id, window, cx);
        self.refresh_diff(key, window, cx);
    }

    /// Opens the latest send's response and the one it was compared with in Comparer.
    fn compare(&mut self, cx: &mut Context<Self>) {
        let Some(Body::Http(tab)) = self.tabs.get(self.active).map(|t| &t.body) else {
            return;
        };
        let Some(Outcome {
            id,
            url,
            compare: Some((previous, _)),
            ..
        }) = &tab.outcome
        else {
            return;
        };
        let (earlier, later) = (
            Handoff::Exchange {
                id: previous.clone(),
                url: url.clone(),
            },
            Handoff::Exchange {
                id: id.clone(),
                url: url.clone(),
            },
        );
        cx.emit(ToolEvent::SendTo(Tool::Comparer, earlier));
        cx.emit(ToolEvent::SendTo(Tool::Comparer, later));
        cx.emit(ToolEvent::Show(Tool::Comparer));
    }

    /// The send history menu's lines: `#i  status  length  ms  time`.
    fn send_lines(&self) -> (Vec<SharedString>, usize) {
        match self.tabs.get(self.active).map(|t| &t.body) {
            Some(Body::Http(tab)) => {
                let lines = tab
                    .history
                    .iter()
                    .enumerate()
                    .map(|(i, s)| {
                        let time = events::local_time(s.t, "%H:%M:%S");
                        format!("#{}  {}  {} B  {} ms  {time}", i + 1, s.s, s.len, s.ms).into()
                    })
                    .collect();
                (lines, tab.at)
            }
            _ => (Vec::new(), 0),
        }
    }

    /// The shown tab's reflections and its response view.
    fn reflections(&self) -> Option<(Vec<Reflection>, Entity<MessageView>)> {
        match self.tabs.get(self.active).map(|t| &t.body) {
            Some(Body::Http(tab)) => Some((tab.reflections.clone(), tab.response.clone())),
            _ => None,
        }
    }

    fn set_option(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        set: impl FnOnce(&mut SendOptions),
    ) {
        if let Some(tab) = self.active_http() {
            set(&mut tab.opts);
            self.changed(window, cx);
            cx.notify();
        }
    }

    /// The tab strip: group chips (click to fold a group), colour dots, the name being
    /// edited, each tab's menu; tabs drag to a new place (and into the group dropped on).
    fn strip_tabs(&self, cx: &Context<Self>) -> Div {
        let m = widgets::metrics(cx);
        let t = cx.theme();
        let count = self.tabs.len();
        let groups = self.groups();
        let mut items: Vec<AnyElement> = Vec::new();
        let mut last_group = String::new();
        for (i, tab) in self.tabs.iter().enumerate() {
            if !tab.group.is_empty() && tab.group != last_group {
                let group = tab.group.clone();
                let folded = self.collapsed.contains(&group);
                let n = self.tabs.iter().filter(|x| x.group == group).count();
                items.push(
                    Button::new(("repeater-group", i))
                        .ghost()
                        .xsmall()
                        .icon(if folded {
                            IconName::ChevronRight
                        } else {
                            IconName::ChevronDown
                        })
                        .label(format!("{group} ({n})"))
                        .tooltip(if folded {
                            "Show this group's tabs"
                        } else {
                            "Hide this group's tabs"
                        })
                        .on_click(
                            cx.listener(move |view, _, _, cx| view.toggle_group(group.clone(), cx)),
                        )
                        .into_any_element(),
                );
            }
            last_group = tab.group.clone();
            if i != self.active && !tab.group.is_empty() && self.collapsed.contains(&tab.group) {
                continue;
            }
            if let Some(rename) = self.renaming.as_ref().filter(|r| r.key == tab.key) {
                items.push(
                    div()
                        .id(("repeater-rename", tab.key))
                        .w(px(160.))
                        .capture_key_down(cx.listener(|view, e: &KeyDownEvent, window, cx| {
                            if e.keystroke.key == "escape" {
                                cx.stop_propagation();
                                view.finish_rename(false, window, cx);
                            }
                        }))
                        .child(widgets::input(
                            &rename.input,
                            if rename.group {
                                "Group name"
                            } else {
                                "Tab name"
                            },
                            cx,
                        ))
                        .into_any_element(),
                );
                continue;
            }
            let active = i == self.active;
            let label = SharedString::from(tab.name.clone());
            let dot = widgets::highlight_color(&tab.color);
            let button = Button::new(("repeater-tab", tab.key))
                .ghost()
                .small()
                .h(m.control)
                .px_3()
                .rounded(px(6.))
                .accessibility_label(label.clone())
                .selected(active)
                // Every tab has the border, so selecting one never shifts its neighbours.
                .border_1()
                .when(active, |b| {
                    b.bg(m.tab_active)
                        .border_color(m.tab_active_border)
                        .text_color(t.accent_foreground)
                })
                .when(!active, |b| {
                    b.border_color(transparent_black())
                        .text_color(t.muted_foreground)
                })
                .child(
                    h_flex()
                        .gap_1p5()
                        .items_center()
                        .when_some(dot, |el, color| {
                            el.child(div().flex_none().size(px(8.)).rounded_full().bg(color))
                        })
                        .child(
                            div()
                                .text_size(px(widgets::ui_size(cx)))
                                .font_weight(FontWeight::MEDIUM)
                                .child(label.clone()),
                        ),
                )
                .on_click(cx.listener(move |view, _, window, cx| view.activate(i, window, cx)));
            let view = cx.weak_entity();
            let facts = TabFacts {
                i,
                count,
                http: matches!(tab.body, Body::Http(_)),
                color: tab.color.clone(),
                group: tab.group.clone(),
                groups: groups.clone(),
            };
            let drop_view = cx.weak_entity();
            let accent = t.primary;
            items.push(
                div()
                    .id(("repeater-tab-menu", tab.key))
                    .rounded(px(6.))
                    .border_l_2()
                    .border_color(transparent_black())
                    .child(button)
                    .on_drag(
                        DraggedTab {
                            key: tab.key,
                            name: label,
                        },
                        |drag, _, _, cx| cx.new(|_| DragLabel(drag.name.clone())),
                    )
                    .drag_over::<DraggedTab>(move |style, _, _, _| style.border_color(accent))
                    .on_drop(move |drag: &DraggedTab, window, cx| {
                        let _ = drop_view.update(cx, |v, cx| v.drop_tab(drag.key, i, window, cx));
                    })
                    .context_menu(move |menu, window, cx| tab_menu(&view, &facts, menu, window, cx))
                    .into_any_element(),
            );
        }
        h_flex().flex_none().gap_1().children(items)
    }
}

/// What a tab's menu offers: tab `i` of `count`.
struct TabFacts {
    i: usize,
    count: usize,
    /// It can be duplicated (HTTP tabs).
    http: bool,
    color: String,
    /// The tab's group and every group in use.
    group: String,
    groups: Vec<String>,
}

fn tab_menu(
    view: &WeakEntity<RepeaterView>,
    facts: &TabFacts,
    menu: PopupMenu,
    window: &mut Window,
    cx: &mut Context<PopupMenu>,
) -> PopupMenu {
    type TabFn = fn(&mut RepeaterView, usize, &mut Window, &mut Context<RepeaterView>);
    let (i, count) = (facts.i, facts.count);
    let item = |label: &'static str, disabled: bool, f: TabFn| {
        let view = view.clone();
        PopupMenuItem::new(label)
            .disabled(disabled)
            .on_click(move |_, window, cx| {
                let _ = view.update(cx, |v, cx| f(v, i, window, cx));
            })
    };
    let colors = view.clone();
    let current = facts.color.clone();
    let grouping = view.clone();
    let (group, groups) = (facts.group.clone(), facts.groups.clone());
    menu.item(item("Rename…", false, RepeaterView::start_rename))
        .submenu("Group", window, cx, move |mut menu, _, _| {
            let pick = |label: String, name: String, checked: bool| {
                let view = grouping.clone();
                PopupMenuItem::new(label)
                    .checked(checked)
                    .on_click(move |_, window, cx| {
                        let _ = view.update(cx, |v, cx| v.set_group(i, &name, window, cx));
                    })
            };
            menu = menu.item(pick("None".into(), String::new(), group.is_empty()));
            for g in &groups {
                menu = menu.item(pick(g.clone(), g.clone(), *g == group));
            }
            let view = grouping.clone();
            menu.separator()
                .item(
                    PopupMenuItem::new("New group…").on_click(move |_, window, cx| {
                        let _ = view.update(cx, |v, cx| v.start_new_group(i, window, cx));
                    }),
                )
        })
        .submenu("Color", window, cx, move |mut menu, _, _| {
            let none = std::iter::once(("", "None"));
            for (name, label) in none.chain(HIGHLIGHTS) {
                let view = colors.clone();
                menu = menu.item(PopupMenuItem::new(label).checked(name == current).on_click(
                    move |_, window, cx| {
                        let _ = view.update(cx, |v, cx| v.set_color(i, name, window, cx));
                    },
                ));
            }
            menu
        })
        .item(item("Duplicate", !facts.http, RepeaterView::duplicate))
        .item(item("Move left", i == 0, |v, i, window, cx| {
            v.move_by(i, -1, window, cx)
        }))
        .item(item("Move right", i + 1 >= count, |v, i, window, cx| {
            v.move_by(i, 1, window, cx)
        }))
        .separator()
        .item(item("Move to new window", false, RepeaterView::move_tab))
        .item(item("Close tab", false, RepeaterView::close_tab_at))
}

/// The comparison of a send with the one before, in a sentence.
fn diff_detail(diff: Option<&Value>) -> String {
    let Some(diff) = diff else {
        return String::new();
    };
    let status = if diff["status_equal"].as_bool() == Some(false) {
        "The status differs."
    } else {
        "Same status."
    };
    match diff["changed"].as_array().map_or(0, Vec::len) {
        0 => status.to_owned(),
        n => format!("{status} {n} JSON entries differ."),
    }
}

impl Render for RepeaterView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.load_pending(window, cx);
        let t = cx.theme();
        let width = window.viewport_size().width;
        let strip = h_flex()
            .flex_none()
            .px_2()
            .py_1()
            .gap_2()
            .child(self.strip_tabs(cx))
            .child({
                let view = cx.weak_entity();
                Button::new("repeater-new")
                    .ghost()
                    .small()
                    .icon(IconName::Plus)
                    .tooltip("New tab")
                    .accessibility_label("New Repeater tab")
                    .dropdown_menu(move |menu, _, _| {
                        let item = |label: &'static str, kind: usize| {
                            let view = view.clone();
                            PopupMenuItem::new(label).on_click(move |_, window, cx| {
                                let _ = view.update(cx, |v, cx| match kind {
                                    1 => v.new_blank_ws_tab(window, cx),
                                    2 => v.new_grpc_tab(window, cx),
                                    3 => v.new_graphql_tab(window, cx),
                                    _ => v.new_http_tab(window, cx),
                                });
                            })
                        };
                        menu.item(item("HTTP", 0))
                            .item(item("WebSocket", 1))
                            .item(item("gRPC", 2))
                            .item(item("GraphQL", 3))
                    })
            })
            .when(!self.tabs.is_empty(), |el| {
                el.child(
                    Button::new("repeater-close")
                        .ghost()
                        .small()
                        .icon(IconName::Close)
                        .tooltip("Close this tab")
                        .accessibility_label("Close Repeater tab")
                        .on_click(cx.listener(|view, _, window, cx| view.close_tab(window, cx))),
                )
            });
        let header = v_flex()
            .flex_none()
            .child(strip)
            .when_some(self.notice.clone(), |el, notice| {
                el.child(widgets::banner(notice, t.danger))
            });
        let tab = match self.tabs.get(self.active).map(|t| &t.body) {
            None => {
                return widgets::island(cx).child(header).child(widgets::empty(
                    "No Repeater tabs",
                    by_os!(
                    "Send a request here from Proxy, Logger or Target (⌘R), or open a new tab with +.",
                    "Send a request here from Proxy, Logger or Target (Ctrl+R), or open a new tab with +."
                ),
                    cx,
                ));
            }
            Some(Body::Ws(ws)) => {
                let target = ws.clone();
                return widgets::island(cx)
                    .key_context("KageRepeater")
                    .on_action(move |_: &SendRequest, window, cx| {
                        target.update(cx, |w, cx| w.send(window, cx))
                    })
                    .child(header)
                    .child(div().flex_1().min_h_0().child(ws.clone()));
            }
            Some(Body::Grpc(client)) => {
                let target = client.clone();
                return widgets::island(cx)
                    .key_context("KageRepeater")
                    .on_action(move |_: &SendRequest, window, cx| {
                        target.update(cx, |c, cx| c.send(window, cx))
                    })
                    .child(header)
                    .child(div().flex_1().min_h_0().child(client.clone()));
            }
            Some(Body::Graphql(client)) => {
                let target = client.clone();
                return widgets::island(cx)
                    .key_context("KageRepeater")
                    .on_action(move |_: &SendRequest, window, cx| {
                        target.update(cx, |c, cx| c.send(window, cx))
                    })
                    .child(header)
                    .child(div().flex_1().min_h_0().child(client.clone()));
            }
            Some(Body::Http(tab)) => tab,
        };
        let sending = tab.sending.is_some();
        let status = tab
            .error
            .clone()
            .map(|e| (e, t.danger))
            .or_else(|| tab.summary.clone().map(|s| (s, t.muted_foreground)));
        // The warning and comparison belong to the latest send, shown while it is.
        let shown = tab.history.get(tab.at).map(|s| s.id.as_str());
        let outcome = tab
            .outcome
            .as_ref()
            .filter(|o| tab.error.is_none() && Some(o.id.as_str()) == shown);
        let warning = outcome.and_then(|o| o.warning.clone());
        let similarity = outcome.and_then(|o| {
            let (_, sim) = o.compare.as_ref()?;
            Some(((sim * 100.).round(), o.detail.clone()))
        });
        let opts = &tab.opts;
        let protocol = PROTOCOL_VALUES
            .iter()
            .position(|&v| v == opts.http)
            .unwrap_or(0);
        let reflected = tab.reflections.len();
        let can_diff = tab.at > 0;
        let response_panel = match (&tab.diff, tab.diff_on && can_diff) {
            (_, false) => tab.response.clone().into_any_element(),
            (None, true) => {
                widgets::empty("Comparing…", "The line diff against the previous send.", cx)
                    .into_any_element()
            }
            (Some(d), true) => v_flex()
                .size_full()
                .child(
                    widgets::toolbar(cx)
                        .child(widgets::heading("Diff vs previous send", cx))
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_color(t.muted_foreground)
                                .child(d.header.clone()),
                        ),
                )
                .child(div().flex_1().min_h_0().child(if d.lines.is_empty() {
                    widgets::empty("Same body", "The responses' bodies are identical.", cx)
                        .into_any_element()
                } else {
                    diff_lines("repeater-diff", d.lines.clone(), cx).into_any_element()
                }))
                .into_any_element(),
        };
        widgets::island(cx)
            .key_context("KageRepeater")
            .on_action(cx.listener(|view, _: &SendRequest, window, cx| view.send(window, cx)))
            .child(header)
            .child(
                widgets::toolbar(cx)
                    .child(
                        widgets::button("repeater-send", "Send", cx)
                            .primary()
                            .tooltip(by_os!("Send  ⌘↩", "Send  Ctrl+Enter"))
                            .disabled(sending)
                            .on_click(cx.listener(|view, _, window, cx| view.send(window, cx))),
                    )
                    .child(
                        widgets::button("repeater-cancel", "Cancel", cx)
                            .ghost()
                            .disabled(!sending && self.group_task.is_none())
                            .on_click(cx.listener(|view, _, _, cx| view.cancel(cx))),
                    )
                    .when(!self.tabs[self.active].group.is_empty(), |el| {
                        let mode = self.group_mode;
                        let view = cx.weak_entity();
                        el.child(widgets::split_button(
                            "repeater-send-group",
                            widgets::button(
                                "repeater-send-group-main",
                                format!("Send group: {}", GROUP_MODES[mode].0),
                                cx,
                            )
                            .loading(self.group_task.is_some())
                            .tooltip("Send every HTTP tab of this tab's group together")
                            .on_click(cx.listener(
                                move |view, _, window, cx| {
                                    view.send_group(GROUP_MODES[mode].1, window, cx)
                                },
                            )),
                            false,
                            "Send group mode",
                            self.group_task.is_some(),
                            move |mut menu, _, _| {
                                for (i, (label, value)) in GROUP_MODES.iter().enumerate() {
                                    let view = view.clone();
                                    menu = menu.item(
                                        PopupMenuItem::new(*label).checked(i == mode).on_click(
                                            move |_, window, cx| {
                                                let _ = view.update(cx, |v, cx| {
                                                    v.group_mode = i;
                                                    v.send_group(value, window, cx);
                                                });
                                            },
                                        ),
                                    );
                                }
                                menu
                            },
                            cx,
                        ))
                    })
                    .when_some(self.group_error.clone(), |el, e| {
                        el.child(div().min_w_0().truncate().text_color(t.danger).child(e))
                    })
                    .child(
                        Button::new("repeater-back")
                            .ghost()
                            .small()
                            .icon(IconName::ChevronLeft)
                            .tooltip("Previous request")
                            .accessibility_label("Previous request")
                            .disabled(tab.at == 0 || tab.history.is_empty())
                            .on_click(
                                cx.listener(|view, _, window, cx| view.navigate(-1, window, cx)),
                            ),
                    )
                    .child({
                        let view = cx.weak_entity();
                        Button::new("repeater-sends")
                            .ghost()
                            .small()
                            .icon(IconName::ChevronDown)
                            .tooltip("Sent requests")
                            .accessibility_label("Sent requests")
                            .disabled(tab.history.is_empty())
                            .dropdown_menu(move |mut menu, _, cx| {
                                let Some(this) = view.upgrade() else {
                                    return menu;
                                };
                                let (lines, at) = this.read(cx).send_lines();
                                if lines.len() > 16 {
                                    menu = menu.scrollable(true).max_h(px(360.));
                                }
                                for (i, line) in lines.into_iter().enumerate() {
                                    let view = view.clone();
                                    menu = menu.item(
                                        PopupMenuItem::new(line).checked(i == at).on_click(
                                            move |_, window, cx| {
                                                let _ =
                                                    view.update(cx, |v, cx| v.go_to(i, window, cx));
                                            },
                                        ),
                                    );
                                }
                                menu
                            })
                    })
                    .child(
                        Button::new("repeater-forward")
                            .ghost()
                            .small()
                            .icon(IconName::ChevronRight)
                            .tooltip("Next request")
                            .accessibility_label("Next request")
                            .disabled(tab.at + 1 >= tab.history.len())
                            .on_click(
                                cx.listener(|view, _, window, cx| view.navigate(1, window, cx)),
                            ),
                    )
                    .child(widgets::label("Target:", cx))
                    .child(
                        div()
                            .w(px(280.))
                            .child(widgets::input(&tab.target, "Target", cx)),
                    )
                    .child(div().flex_1())
                    .when_some(status, |el, (text, color)| {
                        el.child(div().min_w_0().truncate().text_color(color).child(text))
                    })
                    .when_some(warning, |el, warning| {
                        el.child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_color(t.warning)
                                .child(warning),
                        )
                    }),
            )
            .child(
                widgets::toolbar(cx)
                    .flex_wrap()
                    .py_1()
                    .when(!opts.hooks, |el| {
                        el.child(widgets::label("Protocol", cx))
                            .child(widgets::choice(
                                "repeater-http",
                                PROTOCOLS,
                                protocol,
                                cx,
                                |view: &mut Self, i, window, cx| {
                                    view.set_option(window, cx, |o| {
                                        o.http = PROTOCOL_VALUES[i].to_owned()
                                    })
                                },
                            ))
                    })
                    .when(opts.hooks, |el| {
                        el.child(widgets::label("Protocol: set by the proxy (Hooks)", cx))
                    })
                    .child({
                        let (labels, values) =
                            shared::fingerprint_choices(&self.profiles, !tab.source.is_empty());
                        let selected = values
                            .iter()
                            .position(|v| *v == opts.fingerprint)
                            .unwrap_or(0);
                        div()
                            .id("repeater-fingerprint-box")
                            .when(opts.hooks, |el| el.opacity(0.5))
                            .tooltip(|w, cx| {
                                Tooltip::new(
                                    "Send with a browser's TLS ClientHello and HTTP/2 start: the \
                                     source exchange's browser or a profile (not with Hooks)",
                                )
                                .build(w, cx)
                            })
                            .child(widgets::choice_list(
                                "repeater-fingerprint",
                                labels.into_iter().map(SharedString::from).collect(),
                                selected,
                                cx,
                                move |view: &mut Self, i, window, cx| {
                                    let value = values.get(i).cloned().unwrap_or_default();
                                    view.set_option(window, cx, |o| o.fingerprint = value)
                                },
                            ))
                    })
                    .child(widgets::choice(
                        "repeater-redirects",
                        REDIRECTS,
                        REDIRECT_VALUES
                            .iter()
                            .position(|&v| v == opts.follow_redirects)
                            .unwrap_or(0),
                        cx,
                        |view: &mut Self, i, window, cx| {
                            view.set_option(window, cx, |o| {
                                o.follow_redirects = REDIRECT_VALUES[i].to_owned()
                            })
                        },
                    ))
                    .child(persona_menu(
                        "repeater-persona",
                        &self.personas,
                        &opts.persona,
                        cx,
                        Self::refresh_personas,
                        |view: &mut Self, key, window, cx| {
                            view.set_option(window, cx, |o| o.persona = key)
                        },
                    ))
                    .child(widgets::label("Timeout (s)", cx))
                    .child(div().w(px(56.)).child(widgets::input(
                        &tab.timeout,
                        "Timeout in seconds",
                        cx,
                    )))
                    .child(
                        Checkbox::new("repeater-hooks")
                            .label("Hooks")
                            .checked(opts.hooks)
                            .tooltip("Apply rewrite rules and tamper hooks")
                            .on_click(cx.listener(|view, on: &bool, window, cx| {
                                let on = *on;
                                view.set_option(window, cx, |o| o.hooks = on)
                            })),
                    )
                    .child(div().flex_1())
                    .when_some(similarity, |el, (percent, detail)| {
                        el.child(
                            div()
                                .flex_none()
                                .px_2()
                                .rounded(px(6.))
                                .bg(t.muted)
                                .text_color(t.muted_foreground)
                                .child(format!("≈{percent}% vs previous")),
                        )
                        .child(
                            widgets::button("repeater-compare", "Compare", cx)
                                .ghost()
                                .tooltip(format!("Open both responses in Comparer. {detail}"))
                                .on_click(cx.listener(|view, _, _, cx| view.compare(cx))),
                        )
                    })
                    .when(can_diff, |el| {
                        el.child(
                            widgets::toggle("repeater-diff", tab.diff_on, cx)
                                .label("Diff")
                                .tooltip(
                                    "Show the line diff of this response against the previous send",
                                )
                                .on_click(cx.listener(|view, on: &bool, window, cx| {
                                    view.toggle_diff(*on, window, cx)
                                })),
                        )
                    })
                    .when(reflected > 0, |el| {
                        let view = cx.weak_entity();
                        el.child(
                            widgets::button(
                                "repeater-reflections",
                                format!("Reflections ({reflected})"),
                                cx,
                            )
                            .ghost()
                            .tooltip("Request values the response contains")
                            .child(Icon::new(IconName::ChevronDown).xsmall())
                            .dropdown_menu(move |mut menu, _, cx| {
                                let Some((values, response)) =
                                    view.upgrade().and_then(|v| v.read(cx).reflections())
                                else {
                                    return menu;
                                };
                                if values.len() > 16 {
                                    menu = menu.scrollable(true).max_h(px(360.));
                                }
                                let pattern = reflection_pattern(&values);
                                let all = response.clone();
                                menu = menu
                                    .item(
                                        PopupMenuItem::new(format!(
                                            "Highlight all ({})",
                                            values.len()
                                        ))
                                        .on_click(
                                            move |_, window, cx| {
                                                all.update(cx, |r, cx| {
                                                    r.find_pattern(&pattern, true, window, cx)
                                                });
                                            },
                                        ),
                                    )
                                    .separator();
                                for Reflection {
                                    value,
                                    count,
                                    source,
                                } in values
                                {
                                    let label: String = value.chars().take(60).collect();
                                    let response = response.clone();
                                    menu =
                                        menu.item(
                                            PopupMenuItem::new(format!(
                                                "{label} — {count}× ({source})"
                                            ))
                                            .on_click(move |_, window, cx| {
                                                response.update(cx, |r, cx| {
                                                    r.find_text(&value, window, cx)
                                                });
                                            }),
                                        );
                                }
                                menu
                            }),
                        )
                    }),
            )
            .child(
                v_flex().flex_1().min_h_0().child(
                    h_resizable("repeater-split")
                        .child(
                            resizable_panel()
                                .size(width * 0.48)
                                .child(tab.request.clone()),
                        )
                        .child(
                            resizable_panel().child(
                                div()
                                    .size_full()
                                    .border_l_1()
                                    .border_color(t.border)
                                    .child(response_panel),
                            ),
                        ),
                ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    fn http_tab() -> RepeaterTab {
        RepeaterTab {
            name: "Login".into(),
            color: "red".into(),
            group: "auth".into(),
            target: "https://example.com".into(),
            request: "POST /login HTTP/1.1\nHost: example.com\n\na=1\n".into(),
            update_length: false,
            sends: vec![SentSummary {
                id: "1765000000-1".into(),
                s: 302,
                len: 12,
                ms: 40,
                t: 1_765_000_000,
            }],
            at: 0,
            opts: SendOptions {
                http: "2".into(),
                fingerprint: "source".into(),
                follow_redirects: "on_site".into(),
                max_redirects: 3,
                persona: "alice".into(),
                timeout: 90,
                hooks: true,
            },
            source: "1764999999-1".into(),
        }
    }

    #[test]
    fn groups_stay_together_in_first_seen_order() {
        assert_eq!(
            grouped_order(&["", "a", "", "b", "a", "b", ""]),
            [0, 1, 4, 2, 3, 5, 6]
        );
        assert_eq!(grouped_order(&[]), Vec::<usize>::new());
    }

    #[test]
    fn move_tab_order_preserves_group_contiguity() {
        fn apply<'a>(groups: &[&'a str], ix: usize, step: isize) -> (Vec<usize>, Vec<&'a str>) {
            let order = move_tab_order(groups, ix, step).expect("valid move");
            let moved: Vec<&'a str> = order.iter().map(|&i| groups[i]).collect();
            assert_eq!(
                grouped_order(&moved),
                (0..moved.len()).collect::<Vec<_>>(),
                "groups must stay contiguous: {moved:?}"
            );
            (order, moved)
        }
        // Edges and zero step are no-ops.
        assert_eq!(move_tab_order(&["a", "b"], 0, -1), None);
        assert_eq!(move_tab_order(&["a", "b"], 1, 1), None);
        assert_eq!(move_tab_order(&["a", "b"], 0, 0), None);
        assert_eq!(move_tab_order(&["a", "b"], 2, 1), None);

        // Moving inside a group or between ungrouped tabs swaps only that pair.
        assert_eq!(apply(&["a", "a", "b"], 0, 1).0, [1, 0, 2]);
        assert_eq!(apply(&["", "", "a"], 0, 1).0, [1, 0, 2]);

        // Ungrouped tab crossing a group hops over the entire group.
        let (order, moved) = apply(&["", "a", "a", ""], 0, 1);
        assert_eq!(order, [1, 2, 0, 3]);
        assert_eq!(moved, ["a", "a", "", ""]);

        let (order, moved) = apply(&["", "a", "a", ""], 3, -1);
        assert_eq!(order, [0, 3, 1, 2]);
        assert_eq!(moved, ["", "", "a", "a"]);

        // Group edge crossing an ungrouped tab moves the whole group.
        let (order, moved) = apply(&["", "a", "a", ""], 1, -1);
        assert_eq!(order, [1, 2, 0, 3]);
        assert_eq!(moved, ["a", "a", "", ""]);

        // Group edge crossing another group swaps both whole groups.
        let (order, moved) = apply(&["a", "a", "b", "b"], 1, 1);
        assert_eq!(order, [2, 3, 0, 1]);
        assert_eq!(moved, ["b", "b", "a", "a"]);

        let (order, moved) = apply(&["a", "a", "b", "b"], 2, -1);
        assert_eq!(order, [2, 3, 0, 1]);
        assert_eq!(moved, ["b", "b", "a", "a"]);
    }

    #[test]
    fn repeater_tab_round_trips() {
        let tab = http_tab();
        let text = serde_json::to_string(&tab).expect("serialize");
        assert_eq!(
            serde_json::from_str::<RepeaterTab>(&text).expect("parse"),
            tab
        );
        // Fields a tab may lack take their defaults.
        let bare: RepeaterTab =
            serde_json::from_str(r#"{"name":"1","target":"","request":"GET / HTTP/1.1\n\n"}"#)
                .expect("bare");
        assert!(bare.update_length);
        assert_eq!(bare.opts.timeout, 30);
        assert!(bare.sends.is_empty());
        // Tabs saved before the Fingerprint dropdown held a bool.
        let old: RepeaterTab = serde_json::from_str(
            r#"{"name":"1","target":"","request":"","opts":{"fingerprint":true}}"#,
        )
        .expect("old tab");
        assert_eq!(old.opts.fingerprint, "source");
        assert_eq!(old.opts.max_redirects, 10);
    }

    #[test]
    fn tabs_file_round_trips() {
        let saved = SavedTabs {
            version: TABS_VERSION,
            active: 2,
            next: 8,
            tabs: vec![
                SavedTab::Http(http_tab()),
                SavedTab::Ws(Named {
                    name: "WS 3".into(),
                    color: String::new(),
                    group: "auth".into(),
                    form: WsForm {
                        url: "wss://example.com/ws".into(),
                        headers: "Cookie: a=1".into(),
                        from: "1765000000-1".into(),
                        message: "{\"op\":\"sub\"}".into(),
                        frame: 1,
                        to_server: false,
                        persona: "bob".into(),
                        hooks: true,
                        fingerprint: "source".into(),
                    },
                }),
                SavedTab::Grpc(Named {
                    name: "gRPC 4".into(),
                    color: "blue".into(),
                    group: String::new(),
                    form: GrpcForm {
                        endpoint: "https://api:443".into(),
                        method: "pkg.Svc/Get".into(),
                        wire: "connect".into(),
                        raw: true,
                        http3: true,
                        headers: String::new(),
                        message: "{}".into(),
                        ..GrpcForm::default()
                    },
                }),
                SavedTab::Graphql(Named {
                    name: "GraphQL 5".into(),
                    color: String::new(),
                    group: String::new(),
                    form: GraphqlForm {
                        url: "https://api/graphql".into(),
                        transport: "get".into(),
                        query: "{ me { id } }".into(),
                        persona: "bob".into(),
                        ..GraphqlForm::default()
                    },
                }),
            ],
        };
        let bytes = serde_json::to_vec(&saved).expect("serialize");
        let json: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(json["tabs"][0]["kind"], "http");
        assert_eq!(json["tabs"][1]["kind"], "ws");
        assert_eq!(json["tabs"][1]["url"], "wss://example.com/ws");
        assert_eq!(json["tabs"][3]["kind"], "graphql");
        assert_eq!(parse_tabs(&bytes).expect("parse"), saved);
        assert_eq!(
            parse_tabs(br#"{"version":2,"tabs":[]}"#),
            Err("unknown version 2".into())
        );
        assert!(parse_tabs(b"{").is_err());
    }

    #[test]
    fn tabs_are_written_newest_snapshot_last() {
        let dir = std::env::temp_dir().join(format!("kage-repeater-{}", std::process::id()));
        let path = dir.join(TABS_FILE);
        let written = Mutex::new(0);
        let newer = SavedTabs {
            version: TABS_VERSION,
            active: 0,
            next: 3,
            tabs: vec![SavedTab::Http(http_tab())],
        };
        write_tabs(&path, &newer, 2, &written).expect("write");
        let older = SavedTabs {
            tabs: Vec::new(),
            ..newer
        };
        // A writer that ran late does not replace the newer snapshot.
        write_tabs(&path, &older, 1, &written).expect("skip");
        let read = read_tabs(&path).expect("read").expect("saved");
        assert_eq!(read.tabs.len(), 1);
        assert_eq!(read_tabs(&dir.join("missing.json")), Ok(None));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn restored_names_stay_unique() {
        let taken = ["Login", "Login (2)", "3"];
        let is_taken = |n: &str| taken.contains(&n);
        assert_eq!(unique_name("Login", is_taken), "Login (3)");
        assert_eq!(unique_name("3", is_taken), "3 (2)");
        assert_eq!(unique_name("Search", is_taken), "Search");
        assert_eq!(name_number("7"), Some(7));
        assert_eq!(name_number("WS 12"), Some(12));
        assert_eq!(name_number("Login (2)"), None);
        assert_eq!(name_number("Login"), None);
    }

    #[test]
    fn reflection_values_come_from_query_and_body() {
        let request = "POST /search?q=hello%20world&x=1&lang=en&dup=alice HTTP/1.1\n\
                       Host: example.com\nContent-Type: application/json\n\n\
                       {\"user\":\"alice\",\"id\":12345,\"tags\":[\"admin\"],\"ok\":true,\"n\":7}";
        let values = reflection_values(request);
        assert_eq!(
            values,
            [
                ("hello world".to_owned(), "query"),
                ("alice".to_owned(), "query"),
                ("12345".to_owned(), "json"),
                ("admin".to_owned(), "json"),
                ("search".to_owned(), "path"),
            ]
        );
        let form = "POST / HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\n\
                    a=foo+bar&b=%3Cscript%3E&c=&d";
        let plain = |v: Vec<(String, &'static str)>| -> Vec<String> {
            v.into_iter().map(|(v, _)| v).collect()
        };
        assert_eq!(plain(reflection_values(form)), ["foo bar", "<script>"]);
        let headers = "GET /api/v1/users%20list HTTP/1.1\nHost: example.com\n\
                       Cookie: sid=abc%2F123; theme=dark\nX-Trace: trace-77\n\
                       User-Agent: Mozilla/5.0\nSec-Fetch-Mode: cors\n\n";
        assert_eq!(
            reflection_values(headers),
            [
                ("abc/123".to_owned(), "cookie"),
                ("dark".to_owned(), "cookie"),
                ("trace-77".to_owned(), "header"),
                ("api".to_owned(), "path"),
                ("users list".to_owned(), "path"),
            ]
        );
        let multipart = "POST /up HTTP/1.1\nContent-Type: multipart/form-data; boundary=XX\n\n\
             --XX\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n\
             --XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.png\"\r\n\r\nbinary\r\n--XX--\r\n";
        assert_eq!(
            reflection_values(multipart),
            [("hello".to_owned(), "multipart")]
        );
        let xml = "POST /soap HTTP/1.1\nContent-Type: text/xml\n\n\
                   <user id=\"u-42\"><name>bobby</name></user>";
        assert_eq!(
            reflection_values(xml),
            [
                ("bobby".to_owned(), "xml"),
                ("u-42".to_owned(), "xml"),
                ("soap".to_owned(), "path"),
            ]
        );
        assert_eq!(
            count_reflections(
                vec![
                    ("alice".into(), "query"),
                    ("admin".into(), "json"),
                    ("<script>".into(), "form")
                ],
                "hi alice, alice is <script>"
            ),
            [
                Reflection {
                    value: "alice".into(),
                    count: 2,
                    source: "query",
                },
                Reflection {
                    value: "<script>".into(),
                    count: 1,
                    source: "form",
                }
            ]
        );
    }

    #[test]
    fn highlight_pattern_escapes_and_orders_longest_first() {
        let r = |value: &str| Reflection {
            value: value.into(),
            count: 1,
            source: "query",
        };
        let pattern = reflection_pattern(&[r("abc"), r("a.b*c(d)"), r("abcd")]);
        assert_eq!(pattern, r"(?:a\.b\*c\(d\)|abcd|abc)");
        let re = regex::Regex::new(&pattern).expect("valid");
        assert_eq!(re.find("xabcdx").map(|m| m.as_str()), Some("abcd"));
        assert!(re.find("ABC").is_none());
    }

    #[test]
    fn hooks_merge_repeats_and_refuse_other_hosts() {
        let h = |k: &str, v: &str| (k.to_owned(), v.to_owned());
        assert_eq!(
            hook_headers(&[
                h("Cookie", "a=1"),
                h("X", "1"),
                h("cookie", "b=2"),
                h("X", "2"),
                h("Host", "h"),
            ]),
            ["Cookie: a=1; b=2", "X: 1, 2"]
        );
        assert!(
            hooks_host_conflict("GET / HTTP/1.1\r\nHost: other\r\n\r\n", "https://x/").is_some()
        );
        assert_eq!(
            hooks_host_conflict("GET / HTTP/1.1\r\nHost: X:443\r\n\r\n", "https://x/"),
            None
        );
    }

    #[test]
    fn send_arguments_carry_the_options() {
        let raw = "POST /a?b=1 HTTP/1.1\r\nHost: x\r\nX-A: 1\r\nContent-Length: 2\r\n\r\nhi";
        let mut opts = http_tab().opts;
        // Hooks run in proxy mode, which takes the request's parts, never raw bytes.
        let args = send_args(
            raw.into(),
            "https://x/a?b=1".into(),
            &opts,
            "ex1",
            Some("prev"),
        );
        assert_eq!(args.get("raw"), None);
        assert_eq!(args["method"], "POST");
        assert_eq!(args["url"], "https://x/a?b=1");
        assert_eq!(args["set_header"], json!(["X-A: 1"]));
        assert_eq!(args["body"], "hi");
        assert_eq!(args["hooks"], true);
        assert_eq!(
            args.get("fingerprint"),
            None,
            "proxy mode wins over a fingerprint"
        );
        assert_eq!(args.get("http"), None, "the proxy picks the protocol");
        assert_eq!(args["persona"], "alice");
        assert_eq!(args["timeout"], 90);
        assert_eq!(args["diff"], "prev");
        opts.hooks = false;
        let args = send_args(raw.into(), "https://x/a?b=1".into(), &opts, "ex1", None);
        assert_eq!(args["raw"], raw);
        assert_eq!(args["http"], "2");
        assert_eq!(args["fingerprint"], "source");
        assert_eq!(
            args["from"], "ex1",
            "the fingerprint is the source exchange's"
        );
        assert_eq!(
            (&args["follow_redirects"], &args["max_redirects"]),
            (&json!("on_site"), &json!(3))
        );
        let args = send_args(raw.into(), "https://x/a?b=1".into(), &opts, "", None);
        assert_eq!(
            args.get("fingerprint"),
            None,
            "no source, no source fingerprint"
        );
        opts.fingerprint = "profile:chrome-133-macos".into();
        let args = send_args(raw.into(), "https://x/a?b=1".into(), &opts, "", None);
        assert_eq!(args["fingerprint"], "profile:chrome-133-macos");
        assert_eq!(args.get("from"), None, "a profile needs no source");
        let plain = send_args(
            String::new(),
            String::new(),
            &SendOptions::default(),
            "",
            None,
        );
        let keys: Vec<&String> = plain.as_object().expect("map").keys().collect();
        assert_eq!(keys.len(), 3, "{plain}");
    }
}

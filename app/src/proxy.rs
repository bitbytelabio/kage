//! Proxy: Intercept, HTTP history, WebSockets history, Match and replace.

use std::collections::HashMap;

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputEvent, InputState},
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    field, fill,
    grid::{self, Grid, GridRow},
    history_table::{Col, HistoryPane, send_menu, sender},
    httpx, live,
    message::{MessageView, Part},
    shared::{self, Debounce, ToolEvent},
    traffic::{self, Traffic, contains_ci},
    widgets,
};

const TABS: [&str; 4] = [
    "Intercept",
    "HTTP history",
    "WebSockets history",
    "Match and replace",
];
const INTERCEPT: usize = 0;
/// The ShardX browser profile "Open browser" starts; created on first use.
const BROWSER_PROFILE: &str = "desktop";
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

/// Hidden by "Hide CSS and images".
const ASSET_EXTENSIONS: [&str; 10] = [
    "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf",
];

fn is_asset(ct: &str, url: &str) -> bool {
    let ct = ct.trim_start();
    ct.starts_with("image/")
        || ct.starts_with("text/css")
        || ASSET_EXTENSIONS
            .iter()
            .any(|e| traffic::extension(traffic::path_query(url).0).eq_ignore_ascii_case(e))
}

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

/// Whether the "Open browser" profile exists.
async fn has_profile(api: &mut live::Api) -> Result<bool, String> {
    let profiles: Value = live::call(api, true, "browser.ls", json!({})).await?;
    Ok(profiles["items"]
        .as_array()
        .is_some_and(|items| items.iter().any(|p| p["name"] == BROWSER_PROFILE)))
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

#[derive(Deserialize)]
struct Items<T> {
    items: Vec<T>,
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
    hide_assets: bool,
    // Intercept
    intercept_on: bool,
    responses: bool,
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
    browser_task: Option<Task<()>>,
    browser_error: Option<String>,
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
        let filter = field("Filter by URL, host or MIME type…", window, cx);
        let view = cx.weak_entity();
        let held_table = grid::state(
            Grid::new(&[
                ("#", 56.),
                ("Phase", 90.),
                ("Method", 70.),
                ("URL", 420.),
                ("Tag", 140.),
            ]),
            window,
            cx,
        );
        let ws_send = send.clone();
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
                send_menu(menu, id, &url, &ws_send)
            })),
            window,
            cx,
        );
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
            hide_assets: true,
            intercept_on: false,
            responses: false,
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
            browser_task: None,
            browser_error: None,
            sockets: HashMap::new(),
            ws_rows: Vec::new(),
            ws_table,
            ws_detail,
            ws_selected: None,
            ws_task: None,
            ws_detail_task: None,
            ws_debounce: Debounce::default(),
            ws_revision: 0,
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
        view.apply_filter(cx);
        view
    }

    fn apply_filter(&mut self, cx: &mut Context<Self>) {
        let needle = self.filter.read(cx).value().trim().to_owned();
        let hide = self.hide_assets;
        self.pane.update(cx, |p, cx| {
            p.set_filter(
                Box::new(move |r| {
                    r.o == "proxy"
                        && !(hide && is_asset(&r.ct, &r.url))
                        && (contains_ci(&r.url, &needle) || contains_ci(&r.ct, &needle))
                }),
                cx,
            )
        });
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh_held(window, cx);
        self.refresh_sockets(window, cx);
        self.refresh_rules(window, cx);
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        fill(&self.filter, "", window, cx);
        self.pane.update(cx, |p, cx| p.clear(window, cx));
        self.intercept_on = false;
        self.held.clear();
        self.held_item = None;
        self.held_original.clear();
        self.icpt_task = None;
        self.held_list_task = None;
        self.held_load = None;
        self.icpt_error = None;
        self.icpt_debounce.cancel();
        self.browser_task = None;
        self.browser_error = None;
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

    fn update_held_table(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .held
            .iter()
            .enumerate()
            .map(|(i, h)| {
                GridRow::new(
                    i,
                    [
                        h.id.to_string(),
                        h.phase.clone(),
                        if h.phase == "response" {
                            h.s.to_string()
                        } else {
                            h.m.clone()
                        },
                        h.url.clone(),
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
        let (f, args) = if on {
            (
                "icpt.on",
                json!({"sources": [""], "responses": self.responses, "websocket": false, "timeout": 0, "scope": "all"}),
            )
        } else {
            ("icpt.off", json!({}))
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
                    Ok(_) => view.refresh_held(window, cx),
                    Err(e) => view.icpt_error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn forward(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = self.held_item.clone().filter(|i| !i.phase.is_empty()) else {
            return;
        };
        let text = self.held_editor.read(cx).text(cx);
        let args = if text == self.held_original {
            json!({"id": item.id.to_string()})
        } else {
            forward_args(&item, &text)
        };
        self.release("icpt.fwd", args, window, cx);
    }

    fn drop_held(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = &self.held_item else { return };
        let args = json!({"id": item.id.to_string()});
        self.release("icpt.drop", args, window, cx);
    }

    /// Forwards or drops the selected item, then shows the next one.
    fn release(
        &mut self,
        f: &'static str,
        args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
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
                    Ok(_) => {
                        view.held_item = None;
                        view.refresh_held(window, cx);
                    }
                    Err(e) => view.icpt_error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// Starts the ShardX browser profile in a window, its traffic through the capture proxy
    /// (Burp's "Open browser"). The engine and the profile are set up on first use.
    pub(super) fn open_browser(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.browser_task.is_some() {
            return;
        }
        self.browser_error = None;
        self.browser_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move {
                let args = json!({"name": BROWSER_PROFILE, "headed": true});
                if !has_profile(&mut api).await? {
                    let created =
                        live::call::<Value>(&mut api, false, "browser.new", args.clone()).await;
                    // Someone else (an earlier click, an agent) may have created it meanwhile.
                    if let Err(e) = created
                        && !has_profile(&mut api).await?
                    {
                        return Err(e);
                    }
                }
                live::call::<Value>(&mut api, false, "browser.start", args).await
            },
            |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.browser_task = None;
                match result {
                    Ok(started) => {
                        let mut line = format!(
                            "Browser profile {BROWSER_PROFILE} running (pid {}), traffic tagged profile-{BROWSER_PROFILE}",
                            started["pid"]
                        );
                        if let Some(hint) = started["hint"].as_str() {
                            line.push_str(&format!(" · {hint}"));
                        }
                        cx.emit(ToolEvent::Info(line));
                    }
                    Err(e) => {
                        let e = format!("Cannot open the browser: {e}");
                        cx.emit(ToolEvent::Error(e.clone()));
                        view.browser_error = Some(e);
                    }
                }
            },
        ));
        cx.notify();
    }

    fn intercept(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let busy = self.icpt_task.is_some();
        let has_item = self.held_item.as_ref().is_some_and(|i| !i.phase.is_empty());
        let on = self.intercept_on;
        v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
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
                    .child(
                        Checkbox::new("intercept-responses")
                            .label("Intercept responses")
                            .checked(self.responses)
                            .on_click(cx.listener(|view, checked: &bool, window, cx| {
                                view.responses = *checked;
                                if view.intercept_on {
                                    view.toggle_intercept(true, window, cx);
                                }
                                cx.notify();
                            })),
                    )
                    .child(
                        widgets::button("intercept-forward", "Forward", cx)
                            .disabled(!has_item || busy)
                            .on_click(cx.listener(|view, _, window, cx| view.forward(window, cx))),
                    )
                    .child(
                        widgets::button("intercept-drop", "Drop", cx)
                            .disabled(!has_item || busy)
                            .on_click(cx.listener(|view, _, window, cx| view.drop_held(window, cx))),
                    )
                    .child(div().flex_1())
                    .child(widgets::label(format!("{} held", self.held.len()), cx))
                    .child(
                        widgets::button(
                            "open-browser",
                            if self.browser_task.is_some() {
                                "Opening browser…"
                            } else {
                                "Open browser"
                            },
                            cx,
                        )
                        .icon(IconName::Globe)
                        .tooltip("Open a ShardX browser through the proxy  ⌘⇧B")
                        .disabled(self.browser_task.is_some())
                        .on_click(cx.listener(|view, _, window, cx| view.open_browser(window, cx))),
                    ),
            )
            .when_some(self.icpt_error.clone(), |el, e| el.child(widgets::banner(e, t.danger)))
            .when_some(self.browser_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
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
                                            "Turn intercept on to hold browser traffic for review before it is sent."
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
        let count = self.pane.read(cx).count(cx);
        v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .child(div().flex_1().min_w_0().child(
                        widgets::input(&self.filter, "Filter HTTP history", cx).cleanable(true),
                    ))
                    .child(
                        Checkbox::new("hide-assets")
                            .label("Hide CSS and images")
                            .checked(self.hide_assets)
                            .on_click(cx.listener(|view, checked: &bool, _, cx| {
                                view.hide_assets = *checked;
                                view.apply_filter(cx);
                                cx.notify();
                            })),
                    )
                    .child(widgets::label(format!("{count} items"), cx)),
            )
            .child(div().flex_1().min_h_0().child(self.pane.clone()))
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

    fn websockets(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        v_flex().size_full().child(
            div().flex_1().min_h_0().child(
                v_resizable("ws-split")
                    .child(
                        resizable_panel()
                            .size(px(260.))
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
                            v_flex()
                                .size_full()
                                .border_t_1()
                                .border_color(t.border)
                                .child(
                                    h_flex()
                                        .flex_none()
                                        .px_3()
                                        .py_1()
                                        .child(widgets::heading("Handshake", cx)),
                                )
                                .child(
                                    div().flex_1().min_h_0().child(
                                        Editor::new(&self.ws_detail)
                                            .bordered(false)
                                            .readonly(true)
                                            .aria_label("WebSocket handshake")
                                            .h(relative(1.)),
                                    ),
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
        assert!(is_asset("image/png", "http://a/x"));
        assert!(is_asset("", "http://a/x.CSS?v=1"));
        assert!(!is_asset("text/html", "http://a/x.php"));
        assert_eq!(
            strip_fences("<<<kage:untrusted req 1>>>\nGET /\n<<<end>>>"),
            "GET /"
        );
    }
}

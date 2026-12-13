//! Repeater's WebSocket tabs: send messages into a live proxied WebSocket (to the server or to
//! the client), or replay them over a new connection once it closed, with the messages in and
//! out below.

use gpui::{
    component::{
        ActiveTheme, Disableable, Icon, IconName, Sizable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputState},
        menu::{DropdownMenu, PopupMenuItem},
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    api_client::{self, Edited, header_lines},
    field, fill,
    grid::{self, Grid, GridRow},
    highlight,
    shared::{self, Debounce, Items},
    websocket::{self, WsHandoff, WsMsg, WsPage},
    widgets,
};

/// A WebSocket tab as saved with the project: the URL, the handshake headers of a tab that
/// connects on its own, and the proxied handshake exchange it replays (`""` for none).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct WsForm {
    pub url: String,
    pub headers: String,
    pub from: String,
}

const DIRS: &[&str] = &["To server", "To client"];

/// The frame types a live socket takes; a new connection sends Text only.
const FRAMES: [&str; 5] = ["Text", "Binary (base64)", "Ping", "Pong", "Close"];
/// `ws.send` `type` of each of [`FRAMES`].
const FRAME_TYPES: [&str; 5] = ["text", "binary", "ping", "pong", "close"];
const TEXT: usize = 0;
const BINARY: usize = 1;
const CLOSE: usize = 4;

/// `ws.send` arguments for frame `frame` with the editor `text` (the payload of Text,
/// Binary, Ping and Pong), or the error to show.
fn ws_send_args(
    exchange: &str,
    frame: usize,
    text: &str,
    to_server: bool,
    code: &str,
    reason: &str,
) -> Result<Value, String> {
    let kind = FRAME_TYPES.get(frame).copied().unwrap_or("text");
    let to = if to_server { "server" } else { "client" };
    let mut args = json!({"id": exchange, "type": kind, "to": to, "binary": frame == BINARY});
    match kind {
        "text" | "binary" if text.is_empty() => return Err("Enter a message".into()),
        "ping" | "pong" if text.len() > 125 => {
            return Err("Ping/Pong payload must be at most 125 bytes".into());
        }
        "close" => {
            let code: u16 = code
                .trim()
                .parse()
                .map_err(|_| "Close code must be a number".to_owned())?;
            args["code"] = json!(code);
            args["reason"] = json!(reason);
            return Ok(args);
        }
        _ => (),
    }
    args["message"] = json!(text);
    Ok(args)
}

/// `http.ws` arguments sending `text` over a new connection: seeded from the proxied
/// handshake `form.from`, else to `form.url` with `form.headers`.
fn replay_args(form: &WsForm, text: String) -> Result<Value, String> {
    let url = form.url.trim();
    let scheme = url.split_once("://").map(|(s, _)| s.to_ascii_lowercase());
    if !matches!(scheme.as_deref(), Some("ws" | "wss" | "http" | "https")) || url.ends_with("://") {
        return Err("Enter the URL as ws(s)://host/path".into());
    }
    let mut args = json!({"url": url, "messages": [text], "idle_ms": 2000});
    if form.from.is_empty() {
        let headers = header_lines(&form.headers);
        if !headers.is_empty() {
            args["set_header"] = json!(headers);
        }
    } else {
        args["from"] = json!(form.from);
    }
    Ok(args)
}

/// A `ws.ls` row.
#[derive(Default, Deserialize)]
#[serde(default)]
struct LiveSocket {
    x: String,
    live: bool,
}

/// `http.ws`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Replayed {
    id: String,
    /// The handshake's HTTP status (`0`: no response).
    s: i64,
    sent: i64,
    received: i64,
    closed: bool,
    close_code: Value,
}

/// The status line of a new connection, or why there was none (no exchange recorded: the
/// upgrade was refused or the connection failed).
fn replay_outcome(r: &Replayed) -> Result<String, String> {
    if r.id.is_empty() {
        return Err(if r.s == 0 {
            "The WebSocket connection failed".to_owned()
        } else {
            format!("The server refused the WebSocket upgrade (HTTP {})", r.s)
        });
    }
    let mut status = format!(
        "New connection {}: sent {}, received {}",
        short_id(&r.id),
        r.sent,
        r.received
    );
    if r.closed {
        match r.close_code.as_i64() {
            Some(code) => status.push_str(&format!(", closed {code}")),
            None => status.push_str(", closed"),
        }
    }
    Ok(status)
}

/// A history row: the connection it came from (`live` or `replay <id>`) and the message.
struct Entry {
    conn: String,
    exchange: String,
    msg: WsMsg,
}

/// The last 6 characters of an exchange id.
fn short_id(id: &str) -> &str {
    let start = id.char_indices().rev().nth(5).map_or(0, |(i, _)| i);
    &id[start..]
}

pub(super) struct WsRepeater {
    /// The proxied WebSocket's handshake exchange; `""` for a tab that connects on its own.
    exchange: String,
    url: String,
    /// The editable URL and handshake headers of a tab without a proxied socket.
    target: Option<(Entity<InputState>, Entity<EditorState>)>,
    editor: Entity<EditorState>,
    to_server: bool,
    /// Index into [`FRAMES`]; Binary: the editor holds base64.
    frame: usize,
    close_code: Entity<InputState>,
    close_reason: Entity<InputState>,
    /// Send over a new connection (`http.ws`) instead of the live socket.
    new_connection: bool,
    live: bool,
    /// The `ws.messages` offset of the live socket already shown.
    cursor: Option<i64>,
    entries: Vec<Entry>,
    table: Entity<TableState<Grid>>,
    viewer: Entity<EditorState>,
    selected: Option<usize>,
    sending: Option<Task<()>>,
    load: Option<Task<()>>,
    /// The messages of a replayed connection.
    replay: Option<Task<()>>,
    poll: Option<Task<()>>,
    poll_debounce: Debounce,
    /// The last poll's failure, shown as `error` (a later successful poll clears it while it
    /// is still the one shown).
    poll_failed: Option<String>,
    /// The loaded message is binary: it is sent as Binary once the socket shows live.
    loaded_binary: bool,
    status: Option<String>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<Edited> for WsRepeater {}

impl WsRepeater {
    /// A tab that connects on its own (new connections to `wss://…`).
    pub(super) fn blank(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let h = WsHandoff {
            id: String::new(),
            url: String::new(),
            seq: None,
        };
        Self::new(h, window, cx)
    }

    /// The tab for `h`'s proxied socket; without an exchange id, a tab that connects on its
    /// own to `h.url`.
    pub(super) fn new(h: WsHandoff, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let editor = cx.new(|cx| {
            let mut editor = EditorState::new(window, cx)
                .line_number(true)
                .searchable(true)
                .soft_wrap(true);
            highlight::install(&mut editor, "json", cx);
            editor
        });
        let viewer = cx.new(|cx| {
            let mut editor = EditorState::new(window, cx)
                .searchable(true)
                .soft_wrap(true);
            highlight::install(&mut editor, "json", cx);
            editor
        });
        let table = grid::state(
            Grid::new(&[
                ("#", 50.),
                ("Conn", 110.),
                ("Direction", 110.),
                ("Type", 70.),
                ("Length", 80.),
                ("Time", 80.),
                ("Message", 500.),
            ]),
            window,
            cx,
        );
        let mut subscriptions =
            vec![
                cx.subscribe_in(&table, window, |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(ix) = e
                        && let Some(key) = table.read(cx).delegate().key(*ix)
                    {
                        view.select_entry(key, window, cx);
                    }
                }),
            ];
        let own = h.id.is_empty();
        let target = own.then(|| {
            let url = field("wss://host/path", window, cx);
            let start = if h.url.is_empty() {
                "wss://".to_owned()
            } else {
                h.url.clone()
            };
            fill(&url, start, window, cx);
            let headers = cx.new(|cx| {
                EditorState::new(window, cx)
                    .soft_wrap(true)
                    .placeholder("Name: value (one per line)")
            });
            subscriptions.push(api_client::watch(&url, cx));
            subscriptions.push(api_client::watch(&headers, cx));
            (url, headers)
        });
        let mut view = Self {
            exchange: h.id,
            url: h.url,
            target,
            editor,
            to_server: true,
            frame: TEXT,
            close_code: cx.new(|cx| InputState::new(window, cx).default_value("1000")),
            close_reason: cx.new(|cx| InputState::new(window, cx).placeholder("Reason")),
            new_connection: own,
            live: false,
            cursor: None,
            entries: Vec::new(),
            table,
            viewer,
            selected: None,
            sending: None,
            load: None,
            replay: None,
            poll: None,
            poll_debounce: Debounce::default(),
            poll_failed: None,
            loaded_binary: false,
            status: None,
            error: None,
            _subscriptions: subscriptions,
        };
        if !own {
            view.poll(window, cx);
            if let Some(seq) = h.seq {
                view.load_message(seq, window, cx);
            }
        }
        view
    }

    /// Fills the editor with message `seq` of the socket.
    fn load_message(&mut self, seq: i64, window: &mut Window, cx: &mut Context<Self>) {
        self.load = Some(shared::request(
            window,
            cx,
            false,
            "ws.message",
            json!({"id": self.exchange, "seq": seq}),
            |view: &mut Self, result: Result<WsMsg, String>, window, cx| {
                view.load = None;
                match result {
                    Ok(m) => {
                        view.loaded_binary = m.base64;
                        // A new connection sends text only.
                        view.frame = if m.base64 && view.live && !view.new_connection {
                            BINARY
                        } else {
                            TEXT
                        };
                        view.to_server = m.dir != "s2c";
                        view.editor
                            .update(cx, |e, cx| e.set_value(m.data, window, cx));
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    /// The socket is gone: what is sent next goes over a new connection, as text to the
    /// server.
    fn closed(&mut self) {
        self.live = false;
        self.new_connection = true;
        self.frame = TEXT;
        self.to_server = true;
    }

    /// Shows a failed poll and tries again in 1.5 s.
    fn poll_error(&mut self, e: String, window: &mut Window, cx: &mut Context<Self>) {
        self.poll_failed = Some(e.clone());
        self.error = Some(e);
        self.poll_debounce
            .schedule(window, cx, 1500, |view: &mut Self, window, cx| {
                view.poll(window, cx)
            });
    }

    /// Clears the error a failed poll left, unless another error replaced it since.
    fn poll_succeeded(&mut self) {
        if self
            .poll_failed
            .take()
            .is_some_and(|e| self.error.as_ref() == Some(&e))
        {
            self.error = None;
        }
    }

    /// Whether the socket is still relayed, then its new messages.
    fn poll(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.poll.is_some() || self.exchange.is_empty() {
            return;
        }
        let key = format!("kage://ex/{}", self.exchange);
        self.poll = Some(shared::request(
            window,
            cx,
            false,
            "ws.ls",
            json!({}),
            move |view: &mut Self, result: Result<Items<LiveSocket>, String>, window, cx| {
                view.poll = None;
                let list = match result {
                    Ok(list) => list,
                    Err(e) => return view.poll_error(e, window, cx),
                };
                view.poll_succeeded();
                let was_live = view.live;
                let live = list.items.iter().any(|s| s.x == key && s.live);
                if live {
                    view.live = true;
                    if !was_live && view.loaded_binary && view.frame == TEXT {
                        view.frame = BINARY;
                    }
                } else {
                    view.closed();
                }
                // Once more after it closed: the last messages (often the final reply).
                if view.live || (was_live && view.cursor.is_some()) {
                    view.fetch_live(window, cx);
                }
            },
        ));
    }

    /// Polls now (the toolbar's Refresh).
    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.poll = None;
        self.poll(window, cx);
        cx.notify();
    }

    /// The live socket's messages past `cursor`; the first call only finds where to start.
    fn fetch_live(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let offset = self.cursor;
        let args = match offset {
            None => json!({"id": self.exchange, "offset": 0, "limit": 1}),
            Some(o) => json!({"id": self.exchange, "offset": o, "limit": 200}),
        };
        self.poll = Some(shared::request(
            window,
            cx,
            false,
            "ws.messages",
            args,
            move |view: &mut Self, result: Result<WsPage, String>, window, cx| {
                view.poll = None;
                let page = match result {
                    Ok(page) => page,
                    Err(e) => return view.poll_error(e, window, cx),
                };
                view.poll_succeeded();
                let Some(o) = offset else {
                    view.cursor = Some(page.meta.total);
                    return;
                };
                if view.cursor != Some(o) {
                    return;
                }
                let n = i64::try_from(page.items.len()).unwrap_or(0);
                let exchange = view.exchange.clone();
                view.push_entries("live", &exchange, page.items, cx);
                view.cursor = Some(o + n);
                if page.meta.next.is_some() && n > 0 {
                    view.fetch_live(window, cx);
                }
            },
        ));
    }

    fn push_entries(
        &mut self,
        conn: &str,
        exchange: &str,
        msgs: Vec<WsMsg>,
        cx: &mut Context<Self>,
    ) {
        if msgs.is_empty() {
            return;
        }
        self.entries.extend(msgs.into_iter().map(|msg| Entry {
            conn: conn.to_owned(),
            exchange: exchange.to_owned(),
            msg,
        }));
        let rows: Vec<GridRow> = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let m = &e.msg;
                GridRow::new(
                    i,
                    [
                        m.seq.to_string(),
                        e.conn.clone(),
                        websocket::direction_label(&m.dir).to_owned(),
                        m.kind.clone(),
                        m.size.to_string(),
                        super::events::local_time(m.ts, "%H:%M:%S"),
                        websocket::preview(m),
                    ],
                )
            })
            .collect();
        let selected = self.selected;
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    /// Shows history row `key`; a clipped message is read whole.
    fn select_entry(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(e) = self.entries.get(key) else {
            return;
        };
        if self.selected == Some(key) {
            return;
        }
        self.selected = Some(key);
        let (seq, exchange, clipped) = (e.msg.seq, e.exchange.clone(), e.msg.clipped);
        let text = websocket::body_text(&e.msg);
        self.viewer
            .update(cx, |v, cx| v.set_value(text, window, cx));
        if clipped {
            self.load = Some(shared::request(
                window,
                cx,
                false,
                "ws.message",
                json!({"id": exchange, "seq": seq}),
                move |view: &mut Self, result: Result<WsMsg, String>, window, cx| {
                    view.load = None;
                    if view.selected != Some(key) {
                        return;
                    }
                    match result {
                        Ok(full) => {
                            let text = websocket::body_text(&full);
                            view.viewer
                                .update(cx, |v, cx| v.set_value(text, window, cx));
                            if let Some(e) = view.entries.get_mut(key) {
                                e.msg = full;
                            }
                        }
                        Err(e) => view.error = Some(e),
                    }
                },
            ));
        }
        cx.notify();
    }

    /// Sends the editor's message: into the live socket, else over a new connection.
    pub(super) fn send(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.sending.is_some() {
            return;
        }
        let text = self.editor.read(cx).value().to_string();
        let live = self.live && !self.new_connection;
        if !live && text.is_empty() {
            self.error = Some("Enter a message".into());
            cx.notify();
            return;
        }
        if live {
            let code = self.close_code.read(cx).value().to_string();
            let reason = self.close_reason.read(cx).value().to_string();
            let args = match ws_send_args(
                &self.exchange,
                self.frame,
                &text,
                self.to_server,
                &code,
                &reason,
            ) {
                Ok(args) => args,
                Err(e) => {
                    self.error = Some(e);
                    cx.notify();
                    return;
                }
            };
            self.error = None;
            self.status = Some("Sending…".into());
            let to = if self.to_server { "server" } else { "client" };
            let frame = self.frame;
            let payload = text.len();
            self.sending = Some(shared::request(
                window,
                cx,
                true,
                "ws.send",
                args,
                move |view: &mut Self, result: Result<Value, String>, window, cx| {
                    view.sending = None;
                    view.status = None;
                    match result {
                        Ok(v) => {
                            view.status = Some(match FRAME_TYPES[frame] {
                                "close" => {
                                    format!("Sent close {}", v["code"].as_i64().unwrap_or_default())
                                }
                                kind @ ("ping" | "pong") => {
                                    format!("Sent {kind} ({payload} bytes) to the {to}")
                                }
                                _ => format!(
                                    "Sent {} bytes to the {to}",
                                    v["sent"].as_i64().unwrap_or(0)
                                ),
                            });
                            // Show the sent message and any reply without waiting for the poll;
                            // a first fetch in flight (finding where to start) must finish.
                            if view.cursor.is_some() {
                                view.poll = None;
                            }
                            view.poll(window, cx);
                        }
                        Err(e) if e.contains("no live WebSocket") => {
                            view.closed();
                            view.error =
                                Some(format!("{e}. Send again to replay it on a new connection."));
                        }
                        Err(e) => view.error = Some(e),
                    }
                },
            ));
        } else {
            if self.frame != TEXT {
                self.status = None;
                self.error = Some("A new connection sends text messages only".into());
                cx.notify();
                return;
            }
            let form = self.form(cx);
            let args = match replay_args(&form, text) {
                Ok(args) => args,
                Err(e) => {
                    self.status = None;
                    self.error = Some(e);
                    cx.notify();
                    return;
                }
            };
            self.error = None;
            self.status = Some("Sending…".into());
            self.sending = Some(shared::request(
                window,
                cx,
                true,
                "http.ws",
                args,
                |view: &mut Self, result: Result<Replayed, String>, window, cx| {
                    view.sending = None;
                    view.status = None;
                    match result.and_then(|r| replay_outcome(&r).map(|status| (r.id, status))) {
                        Ok((id, status)) => {
                            let short = short_id(&id).to_owned();
                            view.status = Some(status);
                            view.load_replay(id, short, window, cx);
                        }
                        Err(e) => view.error = Some(e),
                    }
                },
            ));
        }
        cx.notify();
    }

    /// Appends the messages of replayed connection `id`.
    fn load_replay(
        &mut self,
        id: String,
        short: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.replay = Some(shared::request(
            window,
            cx,
            false,
            "ws.messages",
            json!({"id": id, "limit": 200}),
            move |view: &mut Self, result: Result<WsPage, String>, _, cx| {
                view.replay = None;
                match result {
                    Ok(page) => view.push_entries(&format!("replay {short}"), &id, page.items, cx),
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    /// The tab as saved with the project.
    pub(super) fn form(&self, cx: &App) -> WsForm {
        match &self.target {
            Some((url, headers)) => WsForm {
                url: url.read(cx).value().trim().to_owned(),
                headers: headers.read(cx).value().to_string(),
                from: String::new(),
            },
            None => WsForm {
                url: self.url.clone(),
                headers: String::new(),
                from: self.exchange.clone(),
            },
        }
    }

    /// Fills the handshake headers of a tab that connects on its own.
    pub(super) fn set_headers(&self, text: String, window: &mut Window, cx: &mut App) {
        if let Some((_, headers)) = &self.target {
            headers.update(cx, |e, cx| e.set_value(text, window, cx));
        }
    }

    /// The frame dropdown; a new connection sends Text only.
    fn frame_menu(&self, fresh: bool, cx: &Context<Self>) -> impl IntoElement {
        let view = cx.weak_entity();
        let current = self.frame;
        widgets::button("wsr-frame", FRAMES[current], cx)
            .ghost()
            .bg(widgets::metrics(cx).input_bg)
            .border_1()
            .border_color(cx.theme().input)
            .child(Icon::new(IconName::ChevronDown).xsmall())
            .when(fresh, |b| {
                b.tooltip("A new connection sends text messages only")
            })
            .dropdown_menu(move |mut menu, _, _| {
                for (i, label) in FRAMES.iter().enumerate() {
                    let view = view.clone();
                    menu = menu.item(
                        PopupMenuItem::new(*label)
                            .checked(i == current)
                            .disabled(fresh && i != TEXT)
                            .on_click(move |_, _, cx| {
                                let _ = view.update(cx, |v, cx| {
                                    v.frame = i;
                                    cx.notify();
                                });
                            }),
                    );
                }
                menu
            })
    }

    fn set_direction(&mut self, i: usize, cx: &mut Context<Self>) {
        if i == 1 && (self.new_connection || !self.live) {
            self.status = Some("A new connection sends to the server only".into());
        } else {
            self.to_server = i == 0;
        }
        cx.notify();
    }
}

impl Render for WsRepeater {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.live && self.cursor.is_some() {
            self.poll_debounce
                .schedule(window, cx, 1500, |view: &mut Self, window, cx| {
                    view.poll(window, cx)
                });
        }
        let t = cx.theme();
        let width = window.viewport_size().width;
        let height = window.viewport_size().height;
        let sending = self.sending.is_some();
        let fresh = self.new_connection || !self.live;
        let status = self
            .error
            .clone()
            .map(|e| (e, t.danger))
            .or_else(|| self.status.clone().map(|s| (s, t.muted_foreground)));
        let editor_pane = |state: &Entity<EditorState>, readonly: bool, label: &'static str| {
            div().flex_1().min_h_0().child(
                Editor::new(state)
                    .bordered(false)
                    .readonly(readonly)
                    .aria_label(label)
                    .h(relative(1.)),
            )
        };
        let heading = |label: &'static str| {
            h_flex()
                .flex_none()
                .px_3()
                .py_1()
                .child(widgets::heading(label, cx))
        };
        v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .flex_wrap()
                    .py_1()
                    .child(
                        widgets::button("wsr-send", "Send", cx)
                            .primary()
                            .tooltip("Send  ⌘↩")
                            .disabled(sending)
                            .on_click(cx.listener(|view, _, window, cx| view.send(window, cx))),
                    )
                    .child(widgets::choice(
                        "wsr-dir",
                        DIRS,
                        // A new connection always sends to the server.
                        if self.to_server || fresh { 0 } else { 1 },
                        cx,
                        |view: &mut Self, i, _, cx| view.set_direction(i, cx),
                    ))
                    .when(self.target.is_none(), |el| {
                        el.child(
                            Checkbox::new("wsr-new")
                                .label("New connection")
                                .checked(fresh)
                                .disabled(!self.live)
                                .on_click(cx.listener(|view, on: &bool, _, cx| {
                                    view.new_connection = *on;
                                    if *on {
                                        view.to_server = true;
                                        view.frame = TEXT;
                                    }
                                    cx.notify();
                                })),
                        )
                    })
                    .child(widgets::label("Frame", cx))
                    .child(self.frame_menu(fresh, cx))
                    .when(self.frame == CLOSE && !fresh, |el| {
                        el.child(
                            div()
                                .w(px(70.))
                                .child(widgets::input(&self.close_code, "Close code", cx)),
                        )
                        .child(
                            div()
                                .w(px(160.))
                                .child(widgets::input(&self.close_reason, "Close reason", cx)),
                        )
                    })
                    .map(|el| match &self.target {
                        // Read-only while a connection is under way.
                        Some((url, _)) => el.child(widgets::label("URL", cx)).child(
                            div()
                                .w(px(280.))
                                .child(widgets::input(url, "WebSocket URL", cx).readonly(sending)),
                        ),
                        None => el
                            .child(
                                div()
                                    .max_w(px(360.))
                                    .min_w_0()
                                    .truncate()
                                    .text_color(t.muted_foreground)
                                    .child(self.url.clone()),
                            )
                            .child(if self.live {
                                div().flex_none().text_color(t.success).child("● Live")
                            } else {
                                div().flex_none().text_color(t.muted_foreground).child("Closed")
                            })
                            .child(
                                widgets::button("wsr-refresh", "Refresh", cx)
                                    .ghost()
                                    .tooltip("Check whether the socket is live and load new messages")
                                    .on_click(
                                        cx.listener(|view, _, window, cx| view.refresh(window, cx)),
                                    ),
                            ),
                    })
                    .child(div().flex_1())
                    .when_some(status, |el, (text, color)| {
                        el.child(div().min_w_0().truncate().text_color(color).child(text))
                    }),
            )
            .child(
                v_flex().flex_1().min_h_0().child(
                    h_resizable("ws-repeater-split")
                        .child(
                            resizable_panel().size(width * 0.48).child(
                                v_flex()
                                    .size_full()
                                    .when_some(self.target.as_ref(), |el, (_, headers)| {
                                        el.child(heading("Handshake headers"))
                                            .child(div().flex_none().h(px(96.)).child(editor_pane(
                                                headers,
                                                sending,
                                                "Handshake headers",
                                            )))
                                    })
                                    .child(heading("Message").when(self.target.is_some(), |h| {
                                        h.border_t_1().border_color(t.border)
                                    }))
                                    .child(editor_pane(&self.editor, false, "WebSocket message")),
                            ),
                        )
                        .child(
                            resizable_panel().child(
                                div().size_full().border_l_1().border_color(t.border).child(
                                    v_resizable("ws-repeater-history")
                                        .child(
                                            resizable_panel().size(height * 0.36).child(
                                                if self.entries.is_empty() {
                                                    widgets::empty(
                                                        "No messages yet",
                                                        "Messages sent from here and the replies appear here.",
                                                        cx,
                                                    )
                                                    .into_any_element()
                                                } else {
                                                    grid::table(&self.table, cx)
                                                        .accessibility_label("WebSocket Repeater history")
                                                        .into_any_element()
                                                },
                                            ),
                                        )
                                        .child(
                                            resizable_panel().child(
                                                v_flex()
                                                    .size_full()
                                                    .border_t_1()
                                                    .border_color(t.border)
                                                    .child(heading("Selected message"))
                                                    .child(editor_pane(
                                                        &self.viewer,
                                                        true,
                                                        "Selected WebSocket message",
                                                    )),
                                            ),
                                        ),
                                ),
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

    #[test]
    fn refused_upgrade_is_an_error() {
        let refused = replay_outcome(&Replayed {
            s: 403,
            ..Default::default()
        });
        assert!(refused.is_err_and(|e| e.contains("HTTP 403")));
        let ok = replay_outcome(&Replayed {
            id: "abc".into(),
            s: 101,
            ..Default::default()
        });
        assert!(ok.is_ok_and(|s| s.starts_with("New connection")));
    }

    #[test]
    fn frame_arguments() {
        let ping = ws_send_args("x", 2, "hi", true, "", "").expect("ping");
        assert_eq!(
            ping,
            json!({"id": "x", "type": "ping", "to": "server", "binary": false, "message": "hi"})
        );
        assert_eq!(
            ws_send_args("x", 3, &"a".repeat(126), false, "", ""),
            Err("Ping/Pong payload must be at most 125 bytes".to_owned())
        );
        assert!(ws_send_args("x", 3, &"a".repeat(125), false, "", "").is_ok());
        let close = ws_send_args("x", CLOSE, "", true, " 4000 ", "bye").expect("close");
        assert_eq!(close["code"], 4000);
        assert_eq!(close["reason"], "bye");
        assert!(close.get("message").is_none());
        assert_eq!(
            ws_send_args("x", CLOSE, "", true, "x", ""),
            Err("Close code must be a number".to_owned())
        );
        assert_eq!(
            ws_send_args("x", TEXT, "", true, "", ""),
            Err("Enter a message".to_owned())
        );
        assert_eq!(
            ws_send_args("x", BINARY, "aGk=", false, "", "").expect("binary")["binary"],
            true
        );
    }

    #[test]
    fn new_connections_use_the_handshake_or_the_typed_headers() {
        let own = WsForm {
            url: " wss://example.com/ws ".into(),
            headers: "Cookie: a=1\n\n".into(),
            from: String::new(),
        };
        assert_eq!(
            replay_args(&own, "hi".into()).expect("own"),
            json!({"url": "wss://example.com/ws", "messages": ["hi"], "idle_ms": 2000,
                   "set_header": ["Cookie: a=1"]})
        );
        let proxied = WsForm {
            url: "wss://example.com/ws".into(),
            headers: "Ignored: 1".into(),
            from: "1765000000-1".into(),
        };
        let args = replay_args(&proxied, "hi".into()).expect("proxied");
        assert_eq!(args["from"], "1765000000-1");
        assert!(args.get("set_header").is_none(), "{args}");
        for url in ["wss://", "", "example.com/ws", "ftp://x"] {
            let form = WsForm {
                url: url.into(),
                ..WsForm::default()
            };
            assert!(
                replay_args(&form, "hi".into()).is_err(),
                "{url:?} was accepted"
            );
        }
    }

    #[test]
    fn short_ids_keep_the_last_six_characters() {
        assert_eq!(short_id("1765000000-123456"), "123456");
        assert_eq!(short_id("12"), "12");
    }
}

//! Repeater's WebSocket tabs: send frames into a live proxied WebSocket (to the server or to
//! the client), or into a connection Kage opens itself (Connect / Reconnect), with the
//! messages in and out below.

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
    message::{MessageView, Part},
    repeater,
    shared::{self, Debounce, Items},
    websocket::{self, WsHandoff, WsMsg, WsPage},
    widgets,
};

/// A WebSocket tab as saved with the project: the URL, the handshake headers of a tab that
/// connects on its own, the proxied handshake exchange it reconnects from (`""` for none),
/// and the message being written with how it is sent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct WsForm {
    pub url: String,
    pub headers: String,
    pub from: String,
    pub message: String,
    /// Index into [`FRAMES`].
    pub frame: usize,
    pub to_server: bool,
    pub persona: String,
    pub hooks: bool,
    /// `""`, `"source"` (the browser of `from`) or `"profile:<id>"`.
    #[serde(deserialize_with = "shared::fingerprint_compat")]
    pub fingerprint: String,
    /// Handshake timeout in seconds (1..=120); empty keeps the daemon default (30 s).
    pub timeout: String,
}

impl Default for WsForm {
    fn default() -> Self {
        Self {
            url: String::new(),
            headers: String::new(),
            from: String::new(),
            message: String::new(),
            frame: TEXT,
            to_server: true,
            persona: String::new(),
            hooks: false,
            fingerprint: String::new(),
            timeout: String::new(),
        }
    }
}

const DIRS: [&str; 2] = ["To server", "To client"];

/// The frame types a live socket takes.
const FRAMES: [&str; 5] = ["Text", "Binary (base64)", "Ping", "Pong", "Close"];
/// `ws.send` `type` of each of [`FRAMES`].
const FRAME_TYPES: [&str; 5] = ["text", "binary", "ping", "pong", "close"];
const TEXT: usize = 0;
const BINARY: usize = 1;
const CLOSE: usize = 4;
/// `ws.messages` rows per poll.
const PAGE: i64 = 1000;
const NO_CLIENT: &str = "A connection Kage opened has no client side";

/// Where a frame goes: a connection Kage opened has only a server side.
fn send_target(owned: bool, to_server: bool) -> &'static str {
    if owned || to_server {
        "server"
    } else {
        "client"
    }
}

/// `ws.send` arguments for frame `frame` with the editor `text` (the payload of Text,
/// Binary, Ping and Pong), or the error to show.
fn ws_send_args(
    exchange: &str,
    frame: usize,
    text: &str,
    to: &str,
    code: &str,
    reason: &str,
) -> Result<Value, String> {
    let kind = FRAME_TYPES.get(frame).copied().unwrap_or("text");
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

/// Parses a handshake timeout field (seconds, 1..=120) into `ws.open`'s milliseconds.
/// Empty leaves the daemon's 30 s default untouched.
fn parse_handshake_timeout(text: &str) -> Result<Option<u64>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let secs: u64 = text
        .parse()
        .ok()
        .filter(|s| (1..=120).contains(s))
        .ok_or_else(|| "Enter a handshake timeout of 1 to 120 seconds.".to_owned())?;
    Ok(Some(secs * 1000))
}

/// `ws.close` arguments from the tab's close code and reason fields.
/// Leaves `code` and `reason` out when unset or at the daemon default (`1000`, `""`).
fn close_args(id: &str, code: &str, reason: &str) -> Result<Value, String> {
    let mut args = json!({"id": id});
    let code = code.trim();
    if !code.is_empty() {
        let code: u16 = code.parse().map_err(|_| {
            "Close code must be a number (1000-1003, 1007-1014 or 3000-4999).".to_owned()
        })?;
        if !matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999) {
            return Err(format!(
                "Close code {code} is not allowed; use 1000-1003, 1007-1014 or 3000-4999."
            ));
        }
        if code != 1000 {
            args["code"] = json!(code);
        }
    }
    if reason.len() > 123 {
        return Err("Close reason must be at most 123 bytes.".to_owned());
    }
    if !reason.is_empty() {
        args["reason"] = json!(reason);
    }
    Ok(args)
}

/// `ws.open` arguments of the tab: the handshake of the proxied exchange `form.from`, else
/// `form.url` with the typed headers; plus persona, hooks, timeout and browser fingerprint.
fn open_args(form: &WsForm) -> Result<Value, String> {
    let url = form.url.trim();
    let scheme = url.split_once("://").map(|(s, _)| s.to_ascii_lowercase());
    if !matches!(scheme.as_deref(), Some("ws" | "wss" | "http" | "https")) || url.ends_with("://") {
        return Err("Enter the URL as ws(s)://host/path".into());
    }
    let mut args = json!({"url": url});
    if form.from.is_empty() {
        let headers = header_lines(&form.headers);
        if !headers.is_empty() {
            args["set_header"] = json!(headers);
        }
    } else {
        args["from"] = json!(form.from);
        if form.fingerprint == "source" {
            args["fingerprint"] = json!("source");
        }
    }
    if form.fingerprint.starts_with("profile:") {
        args["fingerprint"] = json!(form.fingerprint);
    }
    if !form.persona.is_empty() {
        args["persona"] = json!(form.persona);
    }
    if form.hooks {
        args["hooks"] = json!(true);
    }
    if let Some(ms) = parse_handshake_timeout(&form.timeout)? {
        args["timeout"] = json!(ms);
    }
    Ok(args)
}

/// The exchange id of the connection `ws.open` made, or why there is none.
fn open_outcome(v: &Value) -> Result<String, String> {
    let status = v["s"].as_i64().unwrap_or(0);
    let id = v["id"].as_str().unwrap_or_default();
    match status {
        101 if !id.is_empty() => Ok(id.to_owned()),
        0 | 101 => Err("The WebSocket connection failed.".to_owned()),
        s => Err(format!(
            "The server refused the WebSocket upgrade (HTTP {s})."
        )),
    }
}

/// A `ws.ls` row.
#[derive(Default, Deserialize)]
#[serde(default)]
struct LiveSocket {
    x: String,
    live: bool,
}

/// A history row: the connection it came from (`proxied` or `#N`) and the message.
struct Entry {
    conn: String,
    exchange: String,
    msg: WsMsg,
}

pub(super) struct WsRepeater {
    /// The proxied WebSocket's handshake exchange; `""` for a tab that connects on its own.
    from: String,
    url: String,
    /// The editable URL and handshake headers of a tab without a proxied socket.
    target: Option<(Entity<InputState>, Entity<EditorState>)>,
    /// The exchange frames go to: the proxied socket, or the last connection opened here.
    socket: Option<String>,
    /// `socket` was opened by `ws.open` (no client side).
    owned: bool,
    /// Connections opened in this tab.
    conn: u32,
    connecting: Option<Task<()>>,
    persona: String,
    personas: Vec<String>,
    personas_task: Option<Task<()>>,
    hooks: bool,
    fingerprint: String,
    /// Browser profiles the Fingerprint dropdown lists.
    profiles: Vec<shared::Profile>,
    profiles_task: Option<Task<()>>,
    timeout: Entity<InputState>,
    editor: Entity<MessageView>,
    to_server: bool,
    /// Index into [`FRAMES`]; Binary: the editor holds base64.
    frame: usize,
    close_code: Entity<InputState>,
    close_reason: Entity<InputState>,
    live: bool,
    /// The `ws.messages` offset of `socket` already shown.
    cursor: Option<i64>,
    entries: Vec<Entry>,
    table: Entity<TableState<Grid>>,
    viewer: Entity<MessageView>,
    selected: Option<usize>,
    sending: Option<Task<()>>,
    /// The handed-over message (`ws.message`).
    load: Option<Task<()>>,
    poll: Option<Task<()>>,
    poll_debounce: Debounce,
    /// The last poll's failure, shown as `error` (a later successful poll clears it while it
    /// is still the one shown).
    poll_failed: Option<String>,
    status: Option<String>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<Edited> for WsRepeater {}

impl WsRepeater {
    /// A tab that connects on its own (to `wss://…`).
    pub(super) fn blank(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::build(WsForm::default(), None, window, cx)
    }

    /// The tab for `h`'s proxied socket; without an exchange id, a tab that connects on its
    /// own to `h.url`.
    pub(super) fn new(h: WsHandoff, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let socket = (!h.id.is_empty()).then(|| h.id.clone());
        let form = WsForm {
            url: h.url,
            from: h.id,
            ..WsForm::default()
        };
        let mut view = Self::build(form, socket.clone(), window, cx);
        if socket.is_some() {
            view.poll(window, cx);
            if let Some(seq) = h.seq {
                view.load_message(seq, window, cx);
            }
        }
        view
    }

    /// A saved tab; it starts disconnected.
    pub(super) fn restored(form: WsForm, window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::build(form, None, window, cx)
    }

    fn build(
        form: WsForm,
        socket: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let frame = form.frame.min(FRAMES.len() - 1);
        let editor = cx.new(|cx| {
            let mut v = MessageView::new("Message", Part::Req, true, window, cx);
            v.set_frame_mode(true, cx);
            v.set_frame_binary(frame == BINARY);
            v.set_text(&form.message, window, cx);
            v
        });
        let viewer = cx.new(|cx| {
            let mut v = MessageView::new("Selected message", Part::Resp, false, window, cx);
            v.set_frame_mode(true, cx);
            v
        });
        let table = grid::state(
            Grid::new(&[
                ("#", 50.),
                ("Conn", 90.),
                ("Direction", 110.),
                ("Type", 70.),
                ("Edited", 130.),
                ("Length", 80.),
                ("Time", 80.),
                ("Message", 500.),
            ]),
            window,
            cx,
        );
        let mut subscriptions = vec![
            cx.subscribe_in(&table, window, |view, table, e: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(ix) = e
                    && let Some(key) = table.read(cx).delegate().key(*ix)
                {
                    view.select_entry(key, window, cx);
                }
            }),
            api_client::watch(&editor.read(cx).editor().clone(), cx),
        ];
        let target = form.from.is_empty().then(|| {
            let url = field("wss://host/path", window, cx);
            let start = if form.url.is_empty() {
                "wss://".to_owned()
            } else {
                form.url.clone()
            };
            fill(&url, start, window, cx);
            let headers = cx.new(|cx| {
                EditorState::new(window, cx)
                    .soft_wrap(true)
                    .placeholder("Name: value (one per line)")
            });
            headers.update(cx, |e, cx| e.set_value(form.headers.clone(), window, cx));
            subscriptions.push(api_client::watch(&url, cx));
            subscriptions.push(api_client::watch(&headers, cx));
            (url, headers)
        });
        let timeout = field("30", window, cx);
        if !form.timeout.is_empty() {
            fill(&timeout, form.timeout.clone(), window, cx);
        }
        subscriptions.push(api_client::watch(&timeout, cx));
        Self {
            from: form.from,
            url: form.url,
            target,
            socket,
            owned: false,
            conn: 0,
            connecting: None,
            persona: form.persona,
            personas: Vec::new(),
            personas_task: None,
            hooks: form.hooks,
            fingerprint: form.fingerprint,
            profiles: Vec::new(),
            profiles_task: Some(shared::load_profiles(window, cx, |v: &mut Self, p| {
                v.profiles_task = None;
                v.profiles = p;
            })),
            timeout,
            editor,
            to_server: form.to_server,
            frame,
            close_code: cx.new(|cx| InputState::new(window, cx).default_value("1000")),
            close_reason: cx.new(|cx| InputState::new(window, cx).placeholder("Reason")),
            live: false,
            cursor: None,
            entries: Vec::new(),
            table,
            viewer,
            selected: None,
            sending: None,
            load: None,
            poll: None,
            poll_debounce: Debounce::default(),
            poll_failed: None,
            status: None,
            error: None,
            _subscriptions: subscriptions,
        }
    }

    /// Fills the editor with message `seq` of the proxied socket.
    fn load_message(&mut self, seq: i64, window: &mut Window, cx: &mut Context<Self>) {
        self.load = Some(shared::request(
            window,
            cx,
            false,
            "ws.message",
            json!({"id": self.from, "seq": seq}),
            |view: &mut Self, result: Result<WsMsg, String>, window, cx| {
                view.load = None;
                match result {
                    Ok(m) => {
                        view.set_frame(if m.base64 { BINARY } else { TEXT }, cx);
                        view.to_server = m.dir != "s2c";
                        view.editor
                            .update(cx, |e, cx| e.set_text(&m.data, window, cx));
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    fn set_frame(&mut self, frame: usize, cx: &mut Context<Self>) {
        self.frame = frame;
        self.editor
            .update(cx, |e, _| e.set_frame_binary(frame == BINARY));
        cx.emit(Edited);
        cx.notify();
    }

    /// The socket is gone: frames wait for Connect or Reconnect.
    fn closed(&mut self) {
        self.live = false;
    }

    /// The Conn cell of the current socket.
    fn conn_label(&self) -> String {
        if self.owned {
            format!("#{}", self.conn)
        } else {
            "proxied".to_owned()
        }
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

    /// Whether the socket is still open, then its new messages.
    fn poll(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(socket) = self.socket.clone() else {
            return;
        };
        if self.poll.is_some() {
            return;
        }
        let key = format!("kage://ex/{socket}");
        self.poll = Some(shared::request(
            window,
            cx,
            false,
            "ws.ls",
            json!({}),
            move |view: &mut Self, result: Result<Items<LiveSocket>, String>, window, cx| {
                view.poll = None;
                if view.socket.as_deref() != Some(socket.as_str()) {
                    return;
                }
                let list = match result {
                    Ok(list) => list,
                    Err(e) => return view.poll_error(e, window, cx),
                };
                view.poll_succeeded();
                let was_live = view.live;
                view.live = list.items.iter().any(|s| s.x == key && s.live);
                // Once more after it closed: the last messages (often the final reply).
                if view.live || (was_live && view.cursor.is_some()) {
                    view.fetch_live(window, cx);
                }
                cx.notify();
            },
        ));
    }

    /// Polls now (the toolbar's Refresh).
    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.poll = None;
        self.poll(window, cx);
        cx.notify();
    }

    /// The socket's messages past `cursor`; for a proxied socket the first call only finds
    /// where to start.
    fn fetch_live(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(socket) = self.socket.clone() else {
            return;
        };
        let offset = self.cursor;
        let args = match offset {
            None => json!({"id": socket, "offset": 0, "limit": 1}),
            Some(o) => json!({"id": socket, "offset": o, "limit": PAGE}),
        };
        self.poll = Some(shared::request(
            window,
            cx,
            false,
            "ws.messages",
            args,
            move |view: &mut Self, result: Result<WsPage, String>, window, cx| {
                view.poll = None;
                if view.socket.as_deref() != Some(socket.as_str()) {
                    return;
                }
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
                let read = if page.meta.scanned > 0 {
                    page.meta.scanned
                } else {
                    i64::try_from(page.items.len()).unwrap_or(0)
                };
                let next = page.meta.next.filter(|&n| n > o);
                let conn = view.conn_label();
                view.push_entries(&conn, &socket, page.items, cx);
                view.cursor = Some(next.unwrap_or(o + read));
                if next.is_some() {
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
                        websocket::edited_label(m).to_owned(),
                        m.size.to_string(),
                        super::events::local_time(m.ts, "%H:%M:%S"),
                        websocket::preview(m),
                    ],
                )
                .sort_key(6, m.ts)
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

    /// Shows history row `key`.
    fn select_entry(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(e) = self.entries.get(key) else {
            return;
        };
        if self.selected == Some(key) {
            return;
        }
        self.selected = Some(key);
        self.viewer
            .update(cx, |v, cx| v.show_frame(&e.exchange, &e.msg, window, cx));
        cx.notify();
    }

    /// Opens a connection of this tab's own (`ws.open`); a live one closes first.
    fn connect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let args = match open_args(&self.form(cx)) {
            Ok(args) => args,
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        self.error = None;
        self.status = None;
        self.connecting = Some(shared::request_abortable(
            window,
            cx,
            true,
            "ws.open",
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.connecting = None;
                match result.and_then(|v| open_outcome(&v)) {
                    Ok(id) => {
                        view.socket = Some(id);
                        view.owned = true;
                        view.conn += 1;
                        view.live = true;
                        view.cursor = Some(0);
                        view.poll = None;
                        view.status = Some(format!("Connected (#{})", view.conn));
                        view.fetch_live(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// Closes the live socket, with the Close frame's code and reason when that frame is
    /// picked, else code 1000; `then_connect` opens a new one afterwards.
    fn disconnect(&mut self, then_connect: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(socket) = self.socket.clone().filter(|_| self.live) else {
            if then_connect {
                self.connect(window, cx);
            }
            return;
        };
        // The code and reason fields show for the Close frame only.
        let (code, reason) = if self.frame == CLOSE {
            (
                self.close_code.read(cx).value(),
                self.close_reason.read(cx).value(),
            )
        } else {
            Default::default()
        };
        let args = match close_args(&socket, &code, &reason) {
            Ok(args) => args,
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        self.error = None;
        self.connecting = Some(shared::request(
            window,
            cx,
            true,
            "ws.close",
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.connecting = None;
                match result {
                    Ok(_) => {
                        view.closed();
                        view.status = Some("Disconnected".into());
                        // The close frames and any last reply.
                        view.poll = None;
                        view.fetch_live(window, cx);
                        if then_connect {
                            view.connect(window, cx);
                        }
                    }
                    Err(e) if e.contains("no live WebSocket") => {
                        view.closed();
                        view.status = Some("Already disconnected".into());
                        view.poll = None;
                        view.fetch_live(window, cx);
                        if then_connect {
                            view.connect(window, cx);
                        }
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// Stops a connection under way.
    fn cancel(&mut self, cx: &mut Context<Self>) {
        self.connecting = None;
        self.status = Some("Cancelled".into());
        cx.notify();
    }

    /// Sends the editor's frame into the live socket.
    pub(super) fn send(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.sending.is_some() {
            return;
        }
        let Some(socket) = self.socket.clone().filter(|_| self.live) else {
            self.status = None;
            self.error = Some("Not connected — Connect or Reconnect first.".into());
            cx.notify();
            return;
        };
        let text = self.editor.read(cx).text(cx);
        let code = self.close_code.read(cx).value().to_string();
        let reason = self.close_reason.read(cx).value().to_string();
        let to = send_target(self.owned, self.to_server);
        let args = match ws_send_args(&socket, self.frame, &text, to, &code, &reason) {
            Ok(args) => args,
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        self.error = None;
        self.status = Some("Sending…".into());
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
                        view.error = Some(format!("{e}. Reconnect to open a new connection."));
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// The tab as saved with the project.
    pub(super) fn form(&self, cx: &App) -> WsForm {
        let (url, headers) = match &self.target {
            Some((url, headers)) => (
                url.read(cx).value().trim().to_owned(),
                headers.read(cx).value().to_string(),
            ),
            None => (self.url.clone(), String::new()),
        };
        WsForm {
            url,
            headers,
            from: self.from.clone(),
            message: self.editor.read(cx).text(cx),
            frame: self.frame,
            to_server: self.to_server,
            persona: self.persona.clone(),
            hooks: self.hooks,
            fingerprint: self.fingerprint.clone(),
            timeout: self.timeout.read(cx).value().trim().to_owned(),
        }
    }

    fn refresh_personas(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.personas_task.is_none() {
            self.personas_task = Some(repeater::load_personas(
                window,
                cx,
                |v: &mut Self, names| {
                    v.personas_task = None;
                    if let Some(names) = names {
                        v.personas = names;
                    }
                },
            ));
        }
    }

    /// The frame dropdown.
    fn frame_menu(&self, cx: &Context<Self>) -> impl IntoElement {
        let view = cx.weak_entity();
        let current = self.frame;
        widgets::button("wsr-frame", FRAMES[current], cx)
            .ghost()
            .bg(widgets::metrics(cx).input_bg)
            .border_1()
            .border_color(cx.theme().input)
            .child(Icon::new(IconName::ChevronDown).xsmall())
            .dropdown_menu(move |mut menu, _, _| {
                for (i, label) in FRAMES.iter().enumerate() {
                    let view = view.clone();
                    menu = menu.item(PopupMenuItem::new(*label).checked(i == current).on_click(
                        move |_, _, cx| {
                            let _ = view.update(cx, |v, cx| v.set_frame(i, cx));
                        },
                    ));
                }
                menu
            })
    }

    /// The direction dropdown; "To client" is off for a connection Kage opened.
    fn direction_menu(&self, cx: &Context<Self>) -> impl IntoElement {
        let view = cx.weak_entity();
        let owned = self.owned;
        let current = usize::from(send_target(owned, self.to_server) == "client");
        widgets::button("wsr-dir", DIRS[current], cx)
            .ghost()
            .bg(widgets::metrics(cx).input_bg)
            .border_1()
            .border_color(cx.theme().input)
            .child(Icon::new(IconName::ChevronDown).xsmall())
            .when(owned, |b| b.tooltip(NO_CLIENT))
            .dropdown_menu(move |mut menu, _, _| {
                for (i, label) in DIRS.iter().enumerate() {
                    let view = view.clone();
                    menu = menu.item(
                        PopupMenuItem::new(*label)
                            .checked(i == current)
                            .disabled(owned && i == 1)
                            .on_click(move |_, _, cx| {
                                let _ = view.update(cx, |v, cx| {
                                    v.to_server = i == 0;
                                    cx.emit(Edited);
                                    cx.notify();
                                });
                            }),
                    );
                }
                menu
            })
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
        let connecting = self.connecting.is_some();
        let status = self
            .error
            .clone()
            .map(|e| (e, t.danger))
            .or_else(|| self.status.clone().map(|s| (s, t.muted_foreground)));
        let (pill, pill_color) = if connecting {
            ("Connecting…", t.warning)
        } else if self.live {
            ("● Live", t.success)
        } else if self.socket.is_some() {
            ("Closed", t.muted_foreground)
        } else {
            ("Not connected", t.muted_foreground)
        };
        let heading = |label: &'static str| {
            h_flex()
                .flex_none()
                .px_3()
                .py_1()
                .child(widgets::heading(label, cx))
        };
        let can_reconnect = !self.from.is_empty() || self.conn > 0;
        let row1 = widgets::toolbar(cx)
            .flex_wrap()
            .py_1()
            .map(|el| match &self.target {
                // Read-only while a connection is under way.
                Some((url, _)) => el.child(widgets::label("URL", cx)).child(
                    div()
                        .w(px(280.))
                        .child(widgets::input(url, "WebSocket URL", cx).readonly(connecting)),
                ),
                None => el.child(
                    div()
                        .max_w(px(360.))
                        .min_w_0()
                        .truncate()
                        .text_color(t.muted_foreground)
                        .child(self.url.clone()),
                ),
            })
            .map(|el| {
                if self.live {
                    el.child(
                        widgets::button("wsr-disconnect", "Disconnect", cx)
                            .ghost()
                            .tooltip(if self.frame == CLOSE {
                                "Close this connection with the code and reason below"
                            } else {
                                "Close this connection (code 1000)"
                            })
                            .disabled(connecting)
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.disconnect(false, window, cx)
                            })),
                    )
                } else {
                    el.child(
                        widgets::button("wsr-connect", "Connect", cx)
                            .ghost()
                            .tooltip("Open a new connection from Kage")
                            .disabled(connecting)
                            .on_click(cx.listener(|view, _, window, cx| view.connect(window, cx))),
                    )
                }
            })
            .when(can_reconnect, |el| {
                el.child(
                    widgets::button("wsr-reconnect", "Reconnect", cx)
                        .ghost()
                        .tooltip("Close the current connection, then open a new one")
                        .disabled(connecting)
                        .on_click(
                            cx.listener(|view, _, window, cx| view.disconnect(true, window, cx)),
                        ),
                )
            })
            .when(connecting, |el| {
                el.child(
                    widgets::button("wsr-cancel", "Cancel", cx)
                        .ghost()
                        .on_click(cx.listener(|view, _, _, cx| view.cancel(cx))),
                )
            })
            .child(div().flex_none().text_color(pill_color).child(pill))
            .when(self.socket.is_some(), |el| {
                el.child(
                    widgets::button("wsr-refresh", "Refresh", cx)
                        .ghost()
                        .tooltip("Check whether the socket is live and load new messages")
                        .on_click(cx.listener(|view, _, window, cx| view.refresh(window, cx))),
                )
            })
            .child(repeater::persona_menu(
                "wsr-persona",
                &self.personas,
                &self.persona,
                cx,
                Self::refresh_personas,
                |v: &mut Self, key, _, cx| {
                    v.persona = key;
                    cx.emit(Edited);
                    cx.notify();
                },
            ))
            .child(
                Checkbox::new("wsr-hooks")
                    .label("Hooks")
                    .tooltip("Apply rewrite rules and tamper hooks to this connection's frames")
                    .checked(self.hooks)
                    .on_click(cx.listener(|view, on: &bool, _, cx| {
                        view.hooks = *on;
                        cx.emit(Edited);
                        cx.notify();
                    })),
            )
            .child({
                let (labels, values) =
                    shared::fingerprint_choices(&self.profiles, !self.from.is_empty());
                let selected = values
                    .iter()
                    .position(|v| *v == self.fingerprint)
                    .unwrap_or(0);
                widgets::choice_list(
                    "wsr-fingerprint",
                    labels.into_iter().map(SharedString::from).collect(),
                    selected,
                    cx,
                    move |view: &mut Self, i, _, cx| {
                        view.fingerprint = values.get(i).cloned().unwrap_or_default();
                        cx.emit(Edited);
                        cx.notify();
                    },
                )
            })
            .child(widgets::label("Timeout (s)", cx))
            .child(
                div().w(px(56.)).child(
                    widgets::input(&self.timeout, "Handshake timeout in seconds", cx)
                        .readonly(connecting),
                ),
            );
        let row2 = widgets::toolbar(cx)
            .flex_wrap()
            .py_1()
            .border_t_1()
            .border_color(t.border)
            .child(
                widgets::button("wsr-send", "Send", cx)
                    .primary()
                    .tooltip(by_os!("Send  ⌘↩", "Send  Ctrl+Enter"))
                    .disabled(sending || !self.live)
                    .on_click(cx.listener(|view, _, window, cx| view.send(window, cx))),
            )
            .child(self.direction_menu(cx))
            .child(widgets::label("Frame", cx))
            .child(self.frame_menu(cx))
            .when(self.frame == CLOSE, |el| {
                el.child(
                    div()
                        .w(px(70.))
                        .child(widgets::input(&self.close_code, "Close code", cx)),
                )
                .child(div().w(px(160.)).child(widgets::input(
                    &self.close_reason,
                    "Close reason",
                    cx,
                )))
            })
            .child(div().flex_1())
            .when_some(status, |el, (text, color)| {
                el.child(div().min_w_0().truncate().text_color(color).child(text))
            });
        v_flex().size_full().child(row1).child(row2).child(
            v_flex().flex_1().min_h_0().child(
                h_resizable("ws-repeater-split")
                    .child(
                        resizable_panel().size(width * 0.48).child(
                            v_flex()
                                .size_full()
                                .when_some(self.target.as_ref(), |el, (_, headers)| {
                                    el.child(heading("Handshake headers")).child(
                                        div().flex_none().h(px(96.)).child(
                                            Editor::new(headers)
                                                .bordered(false)
                                                .readonly(connecting)
                                                .aria_label("Handshake headers")
                                                .h(relative(1.)),
                                        ),
                                    )
                                })
                                .child(
                                    div()
                                        .flex_1()
                                        .min_h_0()
                                        .when(self.target.is_some(), |d| {
                                            d.border_t_1().border_color(t.border)
                                        })
                                        .child(self.editor.clone()),
                                ),
                        ),
                    )
                    .child(
                        resizable_panel().child(
                            div().size_full().border_l_1().border_color(t.border).child(
                                v_resizable("ws-repeater-history")
                                    .child(resizable_panel().size(height * 0.36).child(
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
                                    ))
                                    .child(resizable_panel().child(
                                        div()
                                            .size_full()
                                            .border_t_1()
                                            .border_color(t.border)
                                            .child(self.viewer.clone()),
                                    )),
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
    fn frame_arguments() {
        let ping = ws_send_args("x", 2, "hi", "server", "", "").expect("ping");
        assert_eq!(
            ping,
            json!({"id": "x", "type": "ping", "to": "server", "binary": false, "message": "hi"})
        );
        assert_eq!(
            ws_send_args("x", 3, &"a".repeat(126), "client", "", ""),
            Err("Ping/Pong payload must be at most 125 bytes".to_owned())
        );
        assert!(ws_send_args("x", 3, &"a".repeat(125), "client", "", "").is_ok());
        let close = ws_send_args("x", CLOSE, "", "server", " 4000 ", "bye").expect("close");
        assert_eq!(close["code"], 4000);
        assert_eq!(close["reason"], "bye");
        assert!(close.get("message").is_none());
        assert_eq!(
            ws_send_args("x", CLOSE, "", "server", "x", ""),
            Err("Close code must be a number".to_owned())
        );
        assert_eq!(
            ws_send_args("x", TEXT, "", "server", "", ""),
            Err("Enter a message".to_owned())
        );
        assert_eq!(
            ws_send_args("x", BINARY, "aGk=", "client", "", "").expect("binary")["binary"],
            true
        );
    }

    #[test]
    fn open_args_follow_the_tab() {
        let own = WsForm {
            url: " wss://example.com/ws ".into(),
            headers: "Cookie: a=1\n\n".into(),
            fingerprint: "source".into(),
            ..WsForm::default()
        };
        assert_eq!(
            open_args(&own).expect("own"),
            json!({"url": "wss://example.com/ws", "set_header": ["Cookie: a=1"]})
        );
        let proxied = WsForm {
            url: "wss://example.com/ws".into(),
            headers: "Ignored: 1".into(),
            from: "1765000000-1".into(),
            persona: "bob".into(),
            hooks: true,
            fingerprint: "source".into(),
            ..WsForm::default()
        };
        assert_eq!(
            open_args(&proxied).expect("proxied"),
            json!({"url": "wss://example.com/ws", "from": "1765000000-1",
                   "fingerprint": "source", "persona": "bob", "hooks": true})
        );
        for url in ["wss://", "", "example.com/ws", "ftp://x"] {
            let form = WsForm {
                url: url.into(),
                ..WsForm::default()
            };
            assert_eq!(
                open_args(&form),
                Err("Enter the URL as ws(s)://host/path".to_owned()),
                "{url:?} was accepted"
            );
        }
    }

    #[test]
    fn refused_open_is_an_error() {
        assert_eq!(
            open_outcome(&json!({"x": null, "id": "", "s": 403})),
            Err("The server refused the WebSocket upgrade (HTTP 403).".to_owned())
        );
        assert_eq!(
            open_outcome(&json!({"x": "kage://ex/a", "id": "a", "s": 101})),
            Ok("a".to_owned())
        );
        assert!(open_outcome(&json!({"s": 0})).is_err());
    }

    #[test]
    fn owned_sockets_only_send_to_the_server() {
        assert_eq!(send_target(true, false), "server");
        assert_eq!(send_target(true, true), "server");
        assert_eq!(send_target(false, false), "client");
        assert_eq!(send_target(false, true), "server");
    }

    #[test]
    fn handshake_timeout_and_close_args_validate_and_omit_defaults() {
        let with_timeout = WsForm {
            url: "wss://example.com/ws".into(),
            timeout: "5".into(),
            ..WsForm::default()
        };
        assert_eq!(
            open_args(&with_timeout).expect("timeout"),
            json!({"url": "wss://example.com/ws", "timeout": 5000})
        );
        for bad in ["0", "121", "-1", "5s"] {
            let form = WsForm {
                url: "wss://example.com/ws".into(),
                timeout: bad.into(),
                ..WsForm::default()
            };
            assert!(open_args(&form).is_err(), "{bad:?} was accepted");
        }
        assert_eq!(close_args("x", "", "").expect("empty"), json!({"id": "x"}));
        assert_eq!(
            close_args("x", "1000", "").expect("default code"),
            json!({"id": "x"})
        );
        assert_eq!(
            close_args("x", " 4000 ", "bye").expect("custom"),
            json!({"id": "x", "code": 4000, "reason": "bye"})
        );
        assert!(close_args("x", "1006", "").is_err());
        assert!(close_args("x", "1000", &"a".repeat(124)).is_err());
    }
}

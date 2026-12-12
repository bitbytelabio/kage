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
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    grid::{self, Grid, GridRow},
    highlight,
    shared::{self, Debounce, Items},
    websocket::{self, WsHandoff, WsMsg, WsPage},
    widgets,
};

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
    sent: i64,
    received: i64,
    closed: bool,
    close_code: Value,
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
    /// The proxied WebSocket's handshake exchange.
    exchange: String,
    url: String,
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
    status: Option<String>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl WsRepeater {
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
        let subscriptions =
            vec![
                cx.subscribe_in(&table, window, |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(ix) = e
                        && let Some(key) = table.read(cx).delegate().key(*ix)
                    {
                        view.select_entry(key, window, cx);
                    }
                }),
            ];
        let mut view = Self {
            exchange: h.id,
            url: h.url,
            editor,
            to_server: true,
            frame: TEXT,
            close_code: cx.new(|cx| InputState::new(window, cx).default_value("1000")),
            close_reason: cx.new(|cx| InputState::new(window, cx).placeholder("Reason")),
            new_connection: false,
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
            status: None,
            error: None,
            _subscriptions: subscriptions,
        };
        view.poll(window, cx);
        if let Some(seq) = h.seq {
            view.load_message(seq, window, cx);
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
                        view.frame = if m.base64 { BINARY } else { TEXT };
                        view.to_server = m.dir != "s2c";
                        view.editor
                            .update(cx, |e, cx| e.set_value(m.data, window, cx));
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    /// Whether the socket is still relayed, then its new messages.
    fn poll(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.poll.is_some() {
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
                // A failed check keeps the last state; the next poll retries.
                let Ok(list) = result else { return };
                let was_live = view.live;
                view.live = list.items.iter().any(|s| s.x == key && s.live);
                if !view.live {
                    view.new_connection = true;
                }
                // Once more after it closed: the last messages (often the final reply).
                if view.live || (was_live && view.cursor.is_some()) {
                    view.fetch_live(window, cx);
                }
            },
        ));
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
                let Ok(page) = result else { return };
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
                            view.live = false;
                            view.new_connection = true;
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
            self.error = None;
            self.status = Some("Sending…".into());
            let args = json!({"url": self.url, "from": self.exchange, "messages": [text], "idle_ms": 2000});
            self.sending = Some(shared::request(
                window,
                cx,
                true,
                "http.ws",
                args,
                |view: &mut Self, result: Result<Replayed, String>, window, cx| {
                    view.sending = None;
                    view.status = None;
                    match result {
                        Ok(r) => {
                            let short = short_id(&r.id).to_owned();
                            let mut status = format!(
                                "New connection {short}: sent {}, received {}",
                                r.sent, r.received
                            );
                            if r.closed {
                                match r.close_code.as_i64() {
                                    Some(code) => status.push_str(&format!(", closed {code}")),
                                    None => status.push_str(", closed"),
                                }
                            }
                            view.status = Some(status);
                            view.load_replay(r.id, short, window, cx);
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

    /// What reopens this tab elsewhere (Move to new window).
    pub(super) fn handoff(&self) -> WsHandoff {
        WsHandoff {
            id: self.exchange.clone(),
            url: self.url.clone(),
            seq: None,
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
                    .child(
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
                                    .child(heading("Message"))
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
    fn short_ids_keep_the_last_six_characters() {
        assert_eq!(short_id("1765000000-123456"), "123456");
        assert_eq!(short_id("12"), "12");
    }
}

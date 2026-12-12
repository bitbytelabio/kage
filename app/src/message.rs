//! One side of an HTTP exchange in an editor: Pretty, Raw or Hex (read-only), or plain
//! editable text (Repeater, Intruder, Intercept).

use gpui::{
    component::{
        ActiveTheme, h_flex,
        input::{Editor, EditorState},
        v_flex,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use super::{
    highlight,
    shared::{self, Shared},
    widgets,
};

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Part {
    Req,
    Resp,
}

impl Part {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Part::Req => "req",
            Part::Resp => "resp",
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Pretty,
    Raw,
    Hex,
}

const MODES: [Mode; 3] = [Mode::Pretty, Mode::Raw, Mode::Hex];

/// `history.message`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Message {
    pub head: String,
    pub headers: Vec<(String, String)>,
    pub status: i64,
    pub body: String,
    pub binary: bool,
    pub truncated: bool,
    pub body_total: u64,
}

/// Most body bytes the Hex view reads and shows.
const HEX_MAX: u64 = 256 * 1024;

/// Most text bytes the Pretty and Raw views show.
const VIEW_MAX: usize = 256 * 1024;

pub(super) struct MessageView {
    title: &'static str,
    part: Part,
    mode: Mode,
    editable: bool,
    editor: Entity<EditorState>,
    msg: Option<Arc<Message>>,
    exchange: Option<String>,
    load: Option<Task<()>>,
    /// Builds the shown text off the UI thread.
    render: Option<Task<()>>,
    status: Option<String>,
}

/// The pretty-printed body when it is JSON.
pub(super) fn pretty_body(body: &str) -> Option<String> {
    let trimmed = body.trim_start();
    if !trimmed.starts_with(['{', '[']) {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    serde_json::to_string_pretty(&value).ok()
}

fn head_text(head: &str) -> String {
    head.replace("\r\n", "\n").trim_end_matches('\n').to_owned()
}

/// The message as editable text: head with `\n` line ends, a blank line, the body.
pub(super) fn raw_text(msg: &Message) -> String {
    format!("{}\n\n{}", head_text(&msg.head), msg.body)
}

fn binary_note(msg: &Message) -> String {
    format!("[binary body, {} bytes — see Hex]", msg.body_total)
}

fn cap_note(total: impl std::fmt::Display) -> String {
    format!("[showing the first 256 KiB of {total} bytes]")
}

/// `text`, cut to `VIEW_MAX` bytes with a note naming `total` when longer.
fn capped(text: &str, total: usize) -> String {
    if text.len() <= VIEW_MAX {
        return text.to_owned();
    }
    let cut = text.floor_char_boundary(VIEW_MAX);
    format!("{}\n\n{}", &text[..cut], cap_note(total))
}

/// The head bytes, a blank line and `body` as a hex dump.
fn hex_text(head: &str, body: &[u8], total: u64) -> String {
    let shown = &body[..body.len().min(HEX_MAX as usize)];
    let mut all = head.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
    all.extend_from_slice(b"\r\n\r\n");
    all.extend_from_slice(shown);
    let mut text = widgets::hexdump(&all);
    if total > shown.len() as u64 {
        text.push('\n');
        text.push_str(&cap_note(total));
    }
    text
}

/// What `mode` shows for `msg`, except a binary body in Hex (read from the blob).
fn view_text(msg: &Message, mode: Mode) -> String {
    let head = head_text(&msg.head);
    match mode {
        Mode::Raw | Mode::Pretty if msg.binary => format!("{head}\n\n{}", binary_note(msg)),
        Mode::Raw => format!("{head}\n\n{}", capped(&msg.body, msg.body_total as usize)),
        Mode::Pretty => {
            let body = match pretty_body(&msg.body) {
                Some(body) => {
                    let total = body.len();
                    capped(&body, total)
                }
                None => capped(&msg.body, msg.body_total as usize),
            };
            format!("{head}\n\n{body}")
        }
        Mode::Hex => hex_text(
            &msg.head,
            msg.body.as_bytes(),
            msg.body_total.max(msg.body.len() as u64),
        ),
    }
}

impl MessageView {
    pub(super) fn new(
        title: &'static str,
        part: Part,
        editable: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let editor = cx.new(|cx| {
            let mut editor = EditorState::new(window, cx)
                .line_number(true)
                .searchable(true)
                .soft_wrap(true);
            highlight::install(&mut editor, "http", cx);
            editor
        });
        Self {
            title,
            part,
            mode: if editable { Mode::Raw } else { Mode::Pretty },
            editable,
            editor,
            msg: None,
            exchange: None,
            load: None,
            render: None,
            status: None,
        }
    }

    /// Shows one side of exchange `id`, or nothing.
    pub(super) fn load(&mut self, id: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        self.msg = None;
        self.exchange = id.clone();
        self.status = None;
        self.render = None;
        let Some(id) = id else {
            self.load = None;
            self.set_editor(String::new(), window, cx);
            return;
        };
        self.status = Some("Loading…".into());
        let part = self.part.as_str();
        self.load = Some(shared::request(
            window,
            cx,
            false,
            "history.message",
            json!({"id": id, "part": part}),
            |view: &mut Self, result: Result<Message, String>, window, cx| {
                view.status = None;
                match result {
                    Ok(msg) => {
                        view.msg = Some(Arc::new(msg));
                        view.render_text(window, cx);
                    }
                    Err(e) => view.status = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// Replaces the text (editable use); forgets any loaded exchange.
    pub(super) fn set_text(&mut self, text: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.load = None;
        self.render = None;
        self.msg = None;
        self.exchange = None;
        self.status = None;
        self.set_editor(text.to_owned(), window, cx);
    }

    pub(super) fn text(&self, cx: &App) -> String {
        self.editor.read(cx).value().to_string()
    }

    pub(super) fn selected_range(&self, cx: &App) -> std::ops::Range<usize> {
        self.editor.read(cx).selected_range()
    }

    pub(super) fn set_status(&mut self, status: Option<String>, cx: &mut Context<Self>) {
        self.status = status;
        cx.notify();
    }

    fn set_editor(&self, text: String, window: &mut Window, cx: &mut Context<Self>) {
        let text = SharedString::from(text);
        self.editor
            .update(cx, |e, cx| e.set_value(text, window, cx));
        cx.notify();
    }

    /// Builds the text for the current mode off the UI thread, then shows it.
    fn render_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(msg) = self.msg.clone() else { return };
        let mode = self.mode;
        if mode == Mode::Hex && msg.binary && self.exchange.is_some() {
            let id = self.exchange.clone().unwrap_or_default();
            let part = self.part.as_str();
            self.status = Some("Loading…".into());
            self.render = Some(shared::spawn(
                window,
                cx,
                move |api| async move {
                    let bytes = shared::read_blob(api, id, part, HEX_MAX).await?;
                    Ok(hex_text(&msg.head, &bytes, msg.body_total))
                },
                move |view: &mut Self, result, window, cx| {
                    view.status = None;
                    match result {
                        Ok(text) => view.set_editor(text, window, cx),
                        Err(e) => view.status = Some(e),
                    }
                },
            ));
            return;
        }
        // Leaving Hex drops a pending blob read: its "Loading…" goes with it.
        self.status = None;
        let job = cx
            .global::<Shared>()
            .runtime
            .spawn_blocking(move || view_text(&msg, mode));
        self.render = Some(cx.spawn_in(window, async move |view, cx| {
            let Ok(text) = job.await else { return };
            let _ = view.update_in(cx, |view, window, cx| view.set_editor(text, window, cx));
        }));
    }

    fn set_mode(&mut self, mode: Mode, window: &mut Window, cx: &mut Context<Self>) {
        if self.mode != mode {
            self.mode = mode;
            let lang = if mode == Mode::Hex { "text" } else { "http" };
            self.editor.update(cx, |e, cx| {
                e.set_highlighter(lang, cx);
                e.set_soft_wrap(mode != Mode::Hex, window, cx);
            });
            self.render_text(window, cx);
            cx.notify();
        }
    }
}

impl Render for MessageView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let m = cx.global::<Shared>().metrics;
        let labels: Vec<SharedString> = ["Pretty", "Raw", "Hex"].map(SharedString::from).into();
        let selected = MODES.iter().position(|&x| x == self.mode).unwrap_or(0);
        let status_color = match self.status.as_deref() {
            Some("Loading…") | None => t.muted_foreground,
            Some(_) => t.danger,
        };
        v_flex()
            .size_full()
            .min_h_0()
            .child(
                h_flex()
                    .flex_none()
                    .h(m.control + px(10.))
                    .px_3()
                    .gap_3()
                    .child(widgets::heading(self.title, cx))
                    .when(!self.editable, |el| {
                        el.child(widgets::tabs(
                            "message-mode",
                            &labels,
                            selected,
                            true,
                            cx,
                            |view: &mut Self, i, window, cx| view.set_mode(MODES[i], window, cx),
                        ))
                    })
                    .child(div().flex_1())
                    .when_some(self.status.clone(), |el, status| {
                        el.child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_color(status_color)
                                .child(status),
                        )
                    }),
            )
            .child(
                div().flex_1().min_h_0().child(
                    Editor::new(&self.editor)
                        .bordered(false)
                        .readonly(!self.editable)
                        .aria_label(self.title)
                        .h(relative(1.)),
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
    fn pretty_and_raw_text() {
        assert_eq!(
            pretty_body(r#"{"a":1}"#).as_deref(),
            Some("{\n  \"a\": 1\n}")
        );
        assert_eq!(pretty_body("a=1"), None);
        assert_eq!(pretty_body("{broken"), None);
        let msg = Message {
            head: "HTTP/1.1 200 OK\r\nA: b\r\n\r\n".into(),
            body: "hi".into(),
            ..Message::default()
        };
        assert_eq!(raw_text(&msg), "HTTP/1.1 200 OK\nA: b\n\nhi");
    }

    fn big(body: String) -> Message {
        Message {
            head: "HTTP/1.1 200 OK\r\n\r\n".into(),
            body_total: body.len() as u64,
            body,
            ..Message::default()
        }
    }

    #[test]
    fn raw_view_is_capped() {
        let msg = big("a".repeat(300 * 1024));
        let text = view_text(&msg, Mode::Raw);
        assert!(text.ends_with("[showing the first 256 KiB of 307200 bytes]"));
        let body = text
            .strip_prefix("HTTP/1.1 200 OK\n\n")
            .and_then(|t| t.split("\n\n[showing").next())
            .expect("raw text is head, blank line, body, note");
        assert_eq!(body.len(), VIEW_MAX);
    }

    #[test]
    fn cap_respects_char_boundaries() {
        let msg = big("é".repeat(200 * 1024));
        for mode in [Mode::Raw, Mode::Pretty] {
            assert!(view_text(&msg, mode).ends_with("of 409600 bytes]"));
        }
    }

    #[test]
    fn hex_view_is_capped() {
        let msg = big("a".repeat(300 * 1024));
        let text = view_text(&msg, Mode::Hex);
        assert!(text.ends_with("[showing the first 256 KiB of 307200 bytes]"));
        // 19 head bytes ("HTTP/1.1 200 OK\r\n\r\n") + 256 KiB of body, then the note line.
        let dumped = 19 + VIEW_MAX;
        assert_eq!(text.lines().count(), dumped.div_ceil(16) + 1);
    }
}

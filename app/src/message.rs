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

/// Read cap of an exact binary body for the Hex view.
const HEX_MAX: u64 = 1 << 20;

pub(super) struct MessageView {
    title: &'static str,
    part: Part,
    mode: Mode,
    editable: bool,
    editor: Entity<EditorState>,
    msg: Option<Message>,
    exchange: Option<String>,
    load: Option<Task<()>>,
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
            status: None,
        }
    }

    /// Shows one side of exchange `id`, or nothing.
    pub(super) fn load(&mut self, id: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        self.msg = None;
        self.exchange = id.clone();
        self.status = None;
        let Some(id) = id else {
            self.load = None;
            self.set_editor("", window, cx);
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
                        view.msg = Some(msg);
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
        self.msg = None;
        self.exchange = None;
        self.status = None;
        self.set_editor(text, window, cx);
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

    fn set_editor(&self, text: &str, window: &mut Window, cx: &mut Context<Self>) {
        let text = SharedString::from(text.to_owned());
        self.editor
            .update(cx, |e, cx| e.set_value(text, window, cx));
        cx.notify();
    }

    fn render_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(msg) = &self.msg else { return };
        let text = match self.mode {
            Mode::Raw | Mode::Pretty if msg.binary => {
                format!("{}\n\n{}", head_text(&msg.head), binary_note(msg))
            }
            Mode::Raw => raw_text(msg),
            Mode::Pretty => match pretty_body(&msg.body) {
                Some(body) => format!("{}\n\n{body}", head_text(&msg.head)),
                None => raw_text(msg),
            },
            Mode::Hex if msg.binary && self.exchange.is_some() => {
                let head = msg.head.clone();
                let id = self.exchange.clone().unwrap_or_default();
                let part = self.part.as_str();
                self.status = Some("Loading…".into());
                self.load = Some(shared::spawn(
                    window,
                    cx,
                    move |api| shared::read_blob(api, id, part, HEX_MAX),
                    move |view: &mut Self, result, window, cx| {
                        view.status = None;
                        match result {
                            Ok(bytes) => {
                                let mut all =
                                    head.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
                                all.extend_from_slice(b"\r\n\r\n");
                                all.extend_from_slice(&bytes);
                                view.set_editor(&widgets::hexdump(&all), window, cx);
                            }
                            Err(e) => view.status = Some(e),
                        }
                    },
                ));
                return;
            }
            Mode::Hex => {
                let mut all = msg.head.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
                all.extend_from_slice(b"\r\n\r\n");
                all.extend_from_slice(msg.body.as_bytes());
                widgets::hexdump(&all)
            }
        };
        self.set_editor(&text, window, cx);
    }

    fn set_mode(&mut self, mode: Mode, window: &mut Window, cx: &mut Context<Self>) {
        if self.mode != mode {
            self.mode = mode;
            let lang = if mode == Mode::Hex { "text" } else { "http" };
            self.editor.update(cx, |e, cx| e.set_highlighter(lang, cx));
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
}

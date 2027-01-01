//! The Rhai filter dialog of HTTP history and Logger: a multi-line, highlighted script kaged
//! runs over each exchange the search keeps.

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName, Sizable,
        button::{Button, ButtonVariants},
        h_flex,
        input::{Editor, EditorState, InputEvent},
        v_flex,
    },
    prelude::*,
    *,
};

use super::{
    actions, highlight,
    theme::{CAPTION, TITLE, Typeset},
    widgets::{self, Help},
};

/// The fields of `f` every exchange filter sees.
pub(super) const FLOW_TERMS: &[(&str, &str)] = &[
    ("f.method", "Request method, e.g. \"GET\""),
    ("f.url", "Absolute URL"),
    ("f.scheme", "\"http\" or \"https\""),
    ("f.host", "Host, lower-case"),
    ("f.port", "Port (the scheme's default when absent)"),
    ("f.path", "Path, e.g. \"/api/users\""),
    ("f.query", "Query string without \"?\" (\"\" when none)"),
    ("f.status", "Response status; 0 when there is no response"),
    ("f.content_type", "Response Content-Type (\"\" when none)"),
    ("f.tag", "Traffic source tag"),
    (
        "f.origin",
        "Tool that recorded the exchange, e.g. \"proxy\"",
    ),
    (
        "f.req_headers · f.resp_headers",
        "Maps of lower-case header name to value; repeated headers joined by \", \"",
    ),
    (
        "f.req_body · f.resp_body",
        "Body as text (lossy UTF-8, first 1 MiB; \"\" when absent)",
    ),
];

/// What a Rhai filter sees.
pub(super) static RHAI_HELP: Help = Help {
    title: "Rhai filter",
    text: &[
        "Return true for the exchanges to keep; kaged runs the script over each one.",
        "Write a bare expression, or define fn filter(f) { … } to use helper functions and several statements.",
        "Anything but true — false, an error or a timeout — counts as no match.",
        "Helpers: regex_is_match(pattern, text), regex_find, json_decode, jwt_decode, base64_decode, url_decode, sha256_hex and the other hook codec helpers.",
    ],
    terms: FLOW_TERMS,
    example: Some(
        "f.status >= 500 && f.path.contains(\"/api/\")\nregex_is_match(\"(?i)token\", f.resp_body)",
    ),
};

/// What Intercept's Rhai filter sees.
pub(super) static INTERCEPT_HELP: Help = Help {
    title: "Intercept Rhai filter",
    text: &[
        "Return true for the flows Intercept should hold; the rest pass through.",
        "f.status is 0 in the request phase; the ws fields are set only in the ws phase.",
        "Write a bare expression, or define fn filter(f) { … } to use helper functions and several statements.",
        "Anything but true — false, an error or a timeout — counts as no match.",
        "Helpers: regex_is_match(pattern, text), regex_find, json_decode, jwt_decode, base64_decode, url_decode, sha256_hex and the other hook codec helpers.",
    ],
    terms: &[
        (
            "f.phase",
            "\"request\", \"response\" or \"ws\": the stage being intercepted",
        ),
        ("f.method", "Request method, e.g. \"GET\""),
        ("f.url", "Absolute URL"),
        ("f.scheme", "\"http\" or \"https\""),
        ("f.host", "Host, lower-case"),
        ("f.port", "Port (the scheme's default when absent)"),
        ("f.path", "Path, e.g. \"/api/users\""),
        ("f.query", "Query string without \"?\" (\"\" when none)"),
        ("f.status", "Response status; 0 when there is no response"),
        ("f.content_type", "Response Content-Type (\"\" when none)"),
        ("f.tag", "Traffic source tag"),
        (
            "f.origin",
            "Tool that recorded the exchange, e.g. \"proxy\"",
        ),
        (
            "f.req_headers · f.resp_headers",
            "Maps of lower-case header name to value; repeated headers joined by \", \"",
        ),
        (
            "f.req_body · f.resp_body",
            "Body as text (lossy UTF-8, first 1 MiB; \"\" when absent)",
        ),
        ("f.ws_text", "Message payload as text (lossy UTF-8)"),
        ("f.ws_binary", "true for a binary frame"),
        ("f.ws_from_client", "true for client → server"),
    ],
    example: Some("f.phase == \"response\" && f.status >= 500"),
};

/// What the WebSockets history Rhai filter sees.
pub(super) static WS_HELP: Help = Help {
    title: "WebSocket Rhai filter",
    text: &[
        "Return true for the messages to keep.",
        "Headers and bodies are empty here; the URL fields come from the handshake.",
        "Write a bare expression, or define fn filter(f) { … } to use helper functions and several statements.",
        "Anything but true — false, an error or a timeout — counts as no match.",
        "Helpers: regex_is_match(pattern, text), regex_find, json_decode, jwt_decode, base64_decode, url_decode, sha256_hex and the other hook codec helpers.",
    ],
    terms: &[
        ("f.ws_text", "Message payload as text (lossy UTF-8)"),
        ("f.ws_binary", "true for a binary frame"),
        ("f.ws_from_client", "true for client → server"),
        ("f.url", "Absolute URL"),
        ("f.host", "Host, lower-case"),
        ("f.path", "Path, e.g. \"/api/users\""),
        ("f.method", "Handshake method"),
        ("f.tag", "Traffic source tag"),
    ],
    example: Some("f.ws_text.contains(\"token\") && f.ws_from_client"),
};

/// The applied script changed (applied, replaced or cleared).
pub(super) struct RhaiFilterChanged;

/// The dialog and the script it applied; renders nothing while closed.
pub(super) struct RhaiFilterEditor {
    title: &'static str,
    help: &'static Help,
    editor: Entity<EditorState>,
    open: bool,
    applied: Option<String>,
    /// Validation error from the last Apply click; cleared when the script changes or closes.
    error: Option<String>,
    /// Focus the editor on the next render (it is only in the tree while open).
    focus_pending: bool,
    /// What had focus before the dialog opened; it gets it back on close.
    previous: Option<FocusHandle>,
    _subscription: Subscription,
}

impl EventEmitter<RhaiFilterChanged> for RhaiFilterEditor {}

/// `source` on one line, for the summary under the toolbar.
pub(super) fn one_line(source: &str) -> String {
    source.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Validates a Rhai filter script before applying it: blank clears the filter, non-empty
/// compiles with [`kage_hook::Filter::compile`] so typos stay in the dialog instead of
/// silently matching nothing.
fn validate_filter(source: &str) -> Result<Option<String>, String> {
    let text = source.trim();
    if text.is_empty() {
        return Ok(None);
    }
    kage_hook::Filter::compile(text)
        .map(|_| Some(text.to_owned()))
        .map_err(|e| format!("Filter error: {e}. Fix the script or press Cancel."))
}

impl RhaiFilterEditor {
    pub(super) fn new(
        title: &'static str,
        help: &'static Help,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let editor = cx.new(|cx| {
            let mut editor = EditorState::new(window, cx)
                .line_number(true)
                .searchable(false)
                .soft_wrap(true)
                .placeholder("f.status >= 500 && f.path.contains(\"/api/\")");
            highlight::install(&mut editor, "rhai", cx);
            editor
        });
        let _subscription = cx.subscribe_in(&editor, window, |view, _, e: &InputEvent, _, cx| {
            if matches!(e, InputEvent::Change) && view.error.take().is_some() {
                cx.notify();
            }
        });
        Self {
            title,
            help,
            editor,
            open: false,
            applied: None,
            error: None,
            focus_pending: false,
            previous: None,
            _subscription,
        }
    }

    pub(super) fn applied(&self) -> Option<String> {
        self.applied.clone()
    }

    /// Opens the dialog on the applied script.
    pub(super) fn open(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = SharedString::from(self.applied.clone().unwrap_or_default());
        self.error = None;
        self.editor
            .update(cx, |e, cx| e.set_value(text, window, cx));
        self.open = true;
        self.focus_pending = true;
        self.previous = window.focused(cx);
        cx.notify();
    }

    /// Opens the dialog on `source`, which becomes the applied script.
    pub(super) fn open_with(
        &mut self,
        source: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.applied = source.filter(|s| !s.trim().is_empty());
        self.open(window, cx);
    }

    /// Forgets the script and closes the dialog without an event (a project switch).
    pub(super) fn clear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.applied = None;
        self.error = None;
        self.open = false;
        self.previous = None;
        self.editor.update(cx, |e, cx| e.set_value("", window, cx));
        cx.notify();
    }

    fn apply(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.editor.read(cx).value();
        match validate_filter(text.as_ref()) {
            Ok(applied) => {
                self.applied = applied;
                self.close(window, cx);
                cx.emit(RhaiFilterChanged);
            }
            Err(e) => {
                self.error = Some(e);
                cx.notify();
            }
        }
    }

    fn remove(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.applied = None;
        self.close(window, cx);
        cx.emit(RhaiFilterChanged);
    }

    /// Closes without changing the applied script; focus goes back where it was.
    fn close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open = false;
        self.error = None;
        if let Some(previous) = self.previous.take() {
            previous.focus(window, cx);
        }
        cx.notify();
    }
}

impl Render for RhaiFilterEditor {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.open {
            return div().into_any_element();
        }
        if self.focus_pending {
            self.focus_pending = false;
            self.editor.update(cx, |e, cx| e.focus(window, cx));
        }
        let t = cx.theme();
        let panel = v_flex()
            .w(px(720.))
            .max_w(relative(0.92))
            .h(px(460.))
            .max_h(relative(0.92))
            .bg(t.popover)
            .text_color(t.popover_foreground)
            .border_1()
            .border_color(t.input)
            .rounded(px(5.))
            .shadow_lg()
            .overflow_hidden()
            .child(
                h_flex()
                    .flex_none()
                    .px_4()
                    .py_3()
                    .child(
                        div()
                            .typeset(TITLE)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(self.title),
                    )
                    .child(widgets::help("rhai-help", self.help))
                    .child(div().flex_1())
                    .child(
                        Button::new("rhai-close")
                            .ghost()
                            .small()
                            .icon(IconName::Close)
                            .tooltip("Close")
                            .accessibility_label("Close")
                            .on_click(cx.listener(|view, _, window, cx| view.close(window, cx))),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .mx_4()
                    .border_1()
                    .border_color(t.border)
                    .rounded(px(4.))
                    .overflow_hidden()
                    .child(
                        Editor::new(&self.editor)
                            .bordered(false)
                            .aria_label(self.title)
                            .h(relative(1.)),
                    ),
            )
            .when_some(self.error.clone(), |el, e| {
                el.child(div().mt_2().mx_2().child(widgets::banner(e, t.danger)))
            })
            .child(
                h_flex()
                    .flex_none()
                    .mt_3()
                    .px_4()
                    .py_3()
                    .gap_2()
                    .border_t_1()
                    .border_color(t.border)
                    .child(
                        widgets::button("rhai-remove", "Clear filter", cx)
                            .ghost()
                            .text_color(t.danger)
                            .disabled(self.applied.is_none())
                            .on_click(cx.listener(|view, _, window, cx| view.remove(window, cx))),
                    )
                    .child(div().flex_1())
                    .child(
                        div()
                            .typeset(CAPTION)
                            .text_color(t.muted_foreground)
                            .child(by_os!(
                                "⌘↩ apply · Esc cancel",
                                "Ctrl+Enter apply · Esc cancel"
                            )),
                    )
                    .child(
                        widgets::button("rhai-cancel", "Cancel", cx)
                            .ghost()
                            .on_click(cx.listener(|view, _, window, cx| view.close(window, cx))),
                    )
                    .child(
                        widgets::button("rhai-apply", "Apply", cx)
                            .primary()
                            .on_click(cx.listener(|view, _, window, cx| view.apply(window, cx))),
                    ),
            );
        div()
            .absolute()
            .top_0()
            .left_0()
            .right_0()
            .bottom_0()
            .occlude()
            .bg(widgets::metrics(cx).shade)
            .flex()
            .items_center()
            .justify_center()
            .capture_key_down(cx.listener(|view, e: &KeyDownEvent, window, cx| {
                match e.keystroke.key.as_str() {
                    "escape" => {
                        cx.stop_propagation();
                        view.close(window, cx);
                    }
                    "enter" if e.keystroke.modifiers.secondary(cx) => {
                        cx.stop_propagation();
                        view.apply(window, cx);
                    }
                    _ => {}
                }
            }))
            .child(actions::animate(panel, "rhai-enter", cx))
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn one_line_joins_whitespace() {
        assert_eq!(
            one_line("f.status >= 500\n  && f.tag == \"x\""),
            "f.status >= 500 && f.tag == \"x\""
        );
    }

    #[test]
    fn validate_filter_accepts_expressions_and_rejects_syntax_errors() {
        assert_eq!(validate_filter("  \n\t "), Ok(None));
        assert_eq!(
            validate_filter("  f.status >= 500  "),
            Ok(Some("f.status >= 500".into()))
        );
        assert!(validate_filter("fn filter(f) { f.method == \"POST\" }").is_ok());
        let err = validate_filter("f.status === 500").expect_err("invalid Rhai");
        assert!(err.starts_with("Filter error:"), "{err}");
        assert!(err.contains("Cancel"), "{err}");
    }
}

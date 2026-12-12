//! The Rhai filter dialog of HTTP history and Logger: a multi-line, highlighted script kaged
//! runs over each exchange the search keeps.

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName, Sizable,
        button::{Button, ButtonVariants},
        h_flex,
        input::{Editor, EditorState},
        v_flex,
    },
    prelude::*,
    *,
};

use super::{
    actions, highlight,
    theme::{CALLOUT, CAPTION, TITLE, Typeset},
    widgets,
};

/// What a Rhai filter sees.
pub(super) const RHAI_HINT: &str = "Rhai over f: f.method, f.host, f.path, f.query, f.status, f.content_type, f.tag, f.origin, f.req_headers, f.resp_headers, f.req_body, f.resp_body — e.g. f.status >= 500 && f.path.contains(\"/api/\")";

/// What Intercept's Rhai filter sees.
pub(super) const INTERCEPT_HINT: &str = "Rhai over f: f.phase (request|response|ws), f.method, f.url, f.host, f.path, f.query, f.status, f.content_type, f.tag, f.req_headers, f.resp_headers, f.req_body, f.resp_body, f.ws_text, f.ws_binary, f.ws_from_client — e.g. f.phase == \"response\" && f.status >= 500";

/// What the WebSockets history Rhai filter sees.
pub(super) const WS_HINT: &str = "Rhai over f.ws_text, f.ws_binary, f.ws_from_client, f.url, f.host, f.path — e.g. f.ws_text.contains(\"token\")";

/// The applied script changed (applied, replaced or cleared).
pub(super) struct RhaiFilterChanged;

/// The dialog and the script it applied; renders nothing while closed.
pub(super) struct RhaiFilterEditor {
    title: &'static str,
    hint: &'static str,
    editor: Entity<EditorState>,
    open: bool,
    applied: Option<String>,
    /// Focus the editor on the next render (it is only in the tree while open).
    focus_pending: bool,
    /// What had focus before the dialog opened; it gets it back on close.
    previous: Option<FocusHandle>,
}

impl EventEmitter<RhaiFilterChanged> for RhaiFilterEditor {}

/// `source` on one line, for the summary under the toolbar.
pub(super) fn one_line(source: &str) -> String {
    source.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl RhaiFilterEditor {
    pub(super) fn new(
        title: &'static str,
        hint: &'static str,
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
        Self {
            title,
            hint,
            editor,
            open: false,
            applied: None,
            focus_pending: false,
            previous: None,
        }
    }

    pub(super) fn applied(&self) -> Option<String> {
        self.applied.clone()
    }

    /// Opens the dialog on the applied script.
    pub(super) fn open(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = SharedString::from(self.applied.clone().unwrap_or_default());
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
        self.open = false;
        self.previous = None;
        self.editor.update(cx, |e, cx| e.set_value("", window, cx));
        cx.notify();
    }

    fn apply(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.editor.read(cx).value();
        let text = text.trim();
        self.applied = (!text.is_empty()).then(|| text.to_owned());
        self.close(window, cx);
        cx.emit(RhaiFilterChanged);
    }

    fn remove(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.applied = None;
        self.close(window, cx);
        cx.emit(RhaiFilterChanged);
    }

    /// Closes without changing the applied script; focus goes back where it was.
    fn close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open = false;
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
                v_flex()
                    .flex_none()
                    .px_4()
                    .pb_2()
                    .gap_1()
                    .typeset(CALLOUT)
                    .text_color(t.muted_foreground)
                    .child(self.hint)
                    .child("Return true for the items to keep; kaged runs it over each one."),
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
                            .child("⌘↩ apply · Esc cancel"),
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
                    "enter" if e.keystroke.modifiers.platform => {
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
}

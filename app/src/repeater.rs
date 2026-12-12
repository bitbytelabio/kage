//! Repeater: edit a request, send it, read the response; numbered tabs.

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName, Sizable,
        button::{Button, ButtonVariants},
        h_flex, h_resizable,
        input::InputState,
        resizable_panel, v_flex,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::json;

use super::{
    actions::SendRequest,
    field, fill, httpx,
    message::{Message, MessageView, Part, raw_text},
    shared::{self, Handoff, ToolEvent},
    widgets,
};

/// `http.send`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Sent {
    id: String,
    s: i64,
    len: i64,
    ms: i64,
    note: String,
}

struct Tab {
    name: String,
    target: Entity<InputState>,
    request: Entity<MessageView>,
    response: Entity<MessageView>,
    /// Exchanges sent from this tab, oldest first.
    history: Vec<String>,
    at: usize,
    sending: Option<Task<()>>,
    load: Option<Task<()>>,
    summary: Option<String>,
    error: Option<String>,
}

pub(super) struct RepeaterView {
    tabs: Vec<Tab>,
    active: usize,
    next: usize,
}

impl EventEmitter<ToolEvent> for RepeaterView {}

impl RepeaterView {
    pub(super) fn new(_: &mut Window, _: &mut Context<Self>) -> Self {
        Self {
            tabs: Vec::new(),
            active: 0,
            next: 1,
        }
    }

    pub(super) fn reset(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.tabs.clear();
        self.active = 0;
        self.next = 1;
        cx.notify();
    }

    fn new_tab(&mut self, target: &str, window: &mut Window, cx: &mut Context<Self>) -> usize {
        let input = field("https://host:443", window, cx);
        fill(&input, target.to_owned(), window, cx);
        self.tabs.push(Tab {
            name: self.next.to_string(),
            target: input,
            request: cx.new(|cx| MessageView::new("Request", Part::Req, true, window, cx)),
            response: cx.new(|cx| MessageView::new("Response", Part::Resp, false, window, cx)),
            history: Vec::new(),
            at: 0,
            sending: None,
            load: None,
            summary: None,
            error: None,
        });
        self.next += 1;
        self.active = self.tabs.len() - 1;
        cx.notify();
        self.active
    }

    /// A new tab from another tool.
    pub(super) fn open(&mut self, handoff: Handoff, window: &mut Window, cx: &mut Context<Self>) {
        match handoff {
            Handoff::Text(text) => {
                let ix = self.new_tab("", window, cx);
                self.tabs[ix]
                    .request
                    .update(cx, |r, cx| r.set_text(&text, window, cx));
            }
            Handoff::Exchange { id, url } => {
                let ix = self.new_tab(httpx::origin(&url), window, cx);
                self.load_request(ix, id, window, cx);
            }
        }
    }

    /// Fills tab `ix`'s request with exchange `id`'s (credentials revealed: it is resent).
    fn load_request(&mut self, ix: usize, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get_mut(ix) else {
            return;
        };
        let request = tab.request.clone();
        let name = tab.name.clone();
        request.update(cx, |r, cx| r.set_status(Some("Loading…".into()), cx));
        tab.load = Some(shared::request(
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
                if let Some(tab) = view.tab_mut(&name) {
                    tab.load = None;
                }
            },
        ));
    }

    /// Tabs are found by name in callbacks: closing a tab shifts the indexes.
    fn tab_mut(&mut self, name: &str) -> Option<&mut Tab> {
        self.tabs.iter_mut().find(|t| t.name == name)
    }

    fn close_tab(&mut self, cx: &mut Context<Self>) {
        if self.active < self.tabs.len() {
            self.tabs.remove(self.active);
            self.active = self.active.min(self.tabs.len().saturating_sub(1));
            cx.notify();
        }
    }

    fn send(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ix = self.active;
        let Some(tab) = self.tabs.get_mut(ix) else {
            return;
        };
        if tab.sending.is_some() {
            return;
        }
        let target = tab.target.read(cx).value().trim().to_owned();
        if !target.starts_with("http://") && !target.starts_with("https://") {
            tab.error = Some("Enter the target as http(s)://host[:port].".into());
            cx.notify();
            return;
        }
        let text = tab.request.read(cx).text(cx);
        let raw = httpx::to_wire(&text);
        let url = httpx::target_url(&target, raw.lines().next().unwrap_or_default());
        let name = tab.name.clone();
        tab.error = None;
        tab.summary = Some("Sending…".into());
        tab.sending = Some(shared::request(
            window,
            cx,
            true,
            "http.send",
            json!({"raw": raw, "url": url, "timeout": 30}),
            move |view: &mut Self, result: Result<Sent, String>, window, cx| {
                let Some(tab) = view.tab_mut(&name) else {
                    return;
                };
                tab.sending = None;
                tab.summary = None;
                match result {
                    Ok(sent) if sent.id.is_empty() => {
                        tab.error = Some(if sent.note.is_empty() {
                            "The daemon recorded no exchange.".into()
                        } else {
                            sent.note
                        })
                    }
                    Ok(sent) => {
                        tab.summary =
                            Some(format!("{} · {} bytes · {} ms", sent.s, sent.len, sent.ms));
                        tab.history.push(sent.id.clone());
                        tab.at = tab.history.len() - 1;
                        tab.response
                            .update(cx, |r, cx| r.load(Some(sent.id), window, cx));
                    }
                    Err(e) => tab.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn cancel(&mut self, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get_mut(self.active) {
            tab.sending = None;
            tab.summary = Some("Cancelled".into());
            cx.notify();
        }
    }

    /// Shows the previous (`-1`) or next (`1`) exchange sent from this tab.
    fn navigate(&mut self, step: isize, window: &mut Window, cx: &mut Context<Self>) {
        let ix = self.active;
        let Some(tab) = self.tabs.get_mut(ix) else {
            return;
        };
        let Some(at) = tab
            .at
            .checked_add_signed(step)
            .filter(|&a| a < tab.history.len())
        else {
            return;
        };
        tab.at = at;
        let id = tab.history[at].clone();
        tab.summary = None;
        tab.response
            .update(cx, |r, cx| r.load(Some(id.clone()), window, cx));
        self.load_request(ix, id, window, cx);
        cx.notify();
    }
}

impl Render for RepeaterView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let width = window.viewport_size().width;
        let labels: Vec<SharedString> = self
            .tabs
            .iter()
            .map(|tab| SharedString::from(tab.name.clone()))
            .collect();
        let strip = h_flex()
            .flex_none()
            .px_2()
            .py_1()
            .gap_2()
            .child(widgets::tabs(
                "repeater-tab",
                &labels,
                self.active,
                true,
                cx,
                |view: &mut Self, i, _, cx| {
                    view.active = i;
                    cx.notify();
                },
            ))
            .child(
                Button::new("repeater-new")
                    .ghost()
                    .small()
                    .icon(IconName::Plus)
                    .tooltip("New tab")
                    .accessibility_label("New Repeater tab")
                    .on_click(cx.listener(|view, _, window, cx| {
                        let ix = view.new_tab("", window, cx);
                        view.tabs[ix].request.update(cx, |r, cx| {
                            r.set_text("GET / HTTP/1.1\nHost: \n\n", window, cx)
                        });
                    })),
            )
            .when(!self.tabs.is_empty(), |el| {
                el.child(
                    Button::new("repeater-close")
                        .ghost()
                        .small()
                        .icon(IconName::Close)
                        .tooltip("Close this tab")
                        .accessibility_label("Close Repeater tab")
                        .on_click(cx.listener(|view, _, _, cx| view.close_tab(cx))),
                )
            });
        let Some(tab) = self.tabs.get(self.active) else {
            return widgets::island(cx).child(strip).child(widgets::empty(
                "No Repeater tabs",
                "Send a request here from Proxy, Logger or Target (⌘R), or open a new tab with +.",
                cx,
            ));
        };
        let sending = tab.sending.is_some();
        let status = tab
            .error
            .clone()
            .map(|e| (e, t.danger))
            .or_else(|| tab.summary.clone().map(|s| (s, t.muted_foreground)));
        widgets::island(cx)
            .key_context("KageRepeater")
            .on_action(cx.listener(|view, _: &SendRequest, window, cx| view.send(window, cx)))
            .child(strip)
            .child(
                widgets::toolbar(cx)
                    .child(
                        widgets::button("repeater-send", "Send", cx)
                            .primary()
                            .tooltip("Send  ⌘↩")
                            .disabled(sending)
                            .on_click(cx.listener(|view, _, window, cx| view.send(window, cx))),
                    )
                    .child(
                        widgets::button("repeater-cancel", "Cancel", cx)
                            .ghost()
                            .disabled(!sending)
                            .on_click(cx.listener(|view, _, _, cx| view.cancel(cx))),
                    )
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
                                    .child(tab.response.clone()),
                            ),
                        ),
                ),
            )
    }
}

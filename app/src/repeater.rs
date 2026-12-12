//! Repeater: edit a request, send it, read the response; numbered tabs. WebSocket tabs
//! (`WS n`) send messages into a WebSocket (see `ws_repeater`).

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName, Sizable,
        button::{Button, ButtonVariants},
        h_flex, h_resizable,
        input::{InputEvent, InputState},
        menu::{DropdownMenu, PopupMenuItem},
        resizable_panel, v_flex,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::json;

use super::{
    actions::SendRequest,
    api_client::{GraphqlClient, GrpcClient},
    field, fill,
    history::table::sender,
    httpx,
    message::{Message, MessageView, Part, raw_text},
    preferences::Tool,
    shared::{self, Handoff, ToolEvent},
    websocket::WsHandoff,
    widgets,
    ws_repeater::WsRepeater,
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
    body: Body,
}

enum Body {
    Http(HttpTab),
    Ws(Entity<WsRepeater>),
    Grpc(Entity<GrpcClient>),
    Graphql(Entity<GraphqlClient>),
}

struct HttpTab {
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
    /// Keeps the request editor's origin in step with the target.
    _target_changed: Subscription,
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
        let target_changed = cx.subscribe(&input, move |_, input, e: &InputEvent, cx| {
            if matches!(e, InputEvent::Change) {
                let origin = input.read(cx).value().trim().to_owned();
                editor.update(cx, |r, _| r.set_origin(Some(origin)));
            }
        });
        let tab = HttpTab {
            target: input,
            request,
            response,
            _target_changed: target_changed,
            history: Vec::new(),
            at: 0,
            sending: None,
            load: None,
            summary: None,
            error: None,
        };
        self.push_tab(self.next.to_string(), Body::Http(tab), cx)
    }

    /// A WebSocket tab for `h`'s socket.
    fn new_ws_tab(&mut self, h: WsHandoff, window: &mut Window, cx: &mut Context<Self>) {
        let ws = cx.new(|cx| WsRepeater::new(h, window, cx));
        self.push_tab(format!("WS {}", self.next), Body::Ws(ws), cx);
    }

    fn new_grpc_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let client = cx.new(|cx| GrpcClient::new(window, cx));
        self.push_tab(format!("gRPC {}", self.next), Body::Grpc(client), cx);
    }

    fn new_graphql_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let client = cx.new(|cx| GraphqlClient::new(window, cx));
        self.push_tab(format!("GraphQL {}", self.next), Body::Graphql(client), cx);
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
    pub(super) fn activate(&mut self, ix: usize, cx: &mut Context<Self>) {
        if ix < self.tabs.len() {
            self.active = ix;
            cx.notify();
        }
    }

    fn push_tab(&mut self, name: String, body: Body, cx: &mut Context<Self>) -> usize {
        self.tabs.push(Tab { name, body });
        self.next += 1;
        self.active = self.tabs.len() - 1;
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
                let ix = self.new_tab(httpx::origin(&url), window, cx);
                if let Some(request) = self.request_of(ix) {
                    request.update(cx, |r, cx| r.set_text(&text, window, cx));
                }
            }
            Handoff::Exchange { id, url } => {
                let ix = self.new_tab(httpx::origin(&url), window, cx);
                self.load_request(ix, id, window, cx);
            }
            Handoff::WebSocket(h) => self.new_ws_tab(h, window, cx),
            Handoff::RepeaterTab(_) => {}
        }
    }

    /// Fills tab `ix`'s request with exchange `id`'s (credentials revealed: it is resent).
    fn load_request(&mut self, ix: usize, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(Tab {
            name,
            body: Body::Http(tab),
        }) = self.tabs.get_mut(ix)
        else {
            return;
        };
        let request = tab.request.clone();
        let name = name.clone();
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
                if let Some(tab) = view.http_mut(&name) {
                    tab.load = None;
                }
            },
        ));
    }

    /// Tabs are found by name in callbacks: closing a tab shifts the indexes.
    fn http_mut(&mut self, name: &str) -> Option<&mut HttpTab> {
        self.tabs.iter_mut().find_map(|t| match &mut t.body {
            Body::Http(tab) if t.name == name => Some(tab),
            _ => None,
        })
    }

    fn close_tab(&mut self, cx: &mut Context<Self>) {
        self.close_tab_at(self.active, cx);
    }

    fn close_tab_at(&mut self, ix: usize, cx: &mut Context<Self>) {
        if ix < self.tabs.len() {
            self.tabs.remove(ix);
            if self.active > ix {
                self.active -= 1;
            }
            self.active = self.active.min(self.tabs.len().saturating_sub(1));
            cx.notify();
        }
    }

    /// What reopens tab `ix` in another Repeater; `None` for API client tabs.
    fn tab_handoff(&self, ix: usize, cx: &App) -> Option<Handoff> {
        match &self.tabs.get(ix)?.body {
            Body::Http(tab) => {
                let text = tab.request.read(cx).text(cx);
                let target = tab.target.read(cx).value().trim().to_owned();
                let url = httpx::target_url(&target, text.lines().next().unwrap_or_default());
                Some(Handoff::Request { text, url })
            }
            Body::Ws(ws) => Some(Handoff::WebSocket(ws.read(cx).handoff())),
            Body::Grpc(_) | Body::Graphql(_) => None,
        }
    }

    /// "Move to new window": the tab reopens in a new Repeater window.
    fn move_tab(&mut self, ix: usize, cx: &mut Context<Self>) {
        if let Some(handoff) = self.tab_handoff(ix, cx) {
            cx.emit(ToolEvent::Detach(Tool::Repeater, Some(handoff)));
            self.close_tab_at(ix, cx);
        }
    }

    fn send(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ix = self.active;
        let Some(Tab {
            name,
            body: Body::Http(tab),
        }) = self.tabs.get_mut(ix)
        else {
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
        let origin = target.clone();
        tab.request.update(cx, |r, _| r.set_origin(Some(origin)));
        let text = tab.request.read(cx).text(cx);
        let raw = httpx::to_wire_with(&text, tab.request.read(cx).update_length());
        let url = httpx::target_url(&target, raw.lines().next().unwrap_or_default());
        let name = name.clone();
        tab.error = None;
        tab.summary = Some("Sending…".into());
        tab.sending = Some(shared::request(
            window,
            cx,
            true,
            "http.send",
            json!({"raw": raw, "url": url, "timeout": 30}),
            move |view: &mut Self, result: Result<Sent, String>, window, cx| {
                let Some(tab) = view.http_mut(&name) else {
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
        if let Some(Tab {
            body: Body::Http(tab),
            ..
        }) = self.tabs.get_mut(self.active)
        {
            tab.sending = None;
            tab.summary = Some("Cancelled".into());
            cx.notify();
        }
    }

    /// Shows the previous (`-1`) or next (`1`) exchange sent from this tab.
    fn navigate(&mut self, step: isize, window: &mut Window, cx: &mut Context<Self>) {
        let ix = self.active;
        let Some(Tab {
            body: Body::Http(tab),
            ..
        }) = self.tabs.get_mut(ix)
        else {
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
            .child({
                let view = cx.weak_entity();
                let movable: Vec<bool> = self
                    .tabs
                    .iter()
                    .map(|t| matches!(t.body, Body::Http(_) | Body::Ws(_)))
                    .collect();
                widgets::tabs_with_menu(
                    "repeater-tab",
                    &labels,
                    self.active,
                    true,
                    cx,
                    |view: &mut Self, i, _, cx| {
                        view.active = i;
                        cx.notify();
                    },
                    move |i, menu, _, _| {
                        let (move_view, close_view) = (view.clone(), view.clone());
                        menu.item(
                            PopupMenuItem::new("Move to new window")
                                .disabled(!movable.get(i).copied().unwrap_or(false))
                                .on_click(move |_, _, cx| {
                                    let _ = move_view.update(cx, |v, cx| v.move_tab(i, cx));
                                }),
                        )
                        .item(PopupMenuItem::new("Close tab").on_click(move |_, _, cx| {
                            let _ = close_view.update(cx, |v, cx| v.close_tab_at(i, cx));
                        }))
                    },
                )
            })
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
                                    1 => v.new_grpc_tab(window, cx),
                                    2 => v.new_graphql_tab(window, cx),
                                    _ => v.new_http_tab(window, cx),
                                });
                            })
                        };
                        menu.item(item("HTTP", 0))
                            .item(item("gRPC", 1))
                            .item(item("GraphQL", 2))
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
                        .on_click(cx.listener(|view, _, _, cx| view.close_tab(cx))),
                )
            });
        let tab = match self.tabs.get(self.active).map(|t| &t.body) {
            None => {
                return widgets::island(cx).child(strip).child(widgets::empty(
                    "No Repeater tabs",
                    "Send a request here from Proxy, Logger or Target (⌘R), or open a new tab with +.",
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
                    .child(strip)
                    .child(div().flex_1().min_h_0().child(ws.clone()));
            }
            Some(Body::Grpc(client)) => {
                let target = client.clone();
                return widgets::island(cx)
                    .key_context("KageRepeater")
                    .on_action(move |_: &SendRequest, window, cx| {
                        target.update(cx, |c, cx| c.send(window, cx))
                    })
                    .child(strip)
                    .child(div().flex_1().min_h_0().child(client.clone()));
            }
            Some(Body::Graphql(client)) => {
                let target = client.clone();
                return widgets::island(cx)
                    .key_context("KageRepeater")
                    .on_action(move |_: &SendRequest, window, cx| {
                        target.update(cx, |c, cx| c.send(window, cx))
                    })
                    .child(strip)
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

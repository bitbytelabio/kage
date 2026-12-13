//! A read-only list of one WebSocket exchange's recorded frames with a frame viewer (an
//! Intruder WebSocket attack's result).

use std::{cell::Cell, rc::Rc};

use gpui::{
    component::{
        ActiveTheme, resizable_panel,
        table::{TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use serde_json::json;

use super::{
    grid::{self, Grid, GridRow},
    message::{MessageView, Part},
    shared,
    websocket::{self, WsMsg, WsPage},
    widgets,
};

/// `ws.messages` rows per page (kaged's maximum); scrolling loads the next.
const PAGE: i64 = 1000;

pub(super) struct WsTranscript {
    id: Option<String>,
    msgs: Vec<WsMsg>,
    /// `ws.messages` rows read (the next offset).
    loaded: i64,
    /// More rows may load (the grid asks when scrolled to the end).
    more: Rc<Cell<bool>>,
    table: Entity<TableState<Grid>>,
    viewer: Entity<MessageView>,
    page: Option<Task<()>>,
    select_load: Option<Task<()>>,
    selected: Option<i64>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl WsTranscript {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let more: Rc<Cell<bool>> = Rc::default();
        let view = cx.weak_entity();
        let table = grid::state(
            Grid::new(&[
                ("#", 50.),
                ("Direction", 110.),
                ("Type", 70.),
                ("Length", 70.),
                ("Time", 80.),
                ("Message", 400.),
            ])
            .paged(
                more.clone(),
                Rc::new(move |window, cx| {
                    let _ = view.update(cx, |v, cx| v.fetch(window, cx));
                }),
            ),
            window,
            cx,
        );
        let viewer = cx.new(|cx| {
            let mut v = MessageView::new("Frame", Part::Resp, false, window, cx);
            v.set_frame_mode(true, cx);
            v
        });
        let subscriptions =
            vec![
                cx.subscribe_in(&table, window, |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(ix) = e
                        && let Some(key) = table.read(cx).delegate().key(*ix)
                    {
                        view.select(key, window, cx);
                    }
                }),
            ];
        Self {
            id: None,
            msgs: Vec::new(),
            loaded: 0,
            more,
            table,
            viewer,
            page: None,
            select_load: None,
            selected: None,
            error: None,
            _subscriptions: subscriptions,
        }
    }

    /// Shows the frames of exchange `id` (a WebSocket handshake), or nothing.
    pub(super) fn load(&mut self, id: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        self.id = id;
        self.msgs.clear();
        self.loaded = 0;
        self.more.set(false);
        self.page = None;
        self.select_load = None;
        self.selected = None;
        self.error = None;
        self.viewer.update(cx, |v, cx| v.load(None, window, cx));
        self.rebuild(cx);
        self.fetch(window, cx);
    }

    /// The next page of frames.
    fn fetch(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.id.clone() else {
            return;
        };
        if self.page.is_some() {
            return;
        }
        let offset = self.loaded;
        self.page = Some(shared::request(
            window,
            cx,
            false,
            "ws.messages",
            json!({"id": id, "offset": offset, "limit": PAGE}),
            move |view: &mut Self, result: Result<WsPage, String>, _, cx| {
                if view.id.as_ref() != Some(&id) || view.loaded != offset {
                    return;
                }
                view.page = None;
                match result {
                    Ok(page) => {
                        let next = page.meta.next.filter(|&n| n > offset);
                        let read = if page.meta.scanned > 0 {
                            page.meta.scanned
                        } else {
                            i64::try_from(page.items.len()).unwrap_or(0)
                        };
                        view.loaded = next.unwrap_or(offset + read);
                        view.more.set(next.is_some());
                        view.msgs.extend(page.items);
                        view.rebuild(cx);
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    fn rebuild(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .msgs
            .iter()
            .enumerate()
            .map(|(i, m)| websocket::grid_row(i, m))
            .collect();
        let selected = self
            .selected
            .and_then(|seq| self.msgs.iter().position(|m| m.seq == seq));
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    /// Shows frame `key`; a clipped one is read whole.
    fn select(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let (Some(m), Some(id)) = (self.msgs.get(key).cloned(), self.id.clone()) else {
            return;
        };
        if self.selected == Some(m.seq) {
            return;
        }
        self.selected = Some(m.seq);
        show(&self.viewer, &m, window, cx);
        let seq = m.seq;
        self.select_load = m.clipped.then(|| {
            shared::request(
                window,
                cx,
                false,
                "ws.message",
                json!({"id": id, "seq": seq}),
                move |view: &mut Self, result: Result<WsMsg, String>, window, cx| {
                    view.select_load = None;
                    if view.selected != Some(seq) {
                        return;
                    }
                    match result {
                        Ok(full) => {
                            show(&view.viewer, &full, window, cx);
                            if let Some(m) = view.msgs.get_mut(key).filter(|m| m.seq == seq) {
                                *m = full;
                            }
                        }
                        Err(e) => view.error = Some(e),
                    }
                    cx.notify();
                },
            )
        });
        cx.notify();
    }
}

/// Shows recorded frame `m` in a read-only frame viewer.
pub(super) fn show(viewer: &Entity<MessageView>, m: &WsMsg, window: &mut Window, cx: &mut App) {
    let size = u64::try_from(m.size).unwrap_or(0);
    viewer.update(cx, |v, cx| {
        v.show_frame(&m.data, m.base64, size, m.truncated, window, cx)
    });
}

impl Render for WsTranscript {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let height = window.viewport_size().height;
        v_flex()
            .size_full()
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(
                div().flex_1().min_h_0().overflow_hidden().child(
                    v_resizable("ws-transcript")
                        .child(
                            resizable_panel()
                                .size(height * 0.18)
                                .child(if self.id.is_none() {
                                    widgets::empty(
                                        "No connection",
                                        "Select a result to see the frames of its connection.",
                                        cx,
                                    )
                                    .into_any_element()
                                } else if self.msgs.is_empty() && self.page.is_none() {
                                    widgets::empty(
                                        "No frames",
                                        "Nothing was recorded on this connection.",
                                        cx,
                                    )
                                    .into_any_element()
                                } else {
                                    grid::table(&self.table, cx)
                                        .accessibility_label("WebSocket frames")
                                        .into_any_element()
                                }),
                        )
                        .child(
                            resizable_panel().child(
                                div()
                                    .size_full()
                                    .border_t_1()
                                    .border_color(t.border)
                                    .child(self.viewer.clone()),
                            ),
                        ),
                ),
            )
    }
}

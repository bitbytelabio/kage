//! A read-only list of one WebSocket exchange's recorded frames with a frame viewer (an
//! Intruder WebSocket attack's result).

use std::{cell::Cell, rc::Rc};

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName, Sizable,
        button::{Button, ButtonVariants},
        h_flex,
        input::{InputEvent, InputState},
        resizable_panel,
        spinner::Spinner,
        table::{TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use serde_json::{Value, json};

use super::{
    fill,
    grid::{self, Grid, GridRow},
    message::{MessageView, Part},
    shared::{self, Debounce},
    websocket::{self, WsMsg, WsPage},
    widgets,
};

/// `ws.messages` rows per page (kaged's maximum); scrolling loads the next.
const PAGE: i64 = 1000;
/// Filtered pages fetched automatically before waiting for "Load more" or scrolling.
const AUTO_PAGES: usize = 10;
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum DirFilter {
    #[default]
    All,
    ToServer,
    ToClient,
}

impl DirFilter {
    const ALL: [Self; 3] = [Self::All, Self::ToServer, Self::ToClient];
    const LABELS: [&'static str; 3] = ["All directions", "To server", "To client"];

    fn index(self) -> usize {
        match self {
            Self::All => 0,
            Self::ToServer => 1,
            Self::ToClient => 2,
        }
    }

    fn from_index(ix: usize) -> Self {
        Self::ALL.get(ix).copied().unwrap_or_default()
    }

    fn as_arg(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::ToServer => Some("c2s"),
            Self::ToClient => Some("s2c"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum TypeFilter {
    #[default]
    All,
    Text,
    Binary,
    Event,
}

impl TypeFilter {
    const ALL: [Self; 4] = [Self::All, Self::Text, Self::Binary, Self::Event];
    const LABELS: [&'static str; 4] = ["All types", "Text", "Binary", "Event"];

    fn index(self) -> usize {
        match self {
            Self::All => 0,
            Self::Text => 1,
            Self::Binary => 2,
            Self::Event => 3,
        }
    }

    fn from_index(ix: usize) -> Self {
        Self::ALL.get(ix).copied().unwrap_or_default()
    }

    fn as_arg(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Text => Some("text"),
            Self::Binary => Some("binary"),
            Self::Event => Some("event"),
        }
    }
}

fn search_regex(query: &str, regex: bool, case: bool) -> Option<String> {
    let query = query.trim();
    if query.is_empty() {
        return None;
    }
    let pattern = if regex {
        query.to_owned()
    } else {
        regex::escape(query)
    };
    Some(if case {
        pattern
    } else {
        format!("(?i){pattern}")
    })
}

fn messages_args(
    id: &str,
    offset: i64,
    dir: DirFilter,
    kind: TypeFilter,
    query: &str,
    regex: bool,
    case: bool,
) -> Value {
    let mut args = json!({"id": id, "offset": offset, "limit": PAGE});
    if let Some(d) = dir.as_arg() {
        args["dir"] = json!(d);
    }
    if let Some(k) = kind.as_arg() {
        args["type"] = json!(k);
    }
    if let Some(re) = search_regex(query, regex, case) {
        args["regex"] = json!(re);
    }
    args
}

fn should_auto_page(has_more: bool, filtered: bool, shown: usize, auto_calls: usize) -> bool {
    has_more && filtered && shown == 0 && auto_calls < AUTO_PAGES
}

fn count_label(shown: usize, total: Option<i64>, filtered: bool) -> String {
    let base = match total {
        Some(total) if total > 0 && shown as i64 != total => format!("{shown} of {total} frames"),
        Some(1) => "1 frame".to_owned(),
        _ if shown == 1 => "1 frame".to_owned(),
        _ => format!("{shown} frames"),
    };
    if filtered {
        format!("{base} (filtered)")
    } else {
        base
    }
}

pub(super) struct WsTranscript {
    id: Option<String>,
    msgs: Vec<WsMsg>,
    /// `ws.messages` rows read (the next offset).
    loaded: i64,
    /// Total rows reported by the last page (`meta.messages` when present, else `meta.total`).
    total: Option<i64>,
    /// Whether another page exists on the daemon.
    has_more: bool,
    /// More rows may load on scroll (cleared by `Grid::load_more` while a page is in flight).
    more: Rc<Cell<bool>>,
    auto_calls: usize,
    dir: DirFilter,
    kind: TypeFilter,
    search: Entity<InputState>,
    regex: bool,
    case: bool,
    search_debounce: Debounce,
    table: Entity<TableState<Grid>>,
    viewer: Entity<MessageView>,
    page: Option<Task<()>>,
    selected: Option<i64>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl WsTranscript {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let more: Rc<Cell<bool>> = Rc::default();
        let view = cx.weak_entity();
        let table = grid::state(
            Grid::new(&websocket::COLS).paged(
                more.clone(),
                Rc::new(move |window, cx| {
                    let _ = view.update(cx, |v, cx| {
                        v.auto_calls = 0;
                        v.fetch(window, cx);
                    });
                }),
            ),
            window,
            cx,
        );
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Search frames…"));
        let viewer = cx.new(|cx| {
            let mut v = MessageView::new("Frame", Part::Resp, false, window, cx);
            v.set_frame_mode(true, cx);
            v
        });
        let subscriptions = vec![
            cx.subscribe_in(&table, window, |view, table, e: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(ix) = e
                    && let Some(key) = table.read(cx).delegate().key(*ix)
                {
                    view.select(key, window, cx);
                }
            }),
            cx.subscribe_in(
                &search,
                window,
                |view, _, e: &InputEvent, window, cx| match e {
                    InputEvent::PressEnter { .. } => view.reload(window, cx),
                    InputEvent::Change => {
                        view.search_debounce.schedule(
                            window,
                            cx,
                            250,
                            |view: &mut Self, window, cx| view.reload(window, cx),
                        );
                    }
                    _ => {}
                },
            ),
        ];
        Self {
            id: None,
            msgs: Vec::new(),
            loaded: 0,
            total: None,
            has_more: false,
            more,
            auto_calls: 0,
            dir: DirFilter::All,
            kind: TypeFilter::All,
            search,
            regex: false,
            case: false,
            search_debounce: Debounce::default(),
            table,
            viewer,
            page: None,
            selected: None,
            error: None,
            _subscriptions: subscriptions,
        }
    }

    fn filtered(&self, cx: &App) -> bool {
        self.dir != DirFilter::All
            || self.kind != TypeFilter::All
            || !self.search.read(cx).value().trim().is_empty()
    }

    /// Shows the frames of exchange `id` (a WebSocket handshake), or nothing.
    pub(super) fn load(&mut self, id: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        self.id = id;
        self.selected = None;
        self.viewer.update(cx, |v, cx| v.load(None, window, cx));
        self.reload(window, cx);
    }

    /// Reads the connection's frames again with the active filters, keeping the selected
    /// frame if it is still returned.
    fn reload(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.msgs.clear();
        self.loaded = 0;
        self.total = None;
        self.has_more = false;
        self.more.set(false);
        self.auto_calls = 0;
        self.page = None;
        self.error = None;
        self.search_debounce.cancel();
        self.fetch(window, cx);
        self.rebuild(window, cx);
    }

    fn clear_filters(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.dir = DirFilter::All;
        self.kind = TypeFilter::All;
        self.regex = false;
        self.case = false;
        fill(&self.search, "", window, cx);
        self.reload(window, cx);
    }

    fn cancel(&mut self, cx: &mut Context<Self>) {
        self.page = None;
        self.more.set(self.has_more);
        if self.total.is_none() {
            // Nothing was read yet: not the same as a connection without frames.
            self.error = Some("Loading was cancelled.".into());
        }
        cx.notify();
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
        let args = messages_args(
            &id,
            offset,
            self.dir,
            self.kind,
            &self.search.read(cx).value(),
            self.regex,
            self.case,
        );
        self.page = Some(shared::request_abortable(
            window,
            cx,
            false,
            "ws.messages",
            args,
            move |view: &mut Self, result: Result<WsPage, String>, window, cx| {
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
                        view.total = Some(if page.meta.messages > 0 {
                            page.meta.messages
                        } else {
                            page.meta.total
                        });
                        view.has_more = next.is_some();
                        view.more.set(view.has_more);
                        view.error = None;
                        view.msgs.extend(page.items);
                        if should_auto_page(
                            view.has_more,
                            view.filtered(cx),
                            view.msgs.len(),
                            view.auto_calls,
                        ) {
                            view.auto_calls = view.auto_calls.saturating_add(1);
                            view.fetch(window, cx);
                        }
                        view.rebuild(window, cx);
                    }
                    Err(e) => {
                        view.error = Some(e);
                        view.more.set(view.has_more);
                    }
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn rebuild(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .msgs
            .iter()
            .enumerate()
            .map(|(i, m)| websocket::grid_row(i, m))
            .collect();
        let selected = self
            .selected
            .and_then(|seq| self.msgs.iter().position(|m| m.seq == seq));
        if self.selected.is_some() && selected.is_none() && self.page.is_none() {
            self.selected = None;
            self.viewer.update(cx, |v, cx| v.load(None, window, cx));
        }
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => {
                    t.clear_selection(cx);
                    cx.notify();
                }
            }
        });
        cx.notify();
    }

    /// Shows frame `key`.
    fn select(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let (Some(m), Some(id)) = (self.msgs.get(key), self.id.as_deref()) else {
            return;
        };
        if self.selected == Some(m.seq) {
            return;
        }
        self.selected = Some(m.seq);
        self.viewer
            .update(cx, |v, cx| v.show_frame(id, m, window, cx));
        cx.notify();
    }
}

impl Render for WsTranscript {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let height = window.viewport_size().height;
        let filtered = self.filtered(cx);
        let loading = self.page.is_some();
        // `total` leaves recording notes out too.
        let frames = self.msgs.iter().filter(|m| m.dir != "meta").count();
        let count = count_label(frames, self.total, filtered);
        v_flex()
            .size_full()
            .when(self.id.is_some(), |el| {
                el.child(
                    widgets::toolbar(cx)
                        .flex_wrap()
                        .py_1()
                        .child(widgets::choice(
                            "ws-transcript-dir",
                            &DirFilter::LABELS,
                            self.dir.index(),
                            cx,
                            |view: &mut Self, i, window, cx| {
                                view.dir = DirFilter::from_index(i);
                                view.reload(window, cx);
                            },
                        ))
                        .child(widgets::choice(
                            "ws-transcript-type",
                            &TypeFilter::LABELS,
                            self.kind.index(),
                            cx,
                            |view: &mut Self, i, window, cx| {
                                view.kind = TypeFilter::from_index(i);
                                view.reload(window, cx);
                            },
                        ))
                        .child(div().w(px(180.)).child(
                            widgets::input(&self.search, "Search frames", cx).cleanable(true),
                        ))
                        .child(
                            widgets::toggle("ws-transcript-regex", self.regex, cx)
                                .label(".*")
                                .tooltip("Regex search")
                                .on_click(cx.listener(|view, on: &bool, window, cx| {
                                    view.regex = *on;
                                    view.reload(window, cx);
                                })),
                        )
                        .child(
                            widgets::toggle("ws-transcript-case", self.case, cx)
                                .icon(IconName::CaseSensitive)
                                .tooltip("Case sensitive")
                                .on_click(cx.listener(|view, on: &bool, window, cx| {
                                    view.case = *on;
                                    view.reload(window, cx);
                                })),
                        )
                        .child(div().flex_1())
                        .when(loading, |el| {
                            el.child(
                                h_flex()
                                    .flex_none()
                                    .items_center()
                                    .gap_1p5()
                                    .child(Spinner::new().xsmall().color(t.primary))
                                    .child(widgets::label("Loading…", cx)),
                            )
                            .child(
                                widgets::button("ws-transcript-cancel", "Cancel", cx)
                                    .ghost()
                                    .on_click(cx.listener(|view, _, _, cx| view.cancel(cx))),
                            )
                        })
                        .when(!loading && self.has_more, |el| {
                            el.child(
                                widgets::button("ws-transcript-more", "Load more", cx)
                                    .ghost()
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.auto_calls = 0;
                                        view.fetch(window, cx);
                                    })),
                            )
                        })
                        .child(widgets::label(count, cx))
                        .child(
                            Button::new("ws-transcript-refresh")
                                .small()
                                .h(widgets::metrics(cx).control)
                                .ghost()
                                .icon(IconName::RefreshCw)
                                .tooltip("Refresh frames")
                                .accessibility_label("Refresh frames")
                                .disabled(loading)
                                .on_click(
                                    cx.listener(|view, _, window, cx| view.reload(window, cx)),
                                ),
                        ),
                )
            })
            .when_some(self.error.clone(), |el, e| {
                let danger = t.danger;
                el.child(
                    h_flex()
                        .flex_none()
                        .mx_2()
                        .my_1()
                        .px_3()
                        .py_1()
                        .gap_2()
                        .items_center()
                        .rounded(px(6.))
                        .bg(danger.alpha(0.13))
                        .text_color(danger)
                        .child(div().flex_1().min_w_0().child(e))
                        .child(
                            widgets::button("ws-transcript-retry", "Retry", cx)
                                .disabled(loading)
                                .on_click(
                                    cx.listener(|view, _, window, cx| view.fetch(window, cx)),
                                ),
                        ),
                )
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
                                } else if self.msgs.is_empty() && loading {
                                    v_flex()
                                        .size_full()
                                        .items_center()
                                        .justify_center()
                                        .gap_2()
                                        .child(
                                            h_flex()
                                                .items_center()
                                                .gap_2()
                                                .child(Spinner::new().xsmall().color(t.primary))
                                                .child("Loading frames…"),
                                        )
                                        .child(
                                            widgets::button(
                                                "ws-transcript-empty-cancel",
                                                "Cancel",
                                                cx,
                                            )
                                            .on_click(
                                                cx.listener(|view, _, _, cx| view.cancel(cx)),
                                            ),
                                        )
                                        .into_any_element()
                                } else if self.msgs.is_empty() && self.error.is_some() {
                                    widgets::empty(
                                        "Could not load frames",
                                        "Check the error above and retry.",
                                        cx,
                                    )
                                    .child(
                                        widgets::button("ws-transcript-empty-retry", "Retry", cx)
                                            .on_click(cx.listener(|view, _, window, cx| {
                                                view.fetch(window, cx)
                                            })),
                                    )
                                    .into_any_element()
                                } else if self.msgs.is_empty() && filtered {
                                    widgets::empty(
                                        "No matching frames",
                                        "No loaded frames match the current filter.",
                                        cx,
                                    )
                                    .child(
                                        h_flex()
                                            .gap_2()
                                            .child(
                                                widgets::button(
                                                    "ws-transcript-clear",
                                                    "Clear filters",
                                                    cx,
                                                )
                                                .on_click(cx.listener(|view, _, window, cx| {
                                                    view.clear_filters(window, cx)
                                                })),
                                            )
                                            .when(self.has_more, |el| {
                                                el.child(
                                                    widgets::button(
                                                        "ws-transcript-empty-more",
                                                        "Search next page",
                                                        cx,
                                                    )
                                                    .on_click(cx.listener(|view, _, window, cx| {
                                                        view.auto_calls = 0;
                                                        view.fetch(window, cx);
                                                    })),
                                                )
                                            }),
                                    )
                                    .into_any_element()
                                } else if self.msgs.is_empty() {
                                    widgets::empty(
                                        "No frames",
                                        "Nothing was recorded on this connection.",
                                        cx,
                                    )
                                    .child(
                                        widgets::button(
                                            "ws-transcript-empty-refresh",
                                            "Refresh",
                                            cx,
                                        )
                                        .on_click(
                                            cx.listener(|view, _, window, cx| {
                                                view.reload(window, cx)
                                            }),
                                        ),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn search_regex_escapes_literal_queries_and_tracks_case() {
        assert_eq!(search_regex("   ", false, false), None);
        assert_eq!(
            search_regex("a.b[0]", false, false),
            Some(r"(?i)a\.b\[0\]".into())
        );
        assert_eq!(search_regex("a.b", true, true), Some("a.b".into()));
    }

    #[test]
    fn messages_args_only_include_active_filters() {
        assert_eq!(
            messages_args(
                "1-a",
                1000,
                DirFilter::All,
                TypeFilter::All,
                "",
                false,
                false
            ),
            json!({"id": "1-a", "offset": 1000, "limit": PAGE})
        );
        assert_eq!(
            messages_args(
                "1-a",
                0,
                DirFilter::ToClient,
                TypeFilter::Event,
                "tick",
                false,
                true,
            ),
            json!({"id": "1-a", "offset": 0, "limit": PAGE, "dir": "s2c", "type": "event", "regex": "tick"})
        );
    }

    #[test]
    fn count_and_auto_paging_reflect_filter_state() {
        assert_eq!(count_label(1, Some(1), false), "1 frame");
        assert_eq!(count_label(5, Some(12), true), "5 of 12 frames (filtered)");
        assert_eq!(count_label(0, None, false), "0 frames");
        assert!(should_auto_page(true, true, 0, 0));
        assert!(!should_auto_page(true, true, 1, 0));
        assert!(!should_auto_page(true, false, 0, 0));
        assert!(!should_auto_page(true, true, 0, AUTO_PAGES));
        assert!(!should_auto_page(false, true, 0, 0));
    }
}

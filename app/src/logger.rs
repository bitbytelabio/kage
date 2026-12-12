//! Logger: every exchange from every tool.

use gpui::{
    component::{
        input::{InputEvent, InputState},
        switch::Switch,
    },
    prelude::*,
    *,
};

use super::{
    field, fill,
    history::table::{Col, HistoryPane, sender},
    shared::ToolEvent,
    traffic::{Traffic, contains_ci},
    widgets,
};

const COLS: &[Col] = &[
    Col::N,
    Col::Time,
    Col::Tool,
    Col::Method,
    Col::Host,
    Col::Path,
    Col::Query,
    Col::Status,
    Col::Length,
    Col::Mime,
];

pub(super) struct LoggerView {
    pane: Entity<HistoryPane>,
    search: Entity<InputState>,
    logging: bool,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for LoggerView {}

impl LoggerView {
    pub(super) fn new(
        traffic: Entity<Traffic>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let send = sender(cx);
        let pane = cx.new(|cx| HistoryPane::new("logger", traffic, COLS, send, window, cx));
        let search = field("Search URL, method or MIME type…", window, cx);
        let subscriptions = vec![
            cx.subscribe(&search, |view, _, e: &InputEvent, cx| {
                if matches!(e, InputEvent::Change) {
                    view.apply_filter(cx);
                }
            }),
            cx.observe(&pane, |_, _, cx| cx.notify()),
        ];
        Self {
            pane,
            search,
            logging: true,
            _subscriptions: subscriptions,
        }
    }

    fn apply_filter(&mut self, cx: &mut Context<Self>) {
        let needle = self.search.read(cx).value().trim().to_owned();
        self.pane.update(cx, |p, cx| {
            p.set_filter(
                Box::new(move |r| {
                    contains_ci(&r.url, &needle)
                        || contains_ci(&r.m, &needle)
                        || contains_ci(&r.ct, &needle)
                }),
                cx,
            )
        });
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        fill(&self.search, "", window, cx);
        self.logging = true;
        self.pane.update(cx, |p, cx| {
            p.set_frozen(false, cx);
            p.clear(window, cx);
        });
    }
}

impl Render for LoggerView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let count = self.pane.read(cx).count(cx);
        widgets::island(cx)
            .child(
                widgets::toolbar(cx)
                    .child(
                        Switch::new("logging")
                            .label("Logging on")
                            .checked(self.logging)
                            .tooltip("Off freezes the list; new traffic is still recorded")
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                view.logging = *on;
                                view.pane.update(cx, |p, cx| p.set_frozen(!*on, cx));
                                cx.notify();
                            })),
                    )
                    .child(
                        div().flex_1().min_w_0().child(
                            widgets::input(&self.search, "Search Logger", cx).cleanable(true),
                        ),
                    )
                    .child(widgets::label(format!("{count} items"), cx)),
            )
            .child(div().flex_1().min_h_0().child(self.pane.clone()))
    }
}

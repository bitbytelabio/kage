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
    proxy::{count_label, rhai_notes},
    shared::{Debounce, ToolEvent},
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
    /// The search text is a Rhai filter kaged runs over each exchange.
    rhai: bool,
    rhai_debounce: Debounce,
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
            cx.subscribe_in(&search, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) {
                    if view.rhai {
                        view.rhai_debounce.schedule(
                            window,
                            cx,
                            500,
                            |view: &mut Self, window, cx| view.push_rhai(window, cx),
                        );
                    } else {
                        view.apply_filter(cx);
                    }
                }
            }),
            cx.observe(&pane, |_, _, cx| cx.notify()),
        ];
        Self {
            pane,
            search,
            logging: true,
            rhai: false,
            rhai_debounce: Debounce::default(),
            _subscriptions: subscriptions,
        }
    }

    fn apply_filter(&mut self, cx: &mut Context<Self>) {
        if self.rhai {
            self.pane
                .update(cx, |p, cx| p.set_filter(Box::new(|_| true), cx));
            return;
        }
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

    /// Sends the search text to the pane's Rhai filter (none when Rhai is off).
    fn push_rhai(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let source = self.rhai.then(|| self.search.read(cx).value().to_string());
        self.pane.update(cx, |p, cx| p.set_rhai(source, window, cx));
        cx.notify();
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        fill(&self.search, "", window, cx);
        self.logging = true;
        self.rhai = false;
        self.rhai_debounce.cancel();
        self.apply_filter(cx);
        self.push_rhai(window, cx);
        self.pane.update(cx, |p, cx| {
            p.set_frozen(false, window, cx);
            p.clear(window, cx);
        });
    }
}

impl Render for LoggerView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let pane = self.pane.read(cx);
        let count = pane.count(cx);
        let rhai = pane.rhai_status();
        widgets::island(cx)
            .child(
                widgets::toolbar(cx)
                    .child(
                        Switch::new("logging")
                            .label("Logging on")
                            .checked(self.logging)
                            .tooltip("Off freezes the list; new traffic is still recorded")
                            .on_click(cx.listener(|view, on: &bool, window, cx| {
                                view.logging = *on;
                                view.pane.update(cx, |p, cx| p.set_frozen(!*on, window, cx));
                                cx.notify();
                            })),
                    )
                    .child(
                        div().flex_1().min_w_0().child(
                            widgets::input(&self.search, "Search Logger", cx).cleanable(true),
                        ),
                    )
                    .child(
                        widgets::toggle("logger-rhai", self.rhai, cx)
                            .label("Rhai")
                            .tooltip("Search text is a Rhai filter run by kaged over each exchange")
                            .on_click(cx.listener(|view, on: &bool, window, cx| {
                                view.rhai = *on;
                                view.apply_filter(cx);
                                view.push_rhai(window, cx);
                            })),
                    )
                    .child(widgets::label(count_label(count, rhai.as_ref()), cx)),
            )
            .when(self.rhai, |el| el.children(rhai_notes(rhai.as_ref(), cx)))
            .child(div().flex_1().min_h_0().child(self.pane.clone()))
    }
}

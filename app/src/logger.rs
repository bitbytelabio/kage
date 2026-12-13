//! Logger: every exchange from every tool.

use gpui::{
    component::{
        ActiveTheme,
        input::{InputEvent, InputState},
        switch::Switch,
    },
    prelude::*,
    *,
};

use super::{
    field, fill,
    history::{
        filter,
        table::{Col, HistoryPane, sender},
    },
    proxy::{count_label, rhai_notes},
    rhai_filter::{self, RhaiFilterChanged, RhaiFilterEditor},
    shared::{Debounce, ToolEvent},
    traffic::Traffic,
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
    Col::Protocol,
    Col::Tls,
    Col::Ip,
    Col::Edited,
    Col::Length,
    Col::Mime,
    Col::Note,
];

pub(super) struct LoggerView {
    pane: Entity<HistoryPane>,
    search: Entity<InputState>,
    search_debounce: Debounce,
    /// Why the search does not compile; the previous filter stays applied.
    search_error: Option<String>,
    logging: bool,
    /// The Rhai filter dialog and the script it applied.
    rhai_filter: Entity<RhaiFilterEditor>,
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
        let search = field(
            "Search URL, method, MIME, tool, tag, note — or host: status: resp:\"…\"",
            window,
            cx,
        );
        let rhai_filter =
            cx.new(|cx| RhaiFilterEditor::new("Rhai filter", rhai_filter::RHAI_HINT, window, cx));
        let subscriptions = vec![
            cx.subscribe_in(&search, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) {
                    view.search_debounce
                        .schedule(window, cx, 200, |view: &mut Self, _, cx| {
                            view.apply_filter(cx)
                        });
                }
            }),
            cx.subscribe_in(
                &rhai_filter,
                window,
                |view, _, _: &RhaiFilterChanged, window, cx| view.push_rhai(window, cx),
            ),
            cx.observe(&pane, |_, _, cx| cx.notify()),
        ];
        Self {
            pane,
            search,
            search_debounce: Debounce::default(),
            search_error: None,
            logging: true,
            rhai_filter,
            _subscriptions: subscriptions,
        }
    }

    fn apply_filter(&mut self, cx: &mut Context<Self>) {
        let needle = self.search.read(cx).value().trim().to_owned();
        match filter::build_text(&needle) {
            Ok(f) => {
                self.search_error = None;
                self.pane.update(cx, |p, cx| p.set_filter(f, cx));
            }
            Err(e) => self.search_error = Some(e),
        }
        cx.notify();
    }

    /// Sends the applied Rhai script to the pane (none when no script is applied).
    fn push_rhai(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let source = self.rhai_filter.read(cx).applied();
        self.pane.update(cx, |p, cx| p.set_rhai(source, window, cx));
        cx.notify();
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        fill(&self.search, "", window, cx);
        self.logging = true;
        self.rhai_filter.update(cx, |r, cx| r.clear(window, cx));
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
        let applied = self.rhai_filter.read(cx).applied();
        widgets::island(cx)
            .relative()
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
                        widgets::toggle("logger-rhai", applied.is_some(), cx)
                            .label("Rhai")
                            .tooltip("Edit the Rhai filter kaged runs over each exchange")
                            .on_click(cx.listener(|view, _: &bool, window, cx| {
                                view.rhai_filter.update(cx, |r, cx| r.open(window, cx))
                            })),
                    )
                    .child(widgets::label(count_label(count, rhai.as_ref()), cx)),
            )
            .when_some(self.search_error.clone(), |el, e| {
                el.child(widgets::banner(e, cx.theme().danger))
            })
            .when_some(applied, |el, source| {
                let editor = self.rhai_filter.clone();
                el.children(rhai_notes(
                    &source,
                    rhai.as_ref(),
                    move |w, cx| editor.update(cx, |r, cx| r.open(w, cx)),
                    cx,
                ))
            })
            .child(div().flex_1().min_h_0().child(self.pane.clone()))
            .child(self.rhai_filter.clone())
    }
}

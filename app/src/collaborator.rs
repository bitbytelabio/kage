//! Collaborator: out-of-band probe domains and the interactions they receive.

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex,
        input::{Editor, EditorState, InputEvent, InputState},
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use kage_query::url::contains_ci;

use super::{
    events, field, fill,
    grid::{self, Grid, GridRow},
    preferences::Tool,
    shared::{self, Debounce, Handoff, ToolEvent},
    widgets,
};

/// An `oast.poll` hit.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Hit {
    id: i64,
    probe: String,
    protocol: String,
    from: String,
    smtp_from: String,
    exchange: Option<String>,
    raw: String,
    /// When this app received it.
    #[serde(skip)]
    seen: i64,
}

#[derive(Deserialize)]
struct Hits {
    items: Vec<Hit>,
}

/// Hits per `oast.poll` page (the daemon's cap).
const PAGE: usize = 200;
const KINDS: [&str; 3] = ["HTTP", "DNS", "SMTP"];

/// The domain to copy: whole, or only the subdomain label without the server location.
fn payload_text(domain: &str, with_location: bool) -> &str {
    if with_location {
        domain
    } else {
        domain.split('.').next().unwrap_or(domain)
    }
}

pub(super) struct CollaboratorView {
    hits: Vec<Hit>,
    shown: Vec<usize>,
    table: Entity<TableState<Grid>>,
    detail: Entity<EditorState>,
    count: Entity<InputState>,
    search: Entity<InputState>,
    kinds: [bool; 3],
    with_location: bool,
    selected: Option<usize>,
    last_id: i64,
    task: Option<Task<()>>,
    poll_task: Option<Task<()>>,
    debounce: Debounce,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for CollaboratorView {}

impl CollaboratorView {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let table = grid::state(
            Grid::new(&[
                ("#", 50.),
                ("Time", 170.),
                ("Type", 70.),
                ("Payload", 220.),
                ("Source IP address", 160.),
                ("Comment", 220.),
            ]),
            window,
            cx,
        );
        let count = field("1", window, cx);
        fill(&count, "1", window, cx);
        let search = field("Search interactions…", window, cx);
        let subscriptions = vec![
            cx.subscribe_in(&table, window, |view, table, e: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(row) = e
                    && let Some(key) = table.read(cx).delegate().key(*row)
                    && view.selected != Some(key)
                {
                    view.selected = Some(key);
                    let raw = view
                        .hits
                        .get(key)
                        .map(|h| h.raw.clone())
                        .unwrap_or_default();
                    view.detail.update(cx, |d, cx| d.set_value(raw, window, cx));
                    cx.notify();
                }
            }),
            cx.subscribe(&search, |view, _, e: &InputEvent, cx| {
                if matches!(e, InputEvent::Change) {
                    view.update_table(cx);
                }
            }),
        ];
        Self {
            hits: Vec::new(),
            shown: Vec::new(),
            table,
            detail: cx.new(|cx| {
                EditorState::new(window, cx)
                    .line_number(true)
                    .soft_wrap(true)
            }),
            count,
            search,
            kinds: [true; 3],
            with_location: true,
            selected: None,
            last_id: 0,
            task: None,
            poll_task: None,
            debounce: Debounce::default(),
            error: None,
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.load(window, cx);
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.hits.clear();
        self.selected = None;
        self.last_id = 0;
        self.task = None;
        self.poll_task = None;
        self.debounce.cancel();
        self.error = None;
        self.detail.update(cx, |d, cx| d.set_value("", window, cx));
        self.update_table(cx);
    }

    pub(super) fn changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.debounce
            .schedule(window, cx, 300, |view: &mut Self, window, cx| {
                view.load(window, cx)
            });
    }

    /// Appends stored hits newer than the last one shown.
    fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.poll_task = Some(shared::request(
            window,
            cx,
            false,
            "oast.poll",
            json!({"cached": true, "after": self.last_id}),
            |view: &mut Self, result: Result<Hits, String>, window, cx| {
                view.poll_task = None;
                match result {
                    Ok(hits) => {
                        let full = hits.items.len() >= PAGE;
                        let now = events::now();
                        for mut hit in hits.items {
                            view.last_id = view.last_id.max(hit.id);
                            hit.seen = now;
                            view.hits.push(hit);
                        }
                        view.update_table(cx);
                        if full {
                            view.load(window, cx);
                        }
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    fn poll_now(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        self.task = Some(shared::request(
            window,
            cx,
            true,
            "oast.poll",
            json!({}),
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(_) => view.load(window, cx),
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn copy(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let n = match self.count.read(cx).value().trim().parse::<usize>() {
            Ok(n) if (1..=100).contains(&n) => n,
            _ => {
                self.error = Some("Payloads to generate: enter 1 to 100.".into());
                cx.notify();
                return;
            }
        };
        let with_location = self.with_location;
        self.error = None;
        self.task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                let mut domains = Vec::with_capacity(n);
                for _ in 0..n {
                    let probe: Value =
                        super::live::call(&mut api, false, "oast.new", json!({"label": "desktop"}))
                            .await?;
                    domains.push(probe["domain"].as_str().unwrap_or_default().to_owned());
                }
                Ok(domains)
            },
            move |view: &mut Self, result: Result<Vec<String>, String>, _, cx| {
                view.task = None;
                match result {
                    Ok(domains) => {
                        let text = domains
                            .iter()
                            .map(|d| payload_text(d, with_location))
                            .collect::<Vec<_>>()
                            .join("\n");
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                        cx.emit(ToolEvent::Info(format!(
                            "Copied {} Collaborator payload{} to the clipboard",
                            domains.len(),
                            if domains.len() == 1 { "" } else { "s" }
                        )));
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn update_table(&mut self, cx: &mut Context<Self>) {
        let needle = self.search.read(cx).value().trim().to_owned();
        self.shown = self
            .hits
            .iter()
            .enumerate()
            .filter(|(_, h)| {
                let kind = KINDS
                    .iter()
                    .position(|k| h.protocol.to_ascii_uppercase().starts_with(k));
                kind.is_none_or(|k| self.kinds[k])
                    && (contains_ci(&h.raw, &needle)
                        || contains_ci(&h.from, &needle)
                        || contains_ci(&h.probe, &needle))
            })
            .map(|(i, _)| i)
            .collect();
        let rows: Vec<GridRow> = self
            .shown
            .iter()
            .map(|&i| {
                let h = &self.hits[i];
                GridRow::new(
                    i,
                    [
                        h.id.to_string(),
                        events::local_time(h.seen, "%H:%M:%S %-d %b %Y"),
                        h.protocol.to_ascii_uppercase(),
                        h.probe.trim_start_matches("kage://oast/").to_owned(),
                        h.from.clone(),
                        h.smtp_from.clone(),
                    ],
                )
                .sort_key(1, h.seen)
            })
            .collect();
        let selected = self.selected;
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|key| t.delegate().index_of(key)) {
                Some(row) => t.set_selected_row(row, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    fn open_exchange(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self
            .selected
            .and_then(|k| self.hits.get(k))
            .and_then(|h| h.exchange.clone())
        else {
            return;
        };
        self.task = Some(shared::request(
            window,
            cx,
            false,
            "history.get",
            json!({"id": id}),
            |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.task = None;
                match result {
                    Ok(ex) => {
                        let id = ex["id"].as_str().unwrap_or_default().to_owned();
                        let url = ex["url"].as_str().unwrap_or_default().to_owned();
                        cx.emit(ToolEvent::SendTo(
                            Tool::Repeater,
                            Handoff::Exchange { id, url },
                        ));
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }
}

impl Render for CollaboratorView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let busy = self.task.is_some();
        let height = window.viewport_size().height;
        let pills = KINDS.iter().enumerate().map(|(i, kind)| {
            Checkbox::new(("oast-kind", i))
                .label(*kind)
                .checked(self.kinds[i])
                .on_click(cx.listener(move |view, on: &bool, _, cx| {
                    view.kinds[i] = *on;
                    view.update_table(cx);
                }))
        });
        let has_exchange = self
            .selected
            .and_then(|k| self.hits.get(k))
            .is_some_and(|h| h.exchange.is_some());
        let body = if self.hits.is_empty() {
            widgets::empty(
                "Your interactions will appear here",
                "Click \"Copy to clipboard\" to generate payloads that you can use when testing.",
                cx,
            )
            .into_any_element()
        } else {
            v_resizable("oast-split")
                .child(
                    resizable_panel()
                        .size(height * 0.35)
                        .child(grid::table(&self.table, cx).accessibility_label("Interactions")),
                )
                .child(
                    resizable_panel().child(
                        v_flex()
                            .size_full()
                            .border_t_1()
                            .border_color(t.border)
                            .child(
                                h_flex()
                                    .px_3()
                                    .py_1()
                                    .gap_2()
                                    .child(widgets::heading("Description", cx))
                                    .child(div().flex_1())
                                    .when(has_exchange, |el| {
                                        el.child(
                                            widgets::button("oast-open", "Open exchange", cx)
                                                .ghost()
                                                .disabled(busy)
                                                .on_click(cx.listener(|view, _, window, cx| {
                                                    view.open_exchange(window, cx)
                                                })),
                                        )
                                    }),
                            )
                            .child(
                                div().flex_1().min_h_0().child(
                                    Editor::new(&self.detail)
                                        .bordered(false)
                                        .readonly(true)
                                        .aria_label("Interaction")
                                        .h(relative(1.)),
                                ),
                            ),
                    ),
                )
                .into_any_element()
        };
        widgets::island(cx)
            .child(
                widgets::toolbar(cx)
                    .child(widgets::label("Payloads to generate", cx))
                    .child(div().w(px(56.)).child(widgets::input(
                        &self.count,
                        "Payloads to generate",
                        cx,
                    )))
                    .child(
                        widgets::button("oast-copy", "Copy to clipboard", cx)
                            .primary()
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| view.copy(window, cx))),
                    )
                    .child(
                        Checkbox::new("oast-location")
                            .label("Include Collaborator server location")
                            .checked(self.with_location)
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                view.with_location = *on;
                                cx.notify();
                            })),
                    )
                    .child(div().flex_1())
                    .child(
                        widgets::button("oast-poll", "Poll now", cx)
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| view.poll_now(window, cx))),
                    ),
            )
            .child(
                h_flex()
                    .flex_none()
                    .px_3()
                    .py_1()
                    .gap_2()
                    .children(pills)
                    .child(div().flex_1().min_w_0().child(
                        widgets::input(&self.search, "Search interactions", cx).cleanable(true),
                    ))
                    .child(widgets::label(
                        format!("{} interactions", self.shown.len()),
                        cx,
                    )),
            )
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(div().flex_1().min_h_0().overflow_hidden().child(body))
    }
}

#[cfg(test)]
mod tests {
    use super::{Hit, payload_text};

    #[test]
    fn payload_without_location_keeps_the_label() {
        assert_eq!(
            payload_text("abc123.oast.example", true),
            "abc123.oast.example"
        );
        assert_eq!(payload_text("abc123.oast.example", false), "abc123");
        let hit: Hit = serde_json::from_str(
            r#"{"id":3,"probe":"kage://oast/n1","protocol":"dns","from":"1.2.3.4","smtp_from":"","exchange":null,"raw":"q"}"#,
        )
        .unwrap();
        assert_eq!(hit.exchange, None);
        assert_eq!(hit.protocol, "dns");
    }
}

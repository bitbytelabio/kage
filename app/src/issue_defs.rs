//! Target › Issue definitions: the scanner's rules (passive rules and active checks) with
//! what each finds and how to fix it, turned on and off here, and the alert filters that drop
//! findings or change their severity.

use std::rc::Rc;

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        h_flex, h_resizable,
        input::{InputEvent, InputState},
        menu::PopupMenuItem,
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    field,
    grid::{self, Grid, GridRow},
    shared::{self, Debounce, Items, Shared},
    widgets,
};

const KINDS: [&str; 3] = ["All", "Passive", "Active"];
const SEVERITIES: [&str; 6] = ["Any", "Critical", "High", "Medium", "Low", "Info"];
const ENABLED: [&str; 3] = ["Any", "Enabled", "Disabled"];
const ACTIONS: [&str; 6] = ["drop", "info", "low", "medium", "high", "critical"];

/// A `scan.rules` item.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct RuleItem {
    id: String,
    name: String,
    severity: String,
    confidence: String,
    cwe: Vec<u32>,
    /// `passive` or `active`.
    kind: String,
    background: String,
    remediation: String,
    references: Vec<String>,
    /// Active checks: `exchange` or `host`.
    scope: String,
    /// Active checks: the issue rules they file.
    rules: Vec<String>,
    disabled: bool,
}

/// A `scan.filter_ls` item.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct FilterItem {
    index: usize,
    rule: String,
    url: String,
    action: String,
}

/// The indexes of `items` the toolbar keeps: `text` in the id, name or a CWE number, then the
/// Kind, Severity and Enabled choices (indexes into [`KINDS`], [`SEVERITIES`], [`ENABLED`]).
fn rule_rows(
    items: &[RuleItem],
    text: &str,
    kind: usize,
    severity: usize,
    enabled: usize,
) -> Vec<usize> {
    let needle = text.trim().to_ascii_lowercase();
    let cwe = needle.strip_prefix("cwe-").unwrap_or(&needle);
    let kind = KINDS[kind.min(KINDS.len() - 1)].to_ascii_lowercase();
    let severity = SEVERITIES[severity.min(SEVERITIES.len() - 1)].to_ascii_lowercase();
    items
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            (needle.is_empty()
                || r.id.to_ascii_lowercase().contains(&needle)
                || r.name.to_ascii_lowercase().contains(&needle)
                || r.cwe.iter().any(|c| c.to_string() == cwe))
                && (kind == "all" || r.kind == kind)
                && (severity == "any" || r.severity == severity)
                && match enabled {
                    1 => !r.disabled,
                    2 => r.disabled,
                    _ => true,
                }
        })
        .map(|(i, _)| i)
        .collect()
}

fn cwe_text(cwe: &[u32]) -> String {
    cwe.iter()
        .map(|c| format!("CWE-{c}"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) struct IssueDefsView {
    rules: Vec<RuleItem>,
    filters: Vec<FilterItem>,
    search: Entity<InputState>,
    search_debounce: Debounce,
    kind: usize,
    severity: usize,
    enabled: usize,
    table: Entity<TableState<Grid>>,
    filter_table: Entity<TableState<Grid>>,
    /// The selected rule's id.
    selected: Option<String>,
    rule_input: Entity<InputState>,
    url_input: Entity<InputState>,
    action: usize,
    /// A refresh ran since the view was created or the project changed.
    loaded: bool,
    rules_task: Option<Task<()>>,
    filters_task: Option<Task<()>>,
    mutate: Option<Task<()>>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl IssueDefsView {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let rule_menu = cx.weak_entity();
        let table = grid::state(
            Grid::new(&[
                ("On", 44.),
                ("ID", 200.),
                ("Name", 320.),
                ("Kind", 70.),
                ("Severity", 80.),
                ("Confidence", 90.),
                ("CWE", 90.),
            ])
            .menu(Rc::new(move |key, menu, _, cx| {
                let Some(view) = rule_menu.upgrade() else {
                    return menu;
                };
                let Some(rule) = view.read(cx).rules.get(key) else {
                    return menu;
                };
                let (id, disabled) = (rule.id.clone(), rule.disabled);
                let (enable, copy) = (id.clone(), id.clone());
                let weak = rule_menu.clone();
                let toggle = PopupMenuItem::new(if disabled { "Enable" } else { "Disable" })
                    .on_click(move |_, window, cx| {
                        let id = enable.clone();
                        let _ = weak.update(cx, |v, cx| v.set_enabled(id, disabled, window, cx));
                    });
                menu.item(toggle)
                    .separator()
                    .item(PopupMenuItem::new("Copy ID").on_click(move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(copy.clone()))
                    }))
            })),
            window,
            cx,
        );
        let filter_menu = cx.weak_entity();
        let filter_table = grid::state(
            Grid::new(&[
                ("#", 40.),
                ("Rule", 200.),
                ("URL regex", 320.),
                ("Action", 90.),
            ])
            .menu(Rc::new(move |key, menu, _, _| {
                let weak = filter_menu.clone();
                menu.item(PopupMenuItem::new("Remove").on_click(move |_, window, cx| {
                    let _ = weak.update(cx, |v, cx| v.remove_filter(key, window, cx));
                }))
            })),
            window,
            cx,
        );
        let search = field("Search ID, name or CWE", window, cx);
        let rule_input = field("Rule id or *", window, cx);
        let url_input = field("URL regex (empty: any)", window, cx);
        let subscriptions = vec![
            cx.subscribe_in(&search, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) {
                    view.search_debounce
                        .schedule(window, cx, 200, |view: &mut Self, _, cx| view.rebuild(cx));
                }
            }),
            cx.subscribe(&table, |view, table, e: &TableEvent, cx| {
                if let TableEvent::SelectRow(ix) = e
                    && let Some(key) = table.read(cx).delegate().key(*ix)
                    && let Some(rule) = view.rules.get(key)
                {
                    view.selected = Some(rule.id.clone());
                    cx.notify();
                }
            }),
        ];
        Self {
            rules: Vec::new(),
            filters: Vec::new(),
            search,
            search_debounce: Debounce::default(),
            kind: 0,
            severity: 0,
            enabled: 0,
            table,
            filter_table,
            selected: None,
            rule_input,
            url_input,
            action: 0,
            loaded: false,
            rules_task: None,
            filters_task: None,
            mutate: None,
            error: None,
            _subscriptions: subscriptions,
        }
    }

    /// Forgets the previous project's rules and filters; the next show reads them again.
    pub(super) fn reset(&mut self, cx: &mut Context<Self>) {
        self.rules.clear();
        self.filters.clear();
        self.selected = None;
        self.loaded = false;
        self.rules_task = None;
        self.filters_task = None;
        self.mutate = None;
        self.error = None;
        self.rebuild(cx);
        self.rebuild_filters(cx);
    }

    /// Initial load once the daemon answers.
    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh(window, cx);
        cx.notify();
    }

    /// Reads the rules and the alert filters.
    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if cx.global::<Shared>().api.is_none() {
            self.error = Some("Not connected to kaged".into());
            return;
        }
        self.error = None;
        self.loaded = true;
        self.rules_task = Some(shared::request(
            window,
            cx,
            false,
            "scan.rules",
            json!({}),
            |view: &mut Self, result: Result<Items<RuleItem>, String>, _, cx| {
                view.rules_task = None;
                match result {
                    Ok(list) => view.rules = list.items,
                    Err(e) => view.error = Some(e),
                }
                view.rebuild(cx);
            },
        ));
        self.filters_task = Some(shared::request(
            window,
            cx,
            false,
            "scan.filter_ls",
            json!({}),
            |view: &mut Self, result: Result<Items<FilterItem>, String>, _, cx| {
                view.filters_task = None;
                match result {
                    Ok(list) => view.filters = list.items,
                    Err(e) => view.error = Some(e),
                }
                view.rebuild_filters(cx);
            },
        ));
    }

    /// Runs mutation `f` with `args`, then reads everything again.
    fn mutate(
        &mut self,
        f: &'static str,
        args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        self.mutate = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.mutate = None;
                match result {
                    Ok(_) => view.refresh(window, cx),
                    Err(e) => {
                        view.error = Some(e);
                        cx.notify();
                    }
                }
            },
        ));
        cx.notify();
    }

    fn set_enabled(&mut self, id: String, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        let f = if on { "scan.enable" } else { "scan.disable" };
        self.mutate(f, json!({"id": id}), window, cx);
    }

    fn remove_filter(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(index) = self.filters.get(key).map(|f| f.index) {
            self.mutate("scan.filter_rm", json!({"index": index}), window, cx);
        }
    }

    fn add_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rule = self.rule_input.read(cx).value().trim().to_owned();
        if rule.is_empty() {
            self.error = Some("Enter a rule id, or * for every rule.".into());
            cx.notify();
            return;
        }
        let url = self.url_input.read(cx).value().trim().to_owned();
        let mut args = json!({"rule": rule, "action": ACTIONS[self.action]});
        if !url.is_empty() {
            args["url"] = json!(url);
        }
        self.mutate("scan.filter_add", args, window, cx);
    }

    fn rebuild(&mut self, cx: &mut Context<Self>) {
        let text = self.search.read(cx).value().to_string();
        let t = cx.theme();
        let rows: Vec<GridRow> =
            rule_rows(&self.rules, &text, self.kind, self.severity, self.enabled)
                .into_iter()
                .map(|i| {
                    let r = &self.rules[i];
                    GridRow::new(
                        i,
                        [
                            if r.disabled { "" } else { "✓" }.to_owned(),
                            r.id.clone(),
                            r.name.clone(),
                            r.kind.clone(),
                            r.severity.clone(),
                            r.confidence.clone(),
                            cwe_text(&r.cwe),
                        ],
                    )
                    .tone(r.disabled.then_some(t.muted_foreground))
                })
                .collect();
        let selected = self
            .selected
            .as_ref()
            .and_then(|id| self.rules.iter().position(|r| &r.id == id));
        self.table.update(cx, |table, cx| {
            table.delegate_mut().set_rows(rows);
            match selected.and_then(|key| table.delegate().index_of(key)) {
                Some(ix) => table.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    fn rebuild_filters(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .filters
            .iter()
            .enumerate()
            .map(|(i, f)| {
                GridRow::new(
                    i,
                    [
                        f.index.to_string(),
                        f.rule.clone(),
                        f.url.clone(),
                        f.action.clone(),
                    ],
                )
            })
            .collect();
        self.filter_table.update(cx, |table, cx| {
            table.delegate_mut().set_rows(rows);
            cx.notify();
        });
        cx.notify();
    }

    /// The selected rule's description.
    fn detail(&self, cx: &Context<Self>) -> AnyElement {
        let Some(r) = self
            .selected
            .as_ref()
            .and_then(|id| self.rules.iter().find(|r| &r.id == id))
        else {
            return widgets::empty(
                "Select a rule",
                "What it finds, how to fix it, and its references appear here.",
                cx,
            )
            .into_any_element();
        };
        let t = cx.theme();
        let section = |title: &'static str, body: String| {
            v_flex()
                .gap_1()
                .child(div().text_color(t.muted_foreground).child(title))
                .child(div().child(body))
        };
        let mut facts = vec![format!("{} · {}", r.id, r.kind)];
        if !r.severity.is_empty() {
            facts.push(format!("severity {}", r.severity));
        }
        if !r.confidence.is_empty() {
            facts.push(format!("confidence {}", r.confidence));
        }
        if !r.cwe.is_empty() {
            facts.push(cwe_text(&r.cwe));
        }
        let (id, disabled) = (r.id.clone(), r.disabled);
        div()
            .id("issue-def-detail")
            .size_full()
            .overflow_y_scroll()
            .child(
                v_flex()
                    .p_3()
                    .gap_3()
                    .child(
                        h_flex()
                            .gap_2()
                            .child(widgets::heading(r.name.clone(), cx))
                            .child(div().flex_1())
                            .child(
                                widgets::button(
                                    "issue-def-toggle",
                                    if disabled { "Enable" } else { "Disable" },
                                    cx,
                                )
                                .ghost()
                                .disabled(self.mutate.is_some())
                                .on_click(cx.listener(
                                    move |view, _, window, cx| {
                                        view.set_enabled(id.clone(), disabled, window, cx)
                                    },
                                )),
                            ),
                    )
                    .child(widgets::label(facts.join(" · "), cx))
                    .when(!r.background.is_empty(), |el| {
                        el.child(section("Background", r.background.clone()))
                    })
                    .when(!r.remediation.is_empty(), |el| {
                        el.child(section("Remediation", r.remediation.clone()))
                    })
                    .when(!r.references.is_empty(), |el| {
                        el.child(section("References", r.references.join("\n")))
                    })
                    .when(r.kind == "active", |el| {
                        el.child(section("Scope", r.scope.clone()))
                            .child(section("Files rules", r.rules.join(", ")))
                            .when(
                                super::scan_launch::DOM_CHECKS.contains(&r.id.as_str()),
                                |el| {
                                    el.child(section(
                                        "Requirements",
                                        "Needs a browser profile (scan Browser field / --browser)"
                                            .to_owned(),
                                    ))
                                },
                            )
                    }),
            )
            .into_any_element()
    }
}

impl Render for IssueDefsView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.loaded {
            self.refresh(window, cx);
        }
        let t = cx.theme();
        let height = window.viewport_size().height;
        let width = window.viewport_size().width;
        let busy = self.mutate.is_some();
        let rules = v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .flex_wrap()
                    .py_1()
                    .child(div().w(px(240.)).child(widgets::input(
                        &self.search,
                        "Search ID, name or CWE",
                        cx,
                    )))
                    .child(widgets::label("Kind", cx))
                    .child(widgets::choice(
                        "issue-def-kind",
                        &KINDS,
                        self.kind,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.kind = i;
                            view.rebuild(cx);
                        },
                    ))
                    .child(widgets::label("Severity", cx))
                    .child(widgets::choice(
                        "issue-def-severity",
                        &SEVERITIES,
                        self.severity,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.severity = i;
                            view.rebuild(cx);
                        },
                    ))
                    .child(widgets::label("State", cx))
                    .child(widgets::choice(
                        "issue-def-enabled",
                        &ENABLED,
                        self.enabled,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.enabled = i;
                            view.rebuild(cx);
                        },
                    ))
                    .child(div().flex_1())
                    .child(
                        widgets::button("issue-def-refresh", "Refresh", cx)
                            .ghost()
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.refresh(window, cx);
                                cx.notify();
                            })),
                    ),
            )
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(
                div().flex_1().min_h_0().overflow_hidden().child(
                    h_resizable("issue-defs-split")
                        .child(resizable_panel().size(width * 0.5).child(
                            grid::table(&self.table, cx).accessibility_label("Issue definitions"),
                        ))
                        .child(
                            resizable_panel().child(
                                div()
                                    .size_full()
                                    .border_l_1()
                                    .border_color(t.border)
                                    .child(self.detail(cx)),
                            ),
                        ),
                ),
            );
        let filters = v_flex()
            .size_full()
            .border_t_1()
            .border_color(t.border)
            .child(
                widgets::toolbar(cx)
                    .flex_wrap()
                    .py_1()
                    .child(widgets::heading("Alert filters", cx))
                    .child(widgets::help_text(
                        "alert-filters-help",
                        "Alert filters",
                        "Filters are checked in order; the first match wins.",
                    ))
                    .child(div().flex_1())
                    .child(
                        div()
                            .w(px(160.))
                            .child(widgets::input(&self.rule_input, "Rule", cx)),
                    )
                    .child(widgets::choice(
                        "issue-filter-action",
                        &ACTIONS,
                        self.action,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.action = i;
                            cx.notify();
                        },
                    ))
                    .child(div().w(px(240.)).child(widgets::input(
                        &self.url_input,
                        "URL regex",
                        cx,
                    )))
                    .child(
                        widgets::button("issue-filter-add", "Add filter", cx)
                            .disabled(busy)
                            .on_click(
                                cx.listener(|view, _, window, cx| view.add_filter(window, cx)),
                            ),
                    ),
            )
            .child(div().flex_1().min_h_0().child(if self.filters.is_empty() {
                widgets::empty(
                    "No alert filters",
                    "Drop findings, or change their severity, by rule and URL.",
                    cx,
                )
                .into_any_element()
            } else {
                grid::table(&self.filter_table, cx)
                    .accessibility_label("Alert filters")
                    .into_any_element()
            }));
        div().size_full().child(
            v_resizable("issue-defs")
                .child(resizable_panel().size(height * 0.5).child(rules))
                .child(resizable_panel().child(filters)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn rule_rows_filter_by_kind_severity_and_text() {
        let items: Vec<RuleItem> = serde_json::from_value(json!([
            {"id": "csp", "name": "Missing CSP", "severity": "low", "cwe": [693], "kind": "passive"},
            {"id": "secret-aws", "name": "AWS key", "severity": "high", "cwe": [798], "kind": "passive", "disabled": true},
            {"id": "sqli", "name": "sqli", "severity": "high", "kind": "active", "rules": ["sqli-error"]}
        ]))
        .expect("items");
        assert_eq!(rule_rows(&items, "", 0, 0, 0), [0, 1, 2]);
        assert_eq!(rule_rows(&items, "", 2, 0, 0), [2]);
        assert_eq!(rule_rows(&items, "", 0, 2, 0), [1, 2]);
        assert_eq!(rule_rows(&items, "", 0, 0, 2), [1]);
        assert_eq!(rule_rows(&items, "", 1, 2, 1), Vec::<usize>::new());
        assert_eq!(rule_rows(&items, "aws", 0, 0, 0), [1]);
        assert_eq!(rule_rows(&items, " CWE-693 ", 0, 0, 0), [0]);
        assert_eq!(rule_rows(&items, "798", 0, 0, 0), [1]);
        assert_eq!(rule_rows(&items, "SQL", 0, 0, 0), [2]);
    }
}

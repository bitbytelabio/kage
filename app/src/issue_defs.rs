//! Target › Issue definitions: the scanner's rules (passive rules and active checks) with
//! what each finds and how to fix it, turned on and off here, and the alert filters that drop
//! findings or change their severity.

use std::rc::Rc;

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName, Sizable,
        button::{Button, ButtonVariants},
        h_flex, h_resizable,
        input::{InputEvent, InputState},
        menu::PopupMenuItem,
        resizable_panel,
        table::{TableDelegate, TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    field, fill,
    grid::{self, Grid, GridRow},
    shared::{self, Debounce, Items, Shared},
    widgets,
};

const KINDS: [&str; 3] = ["All", "Passive", "Active"];
const SEVERITIES: [&str; 6] = ["Any", "Critical", "High", "Medium", "Low", "Info"];
const ENABLED: [&str; 3] = ["Any", "Enabled", "Disabled"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FilterAction {
    Drop,
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl FilterAction {
    const ALL: [Self; 6] = [
        Self::Drop,
        Self::Info,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Critical,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Drop => "drop",
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Drop => "Drop",
            Self::Info => "Info",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

const ACTION_LABELS: [&str; 6] = ["Drop", "Info", "Low", "Medium", "High", "Critical"];

fn action_label(action: &str) -> String {
    FilterAction::ALL
        .iter()
        .find(|a| a.as_str().eq_ignore_ascii_case(action))
        .map_or_else(|| action.to_owned(), |a| a.label().to_owned())
}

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

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct FilterMeta {
    strength: String,
    threshold: String,
    disabled: Vec<String>,
}

#[derive(Deserialize)]
struct FilterPage {
    items: Vec<FilterItem>,
    #[serde(default)]
    meta: FilterMeta,
}

struct ConfirmRemoveFilter {
    index: usize,
    rule: String,
    action: String,
}

fn policy_summary(meta: &FilterMeta) -> Option<String> {
    let mut parts = Vec::new();
    if !meta.strength.is_empty() {
        parts.push(format!("strength {}", meta.strength));
    }
    if !meta.threshold.is_empty() {
        parts.push(format!("threshold {}", meta.threshold));
    }
    if !meta.disabled.is_empty() {
        parts.push(format!("{} disabled", meta.disabled.len()));
    }
    (!parts.is_empty()).then(|| format!("Policy: {}", parts.join(" · ")))
}

/// The indexes of `items` the toolbar keeps: `text` in the id, name, active check rules, or a
/// CWE number, then the Kind, Severity and Enabled choices (indexes into [`KINDS`],
/// [`SEVERITIES`], [`ENABLED`]).
fn rule_rows(
    items: &[RuleItem],
    text: &str,
    kind: usize,
    severity: usize,
    enabled: usize,
) -> Vec<usize> {
    let needle = text.trim().to_ascii_lowercase();
    let cwe = needle
        .strip_prefix("cwe-")
        .or_else(|| needle.strip_prefix("cwe "))
        .unwrap_or(&needle);
    let kind = KINDS[kind.min(KINDS.len() - 1)].to_ascii_lowercase();
    let severity = SEVERITIES[severity.min(SEVERITIES.len() - 1)].to_ascii_lowercase();
    items
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            (needle.is_empty()
                || r.id.to_ascii_lowercase().contains(&needle)
                || r.name.to_ascii_lowercase().contains(&needle)
                || r.rules
                    .iter()
                    .any(|id| id.to_ascii_lowercase().contains(&needle))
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
    selected_filter: Option<usize>,
    confirm_remove_filter: Option<ConfirmRemoveFilter>,
    policy_meta: FilterMeta,
    /// A refresh ran since the view was created or the project changed.
    loaded: bool,
    loading_scheduled: bool,
    rules_task: Option<Task<()>>,
    filters_task: Option<Task<()>>,
    rules_mutate: Option<Task<()>>,
    filters_mutate: Option<Task<()>>,
    error: Option<String>,
    filter_error: Option<String>,
    notice: Option<String>,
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
                let (enable, copy, filter_id) = (id.clone(), id.clone(), id.clone());
                let (toggle_weak, filter_weak) = (rule_menu.clone(), rule_menu.clone());
                let toggle = PopupMenuItem::new(if disabled { "Enable" } else { "Disable" })
                    .on_click(move |_, window, cx| {
                        let id = enable.clone();
                        let _ =
                            toggle_weak.update(cx, |v, cx| v.set_enabled(id, disabled, window, cx));
                    });
                menu.item(toggle)
                    .item(
                        PopupMenuItem::new("Add alert filter…").on_click(move |_, window, cx| {
                            let id = filter_id.clone();
                            let _ =
                                filter_weak.update(cx, |v, cx| v.prefill_filter(&id, window, cx));
                        }),
                    )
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
                menu.item(
                    PopupMenuItem::new("Remove…")
                        .danger()
                        .on_click(move |_, _, cx| {
                            let _ = weak.update(cx, |v, cx| v.ask_remove_filter(key, cx));
                        }),
                )
            })),
            window,
            cx,
        );
        let search = field("Search ID, name, check rule or CWE", window, cx);
        let rule_input = field("Rule id or *", window, cx);
        let url_input = field("URL regex (empty: any)", window, cx);
        let subscriptions = vec![
            cx.subscribe_in(&search, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) {
                    view.search_debounce
                        .schedule(window, cx, 200, |view: &mut Self, _, cx| view.rebuild(cx));
                }
            }),
            cx.subscribe_in(
                &rule_input,
                window,
                |view, _, e: &InputEvent, window, cx| {
                    if matches!(e, InputEvent::PressEnter { .. }) {
                        view.add_filter(window, cx);
                    }
                },
            ),
            cx.subscribe_in(&url_input, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    view.add_filter(window, cx);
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
            cx.subscribe(&filter_table, |view, table, e: &TableEvent, cx| {
                if let TableEvent::SelectRow(ix) = e
                    && let Some(key) = table.read(cx).delegate().key(*ix)
                {
                    view.selected_filter = Some(key);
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
            selected_filter: None,
            confirm_remove_filter: None,
            policy_meta: FilterMeta::default(),
            loaded: false,
            loading_scheduled: false,
            rules_task: None,
            filters_task: None,
            rules_mutate: None,
            filters_mutate: None,
            error: None,
            filter_error: None,
            notice: None,
            _subscriptions: subscriptions,
        }
    }

    /// Forgets the previous project's rules and filters; the next show reads them again.
    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        fill(&self.search, "", window, cx);
        fill(&self.rule_input, "", window, cx);
        fill(&self.url_input, "", window, cx);
        self.search_debounce = Debounce::default();
        self.kind = 0;
        self.severity = 0;
        self.enabled = 0;
        self.action = 0;
        self.rules.clear();
        self.filters.clear();
        self.selected = None;
        self.selected_filter = None;
        self.confirm_remove_filter = None;
        self.policy_meta = FilterMeta::default();
        self.loaded = false;
        self.loading_scheduled = false;
        self.rules_task = None;
        self.filters_task = None;
        self.rules_mutate = None;
        self.filters_mutate = None;
        self.error = None;
        self.filter_error = None;
        self.notice = None;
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
            self.loaded = true;
            self.error = Some("Not connected to kaged. Reconnect and click Refresh.".into());
            cx.notify();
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
            |view: &mut Self, result: Result<FilterPage, String>, _, cx| {
                view.filters_task = None;
                match result {
                    Ok(page) => {
                        view.filters = page.items;
                        view.policy_meta = page.meta;
                        if view
                            .selected_filter
                            .is_some_and(|key| key >= view.filters.len())
                        {
                            view.selected_filter = None;
                        }
                    }
                    Err(e) => view.filter_error = Some(e),
                }
                view.rebuild_filters(cx);
            },
        ));
        cx.notify();
    }

    fn set_enabled(&mut self, id: String, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        let f = if on { "scan.enable" } else { "scan.disable" };
        self.error = None;
        self.notice = None;
        let id_for_notice = id.clone();
        self.rules_mutate = Some(shared::request(
            window,
            cx,
            true,
            f,
            json!({"id": id}),
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.rules_mutate = None;
                match result {
                    Ok(reply) => {
                        if reply["known"].as_bool() == Some(false) {
                            view.notice = Some(format!(
                                "\"{id_for_notice}\" is not loaded right now; the policy entry was saved anyway."
                            ));
                        }
                        view.refresh(window, cx);
                    }
                    Err(e) => {
                        view.error = Some(e);
                        cx.notify();
                    }
                }
            },
        ));
        cx.notify();
    }

    fn prefill_filter(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        fill(&self.rule_input, id.to_owned(), window, cx);
        self.filter_error = None;
        self.url_input.focus_handle(cx).focus(window, cx);
        cx.notify();
    }

    fn ask_remove_filter(&mut self, key: usize, cx: &mut Context<Self>) {
        if let Some(f) = self.filters.get(key) {
            self.confirm_remove_filter = Some(ConfirmRemoveFilter {
                index: f.index,
                rule: f.rule.clone(),
                action: f.action.clone(),
            });
            cx.notify();
        }
    }

    fn remove_filter(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm_remove_filter = None;
        self.filter_error = None;
        self.filters_mutate = Some(shared::request(
            window,
            cx,
            true,
            "scan.filter_rm",
            json!({"index": index}),
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.filters_mutate = None;
                match result {
                    Ok(_) => {
                        view.selected_filter = None;
                        view.refresh(window, cx);
                    }
                    Err(e) => {
                        view.filter_error = Some(e);
                        cx.notify();
                    }
                }
            },
        ));
        cx.notify();
    }

    fn add_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.filters_mutate.is_some() {
            return;
        }
        let rule = self.rule_input.read(cx).value().trim().to_owned();
        if rule.is_empty() {
            self.filter_error = Some("Enter a rule id, or * for every rule.".into());
            self.rule_input.focus_handle(cx).focus(window, cx);
            cx.notify();
            return;
        }
        let url = self.url_input.read(cx).value().trim().to_owned();
        let action = FilterAction::ALL[self.action.min(FilterAction::ALL.len() - 1)];
        let mut args = json!({"rule": rule, "action": action.as_str()});
        if !url.is_empty() {
            args["url"] = json!(url);
        }
        self.filter_error = None;
        self.filters_mutate = Some(shared::request(
            window,
            cx,
            true,
            "scan.filter_add",
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.filters_mutate = None;
                match result {
                    Ok(_) => {
                        fill(&view.rule_input, "", window, cx);
                        fill(&view.url_input, "", window, cx);
                        view.refresh(window, cx);
                    }
                    Err(e) => {
                        view.filter_error = Some(e);
                        cx.notify();
                    }
                }
            },
        ));
        cx.notify();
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
                        action_label(&f.action),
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
        let copy_id = id.clone();
        let filter_id = id.clone();
        let mut references = v_flex().gap_1();
        for (i, url) in r.references.iter().enumerate() {
            let copy_url = url.clone();
            references = references.child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(div().flex_1().min_w_0().truncate().child(url.clone()))
                    .child(
                        Button::new(("issue-def-ref-copy", i))
                            .ghost()
                            .xsmall()
                            .icon(IconName::Copy)
                            .tooltip("Copy reference URL")
                            .accessibility_label("Copy reference URL")
                            .on_click(move |_, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(copy_url.clone()))
                            }),
                    ),
            );
        }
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
                            .flex_wrap()
                            .gap_2()
                            .child(widgets::heading(r.name.clone(), cx))
                            .child(div().flex_1())
                            .child(
                                widgets::button("issue-def-copy-id", "Copy ID", cx)
                                    .ghost()
                                    .on_click(move |_, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            copy_id.clone(),
                                        ))
                                    }),
                            )
                            .child(
                                widgets::button("issue-def-filter", "Add filter…", cx)
                                    .ghost()
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        view.prefill_filter(&filter_id, window, cx)
                                    })),
                            )
                            .child(
                                widgets::button(
                                    "issue-def-toggle",
                                    if disabled { "Enable" } else { "Disable" },
                                    cx,
                                )
                                .ghost()
                                .disabled(self.rules_mutate.is_some())
                                .when(self.rules_mutate.is_some(), |b| {
                                    b.tooltip("Updating rule policy…")
                                })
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
                        el.child(
                            v_flex()
                                .gap_1()
                                .child(div().text_color(t.muted_foreground).child("References"))
                                .child(references),
                        )
                    })
                    .when(r.kind == "active", |el| {
                        el.when(!r.scope.is_empty(), |el| {
                            el.child(section("Scope", r.scope.clone()))
                        })
                        .when(!r.rules.is_empty(), |el| {
                            el.child(section("Files rules", r.rules.join(", ")))
                        })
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
        if !self.loaded && !self.loading_scheduled {
            self.loading_scheduled = true;
            let weak = cx.weak_entity();
            window.defer(cx, move |window, cx| {
                let _ = weak.update(cx, |v, cx| {
                    v.loading_scheduled = false;
                    if !v.loaded {
                        v.refresh(window, cx);
                    }
                });
            });
        }
        let t = cx.theme();
        let height = window.viewport_size().height;
        let width = window.viewport_size().width;
        let refreshing = self.rules_task.is_some() || self.filters_task.is_some();
        let filter_busy = self.filters_mutate.is_some();
        let shown_rules = self.table.read(cx).delegate().rows_count(cx);
        let rules_filtered = !self.search.read(cx).value().trim().is_empty()
            || self.kind != 0
            || self.severity != 0
            || self.enabled != 0;
        let rules_count = if rules_filtered {
            format!("{shown_rules} of {} rules", self.rules.len())
        } else {
            format!("{} rules", self.rules.len())
        };
        let rules_body = if self.rules.is_empty() {
            if self.rules_task.is_some() || !self.loaded {
                widgets::empty(
                    "Loading issue definitions…",
                    "Reading passive rules and active checks from kaged.",
                    cx,
                )
                .into_any_element()
            } else {
                widgets::empty(
                    "No issue definitions loaded",
                    "Connect to kaged and refresh to inspect scanner rules and active checks.",
                    cx,
                )
                .child(
                    widgets::button("issue-def-retry", "Refresh", cx)
                        .ghost()
                        .disabled(refreshing)
                        .on_click(cx.listener(|view, _, window, cx| view.refresh(window, cx))),
                )
                .into_any_element()
            }
        } else if shown_rules == 0 {
            widgets::empty(
                "No matching rules",
                "Adjust the search query, kind, severity, or state filters.",
                cx,
            )
            .child(
                widgets::button("issue-def-clear-filters", "Clear filters", cx)
                    .ghost()
                    .on_click(cx.listener(|view, _, window, cx| {
                        fill(&view.search, "", window, cx);
                        view.kind = 0;
                        view.severity = 0;
                        view.enabled = 0;
                        view.rebuild(cx);
                    })),
            )
            .into_any_element()
        } else {
            grid::table(&self.table, cx)
                .accessibility_label("Issue definitions")
                .into_any_element()
        };
        let rules = v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .flex_wrap()
                    .py_1()
                    .child(
                        div().w(px(240.)).child(
                            widgets::input(&self.search, "Search ID, name, check rule or CWE", cx)
                                .cleanable(true),
                        ),
                    )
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
                    .when_some(policy_summary(&self.policy_meta), |el, s| {
                        el.child(widgets::label(s, cx))
                    })
                    .child(widgets::label(rules_count, cx))
                    .child(
                        widgets::button(
                            "issue-def-refresh",
                            if refreshing {
                                "Refreshing…"
                            } else {
                                "Refresh"
                            },
                            cx,
                        )
                        .ghost()
                        .disabled(refreshing)
                        .when(refreshing, |b| b.tooltip("Loading rules and filters…"))
                        .on_click(cx.listener(|view, _, window, cx| view.refresh(window, cx))),
                    ),
            )
            .when_some(self.notice.clone(), |el, n| {
                el.child(
                    h_flex()
                        .flex_none()
                        .gap_2()
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(widgets::banner(n, t.warning)),
                        )
                        .child(
                            widgets::button("issue-def-notice-dismiss", "Dismiss", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.notice = None;
                                    cx.notify();
                                })),
                        ),
                )
            })
            .when_some(self.error.clone(), |el, e| {
                el.child(
                    h_flex()
                        .flex_none()
                        .gap_2()
                        .items_center()
                        .child(div().flex_1().min_w_0().child(widgets::banner(e, t.danger)))
                        .child(
                            widgets::button("issue-def-error-retry", "Retry", cx)
                                .ghost()
                                .disabled(refreshing)
                                .on_click(
                                    cx.listener(|view, _, window, cx| view.refresh(window, cx)),
                                ),
                        ),
                )
            })
            .child(
                div().flex_1().min_h_0().overflow_hidden().child(
                    h_resizable("issue-defs-split")
                        .child(resizable_panel().size(width * 0.5).child(rules_body))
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
        let selected_filter_key = self.selected_filter;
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
                        "Filters are checked in order; the first match wins. Agent-filed issues are filtered too.",
                    ))
                    .child(div().flex_1())
                    .child(
                        div().w(px(160.)).child(
                            widgets::input(&self.rule_input, "Rule", cx).cleanable(true),
                        ),
                    )
                    .child(widgets::choice(
                        "issue-filter-action",
                        &ACTION_LABELS,
                        self.action,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.action = i;
                            cx.notify();
                        },
                    ))
                    .child(div().w(px(240.)).child(
                        widgets::input(&self.url_input, "URL regex", cx).cleanable(true),
                    ))
                    .child(
                        widgets::button("issue-filter-add", "Add filter", cx)
                            .disabled(filter_busy)
                            .when(filter_busy, |b| b.tooltip("Saving filter…"))
                            .on_click(
                                cx.listener(|view, _, window, cx| view.add_filter(window, cx)),
                            ),
                    )
                    .when_some(selected_filter_key, |el, key| {
                        el.child(
                            widgets::button("issue-filter-remove", "Remove…", cx)
                                .danger()
                                .disabled(filter_busy)
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    view.ask_remove_filter(key, cx)
                                })),
                        )
                    }),
            )
            .when_some(self.confirm_remove_filter.as_ref(), |el, confirm| {
                let index = confirm.index;
                let text = format!(
                    "Remove alert filter #{index} ({} → {})?",
                    confirm.rule,
                    action_label(&confirm.action)
                );
                el.child(
                    h_flex()
                        .flex_none()
                        .mx_2()
                        .my_1()
                        .px_3()
                        .py_1()
                        .gap_2()
                        .rounded(t.radius)
                        .border_1()
                        .border_color(t.danger.alpha(0.5))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(text),
                        )
                        .child(
                            widgets::button("issue-filter-rm-cancel", "Cancel", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.confirm_remove_filter = None;
                                    cx.notify();
                                })),
                        )
                        .child(
                            widgets::button("issue-filter-rm-confirm", "Remove", cx)
                                .danger()
                                .disabled(filter_busy)
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.remove_filter(index, window, cx)
                                })),
                        ),
                )
            })
            .when_some(self.filter_error.clone(), |el, e| {
                el.child(
                    h_flex()
                        .flex_none()
                        .gap_2()
                        .items_center()
                        .child(div().flex_1().min_w_0().child(widgets::banner(e, t.danger)))
                        .child(
                            widgets::button("issue-filter-error-dismiss", "Dismiss", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.filter_error = None;
                                    cx.notify();
                                })),
                        ),
                )
            })
            .child(div().flex_1().min_h_0().child(if self.filters.is_empty() {
                let mut empty = widgets::empty(
                    "No alert filters",
                    "Drop findings, or change their severity, by rule and URL.",
                    cx,
                );
                if let Some(id) = self.selected.clone() {
                    empty = empty.child(
                        widgets::button("issue-filter-empty-prefill", "Filter selected rule…", cx)
                            .ghost()
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.prefill_filter(&id, window, cx)
                            })),
                    );
                }
                empty.into_any_element()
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
        assert_eq!(rule_rows(&items, "cwe 693", 0, 0, 0), [0]);
        assert_eq!(rule_rows(&items, "798", 0, 0, 0), [1]);
        assert_eq!(rule_rows(&items, "SQL", 0, 0, 0), [2]);
        assert_eq!(rule_rows(&items, "sqli-error", 0, 0, 0), [2]);
    }

    #[test]
    fn policy_summary_and_action_labels() {
        assert_eq!(policy_summary(&FilterMeta::default()), None);
        let meta = FilterMeta {
            strength: "high".into(),
            threshold: "firm".into(),
            disabled: vec!["a".into(), "b".into()],
        };
        assert_eq!(
            policy_summary(&meta).as_deref(),
            Some("Policy: strength high · threshold firm · 2 disabled")
        );
        assert_eq!(action_label("drop"), "Drop");
        assert_eq!(action_label("CRITICAL"), "Critical");
        assert_eq!(action_label("custom"), "custom");
        assert_eq!(FilterAction::ALL.len(), ACTION_LABELS.len());
    }
}

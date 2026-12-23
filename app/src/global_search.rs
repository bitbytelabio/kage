//! Global search (⌘⇧F): recorded exchanges (`history.search`), issues, Organizer items and
//! exchange notes in one list.

use std::rc::Rc;

use gpui::{
    component::{
        ActiveTheme, Disableable, Sizable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex,
        input::{InputEvent, InputState},
        v_flex,
    },
    prelude::*,
    *,
};
use kage_query::Sides;
use kage_scope::{HostVerdict, ScopeFile, ScopeRules};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    field, fill,
    live::{Issue, ScopeInfo},
    preferences::Tool,
    shared::{self, Debounce, Handoff, ToolEvent},
    versions, widgets,
};

const SIDES: [&str; 3] = ["Any", "Request", "Response"];
const SIDE_ARGS: [&str; 3] = ["any", "req", "resp"];
const SCOPES: [&str; 2] = ["All", "In-scope"];
/// Rows one section lists (exchanges page through `Load more`).
const LIMIT: usize = 200;

/// A `history.search` / `history.ls` row.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Hit {
    id: String,
    m: String,
    url: String,
    s: i64,
    snip: String,
    note: String,
    edited: Sides,
    dropped: Sides,
}

#[derive(Deserialize)]
struct HitPage {
    items: Vec<Hit>,
    #[serde(default)]
    meta: Value,
}

/// An `organizer.ls` item.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct OrgItem {
    id: i64,
    x: String,
    url: String,
    note: String,
    tags: Vec<String>,
    status: String,
}

#[derive(Deserialize)]
struct OrgPage {
    items: Vec<OrgItem>,
}

/// What the Desktop does for a picked row besides `ToolEvent`s.
pub(super) enum SearchEvent {
    OpenIssue(i64),
    ShowOrganizer,
}

/// Case-insensitive literal substring or regex matcher shared across local sections.
enum TextMatch {
    Sub(String),
    Regex(Regex),
}

impl TextMatch {
    fn build(text: &str, regex: bool) -> Result<Self, String> {
        if regex {
            RegexBuilder::new(text)
                .case_insensitive(true)
                .build()
                .map(Self::Regex)
                .map_err(|e| format!("Invalid regex: {e}"))
        } else {
            Ok(Self::Sub(text.to_lowercase()))
        }
    }

    fn any<'a>(&self, fields: impl IntoIterator<Item = &'a str>) -> bool {
        match self {
            Self::Sub(needle) => fields
                .into_iter()
                .any(|f| f.to_lowercase().contains(needle)),
            Self::Regex(re) => fields.into_iter().any(|f| re.is_match(f)),
        }
    }
}

/// Builds the `history.ls` arguments for the Notes section (`note_contains` or `note_regex`).
fn note_args(text: &str, regex: bool, in_scope: bool) -> Value {
    let mut args = json!({
        "scope": if in_scope { "in" } else { "all" },
        "limit": LIMIT,
    });
    if regex {
        args["note_regex"] = json!(text);
    } else {
        args["note_contains"] = json!(text);
    }
    args
}

/// The issues whose title, host, rule or CWE match `matcher` (and are in `scope` when set).
fn matching_issues<'a>(
    issues: &'a [Issue],
    matcher: &TextMatch,
    scope: Option<&ScopeRules>,
) -> Vec<&'a Issue> {
    let scope = scope.filter(|r| r.has_includes());
    issues
        .iter()
        .filter(|i| {
            scope.is_none_or(|r| r.host_verdict(&i.host) != HostVerdict::Out)
                && matcher.any([
                    i.title.as_str(),
                    i.host.as_str(),
                    i.rule.as_str(),
                    i.cwe.as_deref().unwrap_or_default(),
                ])
        })
        .take(LIMIT)
        .collect()
}

/// The Organizer items whose URL, note or tags match `matcher` (and are in `scope` when set).
fn matching_items<'a>(
    items: &'a [OrgItem],
    matcher: &TextMatch,
    scope: Option<&ScopeRules>,
) -> Vec<&'a OrgItem> {
    let scope = scope.filter(|r| r.has_includes());
    items
        .iter()
        .filter(|i| {
            scope.is_none_or(|r| r.url_in(&i.url))
                && matcher.any(
                    [i.url.as_str(), i.note.as_str()]
                        .into_iter()
                        .chain(i.tags.iter().map(String::as_str)),
                )
        })
        .take(LIMIT)
        .collect()
}

pub(super) struct GlobalSearch {
    query: Entity<InputState>,
    regex: bool,
    side: usize,
    in_scope: bool,
    scope: Option<Rc<ScopeRules>>,
    issues: Vec<Issue>,
    /// The text the results are for, and its compiled matcher.
    searched: String,
    matcher: Option<TextMatch>,
    exchanges: Vec<Hit>,
    next: Option<String>,
    items: Vec<OrgItem>,
    notes: Vec<Hit>,
    error: Option<String>,
    debounce: Debounce,
    exchange_task: Option<Task<()>>,
    item_task: Option<Task<()>>,
    note_task: Option<Task<()>>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for GlobalSearch {}
impl EventEmitter<SearchEvent> for GlobalSearch {}

impl GlobalSearch {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let query = field("Search exchanges, issues, Organizer and notes", window, cx);
        let subscriptions = vec![cx.subscribe_in(
            &query,
            window,
            |view, _, e: &InputEvent, window, cx| match e {
                InputEvent::PressEnter { .. } => view.search(window, cx),
                InputEvent::Change => view.debounce.schedule(
                    window,
                    cx,
                    400,
                    |view: &mut Self, window, cx| view.search(window, cx),
                ),
                _ => {}
            },
        )];
        Self {
            query,
            regex: false,
            side: 0,
            in_scope: false,
            scope: None,
            issues: Vec::new(),
            searched: String::new(),
            matcher: None,
            exchanges: Vec::new(),
            next: None,
            items: Vec::new(),
            notes: Vec::new(),
            error: None,
            debounce: Debounce::default(),
            exchange_task: None,
            item_task: None,
            note_task: None,
            _subscriptions: subscriptions,
        }
    }

    /// Forgets the previous project's query and results.
    pub(super) fn clear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        fill(&self.query, "", window, cx);
        self.scope = None;
        self.issues.clear();
        self.searched.clear();
        self.matcher = None;
        self.exchanges.clear();
        self.next = None;
        self.items.clear();
        self.notes.clear();
        self.error = None;
        self.debounce.cancel();
        self.exchange_task = None;
        self.item_task = None;
        self.note_task = None;
        cx.notify();
    }

    fn parse_scope(scope: &ScopeInfo) -> Option<Rc<ScopeRules>> {
        ScopeRules::parse(&ScopeFile {
            include: scope.include.clone(),
            exclude: scope.exclude.clone(),
            ..ScopeFile::default()
        })
        .ok()
        .map(Rc::new)
    }

    /// Updates the compiled scope rules used by In-scope filtering.
    pub(super) fn set_scope(&mut self, scope: &ScopeInfo, cx: &mut Context<Self>) {
        self.scope = Self::parse_scope(scope);
        cx.notify();
    }

    /// Opens with the current issue list and scope, the query focused.
    pub(super) fn open(
        &mut self,
        issues: Vec<Issue>,
        scope: Option<&ScopeInfo>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.issues = issues;
        self.scope = scope.and_then(Self::parse_scope);
        self.query.update(cx, |q, cx| q.focus(window, cx));
        cx.notify();
    }

    fn search_args(&self, text: &str, cursor: Option<&str>) -> Value {
        let mut args = json!({
            "in": SIDE_ARGS[self.side],
            "scope": if self.in_scope { "in" } else { "all" },
            "limit": LIMIT,
        });
        if self.regex {
            args["regex"] = json!(text);
        } else {
            args["text"] = json!(text);
        }
        if let Some(c) = cursor {
            args["cursor"] = json!(c);
        }
        args
    }

    fn search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.debounce.cancel();
        let text = self.query.read(cx).value().trim().to_owned();
        self.searched = text.clone();
        self.matcher = None;
        self.exchanges.clear();
        self.notes.clear();
        self.items.clear();
        self.next = None;
        self.error = None;
        if text.is_empty() {
            self.exchange_task = None;
            self.item_task = None;
            self.note_task = None;
            cx.notify();
            return;
        }
        match TextMatch::build(&text, self.regex) {
            Ok(m) => self.matcher = Some(m),
            Err(e) => {
                self.exchange_task = None;
                self.item_task = None;
                self.note_task = None;
                self.error = Some(e);
                cx.notify();
                return;
            }
        }
        if self.regex || text.chars().count() >= 3 {
            self.load_exchanges(None, window, cx);
        } else {
            // A reply still in flight would fill the list under the error.
            self.exchange_task = None;
            self.error = Some("Exchanges: type at least 3 characters (or use Regex)".into());
        }
        let wanted = text.clone();
        self.item_task = Some(shared::request(
            window,
            cx,
            false,
            "organizer.ls",
            json!({"limit": 5000}),
            move |view: &mut Self, result: Result<OrgPage, String>, _, cx| {
                view.item_task = None;
                if view.searched != wanted {
                    return;
                }
                match result {
                    Ok(page) => view.items = page.items,
                    Err(e) => view.error = Some(format!("Organizer: {e}")),
                }
                cx.notify();
            },
        ));
        let wanted = text.clone();
        let notes_args = note_args(&text, self.regex, self.in_scope);
        self.note_task = Some(shared::request(
            window,
            cx,
            false,
            "history.ls",
            notes_args,
            move |view: &mut Self, result: Result<HitPage, String>, _, cx| {
                view.note_task = None;
                if view.searched != wanted {
                    return;
                }
                match result {
                    Ok(page) => view.notes = page.items,
                    Err(e) => view.error = Some(format!("Notes: {e}")),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn load_exchanges(
        &mut self,
        cursor: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let wanted = self.searched.clone();
        let args = self.search_args(&wanted, cursor.as_deref());
        self.exchange_task = Some(shared::request(
            window,
            cx,
            false,
            "history.search",
            args,
            move |view: &mut Self, result: Result<HitPage, String>, _, cx| {
                view.exchange_task = None;
                if view.searched != wanted {
                    return;
                }
                match result {
                    Ok(page) => {
                        view.exchanges.extend(page.items);
                        view.next = page.meta["next"].as_str().map(str::to_owned);
                    }
                    Err(e) => view.error = Some(format!("Exchanges: {e}")),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn set_option(
        &mut self,
        f: impl FnOnce(&mut Self),
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        f(self);
        self.search(window, cx);
    }

    fn hit_row(
        &self,
        key: &'static str,
        i: usize,
        hit: &Hit,
        detail: String,
        cx: &Context<Self>,
    ) -> Div {
        let muted = cx.theme().muted_foreground;
        let id = hit.id.clone();
        let (rid, rurl) = (hit.id.clone(), hit.url.clone());
        h_flex()
            .gap_2()
            .px_2()
            .py_1()
            .min_w_0()
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .child(div().truncate().child(format!(
                        "{} {} {} {}",
                        hit.m,
                        hit.url,
                        if hit.s > 0 {
                            hit.s.to_string()
                        } else {
                            String::new()
                        },
                        versions::mark(hit.edited, hit.dropped)
                    )))
                    .when(!detail.is_empty(), |el| {
                        el.child(div().truncate().text_color(muted).child(detail))
                    }),
            )
            .child(
                widgets::button(
                    ElementId::Name(format!("gs-{key}-rep-{i}").into()),
                    "Open in Repeater",
                    cx,
                )
                .ghost()
                .xsmall()
                .on_click(cx.listener(move |_, _, _, cx| {
                    cx.emit(ToolEvent::SendTo(
                        Tool::Repeater,
                        Handoff::Exchange {
                            id: rid.clone(),
                            url: rurl.clone(),
                        },
                    ))
                })),
            )
            .child(
                widgets::button(
                    ElementId::Name(format!("gs-{key}-proxy-{i}").into()),
                    "Show in Proxy",
                    cx,
                )
                .ghost()
                .xsmall()
                .on_click(
                    cx.listener(move |_, _, _, cx| cx.emit(ToolEvent::RevealExchange(id.clone()))),
                ),
            )
    }

    fn section(title: String, busy: bool, rows: Vec<AnyElement>, cx: &Context<Self>) -> Div {
        v_flex()
            .gap_1()
            .child(
                h_flex()
                    .gap_2()
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(title))
                    .when(busy, |el| el.child(widgets::label("Searching…", cx))),
            )
            .children(rows)
    }
}

impl Render for GlobalSearch {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let text = self.searched.clone();
        let searched = !text.is_empty();
        let scope = self.in_scope.then_some(self.scope.as_deref()).flatten();
        let exchanges: Vec<AnyElement> = self
            .exchanges
            .iter()
            .enumerate()
            .map(|(i, h)| {
                self.hit_row("x", i, h, h.snip.clone(), cx)
                    .into_any_element()
            })
            .collect();
        let issues: Vec<AnyElement> = match &self.matcher {
            Some(matcher) if searched => matching_issues(&self.issues, matcher, scope)
                .into_iter()
                .map(|issue| {
                    let id = issue.id;
                    h_flex()
                        .id(("gs-issue", id as u64))
                        .gap_2()
                        .px_2()
                        .py_1()
                        .cursor_pointer()
                        .hover(|s| s.bg(cx.theme().list_hover))
                        .child(div().w(px(70.)).child(issue.sev.clone()))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .child(issue.title.clone()),
                        )
                        .child(widgets::label(issue.host.clone(), cx))
                        .on_click(
                            cx.listener(move |_, _, _, cx| cx.emit(SearchEvent::OpenIssue(id))),
                        )
                        .into_any_element()
                })
                .collect(),
            _ => Vec::new(),
        };
        let items: Vec<AnyElement> = match &self.matcher {
            Some(matcher) if searched => matching_items(&self.items, matcher, scope)
                .into_iter()
                .map(|item| {
                    let tags = item.tags.join(", ");
                    h_flex()
                        .id(("gs-item", item.id as u64))
                        .gap_2()
                        .px_2()
                        .py_1()
                        .cursor_pointer()
                        .hover(|s| s.bg(cx.theme().list_hover))
                        .child(div().w(px(90.)).child(item.status.clone()))
                        .child(div().flex_1().min_w_0().truncate().child(item.url.clone()))
                        .child(widgets::label(
                            [item.note.as_str(), tags.as_str()]
                                .into_iter()
                                .filter(|s| !s.is_empty())
                                .collect::<Vec<_>>()
                                .join(" · "),
                            cx,
                        ))
                        .on_click(cx.listener(|_, _, _, cx| cx.emit(SearchEvent::ShowOrganizer)))
                        .into_any_element()
                })
                .collect(),
            _ => Vec::new(),
        };
        let notes: Vec<AnyElement> = self
            .notes
            .iter()
            .enumerate()
            .map(|(i, h)| {
                self.hit_row("n", i, h, h.note.clone(), cx)
                    .into_any_element()
            })
            .collect();
        let (n_x, n_i, n_o, n_n) = (exchanges.len(), issues.len(), items.len(), notes.len());
        v_flex()
            .size_full()
            .p_4()
            .gap_3()
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        div().flex_1().child(
                            widgets::input(&self.query, "Global search", cx).cleanable(true),
                        ),
                    )
                    .child(
                        Checkbox::new("gs-regex")
                            .label("Regex")
                            .checked(self.regex)
                            .on_click(cx.listener(|view, on: &bool, window, cx| {
                                let on = *on;
                                view.set_option(|v| v.regex = on, window, cx)
                            })),
                    )
                    .child(widgets::label("In:", cx))
                    .child(widgets::choice(
                        "gs-side",
                        &SIDES,
                        self.side,
                        cx,
                        |view, i, window, cx| view.set_option(|v| v.side = i, window, cx),
                    ))
                    .child(widgets::label("Scope:", cx))
                    .child(widgets::choice(
                        "gs-scope",
                        &SCOPES,
                        usize::from(self.in_scope),
                        cx,
                        |view, i, window, cx| view.set_option(|v| v.in_scope = i == 1, window, cx),
                    )),
            )
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.warning))
            })
            .child(
                div()
                    .id("gs-results")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(
                        v_flex()
                            .gap_4()
                            .when(!searched, |el| {
                                el.child(widgets::label(
                                    "Type to search; Enter searches at once.",
                                    cx,
                                ))
                            })
                            .when(searched, |el| {
                                el.child(Self::section(
                                    format!("Exchanges ({n_x})"),
                                    self.exchange_task.is_some(),
                                    exchanges,
                                    cx,
                                ))
                                .when(self.next.is_some(), |el| {
                                    el.child(
                                        h_flex().child(
                                            widgets::button("gs-more", "Load more", cx)
                                                .ghost()
                                                .disabled(self.exchange_task.is_some())
                                                .on_click(cx.listener(|view, _, window, cx| {
                                                    let next = view.next.clone();
                                                    view.load_exchanges(next, window, cx)
                                                })),
                                        ),
                                    )
                                })
                                .child(Self::section(format!("Issues ({n_i})"), false, issues, cx))
                                .child(Self::section(
                                    format!("Organizer ({n_o})"),
                                    self.item_task.is_some(),
                                    items,
                                    cx,
                                ))
                                .child(Self::section(
                                    format!("Notes ({n_n})"),
                                    self.note_task.is_some(),
                                    notes,
                                    cx,
                                ))
                            }),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn local_sections_match_case_insensitively() {
        let issues = vec![
            Issue {
                id: 1,
                title: "Reflected XSS".into(),
                host: "a.test".into(),
                ..Issue::default()
            },
            Issue {
                id: 2,
                title: "Open redirect".into(),
                host: "b.test".into(),
                cwe: Some("CWE-601".into()),
                ..Issue::default()
            },
        ];
        let ids = |text| -> Vec<i64> {
            let m = TextMatch::build(text, false).unwrap();
            matching_issues(&issues, &m, None)
                .iter()
                .map(|i| i.id)
                .collect()
        };
        assert_eq!(ids("xss"), [1]);
        assert_eq!(ids("cwe-601"), [2]);
        assert_eq!(ids(".TEST"), [1, 2]);
        let items = vec![
            OrgItem {
                id: 7,
                url: "https://a.test/login".into(),
                tags: vec!["Auth".into()],
                ..OrgItem::default()
            },
            OrgItem {
                id: 8,
                url: "https://b.test/user_42".into(),
                note: "user_42 auth".into(),
                ..OrgItem::default()
            },
        ];
        assert_eq!(
            matching_items(&items, &TextMatch::build("auth", false).unwrap(), None).len(),
            2
        );
        assert!(matching_items(&items, &TextMatch::build("nope", false).unwrap(), None).is_empty());

        // Regex + In-scope filtering on Issues and Organizer items.
        let rules = ScopeRules::parse(&ScopeFile {
            include: vec!["a.test".into()],
            ..ScopeFile::default()
        })
        .unwrap();
        let re_test = TextMatch::build(r"\.test$", true).unwrap();
        assert_eq!(
            matching_issues(&issues, &re_test, Some(&rules))
                .iter()
                .map(|i| i.id)
                .collect::<Vec<_>>(),
            [1]
        );
        let re_user = TextMatch::build("user_[0-9]+", true).unwrap();
        assert_eq!(matching_items(&items, &re_user, None).len(), 1);
        assert!(matching_items(&items, &re_user, Some(&rules)).is_empty());
        assert!(TextMatch::build("[unclosed", true).is_err());

        // Notes RPC arguments use note_contains / note_regex without Debug escaping.
        assert_eq!(
            note_args(r#"C:\temp "tok""#, false, true),
            json!({"scope": "in", "limit": LIMIT, "note_contains": r#"C:\temp "tok""#})
        );
        assert_eq!(
            note_args("user_[0-9]+", true, false),
            json!({"scope": "all", "limit": LIMIT, "note_regex": "user_[0-9]+"})
        );
    }
}

//! Find & Replace over a message editor: literal search through the editor's own engine
//! (every match highlighted), or a regex with captures in the replacement.

use std::ops::Range;

use gpui::{
    component::{
        ActiveTheme, IconName, Sizable,
        button::{Button, ButtonVariants},
        h_flex,
        input::{EditorState, InputEvent, InputState},
        v_flex,
    },
    prelude::*,
    *,
};
use regex::{Regex, RegexBuilder};

use super::{message::CloseFind, widgets};

/// Regex matches listed at most.
const REGEX_MATCHES: usize = 10_000;

/// The bar asks to close (Escape, the close button).
pub(super) struct FindClosed;

pub(super) struct FindBar {
    query: Entity<InputState>,
    replacement: Entity<InputState>,
    regex: bool,
    case: bool,
    target: Entity<EditorState>,
    editable: bool,
    /// Regex mode: the matches in the target, and the one selected.
    matches: Vec<Range<usize>>,
    current: Option<usize>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
    target_subscription: Subscription,
}

impl EventEmitter<FindClosed> for FindBar {}

/// The non-empty matches of `pattern` in `text` (at most `REGEX_MATCHES`), or the pattern's
/// error.
pub(super) fn regex_matches(
    text: &str,
    pattern: &str,
    case: bool,
) -> Result<Vec<Range<usize>>, String> {
    if pattern.is_empty() {
        return Ok(Vec::new());
    }
    let re = compile(pattern, case)?;
    Ok(re
        .find_iter(text)
        .filter(|m| !m.range().is_empty())
        .take(REGEX_MATCHES)
        .map(|m| m.range())
        .collect())
}

fn compile(pattern: &str, case: bool) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .case_insensitive(!case)
        .build()
        .map_err(|e| e.to_string())
}

fn watch_target(
    target: &Entity<EditorState>,
    window: &mut Window,
    cx: &mut Context<FindBar>,
) -> Subscription {
    cx.subscribe_in(target, window, |bar, _, e: &InputEvent, window, cx| {
        if matches!(e, InputEvent::Change) {
            bar.refresh(window, cx);
        }
    })
}

impl FindBar {
    pub(super) fn new(
        target: Entity<EditorState>,
        editable: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let query = cx.new(|cx| InputState::new(window, cx).placeholder("Find"));
        let replacement = cx.new(|cx| InputState::new(window, cx).placeholder("Replace"));
        let subscriptions = vec![cx.subscribe_in(
            &query,
            window,
            |bar, _, e: &InputEvent, window, cx| match e {
                InputEvent::Change => bar.refresh(window, cx),
                InputEvent::PressEnter { shift, .. } => bar.step(!*shift, window, cx),
                _ => (),
            },
        )];
        let target_subscription = watch_target(&target, window, cx);
        Self {
            query,
            replacement,
            regex: false,
            case: false,
            target,
            editable,
            matches: Vec::new(),
            current: None,
            error: None,
            _subscriptions: subscriptions,
            target_subscription,
        }
    }

    /// Searches `target` (Raw editor or preview) from now on.
    pub(super) fn set_target(
        &mut self,
        target: Entity<EditorState>,
        editable: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if target == self.target {
            return;
        }
        self.target.update(cx, |e, cx| e.close_search(cx));
        self.target_subscription = watch_target(&target, window, cx);
        self.target = target;
        self.editable = editable;
        self.current = None;
        self.refresh(window, cx);
    }

    /// Focuses the query, seeded with the target's selection when it has one.
    pub(super) fn focus(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let selected = self.target.read(cx).selected_value();
        if !selected.is_empty() && !selected.contains('\n') {
            self.query
                .update(cx, |q, cx| q.set_value(selected, window, cx));
        }
        self.query.update(cx, |q, cx| q.focus(window, cx));
        self.refresh(window, cx);
    }

    /// Searches for `q` literally, ignoring case.
    pub(super) fn set_query(&mut self, q: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.case = false;
        self.query
            .update(cx, |input, cx| input.set_value(q.to_owned(), window, cx));
        // `set_regex` refreshes with the new query.
        self.set_regex(false, window, cx);
    }

    /// The target's text was replaced without an edit event (`set_value`).
    pub(super) fn target_replaced(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.current = None;
        self.refresh(window, cx);
    }

    /// Ends the search: no highlights remain.
    pub(super) fn close(&mut self, cx: &mut Context<Self>) {
        self.target.update(cx, |e, cx| e.close_search(cx));
    }

    fn query_text(&self, cx: &App) -> String {
        self.query.read(cx).value().to_string()
    }

    /// Recomputes the matches for the query, mode and target text.
    fn refresh(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        let query = self.query_text(cx);
        self.error = None;
        if self.regex {
            let text = self.target.read(cx).value();
            match regex_matches(&text, &query, self.case) {
                Ok(matches) => self.matches = matches,
                Err(e) => {
                    self.matches.clear();
                    self.error = Some(e);
                }
            }
            self.current = self
                .current
                .filter(|&c| c < self.matches.len())
                .or((!self.matches.is_empty()).then_some(0));
        } else {
            let case = self.case;
            self.target
                .update(cx, |e, cx| e.set_search_query(query, !case, cx));
        }
        cx.notify();
    }

    /// Moves to the next (`forward`) or previous match.
    fn step(&mut self, forward: bool, _: &mut Window, cx: &mut Context<Self>) {
        if self.regex {
            let n = self.matches.len();
            if n == 0 {
                return;
            }
            let at = match (self.current, forward) {
                (None, _) => 0,
                (Some(c), true) => (c + 1) % n,
                (Some(c), false) => (c + n - 1) % n,
            };
            self.current = Some(at);
            let range = self.matches[at].clone();
            self.target
                .update(cx, |e, cx| e.set_selected_range(range, cx));
        } else {
            self.target.update(cx, |e, cx| {
                if forward {
                    e.next_search_match(cx);
                } else {
                    e.previous_search_match(cx);
                }
            });
        }
        cx.notify();
    }

    fn replace_one(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rep = self.replacement.read(cx).value().to_string();
        if !self.regex {
            self.target
                .update(cx, |e, cx| e.replace_current_search_match(&rep, window, cx));
            cx.notify();
            return;
        }
        let Some(range) = self.current.and_then(|c| self.matches.get(c)).cloned() else {
            return;
        };
        let Ok(re) = compile(&self.query_text(cx), self.case) else {
            return;
        };
        let text = self.target.read(cx).value();
        // The match again, anchored where it was, for its captures.
        let Some(caps) = re
            .captures_at(&text, range.start)
            .filter(|c| c.get(0).is_some_and(|m| m.range() == range))
        else {
            self.refresh(window, cx);
            return;
        };
        let mut expanded = String::new();
        caps.expand(&rep, &mut expanded);
        self.target.update(cx, |e, cx| {
            e.set_selected_range(range, cx);
            e.replace(expanded, window, cx);
        });
        self.refresh(window, cx);
    }

    fn replace_all(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rep = self.replacement.read(cx).value().to_string();
        if !self.regex {
            self.target
                .update(cx, |e, cx| e.replace_all_search_matches(&rep, window, cx));
            cx.notify();
            return;
        }
        let Ok(re) = compile(&self.query_text(cx), self.case) else {
            return;
        };
        let text = self.target.read(cx).value().to_string();
        let new = re.replace_all(&text, rep.as_str()).into_owned();
        if new != text {
            self.target
                .update(cx, |e, cx| e.replace_all(new, window, cx));
        }
        self.current = None;
        self.refresh(window, cx);
    }

    fn set_regex(&mut self, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.regex = on;
        self.current = None;
        self.matches.clear();
        if on {
            self.target.update(cx, |e, cx| e.close_search(cx));
        }
        self.refresh(window, cx);
    }

    /// `i/N`, `No results`, or nothing without a query.
    fn count_label(&self, cx: &App) -> String {
        if self.query.read(cx).value().is_empty() {
            return String::new();
        }
        let (current, len) = if self.regex {
            (self.current, self.matches.len())
        } else {
            let matcher = &self.target.read(cx).search_session().matcher;
            (matcher.current(), matcher.len())
        };
        match (current, len) {
            (_, 0) => "No results".into(),
            (Some(c), n) => format!("{}/{n}", c + 1),
            (None, n) => format!("{n} found"),
        }
    }
}

impl Render for FindBar {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let icon_button = |id: &'static str, icon: IconName, label: &'static str| {
            Button::new(id)
                .ghost()
                .xsmall()
                .icon(icon)
                .accessibility_label(label)
                .tooltip(label)
        };
        v_flex()
            .flex_none()
            .key_context("KageFind")
            .on_action(cx.listener(|bar, _: &CloseFind, _, cx| {
                bar.close(cx);
                cx.emit(FindClosed);
            }))
            .px_3()
            .py_1()
            .gap_1()
            .border_b_1()
            .border_color(t.border)
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .w(px(220.))
                            .child(widgets::input(&self.query, "Find", cx)),
                    )
                    .child(
                        widgets::toggle("find-regex", self.regex, cx)
                            .label(".*")
                            .tooltip("Regex")
                            .on_click(cx.listener(|bar, on: &bool, window, cx| {
                                bar.set_regex(*on, window, cx)
                            })),
                    )
                    .child(
                        widgets::toggle("find-case", self.case, cx)
                            .icon(IconName::CaseSensitive)
                            .tooltip("Case sensitive")
                            .on_click(cx.listener(|bar, on: &bool, window, cx| {
                                bar.case = *on;
                                bar.refresh(window, cx)
                            })),
                    )
                    .child(widgets::label(self.count_label(cx), cx))
                    .child(
                        icon_button("find-prev", IconName::ChevronUp, "Previous match").on_click(
                            cx.listener(|bar, _, window, cx| bar.step(false, window, cx)),
                        ),
                    )
                    .child(
                        icon_button("find-next", IconName::ChevronDown, "Next match")
                            .on_click(cx.listener(|bar, _, window, cx| bar.step(true, window, cx))),
                    )
                    .child(div().flex_1())
                    .child(
                        icon_button("find-close", IconName::Close, "Close").on_click(cx.listener(
                            |bar, _, _, cx| {
                                bar.close(cx);
                                cx.emit(FindClosed);
                            },
                        )),
                    ),
            )
            .when(self.editable, |el| {
                el.child(
                    h_flex()
                        .gap_2()
                        .child(div().w(px(220.)).child(widgets::input(
                            &self.replacement,
                            "Replace",
                            cx,
                        )))
                        .child(
                            widgets::button("find-replace", "Replace", cx)
                                .ghost()
                                .on_click(
                                    cx.listener(|bar, _, window, cx| bar.replace_one(window, cx)),
                                ),
                        )
                        .child(
                            widgets::button("find-replace-all", "Replace all", cx)
                                .ghost()
                                .on_click(
                                    cx.listener(|bar, _, window, cx| bar.replace_all(window, cx)),
                                ),
                        ),
                )
            })
            .when_some(self.error.clone(), |el, e| {
                el.child(div().text_color(t.danger).child(e))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn regex_matching() {
        assert_eq!(
            regex_matches("a1 b22 c", r"\d+", false),
            Ok(vec![1..2, 4..6])
        );
        let exact: Vec<Range<usize>> = std::iter::once(3..5).collect();
        assert_eq!(regex_matches("Ab ab", "ab", true), Ok(exact));
        assert_eq!(regex_matches("Ab ab", "ab", false), Ok(vec![0..2, 3..5]));
        assert_eq!(regex_matches("abc", "x*", false), Ok(vec![]));
        assert_eq!(regex_matches("abc", "", false), Ok(vec![]));
        assert!(regex_matches("abc", "(", false).is_err());
        let many = "a".repeat(REGEX_MATCHES + 5);
        assert_eq!(
            regex_matches(&many, "a", false).map(|m| m.len()),
            Ok(REGEX_MATCHES)
        );
    }
}

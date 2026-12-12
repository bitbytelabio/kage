//! Find & Replace over a message editor: literal search through the editor's own engine
//! (every match highlighted), or a regex with captures in the replacement (matched off the UI
//! thread, every match filled).

use std::ops::Range;

use gpui::{
    component::{
        ActiveTheme, IconName, Sizable,
        button::{Button, ButtonVariants},
        h_flex,
        input::{
            EditorState, InputEvent, InputState, RangeDecoration, RangeDecorationCollection,
            RangeDecorationStyle,
        },
        v_flex,
    },
    prelude::*,
    *,
};
use regex::{Regex, RegexBuilder};

use super::{
    message::CloseFind,
    shared::{Debounce, Shared},
    widgets,
};

/// Regex matches listed and filled at most.
const REGEX_MATCHES: usize = 10_000;

/// The bar asks to close (Escape, the close button).
pub(super) struct FindClosed;

/// Regex matches: their ranges (at most `REGEX_MATCHES`) and whether there were more.
type Found = (Vec<Range<usize>>, bool);

pub(super) struct FindBar {
    query: Entity<InputState>,
    replacement: Entity<InputState>,
    regex: bool,
    case: bool,
    target: Entity<EditorState>,
    editable: bool,
    /// Regex mode: the matches in the target, whether there were more than listed, and the
    /// one selected.
    matches: Vec<Range<usize>>,
    truncated: bool,
    current: Option<usize>,
    /// The next regex results select the current match (the first when none is).
    reveal: bool,
    /// Regex mode: every match filled in the target.
    highlights: Option<RangeDecorationCollection>,
    /// The regex search running off the UI thread; replacing it drops a stale one.
    search: Option<Task<()>>,
    /// Throttles searching again while the target is edited.
    edit_debounce: Debounce,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
    target_subscription: Subscription,
}

impl EventEmitter<FindClosed> for FindBar {}

/// The non-empty matches of `pattern` in `text`, or the pattern's error.
pub(super) fn regex_matches(text: &str, pattern: &str, case: bool) -> Result<Found, String> {
    if pattern.is_empty() {
        return Ok((Vec::new(), false));
    }
    let re = compile(pattern, case)?;
    let mut matches: Vec<Range<usize>> = re
        .find_iter(text)
        .map(|m| m.range())
        .filter(|r| !r.is_empty())
        .take(REGEX_MATCHES + 1)
        .collect();
    let truncated = matches.len() > REGEX_MATCHES;
    matches.truncate(REGEX_MATCHES);
    Ok((matches, truncated))
}

/// `text` with every non-empty match of `re` replaced by `rep` (captures expanded); empty
/// matches are left alone, as the bar never lists them.
fn replace_matches(text: &str, re: &Regex, rep: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for caps in re.captures_iter(text) {
        let Some(m) = caps.get(0).filter(|m| !m.range().is_empty()) else {
            continue;
        };
        out.push_str(&text[copied..m.start()]);
        caps.expand(rep, &mut out);
        copied = m.end();
    }
    out.push_str(&text[copied..]);
    out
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
            // A search of the old text must not land: its ranges and its "select the first
            // match" would apply to the edited text under the user's cursor.
            bar.search = None;
            bar.reveal = false;
            bar.edit_debounce.schedule(window, cx, 150, FindBar::search);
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
            truncated: false,
            current: None,
            reveal: false,
            highlights: None,
            search: None,
            edit_debounce: Debounce::default(),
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
        self.clear_highlights(cx);
        self.target.update(cx, |e, cx| e.close_search(cx));
        self.target_subscription = watch_target(&target, window, cx);
        self.target = target;
        self.editable = editable;
        self.refresh(window, cx);
    }

    /// Focuses the query, seeded with the target's selection when it has one (not when that
    /// is the selected regex match).
    pub(super) fn focus(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let target = self.target.read(cx);
        let on_match = self.regex
            && self.current.and_then(|c| self.matches.get(c)) == Some(&target.selected_range());
        let selected = target.selected_value();
        let seeded = !on_match && !selected.is_empty() && !selected.contains('\n');
        if seeded {
            self.query
                .update(cx, |q, cx| q.set_value(selected, window, cx));
        }
        self.query.update(cx, |q, cx| q.focus(window, cx));
        if seeded {
            self.refresh(window, cx);
        } else {
            self.search(window, cx);
        }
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
        self.refresh(window, cx);
    }

    /// Ends the search: no highlights remain.
    pub(super) fn close(&mut self, cx: &mut Context<Self>) {
        self.search = None;
        self.edit_debounce.cancel();
        self.clear_highlights(cx);
        self.target.update(cx, |e, cx| e.close_search(cx));
    }

    fn query_text(&self, cx: &App) -> String {
        self.query.read(cx).value().to_string()
    }

    /// A new query, mode or target text: searches again and selects the first match.
    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.current = None;
        self.reveal = true;
        self.search(window, cx);
    }

    /// Recomputes the matches for the query, mode and target text, keeping the current one
    /// (target edits). A regex runs off the UI thread; [`Self::show_matches`] takes its result.
    fn search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let query = self.query_text(cx);
        self.error = None;
        if !self.regex {
            self.reveal = false;
            let case = self.case;
            self.target
                .update(cx, |e, cx| e.set_search_query(query, !case, cx));
            cx.notify();
            return;
        }
        if query.is_empty() {
            self.search = None;
            self.show_matches(Ok((Vec::new(), false)), cx);
            return;
        }
        // The rope clone shares its chunks: the copy into one string happens off the UI thread.
        let text = self.target.read(cx).text().clone();
        let case = self.case;
        let job = cx
            .global::<Shared>()
            .runtime
            .spawn_blocking(move || regex_matches(&text.to_string(), &query, case));
        self.search = Some(cx.spawn_in(window, async move |bar, cx| {
            let Ok(found) = job.await else { return };
            let _ = bar.update(cx, |bar, cx| bar.show_matches(found, cx));
        }));
    }

    /// Takes a regex search's result: lists and fills the matches, and selects the current
    /// one when asked to (`reveal`).
    fn show_matches(&mut self, found: Result<Found, String>, cx: &mut Context<Self>) {
        match found {
            Ok((matches, truncated)) => {
                self.matches = matches;
                self.truncated = truncated;
            }
            Err(e) => {
                self.matches.clear();
                self.truncated = false;
                self.error = Some(e);
            }
        }
        self.current = self.current.filter(|&c| c < self.matches.len());
        if std::mem::take(&mut self.reveal) && !self.matches.is_empty() {
            let range = self.matches[*self.current.get_or_insert(0)].clone();
            self.target
                .update(cx, |e, cx| e.set_selected_range(range, cx));
        }
        let color = Hsla {
            s: 0.1,
            ..cx.theme().selection
        };
        let fills: Vec<RangeDecoration> = self
            .matches
            .iter()
            .map(|r| {
                RangeDecoration::new(r.clone())
                    .with_style(RangeDecorationStyle::Fill)
                    .with_color(color)
            })
            .collect();
        match &self.highlights {
            Some(highlights) => highlights.set(fills, cx),
            None if fills.is_empty() => {}
            None => {
                let highlights = self
                    .target
                    .update(cx, |e, cx| e.create_range_decorations_collection(fills, cx));
                self.highlights = Some(highlights);
            }
        }
        cx.notify();
    }

    /// Removes the regex match fills from the target.
    fn clear_highlights(&mut self, cx: &mut App) {
        if let Some(highlights) = self.highlights.take() {
            highlights.dispose(cx);
        }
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
        // The same index is now the next match: select it once the search is back.
        self.reveal = true;
        self.search(window, cx);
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
        let text = self.target.read(cx).value();
        let new = replace_matches(&text, &re, &rep);
        if new != *text {
            self.target
                .update(cx, |e, cx| e.replace_all(new, window, cx));
        }
        self.refresh(window, cx);
    }

    fn set_regex(&mut self, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.regex = on;
        self.matches.clear();
        self.truncated = false;
        self.search = None;
        if on {
            self.target.update(cx, |e, cx| e.close_search(cx));
        } else {
            self.clear_highlights(cx);
        }
        self.refresh(window, cx);
    }

    /// `i/N`, `No results`, or nothing without a query; `N+` when regex matches were cut.
    fn count_label(&self, cx: &App) -> String {
        if self.query.read(cx).value().is_empty() {
            return String::new();
        }
        let (current, len, more) = if self.regex {
            let more = if self.truncated { "+" } else { "" };
            (self.current, self.matches.len(), more)
        } else {
            let matcher = &self.target.read(cx).search_session().matcher;
            (matcher.current(), matcher.len(), "")
        };
        match (current, len) {
            (_, 0) => "No results".into(),
            (Some(c), n) => format!("{}/{n}{more}", c + 1),
            (None, n) => format!("{n}{more} found"),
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
            Ok((vec![1..2, 4..6], false))
        );
        let exact: Vec<Range<usize>> = std::iter::once(3..5).collect();
        assert_eq!(regex_matches("Ab ab", "ab", true), Ok((exact, false)));
        assert_eq!(
            regex_matches("Ab ab", "ab", false),
            Ok((vec![0..2, 3..5], false))
        );
        assert_eq!(regex_matches("abc", "x*", false), Ok((vec![], false)));
        assert_eq!(regex_matches("abc", "", false), Ok((vec![], false)));
        assert!(regex_matches("abc", "(", false).is_err());
    }

    #[test]
    fn regex_matches_are_capped() {
        let count =
            |n: usize| regex_matches(&"a".repeat(n), "a", false).map(|(m, more)| (m.len(), more));
        assert_eq!(count(REGEX_MATCHES), Ok((REGEX_MATCHES, false)));
        assert_eq!(count(REGEX_MATCHES + 1), Ok((REGEX_MATCHES, true)));
        assert_eq!(count(REGEX_MATCHES + 5), Ok((REGEX_MATCHES, true)));
    }

    #[test]
    fn replace_all_skips_empty_matches() {
        let re = |p| compile(p, false).expect("valid pattern");
        assert_eq!(replace_matches("abc", &re("x*"), "-"), "abc");
        assert_eq!(replace_matches("a1b22", &re(r"\d*"), "<$0>"), "a<1>b<22>");
        assert_eq!(
            replace_matches("k=v; x=y", &re(r"(\w)=(\w)"), "$2=$1"),
            "v=k; y=x"
        );
    }
}

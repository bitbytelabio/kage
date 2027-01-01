//! Find & Replace over a message editor: literal search through the editor's own engine
//! (every match highlighted), or a regex with captures in the replacement (matched off the UI
//! thread, every match filled).

use std::{
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
};

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName, Sizable,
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
    theme::{CAPTION, Typeset},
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
    /// The regex Replace all running off the UI thread.
    replace_task: Option<Task<()>>,
    /// True between a debounced regex query change and its search starting.
    pending_query: bool,
    /// Incremented on every target edit or switch so an async Replace all never clobbers newer text.
    edit_seq: u64,
    /// Throttles searching again while the target is edited.
    edit_debounce: Debounce,
    /// Throttles regex searches while the query is typed.
    query_debounce: Debounce,
    /// Set to stop the running regex search or replace.
    stop: Arc<AtomicBool>,
    error: Option<String>,
    /// Transient outcome or guidance message beside the Replace controls.
    status: Option<String>,
    _subscriptions: Vec<Subscription>,
    target_subscription: Subscription,
}

impl EventEmitter<FindClosed> for FindBar {}

/// The non-empty matches of `pattern` in `text`, or the pattern's error; stops early once
/// `stop` is set.
fn regex_matches(
    text: &str,
    pattern: &str,
    case: bool,
    stop: &AtomicBool,
) -> Result<Found, String> {
    if pattern.is_empty() {
        return Ok((Vec::new(), false));
    }
    let re = compile(pattern, case)?;
    let mut matches: Vec<Range<usize>> = re
        .find_iter(text)
        .map(|m| m.range())
        .filter(|r| !r.is_empty())
        .take_while(|_| !stop.load(Relaxed))
        .take(REGEX_MATCHES + 1)
        .collect();
    let truncated = matches.len() > REGEX_MATCHES;
    matches.truncate(REGEX_MATCHES);
    Ok((matches, truncated))
}

/// `text` with every non-empty match of `re` replaced by `rep` (captures expanded), plus how
/// many matches were replaced; stops early and returns `None` once `stop` is set.
fn replace_matches_counted(
    text: &str,
    re: &Regex,
    rep: &str,
    stop: &AtomicBool,
) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut copied = 0;
    let mut count = 0;
    for caps in re.captures_iter(text) {
        if stop.load(Relaxed) {
            return None;
        }
        let Some(m) = caps.get(0).filter(|m| !m.range().is_empty()) else {
            continue;
        };
        if count == 0 {
            out.reserve(text.len());
        }
        out.push_str(&text[copied..m.start()]);
        caps.expand(rep, &mut out);
        copied = m.end();
        count += 1;
    }
    if count == 0 {
        return Some((String::new(), 0));
    }
    out.push_str(&text[copied..]);
    Some((out, count))
}

/// Text to prefill in the query box from a selection: escaped in regex mode so literal
/// punctuation searches as typed.
fn seed_query(selected: &str, regex: bool) -> String {
    if regex {
        regex::escape(selected)
    } else {
        selected.to_owned()
    }
}

/// One-line summary of a `regex` crate compile error without ASCII caret art.
fn compact_regex_error(err: &str) -> String {
    let summary = err
        .lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix("error:").map(str::trim));
    match summary {
        Some(msg) if !msg.is_empty() => format!("Invalid regex: {msg}"),
        _ => {
            let flat = err.split_whitespace().collect::<Vec<_>>().join(" ");
            format!("Invalid regex: {flat}")
        }
    }
}

/// `rep` expanded for the match of `re` at `range` in `text`; `None` when `range` is no longer
/// a match there (the text changed since the search).
fn expand_at(re: &Regex, text: &str, range: Range<usize>, rep: &str) -> Option<String> {
    if range.end > text.len()
        || !text.is_char_boundary(range.start)
        || !text.is_char_boundary(range.end)
    {
        return None;
    }
    let caps = re
        .captures_at(text, range.start)
        .filter(|c| c.get(0).is_some_and(|m| m.range() == range))?;
    let mut out = String::new();
    caps.expand(rep, &mut out);
    Some(out)
}

fn compile(pattern: &str, case: bool) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .case_insensitive(!case)
        .build()
        .map_err(|e| compact_regex_error(&e.to_string()))
}

fn watch_target(
    target: &Entity<EditorState>,
    window: &mut Window,
    cx: &mut Context<FindBar>,
) -> Subscription {
    cx.subscribe_in(target, window, |bar, _, e: &InputEvent, window, cx| {
        if matches!(e, InputEvent::Change) {
            // A search or replace of the old text must not land under the user's cursor.
            bar.edit_seq = bar.edit_seq.wrapping_add(1);
            bar.stop.store(true, Relaxed);
            bar.search = None;
            bar.replace_task = None;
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
        let subscriptions = vec![
            cx.subscribe_in(&query, window, |bar, _, e: &InputEvent, window, cx| {
                match e {
                    // A regex runs once typing pauses: every keystroke would rescan the target.
                    InputEvent::Change if bar.regex => {
                        bar.status = None;
                        bar.current = None;
                        bar.reveal = true;
                        bar.search = None;
                        bar.cancel_replace();
                        bar.pending_query = true;
                        bar.query_debounce
                            .schedule(window, cx, 150, FindBar::search);
                        cx.notify();
                    }
                    InputEvent::Change => {
                        bar.status = None;
                        bar.refresh(window, cx);
                    }
                    InputEvent::PressEnter { shift, .. } => bar.step(!*shift, window, cx),
                    _ => (),
                }
            }),
            cx.subscribe_in(
                &replacement,
                window,
                |bar, _, e: &InputEvent, window, cx| match e {
                    InputEvent::Change => {
                        if bar.status.take().is_some() {
                            cx.notify();
                        }
                    }
                    InputEvent::PressEnter { .. } => bar.replace_one(window, cx),
                    _ => (),
                },
            ),
        ];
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
            replace_task: None,
            pending_query: false,
            edit_seq: 0,
            edit_debounce: Debounce::default(),
            query_debounce: Debounce::default(),
            stop: Arc::default(),
            error: None,
            status: None,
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
            if self.editable != editable {
                self.editable = editable;
                cx.notify();
            }
            return;
        }
        self.stop.store(true, Relaxed);
        self.search = None;
        self.replace_task = None;
        self.pending_query = false;
        self.status = None;
        self.edit_seq = self.edit_seq.wrapping_add(1);
        self.query_debounce.cancel();
        self.edit_debounce.cancel();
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
            let seed = seed_query(&selected, self.regex);
            self.query.update(cx, |q, cx| q.set_value(seed, window, cx));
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

    /// Searches for regex `q`, matching case when `case`.
    pub(super) fn set_regex_query(
        &mut self,
        q: &str,
        case: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.case = case;
        self.query
            .update(cx, |input, cx| input.set_value(q.to_owned(), window, cx));
        self.set_regex(true, window, cx);
    }

    /// Invalidates any running regex replace so a late worker result cannot overwrite newer text.
    fn cancel_replace(&mut self) {
        self.edit_seq = self.edit_seq.wrapping_add(1);
        self.stop.store(true, Relaxed);
        self.replace_task = None;
    }

    /// The target's text was replaced without an edit event (`set_value`).
    pub(super) fn target_replaced(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.cancel_replace();
        self.edit_debounce.cancel();
        self.status = None;
        self.refresh(window, cx);
    }

    /// Ends the search: no highlights remain.
    pub(super) fn close(&mut self, cx: &mut Context<Self>) {
        self.search = None;
        self.pending_query = false;
        self.status = None;
        self.cancel_replace();
        self.edit_debounce.cancel();
        self.query_debounce.cancel();
        self.clear_highlights(cx);
        self.target.update(cx, |e, cx| e.close_search(cx));
    }

    fn cancel_work(&mut self, cx: &mut Context<Self>) {
        self.cancel_replace();
        self.search = None;
        self.pending_query = false;
        self.query_debounce.cancel();
        self.status = Some("Stopped".to_owned());
        cx.notify();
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
        self.pending_query = false;
        self.query_debounce.cancel();
        let query = self.query_text(cx);
        self.error = None;
        if !self.regex {
            let reveal = std::mem::take(&mut self.reveal);
            let case = self.case;
            self.target.update(cx, |e, cx| {
                e.set_search_query(query, !case, cx);
                // The engine only marks its current match: select it (and so scroll to it), as
                // the next step moves past it.
                if reveal {
                    let m = &e.search_session().matcher;
                    let r = m.current().and_then(|i| m.matched_ranges().get(i).cloned());
                    if let Some(r) = r {
                        e.set_selected_range(r, cx);
                    }
                }
            });
            cx.notify();
            return;
        }
        // A newer search, or none: the running one stops scanning.
        if self.replace_task.is_some() {
            self.cancel_replace();
        } else {
            self.stop.store(true, Relaxed);
        }
        self.stop = Arc::default();
        if query.is_empty() {
            self.search = None;
            self.show_matches(Ok((Vec::new(), false)), cx);
            return;
        }
        // The rope clone shares its chunks: the copy into one string happens off the UI thread.
        let text = self.target.read(cx).text().clone();
        let case = self.case;
        let stop = self.stop.clone();
        let job = cx.global::<Shared>().runtime.spawn_blocking(move || {
            if stop.load(Relaxed) {
                return Ok((Vec::new(), false));
            }
            regex_matches(&text.to_string(), &query, case, &stop)
        });
        self.search = Some(cx.spawn_in(window, async move |bar, cx| {
            let Ok(found) = job.await else { return };
            let _ = bar.update(cx, |bar, cx| bar.show_matches(found, cx));
        }));
        cx.notify();
    }

    /// Takes a regex search's result: lists and fills the matches, and selects the current
    /// one when asked to (`reveal`).
    fn show_matches(&mut self, found: Result<Found, String>, cx: &mut Context<Self>) {
        self.search = None;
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
    fn step(&mut self, forward: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.regex {
            if self.pending_query {
                self.refresh(window, cx);
                return;
            }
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
                let r = if forward {
                    e.next_search_match(cx)
                } else {
                    e.previous_search_match(cx)
                };
                if let Some(r) = r {
                    e.set_selected_range(r, cx);
                }
            });
        }
        cx.notify();
    }

    fn replace_one(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let query = self.query_text(cx);
        if query.is_empty() {
            self.status = Some("Enter text to find first.".to_owned());
            cx.notify();
            return;
        }
        let rep = self.replacement.read(cx).value().to_string();
        if !self.regex {
            let replaced = self
                .target
                .update(cx, |e, cx| e.replace_current_search_match(&rep, window, cx));
            self.status = Some(if replaced {
                "Replaced 1".to_owned()
            } else {
                "Nothing replaced".to_owned()
            });
            cx.notify();
            return;
        }
        let re = match compile(&query, self.case) {
            Ok(re) => re,
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        if self.search.is_some() || self.pending_query {
            self.status = Some("Wait for search to finish, then replace.".to_owned());
            cx.notify();
            return;
        }
        let Some(range) = self.current.and_then(|c| self.matches.get(c)).cloned() else {
            self.status = Some("No match selected.".to_owned());
            cx.notify();
            return;
        };
        let text = self.target.read(cx).value();
        // The match again, anchored where it was, for its captures.
        let Some(expanded) = expand_at(&re, &text, range.clone(), &rep) else {
            self.refresh(window, cx);
            return;
        };
        self.error = None;
        self.status = Some("Replaced 1".to_owned());
        self.target.update(cx, |e, cx| {
            e.set_selected_range(range, cx);
            e.replace(expanded, window, cx);
        });
        // The same index is now the next match: select it once the search is back. The edit's
        // Change (queued above) cancels any search started now: search after it.
        cx.defer_in(window, |bar, window, cx| {
            bar.edit_debounce.cancel();
            bar.reveal = true;
            bar.search(window, cx);
        });
    }

    fn replace_all(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let query = self.query_text(cx);
        if query.is_empty() {
            self.status = Some("Enter text to find first.".to_owned());
            cx.notify();
            return;
        }
        let rep = self.replacement.read(cx).value().to_string();
        if !self.regex {
            let count = self
                .target
                .update(cx, |e, cx| e.replace_all_search_matches(&rep, window, cx));
            self.status = Some(if count == 0 {
                "Nothing replaced".to_owned()
            } else {
                format!("Replaced {count}")
            });
            cx.notify();
            return;
        }
        let re = match compile(&query, self.case) {
            Ok(re) => re,
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        self.error = None;
        self.status = None;
        self.stop.store(true, Relaxed);
        self.stop = Arc::default();
        self.search = None;
        let stop = self.stop.clone();
        let text = self.target.read(cx).text().clone();
        let seq = self.edit_seq;
        let job = cx.global::<Shared>().runtime.spawn_blocking(move || {
            if stop.load(Relaxed) {
                return None;
            }
            replace_matches_counted(&text.to_string(), &re, &rep, &stop)
        });
        self.replace_task = Some(cx.spawn_in(window, async move |bar, cx| {
            let Ok(result) = job.await else { return };
            let _ = bar.update_in(cx, |bar, window, cx| {
                bar.replace_task = None;
                let Some((new, count)) = result else {
                    cx.notify();
                    return;
                };
                if bar.edit_seq != seq {
                    bar.status =
                        Some("Text changed while replacing; try Replace all again.".to_owned());
                    cx.notify();
                    return;
                }
                if count > 0 {
                    bar.target
                        .update(cx, |e, cx| e.replace_all(new, window, cx));
                    bar.status = Some(format!("Replaced {count}"));
                    cx.defer_in(window, |bar, window, cx| {
                        bar.edit_debounce.cancel();
                        bar.refresh(window, cx);
                    });
                } else {
                    bar.status = Some("Nothing replaced".to_owned());
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn set_regex(&mut self, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.regex = on;
        self.matches.clear();
        self.truncated = false;
        self.search = None;
        self.pending_query = false;
        self.status = None;
        self.cancel_replace();
        self.query_debounce.cancel();
        if on {
            self.target.update(cx, |e, cx| e.close_search(cx));
        } else {
            self.clear_highlights(cx);
        }
        self.refresh(window, cx);
    }

    /// `i/N`, `Searching…`, `Replacing…`, `Invalid regex`, `No results`, or nothing without a
    /// query; `N+` when regex matches were cut.
    fn count_label(&self, cx: &App) -> String {
        if self.query.read(cx).value().is_empty() {
            return String::new();
        }
        if self.regex && self.replace_task.is_some() {
            return "Replacing…".into();
        }
        if self.regex && (self.search.is_some() || self.pending_query) {
            return "Searching…".into();
        }
        if self.regex && self.error.is_some() {
            return "Invalid regex".into();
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
        let replacing = self.replace_task.is_some();
        let working = self.regex && (self.search.is_some() || replacing);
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
                    .when(working, |el| {
                        el.child(
                            icon_button("find-stop", IconName::Square, "Stop")
                                .on_click(cx.listener(|bar, _, _, cx| bar.cancel_work(cx))),
                        )
                    })
                    .child(
                        icon_button("find-prev", IconName::ChevronUp, "Previous match").on_click(
                            cx.listener(|bar, _, window, cx| bar.step(false, window, cx)),
                        ),
                    )
                    .child(
                        icon_button("find-next", IconName::ChevronDown, "Next match")
                            .on_click(cx.listener(|bar, _, window, cx| bar.step(true, window, cx))),
                    )
                    .when(!self.editable, |el| {
                        el.when_some(self.status.clone(), |el, s| {
                            el.child(widgets::label(s, cx).typeset(CAPTION))
                        })
                    })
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
                                .disabled(replacing)
                                .tooltip("Replace current match (Enter)")
                                .on_click(
                                    cx.listener(|bar, _, window, cx| bar.replace_one(window, cx)),
                                ),
                        )
                        .child(
                            widgets::button("find-replace-all", "Replace all", cx)
                                .ghost()
                                .disabled(replacing)
                                .loading(replacing)
                                .on_click(
                                    cx.listener(|bar, _, window, cx| bar.replace_all(window, cx)),
                                ),
                        )
                        .when_some(self.status.clone(), |el, s| {
                            el.child(widgets::label(s, cx).typeset(CAPTION))
                        }),
                )
            })
            .when_some(self.error.clone(), |el, e| {
                el.child(div().typeset(CAPTION).child(widgets::banner(e, t.danger)))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    fn go() -> AtomicBool {
        AtomicBool::new(false)
    }

    #[test]
    fn expand_at_refuses_stale_ranges() {
        let re = |p| compile(p, false).expect("valid pattern");
        assert_eq!(expand_at(&re(r"\d+"), "a1", 5..7, "x"), None);
        assert_eq!(
            expand_at(&re(r"\d+"), "a12b", 1..3, "<$0>"),
            Some("<12>".into())
        );
        assert_eq!(expand_at(&re(r"\d+"), "a12b", 1..2, "x"), None);
        assert_eq!(expand_at(&re(r"\d+"), "é1", 1..2, "x"), None);
    }

    #[test]
    fn regex_matching_stops() {
        assert_eq!(
            regex_matches("a1 b22", r"\d+", false, &AtomicBool::new(true)),
            Ok((vec![], false))
        );
    }

    #[test]
    fn regex_matching() {
        assert_eq!(
            regex_matches("a1 b22 c", r"\d+", false, &go()),
            Ok((vec![1..2, 4..6], false))
        );
        let exact: Vec<Range<usize>> = std::iter::once(3..5).collect();
        assert_eq!(
            regex_matches("Ab ab", "ab", true, &go()),
            Ok((exact, false))
        );
        assert_eq!(
            regex_matches("Ab ab", "ab", false, &go()),
            Ok((vec![0..2, 3..5], false))
        );
        assert_eq!(
            regex_matches("abc", "x*", false, &go()),
            Ok((vec![], false))
        );
        assert_eq!(regex_matches("abc", "", false, &go()), Ok((vec![], false)));
        assert!(regex_matches("abc", "(", false, &go()).is_err());
    }

    #[test]
    fn regex_matches_are_capped() {
        let count = |n: usize| {
            regex_matches(&"a".repeat(n), "a", false, &go()).map(|(m, more)| (m.len(), more))
        };
        assert_eq!(count(REGEX_MATCHES), Ok((REGEX_MATCHES, false)));
        assert_eq!(count(REGEX_MATCHES + 1), Ok((REGEX_MATCHES, true)));
        assert_eq!(count(REGEX_MATCHES + 5), Ok((REGEX_MATCHES, true)));
    }

    #[test]
    fn replace_all_skips_empty_matches_and_counts() {
        let re = |p| compile(p, false).expect("valid pattern");
        let run = |text, pat, rep| replace_matches_counted(text, &re(pat), rep, &go());
        assert_eq!(run("abc", "x*", "-"), Some((String::new(), 0)));
        assert_eq!(run("a1b22", r"\d*", "<$0>"), Some(("a<1>b<22>".into(), 2)));
        assert_eq!(
            run("k=v; x=y", r"(\w)=(\w)", "$2=$1"),
            Some(("v=k; y=x".into(), 2))
        );
        assert_eq!(
            replace_matches_counted("a1b2", &re(r"\d"), "x", &AtomicBool::new(true)),
            None
        );
    }

    #[test]
    fn seed_query_escapes_only_in_regex_mode() {
        assert_eq!(
            seed_query("a.b?c=(1)", false),
            "a.b?c=(1)",
            "literal search must preserve punctuation"
        );
        assert_eq!(
            seed_query("a.b?c=(1)", true),
            r"a\.b\?c=\(1\)",
            "regex search must escape literal selections"
        );
    }

    #[test]
    fn compact_regex_error_strips_caret_art() {
        let err = compile("(", false).expect_err("unclosed group must fail");
        assert_eq!(err, "Invalid regex: unclosed group");
        assert!(
            !err.contains('\n'),
            "error banner text should be a single line, got {err:?}"
        );
    }
}

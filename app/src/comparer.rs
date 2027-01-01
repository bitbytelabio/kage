//! Comparer: pick two items, diff them by word or by byte.

use std::{collections::HashMap, rc::Rc};

use base64::Engine as _;
use gpui::{
    component::{
        ActiveTheme, Disableable, Selectable, Sizable,
        button::{Button, ButtonVariants},
        checkbox::Checkbox,
        diff::{
            Diff as DiffElement, DiffFile, DiffInlineUnit, DiffMode, DiffParseOptions, DiffState,
        },
        h_flex,
        table::{TableEvent, TableState},
        tooltip::Tooltip,
        v_flex,
    },
    prelude::*,
    *,
};
use kage_diff::text::{diff_summary, preview};
use serde::Deserialize;
use serde_json::json;

use super::{
    grid::{self, Grid, GridRow},
    shared::{self, Handoff, ToolEvent},
    theme::{CAPTION, Typeset},
    widgets,
};

/// Most body bytes read raw when an exchange is handed to Comparer.
const RAW_MAX: u64 = 4 * 1024 * 1024;
/// Per-side cap enforced by `compare.text`.
const MAX_COMPARE_BYTES: usize = 1 << 20;

fn is_utf8_error(err: &str) -> bool {
    err.contains("not valid UTF-8")
}

/// Which item `Remove` deletes: the most-recently-picked side, falling back to the other.
fn remove_index(pick: [Option<usize>; 2], last_side: usize) -> Option<usize> {
    let other = 1 - last_side;
    pick[last_side].or(pick[other])
}

/// Adjusts both table picks after removing item `removed`.
fn adjust_pick_after_remove(pick: &mut [Option<usize>; 2], removed: usize) {
    for slot in pick {
        *slot = match *slot {
            Some(i) if i == removed => None,
            Some(i) if i > removed => Some(i - 1),
            other => other,
        };
    }
}

/// Validates that a diff can start from the picker.
fn compare_validation_error(items_len: usize, pick: [Option<usize>; 2]) -> Option<&'static str> {
    if items_len < 2 {
        Some("Paste, load or send at least two items to compare.")
    } else if pick[0].is_none() || pick[1].is_none() {
        Some("Select an item in both lists to compare.")
    } else {
        None
    }
}

/// Opens a file picker, rejects files over [`MAX_COMPARE_BYTES`] before reading them whole,
/// and returns `(file_name, bytes)`.
fn pick_file_named<V: 'static>(
    window: &Window,
    cx: &mut Context<V>,
    done: impl FnOnce(&mut V, Result<Option<(String, Vec<u8>)>, String>, &mut Window, &mut Context<V>)
    + 'static,
) -> Task<()> {
    let choice = cx.prompt_for_paths(PathPromptOptions {
        files: true,
        directories: false,
        multiple: false,
        prompt: Some("Load".into()),
    });
    let runtime = cx.global::<shared::Shared>().runtime.clone();
    cx.spawn_in(window, async move |this, cx| {
        let result = match choice.await {
            Ok(Ok(Some(paths))) => match paths.into_iter().next() {
                Some(path) => runtime
                    .spawn_blocking(move || {
                        let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
                        if meta.len() > MAX_COMPARE_BYTES as u64 {
                            return Err(format!(
                                "File is {} bytes; Comparer accepts at most 1 MiB (1,048,576 bytes).",
                                meta.len()
                            ));
                        }
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "File".to_owned());
                        let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
                        Ok(Some((name, bytes)))
                    })
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r),
                None => Ok(None),
            },
            Ok(Ok(None)) | Err(_) => Ok(None),
            Ok(Err(e)) => Err(e.to_string()),
        };
        let _ = this.update_in(cx, |view, window, cx| {
            done(view, result, window, cx);
            cx.notify();
        });
    })
}

struct Item {
    data: Vec<u8>,
    label: String,
}

/// `compare.text`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Diff {
    equal: bool,
    ratio: f64,
    hunks: Vec<String>,
    truncated: bool,
    a_len: u64,
    b_len: u64,
}

impl Diff {
    fn summary(&self) -> String {
        diff_summary(
            self.equal,
            self.ratio,
            self.a_len,
            self.b_len,
            self.truncated,
        )
    }
}

/// How two items are compared.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unit {
    /// Line diff with changed words emphasized.
    Words,
    Lines,
    /// Line diff of 16-byte hex lines, changed characters emphasized.
    Bytes,
}

impl Unit {
    fn wire(self) -> &'static str {
        if self == Self::Bytes { "byte" } else { "line" }
    }

    fn inline(self) -> Option<DiffInlineUnit> {
        match self {
            Self::Words => Some(DiffInlineUnit::Word),
            Self::Lines => None,
            Self::Bytes => Some(DiffInlineUnit::Character),
        }
    }
}

/// What the ignore checkboxes drop before diffing (`compare.text` `ignore_*`).
const IGNORES: [(&str, &str, &str); 3] = [
    (
        "ignore_ws",
        "Ignore whitespace",
        "Collapse runs of spaces and tabs and trim line ends before diffing",
    ),
    (
        "ignore_case",
        "Ignore case",
        "Lowercase both sides before diffing",
    ),
    (
        "ignore_headers",
        "Ignore headers",
        "Drop everything up to the first blank line (CRLF or LF)",
    ),
];

struct Comparison {
    header: String,
    unit: Unit,
    /// Both sides were equal (after the ignores): nothing to show in the diff.
    equal: bool,
}

/// A unified patch the diff element parses: `compare.text` hunks under a file header.
pub(super) fn patch(hunks: &[String]) -> Result<Vec<DiffFile>, String> {
    if hunks.is_empty() {
        return Ok(Vec::new());
    }
    let patch = format!("--- a/first\n+++ b/second\n{}", hunks.concat());
    DiffFile::parse_with(&patch, DiffParseOptions::new().truncated_hunks(true))
        .map_err(|e| format!("diff line {}: {}", e.line(), e.message()))
}

pub(super) struct ComparerView {
    items: Vec<Item>,
    first: Entity<TableState<Grid>>,
    second: Entity<TableState<Grid>>,
    pick: [Option<usize>; 2],
    /// Side most recently picked, used by `Remove`.
    last_side: usize,
    result: Option<Comparison>,
    diff: Entity<DiffState>,
    /// The `IGNORES` checkboxes.
    ignore: [bool; 3],
    /// Whether all supplied unchanged context lines are expanded in the diff view.
    unchanged_expanded: bool,
    /// The last compared pair, for re-running when an ignore or mode option changes.
    pair: Option<(usize, usize)>,
    /// Active `compare.text` request and its requested unit.
    task: Option<Task<()>>,
    pending_unit: Option<Unit>,
    /// Active `Load…` file dialog/read, separate from `task`.
    file_task: Option<Task<()>>,
    /// Items arriving from other tools, each loading on its own.
    adds: HashMap<u64, Task<()>>,
    next_add: u64,
    error: Option<String>,
    /// True when the last error was non-UTF-8 input so the banner offers `Compare as bytes`.
    utf8_fallback: bool,
    /// Inline confirmation before clearing every item.
    confirm_clear: bool,
    result_focus: FocusHandle,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for ComparerView {}

const COLS: [(&str, f32); 4] = [
    ("#", 48.),
    ("Length", 80.),
    ("Source", 160.),
    ("Preview", 480.),
];

impl ComparerView {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let first = grid::state(Grid::new(&COLS), window, cx);
        let second = grid::state(Grid::new(&COLS), window, cx);
        let pick = |side: usize| {
            move |view: &mut Self,
                  table: &Entity<TableState<Grid>>,
                  e: &TableEvent,
                  _: &mut Window,
                  cx: &mut Context<Self>| {
                if let TableEvent::SelectRow(row) = e {
                    view.pick[side] = table.read(cx).delegate().key(*row);
                    view.last_side = side;
                    view.error = None;
                    view.utf8_fallback = false;
                    cx.notify();
                }
            }
        };
        let subscriptions = vec![
            cx.subscribe_in(&first, window, pick(0)),
            cx.subscribe_in(&second, window, pick(1)),
        ];
        Self {
            items: Vec::new(),
            first,
            second,
            pick: [None, None],
            last_side: 0,
            result: None,
            diff: cx.new(|cx| {
                DiffState::new([], cx)
                    .with_mode(DiffMode::Split)
                    .with_inline_unit(Some(DiffInlineUnit::Word))
            }),
            ignore: [false; 3],
            unchanged_expanded: false,
            pair: None,
            task: None,
            pending_unit: None,
            file_task: None,
            adds: HashMap::new(),
            next_add: 0,
            error: None,
            utf8_fallback: false,
            confirm_clear: false,
            result_focus: cx.focus_handle(),
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn reset(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.items.clear();
        self.pick = [None, None];
        self.last_side = 0;
        self.pair = None;
        self.result = None;
        self.task = None;
        self.pending_unit = None;
        self.file_task = None;
        self.adds.clear();
        self.error = None;
        self.utf8_fallback = false;
        self.confirm_clear = false;
        self.unchanged_expanded = false;
        self.first.update(cx, |t, cx| t.clear_selection(cx));
        self.second.update(cx, |t, cx| t.clear_selection(cx));
        self.update_tables(cx);
    }

    fn update_tables(&mut self, cx: &mut Context<Self>) {
        for table in [&self.first, &self.second] {
            let rows: Vec<GridRow> = self
                .items
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    let source = if item.data.len() > MAX_COMPARE_BYTES {
                        format!("{} · >1 MiB", item.label)
                    } else {
                        item.label.clone()
                    };
                    GridRow::new(
                        i,
                        [
                            (i + 1).to_string(),
                            item.data.len().to_string(),
                            source,
                            preview(&item.data),
                        ],
                    )
                })
                .collect();
            table.update(cx, |t, cx| {
                t.delegate_mut().set_rows(rows);
                cx.notify();
            });
        }
        self.sync_table_selections(cx);
        cx.notify();
    }

    fn sync_table_selections(&mut self, cx: &mut Context<Self>) {
        for (table, key) in [(&self.first, self.pick[0]), (&self.second, self.pick[1])] {
            table.update(cx, |t, cx| {
                let row = key.and_then(|k| t.delegate().index_of(k));
                grid::sync_selection(t, row, cx);
            });
        }
    }

    fn load_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.file_task = Some(pick_file_named(
            window,
            cx,
            |view: &mut Self, result, _, cx| {
                view.file_task = None;
                match result {
                    Ok(Some((name, bytes))) => {
                        view.error = None;
                        view.utf8_fallback = false;
                        view.push(bytes, name, cx);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        view.utf8_fallback = false;
                        view.error = Some(e);
                    }
                }
            },
        ));
    }

    fn paste_clipboard(&mut self, cx: &mut Context<Self>) {
        match cx.read_from_clipboard().and_then(|c| c.text()) {
            Some(text) if !text.is_empty() => {
                self.error = None;
                self.utf8_fallback = false;
                self.push(text.into_bytes(), "Pasted".into(), cx);
            }
            _ => {
                self.utf8_fallback = false;
                self.error = Some("The clipboard holds no text.".into());
                cx.notify();
            }
        }
    }

    fn clear_all(&mut self, cx: &mut Context<Self>) {
        self.items.clear();
        self.pick = [None, None];
        self.last_side = 0;
        self.pair = None;
        self.result = None;
        self.task = None;
        self.pending_unit = None;
        self.error = None;
        self.utf8_fallback = false;
        self.confirm_clear = false;
        self.first.update(cx, |t, cx| t.clear_selection(cx));
        self.second.update(cx, |t, cx| t.clear_selection(cx));
        self.update_tables(cx);
    }

    fn cancel_compare(&mut self, cx: &mut Context<Self>) {
        self.task = None;
        self.pending_unit = None;
        cx.notify();
    }

    fn back(&mut self, cx: &mut Context<Self>) {
        self.result = None;
        self.task = None;
        self.pending_unit = None;
        self.error = None;
        self.utf8_fallback = false;
        cx.notify();
    }

    fn swap_picks(&mut self, cx: &mut Context<Self>) {
        self.pick.swap(0, 1);
        self.last_side = 1 - self.last_side;
        self.sync_table_selections(cx);
        cx.notify();
    }

    fn switch_unit(&mut self, unit: Unit, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(result) = self.result.as_mut() {
            if result.unit == unit {
                return;
            }
            // Words and Lines share the exact same unified line hunks from `compare.text`.
            if result.unit != Unit::Bytes && unit != Unit::Bytes {
                result.unit = unit;
                self.error = None;
                self.utf8_fallback = false;
                self.diff
                    .update(cx, |d, cx| d.set_inline_unit(unit.inline(), cx));
                cx.notify();
                return;
            }
        }
        self.run(unit, window, cx);
    }

    fn push(&mut self, data: Vec<u8>, label: String, cx: &mut Context<Self>) {
        self.items.push(Item { data, label });
        self.update_tables(cx);
    }

    pub(super) fn add(&mut self, handoff: Handoff, window: &mut Window, cx: &mut Context<Self>) {
        match handoff {
            Handoff::Text(text) => self.push(text.into_bytes(), "Text".into(), cx),
            Handoff::Bytes(bytes) => self.push(bytes, "Bytes".into(), cx),
            Handoff::Request { text, .. } => self.push(text.into_bytes(), "Request".into(), cx),
            Handoff::WebSocket(_) | Handoff::RepeaterTab(_) => {}
            Handoff::Exchange { id, .. } => {
                let label = format!("Response {id}");
                let key = self.next_add;
                self.next_add += 1;
                let task = shared::spawn(
                    window,
                    cx,
                    move |api| shared::read_raw_message(api, id, "resp", RAW_MAX),
                    move |view: &mut Self, result: Result<Vec<u8>, String>, _, cx| {
                        view.adds.remove(&key);
                        match result {
                            Ok(bytes) => view.push(bytes, label, cx),
                            Err(e) => view.error = Some(e),
                        }
                    },
                );
                self.adds.insert(key, task);
            }
        }
    }

    fn remove(&mut self, cx: &mut Context<Self>) {
        let Some(ix) = remove_index(self.pick, self.last_side) else {
            return;
        };
        if ix < self.items.len() {
            self.items.remove(ix);
            adjust_pick_after_remove(&mut self.pick, ix);
            self.pair = None;
            // A comparison under way may be of the removed item.
            self.task = None;
            self.pending_unit = None;
            self.error = None;
            self.utf8_fallback = false;
            self.update_tables(cx);
        }
    }

    fn compare(&mut self, unit: Unit, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(msg) = compare_validation_error(self.items.len(), self.pick) {
            self.utf8_fallback = false;
            self.error = Some(msg.to_owned());
            cx.notify();
            return;
        }
        let [Some(a), Some(b)] = self.pick else {
            return;
        };
        self.pair = Some((a, b));
        self.run(unit, window, cx);
    }

    /// Diffs the last picked pair by `unit` with the current ignore options.
    fn run(&mut self, unit: Unit, window: &mut Window, cx: &mut Context<Self>) {
        let Some((a, b)) = self.pair else {
            return;
        };
        let (Some(a), Some(b)) = (self.items.get(a), self.items.get(b)) else {
            return;
        };
        if a.data.len() > MAX_COMPARE_BYTES || b.data.len() > MAX_COMPARE_BYTES {
            self.utf8_fallback = false;
            self.error = Some(format!(
                "Items are {} and {} bytes; Comparer accepts at most 1 MiB (1,048,576 bytes) per side.",
                a.data.len(),
                b.data.len()
            ));
            cx.notify();
            return;
        }
        let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
        let mut args = json!({
            "a": b64(&a.data),
            "b": b64(&b.data),
            "b64": true,
            "unit": unit.wire(),
            // The daemon's cap: longer unchanged spans collapse into hunk separators.
            "context": 100,
        });
        if unit != Unit::Bytes {
            for (on, (key, _, _)) in self.ignore.iter().zip(IGNORES) {
                args[key] = json!(on);
            }
        }
        let header_names = format!("{} ↔ {}", a.label, b.label);
        let was_picker = self.result.is_none();
        self.error = None;
        self.utf8_fallback = false;
        self.confirm_clear = false;
        self.pending_unit = Some(unit);
        self.task = Some(shared::request_abortable(
            window,
            cx,
            false,
            "compare.text",
            args,
            move |view: &mut Self, result: Result<Diff, String>, window, cx| {
                view.task = None;
                view.pending_unit = None;
                let files = result.and_then(|diff| Ok((patch(&diff.hunks)?, diff)));
                match files {
                    Ok((files, diff)) => {
                        let expanded = view.unchanged_expanded;
                        view.diff.update(cx, |d, cx| {
                            d.set_inline_unit(unit.inline(), cx);
                            d.set_context_lines((!expanded).then_some(3), cx);
                            d.set_files(files, cx);
                        });
                        view.result = Some(Comparison {
                            header: format!("{header_names} · {}", diff.summary()),
                            unit,
                            equal: diff.equal,
                        });
                        if was_picker {
                            view.result_focus.focus(window, cx);
                        }
                    }
                    Err(e) => {
                        view.utf8_fallback = is_utf8_error(&e);
                        view.error = Some(e);
                    }
                }
            },
        ));
        cx.notify();
    }

    fn error_banner(&self, err: String, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        h_flex()
            .flex_none()
            .pr_2()
            .gap_1()
            .items_center()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(widgets::banner(err, t.danger)),
            )
            .when(self.utf8_fallback, |el| {
                el.child(
                    widgets::button("compare-as-bytes", "Compare as bytes", cx)
                        .primary()
                        .small()
                        .disabled(self.task.is_some())
                        .on_click(
                            cx.listener(|view, _, window, cx| view.run(Unit::Bytes, window, cx)),
                        ),
                )
            })
            .child(
                widgets::button("compare-error-dismiss", "Dismiss", cx)
                    .ghost()
                    .small()
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.error = None;
                        view.utf8_fallback = false;
                        cx.notify();
                    })),
            )
    }

    fn result_view(&self, result: &Comparison, cx: &Context<Self>) -> Stateful<Div> {
        let unit = result.unit;
        let bytes = unit == Unit::Bytes;
        let busy = self.task.is_some();
        let any_ignore = self.ignore.iter().any(|&on| on);
        let full_header = result.header.clone();
        let back_label = format!("Back ({})", self.items.len());
        let ignores = IGNORES.iter().enumerate().map(|(i, (key, label, tip))| {
            Checkbox::new(*key)
                .label(*label)
                .checked(self.ignore[i])
                .disabled(bytes || busy)
                .tooltip(if bytes {
                    "Ignore options apply to Words and Lines modes only"
                } else {
                    *tip
                })
                .on_click(cx.listener(move |view, on: &bool, window, cx| {
                    view.ignore[i] = *on;
                    view.run(unit, window, cx);
                }))
        });
        let body = if result.equal {
            widgets::empty("Identical", "No differences with these options.", cx)
                .child(
                    h_flex()
                        .gap_2()
                        .pt_2()
                        .child(
                            widgets::button("compare-identical-back", "Back", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| view.back(cx))),
                        )
                        .when(any_ignore && !bytes, |el| {
                            el.child(
                                widgets::button("compare-clear-ignores", "Clear ignores", cx)
                                    .primary()
                                    .disabled(busy)
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        view.ignore = [false; 3];
                                        view.run(unit, window, cx);
                                    })),
                            )
                        }),
                )
                .into_any_element()
        } else {
            DiffElement::new(&self.diff)
                .line_number(true)
                .header_visible(false)
                .into_any_element()
        };
        v_flex()
            .id("comparer-result")
            .size_full()
            .track_focus(&self.result_focus)
            .on_key_down(cx.listener(|view, e: &KeyDownEvent, _, cx| {
                if e.keystroke.key == "escape" {
                    view.back(cx);
                }
            }))
            .child(
                widgets::toolbar(cx)
                    .child(
                        widgets::button("compare-back", back_label, cx)
                            .ghost()
                            .tooltip("Return to item picker (Escape)")
                            .on_click(cx.listener(|view, _, _, cx| view.back(cx))),
                    )
                    .child(
                        div()
                            .id("compare-header")
                            .min_w_0()
                            .flex_1()
                            .truncate()
                            .tooltip(move |window, cx| {
                                Tooltip::new(full_header.clone()).build(window, cx)
                            })
                            .child(result.header.clone()),
                    )
                    .children(
                        [
                            ("compare-mode-words", "Words", Unit::Words),
                            ("compare-mode-lines", "Lines", Unit::Lines),
                            ("compare-mode-bytes", "Bytes", Unit::Bytes),
                        ]
                        .map(|(id, name, mode)| {
                            widgets::button(id, name, cx)
                                .ghost()
                                .selected(unit == mode)
                                .disabled(busy)
                                .loading(busy && self.pending_unit == Some(mode))
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.switch_unit(mode, window, cx)
                                }))
                        }),
                    )
                    .when(busy, |el| {
                        el.child(
                            widgets::button("compare-result-cancel", "Cancel", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| view.cancel_compare(cx))),
                        )
                    })
                    .children(diff_controls(&self.diff, result.equal, cx)),
            )
            .child(
                h_flex()
                    .flex_none()
                    .px_3()
                    .py_1()
                    .gap_4()
                    .items_center()
                    .children(ignores)
                    .child(div().flex_1())
                    .child(
                        widgets::button("compare-result-swap", "Swap", cx)
                            .ghost()
                            .small()
                            .disabled(busy)
                            .tooltip("Swap items 1 and 2 and compare again")
                            .on_click(cx.listener(move |view, _, window, cx| {
                                if let Some((a, b)) = view.pair {
                                    view.pair = Some((b, a));
                                    view.pick = [Some(b), Some(a)];
                                    view.sync_table_selections(cx);
                                    view.run(unit, window, cx);
                                }
                            })),
                    )
                    .child(
                        widgets::button(
                            "compare-unchanged",
                            if self.unchanged_expanded {
                                "Collapse unchanged"
                            } else {
                                "Show unchanged"
                            },
                            cx,
                        )
                        .ghost()
                        .small()
                        .disabled(result.equal)
                        .tooltip("Show or collapse unchanged context lines around each change")
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.unchanged_expanded = !view.unchanged_expanded;
                            let lines = (!view.unchanged_expanded).then_some(3);
                            view.diff.update(cx, |d, cx| d.set_context_lines(lines, cx));
                            cx.notify();
                        })),
                    ),
            )
            .when_some(self.error.clone(), |el, e| {
                el.child(self.error_banner(e, cx))
            })
            .child(div().flex_1().min_h_0().child(body))
    }
}

/// The buttons over a diff: side by side or one column, previous and next change (`equal`:
/// there is none).
pub(super) fn diff_controls(diff: &Entity<DiffState>, equal: bool, cx: &App) -> [Button; 3] {
    let split = diff.read(cx).mode() == DiffMode::Split;
    let (mode, prev, next) = (diff.clone(), diff.clone(), diff.clone());
    [
        widgets::button("compare-split", "Split", cx)
            .ghost()
            .selected(split)
            .tooltip("Side by side, or one column")
            .on_click(move |_, _, cx| {
                let to = if split {
                    DiffMode::Unified
                } else {
                    DiffMode::Split
                };
                mode.update(cx, |d, cx| d.set_mode(to, cx));
            }),
        widgets::button("compare-prev", "Prev", cx)
            .ghost()
            .disabled(equal)
            .tooltip("Previous change")
            .on_click(move |_, _, cx| prev.update(cx, |d, cx| d.previous_change(cx))),
        widgets::button("compare-next", "Next", cx)
            .ghost()
            .disabled(equal)
            .tooltip("Next change")
            .on_click(move |_, _, cx| next.update(cx, |d, cx| d.next_change(cx))),
    ]
}

/// A `diff` reply (`text_diff: line`) as a header line and unified diff lines.
pub(super) struct DiffView {
    pub(super) header: String,
    pub(super) lines: Rc<Vec<SharedString>>,
}

/// The diff view of a `diff` reply (`text_diff: line`).
pub(super) fn diff_view(v: &serde_json::Value) -> DiffView {
    let similarity = (v["similarity"].as_f64().unwrap_or(0.) * 100.).round();
    let status = if v["status_equal"].as_bool() == Some(false) {
        "different"
    } else {
        "same"
    };
    let changes = v["changed"].as_array().map_or(0, Vec::len);
    let mut header = format!("≈{similarity}% · status {status} · {changes} JSON changes");
    if v["text"]["truncated"].as_bool() == Some(true) {
        header.push_str(" · more hunks not shown");
    }
    let lines = v["text"]["hunks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .flat_map(|h| h.split('\n'))
        .map(|l| SharedString::from(l.to_owned()))
        .collect();
    DiffView {
        header,
        lines: Rc::new(lines),
    }
}

/// Unified diff `lines`, coloured: `+` added, `-` removed, `@` hunk headers.
pub(super) fn diff_lines(
    id: &'static str,
    lines: Rc<Vec<SharedString>>,
    cx: &App,
) -> impl IntoElement + use<> {
    let t = cx.theme();
    let row = widgets::metrics(cx).row;
    let (success, danger, info, mono) = (t.success, t.danger, t.info, t.mono_font_family.clone());
    uniform_list(id, lines.len(), move |range, _, _| {
        range
            .map(|i| {
                let line = lines[i].clone();
                let bg = match line.chars().next() {
                    Some('+') => Some(success.alpha(0.15)),
                    Some('-') => Some(danger.alpha(0.15)),
                    Some('@') => Some(info.alpha(0.12)),
                    _ => None,
                };
                div()
                    .w_full()
                    .h(row)
                    .px_3()
                    .flex()
                    .items_center()
                    .font_family(mono.clone())
                    .whitespace_nowrap()
                    .when_some(bg, |d, bg| d.bg(bg))
                    .child(line)
            })
            .collect()
    })
    .size_full()
}

impl Render for ComparerView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        if let Some(result) = &self.result {
            return widgets::island(cx).child(self.result_view(result, cx));
        }
        let busy = self.task.is_some();
        let adding = self.adds.len();
        let remove_ix = remove_index(self.pick, self.last_side);
        let remove_label = match remove_ix {
            Some(ix) => format!("Remove #{}", ix + 1),
            None => "Remove".to_owned(),
        };
        let list = |title: &'static str, table: &Entity<TableState<Grid>>| {
            // Each table needs its own id path: two identical ones collide in the a11y tree.
            v_flex()
                .id(title)
                .flex_1()
                .min_h_0()
                .child(h_flex().px_3().py_1().child(widgets::heading(title, cx)))
                .child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .child(grid::table(table, cx).accessibility_label(title)),
                )
        };
        widgets::island(cx)
            .child(
                widgets::toolbar(cx)
                    .child(
                        widgets::button("compare-paste", "Paste", cx)
                            .on_click(cx.listener(|view, _, _, cx| view.paste_clipboard(cx))),
                    )
                    .child(
                        widgets::button("compare-load", "Load…", cx).on_click(cx.listener(
                            |view, _, window, cx| view.load_file(window, cx),
                        )),
                    )
                    .child(
                        widgets::button("compare-swap", "Swap", cx)
                            .ghost()
                            .disabled(self.pick[0].is_none() && self.pick[1].is_none())
                            .tooltip("Swap the selected items between list 1 and list 2")
                            .on_click(cx.listener(|view, _, _, cx| view.swap_picks(cx))),
                    )
                    .child(
                        widgets::button("compare-remove", remove_label, cx)
                            .ghost()
                            .disabled(remove_ix.is_none())
                            .tooltip(match remove_ix {
                                Some(ix) => format!("Remove item #{} from both lists", ix + 1),
                                None => "Select an item to remove".to_owned(),
                            })
                            .on_click(cx.listener(|view, _, _, cx| view.remove(cx))),
                    )
                    .child(
                        widgets::button("compare-clear", "Clear…", cx)
                            .ghost()
                            .disabled(self.items.is_empty())
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.confirm_clear = true;
                                cx.notify();
                            })),
                    )
                    .child(div().flex_1())
                    .when(adding > 0, |el| {
                        el.child(
                            div()
                                .typeset(CAPTION)
                                .text_color(t.muted_foreground)
                                .child(if adding == 1 {
                                    "Loading 1 item…".to_owned()
                                } else {
                                    format!("Loading {adding} items…")
                                }),
                        )
                    })
                    .when(busy, |el| {
                        el.child(
                            widgets::button("compare-cancel", "Cancel", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| view.cancel_compare(cx))),
                        )
                    })
                    .child(widgets::label("Compare:", cx))
                    .children(
                        [
                            ("Words", Unit::Words),
                            ("Lines", Unit::Lines),
                            ("Bytes", Unit::Bytes),
                        ]
                        .map(|(name, unit)| {
                            widgets::button(name, name, cx)
                                .primary()
                                .disabled(busy)
                                .loading(busy && self.pending_unit == Some(unit))
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.compare(unit, window, cx)
                                }))
                        }),
                    ),
            )
            .when(self.confirm_clear, |el| {
                let count = self.items.len();
                el.child(
                    h_flex()
                        .flex_none()
                        .mx_3()
                        .mt_2()
                        .px_3()
                        .py_2()
                        .gap_2()
                        .items_center()
                        .rounded(t.radius)
                        .border_1()
                        .border_color(t.danger.alpha(0.5))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(if count == 1 {
                                    "Clear the item from Comparer?".to_owned()
                                } else {
                                    format!("Clear all {count} items from Comparer?")
                                }),
                        )
                        .child(
                            widgets::button("compare-clear-cancel", "Cancel", cx)
                                .ghost()
                                .small()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.confirm_clear = false;
                                    cx.notify();
                                })),
                        )
                        .child(
                            widgets::button("compare-clear-confirm", "Clear", cx)
                                .danger()
                                .small()
                                .on_click(cx.listener(|view, _, _, cx| view.clear_all(cx))),
                        ),
                )
            })
            .when_some(self.error.clone(), |el, e| el.child(self.error_banner(e, cx)))
            .child(if self.items.is_empty() && adding > 0 {
                widgets::empty(
                    "Loading items…",
                    "Fetching the responses sent to Comparer.",
                    cx,
                )
                .into_any_element()
            } else if self.items.is_empty() {
                widgets::empty(
                    "Nothing to compare",
                    "Paste or load two items, or send responses here from Proxy, Logger or Target (right-click → Send to Comparer).",
                    cx,
                )
                .child(
                    h_flex()
                        .gap_2()
                        .pt_2()
                        .child(
                            widgets::button("compare-empty-paste", "Paste", cx)
                                .primary()
                                .on_click(cx.listener(|view, _, _, cx| view.paste_clipboard(cx))),
                        )
                        .child(
                            widgets::button("compare-empty-load", "Load…", cx).on_click(
                                cx.listener(|view, _, window, cx| view.load_file(window, cx)),
                            ),
                        ),
                )
                .into_any_element()
            } else {
                v_flex()
                    .flex_1()
                    .min_h_0()
                    .child(list("Select item 1:", &self.first))
                    .child(div().h(px(1.)).bg(t.border))
                    .child(list("Select item 2:", &self.second))
                    .into_any_element()
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn hunks_parse_as_one_file() {
        // `compare.text` line hunks, as similar writes them (no final newline on either side).
        let hunks = [
            "@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+c\n\\ No newline at end of file\n".to_owned(),
        ];
        let files = patch(&hunks).unwrap();
        assert_eq!(files.len(), 1);
        assert!(
            patch(&[]).unwrap().is_empty(),
            "equal sides parse to nothing"
        );
    }

    #[test]
    fn pick_removal_uses_last_side_and_shifts_indices() {
        assert_eq!(remove_index([Some(0), Some(2)], 1), Some(2));
        assert_eq!(remove_index([Some(0), None], 1), Some(0));
        assert_eq!(remove_index([None, None], 0), None);

        let mut pick = [Some(0), Some(2)];
        adjust_pick_after_remove(&mut pick, 1);
        assert_eq!(pick, [Some(0), Some(1)]);
        adjust_pick_after_remove(&mut pick, 0);
        assert_eq!(pick, [None, Some(0)]);
    }

    #[test]
    fn compare_validation_and_utf8_detection() {
        assert!(compare_validation_error(0, [None, None]).is_some());
        assert!(compare_validation_error(1, [Some(0), Some(0)]).is_some());
        assert!(compare_validation_error(2, [Some(0), None]).is_some());
        assert_eq!(compare_validation_error(2, [Some(0), Some(1)]), None);
        assert!(is_utf8_error(
            "input is not valid UTF-8; use unit=byte for binary data"
        ));
        assert!(!is_utf8_error("timeout"));
    }
}

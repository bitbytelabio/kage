//! Comparer: pick two items, diff them by word or by byte.

use std::{collections::HashMap, rc::Rc};

use base64::Engine as _;
use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        h_flex,
        input::{Editor, EditorState},
        table::{TableEvent, TableState},
        v_flex,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::json;

use super::{
    grid::{self, Grid, GridRow},
    message::{Message, raw_text},
    shared::{self, Handoff, ToolEvent},
    widgets,
};

struct Item {
    data: Vec<u8>,
    label: String,
}

/// The first 120 characters, line breaks shown as `⏎`.
fn preview(data: &[u8]) -> String {
    String::from_utf8_lossy(data)
        .chars()
        .take(120)
        .map(|c| match c {
            '\n' => '⏎',
            '\r' => ' ',
            c => c,
        })
        .collect()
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

fn summary(diff: &Diff) -> String {
    if diff.equal {
        return format!("Identical · {} bytes", diff.a_len);
    }
    format!(
        "{:.0}% similar · {} vs {} bytes{}",
        diff.ratio * 100.,
        diff.a_len,
        diff.b_len,
        if diff.truncated {
            " · first 200 hunks"
        } else {
            ""
        }
    )
}

struct Comparison {
    header: String,
    /// Line hunks (byte mode), drawn one colored row per line.
    lines: Rc<Vec<SharedString>>,
    word: bool,
}

pub(super) struct ComparerView {
    items: Vec<Item>,
    first: Entity<TableState<Grid>>,
    second: Entity<TableState<Grid>>,
    pick: [Option<usize>; 2],
    result: Option<Comparison>,
    words: Entity<EditorState>,
    /// Compare and file loads.
    task: Option<Task<()>>,
    /// Items arriving from other tools, each loading on its own.
    adds: HashMap<u64, Task<()>>,
    next_add: u64,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for ComparerView {}

const COLS: [(&str, f32); 3] = [("#", 50.), ("Length", 80.), ("Data", 600.)];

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
            result: None,
            words: cx.new(|cx| {
                EditorState::new(window, cx)
                    .line_number(false)
                    .soft_wrap(true)
            }),
            task: None,
            adds: HashMap::new(),
            next_add: 0,
            error: None,
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn reset(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.items.clear();
        self.pick = [None, None];
        self.result = None;
        self.task = None;
        self.adds.clear();
        self.error = None;
        self.update_tables(cx);
    }

    fn update_tables(&mut self, cx: &mut Context<Self>) {
        for table in [&self.first, &self.second] {
            let rows: Vec<GridRow> = self
                .items
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    GridRow::new(
                        i,
                        [
                            (i + 1).to_string(),
                            item.data.len().to_string(),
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
        cx.notify();
    }

    fn push(&mut self, data: Vec<u8>, label: String, cx: &mut Context<Self>) {
        self.items.push(Item { data, label });
        self.update_tables(cx);
    }

    pub(super) fn add(&mut self, handoff: Handoff, window: &mut Window, cx: &mut Context<Self>) {
        match handoff {
            Handoff::Text(text) => self.push(text.into_bytes(), "Text".into(), cx),
            Handoff::Request { text, .. } => self.push(text.into_bytes(), "Request".into(), cx),
            Handoff::WebSocket(_) | Handoff::RepeaterTab(_) => {}
            Handoff::Exchange { id, .. } => {
                let label = format!("Response {id}");
                let key = self.next_add;
                self.next_add += 1;
                let task = shared::request(
                    window,
                    cx,
                    false,
                    "history.message",
                    json!({"id": id, "part": "resp"}),
                    move |view: &mut Self, result: Result<Message, String>, _, cx| {
                        view.adds.remove(&key);
                        match result {
                            Ok(msg) => view.push(raw_text(&msg).into_bytes(), label, cx),
                            Err(e) => view.error = Some(e),
                        }
                    },
                );
                self.adds.insert(key, task);
            }
        }
    }

    fn remove(&mut self, cx: &mut Context<Self>) {
        let Some(ix) = self.pick[0].or(self.pick[1]) else {
            return;
        };
        if ix < self.items.len() {
            self.items.remove(ix);
            self.pick = [None, None];
            self.first.update(cx, |t, cx| t.clear_selection(cx));
            self.second.update(cx, |t, cx| t.clear_selection(cx));
            self.update_tables(cx);
        }
    }

    fn compare(&mut self, word: bool, window: &mut Window, cx: &mut Context<Self>) {
        let [Some(a), Some(b)] = self.pick else {
            return;
        };
        let (Some(a), Some(b)) = (self.items.get(a), self.items.get(b)) else {
            return;
        };
        let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
        let args = json!({
            "a": b64(&a.data),
            "b": b64(&b.data),
            "b64": true,
            "unit": if word { "word" } else { "byte" },
            "context": 3,
        });
        let header_names = format!("{} ↔ {}", a.label, b.label);
        self.error = None;
        self.task = Some(shared::request(
            window,
            cx,
            false,
            "compare.text",
            args,
            move |view: &mut Self, result: Result<Diff, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(diff) => {
                        let header = format!("{header_names} · {}", summary(&diff));
                        if word {
                            let text = diff.hunks.join("\n\n");
                            view.words.update(cx, |e, cx| e.set_value(text, window, cx));
                        }
                        let lines: Vec<SharedString> = if word {
                            Vec::new()
                        } else {
                            diff.hunks
                                .iter()
                                .flat_map(|h| h.lines())
                                .map(|l| SharedString::from(l.to_owned()))
                                .collect()
                        };
                        view.result = Some(Comparison {
                            header,
                            lines: Rc::new(lines),
                            word,
                        });
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn result_view(&self, result: &Comparison, cx: &Context<Self>) -> Div {
        let body = if result.word {
            Editor::new(&self.words)
                .bordered(false)
                .readonly(true)
                .aria_label("Word differences")
                .h(relative(1.))
                .into_any_element()
        } else {
            diff_lines("compare-lines", result.lines.clone(), cx).into_any_element()
        };
        v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .child(
                        widgets::button("compare-back", "Back", cx)
                            .ghost()
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.result = None;
                                cx.notify();
                            })),
                    )
                    .child(div().min_w_0().truncate().child(result.header.clone())),
            )
            .child(div().flex_1().min_h_0().child(body))
    }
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
        let ready = self.pick[0].is_some() && self.pick[1].is_some() && !busy;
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
                    .child(widgets::button("compare-paste", "Paste", cx).on_click(cx.listener(
                        |view, _, _, cx| {
                            match cx.read_from_clipboard().and_then(|c| c.text()) {
                                Some(text) if !text.is_empty() => {
                                    view.push(text.into_bytes(), "Pasted".into(), cx)
                                }
                                _ => {
                                    view.error = Some("The clipboard holds no text.".into());
                                    cx.notify();
                                }
                            }
                        },
                    )))
                    .child(widgets::button("compare-load", "Load…", cx).on_click(cx.listener(
                        |view, _, window, cx| {
                            view.task = Some(shared::pick_file(
                                window,
                                cx,
                                |view: &mut Self, result, _, cx| {
                                    view.task = None;
                                    match result {
                                        Ok(bytes) => view.push(bytes, "File".into(), cx),
                                        Err(e) => view.error = Some(e),
                                    }
                                },
                            ));
                        },
                    )))
                    .child(
                        widgets::button("compare-remove", "Remove", cx)
                            .ghost()
                            .disabled(self.pick[0].is_none() && self.pick[1].is_none())
                            .on_click(cx.listener(|view, _, _, cx| view.remove(cx))),
                    )
                    .child(
                        widgets::button("compare-clear", "Clear", cx)
                            .ghost()
                            .disabled(self.items.is_empty())
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.items.clear();
                                view.pick = [None, None];
                                view.update_tables(cx);
                            })),
                    )
                    .child(div().flex_1())
                    .child(widgets::label("Compare …", cx))
                    .child(
                        widgets::button("compare-words", "Words", cx)
                            .primary()
                            .disabled(!ready)
                            .on_click(cx.listener(|view, _, window, cx| view.compare(true, window, cx))),
                    )
                    .child(
                        widgets::button("compare-bytes", "Bytes", cx)
                            .primary()
                            .disabled(!ready)
                            .on_click(cx.listener(|view, _, window, cx| view.compare(false, window, cx))),
                    ),
            )
            .when_some(self.error.clone(), |el, e| el.child(widgets::banner(e, t.danger)))
            .child(if self.items.is_empty() {
                widgets::empty(
                    "Nothing to compare",
                    "Paste or load two items, or send responses here from Proxy, Logger or Target (right-click → Send to Comparer).",
                    cx,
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
    fn previews_and_summaries() {
        assert_eq!(preview(b"a\r\nb"), "a ⏎b");
        assert_eq!(preview(&[b'x'; 200]).chars().count(), 120);
        let diff = Diff {
            ratio: 0.666,
            a_len: 5,
            b_len: 5,
            ..Diff::default()
        };
        assert_eq!(summary(&diff), "67% similar · 5 vs 5 bytes");
        assert_eq!(
            summary(&Diff {
                equal: true,
                a_len: 3,
                ..Diff::default()
            }),
            "Identical · 3 bytes"
        );
    }
}

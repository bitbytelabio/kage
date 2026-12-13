//! The HTTP history table over `Traffic` rows (Proxy, Logger, Target): ⌘/Shift-click
//! marking, highlights and notes, and the context menu (Send to …, scope, delete).

use std::{
    cell::Cell,
    cmp::Ordering,
    collections::{HashMap, HashSet},
    rc::Rc,
    time::Duration,
};

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        h_flex, h_resizable,
        input::{InputEvent, InputState},
        menu::{PopupMenu, PopupMenuItem},
        resizable_panel,
        table::{Column, ColumnSort, TableDelegate, TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};

use super::super::{
    actions::{SendToIntruder, SendToRepeater},
    events, field, fill, grid,
    httpx::Snippet,
    live::{self, Page, Row},
    message::{MessageView, Part},
    preferences::Tool,
    shared::{self, Handoff, ToolEvent},
    traffic::{self, Traffic},
    widgets,
};
use serde::Deserialize;
use serde_json::{Value, json};

pub(in crate::desktop) type SendFn = Rc<dyn Fn(ToolEvent, &mut Window, &mut App)>;

/// A `SendFn` that emits the event from view `V`.
pub(in crate::desktop) fn sender<V: EventEmitter<ToolEvent>>(cx: &Context<V>) -> SendFn {
    let view = cx.weak_entity();
    Rc::new(move |event, _, cx| {
        let _ = view.update(cx, |_, cx| cx.emit(event));
    })
}

/// The tools the context menu's "Send to …" items hand exchanges to, in menu order.
const SEND_TARGETS: [Tool; 6] = [
    Tool::Repeater,
    Tool::Intruder,
    Tool::Comparer,
    Tool::Organizer,
    Tool::Sequencer,
    Tool::Decoder,
];

/// Ids one `history.annotate` call takes at most.
const ANNOTATE_BATCH: usize = 10_000;

/// Row tint alpha of a highlight; marked rows use the stronger one.
const HL_ALPHA: f32 = 0.18;
const MARKED_HL_ALPHA: f32 = 0.4;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(in crate::desktop) enum Col {
    N,
    Host,
    Method,
    Url,
    Path,
    Query,
    Params,
    Status,
    Length,
    Mime,
    Ext,
    Time,
    Tool,
    Tag,
    Note,
}

/// A column's sort value: numbers (Time is the epoch) compare as numbers, the rest as text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Int(i64),
    Text(String),
}

impl Col {
    fn name(self) -> &'static str {
        match self {
            Col::N => "#",
            Col::Host => "Host",
            Col::Method => "Method",
            Col::Url => "URL",
            Col::Path => "Path",
            Col::Query => "Query",
            Col::Params => "Params",
            Col::Status => "Status code",
            Col::Length => "Length",
            Col::Mime => "MIME type",
            Col::Ext => "Extension",
            Col::Time => "Time",
            Col::Tool => "Tool",
            Col::Tag => "Tag",
            Col::Note => "Note",
        }
    }

    fn width(self) -> f32 {
        match self {
            Col::N => 56.,
            Col::Host => 180.,
            Col::Method => 70.,
            Col::Url => 360.,
            Col::Path => 260.,
            Col::Query => 180.,
            Col::Params => 60.,
            Col::Status => 90.,
            Col::Length => 80.,
            Col::Mime => 140.,
            Col::Ext => 80.,
            Col::Time => 170.,
            Col::Tool => 90.,
            Col::Tag => 140.,
            Col::Note => 180.,
        }
    }

    pub(in crate::desktop) fn text(self, row: &Row) -> String {
        match self {
            Col::N => row.n.to_string(),
            Col::Host => traffic::host_of(&row.url).to_owned(),
            Col::Method => row.m.clone(),
            Col::Url => {
                let (path, query) = traffic::path_query(&row.url);
                if query.is_empty() {
                    path.to_owned()
                } else {
                    format!("{path}?{query}")
                }
            }
            Col::Path => traffic::path_query(&row.url).0.to_owned(),
            Col::Query => traffic::path_query(&row.url).1.to_owned(),
            Col::Params => if traffic::has_params(row) { "✓" } else { "" }.to_owned(),
            Col::Status if row.s == 0 => String::new(),
            Col::Status => row.s.to_string(),
            Col::Length => row.len.to_string(),
            Col::Mime => row
                .ct
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned(),
            Col::Ext => traffic::extension(traffic::path_query(&row.url).0).to_owned(),
            Col::Time => events::local_time(row.t, "%H:%M:%S %-d %b %Y"),
            Col::Tool => traffic::tool_name(&row.o),
            Col::Tag => row.tag.clone(),
            Col::Note => row.note.replace(['\r', '\n'], " "),
        }
    }

    /// What the column sorts by: the number it shows, or its text.
    fn sort_key(self, row: &Row) -> Key {
        match self {
            Col::N => Key::Int(i64::try_from(row.n).unwrap_or(i64::MAX)),
            Col::Status => Key::Int(row.s.into()),
            Col::Length => Key::Int(row.len),
            Col::Time => Key::Int(row.t),
            Col::Params => Key::Int(traffic::has_params(row).into()),
            _ => Key::Text(self.text(row)),
        }
    }

    fn numeric(self) -> bool {
        matches!(self, Col::N | Col::Status | Col::Length)
    }
}

/// How rows are ordered: a column and whether it is descending; `None` lists newest first.
type SortBy = Option<(Col, bool)>;

/// The sort key of row `n` under `col`, with `n` to break ties.
fn key_of<'a, F: Fn(u64) -> Option<&'a Row>>(col: Col, n: u64, get: &F) -> (Key, u64) {
    (get(n).map_or(Key::Int(0), |r| col.sort_key(r)), n)
}

/// `a` against `b` by key, then by number; reversed when `desc`.
fn order(a: &(Key, u64), b: &(Key, u64), desc: bool) -> Ordering {
    let ord = a.cmp(b);
    if desc { ord.reverse() } else { ord }
}

/// Sorts row numbers `ns` for display; `get` finds a row by number.
fn sort_rows<'a>(ns: &mut Vec<u64>, by: SortBy, get: impl Fn(u64) -> Option<&'a Row>) {
    let Some((col, desc)) = by else {
        ns.sort_unstable_by(|a, b| b.cmp(a));
        return;
    };
    let mut keyed: Vec<(Key, u64)> = ns.iter().map(|&n| key_of(col, n, &get)).collect();
    keyed.sort_unstable_by(|a, b| order(a, b, desc));
    ns.clear();
    ns.extend(keyed.into_iter().map(|(_, n)| n));
}

/// Drops the rows numbered below `drop_below` from `rows` (sorted by `by`), then adds `new`,
/// rows numbered past every one in `rows`, where `sort_rows` would put them. Reads the keys
/// of the new rows and `log(rows)` others each, instead of sorting everything again.
fn merge_rows<'a>(
    rows: &mut Vec<u64>,
    mut new: Vec<u64>,
    drop_below: Option<u64>,
    by: SortBy,
    get: impl Fn(u64) -> Option<&'a Row>,
) {
    if let Some(first) = drop_below {
        rows.retain(|&n| n >= first);
    }
    if new.is_empty() {
        return;
    }
    let Some((col, desc)) = by else {
        // Newest first, and every new row is newer.
        new.sort_unstable_by(|a, b| b.cmp(a));
        rows.splice(0..0, new);
        return;
    };
    let mut keyed: Vec<(Key, u64)> = new.iter().map(|&n| key_of(col, n, &get)).collect();
    keyed.sort_unstable_by(|a, b| order(a, b, desc));
    let mut out = Vec::with_capacity(rows.len() + keyed.len());
    let mut done = 0;
    for key in keyed {
        let at = done
            + rows[done..].partition_point(|&m| order(&key_of(col, m, &get), &key, desc).is_lt());
        out.extend_from_slice(&rows[done..at]);
        out.push(key.1);
        done = at;
    }
    out.extend_from_slice(&rows[done..]);
    *rows = out;
}

/// One exchange the context menu acts on.
struct Target {
    id: String,
    url: String,
    hl: String,
}

pub(in crate::desktop) struct HistoryTable {
    traffic: Entity<Traffic>,
    /// Row numbers (`Row::n`) in display order.
    rows: Vec<u64>,
    cols: &'static [Col],
    sort: Option<(usize, ColumnSort)>,
    send: SendFn,
    /// Older exchanges can load (set by the pane).
    can_load: Rc<Cell<bool>>,
    /// The pane showing this table: loads older exchanges and runs the menu's calls.
    pane: WeakEntity<HistoryPane>,
    /// Ids of the rows marked with ⌘- or Shift-click; the context menu acts on them.
    /// Ids, not row numbers: deleting hosts renumbers rows.
    marked: HashSet<String>,
    /// The row (id) Shift-click marks from: the last plain or ⌘-click.
    anchor: Option<String>,
}

impl HistoryTable {
    fn new(
        traffic: Entity<Traffic>,
        cols: &'static [Col],
        send: SendFn,
        pane: WeakEntity<HistoryPane>,
    ) -> Self {
        Self {
            traffic,
            rows: Vec::new(),
            cols,
            sort: None,
            send,
            can_load: Rc::default(),
            pane,
            marked: HashSet::new(),
            anchor: None,
        }
    }

    /// Shows rows `ns` (any order), sorted by the current column or newest first.
    fn set_rows(&mut self, ns: Vec<u64>, cx: &App) {
        self.rows = ns;
        self.apply_sort(cx);
        self.prune_marks(cx);
    }

    /// Adds rows `ns`, numbered past every shown row, after dropping the rows numbered below
    /// `drop_below` (no longer loaded).
    fn add_rows(&mut self, ns: Vec<u64>, drop_below: Option<u64>, cx: &App) {
        let by = self.sort_by();
        let traffic = self.traffic.read(cx);
        merge_rows(&mut self.rows, ns, drop_below, by, |n| traffic.get(n));
        if drop_below.is_some() {
            self.prune_marks(cx);
        }
    }

    pub(in crate::desktop) fn len(&self) -> usize {
        self.rows.len()
    }

    /// The row number shown at `row_ix`.
    pub(in crate::desktop) fn n(&self, row_ix: usize) -> Option<u64> {
        self.rows.get(row_ix).copied()
    }

    pub(in crate::desktop) fn index_of(&self, n: u64) -> Option<usize> {
        self.rows.iter().position(|&x| x == n)
    }

    fn sort_by(&self) -> SortBy {
        match self.sort {
            Some((col, sort)) if sort != ColumnSort::Default => {
                Some((self.cols[col], sort == ColumnSort::Descending))
            }
            _ => None,
        }
    }

    fn apply_sort(&mut self, cx: &App) {
        let by = self.sort_by();
        let traffic = self.traffic.read(cx);
        sort_rows(&mut self.rows, by, |n| traffic.get(n));
    }

    /// Unmarks rows no longer shown, so the menu never acts on hidden rows.
    fn prune_marks(&mut self, cx: &App) {
        if self.marked.is_empty() {
            return;
        }
        let traffic = self.traffic.read(cx);
        let mut kept = HashSet::new();
        for row in self.rows.iter().filter_map(|&n| traffic.get(n)) {
            if self.marked.contains(&row.id) {
                kept.insert(row.id.clone());
            }
        }
        self.marked = kept;
    }

    fn id_at(&self, row_ix: usize, cx: &App) -> Option<String> {
        let traffic = self.traffic.read(cx);
        Some(traffic.get(*self.rows.get(row_ix)?)?.id.clone())
    }

    /// A left mouse-down on `row_ix`: ⌘ toggles its mark, Shift marks the rows from the
    /// anchor (or the `selected` row) to it, a plain click clears the marks.
    fn click(
        &mut self,
        row_ix: usize,
        modifiers: Modifiers,
        selected: Option<usize>,
        cx: &mut Context<TableState<Self>>,
    ) {
        let Some(id) = self.id_at(row_ix, cx) else {
            return;
        };
        if modifiers.secondary(cx) {
            // The first ⌘-click keeps the selected row in the selection.
            if self.marked.is_empty()
                && let Some(first) = selected.and_then(|ix| self.id_at(ix, cx))
            {
                self.marked.insert(first);
            }
            if !self.marked.remove(&id) {
                self.marked.insert(id.clone());
            }
            self.anchor = Some(id);
        } else if modifiers.shift {
            let traffic = self.traffic.read(cx);
            let from = self
                .anchor
                .as_deref()
                .and_then(|a| traffic.find(a))
                .and_then(|r| self.index_of(r.n))
                .or(selected)
                .unwrap_or(row_ix);
            let range = from.min(row_ix)..=from.max(row_ix);
            self.marked = self.rows[range]
                .iter()
                .filter_map(|&n| traffic.get(n))
                .map(|r| r.id.clone())
                .collect();
            self.anchor.get_or_insert(id);
        } else {
            self.marked.clear();
            self.anchor = Some(id);
        }
        cx.notify();
        let _ = self.pane.update(cx, |_, cx| cx.notify());
    }

    /// The exchanges a right-click on `row_ix` acts on: the marked rows (display order) when
    /// it is one of them, else that row.
    fn targets(&self, row_ix: usize, cx: &App) -> Vec<Target> {
        let traffic = self.traffic.read(cx);
        let Some(row) = self.rows.get(row_ix).and_then(|&n| traffic.get(n)) else {
            return Vec::new();
        };
        let target = |r: &Row| Target {
            id: r.id.clone(),
            url: r.url.clone(),
            hl: r.hl.clone(),
        };
        if !self.marked.contains(&row.id) {
            return vec![target(row)];
        }
        self.rows
            .iter()
            .filter_map(|&n| traffic.get(n))
            .filter(|r| self.marked.contains(&r.id))
            .map(target)
            .collect()
    }

    /// The context menu over `targets`; `clicked_host` is the right-clicked row's host.
    fn menu(
        &self,
        targets: &[Target],
        clicked_host: String,
        menu: PopupMenu,
        window: &mut Window,
        cx: &mut App,
    ) -> PopupMenu {
        let single = targets.len() == 1;
        let ids: Rc<[String]> = targets.iter().map(|t| t.id.clone()).collect();
        let exchanges: Rc<[Handoff]> = targets
            .iter()
            .map(|t| Handoff::Exchange {
                id: t.id.clone(),
                url: t.url.clone(),
            })
            .collect();
        let mut hosts: Vec<String> = targets.iter().map(|t| traffic::hostname(&t.url)).collect();
        hosts.sort_unstable();
        hosts.dedup();
        let hosts: Rc<[String]> = hosts.into();
        let mut menu = menu;

        let sends = SEND_TARGETS
            .iter()
            .map(|&tool| (tool, format!("Send to {}", tool.label())))
            .chain([(Tool::Identity, "Send to Authz".to_owned())]);
        for (tool, label) in sends {
            let send = self.send.clone();
            let exchanges = exchanges.clone();
            // Decoder shows one chain: several exchanges would replace each other.
            let single_only = tool == Tool::Decoder && exchanges.len() > 1;
            menu = menu.item(PopupMenuItem::new(label).disabled(single_only).on_click(
                move |_, window, cx| {
                    for handoff in exchanges.iter() {
                        send(ToolEvent::SendTo(tool, handoff.clone()), window, cx);
                    }
                },
            ));
        }

        // Highlight ▸: checked when every target has that colour.
        let shared_hl = targets
            .iter()
            .all(|t| t.hl == targets[0].hl)
            .then(|| targets[0].hl.clone());
        let any_hl = targets.iter().any(|t| !t.hl.is_empty());
        let highlight = {
            let pane = self.pane.clone();
            let ids = ids.clone();
            PopupMenu::build(window, cx, move |mut sub, _, _| {
                let items = widgets::HIGHLIGHTS
                    .iter()
                    .map(|&(name, label)| (name, label, shared_hl.as_deref() == Some(name)))
                    .chain([("", "None", false)]);
                for (name, label, checked) in items {
                    if name.is_empty() {
                        sub = sub.separator();
                    }
                    let (pane, ids) = (pane.clone(), ids.clone());
                    sub = sub.item(
                        PopupMenuItem::new(label)
                            .checked(checked)
                            .disabled(name.is_empty() && !any_hl)
                            .on_click(move |_, window, cx| {
                                let ids = ids.to_vec();
                                let _ = pane.update(cx, |p, cx| p.highlight(ids, name, window, cx));
                            }),
                    );
                }
                sub
            })
        };
        let pane = self.pane.clone();
        let first = ids[0].clone();
        menu = menu
            .separator()
            .item(PopupMenuItem::submenu("Highlight", highlight))
            .item(PopupMenuItem::new("Edit note").disabled(!single).on_click(
                move |_, window, cx| {
                    let (pane, id) = (pane.clone(), first.clone());
                    // After the menu hands focus back to the table.
                    window.defer(cx, move |window, cx| {
                        let _ = pane.update(cx, |p, cx| p.edit_note(&id, window, cx));
                    });
                },
            ))
            .separator();

        let urls = targets
            .iter()
            .map(|t| t.url.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        menu = menu.item(
            PopupMenuItem::new(if single { "Copy URL" } else { "Copy URLs" }).on_click(
                move |_, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(urls.clone())),
            ),
        );
        for kind in [Snippet::Curl, Snippet::Python] {
            let pane = self.pane.clone();
            let id = ids[0].clone();
            menu = menu.item(
                PopupMenuItem::new(format!("Copy as {}", kind.label()))
                    .disabled(!single)
                    .on_click(move |_, window, cx| {
                        let id = id.clone();
                        let _ = pane.update(cx, |p, cx| p.copy_snippet(id, kind, window, cx));
                    }),
            );
        }

        let some_hosts = match hosts.len() {
            1 => "host".to_owned(),
            n => format!("{n} hosts"),
        };
        menu = menu.separator();
        for exclude in [false, true] {
            let label = if exclude {
                format!("Exclude {some_hosts} from scope")
            } else {
                format!("Add {some_hosts} to scope")
            };
            let (pane, hosts) = (self.pane.clone(), hosts.clone());
            menu = menu.item(PopupMenuItem::new(label).on_click(move |_, window, cx| {
                let hosts = hosts.to_vec();
                let _ = pane.update(cx, |p, cx| p.scope_hosts(hosts, exclude, window, cx));
            }));
        }

        let send = self.send.clone();
        let (pane, delete) = (self.pane.clone(), hosts.clone());
        let clear = self.pane.clone();
        let delete_label = match hosts.len() {
            1 => "Delete host's history…".to_owned(),
            n => format!("Delete {n} hosts' history…"),
        };
        menu.separator()
            .item(
                PopupMenuItem::new("Export host as HAR…").on_click(move |_, window, cx| {
                    send(
                        ToolEvent::ExportHar {
                            host: Some(clicked_host.clone()),
                        },
                        window,
                        cx,
                    )
                }),
            )
            .item(
                PopupMenuItem::new(delete_label)
                    .danger()
                    .on_click(move |_, _, cx| {
                        let hosts = delete.to_vec();
                        let _ = pane.update(cx, |p, cx| p.ask(Confirm::Hosts(hosts), cx));
                    }),
            )
            .item(
                PopupMenuItem::new("Clear all history…")
                    .danger()
                    .on_click(move |_, _, cx| {
                        let _ = clear.update(cx, |p, cx| p.ask(Confirm::All, cx));
                    }),
            )
    }
}

impl TableDelegate for HistoryTable {
    fn columns_count(&self, _: &App) -> usize {
        self.cols.len()
    }

    fn rows_count(&self, _: &App) -> usize {
        self.rows.len()
    }

    fn column(&self, col_ix: usize, _: &App) -> Column {
        let col = self.cols[col_ix];
        let c = Column::new(col.name(), col.name())
            .width(px(col.width()))
            .sortable();
        if col.numeric() { c.text_right() } else { c }
    }

    fn perform_sort(
        &mut self,
        col_ix: usize,
        sort: ColumnSort,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) {
        self.sort = Some((col_ix, sort));
        self.apply_sort(cx);
    }

    fn render_tr(
        &mut self,
        row_ix: usize,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> Stateful<Div> {
        let tr = div().id(("row", row_ix));
        let traffic = self.traffic.read(cx);
        // Past the last row: the filler rows below it.
        let Some(row) = self.rows.get(row_ix).and_then(|&n| traffic.get(n)) else {
            return tr;
        };
        let marked = self.marked.contains(&row.id);
        let tint = match (widgets::highlight_color(&row.hl), marked) {
            (Some(c), false) => Some(c.alpha(HL_ALPHA)),
            (Some(c), true) => Some(c.alpha(MARKED_HL_ALPHA)),
            (None, true) => Some(cx.theme().table_active),
            (None, false) => None,
        };
        tr.when_some(tint, |tr, c| tr.bg(c)).on_mouse_down(
            MouseButton::Left,
            cx.listener(move |table, e: &MouseDownEvent, _, cx| {
                let selected = table.selected_row();
                table
                    .delegate_mut()
                    .click(row_ix, e.modifiers, selected, cx);
            }),
        )
    }

    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let col = self.cols[col_ix];
        let traffic = self.traffic.read(cx);
        let row = self.rows.get(row_ix).and_then(|&n| traffic.get(n));
        let text = row.map(|r| col.text(r)).unwrap_or_default();
        let t = cx.theme();
        let tone = match (col, row.map(|r| r.s)) {
            (Col::Status, Some(s)) if s >= 500 => Some(t.danger),
            (Col::Status, Some(s)) if s >= 400 => Some(t.warning),
            _ => None,
        };
        div()
            .w_full()
            .truncate()
            .when_some(tone, |d, c| d.text_color(c))
            .child(text)
    }

    fn cell_label(&self, row_ix: usize, col_ix: usize, cx: &App) -> Option<SharedString> {
        let row = self.traffic.read(cx).get(*self.rows.get(row_ix)?)?;
        Some(self.cols[col_ix].text(row).into())
    }

    fn context_menu(
        &mut self,
        row_ix: usize,
        menu: PopupMenu,
        window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> PopupMenu {
        let targets = self.targets(row_ix, cx);
        let Some(clicked) = self
            .rows
            .get(row_ix)
            .and_then(|&n| self.traffic.read(cx).get(n))
            .map(|r| traffic::hostname(&r.url))
        else {
            return menu;
        };
        self.menu(&targets, clicked, menu, window, cx)
    }

    fn render_empty(
        &mut self,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .text_color(cx.theme().muted_foreground)
            .child("No requests")
    }

    fn has_more(&self, _: &App) -> bool {
        self.can_load.get()
    }

    fn load_more(&mut self, window: &mut Window, cx: &mut Context<TableState<Self>>) {
        let pane = self.pane.clone();
        window.defer(cx, move |window, cx| {
            let _ = pane.update(cx, |pane, cx| pane.load_older(false, window, cx));
        });
    }
}

/// `n` with thousands separators (`6,000`).
fn group(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Up to three of `hosts`, then how many more.
fn host_list(hosts: &[String]) -> String {
    match hosts {
        [] => String::new(),
        [a] => a.clone(),
        [a, b] => format!("{a} and {b}"),
        [a, b, c] => format!("{a}, {b} and {c}"),
        [a, b, c, rest @ ..] => format!("{a}, {b}, {c} and {} more", rest.len()),
    }
}

pub(in crate::desktop) type Filter = Box<dyn Fn(&Row) -> bool>;

/// Exchanges one `history.match` call checks.
const RHAI_BATCH: usize = 200;
/// Verdicts kept before those of rows no longer listed are dropped.
const RHAI_VERDICTS: usize = 100_000;

/// A Rhai filter kaged runs over exchanges (`history.match`); rows show once it said yes.
struct RhaiFilter {
    source: String,
    verdicts: HashMap<String, bool>,
    task: Option<Task<()>>,
    /// The filter does not compile: checking stopped.
    error: Option<String>,
    /// Some rows failed to evaluate.
    warning: Option<String>,
}

/// What the Rhai filter is doing, for the toolbar.
pub(in crate::desktop) struct RhaiStatus {
    pub busy: bool,
    pub checked: usize,
    pub error: Option<String>,
    pub warning: Option<String>,
}

#[derive(Deserialize)]
struct MatchReply {
    items: Vec<String>,
    #[serde(default)]
    meta: MatchMeta,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct MatchMeta {
    errors: usize,
    error: Option<String>,
}

/// Where the shown rows stand in `Traffic`: its first and last row numbers, the last row's
/// id and the revision they were computed at.
struct Shown {
    first_n: u64,
    max_n: u64,
    max_id: String,
    revision: u64,
}

impl Shown {
    fn of(rows: &[Row], revision: u64) -> Option<Self> {
        let last = rows.last()?;
        Some(Self {
            first_n: rows[0].n,
            max_n: last.n,
            max_id: last.id.clone(),
            revision,
        })
    }

    /// The rows appended to `rows` since, when appending (and dropping the oldest past
    /// `traffic::CAP`) is all that changed. `None` when rows were inserted before the first,
    /// renumbered, removed or annotated: each bumps the revision without appending.
    fn appended<'a>(&self, rows: &'a [Row], revision: u64) -> Option<&'a [Row]> {
        let first = rows.first()?.n;
        if first < self.first_n {
            return None;
        }
        // Row numbers ascend but may have gaps (a host's rows deleted).
        let at = rows.binary_search_by_key(&self.max_n, |r| r.n).ok()?;
        if rows[at].id != self.max_id {
            return None;
        }
        let new = &rows[at + 1..];
        (revision.wrapping_sub(self.revision) == new.len() as u64).then_some(new)
    }
}

/// A `recompute` pass's change to the table.
enum Update {
    /// Shows exactly these rows.
    All(Vec<u64>),
    /// Adds these (appended) rows after dropping those numbered below the bound.
    Add(Vec<u64>, Option<u64>),
}

/// A history delete waiting for the user to confirm it.
enum Confirm {
    Hosts(Vec<String>),
    All,
}

/// The `export.snippet` reply.
#[derive(Deserialize)]
struct SnippetText {
    text: String,
}

/// A history table over the `Traffic` rows a filter keeps, with Request and Response
/// viewers below it. Keeps the selection (by exchange) while rows arrive.
pub(in crate::desktop) struct HistoryPane {
    id: &'static str,
    traffic: Entity<Traffic>,
    table: Entity<TableState<HistoryTable>>,
    request: Entity<MessageView>,
    response: Entity<MessageView>,
    filter: Filter,
    rhai: Option<RhaiFilter>,
    /// The plain filter changed: the next render asks about rows it now keeps.
    pump_pending: bool,
    /// No recomputation while frozen (Logger with logging off).
    frozen: bool,
    selected: Option<String>,
    send: SendFn,
    /// A `history.ls` call for older exchanges.
    older_task: Option<Task<()>>,
    /// Loads in a row that showed no new row (the filter hides them); scrolling stops
    /// loading after 3, "Load older" goes on.
    stall: u8,
    /// The shown count when a page of older exchanges arrived; `recompute` sets `stall`
    /// from it.
    stall_before: Option<usize>,
    /// The last failed call: loading older exchanges, or one the context menu made.
    error: Option<String>,
    can_load: Rc<Cell<bool>>,
    /// What the shown rows were computed from; `None` before the first pass.
    shown: Option<Shown>,
    /// The next `recompute` filters every row again (the filter, the Rhai verdicts or the
    /// frozen state changed), not only the appended ones.
    full: bool,
    /// The selected exchange's note.
    note: Entity<InputState>,
    /// The note text last filled into `note` (or saved from it): while the input still holds
    /// it, a note changed elsewhere replaces it.
    note_shown: String,
    note_task: Option<Task<()>>,
    copy_task: Option<Task<()>>,
    scope_task: Option<Task<()>>,
    delete_task: Option<Task<()>>,
    confirm: Option<Confirm>,
    _subscriptions: Vec<Subscription>,
}

impl HistoryPane {
    pub(in crate::desktop) fn new(
        id: &'static str,
        traffic: Entity<Traffic>,
        cols: &'static [Col],
        send: SendFn,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let delegate = HistoryTable::new(traffic.clone(), cols, send.clone(), cx.weak_entity());
        let can_load = delegate.can_load.clone();
        // The table marks rows itself on ⌘/Shift-click (`HistoryTable::click`).
        let table = cx.new(|cx| {
            TableState::new(delegate, window, cx)
                .col_movable(false)
                .select_on_modifier_click(false)
        });
        let note = field("Note on this exchange (Enter saves)", window, cx);
        let subscriptions = vec![
            cx.observe_in(&traffic, window, |pane, _, window, cx| {
                pane.recompute(cx);
                pane.pump(window, cx);
                pane.sync_selection(window, cx);
            }),
            cx.subscribe_in(&table, window, |pane, _, event: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(ix) = event {
                    pane.select(*ix, window, cx);
                }
            }),
            cx.subscribe_in(&note, window, |pane, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    pane.save_note(window, cx);
                }
            }),
        ];
        let mut pane = Self {
            id,
            traffic,
            table,
            request: cx.new(|cx| {
                let mut v = MessageView::new("Request", Part::Req, false, window, cx);
                v.set_sender(send.clone());
                v
            }),
            response: cx.new(|cx| {
                let mut v = MessageView::new("Response", Part::Resp, false, window, cx);
                v.set_sender(send.clone());
                v
            }),
            filter: Box::new(|_| true),
            rhai: None,
            pump_pending: false,
            frozen: false,
            selected: None,
            send,
            older_task: None,
            stall: 0,
            stall_before: None,
            error: None,
            can_load,
            shown: None,
            full: true,
            note,
            note_shown: String::new(),
            note_task: None,
            copy_task: None,
            scope_task: None,
            delete_task: None,
            confirm: None,
            _subscriptions: subscriptions,
        };
        // A pane opened over loaded traffic (a detached window) lists it at once.
        pane.recompute(cx);
        pane
    }

    /// Whether older exchanges can load now; `manual` ("Load older") ignores stalls.
    fn may_load(&self, manual: bool, cx: &App) -> bool {
        let traffic = self.traffic.read(cx);
        !self.frozen
            && self.older_task.is_none()
            && traffic.older.is_some()
            && traffic.rows.len() < traffic::CAP
            && (manual || self.stall < 3)
    }

    fn refresh_can_load(&self, cx: &App) {
        self.can_load.set(self.may_load(false, cx));
    }

    /// Reads the page of exchanges before the oldest one loaded.
    fn load_older(&mut self, manual: bool, window: &mut Window, cx: &mut Context<Self>) {
        if !self.may_load(manual, cx) {
            return;
        }
        let Some(cursor) = self.traffic.read(cx).older.clone() else {
            return;
        };
        let before = self.count(cx);
        self.error = None;
        let args = json!({"limit": 500, "scope": "all", "cursor": cursor});
        self.older_task = Some(shared::request(
            window,
            cx,
            false,
            "history.ls",
            args,
            move |pane: &mut Self, result: Result<Page, String>, _, cx| {
                pane.older_task = None;
                match result {
                    Ok(page) => {
                        // The `Traffic` observer recomputes and sets `stall`.
                        pane.stall_before = Some(before);
                        let added = pane.traffic.update(cx, |t, cx| {
                            t.prepend(&cursor, page.items, page.meta.next, cx)
                        });
                        if added == 0 {
                            pane.stall_before = None;
                            pane.stall = pane.stall.saturating_add(1);
                        }
                    }
                    Err(e) => pane.error = Some(format!("Cannot load older exchanges: {e}")),
                }
                pane.refresh_can_load(cx);
            },
        ));
        self.refresh_can_load(cx);
        cx.notify();
    }

    pub(in crate::desktop) fn set_filter(&mut self, filter: Filter, cx: &mut Context<Self>) {
        self.stall = 0;
        self.filter = filter;
        self.pump_pending = self.rhai.is_some();
        self.full = true;
        self.recompute(cx);
    }

    pub(in crate::desktop) fn set_frozen(
        &mut self,
        frozen: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.frozen = frozen;
        self.refresh_can_load(cx);
        if !frozen {
            self.full = true;
            self.recompute(cx);
            self.pump(window, cx);
        }
    }

    /// Also shows only rows the Rhai filter `source` returns true for (`None` or blank: off).
    pub(in crate::desktop) fn set_rhai(
        &mut self,
        source: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.stall = 0;
        let source = source
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        // The same source again is a no-op, unless it failed: then it is a retry.
        if source.as_deref() == self.rhai.as_ref().map(|r| r.source.as_str())
            && self.rhai.as_ref().is_none_or(|r| r.error.is_none())
        {
            return;
        }
        self.rhai = source.map(|source| RhaiFilter {
            source,
            verdicts: HashMap::new(),
            task: None,
            error: None,
            warning: None,
        });
        self.full = true;
        self.recompute(cx);
        self.pump(window, cx);
    }

    pub(in crate::desktop) fn rhai_status(&self) -> Option<RhaiStatus> {
        self.rhai.as_ref().map(|r| RhaiStatus {
            busy: r.task.is_some(),
            checked: r.verdicts.len(),
            error: r.error.clone(),
            warning: r.warning.clone(),
        })
    }

    /// Asks kaged about the next unchecked rows (newest first) the plain filter keeps.
    fn pump(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.frozen {
            return;
        }
        let traffic = self.traffic.read(cx);
        let Some(rhai) = self.rhai.as_mut() else {
            return;
        };
        if rhai.task.is_some() || rhai.error.is_some() {
            return;
        }
        if rhai.verdicts.len() > RHAI_VERDICTS {
            let listed: HashSet<&str> = traffic.rows.iter().map(|r| r.id.as_str()).collect();
            rhai.verdicts.retain(|id, _| listed.contains(id.as_str()));
        }
        let ids: Vec<String> = traffic
            .rows
            .iter()
            .rev()
            .filter(|r| !rhai.verdicts.contains_key(&r.id) && (self.filter)(r))
            .take(RHAI_BATCH)
            .map(|r| r.id.clone())
            .collect();
        if ids.is_empty() {
            return;
        }
        let source = rhai.source.clone();
        let args = json!({"filter": source, "ids": ids});
        rhai.task = Some(shared::request(
            window,
            cx,
            false,
            "history.match",
            args,
            move |pane: &mut Self, result: Result<MatchReply, String>, window, cx| {
                let Some(rhai) = pane.rhai.as_mut().filter(|r| r.source == source) else {
                    return;
                };
                rhai.task = None;
                match result {
                    Ok(reply) => {
                        for id in ids {
                            rhai.verdicts.insert(id, false);
                        }
                        for id in reply.items {
                            rhai.verdicts.insert(id, true);
                        }
                        if reply.meta.errors > 0 {
                            rhai.warning = Some(format!(
                                "{} rows failed: {}",
                                reply.meta.errors,
                                reply.meta.error.unwrap_or_default()
                            ));
                        } else if rhai
                            .warning
                            .as_deref()
                            .is_some_and(|w| w.starts_with("Rhai check failed"))
                        {
                            rhai.warning = None;
                        }
                        pane.full = true;
                        pane.recompute(cx);
                        pane.pump(window, cx);
                    }
                    // Only a filter that does not compile stops checking; other failures
                    // (connection changes) retry shortly.
                    Err(e) if e.starts_with("filter:") => {
                        rhai.error = Some(e);
                        pane.full = true;
                        pane.recompute(cx);
                    }
                    Err(e) => {
                        rhai.warning = Some(format!("Rhai check failed: {e}; retrying"));
                        rhai.task = Some(cx.spawn_in(window, async move |this, cx| {
                            cx.background_executor().timer(Duration::from_secs(2)).await;
                            let _ = this.update_in(cx, |pane, window, cx| {
                                if let Some(r) = pane.rhai.as_mut() {
                                    r.task = None;
                                }
                                pane.pump(window, cx);
                            });
                        }));
                    }
                }
            },
        ));
        cx.notify();
    }

    pub(in crate::desktop) fn count(&self, cx: &App) -> usize {
        self.table.read(cx).delegate().len()
    }

    fn recompute(&mut self, cx: &mut Context<Self>) {
        if !self.frozen {
            self.refilter(cx);
            if let Some(before) = self.stall_before.take() {
                self.stall = if self.count(cx) > before {
                    0
                } else {
                    self.stall.saturating_add(1)
                };
            }
        }
        self.refresh_can_load(cx);
    }

    /// Brings the shown rows up to date: only the rows appended since the last pass when
    /// that is all that changed, else every row.
    fn refilter(&mut self, cx: &mut Context<Self>) {
        let traffic = self.traffic.read(cx);
        let filter = &self.filter;
        let verdicts = self.rhai.as_ref().map(|r| &r.verdicts);
        let keep = |r: &&Row| filter(r) && verdicts.is_none_or(|v| v.get(&r.id) == Some(&true));
        let appended = match std::mem::take(&mut self.full) {
            true => None,
            false => self
                .shown
                .as_ref()
                .and_then(|s| s.appended(&traffic.rows, traffic.revision)),
        };
        let update = match appended {
            Some(new) => {
                let first = traffic.rows[0].n;
                let dropped = self.shown.as_ref().is_some_and(|s| first > s.first_n);
                let ns: Vec<u64> = new.iter().filter(keep).map(|r| r.n).collect();
                if ns.is_empty() && !dropped {
                    // Nothing shown changed; counts in the footer might have.
                    self.shown = Shown::of(&traffic.rows, traffic.revision);
                    cx.notify();
                    return;
                }
                Update::Add(ns, dropped.then_some(first))
            }
            None => Update::All(traffic.rows.iter().filter(keep).map(|r| r.n).collect()),
        };
        let selected = self
            .selected
            .as_deref()
            .and_then(|id| traffic.find(id))
            .map(|r| r.n);
        self.shown = Shown::of(&traffic.rows, traffic.revision);
        self.table.update(cx, |t, cx| {
            match update {
                Update::All(ns) => t.delegate_mut().set_rows(ns, cx),
                Update::Add(ns, drop_below) => t.delegate_mut().add_rows(ns, drop_below, cx),
            }
            match selected.and_then(|n| t.delegate().index_of(n)) {
                Some(ix) => t.set_selected_row(ix, cx),
                // The selected exchange is filtered out: highlight no other row.
                None if t.selected_row().is_some() => t.clear_selection(cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    /// The selected exchange `(id, url)`.
    pub(in crate::desktop) fn selection(&self, cx: &App) -> Option<(String, String)> {
        let id = self.selected.as_deref()?;
        let row = self.traffic.read(cx).find(id)?;
        Some((row.id.clone(), row.url.clone()))
    }

    fn select(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let n = self.table.read(cx).delegate().n(ix);
        let Some(row) = n.and_then(|n| self.traffic.read(cx).get(n)) else {
            return;
        };
        if self.selected.as_deref() == Some(row.id.as_str()) {
            return;
        }
        let id = row.id.clone();
        let url = row.url.clone();
        let note = row.note.clone();
        self.selected = Some(id.clone());
        fill(&self.note, note.clone(), window, cx);
        self.note_shown = note;
        self.request.update(cx, |v, cx| {
            v.load(Some(id.clone()), window, cx);
            v.set_url(Some(url.clone()));
        });
        self.response.update(cx, |v, cx| {
            v.load(Some(id), window, cx);
            v.set_url(Some(url));
        });
        cx.notify();
    }

    /// Follows the selected exchange in `Traffic`: empties the viewers when it is no longer
    /// loaded (deleted), and shows a note changed elsewhere unless one is being typed.
    fn sync_selection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = &self.selected else {
            return;
        };
        let note = match self.traffic.read(cx).find(id) {
            None => None,
            Some(row) => {
                let typed = self.note.read(cx).value();
                if !note_refill(&self.note_shown, &typed, &row.note) {
                    return;
                }
                Some(row.note.clone())
            }
        };
        let Some(note) = note else {
            self.selected = None;
            fill(&self.note, "", window, cx);
            self.note_shown.clear();
            self.request.update(cx, |v, cx| v.load(None, window, cx));
            self.response.update(cx, |v, cx| v.load(None, window, cx));
            return;
        };
        fill(&self.note, note.clone(), window, cx);
        self.note_shown = note;
    }

    pub(in crate::desktop) fn clear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.stall = 0;
        self.stall_before = None;
        self.older_task = None;
        self.error = None;
        self.confirm = None;
        self.selected = None;
        fill(&self.note, "", window, cx);
        self.note_shown.clear();
        self.table.update(cx, |t, cx| t.clear_selection(cx));
        self.request.update(cx, |v, cx| v.load(None, window, cx));
        self.response.update(cx, |v, cx| v.load(None, window, cx));
        if let Some(rhai) = &mut self.rhai {
            rhai.verdicts.clear();
            rhai.task = None;
            rhai.error = None;
            rhai.warning = None;
        }
        self.full = true;
        self.recompute(cx);
        self.pump(window, cx);
    }

    /// Sets the highlight of exchanges `ids` (`""` clears it).
    fn highlight(
        &mut self,
        ids: Vec<String>,
        hl: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        // Detached: a later highlight must not drop this one's reply. The ids stored before a
        // failing batch are shown highlighted too.
        shared::spawn(
            window,
            cx,
            move |mut api| async move {
                let mut done: Vec<String> = Vec::with_capacity(ids.len());
                for chunk in ids.chunks(ANNOTATE_BATCH) {
                    let args = json!({"ids": chunk, "hl": hl});
                    if let Err(e) =
                        live::call::<Value>(&mut api, false, "history.annotate", args).await
                    {
                        return Ok((done, Some(e)));
                    }
                    done.extend_from_slice(chunk);
                }
                Ok((done, None))
            },
            move |pane: &mut Self, result: Result<(Vec<String>, Option<String>), String>, _, cx| {
                let (done, failed) = match result {
                    Ok(r) => r,
                    Err(e) => (Vec::new(), Some(e)),
                };
                if !done.is_empty() {
                    pane.traffic
                        .update(cx, |t, cx| t.annotate(&done, Some(hl), None, cx));
                }
                if let Some(e) = failed {
                    pane.error = Some(format!("Cannot set the highlight: {e}"));
                }
            },
        )
        .detach();
        cx.notify();
    }

    /// Saves the note input as the selected exchange's note (blank clears it).
    fn save_note(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // Enter while a save runs: replacing its task would drop its reply.
        if self.note_task.is_some() {
            return;
        }
        let Some((id, _)) = self.selection(cx) else {
            return;
        };
        let note = self.note.read(cx).value().trim().to_owned();
        self.error = None;
        let args = json!({"ids": [id], "note": note});
        self.note_task = Some(shared::request(
            window,
            cx,
            true,
            "history.annotate",
            args,
            move |pane: &mut Self, result: Result<Value, String>, _, cx| {
                pane.note_task = None;
                match result {
                    Ok(_) => {
                        // A later note is shown over this one only while the input holds it.
                        if pane.selected.as_deref() == Some(id.as_str()) {
                            pane.note_shown.clone_from(&note);
                        }
                        pane.traffic
                            .update(cx, |t, cx| t.annotate(&[id], None, Some(&note), cx));
                    }
                    Err(e) => pane.error = Some(format!("Cannot save the note: {e}")),
                }
            },
        ));
        cx.notify();
    }

    /// Selects exchange `id` and puts the cursor in its note.
    fn edit_note(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        let ix = self
            .traffic
            .read(cx)
            .find(id)
            .and_then(|r| self.table.read(cx).delegate().index_of(r.n));
        if let Some(ix) = ix {
            self.table.update(cx, |t, cx| t.set_selected_row(ix, cx));
            self.select(ix, window, cx);
        }
        self.note.update(cx, |s, cx| s.focus(window, cx));
    }

    /// Copies exchange `id`'s request as code (`export.snippet`).
    fn copy_snippet(
        &mut self,
        id: String,
        kind: Snippet,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        let args = json!({"id": id, "format": kind.format()});
        self.copy_task = Some(shared::request(
            window,
            cx,
            true,
            "export.snippet",
            args,
            move |pane: &mut Self, result: Result<SnippetText, String>, _, cx| {
                pane.copy_task = None;
                match result {
                    Ok(s) => cx.write_to_clipboard(ClipboardItem::new_string(s.text)),
                    Err(e) => pane.error = Some(format!("Cannot copy as {}: {e}", kind.label())),
                }
            },
        ));
        cx.notify();
    }

    /// Adds host-name rules for `hosts` to the scope, as excludes when `exclude`.
    fn scope_hosts(
        &mut self,
        hosts: Vec<String>,
        exclude: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        self.scope_task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                for host in hosts {
                    let mut args = json!({"rule": host});
                    if exclude {
                        args["exclude"] = json!(true);
                    }
                    live::call::<Value>(&mut api, false, "scope.add", args).await?;
                }
                Ok(())
            },
            move |pane: &mut Self, result: Result<(), String>, _, _| {
                pane.scope_task = None;
                if let Err(e) = result {
                    pane.error = Some(format!("Cannot edit the scope: {e}"));
                }
            },
        ));
        cx.notify();
    }

    /// Asks to confirm a delete.
    fn ask(&mut self, confirm: Confirm, cx: &mut Context<Self>) {
        self.confirm = Some(confirm);
        cx.notify();
    }

    /// Runs the confirmed delete (`history.rm`), then drops the rows here.
    fn delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // A second delete would drop the first one's reply, leaving its rows shown.
        if self.delete_task.is_some() {
            return;
        }
        let Some(confirm) = self.confirm.take() else {
            return;
        };
        self.error = None;
        let args = match &confirm {
            Confirm::Hosts(hosts) => json!({"hosts": hosts}),
            Confirm::All => json!({"all": true}),
        };
        self.delete_task = Some(shared::request(
            window,
            cx,
            true,
            "history.rm",
            args,
            move |pane: &mut Self, result: Result<Value, String>, window, cx| {
                pane.delete_task = None;
                match (result, confirm) {
                    // The `Traffic` observer forgets a deleted selection.
                    (Ok(_), Confirm::Hosts(hosts)) => {
                        pane.traffic.update(cx, |t, cx| t.remove_hosts(&hosts, cx));
                    }
                    (Ok(_), Confirm::All) => {
                        pane.traffic.update(cx, |t, cx| t.clear(cx));
                        pane.clear(window, cx);
                    }
                    (Err(e), _) => pane.error = Some(format!("Cannot delete history: {e}")),
                }
            },
        ));
        cx.notify();
    }

    /// The delete confirmation strip.
    fn confirm_strip(&self, cx: &mut Context<Self>) -> Option<Div> {
        let text = match self.confirm.as_ref()? {
            Confirm::Hosts(hosts) => {
                format!("Delete every recorded exchange of {}?", host_list(hosts))
            }
            Confirm::All => "Delete every recorded exchange in this project?".to_owned(),
        };
        let t = cx.theme();
        Some(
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
                .child(widgets::label("This cannot be undone.", cx))
                .child(
                    widgets::button((self.id, 4usize), "Cancel", cx)
                        .ghost()
                        .on_click(cx.listener(|pane, _, _, cx| {
                            pane.confirm = None;
                            cx.notify();
                        })),
                )
                .child(
                    widgets::button((self.id, 5usize), "Delete", cx)
                        .danger()
                        .disabled(self.delete_task.is_some())
                        .on_click(cx.listener(|pane, _, window, cx| pane.delete(window, cx))),
                ),
        )
    }

    /// Shown, loaded and project counts, marked rows, and "Load older".
    fn footer(&self, cx: &mut Context<Self>) -> Div {
        let traffic = self.traffic.read(cx);
        let loaded = traffic.rows.len() as u64;
        let at_cap = traffic.rows.len() >= traffic::CAP;
        let has_older = traffic.older.is_some();
        let total = traffic.total.max(loaded);
        let loading = self.older_task.is_some();
        let marked = self.table.read(cx).delegate().marked.len();
        let mut label = format!(
            "{} shown · {} of {} loaded",
            group(self.count(cx) as u64),
            group(loaded),
            group(total)
        );
        if marked >= 2 {
            label.push_str(&format!(" · {} selected", group(marked as u64)));
        }
        v_flex()
            .flex_none()
            .when_some(self.error.clone(), |d, e| {
                d.child(widgets::banner(e, cx.theme().danger))
            })
            .children(self.confirm_strip(cx))
            .child(
                widgets::toolbar(cx)
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .child(widgets::label(label, cx))
                    .when(at_cap && has_older, |d| {
                        d.child(widgets::label(
                            "In-memory limit of 200,000 rows reached — narrow the filter",
                            cx,
                        ))
                    })
                    .child(div().flex_1())
                    .when(self.delete_task.is_some(), |d| {
                        d.child(widgets::label("Deleting…", cx))
                    })
                    .when(loading, |d| d.child(widgets::label("Loading…", cx)))
                    .child(
                        widgets::button((self.id, 2usize), "Load older", cx)
                            .ghost()
                            .disabled(!has_older || loading || at_cap)
                            .on_click(
                                cx.listener(|pane, _, window, cx| {
                                    pane.load_older(true, window, cx)
                                }),
                            ),
                    ),
            )
    }

    /// The selected exchange's note input and "Save note".
    fn note_strip(&self, cx: &mut Context<Self>) -> Div {
        let selected = self.selected.is_some();
        widgets::toolbar(cx)
            .border_b_1()
            .border_color(cx.theme().border)
            .child(widgets::label("Note", cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(widgets::input(&self.note, "Note", cx).disabled(!selected)),
            )
            .child(
                widgets::button((self.id, 3usize), "Save note", cx)
                    .ghost()
                    .disabled(!selected || self.note_task.is_some())
                    .on_click(cx.listener(|pane, _, window, cx| pane.save_note(window, cx))),
            )
    }

    fn send_selected(&mut self, tool: Tool, window: &mut Window, cx: &mut Context<Self>) {
        if let Some((id, url)) = self.selection(cx) {
            (self.send)(
                ToolEvent::SendTo(tool, Handoff::Exchange { id, url }),
                window,
                cx,
            );
        }
    }
}

impl Render for HistoryPane {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if std::mem::take(&mut self.pump_pending) {
            self.pump(window, cx);
        }
        let height = window.viewport_size().height;
        let width = window.viewport_size().width;
        v_flex()
            .size_full()
            .min_h_0()
            .overflow_hidden()
            .key_context("KageHistory")
            .on_action(cx.listener(|pane, _: &SendToRepeater, window, cx| {
                pane.send_selected(Tool::Repeater, window, cx)
            }))
            .on_action(cx.listener(|pane, _: &SendToIntruder, window, cx| {
                pane.send_selected(Tool::Intruder, window, cx)
            }))
            .child(
                v_resizable(self.id)
                    .child(
                        resizable_panel()
                            .size(height * 0.32)
                            .size_range(px(80.)..height * 0.8)
                            .child(
                                v_flex()
                                    .size_full()
                                    .min_h_0()
                                    .child(
                                        div().flex_1().min_h_0().child(
                                            grid::table(&self.table, cx)
                                                .accessibility_label("HTTP history"),
                                        ),
                                    )
                                    .child(self.footer(cx)),
                            ),
                    )
                    .child(
                        resizable_panel().child(
                            v_flex()
                                .size_full()
                                .border_t_1()
                                .border_color(cx.theme().border)
                                .child(self.note_strip(cx))
                                .child(
                                    div().flex_1().min_h_0().child(
                                        h_resizable((self.id, 1usize))
                                            .child(
                                                resizable_panel()
                                                    .size(width * 0.45)
                                                    .child(self.request.clone()),
                                            )
                                            .child(
                                                resizable_panel().child(
                                                    div()
                                                        .size_full()
                                                        .border_l_1()
                                                        .border_color(cx.theme().border)
                                                        .child(self.response.clone()),
                                                ),
                                            ),
                                    ),
                                ),
                        ),
                    ),
            )
    }
}

/// Whether the note input should show the row's note `row`: it changed from the one shown and
/// the input still holds that one (nothing typed over it).
fn note_refill(shown: &str, typed: &str, row: &str) -> bool {
    row != shown && typed.trim() == shown
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn note_refills_only_untouched_input() {
        assert!(note_refill("a", "a", "b"));
        assert!(!note_refill("a", "a x", "b"), "typed text stays");
        assert!(!note_refill("a", "a", "a"), "unchanged note");
    }

    #[test]
    fn groups_thousands() {
        assert_eq!(group(0), "0");
        assert_eq!(group(999), "999");
        assert_eq!(group(6000), "6,000");
        assert_eq!(group(200_000), "200,000");
        assert_eq!(group(1_234_567), "1,234,567");
    }

    /// Rows numbered `first..first + len`, with varied times, lengths, hosts and methods.
    fn rows(first: u64, len: u64) -> Vec<Row> {
        (first..first + len)
            .map(|n| Row {
                id: format!("r{n}"),
                // Out of arrival order, some sharing a time.
                t: 1_700_000_000 + ((n * 37) % 11) as i64 * 86_400,
                m: if n % 3 == 0 { "POST" } else { "GET" }.into(),
                url: format!("https://h{}.test/p{}?q={}", n % 4, n % 5, n % 2),
                len: ((n * 7919) % 1000) as i64,
                s: [200, 404, 500][(n % 3) as usize],
                n,
                ..Row::default()
            })
            .collect()
    }

    fn getter<'a>(rows: &'a [Row]) -> impl Fn(u64) -> Option<&'a Row> {
        move |n| rows.get(usize::try_from(n.checked_sub(rows.first()?.n)?).ok()?)
    }

    #[test]
    fn sort_keys_order_time_and_numbers_as_numbers() {
        let at = |t, len| Row {
            t,
            len,
            ..Row::default()
        };
        // 23:00 on day 1 sorts before 01:00 on day 2, though its time of day is later.
        let late_day1 = at(86_400 + 23 * 3600, 0);
        let early_day2 = at(2 * 86_400 + 3600, 0);
        assert!(Col::Time.sort_key(&late_day1) < Col::Time.sort_key(&early_day2));
        // 9 < 10 < 100 as numbers, not as text.
        let lens = [at(0, 100), at(0, 9), at(0, 10)];
        let mut keys: Vec<Key> = lens.iter().map(|r| Col::Length.sort_key(r)).collect();
        keys.sort();
        assert_eq!(keys, [Key::Int(9), Key::Int(10), Key::Int(100)]);
        let post = Row {
            m: "POST".into(),
            url: "https://a.test/".into(),
            ..Row::default()
        };
        assert_eq!(Col::Params.sort_key(&post), Key::Int(1));
        assert_eq!(Col::Params.text(&post), "✓");
        let get = Row {
            m: "GET".into(),
            url: "https://a.test/".into(),
            ..Row::default()
        };
        assert_eq!(Col::Params.sort_key(&get), Key::Int(0));
        assert_eq!(Col::Host.sort_key(&get), Key::Text("a.test".into()));
    }

    #[test]
    fn sorting_by_time_is_chronological_across_days() {
        let all = rows(1, 30);
        let mut ns: Vec<u64> = all.iter().map(|r| r.n).collect();
        sort_rows(&mut ns, Some((Col::Time, false)), getter(&all));
        let ts: Vec<(i64, u64)> = ns.iter().map(|&n| (all[n as usize - 1].t, n)).collect();
        assert!(ts.is_sorted(), "{ts:?}");
    }

    #[test]
    fn merging_appended_rows_equals_sorting_everything() {
        let keep = |r: &&Row| r.s != 500;
        let sorts = [
            None,
            Some((Col::Time, false)),
            Some((Col::Time, true)),
            Some((Col::Length, true)),
            Some((Col::Host, false)),
            Some((Col::Params, true)),
            Some((Col::N, false)),
        ];
        for by in sorts {
            for evicted in [0, 7] {
                let old = rows(1, 40);
                let mut shown: Vec<u64> = old.iter().filter(keep).map(|r| r.n).collect();
                sort_rows(&mut shown, by, getter(&old));
                let mark = Shown::of(&old, 40).unwrap();

                // 25 rows arrive; the oldest `evicted` are dropped past the cap.
                let now = rows(1 + evicted, 40 + 25 - evicted);
                let new = mark.appended(&now, 65).expect("only appended");
                assert_eq!(new.len(), 25);
                let ns: Vec<u64> = new.iter().filter(keep).map(|r| r.n).collect();
                let drop_below = (evicted > 0).then_some(now[0].n);
                merge_rows(&mut shown, ns, drop_below, by, getter(&now));

                let mut full: Vec<u64> = now.iter().filter(keep).map(|r| r.n).collect();
                sort_rows(&mut full, by, getter(&now));
                assert_eq!(shown, full, "{by:?}, {evicted} evicted");
            }
        }
    }

    #[test]
    fn other_changes_need_a_full_pass() {
        let old = rows(10, 10);
        let mark = Shown::of(&old, 5).unwrap();
        assert_eq!(mark.appended(&old, 5).map(<[Row]>::len), Some(0));
        // Annotated (or a row removed) without appending: the revision moved anyway.
        assert!(mark.appended(&old, 6).is_none());
        // Older rows inserted in front.
        assert!(mark.appended(&rows(5, 15), 10).is_none());
        // Renumbered: another row now has the last number.
        let mut shifted = rows(10, 12);
        shifted.rotate_left(1);
        for (i, row) in shifted.iter_mut().enumerate() {
            row.n = 10 + i as u64;
        }
        assert!(mark.appended(&shifted, 7).is_none());
        // Cleared.
        assert!(mark.appended(&[], 6).is_none());
        // Every shown row evicted.
        assert!(mark.appended(&rows(30, 5), 30).is_none());
    }

    #[test]
    fn host_lists_stay_short() {
        let hosts = |n: usize| (0..n).map(|i| format!("h{i}")).collect::<Vec<_>>();
        assert_eq!(host_list(&hosts(1)), "h0");
        assert_eq!(host_list(&hosts(2)), "h0 and h1");
        assert_eq!(host_list(&hosts(5)), "h0, h1, h2 and 2 more");
    }
}

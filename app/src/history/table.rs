//! The HTTP history table over `Traffic` rows (Proxy, Logger, Target): ⌘/Shift-click
//! marking, highlights and notes, and the context menu (Send to …, scope, delete).

use std::{
    cell::Cell,
    cmp::Ordering,
    collections::{HashMap, HashSet, VecDeque},
    rc::Rc,
    time::Duration,
};

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName, Sizable,
        button::{Button, ButtonVariants},
        h_flex, h_resizable,
        input::{InputEvent, InputState},
        menu::{DropdownMenu, PopupMenu, PopupMenuItem},
        resizable_panel,
        table::{Column, ColumnSort, TableDelegate, TableEvent, TableState},
        tooltip::Tooltip,
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};

use kage_http::msg::Snippet;
use kage_query::{TextOpts, Tri, url::hostname};

use super::super::{
    actions::{
        DeleteRows, ImportHar, OpenBrowser, SelectAllRows, SendToIntruder, SendToRepeater, dispatch,
    },
    events, field, fill,
    grid::{self, Grid, GridRow},
    live::{self, Page, Row},
    message::{MessageView, Part},
    preferences::{Tool, ViewPrefs},
    shared::{self, Handoff, ToolEvent},
    traffic::{self, Removal, Traffic},
    versions, widgets,
};
use super::filter::Filter;
use serde::Deserialize;
use serde_json::{Value, json};

pub(in crate::desktop) type SendFn = Rc<dyn Fn(ToolEvent, &mut Window, &mut App)>;
/// Clears the filter that hides every row.
type OnClear = Rc<dyn Fn(&mut Window, &mut App)>;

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
/// Ids one `history.rm` call takes at most (`MAX_RM_IDS`).
const RM_BATCH: usize = 10_000;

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
    Protocol,
    Tls,
    Ip,
    Edited,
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
    /// The column of header `name` among `cols`.
    fn named(cols: &[Col], name: &str) -> Option<Col> {
        cols.iter().copied().find(|c| c.name() == name)
    }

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
            Col::Protocol => "Protocol",
            Col::Tls => "TLS",
            Col::Ip => "IP",
            Col::Edited => "Edited",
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
            Col::Protocol => 80.,
            Col::Tls => 48.,
            Col::Ip => 130.,
            Col::Edited => 120.,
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
            Col::Host => kage_query::url::host_of(&row.url).to_owned(),
            Col::Method => row.m.clone(),
            Col::Url => {
                let (path, query) = kage_query::url::path_query(&row.url);
                if query.is_empty() {
                    path.to_owned()
                } else {
                    format!("{path}?{query}")
                }
            }
            Col::Path => kage_query::url::path_query(&row.url).0.to_owned(),
            Col::Query => kage_query::url::path_query(&row.url).1.to_owned(),
            Col::Params => if traffic::has_params(row) { "✓" } else { "" }.to_owned(),
            Col::Status if row.s == 0 => String::new(),
            Col::Status => row.s.to_string(),
            Col::Protocol if row.proto == "HTTP/2.0" => "HTTP/2".to_owned(),
            Col::Protocol => row.proto.clone(),
            Col::Tls => if kage_query::Exchange::url(row)
                .split_once("://")
                .is_some_and(|(s, _)| {
                    s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("wss")
                }) {
                "✓"
            } else {
                ""
            }
            .to_owned(),
            Col::Ip => row.ip.clone(),
            Col::Edited => versions::mark(row.edited, row.dropped),
            Col::Length => row.len.to_string(),
            Col::Mime => row
                .ct
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned(),
            Col::Ext => {
                kage_query::url::extension(kage_query::url::path_query(&row.url).0).to_owned()
            }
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
    new.sort_unstable();
    new.dedup();
    let Some((col, desc)) = by else {
        // Newest first.
        new.reverse();
        if rows.first().is_none_or(|&top| new[new.len() - 1] > top) {
            // Every new row is newer.
            rows.splice(0..0, new);
            return;
        }
        let mut out = Vec::with_capacity(rows.len() + new.len());
        let (mut i, mut j) = (0, 0);
        while i < rows.len() && j < new.len() {
            match rows[i].cmp(&new[j]) {
                Ordering::Greater => {
                    out.push(rows[i]);
                    i += 1;
                }
                Ordering::Less => {
                    out.push(new[j]);
                    j += 1;
                }
                Ordering::Equal => {
                    out.push(rows[i]);
                    i += 1;
                    j += 1;
                }
            }
        }
        out.extend_from_slice(&rows[i..]);
        out.extend_from_slice(&new[j..]);
        *rows = out;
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
        done = at;
        // Already shown.
        if rows.get(at) != Some(&key.1) {
            out.push(key.1);
        }
    }
    out.extend_from_slice(&rows[done..]);
    *rows = out;
}

/// Where a table's rows live.
pub(in crate::desktop) enum RowSource {
    /// `Traffic`, by row number.
    Traffic,
    /// A frozen snapshot of visible `Traffic` rows (sorted by ascending `Row::n`), immune to
    /// `Traffic::insert_older` renumbering, `backlog` reloads, and `CAP` eviction.
    Snapshot(Vec<Row>),
    /// A server search's results: row `n` is result `n` (1-based), oldest last.
    Server(Vec<Row>),
}

/// The rows a table reads.
#[derive(Clone, Copy)]
enum Src<'a> {
    Traffic(&'a Traffic),
    Snapshot(&'a [Row]),
    Server(&'a [Row]),
}

impl<'a> Src<'a> {
    fn of(source: &'a RowSource, traffic: &'a Entity<Traffic>, cx: &'a App) -> Self {
        match source {
            RowSource::Traffic => Src::Traffic(traffic.read(cx)),
            RowSource::Snapshot(rows) => Src::Snapshot(rows),
            RowSource::Server(rows) => Src::Server(rows),
        }
    }

    fn get(self, n: u64) -> Option<&'a Row> {
        match self {
            Src::Traffic(t) => t.get(n),
            Src::Snapshot(rows) => rows
                .binary_search_by_key(&n, |r| r.n)
                .ok()
                .map(|at| &rows[at]),
            Src::Server(rows) => rows.get(usize::try_from(n.checked_sub(1)?).ok()?),
        }
    }

    fn find(self, id: &str) -> Option<&'a Row> {
        match self {
            Src::Traffic(t) => t.find(id),
            Src::Snapshot(rows) | Src::Server(rows) => rows.iter().find(|r| r.id == id),
        }
    }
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
    /// The columns shown, in order.
    cols: Vec<Col>,
    /// Every column the table offers, in default order.
    all_cols: &'static [Col],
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
    source: RowSource,
}

impl HistoryTable {
    fn new(
        traffic: Entity<Traffic>,
        all_cols: &'static [Col],
        shown: Option<&[String]>,
        send: SendFn,
        pane: WeakEntity<HistoryPane>,
    ) -> Self {
        Self {
            traffic,
            rows: Vec::new(),
            cols: shown_cols(all_cols, shown),
            all_cols,
            sort: None,
            send,
            can_load: Rc::default(),
            pane,
            marked: HashSet::new(),
            anchor: None,
            source: RowSource::Traffic,
        }
    }

    fn src<'a>(&'a self, cx: &'a App) -> Src<'a> {
        Src::of(&self.source, &self.traffic, cx)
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
        let src = Src::of(&self.source, &self.traffic, cx);
        merge_rows(&mut self.rows, ns, drop_below, by, |n| src.get(n));
        if drop_below.is_some() {
            self.prune_marks(cx);
        }
    }

    /// Stops showing rows `ns`.
    pub(in crate::desktop) fn remove_rows(&mut self, ns: &HashSet<u64>, cx: &App) {
        self.rows.retain(|n| !ns.contains(n));
        self.prune_marks(cx);
    }

    pub(in crate::desktop) fn len(&self) -> usize {
        self.rows.len()
    }

    /// The row number shown at `row_ix`.
    pub(in crate::desktop) fn n(&self, row_ix: usize) -> Option<u64> {
        self.rows.get(row_ix).copied()
    }

    pub(in crate::desktop) fn index_of(&self, n: u64) -> Option<usize> {
        match self.sort_by() {
            // Newest first: numbers descend.
            None => self.rows.binary_search_by(|x| n.cmp(x)).ok(),
            Some(_) => self.rows.iter().position(|&x| x == n),
        }
    }

    fn sort_by(&self) -> SortBy {
        match self.sort {
            Some((col, sort)) if sort != ColumnSort::Default => {
                Some((self.cols[col], sort == ColumnSort::Descending))
            }
            // Search results list in result order (newest first).
            _ if matches!(self.source, RowSource::Server(_)) => Some((Col::N, false)),
            _ => None,
        }
    }

    fn apply_sort(&mut self, cx: &App) {
        let by = self.sort_by();
        let src = Src::of(&self.source, &self.traffic, cx);
        sort_rows(&mut self.rows, by, |n| src.get(n));
    }

    /// Unmarks rows no longer shown, so the menu never acts on hidden rows.
    fn prune_marks(&mut self, cx: &App) {
        if self.marked.is_empty() {
            return;
        }
        let traffic = self.src(cx);
        let mut kept = HashSet::new();
        for row in self.rows.iter().filter_map(|&n| traffic.get(n)) {
            if self.marked.contains(&row.id) {
                kept.insert(row.id.clone());
            }
        }
        self.marked = kept;
    }

    fn id_at(&self, row_ix: usize, cx: &App) -> Option<String> {
        let traffic = self.src(cx);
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
            let traffic = self.src(cx);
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
        let traffic = self.src(cx);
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

    /// Marks every shown row (⌘A).
    fn mark_all(&mut self, cx: &App) {
        let src = self.src(cx);
        self.marked = self
            .rows
            .iter()
            .filter_map(|&n| src.get(n))
            .map(|r| r.id.clone())
            .collect();
    }

    /// The ids Delete acts on: the marked rows, else `selected_id` when still shown in the
    /// table, else `selected_row`.
    fn delete_ids(
        &self,
        selected_id: Option<&str>,
        selected_row: Option<usize>,
        cx: &App,
    ) -> Vec<String> {
        let src = self.src(cx);
        resolve_delete_ids(
            &self.marked,
            &self.rows,
            selected_id,
            selected_row,
            |n| src.get(n),
            |id| src.find(id).and_then(|r| self.index_of(r.n)),
        )
    }

    /// Shows or hides column `col` (one column always stays).
    fn toggle_col(&mut self, col: Col) {
        toggle_col_state(&mut self.cols, self.all_cols, &mut self.sort, col);
    }

    /// The shown column names, as persisted.
    fn col_names(&self) -> Vec<String> {
        self.cols.iter().map(|c| c.name().to_owned()).collect()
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
        let mut hosts: Vec<String> = targets.iter().map(|t| hostname(&t.url)).collect();
        hosts.sort_unstable();
        hosts.dedup();
        let hosts: Rc<[String]> = hosts.into();
        let mut menu = menu;

        let sends = SEND_TARGETS
            .iter()
            .map(|&tool| (tool, format!("Send to {}", tool.label())))
            .chain([(Tool::Identity, "Send to Authz".to_owned())]);
        {
            let send = self.send.clone();
            let ids = ids.to_vec();
            let pack = self.send.clone();
            let pack_ids = ids.to_vec();
            menu = menu.item(PopupMenuItem::new("Export selection as .kpack…").on_click(
                move |_, window, cx| {
                    pack(
                        ToolEvent::ExportPack(Box::new(super::super::pack_export::PackTarget {
                            hosts: Vec::new(),
                            ids: pack_ids.clone(),
                        })),
                        window,
                        cx,
                    )
                },
            ));
            let report = self.send.clone();
            let first = ids[0].clone();
            menu = menu.item(
                PopupMenuItem::new("Report issue…")
                    .disabled(!single)
                    .on_click(move |_, window, cx| {
                        report(ToolEvent::NewIssue(Some(first.clone())), window, cx)
                    }),
            );
            menu = menu.item(
                PopupMenuItem::new("Active scan…").on_click(move |_, window, cx| {
                    send(
                        ToolEvent::Scan(Box::new(super::super::scan_launch::ScanTarget {
                            ids: ids.clone(),
                            ..Default::default()
                        })),
                        window,
                        cx,
                    )
                }),
            );
        }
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
        {
            let send = self.send.clone();
            let handoff = exchanges[0].clone();
            menu = menu.item(
                PopupMenuItem::new("Test hook on this exchange")
                    .disabled(!single)
                    .on_click(move |_, window, cx| {
                        send(
                            ToolEvent::SendTo(Tool::Scripts, handoff.clone()),
                            window,
                            cx,
                        )
                    }),
            );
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
        for kind in [Snippet::Curl, Snippet::Python, Snippet::Raw] {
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
        let (by_id, delete_ids) = (self.pane.clone(), ids.clone());
        let ids_label = match ids.len() {
            1 => "Delete exchange…".to_owned(),
            n => format!("Delete {n} exchanges…"),
        };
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
                PopupMenuItem::new(ids_label)
                    .danger()
                    .on_click(move |_, _, cx| {
                        let ids = delete_ids.to_vec();
                        let _ = by_id.update(cx, |p, cx| p.ask(Confirm::Ids(ids), cx));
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
        let mut c = Column::new(col.name(), col.name())
            .width(px(col.width()))
            .sortable();
        // A rebuild (column shown or hidden) keeps the sort arrow of the sorted column.
        if let Some((_, sort)) = self.sort.filter(|&(ix, _)| ix == col_ix) {
            c = c.sort(sort);
        }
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
        // The table is leased while it calls this: reselect once that is over so
        // `TableState::selected_row()` stays synced with `HistoryPane.selected`.
        let pane = self.pane.clone();
        cx.defer(move |cx| {
            let _ = pane.update(cx, |p, cx| p.reselect(cx));
        });
    }

    fn move_column(
        &mut self,
        col_ix: usize,
        to_ix: usize,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) {
        if col_ix >= self.cols.len() || to_ix >= self.cols.len() {
            return;
        }
        let sorted = self.sort.map(|(ix, s)| (self.cols[ix], s));
        let col = self.cols.remove(col_ix);
        self.cols.insert(to_ix, col);
        self.sort = sorted.and_then(|(c, s)| Some((self.cols.iter().position(|&x| x == c)?, s)));
        // The table is leased while it calls this: the pane reads it once that is over.
        let pane = self.pane.clone();
        cx.defer(move |cx| {
            let _ = pane.update(cx, |p, cx| p.columns_changed(cx));
        });
    }

    fn render_tr(
        &mut self,
        row_ix: usize,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> Stateful<Div> {
        let tr = div().id(("row", row_ix));
        let traffic = self.src(cx);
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
        let traffic = self.src(cx);
        let row = self.rows.get(row_ix).and_then(|&n| traffic.get(n));
        let text = row.map(|r| col.text(r)).unwrap_or_default();
        let t = cx.theme();
        let tone = match (col, row.map(|r| r.s)) {
            (Col::Status, Some(s)) if s >= 500 => Some(t.danger),
            (Col::Status, Some(s)) if s >= 400 => Some(t.warning),
            (Col::Edited, _) if row.is_some_and(|r| !r.dropped.is_empty()) => Some(t.danger),
            _ => None,
        };
        let words = row
            .filter(|_| col == Col::Edited)
            .map(|r| versions::mark_words(r.edited, r.dropped, r.original_only))
            .filter(|w| !w.is_empty());
        div()
            .id(("cell", col_ix))
            .w_full()
            .truncate()
            .when_some(tone, |d, c| d.text_color(c))
            .child(text)
            .when_some(words, |d, w| {
                d.tooltip(move |window, cx| Tooltip::new(w.clone()).build(window, cx))
            })
    }

    fn cell_label(&self, row_ix: usize, col_ix: usize, cx: &App) -> Option<SharedString> {
        let row = self.src(cx).get(*self.rows.get(row_ix)?)?;
        let label = match self.cols[col_ix] {
            Col::Edited => versions::mark_words(row.edited, row.dropped, row.original_only),
            col => col.text(row),
        };
        Some(label.into())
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
            .and_then(|&n| self.src(cx).get(n))
            .map(|r| hostname(&r.url))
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

/// Exchanges one `history.match` call checks.
const RHAI_BATCH: usize = 200;
/// Exchanges one `history.query` call checks.
const QUERY_BATCH: usize = 200;
/// Verdicts kept before those of rows no longer listed are dropped.
const RHAI_VERDICTS: usize = 100_000;
/// "All history" keeps fetching pages until it shows this many rows (or made `SERVER_CALLS`
/// calls); scrolling loads more.
const SERVER_ROWS: usize = 300;
const SERVER_CALLS: u8 = 20;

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

/// Where the header and body check (`history.query`) stands, for the footer.
pub(in crate::desktop) struct SearchStatus {
    pub busy: bool,
    pub pending: usize,
    pub error: Option<String>,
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

/// A `history.ls --q` page.
#[derive(Deserialize)]
struct ServerPage {
    items: Vec<Row>,
    #[serde(default)]
    meta: ServerMeta,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ServerMeta {
    next: Option<String>,
    scanned: u64,
    rhai_errors: usize,
    rhai_error: Option<String>,
}

/// Parameters for an "All history" server search (`HistoryPane::set_server`).
pub(in crate::desktop) struct ServerQuery {
    pub q: String,
    pub opts: TextOpts,
    pub scope_in: bool,
    pub scope_rev: u64,
    /// Optional inclusive lower timestamp bound (`history.ls --since`, unix seconds).
    pub since: Option<i64>,
}

/// "All history": the query kaged runs over every recorded exchange, paged.
struct ServerSearch {
    q: String,
    opts: TextOpts,
    scope_in: bool,
    /// The scope revision the search ran under (in-scope searches restart on a scope edit).
    scope_rev: u64,
    /// Optional inclusive lower timestamp bound (`history.ls --since`, unix seconds).
    since: Option<i64>,
    /// Active Rhai filter script (`history.ls --filter`).
    rhai: Option<String>,
    /// Where the next page starts; `None` at the end (or before the first page).
    next: Option<String>,
    /// A page arrived: `next == None` means the end of history.
    started: bool,
    scanned: u64,
    /// Cumulative Rhai evaluation/timeout errors across fetched pages.
    rhai_errors: usize,
    task: Option<Task<()>>,
    /// Pages fetched without the user scrolling.
    calls: u8,
    error: Option<String>,
}

impl ServerSearch {
    /// Whether this search matches all query parameters.
    fn same(
        &self,
        q: &str,
        opts: &TextOpts,
        scope_in: bool,
        scope_rev: u64,
        since: Option<i64>,
        rhai: Option<&str>,
    ) -> bool {
        self.q == q
            && self.opts == *opts
            && self.scope_in == scope_in
            && self.scope_rev == scope_rev
            && self.since == since
            && self.rhai.as_deref() == rhai
    }

    /// Resets cursors to start fetching from page 1 again (e.g. Rhai filter changed).
    fn restart(&mut self) {
        self.next = None;
        self.started = false;
        self.scanned = 0;
        self.rhai_errors = 0;
        self.task = None;
        self.calls = 0;
        self.error = None;
    }

    /// Resets this search to an empty finished state (e.g. after "Clear all history…").
    fn reset_empty(&mut self) {
        self.restart();
        self.started = true;
    }
}

/// Builds the `history.ls` RPC arguments for one page of `s`.
fn server_ls_args(s: &ServerSearch) -> Value {
    let mut args = json!({
        "q": s.q,
        "q_opts": {
            "regex": s.opts.regex,
            "case": s.opts.case,
            "negative": s.opts.negative,
            "deep": s.opts.deep,
        },
        "scope": if s.scope_in { "in" } else { "all" },
        "limit": 200,
    });
    if let Some(since) = s.since {
        args["since"] = json!(since.to_string());
    }
    if let Some(filter) = &s.rhai {
        args["filter"] = json!(filter);
    }
    if let Some(c) = &s.next {
        args["cursor"] = json!(c);
    }
    args
}

/// One `rewrite.trace` line: what a rule, a hook or Intercept did.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct TraceRow {
    seq: i64,
    phase: String,
    source_kind: String,
    rule_id: i64,
    hook_id: i64,
    action: String,
    field: String,
    outcome: String,
    reason: String,
    after: String,
    /// The name the rule or hook had then.
    name: String,
}

impl TraceRow {
    /// The Rule cell: `rule 3 name`, `hook 2 name`; empty for Intercept.
    fn rule(&self) -> String {
        let (kind, id) = match (self.hook_id, self.rule_id) {
            (0, 0) => return self.name.clone(),
            (0, rule) => ("rule", rule),
            (hook, _) => ("hook", hook),
        };
        format!("{kind} {id} {}", self.name).trim_end().to_owned()
    }
}

#[derive(Deserialize)]
struct TraceReply {
    items: Vec<TraceRow>,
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
    /// renumbered or removed: each bumps the revision without appending.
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
    Ids(Vec<String>),
    All,
}

/// The `export.snippet` reply.
#[derive(Deserialize)]
struct SnippetText {
    text: String,
}

fn snippet_args(id: &str, kind: Snippet, version: Option<&str>) -> Value {
    let mut args = json!({"id": id, "format": kind.format()});
    if let Some(version) = version {
        args["version"] = json!(version);
    }
    args
}

/// A row's verdict: the filter, then kaged's header/body answer, ANDed with the Rhai filter's
/// (no verdict yet: unknown).
fn verdict(
    filter: &Filter,
    checks: &HashMap<String, bool>,
    rhai: Option<&RhaiFilter>,
    r: &Row,
) -> Tri {
    let mut v = filter.local(r);
    if v == Tri::Unknown
        && let Some(&yes) = checks.get(&r.id)
    {
        v = yes.into();
    }
    if v == Tri::No {
        return Tri::No;
    }
    match rhai.map(|f| f.verdicts.get(&r.id)) {
        None | Some(Some(true)) => v,
        Some(Some(false)) => Tri::No,
        Some(None) => Tri::Unknown,
    }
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
    /// kaged's verdicts (`history.query`) on rows whose header/body terms the filter cannot
    /// answer; cleared when the query changes.
    query_checks: HashMap<String, bool>,
    /// Loaded rows (newest first) whose verdict is unknown: kaged checks them in batches.
    /// Entries decided since are dropped lazily.
    pending: VecDeque<u64>,
    query_task: Option<Task<()>>,
    query_error: Option<String>,
    rhai: Option<RhaiFilter>,
    /// `Traffic::annotated` and `Traffic::removed` as last handled.
    annotated_seen: u64,
    removed_seen: u64,
    /// "All history": rows come from kaged instead of `Traffic`.
    server: Option<ServerSearch>,
    /// The filter changed: the next render asks about rows it now keeps.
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
    /// The selected exchange's rewrite trace (edited or dropped rows).
    trace: Option<Vec<TraceRow>>,
    trace_open: bool,
    trace_task: Option<Task<()>>,
    trace_table: Entity<TableState<Grid>>,
    copy_task: Option<Task<()>>,
    scope_task: Option<Task<()>>,
    delete_task: Option<Task<()>>,
    confirm: Option<Confirm>,
    filtered: bool,
    on_clear_filter: Option<OnClear>,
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
        let shown = cx.global::<ViewPrefs>().columns.get(id).cloned();
        let delegate = HistoryTable::new(
            traffic.clone(),
            cols,
            shown.as_deref(),
            send.clone(),
            cx.weak_entity(),
        );
        let can_load = delegate.can_load.clone();
        // The table marks rows itself on ⌘/Shift-click (`HistoryTable::click`).
        let table = cx.new(|cx| {
            TableState::new(delegate, window, cx)
                .col_movable(true)
                .select_on_modifier_click(false)
        });
        let note = field("Note on this exchange (Enter saves)", window, cx);
        let trace_table = grid::state(
            Grid::new(&[
                ("Phase", 80.),
                ("Source", 70.),
                ("Rule", 160.),
                ("Action", 120.),
                ("Field", 120.),
                ("Outcome", 80.),
                ("Reason", 240.),
                ("After", 240.),
            ]),
            window,
            cx,
        );
        let (annotated_seen, removed_seen) = {
            let t = traffic.read(cx);
            (t.annotated, t.removed)
        };
        let subscriptions = vec![
            cx.observe_in(&traffic, window, |pane, _, window, cx| {
                pane.recompute(cx);
                pane.follow_annotations(cx);
                pane.follow_removals(cx);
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
            filter: Filter::all(),
            query_checks: HashMap::new(),
            pending: VecDeque::new(),
            query_task: None,
            query_error: None,
            rhai: None,
            annotated_seen,
            removed_seen,
            server: None,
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
            trace: None,
            trace_open: false,
            trace_task: None,
            trace_table,
            copy_task: None,
            scope_task: None,
            delete_task: None,
            confirm: None,
            filtered: false,
            on_clear_filter: None,
            _subscriptions: subscriptions,
        };
        // A pane opened over loaded traffic (a detached window) lists it at once.
        pane.recompute(cx);
        pane
    }

    /// Whether older exchanges (or the next search page) can load now; `manual` ("Load
    /// older") ignores stalls.
    fn may_load(&self, manual: bool, cx: &App) -> bool {
        if let Some(s) = &self.server {
            return s.task.is_none() && s.next.is_some() && s.error.is_none();
        }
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

    /// Reads the page of exchanges before the oldest one loaded (in "All history", the next
    /// page of results).
    fn load_older(&mut self, manual: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.server.is_some() {
            if let Some(s) = self.server.as_mut() {
                s.calls = 0;
                s.error = None;
            }
            self.fetch_server(window, cx);
            return;
        }
        if !self.may_load(manual, cx) {
            return;
        }
        let Some(cursor) = self.traffic.read(cx).older.clone() else {
            return;
        };
        let before = self.count(cx);
        self.error = None;
        let args = json!({"limit": 500, "scope": "all", "cursor": cursor, "count": false});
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

    pub(in crate::desktop) fn set_filtered(&mut self, filtered: bool, cx: &mut Context<Self>) {
        if self.filtered != filtered {
            self.filtered = filtered;
            cx.notify();
        }
    }

    pub(in crate::desktop) fn set_on_clear_filter(&mut self, on_clear: OnClear) {
        self.on_clear_filter = Some(on_clear);
    }

    pub(in crate::desktop) fn set_filter(&mut self, filter: Filter, cx: &mut Context<Self>) {
        self.stall = 0;
        if self.filter.remote != filter.remote {
            self.query_checks.clear();
            self.query_task = None;
            self.query_error = None;
        }
        self.filter = filter;
        self.pump_pending = true;
        self.full = true;
        self.recompute(cx);
    }

    /// Snapshots the currently shown `Traffic` rows into `RowSource::Snapshot` so `Traffic`
    /// renumbering, `backlog` reloads, or `CAP` eviction cannot shift or corrupt a frozen view.
    fn snapshot_visible(&mut self, cx: &mut Context<Self>) {
        self.table.update(cx, |t, cx| {
            let d = t.delegate_mut();
            if matches!(d.source, RowSource::Traffic) {
                let traffic = self.traffic.read(cx);
                let mut snap: Vec<Row> = d
                    .rows
                    .iter()
                    .filter_map(|&n| traffic.get(n).cloned())
                    .collect();
                snap.sort_unstable_by_key(|r| r.n);
                d.source = RowSource::Snapshot(snap);
            }
        });
    }

    pub(in crate::desktop) fn set_frozen(
        &mut self,
        frozen: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.frozen == frozen {
            return;
        }
        self.frozen = frozen;
        self.refresh_can_load(cx);
        if frozen {
            if self.server.is_none() {
                self.snapshot_visible(cx);
            }
        } else if self.server.is_none() {
            self.table
                .update(cx, |t, _| t.delegate_mut().source = RowSource::Traffic);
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
        if let Some(s) = self.server.as_mut() {
            s.rhai = self.rhai.as_ref().map(|r| r.source.clone());
            s.restart();
            self.table.update(cx, |t, cx| {
                let d = t.delegate_mut();
                d.source = RowSource::Server(Vec::new());
                d.set_rows(Vec::new(), cx);
                cx.notify();
            });
            self.reselect(cx);
            self.fetch_server(window, cx);
            return;
        }
        self.full = true;
        self.recompute(cx);
        self.pump(window, cx);
    }

    pub(in crate::desktop) fn rhai_status(&self) -> Option<RhaiStatus> {
        let server_rhai = self.server.as_ref().filter(|s| s.rhai.is_some());
        let server_busy = server_rhai.is_some_and(|s| s.task.is_some());
        let server_scanned = server_rhai.map(|s| s.scanned as usize);
        self.rhai.as_ref().map(|r| RhaiStatus {
            busy: r.task.is_some() || server_busy,
            checked: server_scanned.unwrap_or(r.verdicts.len()),
            error: r.error.clone(),
            warning: r.warning.clone(),
        })
    }

    /// The header and body check's progress; `None` when the filter has no such terms.
    pub(in crate::desktop) fn search_status(&self) -> Option<SearchStatus> {
        self.filter.remote.as_ref()?;
        Some(SearchStatus {
            busy: self.query_task.is_some(),
            pending: self.pending.len(),
            error: self.query_error.clone(),
        })
    }

    /// Asks kaged about the next undecided rows (newest first): header and body terms
    /// (`history.query`) and the Rhai filter (`history.match`), one call of each at a time.
    fn pump(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.frozen || self.server.is_some() {
            return;
        }
        self.trim_pending(cx);
        self.pump_query(window, cx);
        self.pump_rhai(window, cx);
    }

    /// Drops decided rows from the front of `pending`.
    fn trim_pending(&mut self, cx: &App) {
        let traffic = self.traffic.read(cx);
        while let Some(&n) = self.pending.front() {
            match traffic.get(n) {
                Some(r)
                    if verdict(&self.filter, &self.query_checks, self.rhai.as_ref(), r)
                        == Tri::Unknown =>
                {
                    break;
                }
                _ => {
                    self.pending.pop_front();
                }
            }
        }
    }

    fn pump_query(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((q, opts)) = self.filter.remote.clone() else {
            return;
        };
        if self.query_task.is_some() {
            return;
        }
        let traffic = self.traffic.read(cx);
        if self.query_checks.len() > RHAI_VERDICTS {
            let listed: HashSet<&str> = traffic.rows.iter().map(|r| r.id.as_str()).collect();
            self.query_checks
                .retain(|id, _| listed.contains(id.as_str()));
        }
        let mut ids = Vec::new();
        for &n in &self.pending {
            let Some(r) = traffic.get(n) else {
                continue;
            };
            if self.query_checks.contains_key(&r.id) || self.filter.local(r) != Tri::Unknown {
                continue;
            }
            ids.push(r.id.clone());
            if ids.len() == QUERY_BATCH {
                break;
            }
        }
        if ids.is_empty() {
            return;
        }
        let args = json!({
            "ids": ids,
            "q": q,
            "q_opts": {"regex": opts.regex, "case": opts.case, "negative": opts.negative, "deep": opts.deep},
        });
        self.query_task = Some(shared::request(
            window,
            cx,
            false,
            "history.query",
            args,
            move |pane: &mut Self, result: Result<MatchReply, String>, window, cx| {
                if pane.filter.remote.as_ref().map(|(q, _)| q) != Some(&q) {
                    return;
                }
                pane.query_task = None;
                match result {
                    Ok(reply) => {
                        pane.query_error = None;
                        for id in &ids {
                            pane.query_checks.insert(id.clone(), false);
                        }
                        for id in reply.items {
                            pane.query_checks.insert(id, true);
                        }
                        pane.settle(&ids, cx);
                        pane.pump(window, cx);
                    }
                    // A connection change: retry shortly.
                    Err(e) => {
                        pane.query_error = Some(format!("Header/body check failed: {e}; retrying"));
                        pane.query_task = Some(cx.spawn_in(window, async move |this, cx| {
                            cx.background_executor().timer(Duration::from_secs(2)).await;
                            let _ = this.update_in(cx, |pane, window, cx| {
                                pane.query_task = None;
                                pane.pump(window, cx);
                            });
                        }));
                    }
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn pump_rhai(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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
        let ids: Vec<String> = self
            .pending
            .iter()
            .filter_map(|&n| traffic.get(n))
            .filter(|r| !rhai.verdicts.contains_key(&r.id))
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
                        for id in &ids {
                            rhai.verdicts.insert(id.clone(), false);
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
                        pane.settle(&ids, cx);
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
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// Shows the rows of `ids` kaged's answers now keep, and forgets the decided ones.
    fn settle(&mut self, ids: &[String], cx: &mut Context<Self>) {
        let traffic = self.traffic.read(cx);
        let mut shown = Vec::new();
        let mut decided = HashSet::new();
        for r in ids.iter().filter_map(|id| traffic.find(id)) {
            match verdict(&self.filter, &self.query_checks, self.rhai.as_ref(), r) {
                Tri::Yes => {
                    shown.push(r.n);
                    decided.insert(r.n);
                }
                Tri::No => {
                    decided.insert(r.n);
                }
                Tri::Unknown => {}
            }
        }
        if !decided.is_empty() {
            self.pending.retain(|n| !decided.contains(n));
        }
        if shown.is_empty() {
            return;
        }
        self.table
            .update(cx, |t, cx| t.delegate_mut().add_rows(shown, None, cx));
        self.reselect(cx);
        cx.notify();
    }

    /// Keeps the table's selected row on the selected exchange after rows moved.
    fn reselect(&mut self, cx: &mut Context<Self>) {
        let selected = self.selected.clone();
        self.table.update(cx, |t, cx| {
            let ix = selected.as_deref().and_then(|id| {
                let d = t.delegate();
                d.src(cx).find(id).and_then(|r| d.index_of(r.n))
            });
            match ix {
                Some(ix) => t.set_selected_row(ix, cx),
                None if t.selected_row().is_some() => t.clear_selection(cx),
                None => cx.notify(),
            }
        });
    }

    /// Highlights or notes changed: re-decides just those rows when the filter reads them,
    /// and updates "All history" rows.
    fn follow_annotations(&mut self, cx: &mut Context<Self>) {
        let (annotated, changed, mark) = {
            let t = self.traffic.read(cx);
            (t.annotated, t.last_annotated.clone(), t.last_mark.clone())
        };
        if annotated == self.annotated_seen {
            return;
        }
        let skipped = annotated.wrapping_sub(self.annotated_seen) > 1;
        self.annotated_seen = annotated;
        if self.server.is_some() || self.frozen {
            let ids: HashSet<&str> = mark.ids.iter().map(String::as_str).collect();
            self.table.update(cx, |t, cx| {
                let rows = match &mut t.delegate_mut().source {
                    RowSource::Server(rows) | RowSource::Snapshot(rows) => Some(rows),
                    RowSource::Traffic => None,
                };
                if let Some(rows) = rows {
                    for r in rows.iter_mut().filter(|r| ids.contains(r.id.as_str())) {
                        if let Some(hl) = &mark.hl {
                            r.hl.clone_from(hl);
                        }
                        if let Some(note) = &mark.note {
                            r.note.clone_from(note);
                        }
                    }
                }
                cx.notify();
            });
            return;
        }
        if !self.filter.uses_annotations() {
            cx.notify();
            return;
        }
        for id in &mark.ids {
            // kaged's answer read the old annotation.
            self.query_checks.remove(id);
        }
        if skipped {
            // Several annotations landed at once: only the last one's rows are known.
            self.full = true;
            self.recompute(cx);
            return;
        }
        let traffic = self.traffic.read(cx);
        let shown: HashSet<u64> = self
            .table
            .read(cx)
            .delegate()
            .rows
            .iter()
            .copied()
            .collect();
        let (mut add, mut remove) = (Vec::new(), HashSet::new());
        for r in changed.iter().filter_map(|&n| traffic.get(n)) {
            let v = verdict(&self.filter, &self.query_checks, self.rhai.as_ref(), r);
            match (shown.contains(&r.n), v) {
                (true, Tri::Yes) | (false, Tri::No) => {}
                (true, Tri::No) => {
                    remove.insert(r.n);
                }
                (true, Tri::Unknown) => {
                    remove.insert(r.n);
                    self.pending.push_front(r.n);
                }
                (false, Tri::Yes) => add.push(r.n),
                (false, Tri::Unknown) => self.pending.push_front(r.n),
            }
        }
        if add.is_empty() && remove.is_empty() {
            cx.notify();
            return;
        }
        self.table.update(cx, |t, cx| {
            let d = t.delegate_mut();
            d.remove_rows(&remove, cx);
            d.add_rows(add, None, cx);
        });
        self.reselect(cx);
        cx.notify();
    }

    /// Exchanges were deleted: drops them from "All history" and frozen snapshot rows.
    fn follow_removals(&mut self, cx: &mut Context<Self>) {
        let (removed, removal) = {
            let t = self.traffic.read(cx);
            (t.removed, t.last_removed.clone())
        };
        if removed == self.removed_seen {
            return;
        }
        self.removed_seen = removed;
        if removal == Removal::All
            && let Some(s) = self.server.as_mut()
        {
            s.reset_empty();
        }
        let updated = self.table.update(cx, |t, cx| {
            let d = t.delegate_mut();
            match &mut d.source {
                RowSource::Server(rows) => {
                    prune_server_rows(rows, &removal);
                    let ns: Vec<u64> = (1..=rows.len() as u64).collect();
                    d.set_rows(ns, cx);
                    cx.notify();
                    true
                }
                RowSource::Snapshot(rows) => {
                    let dropped = prune_snapshot_rows(rows, &removal);
                    if !dropped.is_empty() {
                        d.remove_rows(&dropped, cx);
                    }
                    cx.notify();
                    true
                }
                RowSource::Traffic => false,
            }
        });
        if updated {
            // The selected exchange may be gone: `sync_selection` then empties its viewers.
            self.reselect(cx);
        }
    }

    /// kaged connected: an "All history" search that failed or never ran fetches again.
    pub(in crate::desktop) fn retry_server(&mut self, cx: &mut Context<Self>) {
        let Some(s) = self.server.as_mut() else {
            return;
        };
        if s.task.is_some() || (s.started && s.error.is_none()) {
            return;
        }
        s.error = None;
        s.calls = 0;
        self.pump_pending = true;
        cx.notify();
    }

    /// Switches to "All history": kaged runs `search` (and any active Rhai filter) over every
    /// recorded exchange, paged; new traffic is not added. `None` lists `Traffic` again.
    pub(in crate::desktop) fn set_server(
        &mut self,
        search: Option<ServerQuery>,
        cx: &mut Context<Self>,
    ) {
        match search {
            Some(ServerQuery {
                q,
                opts,
                scope_in,
                scope_rev,
                since,
            }) => {
                let rhai = self.rhai.as_ref().map(|r| r.source.clone());
                if self
                    .server
                    .as_ref()
                    .is_some_and(|s| s.same(&q, &opts, scope_in, scope_rev, since, rhai.as_deref()))
                {
                    return;
                }
                if let Some(r) = self.rhai.as_mut() {
                    r.task = None;
                    r.error = None;
                    r.warning = None;
                }
                self.server = Some(ServerSearch {
                    q,
                    opts,
                    scope_in,
                    scope_rev,
                    since,
                    rhai,
                    next: None,
                    started: false,
                    scanned: 0,
                    rhai_errors: 0,
                    task: None,
                    calls: 0,
                    error: None,
                });
                self.shown = None;
                self.table.update(cx, |t, cx| {
                    let d = t.delegate_mut();
                    d.source = RowSource::Server(Vec::new());
                    d.set_rows(Vec::new(), cx);
                    cx.notify();
                });
                self.reselect(cx);
                // The next render fetches (it has the window).
                self.pump_pending = true;
            }
            None => {
                if self.server.take().is_none() {
                    return;
                }
                if let Some(r) = self.rhai.as_mut() {
                    r.warning = None;
                }
                self.table
                    .update(cx, |t, _| t.delegate_mut().source = RowSource::Traffic);
                self.full = true;
                if self.frozen {
                    self.refilter(cx);
                    self.snapshot_visible(cx);
                    self.reselect(cx);
                } else {
                    self.recompute(cx);
                    self.reselect(cx);
                    self.pump_pending = true;
                }
            }
        }
        cx.notify();
    }

    /// Reads the next "All history" page.
    fn fetch_server(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(s) = self.server.as_mut() else {
            return;
        };
        if s.task.is_some() || (s.started && s.next.is_none()) {
            return;
        }
        let args = server_ls_args(s);
        s.calls = s.calls.saturating_add(1);
        s.error = None;
        let q = s.q.clone();
        let opts = s.opts;
        let scope_in = s.scope_in;
        let scope_rev = s.scope_rev;
        let since = s.since;
        let rhai = s.rhai.clone();
        s.task = Some(shared::request(
            window,
            cx,
            false,
            "history.ls",
            args,
            move |pane: &mut Self, result: Result<ServerPage, String>, window, cx| {
                let Some(s) = pane
                    .server
                    .as_mut()
                    .filter(|s| s.same(&q, &opts, scope_in, scope_rev, since, rhai.as_deref()))
                else {
                    return;
                };
                s.task = None;
                match result {
                    Ok(page) => {
                        s.started = true;
                        s.scanned += page.meta.scanned;
                        s.next = page.meta.next;
                        if s.rhai.is_some() {
                            if page.meta.rhai_errors > 0 {
                                s.rhai_errors = s.rhai_errors.saturating_add(page.meta.rhai_errors);
                                let err = page.meta.rhai_error.unwrap_or_default();
                                if let Some(r) = pane.rhai.as_mut() {
                                    r.error = None;
                                    r.warning =
                                        Some(format!("{} rows failed: {err}", s.rhai_errors));
                                }
                            } else if let Some(r) = pane.rhai.as_mut() {
                                r.error = None;
                            }
                        }
                        let more = s.next.is_some() && s.calls < SERVER_CALLS;
                        let len = pane.table.update(cx, |t, cx| {
                            let d = t.delegate_mut();
                            let RowSource::Server(rows) = &mut d.source else {
                                return 0;
                            };
                            let base = rows.len();
                            for (i, mut r) in page.items.into_iter().enumerate() {
                                r.n = (base + i + 1) as u64;
                                rows.push(r);
                            }
                            let ns: Vec<u64> = (base as u64 + 1..=rows.len() as u64).collect();
                            let len = rows.len();
                            d.add_rows(ns, None, cx);
                            cx.notify();
                            len
                        });
                        pane.reselect(cx);
                        if more && len < SERVER_ROWS {
                            pane.fetch_server(window, cx);
                        }
                    }
                    Err(e) if s.rhai.is_some() && e.starts_with("filter:") => {
                        s.started = true;
                        s.next = None;
                        if let Some(r) = pane.rhai.as_mut() {
                            r.error = Some(e);
                        }
                    }
                    Err(e) => s.error = Some(format!("Search failed: {e}")),
                }
                pane.refresh_can_load(cx);
                cx.notify();
            },
        ));
        self.refresh_can_load(cx);
        cx.notify();
    }

    pub(in crate::desktop) fn count(&self, cx: &App) -> usize {
        self.table.read(cx).delegate().len()
    }

    /// The rows shown, in display order.
    pub(in crate::desktop) fn visible_rows(&self, cx: &App) -> Vec<Row> {
        let d = self.table.read(cx).delegate();
        let src = d.src(cx);
        d.rows.iter().filter_map(|&n| src.get(n).cloned()).collect()
    }

    fn recompute(&mut self, cx: &mut Context<Self>) {
        if !self.frozen && self.server.is_none() {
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
    /// that is all that changed, else every row. Rows kaged must decide go to `pending`.
    fn refilter(&mut self, cx: &mut Context<Self>) {
        let traffic = self.traffic.read(cx);
        let (filter, checks, rhai) = (&self.filter, &self.query_checks, self.rhai.as_ref());
        let appended = match std::mem::take(&mut self.full) {
            true => None,
            false => self
                .shown
                .as_ref()
                .and_then(|s| s.appended(&traffic.rows, traffic.revision)),
        };
        let mut unknown = Vec::new();
        let update = match appended {
            Some(new) => {
                let first = traffic.rows[0].n;
                let dropped = self.shown.as_ref().is_some_and(|s| first > s.first_n);
                let mut ns = Vec::new();
                for r in new {
                    match verdict(filter, checks, rhai, r) {
                        Tri::Yes => ns.push(r.n),
                        Tri::Unknown => unknown.push(r.n),
                        Tri::No => {}
                    }
                }
                // Oldest first: pushing each to the front leaves the newest first.
                for n in unknown {
                    self.pending.push_front(n);
                }
                if ns.is_empty() && !dropped {
                    // Nothing shown changed; counts in the footer might have.
                    self.shown = Shown::of(&traffic.rows, traffic.revision);
                    cx.notify();
                    return;
                }
                Update::Add(ns, dropped.then_some(first))
            }
            None => {
                let mut ns = Vec::new();
                for r in traffic.rows.iter().rev() {
                    match verdict(filter, checks, rhai, r) {
                        Tri::Yes => ns.push(r.n),
                        Tri::Unknown => unknown.push(r.n),
                        Tri::No => {}
                    }
                }
                self.pending = unknown.into();
                Update::All(ns)
            }
        };
        self.shown = Shown::of(&traffic.rows, traffic.revision);
        self.table.update(cx, |t, cx| match update {
            Update::All(ns) => t.delegate_mut().set_rows(ns, cx),
            Update::Add(ns, drop_below) => t.delegate_mut().add_rows(ns, drop_below, cx),
        });
        self.reselect(cx);
        cx.notify();
    }

    /// The selected exchange's row, from wherever the table lists it.
    fn selected_row(&self, cx: &App) -> Option<Row> {
        let id = self.selected.as_deref()?;
        let row = self.table.read(cx).delegate().src(cx).find(id).cloned();
        row.or_else(|| self.traffic.read(cx).find(id).cloned())
    }

    /// The selected exchange `(id, url)`.
    pub(in crate::desktop) fn selection(&self, cx: &App) -> Option<(String, String)> {
        let row = self.selected_row(cx)?;
        Some((row.id, row.url))
    }

    fn select(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let row = {
            let d = self.table.read(cx).delegate();
            d.n(ix).and_then(|n| d.src(cx).get(n)).cloned()
        };
        let Some(row) = row else {
            return;
        };
        if self.selected.as_deref() == Some(row.id.as_str()) {
            return;
        }
        let Row {
            id,
            note,
            edited,
            dropped,
            ..
        } = row;
        self.selected = Some(id.clone());
        fill(&self.note, note.clone(), window, cx);
        self.note_shown = note;
        self.trace = None;
        self.trace_task = None;
        if !(edited.is_empty() && dropped.is_empty()) {
            self.load_trace(id.clone(), window, cx);
        }
        self.request
            .update(cx, |v, cx| v.load(Some(id.clone()), window, cx));
        self.response
            .update(cx, |v, cx| v.load(Some(id), window, cx));
        cx.notify();
    }

    /// Reads exchange `id`'s rewrite trace into the collapsible trace table.
    fn load_trace(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        self.trace_task = Some(shared::request(
            window,
            cx,
            false,
            "rewrite.trace",
            json!({"id": id}),
            move |pane: &mut Self, result: Result<TraceReply, String>, _, cx| {
                if pane.selected.as_deref() != Some(id.as_str()) {
                    return;
                }
                pane.trace_task = None;
                match result {
                    Ok(reply) => {
                        let rows = reply
                            .items
                            .iter()
                            .enumerate()
                            .map(|(i, l)| {
                                GridRow::new(
                                    i,
                                    [
                                        l.phase.clone(),
                                        l.source_kind.clone(),
                                        l.rule(),
                                        l.action.clone(),
                                        l.field.clone(),
                                        l.outcome.clone(),
                                        l.reason.clone(),
                                        l.after.replace(['\r', '\n'], " "),
                                    ],
                                )
                                .sort_key(0, l.seq)
                            })
                            .collect();
                        pane.trace_table.update(cx, |t, cx| {
                            t.delegate_mut().set_rows(rows);
                            cx.notify();
                        });
                        pane.trace = Some(reply.items);
                    }
                    Err(e) => pane.error = Some(format!("Cannot read the rewrite trace: {e}")),
                }
                cx.notify();
            },
        ));
    }

    /// Follows the selected exchange: empties the viewers when it is no longer listed
    /// (deleted), and shows a note changed elsewhere unless one is being typed.
    fn sync_selection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected.is_none() {
            return;
        }
        let Some(row) = self.selected_row(cx) else {
            self.selected = None;
            self.trace = None;
            self.trace_task = None;
            fill(&self.note, "", window, cx);
            self.note_shown.clear();
            self.request.update(cx, |v, cx| v.load(None, window, cx));
            self.response.update(cx, |v, cx| v.load(None, window, cx));
            return;
        };
        let typed = self.note.read(cx).value();
        if !note_refill(&self.note_shown, &typed, &row.note) {
            return;
        }
        fill(&self.note, row.note.clone(), window, cx);
        self.note_shown = row.note;
    }

    pub(in crate::desktop) fn clear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.reset_state(false, window, cx);
    }

    /// Resets transient pane state; `keep_server` keeps an active "All history" mode (emptied)
    /// when clearing history within the same project instead of switching projects.
    fn reset_state(&mut self, keep_server: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.stall = 0;
        self.stall_before = None;
        self.older_task = None;
        self.error = None;
        self.confirm = None;
        self.selected = None;
        self.trace = None;
        self.trace_task = None;
        fill(&self.note, "", window, cx);
        self.note_shown.clear();
        self.shown = None;
        if keep_server && let Some(s) = self.server.as_mut() {
            s.reset_empty();
        } else {
            // A new project: "All history" of the old one goes with its rows and marks.
            self.server = None;
        }
        let server_kept = self.server.is_some();
        let keep_snapshot = keep_server && self.frozen && !server_kept;
        self.table.update(cx, |t, cx| {
            let d = t.delegate_mut();
            d.source = if server_kept {
                RowSource::Server(Vec::new())
            } else if keep_snapshot {
                RowSource::Snapshot(Vec::new())
            } else {
                RowSource::Traffic
            };
            d.rows.clear();
            d.marked.clear();
            d.anchor = None;
            t.clear_selection(cx);
        });
        self.request.update(cx, |v, cx| v.load(None, window, cx));
        self.response.update(cx, |v, cx| v.load(None, window, cx));
        if let Some(rhai) = &mut self.rhai {
            rhai.verdicts.clear();
            rhai.task = None;
            rhai.error = None;
            rhai.warning = None;
        }
        self.query_checks.clear();
        self.pending.clear();
        self.query_task = None;
        self.query_error = None;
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
        let ix = {
            let d = self.table.read(cx).delegate();
            d.src(cx).find(id).and_then(|r| d.index_of(r.n))
        };
        if let Some(ix) = ix {
            self.table.update(cx, |t, cx| t.set_selected_row(ix, cx));
            self.select(ix, window, cx);
        }
        self.note.update(cx, |s, cx| s.focus(window, cx));
    }

    /// Copies exchange `id`'s request as code (`export.snippet`), preserving the displayed
    /// version when `id` is the selected row.
    fn copy_snippet(
        &mut self,
        id: String,
        kind: Snippet,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        let version = (self.selected.as_deref() == Some(id.as_str()))
            .then(|| self.request.read(cx).version())
            .flatten();
        let args = snippet_args(&id, kind, version);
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

    fn copy_proxy_address(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        let send = self.send.clone();
        self.copy_task = Some(shared::request(
            window,
            cx,
            false,
            "net.show",
            json!({}),
            move |pane: &mut Self, result: Result<Value, String>, window, cx| {
                pane.copy_task = None;
                match result {
                    Ok(v) => {
                        let addr = v["proxy"]
                            .as_str()
                            .unwrap_or_default()
                            .trim_start_matches("http://")
                            .to_owned();
                        if addr.is_empty() {
                            pane.error =
                                Some("Proxy listener address is not available yet.".into());
                        } else {
                            cx.write_to_clipboard(ClipboardItem::new_string(addr.clone()));
                            send(
                                ToolEvent::Info(format!("Copied proxy address {addr}")),
                                window,
                                cx,
                            );
                        }
                    }
                    Err(e) => {
                        pane.error = Some(format!("Cannot read proxy address: {e}"));
                    }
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
        if matches!(&confirm, Confirm::Ids(ids) if ids.is_empty()) {
            return;
        }
        self.confirm = Some(confirm);
        cx.notify();
    }

    /// Syncs the table's visible columns and order with global [`ViewPrefs::columns`] (e.g.
    /// after "Reset preferences") without re-emitting a persistence event.
    pub(in crate::desktop) fn sync_columns(&mut self, cx: &mut Context<Self>) {
        let shown = cx.global::<ViewPrefs>().columns.get(self.id).cloned();
        let sort_changed = self.table.update(cx, |t, cx| {
            let d = t.delegate_mut();
            let before = d.sort_by();
            d.cols = shown_cols(d.all_cols, shown.as_deref());
            d.sort = None;
            let changed = d.sort_by() != before;
            if changed {
                d.apply_sort(cx);
            }
            t.refresh(cx);
            cx.notify();
            changed
        });
        if sort_changed {
            self.reselect(cx);
        }
        cx.notify();
    }

    /// The table's columns moved or were shown/hidden: persisted per pane.
    fn columns_changed(&mut self, cx: &mut Context<Self>) {
        let names = self.table.read(cx).delegate().col_names();
        let id = self.id;
        cx.update_global::<ViewPrefs, _>(|v, _| {
            v.columns.insert(id.to_owned(), names);
        });
        let send = self.send.clone();
        cx.defer(move |cx| {
            if let Some(window) = cx.active_window() {
                let _ = window.update(cx, |_, window, cx| send(ToolEvent::ViewPrefs, window, cx));
            }
        });
        cx.notify();
    }

    fn toggle_col(&mut self, col: Col, cx: &mut Context<Self>) {
        let sort_changed = self.table.update(cx, |t, cx| {
            let d = t.delegate_mut();
            let before = d.sort_by();
            d.toggle_col(col);
            let changed = d.sort_by() != before;
            if changed {
                d.apply_sort(cx);
            }
            t.refresh(cx);
            cx.notify();
            changed
        });
        if sort_changed {
            self.reselect(cx);
        }
        self.columns_changed(cx);
    }

    /// The Columns menu: a check per column the table offers.
    fn columns_menu(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let d = self.table.read(cx).delegate();
        let items: Vec<(Col, bool)> = d
            .all_cols
            .iter()
            .map(|&c| (c, d.cols.contains(&c)))
            .collect();
        let pane = cx.weak_entity();
        widgets::button((self.id, 6usize), "Columns", cx)
            .ghost()
            .dropdown_caret(true)
            .dropdown_menu(move |mut menu, _, _| {
                for &(col, on) in &items {
                    let pane = pane.clone();
                    menu = menu.item(PopupMenuItem::new(col.name()).checked(on).on_click(
                        move |_, _, cx| {
                            let _ = pane.update(cx, |p, cx| p.toggle_col(col, cx));
                        },
                    ));
                }
                menu
            })
    }

    /// Selects and scrolls to exchange `id`; false when the table does not list it.
    pub(in crate::desktop) fn reveal(&mut self, id: &str, cx: &mut Context<Self>) -> bool {
        let ix = {
            let d = self.table.read(cx).delegate();
            let src = d.src(cx);
            src.find(id).and_then(|r| d.index_of(r.n))
        };
        let Some(ix) = ix else {
            return false;
        };
        self.table.update(cx, |t, cx| {
            t.set_selected_row(ix, cx);
            t.scroll_to_row(ix, cx);
        });
        true
    }

    /// ⌘A: marks every shown row.
    fn select_all_rows(&mut self, cx: &mut Context<Self>) {
        self.table.update(cx, |t, cx| {
            t.delegate_mut().mark_all(cx);
            cx.notify();
        });
        cx.notify();
    }

    /// Delete/Backspace: asks to delete the marked rows (or the selected one).
    fn delete_rows(&mut self, cx: &mut Context<Self>) {
        let table = self.table.read(cx);
        let ids = table
            .delegate()
            .delete_ids(self.selected.as_deref(), table.selected_row(), cx);
        self.ask(Confirm::Ids(ids), cx);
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
        if let Confirm::Ids(ids) = confirm {
            self.delete_task = Some(shared::spawn(
                window,
                cx,
                move |mut api| async move {
                    let mut done: Vec<String> = Vec::with_capacity(ids.len());
                    for chunk in ids.chunks(RM_BATCH) {
                        let args = json!({"ids": chunk});
                        if let Err(e) =
                            live::call::<Value>(&mut api, false, "history.rm", args).await
                        {
                            return Ok((done, Some(e)));
                        }
                        done.extend_from_slice(chunk);
                    }
                    Ok((done, None))
                },
                move |pane: &mut Self,
                      result: Result<(Vec<String>, Option<String>), String>,
                      _,
                      cx| {
                    pane.delete_task = None;
                    let (done, failed) = match result {
                        Ok(r) => r,
                        Err(e) => (Vec::new(), Some(e)),
                    };
                    if !done.is_empty() {
                        let deleted: HashSet<&str> = done.iter().map(String::as_str).collect();
                        pane.table.update(cx, |t, _| {
                            t.delegate_mut()
                                .marked
                                .retain(|id| !deleted.contains(id.as_str()));
                        });
                        pane.traffic
                            .update(cx, |t, cx| t.remove(Removal::Ids(done), cx));
                    }
                    if let Some(e) = failed {
                        pane.error = Some(format!("Cannot delete history: {e}"));
                    }
                },
            ));
            cx.notify();
            return;
        }
        let args = match &confirm {
            Confirm::Hosts(hosts) => json!({"hosts": hosts}),
            Confirm::All => json!({"all": true}),
            Confirm::Ids(_) => unreachable!(),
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
                        pane.traffic
                            .update(cx, |t, cx| t.remove(Removal::Hosts(hosts), cx));
                    }
                    (Ok(_), Confirm::All) => {
                        pane.traffic.update(cx, |t, cx| t.clear(cx));
                        pane.reset_state(true, window, cx);
                    }
                    (Ok(_), Confirm::Ids(_)) => unreachable!(),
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
            Confirm::Ids(ids) => match ids.len() {
                1 => "Delete this exchange?".to_owned(),
                n => format!("Delete {} exchanges?", group(n as u64)),
            },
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

    /// "All history": results found and scanned, and "Load more".
    fn server_footer(&self, s: &ServerSearch, cx: &mut Context<Self>) -> Div {
        let marked = self.table.read(cx).delegate().marked.len();
        let mut label = format!(
            "{} found · {} scanned",
            group(self.count(cx) as u64),
            group(s.scanned)
        );
        if marked >= 2 {
            label.push_str(&format!(" · {} selected", group(marked as u64)));
        }
        let busy = s.task.is_some();
        let end = s.started && s.next.is_none();
        v_flex()
            .flex_none()
            .when_some(s.error.clone().or_else(|| self.error.clone()), |d, e| {
                d.child(widgets::banner(e, cx.theme().danger))
            })
            .children(self.confirm_strip(cx))
            .child(
                widgets::toolbar(cx)
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .child(widgets::label(label, cx))
                    .child(div().flex_1())
                    .when(busy, |d| d.child(widgets::label("Searching…", cx)))
                    .when(end && !busy, |d| {
                        d.child(widgets::label("End of history", cx))
                    })
                    .when(!end && !busy, |d| {
                        d.child(
                            widgets::button((self.id, 6usize), "Load more", cx)
                                .ghost()
                                .on_click(cx.listener(|pane, _, window, cx| {
                                    pane.load_older(true, window, cx)
                                })),
                        )
                    }),
            )
    }

    /// Shown, loaded and project counts, marked rows, and "Load older".
    fn footer(&self, cx: &mut Context<Self>) -> Div {
        if let Some(s) = &self.server {
            return self.server_footer(s, cx);
        }
        let search = self.search_status();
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
        if let Some(s) = &search
            && (s.busy || s.pending > 0)
        {
            label.push_str(&format!(
                " · checking headers/bodies: {} left",
                group(s.pending as u64)
            ));
        }
        let error = self.error.clone().or_else(|| search.and_then(|s| s.error));
        v_flex()
            .flex_none()
            .when_some(error, |d, e| d.child(widgets::banner(e, cx.theme().danger)))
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
                    .child(self.columns_menu(cx))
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
        let stream = self
            .selected_row(cx)
            .filter(|r| r.ct.to_ascii_lowercase().contains("text/event-stream"))
            .map(|r| r.id);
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
            .when_some(stream, |el, id| {
                el.child(
                    widgets::button((self.id, 7usize), "Open event stream", cx)
                        .ghost()
                        .tooltip("Show this stream's events in Proxy › WebSockets history")
                        .on_click(cx.listener(move |pane, _, window, cx| {
                            (pane.send)(ToolEvent::OpenEventStream(id.clone()), window, cx)
                        })),
                )
            })
    }

    /// "Rewrite trace (n)" over what rules, hooks and Intercept did to the selected exchange,
    /// collapsed by default; `None` unless it was edited or dropped.
    fn trace_strip(&self, cx: &mut Context<Self>) -> Option<Div> {
        let n = self.trace.as_ref()?.len();
        let open = self.trace_open;
        Some(
            v_flex()
                .flex_none()
                .border_b_1()
                .border_color(cx.theme().border)
                .child(
                    widgets::toolbar(cx).child(
                        Button::new((self.id, 8usize))
                            .ghost()
                            .small()
                            .icon(if open {
                                IconName::ChevronDown
                            } else {
                                IconName::ChevronRight
                            })
                            .label(format!("Rewrite trace ({n})"))
                            .on_click(cx.listener(|pane, _, _, cx| {
                                pane.trace_open = !pane.trace_open;
                                cx.notify();
                            })),
                    ),
                )
                .when(open, |d| {
                    d.child(div().h(px(160.)).child(grid::table(&self.trace_table, cx)))
                }),
        )
    }

    /// The selected exchange's note and its request and response side by side, or an empty
    /// state while no row is selected.
    fn detail(&self, width: Pixels, cx: &mut Context<Self>) -> Div {
        let pane = v_flex()
            .size_full()
            .border_t_1()
            .border_color(cx.theme().border);
        if self.selected.is_none() {
            return pane.child(widgets::empty(
                "No exchange selected",
                "Select a row to inspect its request and response.",
                cx,
            ));
        }
        pane.children(self.trace_strip(cx))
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

    fn proxy_empty_view(&self, cx: &mut Context<Self>) -> Div {
        let searching = self.server.as_ref().is_some_and(|s| s.task.is_some());
        let filtered = self.filtered || self.rhai.is_some();
        let (total, has_proxy, has_older) = {
            let t = self.traffic.read(cx);
            let total = t.total.max(t.rows.len() as u64);
            let has_proxy =
                !searching && total > 0 && filtered && t.rows.iter().any(|r| r.o == "proxy");
            (total, has_proxy, t.older.is_some())
        };
        let state = proxy_empty_state(searching, total, has_proxy, has_older, filtered);
        let title = match state {
            ProxyEmptyState::Searching => {
                return widgets::empty("Searching…", "Checking recorded exchanges in kaged.", cx);
            }
            ProxyEmptyState::Filtered => {
                let clear = self.on_clear_filter.clone();
                let unread = match &self.server {
                    Some(s) => s.next.is_some().then_some(
                        "No request searched so far matches the filter. Load more searches further back.",
                    ),
                    None => has_older.then_some(
                        "The filter hides every request loaded so far. Load older ones, or tick All history to search them all.",
                    ),
                };
                return widgets::empty(
                    "No matching requests",
                    unread.unwrap_or("Every recorded request is hidden by the current filter."),
                    cx,
                )
                .when_some(clear, |el, clear| {
                    el.child(
                        widgets::button((self.id, 10usize), "Clear filter", cx)
                            .primary()
                            .on_click(move |_, window, cx| clear(window, cx)),
                    )
                });
            }
            ProxyEmptyState::NoRequests => "No requests captured yet",
            ProxyEmptyState::NoProxiedRequests => "No proxied requests yet",
        };
        widgets::empty(
            title,
            "Open the browser through the proxy, or point another client at the proxy address. Imported and tool traffic is listed in Target and Logger.",
            cx,
        )
        .child(
            h_flex()
                .flex_wrap()
                .justify_center()
                .gap_2()
                .child(
                    widgets::button((self.id, 11usize), "Open browser", cx)
                        .primary()
                        .icon(IconName::Globe)
                        .on_click(dispatch(OpenBrowser)),
                )
                .child(
                    widgets::button((self.id, 12usize), "Copy proxy address", cx)
                        .icon(IconName::Copy)
                        .disabled(self.copy_task.is_some())
                        .on_click(cx.listener(|pane, _, window, cx| {
                            pane.copy_proxy_address(window, cx)
                        })),
                )
                .child(
                    widgets::button((self.id, 13usize), "Import HAR…", cx)
                        .on_click(dispatch(ImportHar)),
                ),
        )
    }
}

impl Render for HistoryPane {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if std::mem::take(&mut self.pump_pending) {
            if self.server.is_some() {
                self.fetch_server(window, cx);
            } else {
                self.pump(window, cx);
            }
        }
        let height = window.viewport_size().height;
        let width = window.viewport_size().width;
        let show_proxy_empty =
            self.id == "proxy-history" && self.table.read(cx).delegate().len() == 0;
        v_flex()
            .size_full()
            .min_h_0()
            .overflow_hidden()
            .key_context("KageHistory")
            .on_action(cx.listener(|pane, _: &SendToRepeater, window, cx| {
                pane.send_selected(Tool::Repeater, window, cx)
            }))
            .on_action(cx.listener(|pane, _: &SelectAllRows, _, cx| pane.select_all_rows(cx)))
            .on_action(cx.listener(|pane, _: &DeleteRows, _, cx| pane.delete_rows(cx)))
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
                                        div()
                                            .flex_1()
                                            .min_h_0()
                                            .key_context("KageHistoryTable")
                                            .child(if show_proxy_empty {
                                                self.proxy_empty_view(cx).into_any_element()
                                            } else {
                                                grid::table(&self.table, cx)
                                                    .accessibility_label("HTTP history")
                                                    .into_any_element()
                                            }),
                                    )
                                    .child(self.footer(cx)),
                            ),
                    )
                    .child(resizable_panel().child(self.detail(width, cx))),
            )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProxyEmptyState {
    Searching,
    Filtered,
    NoRequests,
    NoProxiedRequests,
}

fn proxy_empty_state(
    searching: bool,
    total: u64,
    has_proxy: bool,
    has_older: bool,
    filtered: bool,
) -> ProxyEmptyState {
    if searching {
        ProxyEmptyState::Searching
    } else if total == 0 {
        ProxyEmptyState::NoRequests
    } else if filtered && (has_proxy || has_older) {
        ProxyEmptyState::Filtered
    } else {
        ProxyEmptyState::NoProxiedRequests
    }
}

/// Drops the deleted "All history" rows and renumbers the rest (row `n` is result `n`).
fn prune_server_rows(rows: &mut Vec<Row>, removal: &Removal) {
    rows.retain(|r| !removal.drops(r));
    for (i, r) in rows.iter_mut().enumerate() {
        r.n = i as u64 + 1;
    }
}

/// Drops the deleted rows from a frozen snapshot while preserving surviving `Row::n` values,
/// returning the removed row numbers.
fn prune_snapshot_rows(rows: &mut Vec<Row>, removal: &Removal) -> HashSet<u64> {
    let mut dropped = HashSet::new();
    rows.retain(|r| {
        if removal.drops(r) {
            dropped.insert(r.n);
            false
        } else {
            true
        }
    });
    dropped
}

/// Resolves the exchange IDs Delete acts on: marked rows in display order, else `selected_id`
/// if still present in the table, else `selected_row`.
fn resolve_delete_ids<'a>(
    marked: &HashSet<String>,
    rows: &[u64],
    selected_id: Option<&str>,
    selected_row: Option<usize>,
    get: impl Fn(u64) -> Option<&'a Row>,
    index_of_id: impl Fn(&str) -> Option<usize>,
) -> Vec<String> {
    if !marked.is_empty() {
        return rows
            .iter()
            .filter_map(|&n| get(n))
            .filter(|r| marked.contains(&r.id))
            .map(|r| r.id.clone())
            .collect();
    }
    if let Some(id) = selected_id
        && index_of_id(id).is_some()
    {
        return vec![id.to_owned()];
    }
    selected_row
        .and_then(|ix| get(*rows.get(ix)?))
        .map(|r| r.id.clone())
        .into_iter()
        .collect()
}

/// Shows or hides column `col` (at least one column stays), preserving `sort` on the same
/// column if still visible or clearing it if the sorted column was hidden.
fn toggle_col_state(
    cols: &mut Vec<Col>,
    all_cols: &[Col],
    sort: &mut Option<(usize, ColumnSort)>,
    col: Col,
) {
    let sorted = sort.map(|(ix, s)| (cols[ix], s));
    match cols.iter().position(|&c| c == col) {
        Some(_) if cols.len() == 1 => return,
        Some(i) => {
            cols.remove(i);
        }
        None => {
            // Back at its default place among the shown columns.
            let rank = |c: Col| all_cols.iter().position(|&x| x == c);
            let at = cols
                .iter()
                .position(|&c| rank(c) > rank(col))
                .unwrap_or(cols.len());
            cols.insert(at, col);
        }
    }
    *sort = sorted.and_then(|(c, s)| Some((cols.iter().position(|&x| x == c)?, s)));
}

/// The columns shown: the persisted names (unknown ones dropped), else every column.
fn shown_cols(all: &[Col], shown: Option<&[String]>) -> Vec<Col> {
    let cols: Vec<Col> = shown
        .unwrap_or_default()
        .iter()
        .filter_map(|n| Col::named(all, n))
        .collect();
    if cols.is_empty() { all.to_vec() } else { cols }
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
    fn server_rows_drop_deleted_hosts_and_renumber() {
        let mut rs = rows(1, 8);
        prune_server_rows(
            &mut rs,
            &Removal::Hosts(vec!["h1.test".to_owned(), "h3.test".to_owned()]),
        );
        assert!(rs.iter().all(|r| {
            let h = hostname(&r.url);
            h != "h1.test" && h != "h3.test"
        }));
        assert_eq!(rs.len(), 4);
        assert_eq!(rs.iter().map(|r| r.n).collect::<Vec<_>>(), [1, 2, 3, 4]);
        let gone = rs[1].id.clone();
        prune_server_rows(&mut rs, &Removal::Ids(vec![gone.clone()]));
        assert_eq!(rs.len(), 3);
        assert!(rs.iter().all(|r| r.id != gone));
        assert_eq!(rs.iter().map(|r| r.n).collect::<Vec<_>>(), [1, 2, 3]);
        prune_server_rows(&mut rs, &Removal::All);
        assert!(rs.is_empty(), "everything deleted");
    }

    #[test]
    fn columns_persist_by_name() {
        let all = [Col::N, Col::Host, Col::Method, Col::Url];
        assert_eq!(shown_cols(&all, None), all);
        let saved = ["URL".to_owned(), "Gone".to_owned(), "#".to_owned()];
        assert_eq!(shown_cols(&all, Some(&saved)), [Col::Url, Col::N]);
        assert_eq!(
            shown_cols(&all, Some(&["Gone".to_owned()])),
            all,
            "nothing known: all"
        );
    }

    #[test]
    fn server_search_restarts_on_scope_since_or_rhai_edit() {
        let mut search = ServerSearch {
            q: "origin:proxy".into(),
            opts: TextOpts::default(),
            scope_in: true,
            scope_rev: 3,
            since: Some(1_700_000_001),
            rhai: Some("f.status >= 400".into()),
            next: Some("100:x1".into()),
            started: true,
            scanned: 500,
            rhai_errors: 2,
            task: None,
            calls: 4,
            error: Some("err".into()),
        };
        assert!(search.same(
            "origin:proxy",
            &TextOpts::default(),
            true,
            3,
            Some(1_700_000_001),
            Some("f.status >= 400"),
        ));
        assert!(!search.same(
            "origin:proxy",
            &TextOpts::default(),
            true,
            4,
            Some(1_700_000_001),
            Some("f.status >= 400"),
        ));
        assert!(!search.same(
            "origin:proxy",
            &TextOpts::default(),
            false,
            3,
            Some(1_700_000_001),
            Some("f.status >= 400"),
        ));
        assert!(!search.same(
            "origin:proxy",
            &TextOpts::default(),
            true,
            3,
            None,
            Some("f.status >= 400"),
        ));
        assert!(!search.same(
            "origin:proxy",
            &TextOpts::default(),
            true,
            3,
            Some(1_700_000_001),
            None,
        ));
        let args = server_ls_args(&search);
        assert_eq!(args["since"], "1700000001");
        assert_eq!(args["filter"], "f.status >= 400");
        assert_eq!(args["cursor"], "100:x1");
        assert_eq!(args["scope"], "in");

        search.reset_empty();
        assert!(search.started);
        assert!(search.next.is_none());
        assert_eq!(search.scanned, 0);
        assert_eq!(search.rhai_errors, 0);
        assert!(search.error.is_none());

        search.since = None;
        search.rhai = None;
        let args = server_ls_args(&search);
        assert!(args.get("since").is_none());
        assert!(args.get("filter").is_none());
        assert!(args.get("cursor").is_none());
    }

    #[test]
    fn snapshot_src_reads_and_prunes_preserving_row_numbers() {
        let mut snap = rows(10, 5);
        assert_eq!(
            Src::Snapshot(&snap).get(12).map(|r| r.id.as_str()),
            Some("r12")
        );
        assert_eq!(Src::Snapshot(&snap).find("r14").map(|r| r.n), Some(14));
        assert!(Src::Snapshot(&snap).get(99).is_none());

        let dropped =
            prune_snapshot_rows(&mut snap, &Removal::Ids(vec!["r11".into(), "r13".into()]));
        assert_eq!(dropped, HashSet::from([11, 13]));
        assert_eq!(
            snap.iter()
                .map(|r| (r.id.as_str(), r.n))
                .collect::<Vec<_>>(),
            [("r10", 10), ("r12", 12), ("r14", 14)]
        );
        assert!(Src::Snapshot(&snap).get(11).is_none());
        assert_eq!(
            Src::Snapshot(&snap).get(12).map(|r| r.id.as_str()),
            Some("r12")
        );
    }

    #[test]
    fn snippet_args_include_version_when_present() {
        assert_eq!(
            snippet_args("x1", Snippet::Curl, None),
            json!({"id": "x1", "format": "curl"})
        );
        assert_eq!(
            snippet_args("x1", Snippet::Python, Some("original")),
            json!({"id": "x1", "format": "python", "version": "original"})
        );
        assert_eq!(
            snippet_args("x1", Snippet::Raw, Some("original")),
            json!({"id": "x1", "format": "http", "version": "original"})
        );
    }

    #[test]
    fn delete_ids_prefers_selected_id_over_stale_row_index() {
        let rs = rows(1, 4);
        // Display order after sorting: [r4, r2, r3, r1]
        let display = [4u64, 2, 3, 1];
        let src = Src::Snapshot(&rs);
        let idx = |id: &str| {
            src.find(id)
                .and_then(|r| display.iter().position(|&n| n == r.n))
        };
        // No marks, stale row index 0 points to r4, but pane.selected is r1 (still in table).
        assert_eq!(
            resolve_delete_ids(
                &HashSet::new(),
                &display,
                Some("r1"),
                Some(0),
                |n| src.get(n),
                idx
            ),
            vec!["r1"]
        );
        // When selected_id is no longer in table, falls back to selected_row.
        assert_eq!(
            resolve_delete_ids(
                &HashSet::new(),
                &display,
                Some("gone"),
                Some(1),
                |n| src.get(n),
                idx
            ),
            vec!["r2"]
        );
        // Marked rows win in display order.
        let marked = HashSet::from(["r1".to_owned(), "r4".to_owned()]);
        assert_eq!(
            resolve_delete_ids(&marked, &display, Some("r2"), Some(2), |n| src.get(n), idx),
            vec!["r4", "r1"]
        );
    }

    #[test]
    fn toggle_col_clears_sort_when_sorted_col_hidden_and_tracks_shift() {
        let all = [Col::N, Col::Host, Col::Status, Col::Length];
        let mut cols = all.to_vec();
        let mut sort = Some((2, ColumnSort::Ascending)); // Col::Status
        // Hiding a column before Status keeps Status sorted at its new index.
        toggle_col_state(&mut cols, &all, &mut sort, Col::Host);
        assert_eq!(cols, [Col::N, Col::Status, Col::Length]);
        assert_eq!(sort, Some((1, ColumnSort::Ascending)));
        // Hiding the sorted column itself clears sort (caller must re-sort rows).
        toggle_col_state(&mut cols, &all, &mut sort, Col::Status);
        assert_eq!(cols, [Col::N, Col::Length]);
        assert_eq!(sort, None);
    }

    #[test]
    fn server_meta_deserializes_rhai_errors() {
        let page: ServerPage = serde_json::from_str(
            r#"{"items":[],"meta":{"next":"1:a","scanned":42,"rhai_errors":3,"rhai_error":"boom"}}"#,
        )
        .expect("server page");
        assert_eq!(page.meta.next.as_deref(), Some("1:a"));
        assert_eq!(page.meta.scanned, 42);
        assert_eq!(page.meta.rhai_errors, 3);
        assert_eq!(page.meta.rhai_error.as_deref(), Some("boom"));
    }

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
    fn merging_older_rows_and_duplicates_equals_sorting_everything() {
        // kaged decided some older rows (and repeats one already shown).
        let all = rows(1, 60);
        let sorts = [None, Some((Col::Time, false)), Some((Col::Length, true))];
        for by in sorts {
            let mut shown: Vec<u64> = all.iter().filter(|r| r.n % 3 != 0).map(|r| r.n).collect();
            sort_rows(&mut shown, by, getter(&all));
            merge_rows(&mut shown, vec![3, 30, 9, 31, 3], None, by, getter(&all));
            let mut full: Vec<u64> = all
                .iter()
                .filter(|r| r.n % 3 != 0 || [3, 30, 9].contains(&r.n))
                .map(|r| r.n)
                .collect();
            sort_rows(&mut full, by, getter(&all));
            assert_eq!(shown, full, "{by:?}");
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

    #[test]
    fn proxy_empty_state_ignores_filters_when_no_proxy_rows_exist() {
        assert_eq!(
            proxy_empty_state(true, 10, true, false, true),
            ProxyEmptyState::Searching
        );
        assert_eq!(
            proxy_empty_state(false, 0, false, false, true),
            ProxyEmptyState::NoRequests
        );
        // Only non-proxy traffic exists and everything is loaded.
        assert_eq!(
            proxy_empty_state(false, 3, false, false, true),
            ProxyEmptyState::NoProxiedRequests
        );
        // A proxied row is hidden by the active filter (including default MIME filter).
        assert_eq!(
            proxy_empty_state(false, 3, true, false, true),
            ProxyEmptyState::Filtered
        );
        // Older unloaded rows might contain proxy traffic hidden by the filter.
        assert_eq!(
            proxy_empty_state(false, 5001, false, true, true),
            ProxyEmptyState::Filtered
        );
        assert_eq!(
            proxy_empty_state(false, 3, true, false, false),
            ProxyEmptyState::NoProxiedRequests
        );
    }
}

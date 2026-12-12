//! The HTTP history table over `Traffic` rows (Proxy, Logger, Target), with the standard
//! "Send to" context menu.

use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    rc::Rc,
    time::Duration,
};

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        h_resizable,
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
    events, grid,
    grid::compare_cells,
    live::{Page, Row},
    message::{MessageView, Part},
    preferences::Tool,
    shared::{self, Handoff, ToolEvent},
    traffic::{self, Traffic},
    widgets,
};
use serde::Deserialize;
use serde_json::json;

pub(in crate::desktop) type SendFn = Rc<dyn Fn(ToolEvent, &mut Window, &mut App)>;

/// A `SendFn` that emits the event from view `V`.
pub(in crate::desktop) fn sender<V: EventEmitter<ToolEvent>>(cx: &Context<V>) -> SendFn {
    let view = cx.weak_entity();
    Rc::new(move |event, _, cx| {
        let _ = view.update(cx, |_, cx| cx.emit(event));
    })
}

/// The "Send to …" items, "Copy URL" and "Export host as HAR…" for exchange `id`.
pub(in crate::desktop) fn send_menu(
    menu: PopupMenu,
    id: &str,
    url: &str,
    send: &SendFn,
) -> PopupMenu {
    let targets = [
        Tool::Repeater,
        Tool::Intruder,
        Tool::Comparer,
        Tool::Organizer,
        Tool::Sequencer,
        Tool::Decoder,
    ];
    let mut menu = menu;
    for tool in targets {
        let send = send.clone();
        let handoff = Handoff::Exchange {
            id: id.to_owned(),
            url: url.to_owned(),
        };
        menu = menu.item(
            PopupMenuItem::new(format!("Send to {}", tool.label())).on_click(
                move |_, window, cx| send(ToolEvent::SendTo(tool, handoff.clone()), window, cx),
            ),
        );
    }
    let host = traffic::host_of(url)
        .rsplit_once(':')
        .map_or(traffic::host_of(url), |(h, _)| h)
        .to_owned();
    let url = url.to_owned();
    let send = send.clone();
    menu.separator()
        .item(PopupMenuItem::new("Copy URL").on_click(move |_, _, cx| {
            cx.write_to_clipboard(ClipboardItem::new_string(url.clone()))
        }))
        .item(
            PopupMenuItem::new("Export host as HAR…").on_click(move |_, window, cx| {
                send(
                    ToolEvent::ExportHar {
                        host: Some(host.clone()),
                    },
                    window,
                    cx,
                )
            }),
        )
}

#[derive(Clone, Copy, PartialEq)]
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
            Col::Params => if traffic::path_query(&row.url).1.is_empty() {
                ""
            } else {
                "✓"
            }
            .to_owned(),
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
        }
    }

    fn numeric(self) -> bool {
        matches!(self, Col::N | Col::Status | Col::Length)
    }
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
    /// Loads older exchanges (scrolled to the bottom).
    on_load: LoadFn,
}

type LoadFn = Rc<dyn Fn(&mut Window, &mut App)>;

impl HistoryTable {
    pub(in crate::desktop) fn new(
        traffic: Entity<Traffic>,
        cols: &'static [Col],
        send: SendFn,
    ) -> Self {
        Self {
            traffic,
            rows: Vec::new(),
            cols,
            sort: None,
            send,
            can_load: Rc::default(),
            on_load: Rc::new(|_, _| ()),
        }
    }

    /// Shows rows `ns` (any order), sorted by the current column or newest first.
    pub(in crate::desktop) fn set_rows(&mut self, ns: Vec<u64>, cx: &App) {
        self.rows = ns;
        self.apply_sort(cx);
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

    fn apply_sort(&mut self, cx: &App) {
        let (col, sort) = match self.sort {
            Some((col, sort)) if sort != ColumnSort::Default => (self.cols[col], sort),
            _ => {
                self.rows.sort_unstable_by(|a, b| b.cmp(a));
                return;
            }
        };
        let traffic = self.traffic.read(cx);
        let mut keyed: Vec<(String, u64)> = self
            .rows
            .iter()
            .map(|&n| (traffic.get(n).map(|r| col.text(r)).unwrap_or_default(), n))
            .collect();
        keyed.sort_by(|a, b| {
            let order = if col.numeric() {
                compare_cells(&a.0, &b.0)
            } else {
                a.0.cmp(&b.0)
            }
            .then(a.1.cmp(&b.1));
            if sort == ColumnSort::Descending {
                order.reverse()
            } else {
                order
            }
        });
        self.rows = keyed.into_iter().map(|(_, n)| n).collect();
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
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> PopupMenu {
        let traffic = self.traffic.read(cx);
        match self.rows.get(row_ix).and_then(|&n| traffic.get(n)) {
            Some(row) => send_menu(menu, &row.id, &row.url, &self.send),
            None => menu,
        }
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
        let on_load = self.on_load.clone();
        window.defer(cx, move |window, cx| on_load(window, cx));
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
    older_error: Option<String>,
    can_load: Rc<Cell<bool>>,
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
        let can_load = Rc::new(Cell::new(false));
        let pane = cx.weak_entity();
        let mut delegate = HistoryTable::new(traffic.clone(), cols, send.clone());
        delegate.can_load = can_load.clone();
        delegate.on_load = Rc::new(move |window, cx| {
            let _ = pane.update(cx, |pane, cx| pane.load_older(false, window, cx));
        });
        let table = grid::state(delegate, window, cx);
        let subscriptions = vec![
            cx.observe_in(&traffic, window, |pane, _, window, cx| {
                pane.recompute(cx);
                pane.pump(window, cx);
            }),
            cx.subscribe_in(&table, window, |pane, _, event: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(ix) = event {
                    pane.select(*ix, window, cx);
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
            older_error: None,
            can_load,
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
        self.older_error = None;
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
                        pane.traffic.update(cx, |t, cx| {
                            t.prepend(&cursor, page.items, page.meta.next, cx)
                        });
                        pane.recompute(cx);
                        pane.stall = if pane.count(cx) > before {
                            0
                        } else {
                            pane.stall.saturating_add(1)
                        };
                    }
                    Err(e) => pane.older_error = Some(format!("Cannot load older exchanges: {e}")),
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
                        pane.recompute(cx);
                        pane.pump(window, cx);
                    }
                    // Only a filter that does not compile stops checking; other failures
                    // (connection changes) retry shortly.
                    Err(e) if e.starts_with("filter:") => {
                        rhai.error = Some(e);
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
        self.refresh_can_load(cx);
        if self.frozen {
            return;
        }
        let traffic = self.traffic.read(cx);
        let verdicts = self.rhai.as_ref().map(|r| &r.verdicts);
        let ns: Vec<u64> = traffic
            .rows
            .iter()
            .filter(|r| (self.filter)(r) && verdicts.is_none_or(|v| v.get(&r.id) == Some(&true)))
            .map(|r| r.n)
            .collect();
        let selected = self
            .selected
            .as_deref()
            .and_then(|id| traffic.find(id))
            .map(|r| r.n);
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(ns, cx);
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
        self.selected = Some(id.clone());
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

    pub(in crate::desktop) fn clear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.stall = 0;
        self.older_task = None;
        self.older_error = None;
        self.selected = None;
        self.table.update(cx, |t, cx| t.clear_selection(cx));
        self.request.update(cx, |v, cx| v.load(None, window, cx));
        self.response.update(cx, |v, cx| v.load(None, window, cx));
        if let Some(rhai) = &mut self.rhai {
            rhai.verdicts.clear();
            rhai.task = None;
            rhai.error = None;
            rhai.warning = None;
        }
        self.recompute(cx);
        self.pump(window, cx);
    }

    /// Shown, loaded and project counts, and "Load older".
    fn footer(&self, cx: &mut Context<Self>) -> Div {
        let traffic = self.traffic.read(cx);
        let loaded = traffic.rows.len() as u64;
        let at_cap = traffic.rows.len() >= traffic::CAP;
        let has_older = traffic.older.is_some();
        let total = traffic.total.max(loaded);
        let loading = self.older_task.is_some();
        let label = format!(
            "{} shown · {} of {} loaded",
            group(self.count(cx) as u64),
            group(loaded),
            group(total)
        );
        v_flex()
            .flex_none()
            .when_some(self.older_error.clone(), |d, e| {
                d.child(widgets::banner(e, cx.theme().danger))
            })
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
                            div()
                                .size_full()
                                .border_t_1()
                                .border_color(cx.theme().border)
                                .child(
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
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn groups_thousands() {
        assert_eq!(group(0), "0");
        assert_eq!(group(999), "999");
        assert_eq!(group(6000), "6,000");
        assert_eq!(group(200_000), "200,000");
        assert_eq!(group(1_234_567), "1,234,567");
    }
}

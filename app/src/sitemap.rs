//! Target › Site map: hosts, directories and endpoints, and the history under the selection.

use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};

use gpui::{
    component::{
        ActiveTheme, Disableable, Icon, IconName, Sizable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{InputEvent, InputState},
        list::ListItem,
        menu::{DropdownMenu, PopupMenu, PopupMenuItem},
        resizable_panel,
        table::{TableEvent, TableState},
        tree::{TreeItem, TreeState, tree},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use kage_query::Tri;
use kage_query::sitemap::{self, MapNode};
use kage_scope::{HostVerdict, ScopeFile, ScopeRules};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    field, fill,
    grid::{self, Grid, GridRow},
    history::{
        filter::{self, Filter},
        table::{Col, HistoryPane, sender},
    },
    live::{self, Issue, Job, Row, ScopeInfo},
    preferences::Tool,
    scan_launch::ScanTarget,
    shared::{self, Debounce, Handoff, JobRow, ToolEvent},
    shell::{severity_color, severity_rank},
    traffic::Traffic,
    widgets,
};

/// Exchanges "Active scan this branch…" sends at most.
const BRANCH_SCAN_MAX: usize = 1000;

const COLS: &[Col] = &[
    Col::N,
    Col::Host,
    Col::Method,
    Col::Url,
    Col::Params,
    Col::Status,
    Col::Length,
    Col::Mime,
    Col::Time,
    Col::Note,
    Col::Edited,
    Col::Protocol,
    Col::Tls,
    Col::Ip,
];

/// Exchanges one `history.rm` deletes at most.
const RM_CHUNK: usize = 10_000;
/// Steps a crawl path follows back at most (a cycle guard).
const CHAIN_MAX: usize = 64;

/// The `history.map` reply.
#[derive(Deserialize)]
struct Map {
    nodes: Vec<MapNode>,
}

/// What a site map menu item does to the view.
type NodeAction = Box<dyn Fn(&mut SiteMapView, &mut Window, &mut Context<SiteMapView>)>;

/// Issues under `selected` `(kind, key)` (or all issues when `None`), optionally filtered by
/// `scope` when it has include rules.
fn filter_node_issues<'a>(
    issues: &'a [Issue],
    rows: &[Row],
    selected: Option<(&str, &str)>,
    scope: Option<&ScopeRules>,
) -> Vec<&'a Issue> {
    let scope = scope.filter(|r| r.has_includes());
    let need_urls = scope.is_some() || selected.is_some_and(|(kind, _)| kind != "host");
    let urls: HashMap<&str, &str> = if need_urls {
        rows.iter()
            .map(|r| (r.id.as_str(), r.url.as_str()))
            .collect()
    } else {
        HashMap::new()
    };
    issues
        .iter()
        .filter(|i| {
            let matches_node = match selected {
                None => true,
                Some(("host", k)) => {
                    let host = sitemap::key_host(k);
                    let issue_host = sitemap::split_host_port(&i.host).0;
                    issue_host.eq_ignore_ascii_case(host) || i.host.eq_ignore_ascii_case(k)
                }
                Some((kind, k)) => urls
                    .get(i.x.as_str())
                    .is_some_and(|url| sitemap::under_node(kind, k, url)),
            };
            if !matches_node {
                return false;
            }
            scope.is_none_or(|rules| match urls.get(i.x.as_str()) {
                Some(url) => rules.url_in(url),
                None => {
                    let host = sitemap::split_host_port(&i.host).0;
                    !host.is_empty() && rules.host_verdict(host) != HostVerdict::Out
                }
            })
        })
        .collect()
}

/// The highest issue rank under each node (`shell::severity_rank` + 1: info 1 … high 4).
/// A host matches an issue by host; a directory or endpoint by the URL of its exchange, when
/// that exchange is loaded.
fn node_severity(nodes: &[MapNode], issues: &[Issue], rows: &[Row]) -> HashMap<String, u8> {
    let mut out: HashMap<String, u8> = HashMap::new();
    if issues.is_empty() {
        return out;
    }
    let urls: HashMap<&str, &str> = rows
        .iter()
        .map(|r| (r.id.as_str(), r.url.as_str()))
        .collect();
    // Directories and endpoints by the host part of their key.
    let mut paths: HashMap<String, Vec<&MapNode>> = HashMap::new();
    let mut hosts: Vec<&MapNode> = Vec::new();
    for n in nodes {
        if n.k == "host" {
            hosts.push(n);
        } else {
            let host = n.key.split('/').next().unwrap_or_default();
            paths.entry(host.to_ascii_lowercase()).or_default().push(n);
        }
    }
    let mut raise = |key: &str, rank: u8| {
        let e = out.entry(key.to_owned()).or_insert(0);
        *e = (*e).max(rank);
    };
    for i in issues {
        let rank = severity_rank(&i.sev) + 1;
        let issue_host = sitemap::split_host_port(&i.host).0;
        for n in &hosts {
            if issue_host.eq_ignore_ascii_case(sitemap::key_host(&n.key))
                || i.host.eq_ignore_ascii_case(&n.key)
            {
                raise(&n.key, rank);
            }
        }
        let Some(url) = urls.get(i.x.as_str()) else {
            continue;
        };
        let authority = kage_query::url::host_of(url).to_ascii_lowercase();
        let name = kage_query::url::hostname(url).to_ascii_lowercase();
        let candidates = paths
            .get(&authority)
            .into_iter()
            .chain((name != authority).then(|| paths.get(&name)).flatten());
        for n in candidates.flatten() {
            if sitemap::under_node(&n.k, &n.key, url) {
                raise(&n.key, rank);
            }
        }
    }
    out
}

/// The tree row's trailing text: an endpoint's methods, count and parameter count; the
/// count elsewhere.
fn node_suffix(n: &MapNode) -> String {
    if n.k != "endpoint" {
        return n.n.to_string();
    }
    let mut out = format!("{} · {}", n.m.join(","), n.n);
    if !n.p.is_empty() {
        out.push_str(&format!(" · ?{}", n.p.len()));
    }
    out
}

/// The severity a node rank stands for.
fn rank_name(rank: u8) -> &'static str {
    match rank {
        4 => "high",
        3 => "medium",
        2 => "low",
        _ => "info",
    }
}

/// The crawl path to row `at`: the seed first, following `extra.from` (a parent row's
/// words) back; it stops at a missing parent or after [`CHAIN_MAX`] steps.
fn crawl_chain(rows: &[JobRow], at: usize) -> Vec<usize> {
    let by_words: HashMap<String, usize> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (r.words_text(), i))
        .collect();
    let mut chain = vec![at];
    let mut cur = at;
    while chain.len() < CHAIN_MAX {
        let Some(parent) = rows[cur].extra["from"]
            .as_str()
            .and_then(|from| by_words.get(from).copied())
            .filter(|p| !chain.contains(p))
        else {
            break;
        };
        chain.push(parent);
        cur = parent;
    }
    chain.reverse();
    chain
}

/// A crawl row's URL (its words without the `POST ` of a form).
fn crawl_url(r: &JobRow) -> String {
    let words = r.words_text();
    match words.strip_prefix("POST ") {
        Some(url) => url.to_owned(),
        None => words,
    }
}

/// The site map as a tree: hosts are roots; a directory or endpoint hangs under the longest
/// directory before it whose key is a proper prefix of its own, else under its host.
///
/// Nodes in `open` are expanded; a host is expanded unless it was shown before (`known`)
/// and the user collapsed it.
pub(super) fn build_tree(
    nodes: &[MapNode],
    open: &HashSet<String>,
    known: &HashSet<String>,
) -> Vec<TreeItem> {
    struct Slot {
        key: String,
        label: String,
        expanded: bool,
        children: Vec<usize>,
    }
    let mut slots: Vec<Slot> = Vec::with_capacity(nodes.len());
    let mut roots: Vec<usize> = Vec::new();
    let mut hosts: HashMap<&str, usize> = HashMap::new();
    let mut dirs: Vec<(usize, &str)> = Vec::new();
    for node in nodes {
        let ix = slots.len();
        slots.push(Slot {
            key: node.key.clone(),
            label: sitemap::label(node),
            expanded: open.contains(&node.key) || (node.k == "host" && !known.contains(&node.key)),
            children: Vec::new(),
        });
        if node.k == "host" {
            hosts.insert(node.key.as_str(), ix);
            roots.push(ix);
            continue;
        }
        let parent = dirs
            .iter()
            .filter(|(_, d)| node.key.len() > d.len() && node.key.starts_with(d))
            .max_by_key(|(_, d)| d.len())
            .map(|(i, _)| *i)
            .or_else(|| {
                let host = node.key.split('/').next().unwrap_or_default();
                hosts.get(host).copied()
            });
        match parent {
            Some(p) => slots[p].children.push(ix),
            None => roots.push(ix),
        }
        if node.k == "dir" {
            dirs.push((ix, node.key.as_str()));
        }
    }
    fn build(slots: &[Slot], ix: usize) -> TreeItem {
        let slot = &slots[ix];
        TreeItem::new(slot.key.clone(), slot.label.clone())
            .children(slot.children.iter().map(|&c| build(slots, c)))
            .expanded(slot.expanded)
    }
    roots.into_iter().map(|r| build(&slots, r)).collect()
}

pub(super) struct SiteMapView {
    traffic: Entity<Traffic>,
    tree: Entity<TreeState>,
    nodes: Vec<MapNode>,
    in_scope: bool,
    /// The project scope, for "In-scope only" filtering of history and issues.
    scope: Option<Rc<ScopeRules>>,
    selected: Option<String>,
    /// The kind (`host`, `dir`, `endpoint`) of the selected node.
    selected_kind: String,
    pane: Entity<HistoryPane>,
    load: Option<Task<()>>,
    error: Option<String>,
    loaded_revision: u64,
    debounce: Debounce,
    /// The project's issues; the Issues pane lists those under the selection.
    issues: Vec<Issue>,
    action_task: Option<Task<()>>,
    /// Per node: its highest issue rank (0: none) and the tree row's trailing text.
    info: Rc<HashMap<String, (u8, String)>>,
    /// The Contents filter (history query syntax), its debounce and parse error, and the
    /// compiled query the Issues pane applies to issue exchanges.
    search: Entity<InputState>,
    search_debounce: Debounce,
    search_error: Option<String>,
    text_filter: Option<Filter>,
    /// "Delete branch…" waiting for confirmation: kind, key and the exchanges it deletes.
    confirm_delete: Option<(String, String, Option<usize>)>,
    /// The left pane: 0 the tree, 1 crawl paths.
    left_mode: usize,
    /// Crawl jobs, newest first, and the one whose pages Crawl paths shows.
    crawl_jobs: Vec<Job>,
    crawl_job: Option<i64>,
    /// Its rows (read incrementally after `crawl_after`) and their `done` count read.
    crawl_rows: Vec<JobRow>,
    crawl_after: Option<i64>,
    crawl_done: i64,
    crawl_table: Entity<TableState<Grid>>,
    /// The picked row (index into `crawl_rows`).
    crawl_selected: Option<usize>,
    crawl_task: Option<Task<()>>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for SiteMapView {}

impl SiteMapView {
    pub(super) fn new(
        traffic: Entity<Traffic>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let send = sender(cx);
        let pane =
            cx.new(|cx| HistoryPane::new("sitemap", traffic.clone(), COLS, send, window, cx));
        let tree = cx.new(|cx| TreeState::new(cx));
        let search = field(
            "Filter: host: status: mime: note: edited: proto: ip: …",
            window,
            cx,
        );
        let crawl_table = grid::state(
            Grid::new(&[
                ("URL", 360.),
                ("Depth", 60.),
                ("Status", 60.),
                ("From", 300.),
            ]),
            window,
            cx,
        );
        let subscriptions = vec![
            cx.subscribe_in(&search, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) {
                    view.search_debounce
                        .schedule(window, cx, 200, |v, _, cx| v.apply_filter(cx));
                }
            }),
            cx.subscribe(&crawl_table, |view, table, e: &TableEvent, cx| {
                if let TableEvent::SelectRow(row) = e {
                    view.crawl_selected = table.read(cx).delegate().key(*row);
                    cx.notify();
                }
            }),
            cx.observe(&tree, |view, tree, cx| {
                let key = tree.read(cx).selected_item().map(|i| i.id.to_string());
                if key != view.selected {
                    view.selected_kind = key
                        .as_deref()
                        .and_then(|k| view.nodes.iter().find(|n| n.key == k))
                        .map(|n| n.k.clone())
                        .unwrap_or_default();
                    view.selected = key;
                    view.apply_filter(cx);
                }
            }),
            cx.observe(&traffic, |_, _, cx| cx.notify()),
        ];
        Self {
            traffic,
            tree,
            nodes: Vec::new(),
            in_scope: false,
            scope: None,
            selected: None,
            selected_kind: String::new(),
            pane,
            load: None,
            error: None,
            loaded_revision: 0,
            debounce: Debounce::default(),
            issues: Vec::new(),
            action_task: None,
            info: Rc::default(),
            search,
            search_debounce: Debounce::default(),
            search_error: None,
            text_filter: None,
            confirm_delete: None,
            left_mode: 0,
            crawl_jobs: Vec::new(),
            crawl_job: None,
            crawl_rows: Vec::new(),
            crawl_after: None,
            crawl_done: 0,
            crawl_table,
            crawl_selected: None,
            crawl_task: None,
            _subscriptions: subscriptions,
        }
    }

    /// The Contents filter: the selected node, the scope, and the typed query.
    fn apply_filter(&mut self, cx: &mut Context<Self>) {
        let (key, kind) = (self.selected.clone(), self.selected_kind.clone());
        let scope = self
            .in_scope
            .then(|| self.scope.clone())
            .flatten()
            .filter(|r| r.has_includes());
        let gate = move |r: &Row| {
            key.as_deref()
                .is_none_or(|k| sitemap::under_node(&kind, k, &r.url))
                && scope.as_ref().is_none_or(|s| s.url_in(&r.url))
        };
        let text = self.search.read(cx).value().trim().to_owned();
        let filter = match filter::build_text(&text) {
            Ok(f) => {
                self.search_error = None;
                self.text_filter = if text.is_empty() {
                    None
                } else {
                    filter::build_text(&text).ok()
                };
                f.and_gate(gate)
            }
            Err(e) => {
                self.search_error = Some(e);
                self.text_filter = None;
                Filter::gate(gate)
            }
        };
        self.pane.update(cx, |p, cx| p.set_filter(filter, cx));
        if self.left_mode == 1 {
            self.refill_crawl(cx);
        }
        cx.notify();
    }

    /// Recomputes the tree rows' severity dots and trailing text.
    fn refresh_info(&mut self, cx: &App) {
        let ranks = node_severity(&self.nodes, &self.issues, &self.traffic.read(cx).rows);
        self.info = Rc::new(
            self.nodes
                .iter()
                .map(|n| {
                    let rank = ranks.get(&n.key).copied().unwrap_or(0);
                    (n.key.clone(), (rank, node_suffix(n)))
                })
                .collect(),
        );
    }

    /// The project scope changed.
    pub(super) fn set_scope(
        &mut self,
        scope: &ScopeInfo,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.scope = ScopeRules::parse(&ScopeFile {
            include: scope.include.clone(),
            exclude: scope.exclude.clone(),
            ..ScopeFile::default()
        })
        .ok()
        .map(Rc::new);
        self.apply_filter(cx);
        self.refresh_info(cx);
        if self.in_scope {
            self.reload(window, cx);
        }
        cx.notify();
    }

    /// The project's issues changed.
    pub(super) fn set_issues(&mut self, issues: &[Issue], cx: &mut Context<Self>) {
        self.issues = issues.to_vec();
        self.refresh_info(cx);
        cx.notify();
    }

    /// The scheme the selected node's traffic uses (https when none is loaded).
    fn scheme(&self, kind: &str, key: &str, cx: &App) -> &'static str {
        let http = self
            .traffic
            .read(cx)
            .rows
            .iter()
            .rev()
            .find(|r| sitemap::under_node(kind, key, &r.url))
            .is_some_and(|r| r.url.starts_with("http://"));
        if http { "http" } else { "https" }
    }

    /// Runs a menu action's call; failures show in the banner.
    fn call(&mut self, f: &'static str, args: Value, window: &mut Window, cx: &mut Context<Self>) {
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.action_task = None;
                match result {
                    Ok(_) => cx.emit(ToolEvent::Info(format!("{f}: done"))),
                    Err(e) => view.error = Some(format!("{f}: {e}")),
                }
                cx.notify();
            },
        ));
    }

    /// The kind (`host`, `dir`, `endpoint`) of node `key`.
    fn kind_of(&self, key: &str) -> String {
        self.nodes
            .iter()
            .find(|n| n.key == key)
            .map(|n| n.k.clone())
            .unwrap_or_default()
    }

    /// The exchanges loaded under node `kind`/`key`, newest first (at most `limit`).
    fn branch_ids(&self, kind: &str, key: &str, limit: Option<usize>, cx: &App) -> Vec<String> {
        let scope = self
            .in_scope
            .then_some(self.scope.as_deref())
            .flatten()
            .filter(|r| r.has_includes());
        self.traffic
            .read(cx)
            .rows
            .iter()
            .rev()
            .filter(|r| {
                sitemap::under_node(kind, key, &r.url) && scope.is_none_or(|s| s.url_in(&r.url))
            })
            .take(limit.unwrap_or(usize::MAX))
            .map(|r| r.id.clone())
            .collect()
    }

    /// The actions on node `kind`/`key`: the selected one (toolbar) or the row right-clicked.
    fn node_menu(
        view: WeakEntity<Self>,
        kind: String,
        key: String,
        menu: PopupMenu,
        cx: &App,
    ) -> PopupMenu {
        let Some(this) = view.upgrade() else {
            return menu;
        };
        let v = this.read(cx);
        let scheme = v.scheme(&kind, &key, cx);
        let url = sitemap::node_url(scheme, &key);
        let rule = sitemap::scope_rule(&kind, scheme, &key);
        let host = sitemap::key_host(&key).to_owned();
        let item = |label: &'static str, f: NodeAction| {
            let view = view.clone();
            PopupMenuItem::new(label).on_click(move |_, window, cx| {
                let _ = view.update(cx, |v, cx| f(v, window, cx));
            })
        };
        let (r1, r2) = (rule.clone(), rule);
        let (u1, u2, u3) = (url.clone(), url.clone(), url);
        let (h1, h2, h3) = (host.clone(), host.clone(), host);
        let (k1, n1) = (kind.clone(), key.clone());
        let (k2, n2) = (kind.clone(), key.clone());
        menu.item(item(
            "Add to scope",
            Box::new(move |v, w, cx| v.call("scope.add", json!({"rule": r1}), w, cx)),
        ))
        .item(item(
            "Exclude from scope",
            Box::new(move |v, w, cx| {
                v.call("scope.add", json!({"rule": r2, "exclude": true}), w, cx)
            }),
        ))
        .separator()
        .item(item(
            "Active scan this branch…",
            Box::new(move |v, _, cx| {
                let target = if k1 == "host" {
                    ScanTarget {
                        host: Some(h1.clone()),
                        ..ScanTarget::default()
                    }
                } else {
                    let ids = v.branch_ids(&k1, &n1, Some(BRANCH_SCAN_MAX), cx);
                    if ids.is_empty() {
                        v.error = Some("No loaded exchanges under this branch.".into());
                        cx.notify();
                        return;
                    }
                    ScanTarget {
                        ids,
                        ..ScanTarget::default()
                    }
                };
                cx.emit(ToolEvent::Scan(Box::new(target)))
            }),
        ))
        .item(item(
            "Crawl from here",
            Box::new(move |v, w, cx| {
                v.call(
                    "job.start",
                    json!({"kind": "crawl", "url": u1, "label": format!("discover: crawl {u1}")}),
                    w,
                    cx,
                )
            }),
        ))
        .item(item(
            "Discover content here",
            Box::new(move |_, _, cx| {
                let base = if u2.ends_with('/') {
                    u2.clone()
                } else {
                    format!("{u2}/")
                };
                cx.emit(ToolEvent::SendTo(Tool::Discover, Handoff::Text(base)))
            }),
        ))
        .separator()
        .item(item(
            "Copy URL",
            Box::new(move |_, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(u3.clone()))),
        ))
        .item(item(
            "Export HAR…",
            Box::new(move |_, _, cx| {
                cx.emit(ToolEvent::ExportHar {
                    host: Some(h2.clone()),
                })
            }),
        ))
        .item(item(
            "Export host as .kpack…",
            Box::new(move |_, _, cx| {
                cx.emit(ToolEvent::ExportPack(Box::new(
                    super::pack_export::PackTarget {
                        hosts: vec![h3.clone()],
                        ids: Vec::new(),
                    },
                )))
            }),
        ))
        .separator()
        .item(item(
            "Delete branch…",
            Box::new(move |v, _, cx| {
                // A host delete removes every exchange of the host, beyond the scoped map.
                let n = (k2 != "host").then(|| v.branch_ids(&k2, &n2, None, cx).len());
                v.confirm_delete = Some((k2.clone(), n2.clone(), n));
                cx.notify();
            }),
        ))
    }

    /// Deletes the branch waiting for confirmation: a host's every exchange, or the loaded
    /// exchanges under a directory or endpoint.
    fn delete_branch(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((kind, key, _)) = self.confirm_delete.take() else {
            return;
        };
        let ids = if kind == "host" {
            Vec::new()
        } else {
            self.branch_ids(&kind, &key, None, cx)
        };
        let host = sitemap::key_host(&key).to_owned();
        let deleted = key.clone();
        self.action_task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                if kind == "host" {
                    live::call::<Value>(&mut api, false, "history.rm", json!({"hosts": [host]}))
                        .await?;
                } else {
                    for chunk in ids.chunks(RM_CHUNK) {
                        live::call::<Value>(&mut api, false, "history.rm", json!({"ids": chunk}))
                            .await?;
                    }
                }
                Ok(())
            },
            move |view: &mut Self, result: Result<(), String>, window, cx| {
                view.action_task = None;
                match result {
                    Ok(()) => {
                        if view.selected.as_deref() == Some(deleted.as_str()) {
                            view.selected = None;
                            view.selected_kind.clear();
                            view.apply_filter(cx);
                        }
                        view.reload(window, cx);
                    }
                    Err(e) => view.error = Some(format!("history.rm: {e}")),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// The issues under the selected node (every issue without one). Below a host, an issue
    /// matches by the URL of its exchange, when that exchange is loaded.
    fn node_issues(&self, cx: &App) -> Vec<&Issue> {
        let selected = self
            .selected
            .as_deref()
            .map(|k| (self.selected_kind.as_str(), k));
        let scope = self.in_scope.then_some(self.scope.as_deref()).flatten();
        let traffic = self.traffic.read(cx);
        let mut issues = filter_node_issues(&self.issues, &traffic.rows, selected, scope);
        if let Some(f) = &self.text_filter {
            // Issues whose exchange is not loaded stay.
            issues.retain(|i| traffic.find(&i.x).is_none_or(|r| f.local(r) != Tri::No));
        }
        issues
    }

    /// The job list changed: Crawl paths lists the crawl jobs and follows the shown one.
    pub(super) fn jobs(&mut self, jobs: &[Job], window: &mut Window, cx: &mut Context<Self>) {
        let mut crawls: Vec<Job> = jobs.iter().filter(|j| j.kind == "crawl").cloned().collect();
        crawls.sort_by_key(|j| std::cmp::Reverse(j.id));
        self.crawl_jobs = crawls;
        if self.left_mode == 1 {
            self.follow_crawl(window, cx);
        }
        cx.notify();
    }

    /// Reads the new rows of the shown crawl job (the newest when none was picked).
    fn follow_crawl(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(job) = self
            .crawl_job
            .and_then(|id| self.crawl_jobs.iter().find(|j| j.id == id))
            .or_else(|| self.crawl_jobs.first())
            .cloned()
        else {
            return;
        };
        if self.crawl_job != Some(job.id) {
            self.pick_crawl(job.id, window, cx);
        } else if job.done != self.crawl_done {
            self.load_crawl_rows(window, cx);
        }
    }

    /// Shows crawl job `id`'s pages.
    fn pick_crawl(&mut self, id: i64, window: &mut Window, cx: &mut Context<Self>) {
        self.crawl_job = Some(id);
        self.crawl_rows.clear();
        self.crawl_after = None;
        self.crawl_done = -1;
        self.crawl_selected = None;
        self.refill_crawl(cx);
        self.load_crawl_rows(window, cx);
    }

    fn load_crawl_rows(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.crawl_job else { return };
        let after = self.crawl_after;
        self.crawl_done = self
            .crawl_jobs
            .iter()
            .find(|j| j.id == id)
            .map_or(0, |j| j.done);
        self.crawl_task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move { shared::fetch_job_rows(&mut api, id, after).await },
            move |view: &mut Self, result: Result<Vec<JobRow>, String>, _, cx| {
                view.crawl_task = None;
                if view.crawl_job != Some(id) || view.crawl_after != after {
                    return;
                }
                match result {
                    Ok(rows) => {
                        view.crawl_after = rows.last().map(|r| r.n).or(after);
                        view.crawl_rows.extend(rows);
                        view.refill_crawl(cx);
                    }
                    Err(e) => {
                        view.error = Some(format!("Crawl paths: {e}"));
                        // Reload on the next job update.
                        view.crawl_done = -1;
                    }
                }
                cx.notify();
            },
        ));
    }

    /// Fills the Crawl paths table: the shown job's pages under the selected node.
    fn refill_crawl(&mut self, cx: &mut Context<Self>) {
        let (key, kind) = (self.selected.as_deref(), self.selected_kind.as_str());
        let danger = cx.theme().danger;
        let rows: Vec<GridRow> = self
            .crawl_rows
            .iter()
            .enumerate()
            .filter(|(_, r)| key.is_none_or(|k| sitemap::under_node(kind, k, &crawl_url(r))))
            .map(|(i, r)| {
                let depth: i64 = r.label.parse().unwrap_or(0);
                GridRow::new(
                    i,
                    [
                        r.words_text(),
                        r.label.clone(),
                        if r.status > 0 {
                            r.status.to_string()
                        } else {
                            String::new()
                        },
                        r.extra["from"].as_str().unwrap_or_default().to_owned(),
                    ],
                )
                .sort_key(1, depth)
                .sort_key(2, r.status)
                .tone((!r.error.is_empty()).then_some(danger))
            })
            .collect();
        let selected = self.crawl_selected;
        self.crawl_table.update(cx, |table, cx| {
            table.delegate_mut().set_rows(rows);
            match selected.and_then(|key| table.delegate().index_of(key)) {
                Some(row) => table.set_selected_row(row, cx),
                None => cx.notify(),
            }
        });
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.reload(window, cx);
    }

    fn reload(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.loaded_revision = self.traffic.read(cx).revision;
        let scope = if self.in_scope { "in" } else { "all" };
        self.load = Some(shared::request(
            window,
            cx,
            false,
            "history.map",
            json!({"scope": scope}),
            |view: &mut Self, result: Result<Map, String>, _, cx| match result {
                Ok(map) => {
                    view.error = None;
                    view.nodes = map.nodes;
                    view.refresh_info(cx);
                    let selected = view.selected.clone();
                    let nodes = &view.nodes;
                    view.tree.update(cx, |t, cx| {
                        let (mut open, mut known) = (HashSet::new(), HashSet::new());
                        let mut ix = 0;
                        while let Some(entry) = t.entry(ix) {
                            let id = entry.item().id.to_string();
                            if entry.is_expanded() {
                                open.insert(id.clone());
                            }
                            known.insert(id);
                            ix += 1;
                        }
                        t.set_items(build_tree(nodes, &open, &known), cx);
                        if let Some(key) = selected {
                            // Expands collapsed ancestors when needed.
                            t.set_selected_item(Some(&TreeItem::new(key, "")), cx);
                        }
                    });
                }
                Err(e) => view.error = Some(e),
            },
        ));
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.load = None;
        self.debounce.cancel();
        self.nodes.clear();
        self.scope = None;
        self.selected = None;
        self.selected_kind.clear();
        self.issues.clear();
        self.action_task = None;
        self.error = None;
        self.loaded_revision = 0;
        self.info = Rc::default();
        fill(&self.search, "", window, cx);
        self.search_debounce.cancel();
        self.search_error = None;
        self.text_filter = None;
        self.confirm_delete = None;
        self.crawl_jobs.clear();
        self.crawl_job = None;
        self.crawl_rows.clear();
        self.crawl_after = None;
        self.crawl_selected = None;
        self.crawl_task = None;
        self.refill_crawl(cx);
        self.tree.update(cx, |t, cx| t.set_items(Vec::new(), cx));
        self.pane.update(cx, |p, cx| p.clear(window, cx));
        self.apply_filter(cx);
    }

    /// Syncs open table columns with global [`ViewPrefs`](crate::desktop::preferences::ViewPrefs) (e.g. after Reset preferences).
    pub(super) fn sync_view_prefs(&mut self, cx: &mut Context<Self>) {
        self.pane.update(cx, |p, cx| p.sync_columns(cx));
    }
}

impl SiteMapView {
    /// Crawl paths: a crawl job's pages (under the selected node) and, for the picked page,
    /// the chain of pages that led to it.
    fn crawl_paths(&self, window: &Window, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        if self.crawl_jobs.is_empty() {
            let selected = self.selected.clone().map(|key| {
                let kind = self.selected_kind.clone();
                sitemap::node_url(self.scheme(&kind, &key, cx), &key)
            });
            return v_flex().size_full().child(
                widgets::empty(
                    "No crawls yet",
                    "Run Crawl from here on a node; its pages and the links that led to them show here.",
                    cx,
                )
                .child(
                    h_flex()
                        .gap_2()
                        .when_some(selected, |el, url| {
                            el.child(
                                widgets::button("sitemap-crawl-empty-start", "Crawl selected", cx)
                                    .primary()
                                    .disabled(self.action_task.is_some())
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        view.call(
                                            "job.start",
                                            json!({
                                                "kind": "crawl",
                                                "url": url,
                                                "label": format!("discover: crawl {url}")
                                            }),
                                            window,
                                            cx,
                                        );
                                        view.follow_crawl(window, cx);
                                    })),
                            )
                        })
                        .child(
                            widgets::button("sitemap-crawl-empty-tree", "Show URL tree", cx)
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.left_mode = 0;
                                    cx.notify();
                                })),
                        ),
                ),
            );
        }
        let shown = self
            .crawl_job
            .and_then(|id| self.crawl_jobs.iter().position(|j| j.id == id))
            .unwrap_or(0);
        let labels: Vec<SharedString> = self
            .crawl_jobs
            .iter()
            .map(|j| {
                if j.label.is_empty() {
                    format!("#{}", j.id).into()
                } else {
                    format!("#{} {}", j.id, j.label).into()
                }
            })
            .collect();
        let chain = self
            .crawl_selected
            .filter(|&i| i < self.crawl_rows.len())
            .map(|i| crawl_chain(&self.crawl_rows, i))
            .unwrap_or_default();
        let steps = chain.iter().enumerate().map(|(step, &i)| {
            let r = &self.crawl_rows[i];
            let x = r.x.clone();
            h_flex()
                .id(("crawl-step", i))
                .px_2()
                .py_1()
                .gap_2()
                .when(!x.is_empty(), |el| {
                    el.cursor_pointer().hover(|s| s.bg(t.list_hover)).on_click(
                        cx.listener(move |_, _, _, cx| {
                            cx.emit(ToolEvent::RevealExchange(x.clone()))
                        }),
                    )
                })
                .child(
                    div()
                        .flex_none()
                        .text_color(t.muted_foreground)
                        .child(if step == 0 {
                            "seed".to_owned()
                        } else {
                            format!("→ {step}")
                        }),
                )
                .child(div().min_w_0().truncate().child(r.words_text()))
        });
        let h = window.viewport_size().height;
        v_flex()
            .size_full()
            .child(div().flex_none().px_2().pb_1().child(widgets::choice_list(
                "sitemap-crawl-job",
                labels,
                shown,
                cx,
                |view: &mut Self, i, window, cx| {
                    if let Some(id) = view.crawl_jobs.get(i).map(|j| j.id) {
                        view.pick_crawl(id, window, cx);
                    }
                },
            )))
            .child(
                div().flex_1().min_h_0().child(
                    v_resizable("sitemap-crawl-split")
                        .child(
                            resizable_panel()
                                .size(h * 0.4)
                                .child(grid::table(&self.crawl_table, cx)),
                        )
                        .child(
                            resizable_panel().child(
                                v_flex()
                                    .id("sitemap-crawl-chain")
                                    .size_full()
                                    .border_t_1()
                                    .border_color(t.border)
                                    .overflow_y_scroll()
                                    .when(chain.is_empty(), |el| {
                                        el.child(
                                            div().p_2().text_color(t.muted_foreground).child(
                                                "Pick a page to see the links that led to it.",
                                            ),
                                        )
                                    })
                                    .children(steps),
                            ),
                        ),
                ),
            )
    }

    fn issues_pane(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let issues = self.node_issues(cx);
        let count = issues.len();
        let rows = issues.into_iter().take(500).map(|i| {
            let id = i.id;
            h_flex()
                .id(("sitemap-issue", id as u64))
                .px_2()
                .py_1()
                .gap_2()
                .cursor_pointer()
                .hover(|s| s.bg(cx.theme().list_hover))
                .child(
                    div()
                        .w(px(56.))
                        .flex_none()
                        .text_color(super::shell::severity_color(&i.sev, cx))
                        .child(i.sev.clone()),
                )
                .child(div().flex_1().min_w_0().truncate().child(i.title.clone()))
                .on_click(cx.listener(move |_, _, _, cx| cx.emit(ToolEvent::OpenIssue(id))))
        });
        v_flex()
            .size_full()
            .border_l_1()
            .border_color(t.border)
            .child(
                h_flex()
                    .px_2()
                    .py_1()
                    .child(widgets::heading(format!("Issues ({count})"), cx)),
            )
            .child(
                v_flex()
                    .id("sitemap-issues")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .children(rows),
            )
    }
}

impl Render for SiteMapView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Refetch while visible once new traffic arrived.
        if self.traffic.read(cx).revision != self.loaded_revision {
            self.debounce
                .schedule(window, cx, 2000, |view: &mut Self, window, cx| {
                    view.reload(window, cx)
                });
        }
        let t = cx.theme();
        let m = widgets::metrics(cx);
        let width = window.viewport_size().width;
        let left = if self.nodes.is_empty() {
            widgets::empty(
                "The site map is empty",
                "Browse through the proxy or run Discover to populate it.",
                cx,
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button("sitemap-empty-proxy", "Open Proxy", cx)
                            .primary()
                            .on_click(
                                cx.listener(|_, _, _, cx| cx.emit(ToolEvent::Show(Tool::Proxy))),
                            ),
                    )
                    .child(
                        widgets::button("sitemap-empty-discover", "Open Discover", cx).on_click(
                            cx.listener(|_, _, _, cx| cx.emit(ToolEvent::Show(Tool::Discover))),
                        ),
                    ),
            )
            .into_any_element()
        } else {
            let icon = m.icon;
            let info = self.info.clone();
            tree(&self.tree, move |ix, entry, selected, _, cx| {
                let item = entry.item();
                let kind = if entry.depth() == 0 {
                    IconName::Globe
                } else if entry.is_folder() {
                    IconName::Folder
                } else {
                    IconName::File
                };
                let chevron = match (entry.is_folder(), entry.is_expanded()) {
                    (false, _) => None,
                    (true, true) => Some(IconName::ChevronDown),
                    (true, false) => Some(IconName::ChevronRight),
                };
                let (rank, suffix) = info
                    .get(item.id.as_ref())
                    .map_or((0, ""), |(rank, suffix)| (*rank, suffix.as_str()));
                let muted = cx.theme().muted_foreground;
                ListItem::new(ix).selected(selected).child(
                    h_flex()
                        .gap_1()
                        .pl(px(14. * entry.depth() as f32))
                        .child(
                            div()
                                .w(px(14.))
                                .flex_none()
                                .children(chevron.map(|c| Icon::new(c).xsmall().text_color(icon))),
                        )
                        .child(Icon::new(kind).small().text_color(icon))
                        .when(rank > 0, |el| {
                            el.child(
                                div()
                                    .flex_none()
                                    .size(px(7.))
                                    .rounded_full()
                                    .bg(severity_color(rank_name(rank), cx)),
                            )
                        })
                        .child(div().min_w_0().truncate().child(item.label.clone()))
                        .child(
                            div()
                                .flex_none()
                                .text_xs()
                                .text_color(muted)
                                .child(suffix.to_owned()),
                        ),
                )
            })
            .context_menu({
                let view = cx.weak_entity();
                move |_, entry, menu, _, cx| {
                    let key = entry.item().id.to_string();
                    let Some(kind) = view.upgrade().map(|v| v.read(cx).kind_of(&key)) else {
                        return menu;
                    };
                    Self::node_menu(view.clone(), kind, key, menu, cx)
                }
            })
            .into_any_element()
        };
        let left = v_flex()
            .size_full()
            .child(div().flex_none().px_2().pb_1().child(widgets::tabs(
                "sitemap-left",
                &["Tree".into(), "Crawl paths".into()],
                self.left_mode,
                true,
                cx,
                |view: &mut Self, i, window, cx| {
                    view.left_mode = i;
                    if i == 1 {
                        view.follow_crawl(window, cx);
                        view.refill_crawl(cx);
                    }
                    cx.notify();
                },
            )))
            .child(div().flex_1().min_h_0().child(if self.left_mode == 1 {
                self.crawl_paths(window, cx).into_any_element()
            } else {
                left
            }));
        let confirm = self.confirm_delete.as_ref().map(|(_, key, n)| {
            h_flex()
                .flex_none()
                .px_3()
                .py_1()
                .gap_2()
                .bg(t.danger.alpha(0.12))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_color(t.danger)
                        .child(match n {
                            Some(n) => format!(
                                "Delete {n} exchanges under {}? This cannot be undone.",
                                key.trim_end_matches('#')
                            ),
                            None => format!(
                                "Delete every exchange recorded for {} (out-of-scope and tool \
                                 traffic included)? This cannot be undone.",
                                key.trim_end_matches('#')
                            ),
                        }),
                )
                .child(
                    widgets::button("sitemap-delete-confirm", "Delete", cx)
                        .danger()
                        .on_click(
                            cx.listener(|view, _, window, cx| view.delete_branch(window, cx)),
                        ),
                )
                .child(
                    widgets::button("sitemap-delete-cancel", "Cancel", cx)
                        .ghost()
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.confirm_delete = None;
                            cx.notify();
                        })),
                )
        });
        widgets::island(cx)
            .child(
                widgets::toolbar(cx)
                    .child(div().w(px(320.)).child(
                        widgets::input(&self.search, "Filter the contents", cx).cleanable(true),
                    ))
                    .child(
                        Checkbox::new("sitemap-scope")
                            .label("In-scope only")
                            .checked(self.in_scope)
                            .on_click(cx.listener(|view, on: &bool, window, cx| {
                                view.in_scope = *on;
                                view.apply_filter(cx);
                                view.reload(window, cx);
                                cx.notify();
                            })),
                    )
                    .child(div().flex_1())
                    .when_some(self.selected.clone(), |el, key| {
                        el.child(widgets::label(key.trim_end_matches('#').to_owned(), cx))
                    })
                    .child({
                        let view = cx.weak_entity();
                        let selected = self
                            .selected
                            .clone()
                            .map(|k| (self.selected_kind.clone(), k));
                        widgets::button("sitemap-actions", "Actions", cx)
                            .ghost()
                            .dropdown_caret(true)
                            .disabled(selected.is_none())
                            .dropdown_menu(move |menu, _, cx| match &selected {
                                Some((kind, key)) => Self::node_menu(
                                    view.clone(),
                                    kind.clone(),
                                    key.clone(),
                                    menu,
                                    cx,
                                ),
                                None => menu,
                            })
                    }),
            )
            .children(confirm)
            .when_some(self.search_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(
                div().flex_1().min_h_0().child(
                    h_resizable("sitemap-split")
                        .child(
                            resizable_panel()
                                .size(width * 0.25)
                                .size_range(px(180.)..width * 0.5)
                                .child(v_flex().id("sitemap-tree").size_full().py_1().child(left)),
                        )
                        .child(
                            resizable_panel().child(
                                div()
                                    .size_full()
                                    .border_l_1()
                                    .border_color(t.border)
                                    .child(self.pane.clone()),
                            ),
                        )
                        .child(
                            resizable_panel()
                                .size(width * 0.2)
                                .size_range(px(160.)..width * 0.4)
                                .child(self.issues_pane(cx)),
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

    fn node(k: &str, key: &str) -> MapNode {
        MapNode {
            k: k.into(),
            key: key.into(),
            ..MapNode::default()
        }
    }

    #[test]
    fn node_scope_rules_validate() {
        assert!(ScopeRules::validate(&sitemap::scope_rule("host", "http", "::1")).is_ok());
        assert!(ScopeRules::validate(&sitemap::scope_rule("dir", "http", "::1/api/")).is_ok());
    }

    #[test]
    fn node_issues_handle_ipv6_and_scope_filtering() {
        let issue = |id: i64, host: &str, x: &str| Issue {
            id,
            host: host.into(),
            x: x.into(),
            ..Issue::default()
        };
        let row = |id: &str, url: &str| Row {
            id: id.into(),
            url: url.into(),
            ..Row::default()
        };
        let issues = [
            issue(1, "::1", "x1"),
            issue(2, "", "x2"),
            issue(3, "2001:db8::1", "x3"),
            issue(4, "a.test", "x4"),
            issue(5, "a.test", "x5"),
            issue(6, "b.test", ""),
        ];
        let rows = [
            row("x1", "http://[::1]:8080/api/users"),
            row("x2", "http://other.test/"),
            row("x3", "https://[2001:db8::1]/admin"),
            row("x4", "https://a.test/api/ok"),
            row("x5", "https://a.test/excluded/secret"),
        ];

        // IPv6 host node matches ::1 and never matches hostless issues.
        let v6: Vec<i64> = filter_node_issues(&issues, &rows, Some(("host", "::1")), None)
            .iter()
            .map(|i| i.id)
            .collect();
        assert_eq!(v6, [1]);

        let v6_full: Vec<i64> =
            filter_node_issues(&issues, &rows, Some(("host", "2001:db8::1")), None)
                .iter()
                .map(|i| i.id)
                .collect();
        assert_eq!(v6_full, [3]);

        // Scope filtering with include + path exclude filters both URL-backed and host-only issues.
        let rules = ScopeRules::parse(&ScopeFile {
            include: vec!["a.test".into(), "::1".into()],
            exclude: vec!["https://a.test/excluded/".into()],
            ..ScopeFile::default()
        })
        .expect("scope");

        let scoped_all: Vec<i64> = filter_node_issues(&issues, &rows, None, Some(&rules))
            .iter()
            .map(|i| i.id)
            .collect();
        assert_eq!(scoped_all, [1, 4]);

        let scoped_host: Vec<i64> =
            filter_node_issues(&issues, &rows, Some(("host", "a.test")), Some(&rules))
                .iter()
                .map(|i| i.id)
                .collect();
        assert_eq!(scoped_host, [4]);

        // Scope without includes hides nothing.
        let empty = ScopeRules::parse(&ScopeFile::default()).expect("empty scope");
        assert_eq!(
            filter_node_issues(&issues, &rows, None, Some(&empty)).len(),
            issues.len()
        );
    }

    #[test]
    fn nodes_rank_the_worst_issue_under_them() {
        let issue = |id: i64, sev: &str, host: &str, x: &str| Issue {
            id,
            sev: sev.into(),
            host: host.into(),
            x: x.into(),
            ..Issue::default()
        };
        let row = |id: &str, url: &str| Row {
            id: id.into(),
            url: url.into(),
            ..Row::default()
        };
        let nodes = [
            node("host", "a.test"),
            node("dir", "a.test/api/"),
            node("endpoint", "a.test/api/users"),
            node("endpoint", "a.test/login"),
            node("host", "b.test:8080"),
        ];
        let rows = [
            row("x1", "https://a.test/api/users?id=1"),
            row("x2", "https://a.test/login"),
        ];
        let issues = [
            issue(1, "high", "a.test", "x1"),
            issue(2, "low", "a.test", "x2"),
            issue(3, "info", "b.test:8080", ""),
            issue(4, "medium", "a.test", "missing"),
        ];
        let ranks = node_severity(&nodes, &issues, &rows);
        assert_eq!(ranks["a.test"], 4);
        assert_eq!(ranks["a.test/api/"], 4);
        assert_eq!(ranks["a.test/api/users"], 4);
        assert_eq!(ranks["a.test/login"], 2);
        assert_eq!(ranks["b.test:8080"], 1);
        assert_eq!(rank_name(ranks["a.test/login"]), "low");
        let endpoint = MapNode {
            m: vec!["GET".into(), "POST".into()],
            n: 3,
            p: vec!["id".into()],
            ..node("endpoint", "a.test/api/users")
        };
        assert_eq!(node_suffix(&endpoint), "GET,POST · 3 · ?1");
        assert_eq!(
            node_suffix(&MapNode {
                n: 9,
                ..node("dir", "a.test/api/")
            }),
            "9"
        );
    }

    #[test]
    fn crawl_chains_follow_the_linking_pages() {
        let row = |words: &str, from: Option<&str>| JobRow {
            words: json!(words),
            extra: from.map_or(Value::Null, |f| json!({"from": f})),
            ..JobRow::default()
        };
        let rows = [
            row("https://a.test/", None),
            row("https://a.test/b", Some("https://a.test/")),
            row("POST https://a.test/form", Some("https://a.test/b")),
            row("https://a.test/orphan", Some("https://a.test/gone")),
            // A cycle stops instead of looping.
            row("https://a.test/c1", Some("https://a.test/c2")),
            row("https://a.test/c2", Some("https://a.test/c1")),
        ];
        assert_eq!(crawl_chain(&rows, 2), [0, 1, 2]);
        assert_eq!(crawl_chain(&rows, 0), [0]);
        assert_eq!(crawl_chain(&rows, 3), [3]);
        assert_eq!(crawl_chain(&rows, 4), [5, 4]);
        assert_eq!(crawl_url(&rows[2]), "https://a.test/form");
    }

    #[test]
    fn tree_nests_dirs_and_endpoints() {
        let nodes = [
            node("host", "a.test"),
            node("endpoint", "a.test/#"),
            node("dir", "a.test/api/"),
            node("endpoint", "a.test/api/users"),
            node("dir", "a.test/api/v2/"),
            node("endpoint", "a.test/api/v2/#"),
            node("host", "b.test:8080"),
            node("endpoint", "b.test:8080/login"),
        ];
        let tree = build_tree(&nodes, &HashSet::new(), &HashSet::new());
        assert!(tree[0].is_expanded() && !tree[0].children[1].is_expanded());
        let open = HashSet::from(["a.test/api/".to_owned()]);
        let known = HashSet::from(["a.test".to_owned(), "b.test:8080".to_owned()]);
        let again = build_tree(&nodes, &open, &known);
        assert!(!again[0].is_expanded(), "a collapsed host stays collapsed");
        assert!(
            again[0].children[1].is_expanded(),
            "an opened folder stays open"
        );
        assert_eq!(tree.len(), 2);
        let a = &tree[0];
        assert_eq!(a.label.as_ref(), "a.test");
        let labels: Vec<&str> = a.children.iter().map(|c| c.label.as_ref()).collect();
        assert_eq!(labels, ["/", "api/"]);
        let api = &a.children[1];
        let labels: Vec<&str> = api.children.iter().map(|c| c.label.as_ref()).collect();
        assert_eq!(labels, ["users", "v2/"]);
        assert_eq!(api.children[1].children[0].label.as_ref(), "/");
        assert_eq!(api.children[1].children[0].id.as_ref(), "a.test/api/v2/#");
        assert_eq!(tree[1].children[0].label.as_ref(), "login");
    }
}

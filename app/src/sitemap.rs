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
        list::ListItem,
        menu::{DropdownMenu, PopupMenu, PopupMenuItem},
        resizable_panel,
        tree::{TreeItem, TreeState, tree},
        v_flex,
    },
    prelude::*,
    *,
};
use kage_scope::{HostVerdict, ScopeFile, ScopeRules};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    history::{
        filter::Filter,
        table::{Col, HistoryPane, sender},
    },
    live::{Issue, Row, ScopeInfo},
    preferences::Tool,
    scan_launch::ScanTarget,
    shared::{self, Debounce, Handoff, ToolEvent},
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
];

/// A `history.map` node.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct MapNode {
    pub k: String,
    pub key: String,
    pub n: i64,
    pub m: Vec<String>,
}

#[derive(Deserialize)]
struct Map {
    nodes: Vec<MapNode>,
}

/// The last path segment: `dir/` for a directory, `/` for a directory's index endpoint.
fn label(node: &MapNode) -> String {
    let key = node.key.trim_end_matches('#');
    match node.k.as_str() {
        "host" => node.key.clone(),
        "dir" => format!(
            "{}/",
            key.trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or_default()
        ),
        _ if key.ends_with('/') => "/".into(),
        _ => key.rsplit('/').next().unwrap_or(key).to_owned(),
    }
}

/// Whether `url` lies under the site map node `kind`/`key` (`host[:port][/templated path][#]`):
/// a host matches by name (with or without its port), a directory by templated-path prefix,
/// an endpoint exactly (its path templated as the index templates it).
fn under_node(kind: &str, key: &str, url: &str) -> bool {
    let key = key.strip_suffix('#').unwrap_or(key);
    let (key_host, key_path) = key.find('/').map_or((key, ""), |i| key.split_at(i));
    let authority = kage_query::url::host_of(url);
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if !authority.eq_ignore_ascii_case(key_host)
        && !super::traffic::hostname(url).eq_ignore_ascii_case(key_host)
    {
        return false;
    }
    let path = kage_query::url::template_path(kage_query::url::path_query(url).0);
    match kind {
        "host" => true,
        "dir" => path.starts_with(key_path),
        _ => path == key_path,
    }
}

/// What a site map menu item does to the view.
type NodeAction = Box<dyn Fn(&mut SiteMapView, &mut Window, &mut Context<SiteMapView>)>;

/// Splits an authority (`host`, `host:port`, `[::1]`, `[::1]:8080`, or bare IPv6 `::1`) into
/// `(unbracketed_host, optional_port)`.
fn split_host_port(authority: &str) -> (&str, Option<&str>) {
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
            return (host, port);
        }
        return (rest, None);
    }
    if let Some((host, port)) = authority.split_once(':') {
        // More than one colon means a bare IPv6 literal without a port.
        if !port.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return (host, Some(port));
        }
    }
    (authority, None)
}

/// The bare hostname (without port or IPv6 brackets) of a site map node key.
fn key_host(key: &str) -> &str {
    let key = key.trim_end_matches('#');
    let authority = key.split('/').next().unwrap_or(key);
    split_host_port(authority).0
}

/// Formats an authority for a URL, wrapping IPv6 literals in `[...]`.
fn format_authority(authority: &str) -> String {
    let (host, port) = split_host_port(authority);
    let bracketed = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    match port {
        Some(p) => format!("{bracketed}:{p}"),
        None => bracketed,
    }
}

/// A node's URL (`scheme://authority/path`, `#` dropped) given the scheme its traffic uses.
fn node_url(scheme: &str, key: &str) -> String {
    let key = key.trim_end_matches('#');
    let (authority, path) = key.find('/').map_or((key, ""), |i| key.split_at(i));
    format!("{scheme}://{}{path}", format_authority(authority))
}

/// The scope rule a node adds: its host for a host node, else its URL prefix.
fn scope_rule(kind: &str, scheme: &str, key: &str) -> String {
    if kind == "host" {
        key_host(key).to_owned()
    } else {
        node_url(scheme, key)
    }
}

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
                    let host = key_host(k);
                    let issue_host = split_host_port(&i.host).0;
                    issue_host.eq_ignore_ascii_case(host) || i.host.eq_ignore_ascii_case(k)
                }
                Some((kind, k)) => urls
                    .get(i.x.as_str())
                    .is_some_and(|url| under_node(kind, k, url)),
            };
            if !matches_node {
                return false;
            }
            scope.is_none_or(|rules| match urls.get(i.x.as_str()) {
                Some(url) => rules.url_in(url),
                None => {
                    let host = split_host_port(&i.host).0;
                    !host.is_empty() && rules.host_verdict(host) != HostVerdict::Out
                }
            })
        })
        .collect()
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
            label: label(node),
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
        let subscriptions = vec![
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
            _subscriptions: subscriptions,
        }
    }

    fn apply_filter(&mut self, cx: &mut Context<Self>) {
        let (key, kind) = (self.selected.clone(), self.selected_kind.clone());
        let scope = self
            .in_scope
            .then(|| self.scope.clone())
            .flatten()
            .filter(|r| r.has_includes());
        self.pane.update(cx, |p, cx| {
            p.set_filter(
                Filter::gate(move |r| {
                    key.as_deref().is_none_or(|k| under_node(&kind, k, &r.url))
                        && scope.as_ref().is_none_or(|s| s.url_in(&r.url))
                }),
                cx,
            )
        });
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
        if self.in_scope {
            self.reload(window, cx);
        }
        cx.notify();
    }

    /// The project's issues changed.
    pub(super) fn set_issues(&mut self, issues: &[Issue], cx: &mut Context<Self>) {
        self.issues = issues.to_vec();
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
            .find(|r| under_node(kind, key, &r.url))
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

    /// The exchanges loaded under node `kind`/`key`, newest first (at most [`BRANCH_SCAN_MAX`]).
    fn branch_ids(&self, kind: &str, key: &str, cx: &App) -> Vec<String> {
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
            .filter(|r| under_node(kind, key, &r.url) && scope.is_none_or(|s| s.url_in(&r.url)))
            .take(BRANCH_SCAN_MAX)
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
        let url = node_url(scheme, &key);
        let rule = scope_rule(&kind, scheme, &key);
        let host = key_host(&key).to_owned();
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
                    let ids = v.branch_ids(&k1, &n1, cx);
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
    }

    /// The issues under the selected node (every issue without one). Below a host, an issue
    /// matches by the URL of its exchange, when that exchange is loaded.
    fn node_issues(&self, cx: &App) -> Vec<&Issue> {
        let selected = self
            .selected
            .as_deref()
            .map(|k| (self.selected_kind.as_str(), k));
        let scope = self.in_scope.then_some(self.scope.as_deref()).flatten();
        filter_node_issues(&self.issues, &self.traffic.read(cx).rows, selected, scope)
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
        self.tree.update(cx, |t, cx| t.set_items(Vec::new(), cx));
        self.pane.update(cx, |p, cx| p.clear(window, cx));
        self.apply_filter(cx);
    }
}

impl SiteMapView {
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
            .into_any_element()
        } else {
            let icon = m.icon;
            tree(&self.tree, move |ix, entry, selected, _, _| {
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
                        .child(div().truncate().child(item.label.clone())),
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
        widgets::island(cx)
            .child(
                widgets::toolbar(cx)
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
    fn node_urls_and_scope_rules() {
        assert_eq!(
            node_url("https", "a.test/api/v2/#"),
            "https://a.test/api/v2/"
        );
        assert_eq!(scope_rule("host", "https", "a.test:8443"), "a.test");
        assert_eq!(
            scope_rule("dir", "http", "a.test/api/"),
            "http://a.test/api/"
        );
        // IPv6 authorities are preserved in host rules and bracketed in URLs.
        assert_eq!(split_host_port("::1"), ("::1", None));
        assert_eq!(split_host_port("[::1]:8080"), ("::1", Some("8080")));
        assert_eq!(split_host_port("2001:db8::1"), ("2001:db8::1", None));
        assert_eq!(split_host_port("a.test:8443"), ("a.test", Some("8443")));
        assert_eq!(key_host("::1/api/"), "::1");
        assert_eq!(key_host("[::1]:8080/api/"), "::1");
        assert_eq!(key_host("2001:db8::1/v1"), "2001:db8::1");
        assert_eq!(format_authority("::1"), "[::1]");
        assert_eq!(format_authority("[::1]:8080"), "[::1]:8080");
        assert_eq!(format_authority("a.test:8443"), "a.test:8443");
        assert_eq!(node_url("http", "::1"), "http://[::1]");
        assert_eq!(node_url("http", "::1/api/"), "http://[::1]/api/");
        assert_eq!(
            node_url("https", "[::1]:8080/api/#"),
            "https://[::1]:8080/api/"
        );
        assert_eq!(
            node_url("https", "2001:db8::1/v1/users"),
            "https://[2001:db8::1]/v1/users"
        );
        assert_eq!(scope_rule("host", "http", "::1"), "::1");
        assert_eq!(scope_rule("host", "http", "[::1]:8080"), "::1");
        assert_eq!(scope_rule("host", "https", "2001:db8::1"), "2001:db8::1");
        assert_eq!(scope_rule("dir", "http", "::1/api/"), "http://[::1]/api/");
        assert!(ScopeRules::validate(&scope_rule("host", "http", "::1")).is_ok());
        assert!(ScopeRules::validate(&scope_rule("dir", "http", "::1/api/")).is_ok());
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
        assert!(under_node(
            "host",
            "127.0.0.1",
            "http://127.0.0.1:8765/?a=1"
        ));
        assert!(under_node(
            "endpoint",
            "127.0.0.1/index.html",
            "http://127.0.0.1:8765/index.html"
        ));
        assert!(!under_node(
            "endpoint",
            "127.0.0.1/index.html",
            "http://127.0.0.1:8765/?a=1"
        ));
        assert!(under_node(
            "dir",
            "a.test:8080/api/",
            "http://a.test:8080/api/users"
        ));
        assert!(!under_node("host", "a.test", "http://b.test/"));
        assert!(under_node(
            "endpoint",
            "127.0.0.1/#",
            "http://127.0.0.1:8765/?a=1"
        ));
        assert!(!under_node(
            "endpoint",
            "127.0.0.1/#",
            "http://127.0.0.1:8765/index.html"
        ));
    }

    #[test]
    fn site_map_selection_matches_templated_paths() {
        let ep = |key: &str, url: &str| under_node("endpoint", key, url);
        assert!(ep(
            "api.test/users/{id}/orders",
            "https://api.test/users/123/orders?x=1"
        ));
        assert!(!ep(
            "api.test/users/{id}/orders",
            "https://api.test/users/123/orders/9"
        ));
        assert!(under_node(
            "dir",
            "api.test/users/{id}/",
            "https://api.test/users/42/orders"
        ));
        assert!(under_node("host", "::1", "http://[::1]:8080/api"));
        assert!(ep("::1/api", "http://[::1]:8080/api"));
        assert!(ep("a.test/#", "http://a.test"));
        assert!(!ep("a.test/#", "http://a.test/users"));
        assert!(!ep("a.test/user", "http://a.test/users"));
        assert!(!ep("a.test/user", "http://a.test/user-profile"));
        assert!(ep("a.test/api/v2/#", "http://a.test/api/v2/"));
        assert!(!ep("a.test/api/v2/#", "http://a.test/api/v2/x"));
        assert!(under_node("host", "A.Test", "http://a.test/x"));
    }
}

//! Organizer: exchanges kept for later, in collections, with a status and notes.

use std::rc::Rc;

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputEvent, InputState},
        menu::{ContextMenuExt, DropdownMenu, PopupMenu, PopupMenuItem},
        resizable_panel,
        table::{TableDelegate, TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use kage_query::url::contains_ci;

use super::{
    events, field, fill,
    grid::{self, Grid, GridRow},
    history::table::sender,
    live,
    message::{MessageView, Part},
    preferences::Tool,
    shared::{self, Debounce, Handoff, ToolEvent},
    theme::{CAPTION, Typeset},
    transfer, widgets,
};

const STATUSES: [&str; 5] = ["new", "in_progress", "postponed", "done", "ignored"];
const STATUS_LABELS: &[&str] = &["New", "In progress", "Postponed", "Done", "Ignored"];
const HIGHLIGHT_LABELS: &[&str] = &[
    "None", "Red", "Orange", "Yellow", "Green", "Cyan", "Blue", "Purple", "Pink", "Gray",
];
/// Matches `crates/kage-daemon/src/fns/organizer.rs`.
const MAX_TAGS: usize = 32;
const MAX_TAG_CHARS: usize = 64;
const LIST_LIMIT: usize = 5000;

fn status_label(status: &str) -> &'static str {
    STATUSES
        .iter()
        .position(|s| *s == status)
        .map_or("New", |i| STATUS_LABELS[i])
}

fn highlight_index(color: &str) -> usize {
    widgets::HIGHLIGHTS
        .iter()
        .position(|&(name, _)| name == color)
        .map_or(0, |i| i + 1)
}

fn highlight_value(index: usize) -> &'static str {
    index
        .checked_sub(1)
        .and_then(|i| widgets::HIGHLIGHTS.get(i))
        .map_or("", |&(name, _)| name)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExportFormat {
    Csv,
    Json,
}

impl ExportFormat {
    fn file_name(self) -> &'static str {
        match self {
            Self::Csv => "organizer.csv",
            Self::Json => "organizer.json",
        }
    }
}

enum Confirm {
    Item { id: i64, label: String },
    Collection { id: i64, name: String, count: i64 },
}

#[derive(Debug)]
enum SwitchTarget {
    Item(i64),
    Collection(Option<i64>),
    MoveItem { id: i64, collection: i64 },
}

fn resolve_switch_item(items: &[Item], id: i64) -> Option<usize> {
    items.iter().position(|item| item.id == id)
}

fn move_needs_confirm(
    dirty: bool,
    viewing_collection: Option<i64>,
    current: Option<i64>,
    target: i64,
) -> bool {
    dirty
        && viewing_collection.is_some()
        && current != Some(target)
        && viewing_collection != Some(target)
}

enum AfterMutate {
    Reload,
    CollectionSaved,
    DetailSaved {
        id: i64,
        note: String,
        tags_text: String,
        tags: Vec<String>,
    },
    ItemRemoved(i64),
    CollectionRemoved(i64),
}

fn validate_collection_name(raw: &str) -> Result<String, &'static str> {
    let name = raw.trim();
    let len = name.chars().count();
    if !(1..=100).contains(&len) {
        return Err("Collection name must be 1 to 100 characters.");
    }
    if name.eq_ignore_ascii_case("inbox") {
        return Err("The Inbox collection is built in; pick another name.");
    }
    Ok(name.to_owned())
}

fn validate_tags(tags: &[String]) -> Result<(), String> {
    if tags.len() > MAX_TAGS {
        return Err(format!("At most {MAX_TAGS} tags per item."));
    }
    if let Some(long) = tags.iter().find(|t| t.chars().count() > MAX_TAG_CHARS) {
        return Err(format!(
            "Tag \"{long}\" exceeds {MAX_TAG_CHARS} characters."
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Collection {
    id: i64,
    name: String,
    count: i64,
}

/// An `organizer.ls` item.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Item {
    id: i64,
    collection: i64,
    x: String,
    status: String,
    note: String,
    t: i64,
    m: String,
    url: String,
    s: i64,
    len: i64,
    missing: bool,
    /// A `widgets::HIGHLIGHTS` name, `""` for none.
    color: String,
    tags: Vec<String>,
}

impl Item {
    /// The item search: URL, note, method and tags.
    fn matches(&self, needle: &str) -> bool {
        needle.is_empty()
            || contains_ci(&self.url, needle)
            || contains_ci(&self.note, needle)
            || contains_ci(&self.m, needle)
            || self.tags.iter().any(|t| contains_ci(t, needle))
    }

    /// The export columns (`EXPORT_COLS`).
    fn fields(&self, collection: &str) -> [String; 11] {
        [
            self.id.to_string(),
            collection.to_owned(),
            self.status.clone(),
            self.color.clone(),
            self.tags.join(", "),
            self.note.clone(),
            self.m.clone(),
            self.url.clone(),
            self.s.to_string(),
            self.len.to_string(),
            self.x.clone(),
        ]
    }
}

const EXPORT_COLS: [&str; 11] = [
    "id",
    "collection",
    "status",
    "color",
    "tags",
    "note",
    "method",
    "url",
    "status_code",
    "length",
    "exchange",
];

fn items_csv(rows: &[[String; 11]]) -> String {
    let mut out = transfer::csv_line(&EXPORT_COLS);
    for r in rows {
        out.push_str(&transfer::csv_line(&r.each_ref().map(String::as_str)));
    }
    out
}

/// Whether `collection` is a user collection that no longer exists in `collections`.
fn collection_missing(collection: Option<i64>, collections: &[Collection]) -> bool {
    matches!(collection, Some(id) if id != 0 && collections.iter().all(|c| c.id != id))
}

fn items_json(rows: &[[String; 11]]) -> String {
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            Value::Object(
                EXPORT_COLS
                    .iter()
                    .zip(r)
                    .map(|(k, v)| ((*k).to_owned(), json!(v)))
                    .collect(),
            )
        })
        .collect();
    serde_json::to_string_pretty(&items).unwrap_or_default()
}

/// Typed tags: comma-separated, trimmed, without blanks.
fn parse_tags(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

#[derive(Deserialize)]
struct Items<T> {
    items: Vec<T>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ListMeta {
    total: i64,
}

#[derive(Deserialize)]
struct ListPage {
    items: Vec<Item>,
    #[serde(default)]
    meta: ListMeta,
}

pub(super) struct OrganizerView {
    collections: Vec<Collection>,
    /// `None` lists every collection; `Some(0)` is the built-in Inbox.
    collection: Option<i64>,
    items: Vec<Item>,
    total: i64,
    status_filter: Option<usize>,
    table: Entity<TableState<Grid>>,
    selected: Option<i64>,
    selected_missing: bool,
    saved_note: String,
    saved_tags: String,
    /// The selected item's note and tags as last listed; `None` after a Save here until the
    /// next list, which may show them masked.
    detail_listed: Option<(String, String)>,
    pending_switch: Option<SwitchTarget>,
    confirm: Option<Confirm>,
    request: Entity<MessageView>,
    response: Entity<MessageView>,
    note: Entity<EditorState>,
    /// The selected item's tags, comma-separated.
    tags: Entity<InputState>,
    search: Entity<InputState>,
    /// The item search (URL, note, method, tags).
    item_search: Entity<InputState>,
    search_debounce: Debounce,
    new_name: Entity<InputState>,
    naming: bool,
    /// The collection the name input renames (`None`: it creates one).
    renaming: Option<i64>,
    collection_error: Option<String>,
    detail_error: Option<String>,
    save_task: Option<Task<()>>,
    export_notice: Option<String>,
    task: Option<Task<()>>,
    list_task: Option<Task<()>>,
    /// Exchanges sent here not added yet, and the task adding the ones before them.
    pending_adds: Vec<String>,
    add_task: Option<Task<()>>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for OrganizerView {}

impl OrganizerView {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let menu_send = sender(cx);
        let view_send = sender(cx);
        let view = cx.weak_entity();
        let table = grid::state(
            Grid::new(&[
                ("#", 50.),
                ("Collection", 110.),
                ("Time", 160.),
                ("Method", 70.),
                ("URL", 360.),
                ("Status code", 90.),
                ("Length", 80.),
                ("Status", 100.),
                ("Color", 80.),
                ("Tags", 140.),
                ("Notes", 220.),
            ])
            .menu(Rc::new(move |key, mut menu, window, cx| {
                let Some(this) = view.upgrade() else {
                    return menu;
                };
                let this = this.read(cx);
                let Some(item) = this.items.get(key) else {
                    return menu;
                };
                let (id, x, url) = (item.id, item.x.clone(), item.url.clone());
                let current = item.color.clone();
                let others: Vec<(i64, String)> = this
                    .collections
                    .iter()
                    .filter(|c| c.id != item.collection)
                    .map(|c| (c.id, c.name.clone()))
                    .collect();
                let any_collection = !this.collections.is_empty();
                let highlight = {
                    let view = view.clone();
                    PopupMenu::build(window, cx, move |mut sub, _, _| {
                        let items = widgets::HIGHLIGHTS
                            .iter()
                            .map(|&(name, label)| (name, label))
                            .chain([("", "None")]);
                        for (name, label) in items {
                            if name.is_empty() {
                                sub = sub.separator();
                            }
                            let view = view.clone();
                            sub = sub.item(
                                PopupMenuItem::new(label)
                                    .checked(!name.is_empty() && current == name)
                                    .disabled(name.is_empty() && current.is_empty())
                                    .on_click(move |_, window, cx| {
                                        let _ = view.update(cx, |v, cx| {
                                            v.set(id, json!({"color": name}), window, cx)
                                        });
                                    }),
                            );
                        }
                        sub
                    })
                };
                let tags_view = view.clone();
                menu = menu
                    .item(PopupMenuItem::submenu("Highlight", highlight))
                    .item(
                        PopupMenuItem::new("Edit tags…").on_click(move |_, window, cx| {
                            let _ = tags_view.update(cx, |v, cx| v.edit_tags(id, window, cx));
                        }),
                    )
                    .separator();
                for (target, name) in others {
                    let view = view.clone();
                    menu = menu.item(PopupMenuItem::new(format!("Move to {name}")).on_click(
                        move |_, window, cx| {
                            let _ = view.update(cx, |v, cx| v.move_item(id, target, window, cx));
                        },
                    ));
                }
                if any_collection {
                    menu = menu.separator();
                }
                for tool in [Tool::Repeater, Tool::Intruder] {
                    let send = menu_send.clone();
                    let handoff = Handoff::Exchange {
                        id: x.clone(),
                        url: url.clone(),
                    };
                    menu = menu.item(
                        PopupMenuItem::new(format!("Send to {}", tool.label()))
                            .disabled(x.is_empty())
                            .on_click(move |_, window, cx| {
                                send(ToolEvent::SendTo(tool, handoff.clone()), window, cx)
                            }),
                    );
                }
                let view = view.clone();
                menu.separator()
                    .item(
                        PopupMenuItem::new("Remove…")
                            .danger()
                            .on_click(move |_, _, cx| {
                                let _ = view.update(cx, |v, cx| v.ask_remove_item(id, cx));
                            }),
                    )
            })),
            window,
            cx,
        );
        let search = field("Search collections…", window, cx);
        let item_search = field("Search URL, note, method, tags…", window, cx);
        let new_name = field("Collection name", window, cx);
        let tags = field("Tags, comma-separated", window, cx);
        let subscriptions = vec![
            cx.subscribe_in(&table, window, |view, table, e: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(row) = e
                    && let Some(key) = table.read(cx).delegate().key(*row)
                {
                    view.select(key, window, cx);
                }
            }),
            cx.subscribe(&search, |_, _, e: &InputEvent, cx| {
                if matches!(e, InputEvent::Change) {
                    cx.notify();
                }
            }),
            cx.subscribe_in(&new_name, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    view.add_collection(window, cx);
                }
            }),
            cx.subscribe_in(&tags, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    view.save_detail(window, cx);
                }
            }),
            cx.subscribe_in(
                &item_search,
                window,
                |view, _, e: &InputEvent, window, cx| {
                    if matches!(e, InputEvent::Change) {
                        view.search_debounce
                            .schedule(window, cx, 200, |view: &mut Self, _, cx| {
                                view.update_table(cx)
                            });
                    }
                },
            ),
        ];
        Self {
            collections: Vec::new(),
            collection: Some(0),
            items: Vec::new(),
            total: 0,
            status_filter: None,
            table,
            selected: None,
            selected_missing: false,
            saved_note: String::new(),
            saved_tags: String::new(),
            detail_listed: None,
            pending_switch: None,
            confirm: None,
            request: cx.new(|cx| {
                let mut v = MessageView::new("Request", Part::Req, false, window, cx);
                v.set_sender(view_send.clone());
                v
            }),
            response: cx.new(|cx| {
                let mut v = MessageView::new("Response", Part::Resp, false, window, cx);
                v.set_sender(view_send);
                v
            }),
            note: cx.new(|cx| {
                EditorState::new(window, cx)
                    .line_number(false)
                    .soft_wrap(true)
                    .placeholder("Notes")
            }),
            tags,
            search,
            item_search,
            search_debounce: Debounce::default(),
            new_name,
            naming: false,
            renaming: None,
            collection_error: None,
            detail_error: None,
            save_task: None,
            export_notice: None,
            task: None,
            list_task: None,
            pending_adds: Vec::new(),
            add_task: None,
            error: None,
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.reload(window, cx);
    }

    /// Items or collections changed (here, from the CLI or an agent).
    pub(super) fn changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.reload(window, cx);
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.collections.clear();
        self.collection = Some(0);
        self.items.clear();
        self.total = 0;
        self.status_filter = None;
        self.search_debounce = Debounce::default();
        self.pending_switch = None;
        self.confirm = None;
        self.clear_selection(window, cx);
        fill(&self.search, "", window, cx);
        fill(&self.item_search, "", window, cx);
        fill(&self.new_name, "", window, cx);
        self.task = None;
        self.list_task = None;
        self.pending_adds.clear();
        self.add_task = None;
        self.error = None;
        self.collection_error = None;
        self.detail_error = None;
        self.naming = false;
        self.renaming = None;
        self.save_task = None;
        self.export_notice = None;
        self.update_table(cx);
    }

    fn clear_selection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.selected = None;
        self.selected_missing = false;
        self.saved_note.clear();
        self.saved_tags.clear();
        self.detail_listed = None;
        self.detail_error = None;
        fill(&self.tags, "", window, cx);
        self.request.update(cx, |v, cx| v.load(None, window, cx));
        self.response.update(cx, |v, cx| v.load(None, window, cx));
        self.note.update(cx, |n, cx| n.set_value("", window, cx));
    }

    fn is_dirty(&self, cx: &App) -> bool {
        self.selected.is_some()
            && (self.note.read(cx).value().as_ref() != self.saved_note.as_str()
                || parse_tags(self.tags.read(cx).value().as_ref()) != parse_tags(&self.saved_tags))
    }

    fn collection_name(&self, id: i64) -> &str {
        self.collections
            .iter()
            .find(|c| c.id == id)
            .map_or("Inbox", |c| c.name.as_str())
    }

    /// Collections and the items of the current one.
    fn reload(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let collection = self.collection;
        let mut args = json!({"limit": LIST_LIMIT});
        if let Some(id) = collection {
            args["collection"] = json!(id);
        }
        self.list_task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                let collections: Items<Collection> =
                    super::live::call(&mut api, true, "organizer.collections", json!({})).await?;
                let page: ListPage =
                    super::live::call(&mut api, true, "organizer.ls", args).await?;
                Ok((collections.items, page.items, page.meta.total))
            },
            move |view: &mut Self, result, window, cx| {
                view.list_task = None;
                if view.collection != collection {
                    return;
                }
                match result {
                    Ok((collections, items, total)) => {
                        view.listed(collections, items, total, window, cx)
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// Shows the collections and items kaged listed.
    fn listed(
        &mut self,
        collections: Vec<Collection>,
        items: Vec<Item>,
        total: i64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.collections = collections;
        if collection_missing(self.collection, &self.collections) {
            // Its items moved to the Inbox: the selected one stays open there.
            self.collection = Some(0);
            self.pending_switch = None;
            self.reload(window, cx);
            return;
        }
        self.items = items;
        self.total = total;
        if let Some(id) = self.selected {
            match self.items.iter().find(|i| i.id == id) {
                None => {
                    self.pending_switch = None;
                    self.clear_selection(window, cx);
                }
                Some(item) => {
                    let missing = item.missing;
                    let detail = (item.note.clone(), item.tags.join(", "));
                    self.sync_detail(detail, window, cx);
                    if missing && !self.selected_missing {
                        self.selected_missing = true;
                        self.request.update(cx, |v, cx| v.load(None, window, cx));
                        self.response.update(cx, |v, cx| v.load(None, window, cx));
                    }
                }
            }
        }
        self.update_table(cx);
    }

    /// Another client changed the selected item's note or tags (`detail`): shows them, so a
    /// later Save does not undo that. Unsaved changes stay; Revert brings the new values.
    fn sync_detail(
        &mut self,
        detail: (String, String),
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.detail_listed.as_ref().is_some_and(|d| *d != detail) {
            let dirty = self.is_dirty(cx);
            (self.saved_note, self.saved_tags) = detail.clone();
            if !dirty {
                fill(&self.tags, detail.1.clone(), window, cx);
                self.note
                    .update(cx, |n, cx| n.set_value(detail.0.clone(), window, cx));
            }
        }
        self.detail_listed = Some(detail);
    }

    /// The items the status filter and the item search keep, by index.
    fn shown(&self, cx: &App) -> Vec<usize> {
        let filter = self.status_filter.map(|i| STATUSES[i]);
        let needle = self.item_search.read(cx).value().trim().to_owned();
        self.items
            .iter()
            .enumerate()
            .filter(|(_, item)| filter.is_none_or(|s| item.status == s) && item.matches(&needle))
            .map(|(i, _)| i)
            .collect()
    }

    /// Exports the items shown in `format`.
    fn export(&mut self, format: ExportFormat, window: &mut Window, cx: &mut Context<Self>) {
        let rows: Vec<[String; 11]> = self
            .shown(cx)
            .into_iter()
            .filter_map(|i| self.items.get(i))
            .map(|item| item.fields(self.collection_name(item.collection)))
            .collect();
        self.error = None;
        self.export_notice = None;
        self.save_task = Some(shared::save_as(
            window,
            cx,
            format.file_name(),
            move |_| async move {
                Ok(match format {
                    ExportFormat::Csv => items_csv(&rows),
                    ExportFormat::Json => items_json(&rows),
                })
            },
            |view: &mut Self, result, _, _| {
                view.save_task = None;
                match result {
                    Ok(Some(path)) => {
                        view.export_notice = Some(format!("Exported to {}", path.display()));
                    }
                    Ok(None) => {}
                    Err(e) => view.error = Some(format!("Export: {e}")),
                }
            },
        ));
        cx.notify();
    }

    fn update_table(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .shown(cx)
            .into_iter()
            .map(|i| (i, &self.items[i]))
            .map(|(i, item)| {
                GridRow::new(
                    i,
                    [
                        item.id.to_string(),
                        self.collection_name(item.collection).to_owned(),
                        events::local_time(item.t, "%H:%M:%S %-d %b %Y"),
                        item.m.clone(),
                        if item.missing {
                            "(deleted)".to_owned()
                        } else {
                            item.url.clone()
                        },
                        if item.s == 0 {
                            String::new()
                        } else {
                            item.s.to_string()
                        },
                        item.len.to_string(),
                        status_label(&item.status).to_owned(),
                        if item.color.is_empty() {
                            String::new()
                        } else {
                            format!("● {}", item.color)
                        },
                        item.tags.join(", "),
                        item.note.lines().next().unwrap_or_default().to_owned(),
                    ],
                )
                .tone(widgets::highlight_color(&item.color))
                .sort_key(2, item.t)
            })
            .collect();
        // While "Unsaved changes" asks, the item picked stays marked: marking the one shown
        // would select it again and take the question back.
        let marked = match self.pending_switch {
            Some(SwitchTarget::Item(id)) => Some(id),
            _ => self.selected,
        };
        let selected = marked.and_then(|id| self.items.iter().position(|i| i.id == id));
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            let row = selected.and_then(|key| t.delegate().index_of(key));
            grid::sync_selection(t, row, cx);
        });
        cx.notify();
    }

    fn select(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = self.items.get(key) else {
            return;
        };
        let id = item.id;
        if self.selected == Some(id) {
            self.pending_switch = None;
            return;
        }
        if self.is_dirty(cx) {
            self.pending_switch = Some(SwitchTarget::Item(id));
            cx.notify();
            return;
        }
        self.apply_select(key, window, cx);
    }

    /// Edit tags…: selects item `id`, then focuses its tags. With unsaved changes the tags
    /// shown stay the previous item's until the switch is settled, so they get no focus.
    fn edit_tags(&mut self, id: i64, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(key) = resolve_switch_item(&self.items, id) {
            self.select(key, window, cx);
        }
        if self.selected == Some(id) {
            self.tags.focus_handle(cx).focus(window, cx);
        }
    }

    fn move_item(&mut self, id: i64, target: i64, window: &mut Window, cx: &mut Context<Self>) {
        let current = self.items.iter().find(|i| i.id == id).map(|i| i.collection);
        if current == Some(target) {
            return;
        }
        // Only the selected item can have unsaved changes.
        let dirty = self.selected == Some(id) && self.is_dirty(cx);
        if move_needs_confirm(dirty, self.collection, current, target) {
            self.pending_switch = Some(SwitchTarget::MoveItem {
                id,
                collection: target,
            });
            cx.notify();
            return;
        }
        self.set(id, json!({"collection": target}), window, cx);
    }

    fn switch_collection(
        &mut self,
        collection: Option<i64>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.collection == collection {
            self.pending_switch = None;
            return;
        }
        if self.is_dirty(cx) {
            self.pending_switch = Some(SwitchTarget::Collection(collection));
            cx.notify();
            return;
        }
        self.apply_collection(collection, window, cx);
    }

    fn apply_select(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = self.items.get(key) else {
            return;
        };
        self.selected = Some(item.id);
        self.selected_missing = item.missing;
        let x = (!item.x.is_empty() && !item.missing).then(|| item.x.clone());
        let note = item.note.clone();
        let tags_text = item.tags.join(", ");
        self.saved_note = note.clone();
        self.saved_tags = tags_text.clone();
        self.detail_listed = Some((note.clone(), tags_text.clone()));
        self.detail_error = None;
        self.pending_switch = None;
        fill(&self.tags, tags_text, window, cx);
        self.request
            .update(cx, |v, cx| v.load(x.clone(), window, cx));
        self.response.update(cx, |v, cx| v.load(x, window, cx));
        self.note.update(cx, |n, cx| n.set_value(note, window, cx));
        cx.notify();
    }

    fn apply_collection(
        &mut self,
        collection: Option<i64>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.collection = collection;
        self.pending_switch = None;
        self.clear_selection(window, cx);
        self.reload(window, cx);
    }

    fn apply_switch(&mut self, target: SwitchTarget, window: &mut Window, cx: &mut Context<Self>) {
        match target {
            SwitchTarget::Item(id) => match resolve_switch_item(&self.items, id) {
                Some(key) => self.apply_select(key, window, cx),
                None => {
                    self.pending_switch = None;
                    self.error = Some("That item is no longer in this list.".to_owned());
                    self.reload(window, cx);
                }
            },
            SwitchTarget::Collection(collection) => self.apply_collection(collection, window, cx),
            SwitchTarget::MoveItem { id, collection } => {
                self.pending_switch = None;
                self.set(id, json!({"collection": collection}), window, cx);
            }
        }
    }

    fn revert_detail(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let note = self.saved_note.clone();
        let tags = self.saved_tags.clone();
        self.detail_error = None;
        self.pending_switch = None;
        fill(&self.tags, tags, window, cx);
        self.note.update(cx, |n, cx| n.set_value(note, window, cx));
        cx.notify();
    }

    fn save_detail(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.selected else {
            return;
        };
        if self.task.is_some() || self.add_task.is_some() {
            return;
        }
        let note = self.note.read(cx).value().to_string();
        let tags = parse_tags(self.tags.read(cx).value().as_ref());
        if let Err(e) = validate_tags(&tags) {
            self.detail_error = Some(e);
            cx.notify();
            return;
        }
        let tags_text = tags.join(", ");
        self.detail_error = None;
        self.mutate_with(
            "organizer.set",
            json!({"id": id.to_string(), "note": note, "tags": tags}),
            AfterMutate::DetailSaved {
                id,
                note,
                tags_text,
                tags,
            },
            window,
            cx,
        );
    }

    fn ask_remove_item(&mut self, id: i64, cx: &mut Context<Self>) {
        let label = self
            .items
            .iter()
            .find(|i| i.id == id)
            .map(|i| {
                if i.missing {
                    "(deleted exchange)".to_owned()
                } else {
                    i.url.clone()
                }
            })
            .unwrap_or_default();
        self.confirm = Some(Confirm::Item { id, label });
        cx.notify();
    }

    fn ask_remove_collection(&mut self, id: i64, name: String, count: i64, cx: &mut Context<Self>) {
        self.confirm = Some(Confirm::Collection { id, name, count });
        cx.notify();
    }

    /// Queues the exchange: a bulk "Send to Organizer" delivers one handoff per row, and each
    /// must be added, not replace the call before it.
    pub(super) fn add(&mut self, handoff: Handoff, window: &mut Window, cx: &mut Context<Self>) {
        let Handoff::Exchange { id, .. } = handoff else {
            return;
        };
        self.pending_adds.push(id);
        if self.add_task.is_none() {
            self.error = None;
            self.flush_adds(window, cx);
        }
    }

    /// Adds every queued exchange in one task, then reloads (or adds the ones queued since).
    fn flush_adds(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ids = std::mem::take(&mut self.pending_adds);
        self.add_task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                let mut failed: Vec<String> = Vec::new();
                for id in ids {
                    let args = json!({"exchange": id});
                    if let Err(e) =
                        live::call::<Value>(&mut api, false, "organizer.add", args).await
                    {
                        failed.push(e);
                    }
                }
                Ok(failed)
            },
            |view: &mut Self, result: Result<Vec<String>, String>, window, cx| {
                view.add_task = None;
                let failed = result.unwrap_or_else(|e| vec![e]);
                if let Some(first) = failed.first() {
                    view.error = Some(format!("{} not added: {first}", failed.len()));
                }
                if view.pending_adds.is_empty() {
                    view.reload(window, cx);
                } else {
                    view.flush_adds(window, cx);
                }
            },
        ));
        cx.notify();
    }

    fn set(&mut self, id: i64, mut args: Value, window: &mut Window, cx: &mut Context<Self>) {
        args["id"] = json!(id.to_string());
        self.mutate_with("organizer.set", args, AfterMutate::Reload, window, cx);
    }

    fn cancel_naming(&mut self, cx: &mut Context<Self>) {
        self.naming = false;
        self.renaming = None;
        self.collection_error = None;
        cx.notify();
    }

    /// Creates a collection, or renames the one `renaming` names.
    fn add_collection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.task.is_some() {
            return;
        }
        let name = match validate_collection_name(self.new_name.read(cx).value().as_ref()) {
            Ok(name) => name,
            Err(e) => {
                self.collection_error = Some(e.to_owned());
                self.new_name.focus_handle(cx).focus(window, cx);
                cx.notify();
                return;
            }
        };
        self.collection_error = None;
        match self.renaming {
            Some(id) => self.mutate_with(
                "organizer.collection_set",
                json!({"id": id.to_string(), "name": name}),
                AfterMutate::CollectionSaved,
                window,
                cx,
            ),
            None => self.mutate_with(
                "organizer.collection_add",
                json!({"name": name}),
                AfterMutate::CollectionSaved,
                window,
                cx,
            ),
        }
    }

    /// Runs a change in the read-write session, then updates local state and reloads.
    fn mutate_with(
        &mut self,
        f: &'static str,
        args: Value,
        after: AfterMutate,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        self.task = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(_) => {
                        match after {
                            AfterMutate::Reload => {}
                            AfterMutate::CollectionSaved => {
                                view.naming = false;
                                view.renaming = None;
                                view.collection_error = None;
                                fill(&view.new_name, "", window, cx);
                            }
                            AfterMutate::DetailSaved {
                                id,
                                note,
                                tags_text,
                                tags,
                            } => {
                                if let Some(item) = view.items.iter_mut().find(|i| i.id == id) {
                                    item.note = note.clone();
                                    item.tags = tags;
                                }
                                if view.selected == Some(id) {
                                    view.saved_note = note;
                                    view.saved_tags = tags_text;
                                    view.detail_listed = None;
                                    view.detail_error = None;
                                }
                                if let Some(target) = view.pending_switch.take() {
                                    view.apply_switch(target, window, cx);
                                    view.update_table(cx);
                                    return;
                                }
                            }
                            AfterMutate::ItemRemoved(id) => {
                                if view.selected == Some(id) {
                                    view.pending_switch = None;
                                    view.clear_selection(window, cx);
                                }
                            }
                            // Its items moved to the Inbox: the selected one stays open there.
                            AfterMutate::CollectionRemoved(id) => {
                                if view.collection == Some(id) {
                                    view.collection = Some(0);
                                    view.pending_switch = None;
                                }
                            }
                        }
                        view.reload(window, cx);
                    }
                    Err(e) => match after {
                        AfterMutate::CollectionSaved => view.collection_error = Some(e),
                        AfterMutate::DetailSaved { .. } => view.detail_error = Some(e),
                        AfterMutate::Reload
                        | AfterMutate::ItemRemoved(_)
                        | AfterMutate::CollectionRemoved(_) => view.error = Some(e),
                    },
                }
            },
        ));
        cx.notify();
    }

    fn collections(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = widgets::metrics(cx);
        let needle = self.search.read(cx).value().trim().to_owned();
        let total_all: i64 = self.collections.iter().map(|c| c.count).sum();
        let mut rows: Vec<AnyElement> = Vec::new();
        if contains_ci("All collections", &needle) {
            let active = self.collection.is_none();
            let hover = t.list_hover;
            rows.push(
                h_flex()
                    .id("collection-all")
                    .h(m.row + px(4.))
                    .px_2()
                    .gap_2()
                    .rounded(px(6.))
                    .when(active, |el| el.bg(t.list_active))
                    .when(!active, |el| el.hover(move |el| el.bg(hover)))
                    .child(div().flex_1().min_w_0().truncate().child("All collections"))
                    .child(
                        div()
                            .px_2()
                            .rounded_full()
                            .bg(t.secondary)
                            .typeset(CAPTION)
                            .text_color(t.muted_foreground)
                            .child(total_all.to_string()),
                    )
                    .on_click(
                        cx.listener(|view, _, window, cx| view.switch_collection(None, window, cx)),
                    )
                    .into_any_element(),
            );
        }
        rows.extend(
            self.collections
                .iter()
                .filter(|c| contains_ci(&c.name, &needle))
                .map(|c| {
                    let id = c.id;
                    let count = c.count;
                    let active = self.collection == Some(id);
                    let hover = t.list_hover;
                    let row = h_flex()
                        .id(("collection", id as usize))
                        .h(m.row + px(4.))
                        .px_2()
                        .gap_2()
                        .rounded(px(6.))
                        .when(active, |el| el.bg(t.list_active))
                        .when(!active, |el| el.hover(move |el| el.bg(hover)))
                        .child(div().flex_1().min_w_0().truncate().child(c.name.clone()))
                        .child(
                            div()
                                .px_2()
                                .rounded_full()
                                .bg(t.secondary)
                                .typeset(CAPTION)
                                .text_color(t.muted_foreground)
                                .child(count.to_string()),
                        )
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.switch_collection(Some(id), window, cx)
                        }));
                    if id == 0 {
                        return row.into_any_element();
                    }
                    let view = cx.weak_entity();
                    let name = c.name.clone();
                    row.context_menu(move |menu, _, _| {
                        let (rename, delete) = (view.clone(), view.clone());
                        let (rename_name, delete_name) = (name.clone(), name.clone());
                        menu.item(
                            PopupMenuItem::new("Rename…").on_click(move |_, window, cx| {
                                let name = rename_name.clone();
                                let _ = rename.update(cx, |v, cx| {
                                    v.renaming = Some(id);
                                    v.naming = true;
                                    v.collection_error = None;
                                    fill(&v.new_name, &name, window, cx);
                                    v.new_name.focus_handle(cx).focus(window, cx);
                                    cx.notify();
                                });
                            }),
                        )
                        .item(
                            PopupMenuItem::new("Delete collection…").danger().on_click(
                                move |_, _, cx| {
                                    let name = delete_name.clone();
                                    let _ = delete.update(cx, |v, cx| {
                                        v.ask_remove_collection(id, name, count, cx)
                                    });
                                },
                            ),
                        )
                    })
                    .into_any_element()
                }),
        );
        let saving_collection = self.task.is_some();
        v_flex()
            .size_full()
            .p_2()
            .gap_2()
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(widgets::heading("Collections", cx)))
                    .child(
                        widgets::button("collection-new", "New", cx)
                            .ghost()
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.renaming = None;
                                view.naming = true;
                                view.collection_error = None;
                                fill(&view.new_name, "", window, cx);
                                view.new_name.focus_handle(cx).focus(window, cx);
                                cx.notify();
                            })),
                    ),
            )
            .when(self.naming, |el| {
                let submit_label = if self.renaming.is_some() {
                    "Rename"
                } else {
                    "Create"
                };
                el.child(
                    v_flex()
                        .gap_1()
                        .capture_key_down(cx.listener(|view, e: &KeyDownEvent, _, cx| {
                            if e.keystroke.key.as_str() == "escape" {
                                cx.stop_propagation();
                                view.cancel_naming(cx);
                            }
                        }))
                        .child(widgets::input(
                            &self.new_name,
                            if self.renaming.is_some() {
                                "Rename collection"
                            } else {
                                "New collection name"
                            },
                            cx,
                        ))
                        .when_some(self.collection_error.clone(), |el, e| {
                            el.child(widgets::banner(e, t.danger))
                        })
                        .child(
                            h_flex()
                                .gap_1()
                                .justify_end()
                                .child(
                                    widgets::button("collection-name-cancel", "Cancel", cx)
                                        .ghost()
                                        .on_click(
                                            cx.listener(|view, _, _, cx| view.cancel_naming(cx)),
                                        ),
                                )
                                .child(
                                    widgets::button("collection-name-submit", submit_label, cx)
                                        .primary()
                                        .disabled(saving_collection)
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.add_collection(window, cx)
                                        })),
                                ),
                        ),
                )
            })
            .child(widgets::input(&self.search, "Search collections", cx).cleanable(true))
            .child(
                v_flex()
                    .id("collections")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .gap_1()
                    .children(rows),
            )
    }

    fn details(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let selected = self
            .selected
            .and_then(|id| self.items.iter().find(|i| i.id == id));
        let status = selected.map_or(0, |i| {
            STATUSES.iter().position(|s| *s == i.status).unwrap_or(0)
        });
        let color_ix = selected.map_or(0, |i| highlight_index(&i.color));
        let col_labels: Vec<SharedString> = self
            .collections
            .iter()
            .map(|c| SharedString::from(c.name.clone()))
            .collect();
        let col_ids: Vec<i64> = self.collections.iter().map(|c| c.id).collect();
        let col_ix = selected
            .and_then(|i| col_ids.iter().position(|&id| id == i.collection))
            .unwrap_or(0);
        let busy = self.task.is_some() || self.add_task.is_some();
        let dirty = self.is_dirty(cx);
        let has_selection = selected.is_some();
        let selected_id = selected.map(|i| i.id);
        v_flex()
            .size_full()
            .p_2()
            .gap_2()
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(widgets::heading("Notes", cx))
                    .when(dirty, |el| {
                        el.child(widgets::badge("Unsaved changes", t.warning))
                    })
                    .child(div().flex_1())
                    .when_some(selected_id, |el, id| {
                        el.child(
                            widgets::button("item-remove", "Remove…", cx)
                                .danger()
                                .disabled(busy)
                                .on_click(
                                    cx.listener(move |view, _, _, cx| view.ask_remove_item(id, cx)),
                                ),
                        )
                    }),
            )
            .when_some(self.pending_switch.as_ref(), |el, target| {
                let save_label = if matches!(target, SwitchTarget::MoveItem { .. }) {
                    "Save & move"
                } else {
                    "Save & switch"
                };
                el.child(
                    h_flex()
                        .flex_none()
                        .flex_wrap()
                        .px_2()
                        .py_1()
                        .gap_2()
                        .rounded(t.radius)
                        .border_1()
                        .border_color(t.warning.alpha(0.5))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child("Unsaved changes to note or tags."),
                        )
                        .child(
                            widgets::button("switch-cancel", "Cancel", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.pending_switch = None;
                                    // The table marks the item whose notes are shown again.
                                    view.update_table(cx);
                                })),
                        )
                        .child(
                            widgets::button("switch-discard", "Discard", cx)
                                .danger()
                                .on_click(cx.listener(|view, _, window, cx| {
                                    if let Some(target) = view.pending_switch.take() {
                                        view.apply_switch(target, window, cx);
                                    }
                                })),
                        )
                        .child(
                            widgets::button("switch-save", save_label, cx)
                                .primary()
                                .disabled(busy)
                                .on_click(
                                    cx.listener(|view, _, window, cx| view.save_detail(window, cx)),
                                ),
                        ),
                )
            })
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .rounded(px(6.))
                    .border_1()
                    .border_color(t.border)
                    .overflow_hidden()
                    .child(
                        Editor::new(&self.note)
                            .bordered(false)
                            .aria_label("Notes")
                            .disabled(!has_selection)
                            .h(relative(1.)),
                    ),
            )
            .child(
                h_flex().gap_2().child(widgets::label("Tags", cx)).child(
                    div().flex_1().child(
                        widgets::input(&self.tags, "Item tags", cx)
                            .disabled(!has_selection)
                            .cleanable(true),
                    ),
                ),
            )
            .when_some(self.detail_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(
                h_flex()
                    .flex_wrap()
                    .gap_2()
                    .child(widgets::label("Status", cx))
                    .child(widgets::choice(
                        "item-status",
                        STATUS_LABELS,
                        status,
                        cx,
                        |view: &mut Self, i, window, cx| {
                            if let Some(id) = view.selected {
                                view.set(id, json!({"status": STATUSES[i]}), window, cx);
                            }
                        },
                    ))
                    .child(widgets::label("Highlight", cx))
                    .child(widgets::choice(
                        "item-highlight",
                        HIGHLIGHT_LABELS,
                        color_ix,
                        cx,
                        |view: &mut Self, i, window, cx| {
                            if let Some(id) = view.selected {
                                view.set(id, json!({"color": highlight_value(i)}), window, cx);
                            }
                        },
                    ))
                    .child(widgets::label("Collection", cx))
                    .child(widgets::choice_list_opts(
                        "item-collection",
                        col_labels,
                        col_ix,
                        !has_selection || busy || col_ids.is_empty(),
                        None,
                        cx,
                        move |view: &mut Self, i, window, cx| {
                            if let (Some(id), Some(&target)) = (view.selected, col_ids.get(i)) {
                                view.move_item(id, target, window, cx);
                            }
                        },
                    )),
            )
            .child(
                h_flex()
                    .gap_2()
                    .justify_end()
                    .when(dirty, |el| {
                        el.child(
                            widgets::button("note-revert", "Revert", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.revert_detail(window, cx)
                                })),
                        )
                    })
                    .child(
                        widgets::button("note-save", "Save", cx)
                            .primary()
                            .disabled(!has_selection || busy)
                            .tooltip(if !has_selection {
                                "Select an item to edit its notes and tags"
                            } else if busy {
                                "Saving…"
                            } else {
                                "Save notes and tags"
                            })
                            .on_click(
                                cx.listener(|view, _, window, cx| view.save_detail(window, cx)),
                            ),
                    ),
            )
    }
}

impl Render for OrganizerView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let size = window.viewport_size();
        let title = match self.collection {
            None => "All collections".to_owned(),
            Some(id) => self.collection_name(id).to_owned(),
        };
        let labels: Vec<SharedString> = std::iter::once("All")
            .chain(STATUS_LABELS.iter().copied())
            .map(SharedString::from)
            .collect();
        let pills = widgets::tabs(
            "status-filter",
            &labels,
            self.status_filter.map_or(0, |i| i + 1),
            true,
            cx,
            |view: &mut Self, n, _, cx| {
                view.status_filter = n.checked_sub(1);
                view.update_table(cx);
            },
        );
        let shown_count = self.table.read(cx).delegate().rows_count(cx);
        let saving = self.save_task.is_some();
        let export_view = cx.weak_entity();
        let export = widgets::button("organizer-export", "Export", cx)
            .ghost()
            .disabled(shown_count == 0 || saving)
            .tooltip(if saving {
                "Export in progress"
            } else if shown_count == 0 {
                "No visible items to export"
            } else {
                "Export visible items"
            })
            .dropdown_menu(move |menu, _, _| {
                let (a, b) = (export_view.clone(), export_view.clone());
                menu.item(
                    PopupMenuItem::new("Export CSV…").on_click(move |_, window, cx| {
                        let _ = a.update(cx, |v, cx| v.export(ExportFormat::Csv, window, cx));
                    }),
                )
                .item(
                    PopupMenuItem::new("Export JSON…").on_click(move |_, window, cx| {
                        let _ = b.update(cx, |v, cx| v.export(ExportFormat::Json, window, cx));
                    }),
                )
            });
        let filtered =
            self.status_filter.is_some() || !self.item_search.read(cx).value().trim().is_empty();
        let table = if self.items.is_empty() {
            let empty_title = match self.collection {
                None => "No Organizer items yet",
                Some(0) => "Organizer inbox is empty",
                Some(_) => "This collection is empty",
            };
            widgets::empty(
                empty_title,
                "Send a message to Organizer from anywhere in Kage (right-click → Send to Organizer).",
                cx,
            )
            .child(
                widgets::button("organizer-go-history", "Go to HTTP history", cx)
                    .ghost()
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(ToolEvent::Show(Tool::Proxy)))),
            )
            .into_any_element()
        } else if shown_count == 0 && filtered {
            widgets::empty(
                "No matching items",
                "Adjust the status tabs or search query to see other items.",
                cx,
            )
            .child(
                widgets::button("organizer-clear-filters", "Clear filters", cx)
                    .ghost()
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.status_filter = None;
                        fill(&view.item_search, "", window, cx);
                        view.update_table(cx);
                    })),
            )
            .into_any_element()
        } else {
            grid::table(&self.table, cx)
                .accessibility_label("Organizer items")
                .into_any_element()
        };
        let main = v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .child(widgets::heading(title, cx))
                    .child(div().w(px(8.)))
                    .child(pills)
                    .child(div().flex_1().min_w_0().child(
                        widgets::input(&self.item_search, "Search items", cx).cleanable(true),
                    ))
                    .when(self.list_task.is_some(), |el| {
                        el.child(widgets::label("Loading…", cx))
                    })
                    .child(export),
            )
            .when(self.total > self.items.len() as i64, |el| {
                el.child(widgets::banner(
                    format!(
                        "Showing newest {} of {} items (limit {LIST_LIMIT}). Filter by collection to view older items.",
                        self.items.len(),
                        self.total
                    ),
                    t.warning,
                ))
            })
            .when_some(self.confirm.as_ref(), |el, confirm| {
                let (text, action_label, is_item, target_id) = match confirm {
                    Confirm::Item { id, label } => (
                        format!(
                            "Remove item #{id} ({label})? Its notes and tags will be deleted. This cannot be undone."
                        ),
                        "Remove",
                        true,
                        *id,
                    ),
                    Confirm::Collection { id, name, count } => {
                        let consequence = match count {
                            0 => "It is empty.".to_owned(),
                            1 => "Its 1 item will move to Inbox.".to_owned(),
                            n => format!("Its {n} items will move to Inbox."),
                        };
                        (
                            format!("Delete collection \"{name}\"? {consequence}"),
                            "Delete",
                            false,
                            *id,
                        )
                    }
                };
                let busy = self.task.is_some() || self.add_task.is_some();
                el.child(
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
                        .child(
                            widgets::button("organizer-confirm-cancel", "Cancel", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.confirm = None;
                                    cx.notify();
                                })),
                        )
                        .child(
                            widgets::button("organizer-confirm-yes", action_label, cx)
                                .danger()
                                .disabled(busy)
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.confirm = None;
                                    if is_item {
                                        view.mutate_with(
                                            "organizer.rm",
                                            json!({"id": target_id.to_string()}),
                                            AfterMutate::ItemRemoved(target_id),
                                            window,
                                            cx,
                                        );
                                    } else {
                                        view.mutate_with(
                                            "organizer.collection_rm",
                                            json!({"id": target_id.to_string()}),
                                            AfterMutate::CollectionRemoved(target_id),
                                            window,
                                            cx,
                                        );
                                    }
                                })),
                        ),
                )
            })
            .when(saving, |el| {
                el.child(
                    h_flex()
                        .flex_none()
                        .px_3()
                        .py_1()
                        .gap_2()
                        .child(widgets::label("Exporting…", cx))
                        .child(
                            widgets::button("organizer-export-cancel", "Cancel", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.save_task = None;
                                    view.export_notice =
                                        Some("Export cancelled in the UI.".to_owned());
                                    cx.notify();
                                })),
                        ),
                )
            })
            .when_some(self.export_notice.clone(), |el, n| {
                el.child(
                    h_flex()
                        .flex_none()
                        .gap_2()
                        .items_center()
                        .child(div().flex_1().min_w_0().child(widgets::banner(n, t.muted_foreground)))
                        .child(
                            widgets::button("organizer-notice-dismiss", "Dismiss", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.export_notice = None;
                                    cx.notify();
                                })),
                        ),
                )
            })
            .when_some(self.error.clone(), |el, e| {
                el.child(
                    h_flex()
                        .flex_none()
                        .gap_2()
                        .items_center()
                        .child(div().flex_1().min_w_0().child(widgets::banner(e, t.danger)))
                        .child(
                            widgets::button("organizer-error-dismiss", "Dismiss", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.error = None;
                                    cx.notify();
                                })),
                        ),
                )
            })
            .child(
                div().flex_1().min_h_0().overflow_hidden().child(
                    v_resizable("organizer-main")
                        .child(resizable_panel().size(size.height * 0.35).child(table))
                        .child(
                            resizable_panel().child(
                                div().size_full().border_t_1().border_color(t.border).child(
                                    h_resizable("organizer-detail")
                                        .child(
                                            resizable_panel()
                                                .size(size.width * 0.28)
                                                .child(self.request.clone()),
                                        )
                                        .child(
                                            resizable_panel().size(size.width * 0.28).child(
                                                div()
                                                    .size_full()
                                                    .border_l_1()
                                                    .border_color(t.border)
                                                    .child(self.response.clone()),
                                            ),
                                        )
                                        .child(
                                            resizable_panel().child(
                                                div()
                                                    .size_full()
                                                    .border_l_1()
                                                    .border_color(t.border)
                                                    .child(self.details(cx)),
                                            ),
                                        ),
                                ),
                            ),
                        ),
                ),
            );
        h_flex()
            .size_full()
            .gap(widgets::metrics(cx).gutter)
            .child(
                div()
                    .w(px(230.))
                    .flex_none()
                    .h_full()
                    .child(widgets::island(cx).child(self.collections(cx))),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .child(widgets::island(cx).child(main)),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn status_labels() {
        assert_eq!(status_label("in_progress"), "In progress");
        assert_eq!(status_label("bogus"), "New");
        let item: Item = serde_json::from_str(
            r#"{"id":1,"collection":0,"x":"e1","status":"done","note":"n","created":1,"updated":2,"t":3,"m":"GET","url":"http://a/","s":200,"len":4}"#,
        )
        .unwrap();
        assert_eq!(item.status, "done");
        assert!(!item.missing);
        assert!(item.tags.is_empty(), "a daemon from before tags");
        let item: Item = serde_json::from_str(
            r#"{"id":2,"x":"e2","status":"new","note":"","m":"POST","url":"http://a/login","color":"red","tags":["idor","auth"]}"#,
        )
        .unwrap();
        assert!(item.matches("IDOR") && item.matches("login") && item.matches("post"));
        assert!(!item.matches("xss"));
        assert_eq!(parse_tags(" a, ,b ,"), ["a", "b"]);
        let rows = [item.fields("Inbox")];
        let csv = items_csv(&rows);
        assert!(csv.starts_with("id,collection,status,color,tags,"), "{csv}");
        assert!(csv.contains("\"idor, auth\""), "{csv}");
        let json: Value = serde_json::from_str(&items_json(&rows)).unwrap();
        assert_eq!(json[0]["color"], "red");
        assert_eq!(json[0]["exchange"], "e2");
    }

    #[test]
    fn csv_has_no_blank_lines_and_missing_collection_check() {
        let item_a = Item {
            id: 1,
            url: "http://a/1".into(),
            status: "new".into(),
            ..Item::default()
        };
        let item_b = Item {
            id: 2,
            url: "http://a/2".into(),
            status: "done".into(),
            ..Item::default()
        };
        let csv = items_csv(&[item_a.fields("Inbox"), item_b.fields("Inbox")]);
        assert!(
            !csv.contains("\n\n"),
            "no blank lines between rows: {csv:?}"
        );
        assert_eq!(csv.lines().count(), 3);
        assert!(csv.ends_with('\n') && !csv.ends_with("\n\n"));

        let cols = [
            Collection {
                id: 0,
                name: "Inbox".into(),
                count: 2,
            },
            Collection {
                id: 3,
                name: "Auth".into(),
                count: 1,
            },
        ];
        assert!(!collection_missing(None, &[]));
        assert!(!collection_missing(Some(0), &[]));
        assert!(!collection_missing(Some(3), &cols));
        assert!(collection_missing(Some(5), &cols));
    }

    #[test]
    fn collection_name_and_tag_validation() {
        assert_eq!(
            validate_collection_name("  Auth  ").expect("valid name"),
            "Auth"
        );
        assert!(validate_collection_name("   ").is_err());
        assert!(validate_collection_name("inbox").is_err());
        assert!(validate_collection_name("INBOX").is_err());
        assert!(validate_collection_name(&"a".repeat(101)).is_err());
        assert!(validate_collection_name(&"a".repeat(100)).is_ok());

        let too_many: Vec<String> = (0..=MAX_TAGS).map(|i| format!("t{i}")).collect();
        assert!(validate_tags(&too_many).is_err());
        assert!(validate_tags(&["a".repeat(MAX_TAG_CHARS + 1)]).is_err());
        assert!(validate_tags(&["idor".into(), "auth".into()]).is_ok());

        assert_eq!(highlight_index(""), 0);
        assert_eq!(highlight_value(0), "");
        assert_eq!(highlight_value(highlight_index("red")), "red");
        assert_eq!(HIGHLIGHT_LABELS.len(), widgets::HIGHLIGHTS.len() + 1);
    }

    #[gpui_kit::test]
    async fn unsaved_notes_stay_with_their_item(cx: &mut gpui_kit::TestAppContext) {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        cx.update(|cx| shared::init_test(runtime.handle().clone(), None, cx));
        let (window, view) = cx
            .update(|cx| {
                gpui_kit::open_window(WindowOptions::default(), cx, |window, cx| {
                    cx.new(|cx| OrganizerView::new(window, cx))
                })
            })
            .await
            .unwrap();
        let item = |id: i64, note: &str| Item {
            id,
            note: note.into(),
            status: "new".into(),
            ..Item::default()
        };
        let inbox = || {
            vec![Collection {
                name: "Inbox".into(),
                ..Collection::default()
            }]
        };
        let note = |v: &OrganizerView, cx: &App| v.note.read(cx).value().to_string();

        cx.update_window(window, |_, window, cx| {
            view.update(cx, |v, cx| {
                v.listed(inbox(), vec![item(1, "a"), item(2, "b")], 2, window, cx);
                v.select(0, window, cx);
                // Another client edits the note shown: it follows, so Save does not undo it.
                v.listed(inbox(), vec![item(1, "a2"), item(2, "b")], 2, window, cx);
                assert_eq!(note(v, cx), "a2");
                assert!(!v.is_dirty(cx));

                v.note.update(cx, |n, cx| n.set_value("mine", window, cx));
                v.listed(inbox(), vec![item(1, "a3"), item(2, "b")], 2, window, cx);
                assert_eq!(note(v, cx), "mine", "unsaved text stays");
                assert_eq!(v.saved_note, "a3", "Revert shows the newest note");

                // Edit tags… of another item asks first, and the lists that come meanwhile
                // do not take the question back.
                v.edit_tags(2, window, cx);
                assert_eq!(v.selected, Some(1));
                v.table.update(cx, |t, cx| t.set_selected_row(1, cx));
            });
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(window, |_, window, cx| {
            view.update(cx, |v, cx| {
                v.listed(inbox(), vec![item(1, "a3"), item(2, "b")], 2, window, cx);
            });
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(window, |_, window, cx| {
            view.update(cx, |v, cx| {
                assert_matches!(v.pending_switch, Some(SwitchTarget::Item(2)));

                // Moving the edited item out of the list shown asks too; another one does not.
                v.pending_switch = None;
                v.move_item(1, 3, window, cx);
                assert_matches!(v.pending_switch, Some(SwitchTarget::MoveItem { id: 1, .. }));
                v.pending_switch = None;
                v.move_item(2, 3, window, cx);
                assert!(v.pending_switch.is_none());
            });
        })
        .unwrap();
    }

    #[test]
    fn switch_target_resolves_by_id_and_move_confirms_when_dirty() {
        let items = vec![
            Item {
                id: 99,
                collection: 0,
                ..Item::default()
            },
            Item {
                id: 42,
                collection: 0,
                ..Item::default()
            },
        ];
        assert_eq!(resolve_switch_item(&items, 42), Some(1));
        assert_eq!(resolve_switch_item(&items, 7), None);

        assert!(move_needs_confirm(true, Some(0), Some(0), 3));
        assert!(!move_needs_confirm(true, Some(0), Some(0), 0));
        assert!(!move_needs_confirm(true, None, Some(0), 3));
        assert!(!move_needs_confirm(false, Some(0), Some(0), 3));
    }
}

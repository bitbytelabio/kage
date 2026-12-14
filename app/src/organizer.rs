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
        table::{TableEvent, TableState},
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
    shared::{self, Handoff, ToolEvent},
    theme::{CAPTION, Typeset},
    transfer, widgets,
};

const STATUSES: [&str; 5] = ["new", "in_progress", "postponed", "done", "ignored"];
const STATUS_LABELS: &[&str] = &["New", "In progress", "Postponed", "Done", "Ignored"];

fn status_label(status: &str) -> &'static str {
    STATUSES
        .iter()
        .position(|s| *s == status)
        .map_or("New", |i| STATUS_LABELS[i])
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
fn collection_missing(collection: i64, collections: &[Collection]) -> bool {
    collection != 0 && collections.iter().all(|c| c.id != collection)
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

pub(super) struct OrganizerView {
    collections: Vec<Collection>,
    collection: i64,
    items: Vec<Item>,
    status_filter: Option<usize>,
    table: Entity<TableState<Grid>>,
    selected: Option<i64>,
    request: Entity<MessageView>,
    response: Entity<MessageView>,
    note: Entity<EditorState>,
    /// The selected item's tags, comma-separated.
    tags: Entity<InputState>,
    search: Entity<InputState>,
    /// The item search (URL, note, method, tags).
    item_search: Entity<InputState>,
    new_name: Entity<InputState>,
    naming: bool,
    /// The collection the name input renames (`None`: it creates one).
    renaming: Option<i64>,
    save_task: Option<Task<()>>,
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
        let table =
            grid::state(
                Grid::new(&[
                    ("#", 50.),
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
                                let _ = tags_view.update(cx, |v, cx| {
                                    v.select(key, window, cx);
                                    v.tags.focus_handle(cx).focus(window, cx);
                                });
                            }),
                        )
                        .separator();
                    for (target, name) in others {
                        let view = view.clone();
                        menu = menu.item(PopupMenuItem::new(format!("Move to {name}")).on_click(
                            move |_, window, cx| {
                                let _ = view.update(cx, |v, cx| {
                                    v.set(id, json!({"collection": target}), window, cx)
                                });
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
                        .item(PopupMenuItem::new("Remove").danger().on_click(
                            move |_, window, cx| {
                                let _ = view.update(cx, |v, cx| v.remove(id, window, cx));
                            },
                        ))
                })),
                window,
                cx,
            );
        let search = field("Search collections…", window, cx);
        let item_search = field("Search URL, note, method, tags…", window, cx);
        let new_name = field("Collection name", window, cx);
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
            cx.subscribe(&item_search, |view, _, e: &InputEvent, cx| {
                if matches!(e, InputEvent::Change) {
                    view.update_table(cx);
                }
            }),
        ];
        Self {
            collections: Vec::new(),
            collection: 0,
            items: Vec::new(),
            status_filter: None,
            table,
            selected: None,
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
            tags: field("Tags, comma-separated", window, cx),
            search,
            item_search,
            new_name,
            naming: false,
            renaming: None,
            save_task: None,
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
        self.collection = 0;
        self.items.clear();
        self.selected = None;
        self.task = None;
        self.list_task = None;
        self.pending_adds.clear();
        self.add_task = None;
        self.error = None;
        self.naming = false;
        self.renaming = None;
        self.save_task = None;
        fill(&self.tags, "", window, cx);
        self.request.update(cx, |v, cx| v.load(None, window, cx));
        self.response.update(cx, |v, cx| v.load(None, window, cx));
        self.note.update(cx, |n, cx| n.set_value("", window, cx));
        self.update_table(cx);
    }

    /// Collections and the items of the current one.
    fn reload(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let collection = self.collection;
        self.list_task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                let collections: Items<Collection> =
                    super::live::call(&mut api, true, "organizer.collections", json!({})).await?;
                let items: Items<Item> = super::live::call(
                    &mut api,
                    true,
                    "organizer.ls",
                    json!({"collection": collection, "limit": 5000}),
                )
                .await?;
                Ok((collections.items, items.items))
            },
            move |view: &mut Self, result, window, cx| {
                view.list_task = None;
                if view.collection != collection {
                    return;
                }
                match result {
                    Ok((collections, items)) => {
                        view.collections = collections;
                        if collection_missing(view.collection, &view.collections) {
                            view.collection = 0;
                            view.selected = None;
                            fill(&view.tags, "", window, cx);
                            view.request.update(cx, |v, cx| v.load(None, window, cx));
                            view.response.update(cx, |v, cx| v.load(None, window, cx));
                            view.note.update(cx, |n, cx| n.set_value("", window, cx));
                            view.reload(window, cx);
                            return;
                        }
                        view.items = items;
                        if view
                            .selected
                            .is_some_and(|id| view.items.iter().all(|i| i.id != id))
                        {
                            view.selected = None;
                            fill(&view.tags, "", window, cx);
                            view.request.update(cx, |v, cx| v.load(None, window, cx));
                            view.response.update(cx, |v, cx| v.load(None, window, cx));
                            view.note.update(cx, |n, cx| n.set_value("", window, cx));
                        }
                        view.update_table(cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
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

    /// Export CSV… / Export JSON…: the items shown.
    fn export(&mut self, csv: bool, window: &mut Window, cx: &mut Context<Self>) {
        let rows: Vec<[String; 11]> = self
            .shown(cx)
            .into_iter()
            .filter_map(|i| self.items.get(i))
            .map(|item| {
                let collection = self
                    .collections
                    .iter()
                    .find(|c| c.id == item.collection)
                    .map_or("Inbox", |c| c.name.as_str());
                item.fields(collection)
            })
            .collect();
        let name = if csv {
            "organizer.csv"
        } else {
            "organizer.json"
        };
        self.save_task = Some(shared::save_as(
            window,
            cx,
            name,
            move |_| async move {
                Ok(if csv {
                    items_csv(&rows)
                } else {
                    items_json(&rows)
                })
            },
            |view: &mut Self, result, _, _| {
                view.save_task = None;
                if let Err(e) = result {
                    view.error = Some(format!("Export: {e}"));
                }
            },
        ));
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
                .sort_key(1, item.t)
            })
            .collect();
        let selected = self
            .selected
            .and_then(|id| self.items.iter().position(|i| i.id == id));
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|key| t.delegate().index_of(key)) {
                Some(row) => t.set_selected_row(row, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    fn select(&mut self, key: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = self.items.get(key) else {
            return;
        };
        if self.selected == Some(item.id) {
            return;
        }
        self.selected = Some(item.id);
        let x = (!item.x.is_empty() && !item.missing).then(|| item.x.clone());
        let note = item.note.clone();
        fill(&self.tags, item.tags.join(", "), window, cx);
        self.request
            .update(cx, |v, cx| v.load(x.clone(), window, cx));
        self.response.update(cx, |v, cx| v.load(x, window, cx));
        self.note.update(cx, |n, cx| n.set_value(note, window, cx));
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
        self.mutate("organizer.set", args, window, cx);
    }

    fn remove(&mut self, id: i64, window: &mut Window, cx: &mut Context<Self>) {
        self.mutate("organizer.rm", json!({"id": id.to_string()}), window, cx);
    }

    /// Enter in the name input: creates a collection, or renames the one `renaming` names.
    fn add_collection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.new_name.read(cx).value().trim().to_owned();
        let renaming = self.renaming.take();
        self.naming = false;
        if name.is_empty() {
            cx.notify();
            return;
        }
        fill(&self.new_name, "", window, cx);
        match renaming {
            Some(id) => self.mutate(
                "organizer.collection_set",
                json!({"id": id.to_string(), "name": name}),
                window,
                cx,
            ),
            None => self.mutate(
                "organizer.collection_add",
                json!({"name": name}),
                window,
                cx,
            ),
        }
    }

    /// Runs a change in the read-write session, then reloads.
    fn mutate(
        &mut self,
        f: &'static str,
        args: Value,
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
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(_) => view.reload(window, cx),
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn collections(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = widgets::metrics(cx);
        let needle = self.search.read(cx).value().trim().to_owned();
        let rows = self
            .collections
            .iter()
            .filter(|c| contains_ci(&c.name, &needle))
            .map(|c| {
                let id = c.id;
                let active = id == self.collection;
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
                            .child(c.count.to_string()),
                    )
                    .on_click(cx.listener(move |view, _, window, cx| {
                        if view.collection != id {
                            view.collection = id;
                            view.selected = None;
                            fill(&view.tags, "", window, cx);
                            view.request.update(cx, |v, cx| v.load(None, window, cx));
                            view.response.update(cx, |v, cx| v.load(None, window, cx));
                            view.note.update(cx, |n, cx| n.set_value("", window, cx));
                            view.reload(window, cx);
                            cx.notify();
                        }
                    }));
                if id == 0 {
                    return row.into_any_element();
                }
                let view = cx.weak_entity();
                let name = c.name.clone();
                row.context_menu(move |menu, _, _| {
                    let (rename, view) = (view.clone(), view.clone());
                    let name = name.clone();
                    menu.item(
                        PopupMenuItem::new("Rename…").on_click(move |_, window, cx| {
                            let name = name.clone();
                            let _ = rename.update(cx, |v, cx| {
                                v.renaming = Some(id);
                                v.naming = true;
                                fill(&v.new_name, &name, window, cx);
                                v.new_name.focus_handle(cx).focus(window, cx);
                                cx.notify();
                            });
                        }),
                    )
                    .item(
                        PopupMenuItem::new("Delete collection").danger().on_click(
                            move |_, window, cx| {
                                let _ = view.update(cx, |v, cx| {
                                    v.mutate(
                                        "organizer.collection_rm",
                                        json!({"id": id.to_string()}),
                                        window,
                                        cx,
                                    )
                                });
                            },
                        ),
                    )
                })
                .into_any_element()
            });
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
                                fill(&view.new_name, "", window, cx);
                                view.new_name.focus_handle(cx).focus(window, cx);
                                cx.notify();
                            })),
                    ),
            )
            .when(self.naming, |el| {
                el.child(widgets::input(
                    &self.new_name,
                    if self.renaming.is_some() {
                        "Rename collection (Enter)"
                    } else {
                        "New collection name (Enter)"
                    },
                    cx,
                ))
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
        let selected = self
            .selected
            .and_then(|id| self.items.iter().find(|i| i.id == id));
        let status = selected.map_or(0, |i| {
            STATUSES.iter().position(|s| *s == i.status).unwrap_or(0)
        });
        let busy = self.task.is_some() || self.add_task.is_some();
        v_flex()
            .size_full()
            .p_2()
            .gap_2()
            .child(widgets::heading("Notes", cx))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .rounded(px(6.))
                    .border_1()
                    .border_color(cx.theme().border)
                    .overflow_hidden()
                    .child(
                        Editor::new(&self.note)
                            .bordered(false)
                            .aria_label("Notes")
                            .disabled(selected.is_none())
                            .h(relative(1.)),
                    ),
            )
            .child(h_flex().gap_2().child(widgets::label("Tags", cx)).child(
                div().flex_1().child(
                    widgets::input(&self.tags, "Item tags", cx).disabled(selected.is_none()),
                ),
            ))
            .child(
                h_flex()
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
                    .child(div().flex_1())
                    .child(
                        widgets::button("note-save", "Save", cx)
                            .primary()
                            .disabled(selected.is_none() || busy)
                            .on_click(cx.listener(|view, _, window, cx| {
                                if let Some(id) = view.selected {
                                    let note = view.note.read(cx).value().to_string();
                                    let tags = parse_tags(&view.tags.read(cx).value());
                                    view.set(id, json!({"note": note, "tags": tags}), window, cx);
                                }
                            })),
                    ),
            )
    }
}

impl Render for OrganizerView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let size = window.viewport_size();
        let title = self
            .collections
            .iter()
            .find(|c| c.id == self.collection)
            .map_or_else(|| "Inbox".to_owned(), |c| c.name.clone());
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
        let export_view = cx.weak_entity();
        let export = widgets::button("organizer-export", "Export", cx)
            .ghost()
            .disabled(self.items.is_empty() || self.save_task.is_some())
            .dropdown_menu(move |menu, _, _| {
                let (a, b) = (export_view.clone(), export_view.clone());
                menu.item(
                    PopupMenuItem::new("Export CSV…").on_click(move |_, window, cx| {
                        let _ = a.update(cx, |v, cx| v.export(true, window, cx));
                    }),
                )
                .item(
                    PopupMenuItem::new("Export JSON…").on_click(move |_, window, cx| {
                        let _ = b.update(cx, |v, cx| v.export(false, window, cx));
                    }),
                )
            });
        let table = if self.items.is_empty() {
            widgets::empty(
                if self.collection == 0 {
                    "Organizer inbox is empty"
                } else {
                    "This collection is empty"
                },
                "Send a message to Organizer from anywhere in Kage (right-click → Send to Organizer).",
                cx,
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
                    .child(export),
            )
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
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
        assert!(!collection_missing(0, &[]));
        assert!(!collection_missing(3, &cols));
        assert!(collection_missing(5, &cols));
    }
}

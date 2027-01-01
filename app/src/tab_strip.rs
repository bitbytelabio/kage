//! A Chrome-style tab strip for tools with instance tabs (Repeater, Intruder): every tab has
//! its own close button, pinned tabs sit first and compact, tab groups show a coloured label
//! that folds them, tabs drag to a new place, and a double-click renames in place. Also the
//! versioned JSON file helpers those tools save their tabs with.

use std::{io, path::Path, sync::Mutex};

use gpui::{
    component::{
        ActiveTheme, Icon, IconName, Sizable,
        button::{Button, ButtonVariants},
        h_flex,
        input::{InputEvent, InputState},
        menu::{ContextMenuExt, PopupMenu, PopupMenuItem},
        spinner::Spinner,
        tooltip::Tooltip,
    },
    prelude::*,
    *,
};
use kage_rpc::paths::{create_dir_0700, write_atomic_0600};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use super::{
    fill,
    widgets::{self, HIGHLIGHTS},
};

/// A tab group's look, saved with the tabs.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct GroupMeta {
    pub name: String,
    /// A `widgets::HIGHLIGHTS` name.
    pub color: String,
    /// The strip hides the group's tabs (but the shown one).
    pub collapsed: bool,
}

/// What the strip operations need of a tab.
pub(super) trait TabLike {
    fn key(&self) -> usize;
    fn group(&self) -> &str;
    fn set_group(&mut self, g: String);
    fn pinned(&self) -> bool;
    fn set_pinned(&mut self, p: bool);
}

/// `wanted`, or `wanted (2)`, `wanted (3)`, … when `taken` has it.
pub(super) fn unique_name(wanted: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(wanted) {
        return wanted.to_owned();
    }
    (2..)
        .map(|n| format!("{wanted} ({n})"))
        .find(|name| !taken(name))
        .unwrap_or_default()
}

/// The strip order of tabs with these pins and groups, as indexes: pinned tabs first in
/// their order, then the others with each group's tabs together at its first tab's place.
pub(super) fn strip_order(pinned: &[bool], groups: &[&str]) -> Vec<usize> {
    let first = |i: usize| {
        if groups[i].is_empty() {
            i
        } else {
            (0..groups.len())
                .find(|&j| !pinned[j] && groups[j] == groups[i])
                .unwrap_or(i)
        }
    };
    let mut order: Vec<usize> = (0..groups.len()).collect();
    order.sort_by_key(|&i| (!pinned[i], if pinned[i] { i } else { first(i) }, i));
    order
}

/// The new order when tab `ix` of a strip-ordered list moves one place left (`step < 0`) or
/// right (`step > 0`); `None` at an end or across the pinned/unpinned boundary. Moving inside
/// a group (or between two ungrouped tabs) swaps the pair; crossing a group boundary swaps the
/// two adjacent group units, so groups stay together.
pub(super) fn move_order(
    pinned: &[bool],
    groups: &[&str],
    ix: usize,
    step: isize,
) -> Option<Vec<usize>> {
    if step == 0 || ix >= groups.len() {
        return None;
    }
    let to = ix
        .checked_add_signed(step.signum())
        .filter(|&j| j < groups.len())?;
    if pinned[ix] != pinned[to] {
        return None;
    }
    let mut order: Vec<usize> = (0..groups.len()).collect();
    if pinned[ix] || groups[ix] == groups[to] {
        order.swap(ix, to);
        return Some(order);
    }
    let unit = |i: usize| {
        if groups[i].is_empty() {
            return i..i + 1;
        }
        let mut start = i;
        while start > 0 && !pinned[start - 1] && groups[start - 1] == groups[i] {
            start -= 1;
        }
        let mut end = i + 1;
        while end < groups.len() && groups[end] == groups[i] {
            end += 1;
        }
        start..end
    };
    let (a, b) = (unit(ix), unit(to));
    let (left, right) = if a.start < b.start { (a, b) } else { (b, a) };
    debug_assert_eq!(left.end, right.start);
    order[left.start..right.end].rotate_left(left.len());
    Some(order)
}

fn reorder<T: TabLike>(tabs: &mut Vec<T>, active: &mut usize, order: Vec<usize>) {
    let key = tabs.get(*active).map(TabLike::key);
    let mut old: Vec<Option<T>> = std::mem::take(tabs).into_iter().map(Some).collect();
    *tabs = order.into_iter().filter_map(|i| old[i].take()).collect();
    keep_active(tabs, active, key);
}

fn keep_active<T: TabLike>(tabs: &[T], active: &mut usize, key: Option<usize>) {
    if let Some(key) = key {
        *active = tabs.iter().position(|t| t.key() == key).unwrap_or(0);
    }
    *active = (*active).min(tabs.len().saturating_sub(1));
}

fn pins_and_groups<T: TabLike>(tabs: &[T]) -> (Vec<bool>, Vec<&str>) {
    (
        tabs.iter().map(TabLike::pinned).collect(),
        tabs.iter().map(TabLike::group).collect(),
    )
}

/// Puts the tabs in strip order (pinned tabs hold no group); the shown tab stays shown.
pub(super) fn normalize<T: TabLike>(tabs: &mut Vec<T>, active: &mut usize) {
    for t in tabs.iter_mut() {
        if t.pinned() && !t.group().is_empty() {
            t.set_group(String::new());
        }
    }
    let order = {
        let (pinned, groups) = pins_and_groups(tabs);
        strip_order(&pinned, &groups)
    };
    reorder(tabs, active, order);
}

/// Moves tab `ix` one place (see [`move_order`]); false when it cannot move.
pub(super) fn move_by<T: TabLike>(
    tabs: &mut Vec<T>,
    active: &mut usize,
    ix: usize,
    step: isize,
) -> bool {
    let order = {
        let (pinned, groups) = pins_and_groups(tabs);
        move_order(&pinned, &groups, ix, step)
    };
    let Some(order) = order else {
        return false;
    };
    reorder(tabs, active, order);
    true
}

/// Whether tab `ix` can move one place `step`.
pub(super) fn can_move<T: TabLike>(tabs: &[T], ix: usize, step: isize) -> bool {
    let (pinned, groups) = pins_and_groups(tabs);
    move_order(&pinned, &groups, ix, step).is_some()
}

/// Drops dragged tab `key` at tab `to`'s place; it takes the target's pin, and its group when
/// the target is not pinned. False when nothing moved.
pub(super) fn drop_onto<T: TabLike>(
    tabs: &mut Vec<T>,
    active: &mut usize,
    key: usize,
    to: usize,
) -> bool {
    let Some(from) = tabs.iter().position(|t| t.key() == key) else {
        return false;
    };
    let Some((target_key, pinned, group)) = tabs
        .get(to)
        .map(|t| (t.key(), t.pinned(), t.group().to_owned()))
    else {
        return false;
    };
    if target_key == key {
        return false;
    }
    let shown = tabs.get(*active).map(TabLike::key);
    let mut tab = tabs.remove(from);
    tab.set_pinned(pinned);
    tab.set_group(if pinned { String::new() } else { group });
    let at = tabs
        .iter()
        .position(|t| t.key() == target_key)
        .unwrap_or(tabs.len());
    let at = if from <= at { at + 1 } else { at };
    tabs.insert(at.min(tabs.len()), tab);
    keep_active(tabs, active, shown);
    normalize(tabs, active);
    true
}

/// Pins (`on`) or unpins tab `ix`; pinning takes it out of its group.
pub(super) fn pin<T: TabLike>(tabs: &mut Vec<T>, active: &mut usize, ix: usize, on: bool) {
    let Some(tab) = tabs.get_mut(ix) else {
        return;
    };
    tab.set_pinned(on);
    if on {
        tab.set_group(String::new());
    }
    normalize(tabs, active);
}

/// The first highlight colour no group uses (gray when all are taken).
fn free_color(groups: &[GroupMeta]) -> String {
    HIGHLIGHTS
        .iter()
        .map(|(name, _)| *name)
        .find(|c| !groups.iter().any(|g| g.color == *c))
        .unwrap_or("gray")
        .to_owned()
}

/// Puts tab `ix` in group `name` (`""`: no group), created with a free colour when new; the
/// tab leaves the pinned tabs.
pub(super) fn assign_group<T: TabLike>(
    tabs: &mut Vec<T>,
    active: &mut usize,
    groups: &mut Vec<GroupMeta>,
    ix: usize,
    name: &str,
) {
    let name = name.trim();
    let Some(tab) = tabs.get_mut(ix) else {
        return;
    };
    if !name.is_empty() {
        tab.set_pinned(false);
        if !groups.iter().any(|g| g.name == name) {
            groups.push(GroupMeta {
                name: name.to_owned(),
                color: free_color(groups),
                collapsed: false,
            });
        }
    }
    tab.set_group(name.to_owned());
    normalize(tabs, active);
    sync_groups(tabs, groups);
}

/// Renames group `old` to `new`; into `new` when that group exists.
pub(super) fn rename_group<T: TabLike>(
    tabs: &mut Vec<T>,
    active: &mut usize,
    groups: &mut Vec<GroupMeta>,
    old: &str,
    new: &str,
) {
    let new = new.trim();
    if new.is_empty() || new == old {
        return;
    }
    for t in tabs.iter_mut().filter(|t| t.group() == old) {
        t.set_group(new.to_owned());
    }
    if groups.iter().any(|g| g.name == new) {
        groups.retain(|g| g.name != old);
    } else if let Some(g) = groups.iter_mut().find(|g| g.name == old) {
        g.name = new.to_owned();
    }
    normalize(tabs, active);
    sync_groups(tabs, groups);
}

/// Takes group `name`'s tabs out of it; they keep their places.
pub(super) fn ungroup<T: TabLike>(tabs: &mut [T], groups: &mut Vec<GroupMeta>, name: &str) {
    for t in tabs.iter_mut().filter(|t| t.group() == name) {
        t.set_group(String::new());
    }
    groups.retain(|g| g.name != name);
}

pub(super) fn set_group_color(groups: &mut [GroupMeta], name: &str, color: &str) {
    if let Some(g) = groups.iter_mut().find(|g| g.name == name) {
        g.color = color.to_owned();
    }
}

pub(super) fn toggle_collapsed(groups: &mut [GroupMeta], name: &str) {
    if let Some(g) = groups.iter_mut().find(|g| g.name == name) {
        g.collapsed = !g.collapsed;
    }
}

/// Group metadata for exactly the groups the tabs use: drops the unused, and adds the missing
/// (tabs saved before groups had a look, or moved from another window) with a free colour.
pub(super) fn sync_groups<T: TabLike>(tabs: &[T], groups: &mut Vec<GroupMeta>) {
    groups.retain(|g| tabs.iter().any(|t| t.group() == g.name));
    for t in tabs {
        if !t.group().is_empty() && !groups.iter().any(|g| g.name == t.group()) {
            groups.push(GroupMeta {
                name: t.group().to_owned(),
                color: free_color(groups),
                collapsed: false,
            });
        }
    }
}

/// Which tabs a "Close …" menu item closes.
pub(super) enum Close {
    /// Every unpinned tab but this one.
    Others,
    /// The unpinned tabs right of this one.
    Right,
    /// Every tab of the group.
    Group(String),
}

/// The keys of the tabs `which` closes, relative to tab `ix`.
pub(super) fn close_keys<T: TabLike>(tabs: &[T], ix: usize, which: Close) -> Vec<usize> {
    tabs.iter()
        .enumerate()
        .filter(|(i, t)| match &which {
            Close::Others => *i != ix && !t.pinned(),
            Close::Right => *i > ix && !t.pinned(),
            Close::Group(g) => t.group() == g,
        })
        .map(|(_, t)| t.key())
        .collect()
}

/// A Colour submenu checked at `current`; `pick` applies a `HIGHLIGHTS` name (`""`: none).
pub(super) fn color_menu(
    mut menu: PopupMenu,
    current: &str,
    none: bool,
    pick: impl Fn(&'static str, &mut Window, &mut App) + Clone + 'static,
) -> PopupMenu {
    let none = none.then_some(("", "None"));
    for (name, label) in none.into_iter().chain(HIGHLIGHTS) {
        let pick = pick.clone();
        menu = menu.item(
            PopupMenuItem::new(label)
                .checked(name == current)
                .on_click(move |_, window, cx| pick(name, window, cx)),
        );
    }
    menu
}

/// The group names in strip order.
pub(super) fn group_names<T: TabLike>(tabs: &[T]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in tabs {
        if !t.group().is_empty() && !out.iter().any(|g| g == t.group()) {
            out.push(t.group().to_owned());
        }
    }
    out
}

/// Reads a versioned JSON file body; another version is an error.
pub(super) fn parse_versioned<T: DeserializeOwned>(
    bytes: &[u8],
    version: u64,
) -> Result<T, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    match value.get("version").and_then(Value::as_u64) {
        Some(v) if v == version => serde_json::from_value(value).map_err(|e| e.to_string()),
        Some(v) => Err(format!("unknown version {v}")),
        None => Err("no version".into()),
    }
}

/// The versioned JSON saved at `path`; `None` when nothing was saved yet.
pub(super) fn read_versioned<T: DeserializeOwned>(
    path: &Path,
    version: u64,
) -> Result<Option<T>, String> {
    match std::fs::read(path) {
        Ok(bytes) => parse_versioned(&bytes, version).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Writes snapshot `generation` of `value` to `path`; `written` holds the last generation
/// written, so a writer that ran late never replaces a newer snapshot.
pub(super) fn write_json<T: Serialize>(
    path: &Path,
    value: &T,
    generation: u64,
    written: &Mutex<u64>,
) -> Result<(), String> {
    let mut last = written
        .lock()
        .map_err(|_| "an earlier save of the tabs failed".to_owned())?;
    if generation <= *last {
        return Ok(());
    }
    write_snapshot(path, value).map_err(|e| e.to_string())?;
    *last = generation;
    Ok(())
}

/// Writes a snapshot to a new project or under the current project's writer lock.
pub(super) fn write_snapshot(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    if let Some(dir) = path.parent() {
        create_dir_0700(dir)?;
    }
    write_atomic_0600(path, &bytes)
}

/// What is being renamed in place.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum RenameTarget {
    /// The tab with this key.
    Tab(usize),
    /// A new group for the tab with this key.
    NewGroup(usize),
    /// A group, by name.
    Group(String),
}

/// An in-place rename: the input shown in place of the tab or group label.
pub(super) struct Rename {
    pub target: RenameTarget,
    pub input: Entity<InputState>,
    _subscription: Subscription,
}

/// One tab as the strip shows it.
pub(super) struct Chip {
    pub key: usize,
    pub name: SharedString,
    /// A `widgets::HIGHLIGHTS` name, `""` for none.
    pub color: String,
    pub group: String,
    pub pinned: bool,
    /// Work is running in the tab (a send, an attack).
    pub busy: bool,
    pub close_tip: SharedString,
}

/// A tab being dragged to a new place in strip `strip`.
#[derive(Clone)]
pub(super) struct DraggedTab {
    pub strip: &'static str,
    pub key: usize,
    pub from: usize,
    pub name: SharedString,
}

/// What follows the pointer while a tab is dragged.
pub(super) struct DragLabel(SharedString);

impl Render for DragLabel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px_3()
            .py_1()
            .rounded(px(6.))
            .bg(cx.theme().secondary)
            .border_1()
            .border_color(cx.theme().border)
            .child(self.0.clone())
    }
}

/// A view whose tabs the strip shows.
pub(super) trait TabHost: Sized + 'static {
    /// Names the strip's element ids and its drags.
    const STRIP: &'static str;
    fn strip_activate(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>);
    fn strip_close(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>);
    fn strip_rename(&mut self, target: RenameTarget, window: &mut Window, cx: &mut Context<Self>);
    fn strip_rename_done(&mut self, commit: bool, window: &mut Window, cx: &mut Context<Self>);
    fn strip_drop(&mut self, key: usize, to: usize, window: &mut Window, cx: &mut Context<Self>);
    fn strip_toggle_group(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>);
    fn tab_menu(
        view: &WeakEntity<Self>,
        ix: usize,
        menu: PopupMenu,
        window: &mut Window,
        cx: &mut Context<PopupMenu>,
    ) -> PopupMenu;
    fn group_menu(
        view: &WeakEntity<Self>,
        group: String,
        menu: PopupMenu,
        window: &mut Window,
        cx: &mut Context<PopupMenu>,
    ) -> PopupMenu;
}

/// The rename input's width for `len` characters: it grows while typing.
fn rename_width(len: usize) -> Pixels {
    px((len as f32 * 7.5 + 40.).clamp(120., 360.))
}

/// Lucide's pin: the default icon bundle has none.
const PIN_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 17v5"/><path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/></svg>"#;

/// Pinned tabs show this many characters of their name.
const PINNED_CHARS: usize = 12;

fn pinned_label(name: &str) -> SharedString {
    if name.chars().count() > PINNED_CHARS {
        format!("{}…", name.chars().take(PINNED_CHARS).collect::<String>()).into()
    } else {
        name.to_owned().into()
    }
}

/// Starts an in-place rename of `target` from `initial`: Enter or leaving the field commits,
/// Escape cancels (see [`strip`]).
pub(super) fn start_rename<V: TabHost>(
    target: RenameTarget,
    initial: String,
    window: &mut Window,
    cx: &mut Context<V>,
) -> Rename {
    let placeholder = match target {
        RenameTarget::Tab(_) => "Tab name",
        RenameTarget::NewGroup(_) | RenameTarget::Group(_) => "Group name",
    };
    let input = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
    fill(&input, initial, window, cx);
    input.update(cx, |s, cx| {
        s.focus(window, cx);
        s.select_all(window, cx);
    });
    let subscription = cx.subscribe_in(&input, window, |view, _, e: &InputEvent, window, cx| {
        match e {
            InputEvent::PressEnter { .. } | InputEvent::Blur => {
                view.strip_rename_done(true, window, cx)
            }
            // The field's width follows the typed name.
            InputEvent::Change => cx.notify(),
            _ => {}
        }
    });
    Rename {
        target,
        input,
        _subscription: subscription,
    }
}

fn rename_field<V: TabHost>(rename: &Rename, cx: &Context<V>) -> AnyElement {
    let len = rename.input.read(cx).value().chars().count();
    let name = match rename.target {
        RenameTarget::Tab(_) => "Tab name",
        _ => "Group name",
    };
    div()
        .id(SharedString::from(format!("{}-rename", V::STRIP)))
        .flex_none()
        .w(rename_width(len))
        .capture_key_down(cx.listener(|view: &mut V, e: &KeyDownEvent, window, cx| {
            if e.keystroke.key == "escape" {
                cx.stop_propagation();
                view.strip_rename_done(false, window, cx);
            }
        }))
        .child(widgets::input(&rename.input, name, cx))
        .into_any_element()
}

/// The tab strip of `chips` (in strip order) with the group labels of `groups`; scrolls
/// sideways when the tabs do not fit.
pub(super) fn strip<V: TabHost>(
    chips: &[Chip],
    groups: &[GroupMeta],
    active: usize,
    rename: Option<&Rename>,
    cx: &Context<V>,
) -> Stateful<Div> {
    let m = widgets::metrics(cx);
    let t = cx.theme();
    let mut items: Vec<AnyElement> = Vec::new();
    let mut last_group = "";
    for (i, chip) in chips.iter().enumerate() {
        let meta = groups.iter().find(|g| g.name == chip.group);
        let group_color = meta.and_then(|g| widgets::highlight_color(&g.color));
        let collapsed = meta.is_some_and(|g| g.collapsed);
        if !chip.group.is_empty() && chip.group != last_group {
            let group = chip.group.clone();
            if rename.is_some_and(|r| r.target == RenameTarget::Group(group.clone())) {
                items.push(rename_field(rename.expect("renaming"), cx));
            } else {
                let (mut n, mut group_busy) = (0usize, false);
                let group_chips = chips.iter().filter(|c| c.group == group);
                for c in group_chips {
                    n += 1;
                    group_busy |= c.busy;
                }
                let hidden_busy = collapsed && group_busy;
                let label = if collapsed {
                    format!("{group} ({n})")
                } else {
                    group.clone()
                };
                let tip: SharedString = match (collapsed, hidden_busy) {
                    (true, true) => {
                        format!("Group {group}, {n} tabs (collapsed, running) — click to expand, double-click to rename")
                    }
                    (true, false) => {
                        format!("Group {group}, {n} tabs (collapsed) — click to expand, double-click to rename")
                    }
                    (false, _) => {
                        format!("Group {group}, {n} tabs — click to collapse, double-click to rename")
                    }
                }
                .into();
                let a11y = tip.clone();
                let (toggle, menu_view) = (group.clone(), cx.weak_entity());
                let menu_group = group.clone();
                items.push(
                    h_flex()
                        .id(SharedString::from(format!("{}-group-{group}", V::STRIP)))
                        .flex_none()
                        .h(m.control - px(4.))
                        .px_2()
                        .gap_1()
                        .items_center()
                        .rounded_full()
                        .border_1()
                        .border_color(group_color.unwrap_or(t.border))
                        .bg(group_color.map_or(t.muted, |c| c.alpha(0.18)))
                        .text_color(t.accent_foreground)
                        .text_size(px(widgets::ui_size(cx)))
                        .font_weight(FontWeight::SEMIBOLD)
                        .cursor_pointer()
                        .aria_label(a11y)
                        .child(
                            Icon::new(if collapsed {
                                IconName::ChevronRight
                            } else {
                                IconName::ChevronDown
                            })
                            .xsmall(),
                        )
                        .child(label)
                        .when(hidden_busy, |el| {
                            el.child(Spinner::new().xsmall().color(t.primary))
                        })
                        .tooltip(move |window, cx| Tooltip::new(tip.clone()).build(window, cx))
                        .on_click(
                            cx.listener(move |view: &mut V, e: &ClickEvent, window, cx| {
                                if e.click_count() == 2 {
                                    // The first click of the pair folded the group: unfold it.
                                    view.strip_toggle_group(toggle.clone(), window, cx);
                                    view.strip_rename(
                                        RenameTarget::Group(toggle.clone()),
                                        window,
                                        cx,
                                    );
                                } else if e.click_count() == 1 {
                                    view.strip_toggle_group(toggle.clone(), window, cx);
                                }
                            }),
                        )
                        .context_menu(move |menu, window, cx| {
                            V::group_menu(&menu_view, menu_group.clone(), menu, window, cx)
                        })
                        .into_any_element(),
                );
            }
        }
        last_group = &chip.group;
        if i != active && collapsed {
            continue;
        }
        if rename.is_some_and(|r| {
            r.target == RenameTarget::Tab(chip.key) || r.target == RenameTarget::NewGroup(chip.key)
        }) {
            items.push(rename_field(rename.expect("renaming"), cx));
            continue;
        }
        items.push(tab_chip(chip, i, i == active, group_color, cx));
    }
    // Shrinks (and scrolls) only when the tabs do not fit: the new-tab button follows them.
    h_flex()
        .id(V::STRIP)
        .min_w_0()
        .overflow_x_scroll()
        .gap_1()
        .children(items)
}

fn tab_chip<V: TabHost>(
    chip: &Chip,
    i: usize,
    active: bool,
    group_color: Option<Hsla>,
    cx: &Context<V>,
) -> AnyElement {
    let m = widgets::metrics(cx);
    let t = cx.theme();
    let label = if chip.pinned {
        pinned_label(&chip.name)
    } else {
        chip.name.clone()
    };
    let full: SharedString = match (chip.pinned, chip.busy) {
        (true, true) => format!("{} (pinned, running)", chip.name).into(),
        (true, false) => format!("{} (pinned)", chip.name).into(),
        (false, true) => format!("{} (running)", chip.name).into(),
        (false, false) => chip.name.clone(),
    };
    let a11y = full.clone();
    let (pinned, key) = (chip.pinned, chip.key);
    let inner = h_flex()
        .relative()
        .h(m.control)
        .px_2()
        .gap_1p5()
        .items_center()
        .rounded(px(6.))
        .border_1()
        .when(active, |b| {
            b.bg(m.tab_active)
                .border_color(m.tab_active_border)
                .text_color(t.accent_foreground)
        })
        .when(!active, |b| {
            b.border_color(transparent_black())
                .text_color(t.muted_foreground)
        })
        .when_some(widgets::highlight_color(&chip.color), |el, color| {
            el.child(div().flex_none().size(px(8.)).rounded_full().bg(color))
        })
        .when(pinned, |el| {
            // The label's colour, at full strength: a muted pin is hard to see.
            el.child(
                Icon::default()
                    .data(PIN_SVG)
                    .small()
                    .flex_none()
                    .text_color(if active {
                        t.accent_foreground
                    } else {
                        t.foreground
                    }),
            )
        })
        .child(
            div()
                .max_w(px(if pinned { 110. } else { 240. }))
                .truncate()
                .text_size(px(widgets::ui_size(cx)))
                .font_weight(FontWeight::MEDIUM)
                .child(label),
        )
        .when(chip.busy, |el| {
            el.child(Spinner::new().xsmall().color(t.primary))
        })
        .when(!pinned, |el| {
            let tip = chip.close_tip.clone();
            el.child(
                Button::new("close")
                    .ghost()
                    .xsmall()
                    .icon(IconName::Close)
                    .tooltip(tip.clone())
                    .accessibility_label(tip)
                    .on_click(cx.listener(move |view: &mut V, _, window, cx| {
                        cx.stop_propagation();
                        view.strip_close(i, window, cx);
                    })),
            )
        })
        .when_some(group_color, |el, color| {
            el.child(
                div()
                    .absolute()
                    .bottom_0()
                    .left_1()
                    .right_1()
                    .h(px(2.))
                    .rounded_full()
                    .bg(color),
            )
        });
    let (menu_view, drop_view) = (cx.weak_entity(), cx.weak_entity());
    let accent = t.primary;
    div()
        .id((V::STRIP, chip.key))
        .flex_none()
        .rounded(px(6.))
        .border_l_2()
        .border_color(transparent_black())
        .cursor_pointer()
        .aria_label(a11y)
        .child(inner)
        .tooltip(move |window, cx| Tooltip::new(full.clone()).build(window, cx))
        .on_click(
            cx.listener(move |view: &mut V, e: &ClickEvent, window, cx| {
                view.strip_activate(i, window, cx);
                if e.click_count() == 2 {
                    view.strip_rename(RenameTarget::Tab(key), window, cx);
                }
            }),
        )
        .when(!pinned, |el| {
            el.on_mouse_down(
                MouseButton::Middle,
                cx.listener(move |view: &mut V, _, window, cx| view.strip_close(i, window, cx)),
            )
        })
        .on_drag(
            DraggedTab {
                strip: V::STRIP,
                key: chip.key,
                from: i,
                name: chip.name.clone(),
            },
            |drag, _, _, cx| cx.new(|_| DragLabel(drag.name.clone())),
        )
        .drag_over::<DraggedTab>(move |style, drag, _, _| {
            if drag.strip != V::STRIP || drag.key == key {
                return style;
            }
            if drag.from < i {
                style.border_l_0().border_r_2().border_color(accent)
            } else {
                style.border_l_2().border_r_0().border_color(accent)
            }
        })
        .on_drop(move |drag: &DraggedTab, window, cx| {
            if drag.strip == V::STRIP {
                let _ = drop_view.update(cx, |v, cx| v.strip_drop(drag.key, i, window, cx));
            }
        })
        .context_menu(move |menu, window, cx| V::tab_menu(&menu_view, i, menu, window, cx))
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[derive(Debug)]
    struct T {
        key: usize,
        group: String,
        pinned: bool,
    }

    impl TabLike for T {
        fn key(&self) -> usize {
            self.key
        }
        fn group(&self) -> &str {
            &self.group
        }
        fn set_group(&mut self, g: String) {
            self.group = g;
        }
        fn pinned(&self) -> bool {
            self.pinned
        }
        fn set_pinned(&mut self, p: bool) {
            self.pinned = p;
        }
    }

    /// Tabs keyed 0.. from `spec`: `"*"` pinned, `""` ungrouped, else the group.
    fn tabs(spec: &[&str]) -> Vec<T> {
        spec.iter()
            .enumerate()
            .map(|(key, s)| T {
                key,
                group: if *s == "*" {
                    String::new()
                } else {
                    (*s).to_owned()
                },
                pinned: *s == "*",
            })
            .collect()
    }

    fn keys(tabs: &[T]) -> Vec<usize> {
        tabs.iter().map(|t| t.key).collect()
    }

    #[test]
    fn pinned_tabs_lead_and_groups_stay_together() {
        assert_eq!(
            strip_order(
                &[false, false, true, false, false, false, true],
                &["", "a", "", "b", "a", "b", ""]
            ),
            [2, 6, 0, 1, 4, 3, 5]
        );
        assert_eq!(strip_order(&[], &[]), Vec::<usize>::new());
    }

    #[test]
    fn moves_keep_groups_together_and_never_cross_the_pins() {
        fn apply<'a>(pinned: &[bool], groups: &[&'a str], ix: usize, step: isize) -> Vec<&'a str> {
            let order = move_order(pinned, groups, ix, step).expect("valid move");
            let moved: Vec<&'a str> = order.iter().map(|&i| groups[i]).collect();
            let pins: Vec<bool> = order.iter().map(|&i| pinned[i]).collect();
            assert_eq!(
                strip_order(&pins, &moved),
                (0..moved.len()).collect::<Vec<_>>(),
                "groups must stay contiguous: {moved:?}"
            );
            moved
        }
        let none = [false; 4];
        assert_eq!(move_order(&none[..2], &["a", "b"], 0, -1), None);
        assert_eq!(move_order(&none[..2], &["a", "b"], 1, 1), None);
        assert_eq!(move_order(&none[..2], &["a", "b"], 0, 0), None);
        assert_eq!(apply(&none, &["", "a", "a", ""], 0, 1), ["a", "a", "", ""]);
        assert_eq!(apply(&none, &["", "a", "a", ""], 1, -1), ["a", "a", "", ""]);
        assert_eq!(
            apply(&none, &["a", "a", "b", "b"], 1, 1),
            ["b", "b", "a", "a"]
        );
        // The first unpinned tab cannot move left into the pins, nor a pin right out.
        let pins = [true, true, false, false];
        assert_eq!(move_order(&pins, &["", "", "a", ""], 2, -1), None);
        assert_eq!(move_order(&pins, &["", "", "a", ""], 1, 1), None);
        assert_eq!(
            move_order(&pins, &["", "", "a", ""], 1, -1),
            Some(vec![1, 0, 2, 3])
        );
    }

    #[test]
    fn a_dropped_tab_takes_the_targets_pin_and_group() {
        let mut t = tabs(&["*", "", "g", "g"]);
        let mut active = 1;
        // Tab 1 dropped on pinned tab 0 becomes pinned.
        assert!(drop_onto(&mut t, &mut active, 1, 0));
        assert!(t.iter().find(|x| x.key == 1).unwrap().pinned);
        assert_eq!(t[active].key, 1);
        // Pinned tab 0 dropped on grouped tab 3 joins the group, unpinned.
        let to = t.iter().position(|x| x.key == 3).unwrap();
        assert!(drop_onto(&mut t, &mut active, 0, to));
        let moved = t.iter().find(|x| x.key == 0).unwrap();
        assert!(!moved.pinned);
        assert_eq!(moved.group, "g");
        assert_eq!(keys(&t), [1, 2, 3, 0]);
        assert!(!drop_onto(&mut t, &mut active, 0, 3), "onto itself");
    }

    #[test]
    fn pinning_leaves_the_group_and_moves_first() {
        let mut t = tabs(&["", "g", "g"]);
        let mut active = 2;
        pin(&mut t, &mut active, 2, true);
        assert_eq!(keys(&t), [2, 0, 1]);
        assert_eq!(t[0].group, "");
        assert_eq!(active, 0);
        pin(&mut t, &mut active, 0, false);
        assert_eq!(keys(&t), [2, 0, 1]);
        assert!(!t[0].pinned);
    }

    #[test]
    fn new_groups_get_distinct_colours_and_unpin() {
        let mut t = tabs(&["*", "", ""]);
        let mut groups = Vec::new();
        let mut active = 0;
        assign_group(&mut t, &mut active, &mut groups, 0, " api ");
        assign_group(&mut t, &mut active, &mut groups, 2, "auth");
        assert_eq!(groups.len(), 2);
        assert_ne!(groups[0].color, groups[1].color);
        let api = t.iter().find(|x| x.key == 0).unwrap();
        assert!(!api.pinned);
        assert_eq!(api.group, "api");
        // Ungrouping the last tab drops the group's look.
        let ix = t.iter().position(|x| x.key == 2).unwrap();
        assign_group(&mut t, &mut active, &mut groups, ix, "");
        assert_eq!(
            groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
            ["api"]
        );
    }

    #[test]
    fn renaming_into_an_existing_group_merges() {
        let mut t = tabs(&["a", "", "b"]);
        let mut active = 0;
        let mut groups = Vec::new();
        sync_groups(&t, &mut groups);
        rename_group(&mut t, &mut active, &mut groups, "b", "a");
        assert_eq!(keys(&t), [0, 2, 1]);
        assert_eq!(groups.len(), 1);
        rename_group(&mut t, &mut active, &mut groups, "a", "z");
        assert_eq!(groups[0].name, "z");
        assert!(
            t.iter()
                .filter(|x| !x.group.is_empty())
                .all(|x| x.group == "z")
        );
    }

    #[test]
    fn close_others_and_right_spare_pinned_tabs() {
        let t = tabs(&["*", "", "g", "g", ""]);
        assert_eq!(close_keys(&t, 1, Close::Others), [2, 3, 4]);
        assert_eq!(close_keys(&t, 2, Close::Right), [3, 4]);
        assert_eq!(close_keys(&t, 0, Close::Group("g".into())), [2, 3]);
    }

    #[test]
    fn names_are_made_unique() {
        let taken = ["Login", "Login (2)", "3"];
        let is_taken = |n: &str| taken.contains(&n);
        assert_eq!(unique_name("Login", is_taken), "Login (3)");
        assert_eq!(unique_name("3", is_taken), "3 (2)");
        assert_eq!(unique_name("Search", is_taken), "Search");
        assert_eq!(pinned_label("Short"), "Short");
        assert_eq!(pinned_label("A long tab name here"), "A long tab n…");
    }

    #[test]
    fn versioned_files_round_trip_and_newest_wins() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct F {
            version: u64,
            n: u32,
        }
        let dir = std::env::temp_dir().join(format!("kage-tab-strip-{}", std::process::id()));
        let path = dir.join("_desktop/x.json");
        let written = Mutex::new(0);
        write_json(&path, &F { version: 1, n: 2 }, 2, &written).expect("write");
        // A writer that ran late does not replace the newer snapshot.
        write_json(&path, &F { version: 1, n: 1 }, 1, &written).expect("skip");
        assert_eq!(
            read_versioned::<F>(&path, 1),
            Ok(Some(F { version: 1, n: 2 }))
        );
        assert_eq!(read_versioned::<F>(&dir.join("missing.json"), 1), Ok(None));
        assert_eq!(
            parse_versioned::<F>(br#"{"version":2,"n":1}"#, 1),
            Err("unknown version 2".into())
        );
        assert!(parse_versioned::<F>(b"{", 1).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}

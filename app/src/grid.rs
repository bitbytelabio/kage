//! A sortable table of prepared text cells, for lists the views own (held items, job rows,
//! interactions, organizer items, …).

use std::{cmp::Ordering, rc::Rc};

use gpui::{
    component::{
        ActiveTheme, Size,
        menu::PopupMenu,
        table::{Column, ColumnSort, DataTable, TableDelegate, TableState},
    },
    prelude::*,
    *,
};

use super::widgets;

pub(super) type MenuFn = Rc<dyn Fn(usize, PopupMenu, &mut Window, &mut App) -> PopupMenu>;

pub(super) struct GridRow {
    /// The caller's index of the item shown (stable across sorting).
    pub key: usize,
    pub cells: Vec<SharedString>,
    pub tone: Option<Hsla>,
    /// Columns sorted by a number rather than their text (times shown as text, …).
    pub sort_keys: Vec<(usize, i64)>,
}

impl GridRow {
    pub(super) fn new(
        key: usize,
        cells: impl IntoIterator<Item = impl Into<SharedString>>,
    ) -> Self {
        Self {
            key,
            cells: cells.into_iter().map(Into::into).collect(),
            tone: None,
            sort_keys: Vec::new(),
        }
    }

    pub(super) fn tone(mut self, tone: Option<Hsla>) -> Self {
        self.tone = tone;
        self
    }

    /// Sorts column `col` by `key` instead of its cell text.
    pub(super) fn sort_key(mut self, col: usize, key: i64) -> Self {
        self.sort_keys.push((col, key));
        self
    }

    fn key_of(&self, col: usize) -> Option<i64> {
        self.sort_keys
            .iter()
            .find_map(|&(c, k)| (c == col).then_some(k))
    }
}

pub(super) struct Grid {
    cols: Vec<(&'static str, f32)>,
    rows: Vec<GridRow>,
    sort: Option<(usize, ColumnSort)>,
    menu: Option<MenuFn>,
}

/// Numbers compare as numbers, everything else as text.
pub(super) fn compare_cells(a: &str, b: &str) -> Ordering {
    match (a.parse::<f64>(), b.parse::<f64>()) {
        (Ok(x), Ok(y)) => x.partial_cmp(&y).unwrap_or(Ordering::Equal),
        _ => a.cmp(b),
    }
}

impl Grid {
    pub(super) fn new(cols: &[(&'static str, f32)]) -> Self {
        Self {
            cols: cols.to_vec(),
            rows: Vec::new(),
            sort: None,
            menu: None,
        }
    }

    pub(super) fn menu(mut self, menu: MenuFn) -> Self {
        self.menu = Some(menu);
        self
    }

    pub(super) fn set_rows(&mut self, rows: Vec<GridRow>) {
        self.rows = rows;
        self.apply_sort();
    }

    pub(super) fn key(&self, row_ix: usize) -> Option<usize> {
        self.rows.get(row_ix).map(|r| r.key)
    }

    pub(super) fn index_of(&self, key: usize) -> Option<usize> {
        self.rows.iter().position(|r| r.key == key)
    }

    fn apply_sort(&mut self) {
        let Some((col, sort)) = self.sort else { return };
        let compare = |a: &GridRow, b: &GridRow| match (a.key_of(col), b.key_of(col)) {
            (Some(x), Some(y)) => x.cmp(&y),
            _ => compare_cells(
                a.cells.get(col).map_or("", SharedString::as_ref),
                b.cells.get(col).map_or("", SharedString::as_ref),
            ),
        };
        match sort {
            ColumnSort::Ascending => self.rows.sort_by(compare),
            ColumnSort::Descending => self.rows.sort_by(|a, b| compare(b, a)),
            ColumnSort::Default => self.rows.sort_by_key(|r| r.key),
        }
    }
}

impl TableDelegate for Grid {
    fn columns_count(&self, _: &App) -> usize {
        self.cols.len()
    }

    fn rows_count(&self, _: &App) -> usize {
        self.rows.len()
    }

    fn column(&self, col_ix: usize, _: &App) -> Column {
        let (name, width) = self.cols[col_ix];
        Column::new(name, name).width(px(width)).sortable()
    }

    fn perform_sort(
        &mut self,
        col_ix: usize,
        sort: ColumnSort,
        _: &mut Window,
        _: &mut Context<TableState<Self>>,
    ) {
        self.sort = Some((col_ix, sort));
        self.apply_sort();
    }

    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _: &mut Window,
        _: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let row = self.rows.get(row_ix);
        let text = row
            .and_then(|r| r.cells.get(col_ix).cloned())
            .unwrap_or_default();
        div()
            .w_full()
            .truncate()
            .when_some(row.and_then(|r| r.tone), |d, c| d.text_color(c))
            .child(text)
    }

    fn cell_label(&self, row_ix: usize, col_ix: usize, _: &App) -> Option<SharedString> {
        self.rows.get(row_ix)?.cells.get(col_ix).cloned()
    }

    fn context_menu(
        &mut self,
        row_ix: usize,
        menu: PopupMenu,
        window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> PopupMenu {
        match (&self.menu, self.key(row_ix)) {
            (Some(f), Some(key)) => f(key, menu, window, cx),
            _ => menu,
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
            .child("No items")
    }
}

/// A table state over `delegate`, fixed column order.
pub(super) fn state<D: TableDelegate, V: 'static>(
    delegate: D,
    window: &mut Window,
    cx: &mut Context<V>,
) -> Entity<TableState<D>> {
    cx.new(|cx| TableState::new(delegate, window, cx).col_movable(false))
}

/// The table element, rows at the density's height.
pub(super) fn table<D: TableDelegate>(state: &Entity<TableState<D>>, cx: &App) -> DataTable<D> {
    use gpui::component::Sizable as _;
    DataTable::new(state)
        .with_size(Size::Size(widgets::metrics(cx).row))
        .stripe(true)
        .bordered(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn numeric_cells_sort_as_numbers() {
        assert_eq!(compare_cells("9", "10"), Ordering::Less);
        assert_eq!(compare_cells("b", "a"), Ordering::Greater);
        let mut g = Grid::new(&[("A", 10.)]);
        g.set_rows(vec![GridRow::new(0, ["10"]), GridRow::new(1, ["9"])]);
        g.sort = Some((0, ColumnSort::Ascending));
        g.apply_sort();
        assert_eq!(g.key(0), Some(1));
        assert_eq!(g.index_of(0), Some(1));
        g.set_rows(vec![GridRow::new(5, ["3"]), GridRow::new(6, ["1"])]);
        assert_eq!(g.key(0), Some(6), "sort survives new rows");
        // Times shown as text sort by their epoch key, across days.
        g.set_rows(vec![
            GridRow::new(0, ["09:00"]).sort_key(0, 200),
            GridRow::new(1, ["23:00"]).sort_key(0, 100),
        ]);
        assert_eq!(g.key(0), Some(1));
    }
}

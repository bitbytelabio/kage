//! Every recorded exchange the app has seen, in arrival order (`#`).

use std::collections::{HashMap, HashSet};

use gpui::Context;
use kage_query::url::{host_of, hostname, path_query};

use super::live::Row;

/// Rows kept in memory; older ones are dropped first.
pub(super) const CAP: usize = 200_000;
/// Headroom past [`CAP`] before trimming back to [`CAP`] in one batch.
pub(super) const TRIM_SLACK: usize = CAP / 20;

#[derive(Default)]
pub(super) struct Traffic {
    pub rows: Vec<Row>,
    /// Row number (`Row::n`) of every row's id.
    index: HashMap<String, u64>,
    /// Distinct `host[:port]`s of every row seen since the last clear.
    hosts: HashSet<String>,
    /// Rows currently in `rows` with no response (`s == 0`).
    no_response: usize,
    next_n: u64,
    pub revision: u64,
    /// Exchanges in the project.
    pub total: u64,
    /// The `history.ls` cursor (`"{t}:{id}"`) of the rows older than the first one here;
    /// `None` when none are.
    pub older: Option<String>,
    /// Bumped by every `annotate` (which leaves `revision` alone: no row came or went).
    pub annotated: u64,
    /// The numbers of the rows the last `annotate` changed.
    pub last_annotated: Vec<u64>,
    /// What the last `annotate` wrote, for views listing rows not loaded here.
    pub last_mark: Mark,
    /// Bumped by every `remove_hosts`, `remove_ids` and `clear`.
    pub removed: u64,
    /// What the last removal dropped.
    pub last_removed: Removal,
}

/// What a `history.rm` deleted.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) enum Removal {
    #[default]
    All,
    /// Every exchange of these host names (`hostname`).
    Hosts(Vec<String>),
    Ids(Vec<String>),
}

impl Removal {
    /// Whether the removal deleted row `r`.
    pub(super) fn drops(&self, r: &Row) -> bool {
        match self {
            Removal::All => true,
            Removal::Hosts(hosts) => hosts.contains(&hostname(&r.url)),
            Removal::Ids(ids) => ids.contains(&r.id),
        }
    }
}

/// One `history.annotate` write: the ids and the fields it set (`None`: left alone).
#[derive(Clone, Debug, Default)]
pub(super) struct Mark {
    pub ids: Vec<String>,
    pub hl: Option<String>,
    pub note: Option<String>,
}

impl Traffic {
    /// Appends `batch` (newest first, as `history.ls` lists it), skipping known ids. `total`
    /// is the project's exchange count when it was read; `None` counts the rows added.
    pub(super) fn push(&mut self, batch: Vec<Row>, total: Option<u64>, cx: &mut Context<Self>) {
        let before = self.revision;
        let added = self.add(batch);
        let total = total.unwrap_or(self.total + (self.revision - before));
        let total_changed = self.total != total;
        self.total = total;
        if added || total_changed {
            cx.notify();
        }
    }

    /// The first read of a connection: keeps older loaded rows when `batch` joins on to
    /// them, and replaces everything when empty, when there is a gap, or when the exchanges
    /// before `batch` changed.
    pub(super) fn push_backlog(
        &mut self,
        batch: Vec<Row>,
        older: Option<String>,
        total: u64,
        cx: &mut Context<Self>,
    ) {
        if self.backlog(batch, older, total) != BacklogOutcome::Unchanged {
            cx.notify();
        }
    }

    fn backlog(&mut self, batch: Vec<Row>, older: Option<String>, total: u64) -> BacklogOutcome {
        // The rows older than `batch` are not read again. They stay only while the project holds
        // as many of them as before: a delete made while disconnected, or an import's older
        // rows, show in the count alone.
        let unloaded = self.total.saturating_sub(self.rows.len() as u64);
        if let Some(oldest) = batch.last()
            && let Some(&overlap_n) = self.index.get(&oldest.id)
            && let Ok(k) = self.rows.binary_search_by_key(&overlap_n, |r| r.n)
            && total.checked_sub(batch.len() as u64) == Some(unloaded + k as u64)
        {
            let mut chrono: Vec<Row> = batch.into_iter().rev().collect();
            let existing_tail = &self.rows[k..];
            let tail_len = existing_tail.len();
            if tail_len <= chrono.len()
                && existing_tail
                    .iter()
                    .zip(&chrono)
                    .all(|(a, b)| same_row(a, b))
            {
                let mut changed = false;
                if k == 0 && self.older != older {
                    self.older = older;
                    changed = true;
                }
                let mut added = 0u64;
                for row in chrono.drain(tail_len..) {
                    if self.push_row(row) {
                        added += 1;
                    }
                }
                self.trim_cap();
                if self.total != total {
                    self.total = total;
                    changed = true;
                }
                return if added > 0 {
                    BacklogOutcome::Appended
                } else if changed {
                    BacklogOutcome::Joined
                } else {
                    BacklogOutcome::Unchanged
                };
            }
            let before = self.revision;
            self.rows.truncate(k);
            self.rebuild_indexes();
            self.next_n = self.rows.last().map_or_else(
                || total.max(chrono.len() as u64) - chrono.len() as u64,
                |r| r.n,
            );
            let mut added = 0u64;
            for row in chrono {
                if self.push_row(row) {
                    added += 1;
                }
            }
            self.trim_cap();
            if k == 0 {
                self.older = older;
            }
            self.total = total;
            // Force a full refilter (`Shown::appended` sees a non-append revision jump)
            // without emitting `Removal::All`.
            self.revision = before + added + 1;
            return BacklogOutcome::Joined;
        }
        self.rows.clear();
        self.index.clear();
        self.hosts.clear();
        self.no_response = 0;
        self.next_n = total.max(batch.len() as u64) - batch.len() as u64;
        self.older = older;
        self.total = total;
        self.add(batch);
        // Force a full refilter (`Shown::appended` sees a non-append revision jump)
        // without emitting `Removal::All`.
        self.revision += 1;
        BacklogOutcome::Replaced
    }

    /// Inserts `page` (newest first), the rows before cursor `cursor`, in front; `next` is
    /// the cursor after it. A cursor that is no longer `older` (a clear, a newer call) is
    /// ignored. Returns the rows added.
    pub(super) fn prepend(
        &mut self,
        cursor: &str,
        page: Vec<Row>,
        next: Option<String>,
        cx: &mut Context<Self>,
    ) -> usize {
        let k = self.insert_older(cursor, page, next);
        if k > 0 {
            cx.notify();
        }
        k
    }

    fn insert_older(&mut self, cursor: &str, page: Vec<Row>, next: Option<String>) -> usize {
        if self.older.as_deref() != Some(cursor) {
            return 0;
        }
        let room = CAP.saturating_sub(self.rows.len());
        let mut accepted: Vec<Row> = Vec::with_capacity(page.len().min(room));
        let mut capped = false;
        for row in page {
            if self.index.contains_key(&row.id) || accepted.iter().any(|r| r.id == row.id) {
                continue;
            }
            if accepted.len() == room {
                capped = true;
                break;
            }
            accepted.push(row);
        }
        self.older = if capped {
            accepted
                .last()
                .map(|r| format!("{}:{}", r.t, r.id))
                .or_else(|| self.older.take())
        } else {
            next
        };
        let k = accepted.len() as u64;
        if k == 0 {
            return 0;
        }
        let mut first_n = self.rows.first().map_or(self.next_n + 1, |r| r.n);
        if first_n <= k {
            let shift = k + 1 - first_n;
            for row in &mut self.rows {
                row.n += shift;
            }
            for n in self.index.values_mut() {
                *n += shift;
            }
            self.next_n += shift;
            first_n += shift;
        }
        for (i, row) in accepted.iter_mut().enumerate() {
            row.n = first_n - 1 - i as u64;
            self.index.insert(row.id.clone(), row.n);
            if !self.hosts.contains(host_of(&row.url)) {
                self.hosts.insert(host_of(&row.url).to_owned());
            }
            self.no_response += usize::from(row.s == 0);
        }
        accepted.reverse();
        self.rows.splice(0..0, accepted);
        self.revision += k;
        k as usize
    }

    fn push_row(&mut self, mut row: Row) -> bool {
        if self.index.contains_key(&row.id) {
            return false;
        }
        self.next_n += 1;
        row.n = self.next_n;
        self.index.insert(row.id.clone(), row.n);
        if !self.hosts.contains(host_of(&row.url)) {
            self.hosts.insert(host_of(&row.url).to_owned());
        }
        self.no_response += usize::from(row.s == 0);
        self.rows.push(row);
        self.revision += 1;
        true
    }

    fn trim_cap(&mut self) {
        if self.rows.len() > CAP + TRIM_SLACK {
            let excess = self.rows.len() - CAP;
            for row in self.rows.drain(..excess) {
                self.index.remove(&row.id);
                self.no_response -= usize::from(row.s == 0);
            }
            self.older = self.rows.first().map(|r| format!("{}:{}", r.t, r.id));
        }
    }

    fn rebuild_indexes(&mut self) {
        self.index.clear();
        self.hosts.clear();
        self.no_response = 0;
        for row in &self.rows {
            self.index.insert(row.id.clone(), row.n);
            if !self.hosts.contains(host_of(&row.url)) {
                self.hosts.insert(host_of(&row.url).to_owned());
            }
            self.no_response += usize::from(row.s == 0);
        }
    }

    fn add(&mut self, batch: Vec<Row>) -> bool {
        let before = self.revision;
        for row in batch.into_iter().rev() {
            self.push_row(row);
        }
        self.trim_cap();
        self.revision != before
    }

    pub(super) fn clear(&mut self, cx: &mut Context<Self>) {
        self.rows.clear();
        self.index.clear();
        self.hosts.clear();
        self.no_response = 0;
        self.next_n = 0;
        self.total = 0;
        self.older = None;
        self.revision += 1;
        self.removed += 1;
        self.last_removed = Removal::All;
        cx.notify();
    }

    /// Sets the highlight (`hl`) and/or the note of the rows with these ids, as
    /// `history.annotate` stored them.
    pub(super) fn annotate(
        &mut self,
        ids: &[String],
        hl: Option<&str>,
        note: Option<&str>,
        cx: &mut Context<Self>,
    ) {
        self.mark(ids, hl, note);
        cx.notify();
    }

    fn mark(&mut self, ids: &[String], hl: Option<&str>, note: Option<&str>) {
        let mut changed = Vec::new();
        for id in ids {
            let Some(&n) = self.index.get(id) else {
                continue;
            };
            let Ok(at) = self.rows.binary_search_by_key(&n, |r| r.n) else {
                continue;
            };
            let row = &mut self.rows[at];
            if let Some(hl) = hl {
                hl.clone_into(&mut row.hl);
            }
            if let Some(note) = note {
                note.clone_into(&mut row.note);
            }
            changed.push(n);
        }
        self.annotated += 1;
        self.last_annotated = changed;
        self.last_mark = Mark {
            ids: ids.to_vec(),
            hl: hl.map(str::to_owned),
            note: note.map(str::to_owned),
        };
    }

    /// Drops the rows `history.rm` deleted.
    pub(super) fn remove(&mut self, removal: Removal, cx: &mut Context<Self>) {
        match &removal {
            Removal::All => return self.clear(cx),
            Removal::Hosts(hosts) => self.drop_hosts(hosts),
            Removal::Ids(ids) => self.drop_ids(ids),
        }
        self.removed += 1;
        self.last_removed = removal;
        cx.notify();
    }

    fn drop_hosts(&mut self, hosts: &[String]) {
        self.drop_where(|r| hosts.contains(&hostname(&r.url)));
    }

    fn drop_ids(&mut self, ids: &[String]) {
        if ids.len() > 16 {
            let ids: HashSet<&str> = ids.iter().map(String::as_str).collect();
            self.drop_where(|r| ids.contains(r.id.as_str()));
        } else {
            self.drop_where(|r| ids.contains(&r.id));
        }
    }

    /// Survivors keep their numbers: views holding numbers (a frozen Logger) still name the
    /// same exchanges.
    fn drop_where(&mut self, gone: impl Fn(&Row) -> bool) {
        let before = self.rows.len();
        self.rows.retain(|r| !gone(r));
        let removed = before - self.rows.len();
        if removed == 0 {
            return;
        }
        self.total = self.total.saturating_sub(removed as u64);
        self.rebuild_indexes();
        self.revision += 1;
    }

    /// Distinct `host[:port]`s seen since the last clear, sorted.
    pub(super) fn hosts(&self) -> Vec<&str> {
        let mut hosts: Vec<&str> = self.hosts.iter().map(String::as_str).collect();
        hosts.sort_unstable();
        hosts
    }

    /// The row numbered `n` (numbers ascend; a host delete leaves gaps).
    pub(super) fn get(&self, n: u64) -> Option<&Row> {
        let at = self.rows.binary_search_by_key(&n, |r| r.n).ok()?;
        Some(&self.rows[at])
    }

    pub(super) fn find(&self, id: &str) -> Option<&Row> {
        self.index.get(id).and_then(|&n| self.get(n))
    }

    /// Distinct hosts seen since the last clear.
    pub(super) fn host_count(&self) -> usize {
        self.hosts.len()
    }

    /// Rows currently in memory with no response (`s == 0`).
    pub(super) fn no_response_count(&self) -> usize {
        self.no_response
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BacklogOutcome {
    Unchanged,
    Appended,
    Joined,
    Replaced,
}

/// Compares two rows ignoring their local arrival number (`Row::n`).
fn same_row(a: &Row, b: &Row) -> bool {
    a.id == b.id
        && a.t == b.t
        && a.m == b.m
        && a.url == b.url
        && a.s == b.s
        && a.ct == b.ct
        && a.len == b.len
        && a.o == b.o
        && a.tag == b.tag
        && a.parent == b.parent
        && a.hl == b.hl
        && a.note == b.note
        && a.edited == b.edited
        && a.dropped == b.dropped
        && a.original_only == b.original_only
        && a.masked == b.masked
        && a.proto == b.proto
        && a.ip == b.ip
}

/// Whether the request has parameters: a query, or a `POST`/`PUT`/`PATCH` body.
pub(super) fn has_params(row: &Row) -> bool {
    !path_query(&row.url).1.is_empty()
        || ["POST", "PUT", "PATCH"]
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&row.m))
}

/// `Proxy`, `Repeater`, … from an origin.
pub(super) fn tool_name(origin: &str) -> String {
    let mut chars = origin.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str) -> Row {
        Row {
            id: id.into(),
            ..Row::default()
        }
    }

    #[test]
    fn dedups_numbers_in_arrival_order_and_caps() {
        let mut t = Traffic::default();
        assert!(t.add(vec![row("c"), row("b"), row("a")]));
        assert!(!t.add(vec![row("c"), row("b"), row("a")]));
        assert!(t.add(vec![row("d"), row("c")]));
        let ids: Vec<(&str, u64)> = t.rows.iter().map(|r| (r.id.as_str(), r.n)).collect();
        assert_eq!(ids, [("a", 1), ("b", 2), ("c", 3), ("d", 4)]);
        assert_eq!(t.get(3).map(|r| r.id.as_str()), Some("c"));
        assert_eq!(t.find("b").map(|r| r.n), Some(2));
        let many: Vec<Row> = (0..CAP).map(|i| row(&format!("x{i}"))).collect();
        t.add(many);
        assert_eq!(t.rows.len(), CAP + 4);
        assert!(t.find("a").is_some(), "within trim slack, nothing evicted");
        let slack: Vec<Row> = (0..TRIM_SLACK - 3)
            .rev()
            .map(|i| row(&format!("y{i}")))
            .collect();
        t.add(slack);
        let total = CAP as u64 + 4 + (TRIM_SLACK - 3) as u64;
        assert_eq!(t.rows.len(), CAP);
        assert_eq!(t.no_response_count(), CAP);
        assert!(t.get(1).is_none());
        assert_eq!(
            t.get(total - CAP as u64 + 1).map(|r| r.n),
            Some(total - CAP as u64 + 1)
        );
        assert!(t.find("a").is_none(), "evicted rows are not found");
        assert_eq!(t.find("x0").map(|r| r.n), Some(CAP as u64 + 4));
        assert_eq!(t.find("y0").map(|r| r.n), Some(CAP as u64 + 5));
        // A dropped id is new again.
        assert!(t.add(vec![row("a")]));
        assert_eq!(t.find("a").map(|r| r.n), Some(total + 1));
        assert_eq!(t.no_response_count(), CAP + 1);
    }

    #[test]
    fn annotate_does_not_bump_revision() {
        let mut t = Traffic::default();
        t.add(vec![row("b"), row("a")]);
        let revision = t.revision;
        t.mark(&["b".into(), "gone".into()], Some("red"), None);
        assert_eq!(t.revision, revision, "no row came or went");
        assert_eq!(t.annotated, 1);
        assert_eq!(t.last_annotated, [2]);
        assert_eq!(t.find("b").map(|r| r.hl.as_str()), Some("red"));
        t.mark(&["a".into()], None, Some("n"));
        assert_eq!(t.annotated, 2);
        assert_eq!(t.last_annotated, [1]);
        assert_eq!(t.find("a").map(|r| r.note.as_str()), Some("n"));
        assert_eq!(t.find("a").map(|r| r.hl.as_str()), Some(""));
    }

    fn timed(id: &str, t: i64) -> Row {
        Row {
            id: id.into(),
            t,
            ..Row::default()
        }
    }

    /// Rows `from..to` (ids `r{i}`, `t = i`), newest first.
    fn page(from: i64, to: i64) -> Vec<Row> {
        (from..to)
            .rev()
            .map(|i| timed(&format!("r{i}"), i))
            .collect()
    }

    fn contiguous(t: &Traffic) {
        let first = t.rows[0].n;
        for (i, row) in t.rows.iter().enumerate() {
            assert_eq!(row.n, first + i as u64);
            assert_eq!(t.get(row.n).map(|r| r.id.as_str()), Some(row.id.as_str()));
            assert_eq!(
                t.find(&row.id).map(|r| r.n),
                Some(row.n),
                "the id index follows"
            );
        }
    }

    #[test]
    fn backlog_numbers_from_the_project_total() {
        let mut t = Traffic::default();
        t.backlog(page(1000, 6000), Some("1000:r1000".into()), 6000);
        assert_eq!(t.rows.len(), 5000);
        assert_eq!(t.rows.first().map(|r| r.n), Some(1001));
        assert_eq!(t.rows.last().map(|r| r.n), Some(6000));
        assert_eq!(t.total, 6000);
        assert_eq!(t.older.as_deref(), Some("1000:r1000"));
        contiguous(&t);
    }

    #[test]
    fn backlog_replaces_stale_rows_updates_older_and_bumps_revision() {
        let mut t = Traffic::default();
        t.backlog(page(10, 15), Some("10:r10".into()), 15);
        let rev_before = t.revision;
        let removed_before = t.removed;

        // Reconnect / RefreshLive / .kpack import: r12 was deleted on daemon, r5..r10 were
        // imported, and total/older changed.
        let mut fresh = page(13, 16);
        fresh.push(timed("r11", 11));
        fresh.extend(page(5, 11));
        t.backlog(fresh, Some("5:r5".into()), 25);

        assert_eq!(
            t.removed, removed_before,
            "backlog must not emit Removal::All"
        );
        assert!(t.find("r12").is_none(), "deleted daemon row must not stay");
        assert_eq!(t.older.as_deref(), Some("5:r5"));
        assert_eq!(t.total, 25);
        // Chronological order: older imported rows come BEFORE newer rows, never at the tail.
        let ids: Vec<&str> = t.rows.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r13", "r14", "r15"
            ]
        );
        contiguous(&t);
        assert_eq!(t.rows.last().map(|r| r.n), Some(25));
        // Revision jumped by more than newly appended count so `Shown::appended` triggers full refilter.
        assert!(t.revision > rev_before + t.rows.len() as u64);

        // Even an empty backlog clears existing rows and bumps revision.
        let rev_nonempty = t.revision;
        t.backlog(Vec::new(), None, 0);
        assert!(t.rows.is_empty());
        assert!(t.hosts().is_empty());
        assert!(t.older.is_none());
        assert_eq!(t.total, 0);
        assert!(t.revision > rev_nonempty);
    }

    #[test]
    fn backlog_keeps_older_rows_when_joining_and_replaces_on_gap() {
        let mut t = Traffic::default();
        assert_eq!(
            t.backlog(page(0, 10), Some("0:r0".into()), 10),
            BacklogOutcome::Replaced
        );
        let rev0 = t.revision;
        let n_r4 = t.find("r4").unwrap().n;

        // Reconnect with only new rows appended past the overlap: older rows and numbers stay.
        assert_eq!(
            t.backlog(page(5, 12), Some("5:r5".into()), 12),
            BacklogOutcome::Appended
        );
        assert_eq!(t.rows.len(), 12);
        assert_eq!(t.older.as_deref(), Some("0:r0"));
        assert_eq!(t.find("r4").unwrap().n, n_r4);
        assert_eq!(t.revision, rev0 + 2);
        contiguous(&t);

        // Identical reconnect reports unchanged and leaves revision alone.
        let rev1 = t.revision;
        assert_eq!(
            t.backlog(page(5, 12), Some("5:r5".into()), 12),
            BacklogOutcome::Unchanged
        );
        assert_eq!(t.revision, rev1);

        // Reconnect where a row in the overlap was deleted and a new row arrived: older rows stay,
        // deleted row is dropped, and revision jumps past new tail length to force a refilter.
        let mut deleted = page(8, 13);
        deleted.extend(page(5, 7));
        assert_eq!(
            t.backlog(deleted, Some("5:r5".into()), 12),
            BacklogOutcome::Joined
        );
        assert_eq!(t.older.as_deref(), Some("0:r0"));
        assert_eq!(t.find("r4").unwrap().n, n_r4);
        assert!(t.find("r7").is_none());
        assert!(t.find("r12").is_some());
        assert!(t.revision > rev1 + 2);
        contiguous(&t);

        // Reconnect where a row in the overlap was mutated: older rows stay and mutation lands.
        let mut mutated = page(5, 13);
        mutated.retain(|r| r.id != "r7");
        if let Some(r6) = mutated.iter_mut().find(|r| r.id == "r6") {
            r6.note = "updated".into();
        }
        assert_eq!(
            t.backlog(mutated, Some("5:r5".into()), 12),
            BacklogOutcome::Joined
        );
        assert_eq!(t.find("r6").unwrap().note, "updated");
        assert_eq!(t.find("r4").unwrap().n, n_r4);

        // Gap (oldest row of the backlog is not loaded): replaces and updates the older cursor.
        assert_eq!(
            t.backlog(page(20, 25), Some("20:r20".into()), 25),
            BacklogOutcome::Replaced
        );
        assert_eq!(t.rows.len(), 5);
        assert_eq!(t.older.as_deref(), Some("20:r20"));
        assert!(t.find("r4").is_none());
        assert_eq!(t.rows.last().map(|r| r.n), Some(25));
        contiguous(&t);
    }

    #[test]
    fn backlog_replaces_when_older_exchanges_changed() {
        // Everything is loaded; the newest five rows are read again.
        let loaded = || {
            let mut t = Traffic::default();
            t.backlog(page(0, 10), None, 10);
            t
        };
        // r0 was deleted while disconnected: it must not stay listed.
        let mut t = loaded();
        assert_eq!(
            t.backlog(page(5, 10), Some("5:r5".into()), 9),
            BacklogOutcome::Replaced
        );
        assert!(t.find("r0").is_none());
        assert_eq!(t.older.as_deref(), Some("5:r5"));
        // An import added two exchanges older than those read: "Load older" must reach them.
        let mut t = loaded();
        assert_eq!(
            t.backlog(page(5, 10), Some("5:r5".into()), 12),
            BacklogOutcome::Replaced
        );
        assert_eq!(t.older.as_deref(), Some("5:r5"));
        assert_eq!(t.total, 12);
    }

    #[test]
    fn prepend_ignores_stale_cursors() {
        let mut t = Traffic::default();
        t.backlog(page(10, 20), Some("10:r10".into()), 20);
        let revision = t.revision;
        assert_eq!(t.insert_older("5:r5", page(0, 10), None), 0);
        assert_eq!(t.revision, revision);
        assert_eq!(t.older.as_deref(), Some("10:r10"));
    }

    #[test]
    fn prepend_keeps_numbers_contiguous() {
        let mut t = Traffic::default();
        t.backlog(page(10, 20), Some("10:r10".into()), 20);
        assert_eq!(
            t.insert_older("10:r10", page(5, 10), Some("5:r5".into())),
            5
        );
        assert_eq!(t.rows[0].n, 6);
        assert_eq!(t.rows[0].id, "r5");
        assert_eq!(t.older.as_deref(), Some("5:r5"));
        contiguous(&t);
        // The total undercounts (rows arrived meanwhile): numbers shift up to make room.
        let mut t = Traffic::default();
        t.backlog(page(10, 20), Some("10:r10".into()), 3);
        assert_eq!(t.rows[0].n, 1);
        assert_eq!(t.insert_older("10:r10", page(0, 10), None), 10);
        assert_eq!(t.rows[0].n, 1);
        assert_eq!(t.rows[0].id, "r0");
        assert_eq!(t.get(20).map(|r| r.id.as_str()), Some("r19"));
        assert!(t.older.is_none());
        contiguous(&t);
        // New rows keep numbering after the shifted ones.
        t.add(vec![timed("r20", 20)]);
        assert_eq!(t.rows.last().map(|r| r.n), Some(21));
        contiguous(&t);
    }

    #[test]
    fn cap_eviction_remembers_the_older_cursor() {
        let mut t = Traffic::default();
        t.backlog(Vec::new(), None, 0);
        let limit = (CAP + TRIM_SLACK) as i64;
        t.add(page(0, limit));
        assert_eq!(t.rows.len(), CAP + TRIM_SLACK);
        assert!(t.older.is_none(), "at slack limit, nothing evicted");
        t.add(page(limit, limit + 1));
        assert_eq!(t.rows.len(), CAP);
        let first = TRIM_SLACK + 1;
        assert_eq!(t.older, Some(format!("{first}:r{first}")));
    }

    #[test]
    fn no_response_count_tracks_mutations() {
        let mut t = Traffic::default();
        let with_status = |id: &str, url: &str, s: i32| Row {
            id: id.into(),
            url: url.into(),
            s,
            ..Row::default()
        };
        t.backlog(
            vec![
                with_status("c", "http://b.test/", 0),
                with_status("b", "http://a.test/", 200),
            ],
            Some("1:a".into()),
            2,
        );
        assert_eq!(t.no_response_count(), 1);
        t.insert_older("1:a", vec![with_status("a", "http://a.test/", 0)], None);
        assert_eq!(t.no_response_count(), 2);
        t.add(vec![
            with_status("e", "http://c.test/", 0),
            with_status("d", "http://c.test/", 404),
        ]);
        assert_eq!(t.no_response_count(), 3);
        t.drop_hosts(&["a.test".into()]);
        assert_eq!(t.no_response_count(), 2);
        t.drop_ids(&["c".into()]);
        assert_eq!(t.no_response_count(), 1);
    }

    #[test]
    fn tool_names_and_params() {
        assert_eq!(tool_name("repeater"), "Repeater");
        let post = Row {
            m: "post".into(),
            url: "http://a.test/".into(),
            ..Row::default()
        };
        assert!(has_params(&post));
        let get = Row {
            m: "GET".into(),
            url: "http://a.test/?".into(),
            ..Row::default()
        };
        assert!(!has_params(&get));
    }

    fn at(id: &str, url: &str) -> Row {
        Row {
            id: id.into(),
            url: url.into(),
            ..Row::default()
        }
    }

    #[test]
    fn remove_hosts_keeps_numbers() {
        let mut t = Traffic::default();
        t.backlog(
            vec![
                at("e", "http://b.test/"),
                at("d", "http://A.test:8080/x"),
                at("c", "http://b.test/"),
                at("b", "https://a.test/"),
                at("a", "http://b.test/"),
            ],
            None,
            10,
        );
        assert_eq!(t.rows[0].n, 6);
        t.drop_hosts(&["a.test".into()]);
        let ids: Vec<(&str, u64)> = t.rows.iter().map(|r| (r.id.as_str(), r.n)).collect();
        assert_eq!(ids, [("a", 6), ("c", 8), ("e", 10)]);
        assert_eq!(t.get(8).map(|r| r.id.as_str()), Some("c"));
        assert_eq!(t.get(10).map(|r| r.id.as_str()), Some("e"));
        assert!(t.get(7).is_none(), "a deleted row's number names nothing");
        assert_eq!(t.hosts(), ["b.test"]);
        assert_eq!(t.total, 8);
        // Removed ids are new again; numbering continues after the last number given.
        assert!(t.add(vec![at("b", "https://a.test/")]));
        assert_eq!(t.rows.last().map(|r| r.n), Some(11));
        t.drop_hosts(&["a.test".into(), "b.test".into()]);
        assert!(t.rows.is_empty());
        t.add(vec![at("f", "http://c.test/")]);
        assert_eq!(t.rows[0].n, 12);
        t.add(vec![at("g", "http://c.test/"), at("h", "http://d.test/")]);
        t.drop_ids(&["f".into(), "h".into(), "missing".into()]);
        let ids: Vec<(&str, u64)> = t.rows.iter().map(|r| (r.id.as_str(), r.n)).collect();
        assert_eq!(
            ids,
            [("g", 14)],
            "ids drop exactly those rows, numbers kept"
        );
        assert_eq!(t.hosts(), ["c.test"]);
        assert!(Removal::Ids(vec!["g".into()]).drops(&t.rows[0]));
        assert!(!Removal::Hosts(vec!["d.test".into()]).drops(&t.rows[0]));
    }

    #[test]
    fn backlog_overlap_mismatch_at_start_keeps_total_numbering() {
        let row = |i: u32, s: i32| Row {
            id: format!("r{i}"),
            url: "http://a.test/".into(),
            s,
            ..Row::default()
        };
        let mut t = Traffic::default();
        let initial: Vec<Row> = (1..=5).rev().map(|i| row(i, 200)).collect();
        t.backlog(initial, Some("10:r0".into()), 100);
        assert_eq!(
            t.rows.iter().map(|r| r.n).collect::<Vec<_>>(),
            [96, 97, 98, 99, 100]
        );

        // Overlap starts at k == 0 ("r1"), but "r3" changed status.
        let updated: Vec<Row> = (1..=5)
            .rev()
            .map(|i| row(i, if i == 3 { 500 } else { 200 }))
            .collect();
        let outcome = t.backlog(updated, Some("10:r0".into()), 100);
        assert_eq!(outcome, BacklogOutcome::Joined);
        assert_eq!(
            t.rows.iter().map(|r| r.n).collect::<Vec<_>>(),
            [96, 97, 98, 99, 100]
        );
        assert_eq!(t.rows[2].s, 500);
        assert_eq!(t.older.as_deref(), Some("10:r0"));
    }
}

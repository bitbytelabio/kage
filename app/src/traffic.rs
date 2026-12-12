//! Every recorded exchange the app has seen, in arrival order (`#`).

use std::collections::HashSet;

use gpui::Context;

use super::live::Row;

/// Rows kept in memory; older ones are dropped first.
pub(super) const CAP: usize = 200_000;

#[derive(Default)]
pub(super) struct Traffic {
    pub rows: Vec<Row>,
    seen: HashSet<String>,
    /// Distinct `host[:port]`s of every row seen since the last clear.
    hosts: HashSet<String>,
    next_n: u64,
    pub revision: u64,
    /// Exchanges in the project.
    pub total: u64,
    /// The `history.ls` cursor (`"{t}:{id}"`) of the rows older than the first one here;
    /// `None` when none are.
    pub older: Option<String>,
}

impl Traffic {
    /// Appends `batch` (newest first, as `history.ls` lists it), skipping known ids.
    pub(super) fn push(&mut self, batch: Vec<Row>, total: u64, cx: &mut Context<Self>) {
        let total_changed = self.total != total;
        self.total = total;
        if self.add(batch) || total_changed {
            cx.notify();
        }
    }

    /// The first read of a connection: numbers rows so that the newest is `total`.
    pub(super) fn push_backlog(
        &mut self,
        batch: Vec<Row>,
        older: Option<String>,
        total: u64,
        cx: &mut Context<Self>,
    ) {
        self.backlog(batch, older, total);
        cx.notify();
    }

    fn backlog(&mut self, batch: Vec<Row>, older: Option<String>, total: u64) {
        if self.rows.is_empty() {
            self.next_n = total.max(batch.len() as u64) - batch.len() as u64;
            self.add(batch);
            self.older = older;
        } else {
            // A reconnect to the same project: the rows here stay as numbered.
            self.add(batch);
        }
        self.total = total;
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
            if self.seen.contains(&row.id) || accepted.iter().any(|r| r.id == row.id) {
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
            self.next_n += shift;
            first_n += shift;
        }
        for (i, row) in accepted.iter_mut().enumerate() {
            row.n = first_n - 1 - i as u64;
            self.seen.insert(row.id.clone());
            if !self.hosts.contains(host_of(&row.url)) {
                self.hosts.insert(host_of(&row.url).to_owned());
            }
        }
        accepted.reverse();
        self.rows.splice(0..0, accepted);
        self.revision += k;
        k as usize
    }

    fn add(&mut self, batch: Vec<Row>) -> bool {
        let before = self.revision;
        for mut row in batch.into_iter().rev() {
            if !self.seen.insert(row.id.clone()) {
                continue;
            }
            self.next_n += 1;
            row.n = self.next_n;
            if !self.hosts.contains(host_of(&row.url)) {
                self.hosts.insert(host_of(&row.url).to_owned());
            }
            self.rows.push(row);
            self.revision += 1;
        }
        if self.rows.len() > CAP {
            let excess = self.rows.len() - CAP;
            for row in self.rows.drain(..excess) {
                self.seen.remove(&row.id);
            }
            self.older = self.rows.first().map(|r| format!("{}:{}", r.t, r.id));
        }
        self.revision != before
    }

    pub(super) fn clear(&mut self, cx: &mut Context<Self>) {
        self.rows.clear();
        self.seen.clear();
        self.hosts.clear();
        self.next_n = 0;
        self.total = 0;
        self.older = None;
        self.revision += 1;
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
        let ids: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let marked = self.rows.iter_mut().filter(|r| ids.contains(r.id.as_str()));
        for row in marked {
            if let Some(hl) = hl {
                hl.clone_into(&mut row.hl);
            }
            if let Some(note) = note {
                note.clone_into(&mut row.note);
            }
        }
        self.revision += 1;
        cx.notify();
    }

    /// Drops the rows of these host names (`hostname`), after `history.rm` deleted them.
    pub(super) fn remove_hosts(&mut self, hosts: &[String], cx: &mut Context<Self>) {
        self.drop_hosts(hosts);
        cx.notify();
    }

    /// Survivors keep their numbers: views holding numbers (a frozen Logger) still name the
    /// same exchanges.
    fn drop_hosts(&mut self, hosts: &[String]) {
        let before = self.rows.len();
        self.rows.retain(|r| !hosts.contains(&hostname(&r.url)));
        let removed = before - self.rows.len();
        if removed == 0 {
            return;
        }
        self.total = self.total.saturating_sub(removed as u64);
        self.seen.clear();
        self.hosts.clear();
        for row in &self.rows {
            self.seen.insert(row.id.clone());
            if !self.hosts.contains(host_of(&row.url)) {
                self.hosts.insert(host_of(&row.url).to_owned());
            }
        }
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
        self.rows.iter().rev().find(|r| r.id == id)
    }

    /// Distinct hosts seen since the last clear.
    pub(super) fn host_count(&self) -> usize {
        self.hosts.len()
    }
}

/// `host[:port]` of an absolute URL.
pub(super) fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    &rest[..end]
}

/// The lower-case host name of `url`, without userinfo, port or IPv6 brackets.
pub(super) fn hostname(url: &str) -> String {
    let host = host_of(url);
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = match host.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or(rest, |(h, _)| h),
        None => match host.rsplit_once(':') {
            Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => host,
        },
    };
    host.to_ascii_lowercase()
}

/// Whether the request has parameters: a query, or a `POST`/`PUT`/`PATCH` body.
pub(super) fn has_params(row: &Row) -> bool {
    !path_query(&row.url).1.is_empty()
        || ["POST", "PUT", "PATCH"]
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&row.m))
}

/// The path (`/` when empty) and the query (without `?`) of an absolute URL.
pub(super) fn path_query(url: &str) -> (&str, &str) {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rest = &rest[rest.find(['/', '?', '#']).unwrap_or(rest.len())..];
    let rest = rest.split_once('#').map_or(rest, |(r, _)| r);
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    (if path.is_empty() { "/" } else { path }, query)
}

/// The file extension of the last path segment, `""` when it has none.
pub(super) fn extension(path: &str) -> &str {
    let last = path.rsplit('/').next().unwrap_or(path);
    last.rsplit_once('.').map_or("", |(_, ext)| ext)
}

/// Whether `hay` contains `needle` ignoring ASCII case (no allocation).
pub(super) fn contains_ci(hay: &str, needle: &str) -> bool {
    needle.is_empty()
        || hay
            .as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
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
        assert_eq!(t.rows.len(), CAP);
        assert!(t.get(1).is_none());
        assert_eq!(t.get(5).map(|r| r.n), Some(5));
        // A dropped id is new again.
        assert!(t.add(vec![row("a")]));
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
        t.add(page(0, CAP as i64 + 2));
        assert_eq!(t.rows.len(), CAP);
        assert_eq!(t.older.as_deref(), Some("2:r2"));
    }

    #[test]
    fn url_parts() {
        assert_eq!(host_of("https://a.test:8443/x/y?q=1"), "a.test:8443");
        assert_eq!(host_of("http://a.test"), "a.test");
        assert_eq!(path_query("http://a.test"), ("/", ""));
        assert_eq!(path_query("http://a.test?x=1"), ("/", "x=1"));
        assert_eq!(path_query("http://a.test/a/b.js?v=2#f"), ("/a/b.js", "v=2"));
        assert_eq!(extension("/a/b.min.js"), "js");
        assert_eq!(extension("/a.d/b"), "");
        assert_eq!(tool_name("repeater"), "Repeater");
        assert!(contains_ci("http://A.test/Login", "a.TEST/log"));
        assert!(contains_ci("x", ""));
        assert!(!contains_ci("ab", "abc"));
        assert_eq!(hostname("http://[::1]:8080/x"), "::1");
        assert_eq!(hostname("http://u@Ex.COM:80/"), "ex.com");
        assert_eq!(hostname("https://u:p@Example.org/x?y"), "example.org");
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
    }
}

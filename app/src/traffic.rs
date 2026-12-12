//! Every recorded exchange the app has seen, in arrival order (`#`).

use std::collections::HashSet;

use gpui::Context;

use super::live::Row;

/// Rows kept in memory; older ones are dropped first.
const CAP: usize = 50_000;

#[derive(Default)]
pub(super) struct Traffic {
    pub rows: Vec<Row>,
    seen: HashSet<String>,
    /// Distinct `host[:port]`s of every row seen since the last clear.
    hosts: HashSet<String>,
    next_n: u64,
    pub revision: u64,
}

impl Traffic {
    /// Appends `batch` (newest first, as `history.ls` lists it), skipping known ids.
    pub(super) fn push(&mut self, batch: Vec<Row>, cx: &mut Context<Self>) {
        if self.add(batch) {
            cx.notify();
        }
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
        }
        self.revision != before
    }

    pub(super) fn clear(&mut self, cx: &mut Context<Self>) {
        self.rows.clear();
        self.seen.clear();
        self.hosts.clear();
        self.next_n = 0;
        self.revision += 1;
        cx.notify();
    }

    /// The row numbered `n` (rows are numbered without gaps).
    pub(super) fn get(&self, n: u64) -> Option<&Row> {
        let first = self.rows.first()?.n;
        self.rows.get(usize::try_from(n.checked_sub(first)?).ok()?)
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
    }
}

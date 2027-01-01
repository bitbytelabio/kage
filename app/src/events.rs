use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// `unix` seconds in the system time zone as `format` (strftime), `—` when unset.
pub(super) fn local_time(unix: i64, format: &str) -> String {
    match jiff::Timestamp::from_second(unix) {
        Ok(t) if unix > 0 => t
            .to_zoned_datetime(jiff::tz::TimeZone::system())
            .strftime(format)
            .to_string(),
        _ => "—".into(),
    }
}

/// The issue an `issue` event announces: the id in its leading `kage://iss/<id>` handle.
pub(super) fn issue_ref(message: &str) -> Option<i64> {
    let (_, rest) = message.split_once("kage://iss/")?;
    let digits = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..digits].parse().ok()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Level {
    Info,
    Warning,
    Error,
}

pub(super) struct Event {
    pub seq: u64,
    pub at: i64,
    pub level: Level,
    /// `connection` for the app's own lines, else the daemon event kind.
    pub kind: String,
    pub message: String,
}

const MAX_EVENTS: usize = 500;

#[derive(Default)]
pub(super) struct Events {
    pub rows: VecDeque<Event>,
    pub unread: bool,
    pub open: bool,
    sequence: u64,
}

impl Events {
    pub(super) fn push(&mut self, level: Level, kind: &str, message: impl Into<String>) {
        self.push_at(level, kind, now(), message);
    }

    pub(super) fn push_at(
        &mut self,
        level: Level,
        kind: &str,
        at: i64,
        message: impl Into<String>,
    ) {
        while self.rows.len() >= MAX_EVENTS {
            self.rows.pop_front();
        }
        self.sequence += 1;
        self.rows.push_back(Event {
            seq: self.sequence,
            at,
            level,
            kind: kind.to_owned(),
            message: message.into(),
        });
        self.unread = !self.open;
    }

    pub(super) fn set_open(&mut self, open: bool) {
        self.open = open;
        if open {
            self.unread = false;
        }
    }

    pub(super) fn clear(&mut self) {
        self.rows.clear();
        self.unread = false;
    }

    pub(super) fn filtered(&self, level: Option<Level>, search: &str) -> Vec<usize> {
        let needle = search.trim();
        let lower = (!needle.is_ascii()).then(|| needle.to_lowercase());
        let matches = |hay: &str| match &lower {
            None => kage_query::url::contains_ci(hay, needle),
            Some(low) => hay.to_lowercase().contains(low.as_str()),
        };
        self.rows
            .iter()
            .enumerate()
            .filter_map(|(i, e)| {
                (level.is_none_or(|l| l == e.level)
                    && (needle.is_empty() || matches(&e.message) || matches(&e.kind)))
                .then_some(i)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_filter_and_read_marker() {
        let mut log = Events::default();
        for _ in 0..500 {
            log.push(Level::Info, "connection", "Connecting");
        }
        log.push(Level::Warning, "connection", "Connection lost");
        assert_eq!(log.rows.len(), 500);
        assert_eq!(log.rows[0].seq, 2);
        assert!(log.unread);
        log.set_open(true);
        assert!(!log.unread);
        assert_eq!(log.filtered(Some(Level::Warning), "CONN"), [499]);
        assert!(log.filtered(Some(Level::Info), "lost").is_empty());
        log.clear();
        log.push(Level::Error, "connection", "Blocked");
        assert_eq!(log.rows[0].seq, 502);
        assert!(!log.unread);
        log.push(Level::Info, "HTTP-Proxy", "started");
        assert_eq!(log.filtered(None, "http-proxy"), [1]);
        assert_eq!(log.filtered(None, "  PROXY  "), [1]);
        log.push(Level::Info, "note", "Café header");
        assert_eq!(log.filtered(None, "café"), [2]);
    }

    #[test]
    fn issue_ref_reads_the_handle() {
        assert_eq!(issue_ref("kage://iss/42 high \"T\" host=a"), Some(42));
        assert_eq!(issue_ref("no handle"), None);
        assert_eq!(issue_ref("kage://iss/x"), None);
    }
}

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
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
    pub message: String,
}

#[derive(Default)]
pub(super) struct Events {
    pub rows: VecDeque<Event>,
    pub unread: bool,
    pub open: bool,
    sequence: u64,
}

impl Events {
    pub(super) fn push(&mut self, level: Level, message: impl Into<String>) {
        if self.rows.len() == 500 {
            self.rows.pop_front();
        }
        self.sequence += 1;
        self.rows.push_back(Event {
            seq: self.sequence,
            at: now(),
            level,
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
        let needle = search.to_lowercase();
        self.rows
            .iter()
            .enumerate()
            .filter_map(|(i, e)| {
                (level.is_none_or(|l| l == e.level)
                    && (needle.is_empty() || e.message.to_lowercase().contains(&needle)))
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
            log.push(Level::Info, "Connecting");
        }
        log.push(Level::Warning, "Connection lost");
        assert_eq!(log.rows.len(), 500);
        assert_eq!(log.rows[0].seq, 2);
        assert!(log.unread);
        log.set_open(true);
        assert!(!log.unread);
        assert_eq!(log.filtered(Some(Level::Warning), "CONN"), [499]);
        assert!(log.filtered(Some(Level::Info), "lost").is_empty());
        log.clear();
        log.push(Level::Error, "Blocked");
        assert_eq!(log.rows[0].seq, 502);
        assert!(!log.unread);
    }
}

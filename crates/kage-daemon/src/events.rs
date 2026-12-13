//! The event bus: actionable events are persisted (their `seq` survives restarts) and
//! broadcast; coalesced exchange `batch` lines are broadcast only.

use std::sync::Arc;

use kage_proxy::Traffic;
use serde_json::{Value, json};
use tokio::sync::broadcast;
use tracing::warn;

use crate::util::now;

/// Buffered events per watcher before it lags (then it resumes from the store).
const BUS_CAPACITY: usize = 4096;

/// One event as watchers see it.
#[derive(Debug, Clone)]
pub(crate) struct BusEvent {
    /// `0` for unpersisted `batch` lines.
    pub seq: i64,
    pub kind: String,
    pub line: String,
    pub json: String,
    pub ts: i64,
    /// Concerns out-of-scope traffic (hidden from `scope=in` watchers).
    pub scope_out: bool,
}

pub(crate) struct EventBus {
    traffic: Arc<Traffic>,
    tx: broadcast::Sender<BusEvent>,
}

/// Kinds a `scope=in` watcher still sees when they concern out-of-scope traffic.
const SCOPE_KINDS: &[&str] = &["scope-hidden", "scope-out", "scope-edit"];

impl BusEvent {
    pub(crate) fn from_stored(e: kage_proxy::StoredEvent) -> Self {
        let scope_out = serde_json::from_str::<Value>(&e.json)
            .ok()
            .and_then(|v| v.get("scope").and_then(Value::as_str).map(|s| s == "out"))
            .unwrap_or(false);
        Self {
            seq: e.seq,
            kind: e.kind,
            line: e.line,
            json: e.json,
            ts: e.ts,
            scope_out,
        }
    }

    /// Whether a watcher with these filters gets this event.
    pub(crate) fn wanted(
        &self,
        types: &[String],
        scope_all: bool,
        exchanges: bool,
        rows: bool,
    ) -> bool {
        if self.kind == "batch" && !exchanges {
            return false;
        }
        if self.kind == "exchanges" && !rows {
            return false;
        }
        if !types.is_empty() && !types.iter().any(|t| t == &self.kind) {
            return false;
        }
        scope_all || !self.scope_out || SCOPE_KINDS.contains(&self.kind.as_str())
    }
}

impl EventBus {
    pub(crate) fn new(traffic: Arc<Traffic>) -> Self {
        let (tx, _) = broadcast::channel(BUS_CAPACITY);
        Self { traffic, tx }
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.tx.subscribe()
    }

    /// Persists and broadcasts `KAGE-EVENT <kind> <text>`; `data` is the JSON payload (its
    /// `"scope":"out"` marks out-of-scope events). Returns the sequence number.
    pub(crate) fn emit(&self, kind: &str, session: &str, text: &str, data: Value) -> i64 {
        let scope_out = data.get("scope").and_then(Value::as_str) == Some("out");
        let mut data = data;
        if let Value::Object(m) = &mut data {
            m.insert("kind".to_owned(), json!(kind));
            if !session.is_empty() {
                m.insert("session".to_owned(), json!(session));
            }
        }
        let body = data.to_string();
        let base = format!("KAGE-EVENT {kind} {text}");
        let seq = match self.traffic.append_event(kind, session, &base, &body) {
            Ok(seq) => seq,
            Err(err) => {
                warn!(err = %err, kind, "[kaged] persist event");
                0
            }
        };
        let _ = self.tx.send(BusEvent {
            seq,
            kind: kind.to_owned(),
            line: base,
            json: body,
            ts: now(),
            scope_out,
        });
        seq
    }

    /// Broadcasts unpersisted new exchange rows (`history.ls` rows, oldest first); `overflow`
    /// says some were dropped, so a watcher should re-read history.
    pub(crate) fn rows(&self, items: Vec<Value>, overflow: bool) {
        let _ = self.tx.send(BusEvent {
            seq: 0,
            kind: "exchanges".to_owned(),
            line: format!("KAGE-EVENT exchanges n={}", items.len()),
            json: json!({"items": items, "overflow": overflow}).to_string(),
            ts: now(),
            scope_out: false,
        });
    }

    /// Broadcasts an unpersisted coalesced exchange line.
    pub(crate) fn batch(&self, text: &str, data: Value) {
        let _ = self.tx.send(BusEvent {
            seq: 0,
            kind: "batch".to_owned(),
            line: format!("KAGE-EVENT batch {text}"),
            json: data.to_string(),
            ts: now(),
            scope_out: false,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(kind: &str) -> BusEvent {
        BusEvent {
            seq: 0,
            kind: kind.to_owned(),
            line: String::new(),
            json: String::new(),
            ts: 0,
            scope_out: false,
        }
    }

    #[test]
    fn exchanges_need_the_rows_flag() {
        let rows = event("exchanges");
        assert!(!rows.wanted(&[], true, true, false));
        assert!(rows.wanted(&[], true, false, true));
        assert!(
            !rows.wanted(&["job".to_owned()], true, false, true),
            "types still filter"
        );
        let batch = event("batch");
        assert!(
            !batch.wanted(&[], true, false, true),
            "rows do not bring batch lines"
        );
        assert!(event("job").wanted(&[], true, false, false));
    }
}

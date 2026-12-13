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
    /// Held from persisting an event to broadcasting it: watchers get events in `seq` order,
    /// and a subscription sees exactly the events persisted after its head.
    order: std::sync::Mutex<()>,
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
        Self {
            traffic,
            tx,
            order: std::sync::Mutex::new(()),
        }
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.tx.subscribe()
    }

    /// Subscribes and returns the newest persisted seq at that instant: every later persisted
    /// event reaches the receiver, no earlier one does.
    pub(crate) fn subscribe_from_head(&self) -> (broadcast::Receiver<BusEvent>, i64) {
        let _order = self.order.lock().unwrap_or_else(|e| e.into_inner());
        (
            self.tx.subscribe(),
            self.traffic.last_event_seq().unwrap_or(0),
        )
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
        let _order = self.order.lock().unwrap_or_else(|e| e.into_inner());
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

    fn bus(name: &str) -> (EventBus, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("kaged-bus-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let traffic =
            Traffic::open(&dir, kage_proxy::TrafficOptions::new("127.0.0.1:0")).expect("traffic");
        (EventBus::new(traffic), dir)
    }

    #[test]
    fn emit_broadcasts_in_seq_order() {
        let (b, dir) = bus("order");
        let mut rx = b.subscribe();
        std::thread::scope(|s| {
            for t in 0..8 {
                let b = &b;
                s.spawn(move || {
                    for i in 0..50 {
                        b.emit("job", "", &format!("{t}-{i}"), json!({}));
                    }
                });
            }
        });
        let mut seqs = Vec::new();
        while let Ok(e) = rx.try_recv() {
            seqs.push(e.seq);
        }
        assert_eq!(seqs.len(), 400);
        assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn subscribe_from_head_starts_at_the_newest_event() {
        let (b, dir) = bus("head");
        let first = b.emit("job", "", "a", json!({}));
        let (mut rx, head) = b.subscribe_from_head();
        assert_eq!(head, first);
        assert!(rx.try_recv().is_err(), "nothing before the head arrives");
        let next = b.emit("job", "", "b", json!({}));
        assert_eq!(rx.try_recv().expect("the next event").seq, next);
        let _ = std::fs::remove_dir_all(dir);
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

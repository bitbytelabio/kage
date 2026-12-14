//! Change notifications: `subscriptions/listen` streams (2026-07-28), and for legacy clients
//! the session's watch events as log messages plus `resources/subscribe` updates. Credentials
//! never leave in a notification.

use std::sync::Arc;
use std::time::Duration;

use kage_rpc::v1::{Event, WatchReq};
use rmcp::model::{ResourceUpdatedNotificationParam, SubscriptionFilter};
use rmcp::service::{Peer, SubscriptionContext, SubscriptionSendError};
use rmcp::{ErrorData as McpError, RoleServer};
use serde_json::{Value, json};
use tokio::time::Instant;
use tokio_stream::StreamExt as _;

use super::Inner;
use crate::client::connect;

/// Updates of `kage://events` are sent at most this often.
const EVENTS_EVERY: Duration = Duration::from_millis(500);

/// Key fragments whose values an MCP notification never carries (a key containing one, in any
/// case, is redacted: `access_token`, `X-Api-Key`, `set-cookie`…).
const SECRET_KEYS: &[&str] = &[
    "authorization",
    "cookie",
    "password",
    "passwd",
    "token",
    "secret",
    "api_key",
    "api-key",
    "apikey",
];

/// `name: value` / `name=value` credentials inside free text, the name possibly prefixed
/// (`access_token=`, `client_secret=`, `X-Api-Key:`).
static SECRET_TEXT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)([\w-]*(?:authorization|password|passwd|token|secret|api[_-]?key))(["']?\s*[:=]\s*["']?)(?:(?:bearer|basic|digest)\s+)?[^\s"',;&]+"#,
    )
    .expect("valid regex")
});

/// `Cookie:` / `Set-Cookie:` lines: every pair up to the end of the line.
static COOKIE_TEXT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r#"(?i)\b((?:set-)?cookie)(["']?\s*[:=]\s*)[^\r\n"]+"#).expect("valid regex")
});

/// Replaces credential values in event data: values of keys containing a [`SECRET_KEYS`]
/// fragment (at any depth) become `[redacted]`, and strings go through [`redact_text`].
pub(super) fn redact_event(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                let key = k.to_ascii_lowercase();
                if SECRET_KEYS.iter().any(|s| key.contains(s)) {
                    *x = json!("[redacted]");
                } else {
                    redact_event(x);
                }
            }
        }
        Value::Array(a) => {
            for x in a {
                redact_event(x);
            }
        }
        Value::String(s) => {
            let r = redact_text(s);
            if r != *s {
                *s = r;
            }
        }
        _ => {}
    }
}

/// `text` with `Authorization: …`, `access_token=…`, cookie lines and the like redacted.
pub(super) fn redact_text(text: &str) -> String {
    let text = COOKIE_TEXT.replace_all(text, "$1$2[redacted]");
    SECRET_TEXT
        .replace_all(&text, "$1$2[redacted]")
        .into_owned()
}

/// Whether `uri` names a resource whose changes are notified.
pub(super) fn subscribable(uri: &str) -> bool {
    matches!(uri, "kage://events" | "kage://jobs" | "kage://issues")
        || uri.starts_with("kage://job/")
        || uri.starts_with("kage://iss/")
}

/// The subscriptions of `requested` this server serves.
pub(super) fn accepted(requested: &SubscriptionFilter) -> SubscriptionFilter {
    let uris: Vec<String> = requested
        .resource_subscriptions
        .iter()
        .flatten()
        .filter(|u| subscribable(u))
        .cloned()
        .collect();
    let mut f = SubscriptionFilter::new();
    f.resource_subscriptions = (!uris.is_empty()).then_some(uris);
    f
}

/// Resources an event changes, besides `kage://events`.
fn changed(kind: &str, data: &Value) -> Vec<String> {
    match kind {
        "job-started" | "job-progress" | "job-done" | "job-paused" | "job-resumed" => {
            let mut v = vec!["kage://jobs".to_owned()];
            if let Some(id) = data["job"].as_i64() {
                v.push(format!("kage://job/{id}"));
            }
            v
        }
        "issue" | "issue-set" => {
            let mut v = vec!["kage://issues".to_owned()];
            if let Some(id) = data["issue"].as_i64() {
                v.push(format!("kage://iss/{id}"));
            }
            v
        }
        _ => Vec::new(),
    }
}

/// Leading-edge throttle with a trailing flush: the first change in a quiet window notifies
/// now, later ones in the window notify once when it ends.
struct Throttle {
    every: Duration,
    last: Option<Instant>,
    pending: bool,
}

impl Throttle {
    fn new(every: Duration) -> Self {
        Self {
            every,
            last: None,
            pending: false,
        }
    }

    /// A change at `now`: whether to notify now (otherwise one is pending).
    fn hit(&mut self, now: Instant) -> bool {
        if self
            .last
            .is_none_or(|t| now.duration_since(t) >= self.every)
        {
            self.last = Some(now);
            self.pending = false;
            true
        } else {
            self.pending = true;
            false
        }
    }

    /// When the pending notification is due.
    fn due(&self) -> Option<Instant> {
        self.last.filter(|_| self.pending).map(|t| t + self.every)
    }

    /// The pending notification went out at `now`.
    fn flushed(&mut self, now: Instant) {
        self.pending = false;
        self.last = Some(now);
    }
}

/// Notifies `uri`; `false` once the listen stream is gone.
async fn notify(ctx: &SubscriptionContext, uri: String) -> bool {
    match ctx.sink().notify_resource_updated(uri).await {
        Ok(()) | Err(SubscriptionSendError::NotificationNotAccepted(_)) => true,
        Err(_) => false,
    }
}

/// The session's live watch stream (no replay). Passive watchers never spawn `kaged`: when
/// local and no daemon holds the lock, return `None` until another tool or CLI verb starts one.
async fn watch(sh: &Inner) -> Option<tonic::Streaming<Event>> {
    if crate::client::remote().is_none()
        && !kage_rpc::spawn::lock_held(&kage_rpc::paths::DaemonPaths::new(&sh.data))
    {
        return None;
    }
    let c = connect(&sh.data, sh.key.clone(), false).await.ok()?;
    let mut api = c.api.clone();
    api.watch(WatchReq {
        // The connection's own handle: `#ro` for a read-only client.
        session: c.session.clone(),
        since_seq: 0,
        types: Vec::new(),
        scope: String::new(),
        exchanges: false,
        rows: false,
    })
    .await
    .ok()
    .map(tonic::Response::into_inner)
}

/// Serves one `subscriptions/listen` stream until the client cancels it.
pub(super) async fn listen(sh: &Inner, ctx: SubscriptionContext) -> Result<(), McpError> {
    // A burst's last event still notifies: the client re-reads after the burst, not mid-way.
    let mut events = Throttle::new(EVENTS_EVERY);
    loop {
        let Some(mut stream) = watch(sh).await else {
            tokio::select! {
                () = ctx.cancelled() => return Ok(()),
                () = tokio::time::sleep(Duration::from_secs(5)) => continue,
            }
        };
        loop {
            let due = events.due();
            let ev = tokio::select! {
                () = ctx.cancelled() => return Ok(()),
                () = tokio::time::sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => {
                    events.flushed(Instant::now());
                    if !notify(&ctx, "kage://events".to_owned()).await {
                        return Ok(());
                    }
                    continue;
                }
                ev = stream.next() => ev,
            };
            let Some(Ok(ev)) = ev else {
                break;
            };
            if ev.seq <= 0 {
                continue;
            }
            let data: Value = serde_json::from_str(&ev.json).unwrap_or(Value::Null);
            let mut uris = changed(&ev.kind, &data);
            if events.hit(Instant::now()) {
                uris.push("kage://events".to_owned());
            }
            for uri in uris {
                if !notify(&ctx, uri).await {
                    return Ok(());
                }
            }
        }
        // The stream ended: a pending update goes out before the reconnect wait.
        if events.due().is_some() {
            events.flushed(Instant::now());
            if !notify(&ctx, "kage://events".to_owned()).await {
                return Ok(());
            }
        }
        tokio::select! {
            () = ctx.cancelled() => return Ok(()),
            () = tokio::time::sleep(Duration::from_secs(5)) => {}
        }
    }
}

#[allow(deprecated)]
fn level(kind: &str) -> rmcp::model::LoggingLevel {
    if matches!(kind, "issue" | "held" | "oast" | "scope-out") {
        rmcp::model::LoggingLevel::Notice
    } else {
        rmcp::model::LoggingLevel::Info
    }
}

/// Legacy notifications: the session's watch events as log messages, and updates of the
/// resources the client subscribed to, until the client goes away.
pub(super) async fn forward_events(sh: Arc<Inner>, peer: Peer<RoleServer>) {
    loop {
        if let Some(mut stream) = watch(&sh).await {
            while let Some(Ok(ev)) = stream.next().await {
                let mut data: Value = serde_json::from_str(&ev.json).unwrap_or(Value::Null);
                let mut uris = changed(&ev.kind, &data);
                uris.push("kage://events".to_owned());
                #[allow(deprecated)]
                let lvl = level(&ev.kind);
                if sh.should_log(lvl) {
                    redact_event(&mut data);
                    let line = redact_text(&ev.line);
                    #[allow(deprecated)]
                    let msg = rmcp::model::LoggingMessageNotificationParam::new(
                        lvl,
                        json!({"kind": ev.kind, "seq": ev.seq, "line": line, "data": data}),
                    )
                    .with_logger("kage");
                    #[allow(deprecated)]
                    let sent = peer.notify_logging_message(msg).await;
                    if sent.is_err() {
                        return;
                    }
                }
                let subscribed: Vec<String> = {
                    let subs = sh.legacy_subs.lock().unwrap_or_else(|e| e.into_inner());
                    uris.into_iter().filter(|u| subs.contains(u)).collect()
                };
                for uri in subscribed {
                    if peer
                        .notify_resource_updated(ResourceUpdatedNotificationParam::new(uri))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
        if peer.is_transport_closed() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notifications_redact_credentials() {
        for (input, secret) in [
            ("Authorization: Bearer sekret1", "sekret1"),
            ("GET /cb?code=1&access_token=sekret2&x=1", "sekret2"),
            ("client_secret=sekret3", "sekret3"),
            ("Cookie: sid=a; auth=sekret4", "sekret4"),
            ("X-Api-Key: sekret5", "sekret5"),
        ] {
            let out = redact_text(input);
            assert!(
                !out.contains(secret) && out.contains("[redacted]"),
                "{input} → {out}"
            );
        }
        assert_eq!(redact_text("GET /a?q=1"), "GET /a?q=1");
        let mut v = json!({"url": "/x?refresh_token=sekret6", "headers": {"Set-Cookie": "s=sekret7"}, "nested": [{"access_token": "sekret8"}], "n": 1});
        redact_event(&mut v);
        let s = v.to_string();
        assert!(!s.contains("sekret"), "{s}");
        assert_eq!(v["n"], 1);
    }

    #[test]
    fn events_throttle_flushes_a_trailing_update() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut t = Throttle::new(ms(500));
        assert!(t.hit(t0));
        assert_eq!(t.due(), None);
        assert!(!t.hit(t0 + ms(50)));
        assert_eq!(t.due(), Some(t0 + ms(500)));
        t.flushed(t0 + ms(500));
        assert_eq!(t.due(), None);
        assert!(!t.hit(t0 + ms(600)));
        assert_eq!(t.due(), Some(t0 + ms(1000)));
        assert!(t.hit(t0 + Duration::from_secs(2)));
        assert_eq!(t.due(), None);
    }

    #[test]
    fn subscriptions_cover_events_jobs_and_issues() {
        let mut req = SubscriptionFilter::new();
        req.resource_subscriptions = Some(vec![
            "kage://events".into(),
            "kage://job/3".into(),
            "kage://map".into(),
        ]);
        assert_eq!(
            accepted(&req).resource_subscriptions,
            Some(vec!["kage://events".to_owned(), "kage://job/3".to_owned()])
        );
        assert_eq!(
            changed("job-done", &json!({"job": 3})),
            ["kage://jobs", "kage://job/3"]
        );
        assert_eq!(
            changed("issue", &json!({"issue": 9})),
            ["kage://issues", "kage://iss/9"]
        );
        assert_eq!(
            changed("issue-set", &json!({"issue": 9})),
            ["kage://issues", "kage://iss/9"]
        );
        assert!(changed("held", &json!({})).is_empty());
    }

    #[test]
    #[allow(deprecated)]
    fn level_and_log_filter_match_protocol_and_scope_out() {
        use rmcp::model::LoggingLevel;
        use std::sync::atomic::Ordering;

        assert_eq!(level("scope-out"), LoggingLevel::Notice);
        assert_eq!(level("issue"), LoggingLevel::Notice);
        assert_eq!(level("held"), LoggingLevel::Notice);
        assert_eq!(level("oast"), LoggingLevel::Notice);
        assert_eq!(level("scope-blocked"), LoggingLevel::Info);
        assert_eq!(level("job-progress"), LoggingLevel::Info);

        let sh = Inner::for_tests(super::super::Policy::None);
        assert!(sh.should_log(LoggingLevel::Debug));
        assert!(sh.should_log(LoggingLevel::Info));
        assert!(sh.should_log(LoggingLevel::Notice));

        sh.min_log_level.store(
            super::super::log_level_rank(LoggingLevel::Notice),
            Ordering::Relaxed,
        );
        assert!(!sh.should_log(LoggingLevel::Info));
        assert!(sh.should_log(LoggingLevel::Notice));
        assert!(sh.should_log(LoggingLevel::Error));

        sh.min_log_level.store(
            super::super::log_level_rank(LoggingLevel::Error),
            Ordering::Relaxed,
        );
        assert!(!sh.should_log(LoggingLevel::Notice));
        assert!(!sh.should_log(LoggingLevel::Warning));
        assert!(sh.should_log(LoggingLevel::Error));
        assert!(sh.should_log(LoggingLevel::Emergency));
    }

    #[tokio::test]
    async fn passive_watch_does_not_spawn_or_create_kaged_dir() {
        let dir =
            std::env::temp_dir().join(format!("kage-mcp-watch-nospawn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut sh = Inner::for_tests(super::super::Policy::None);
        sh.data = dir.clone();
        assert!(watch(&sh).await.is_none());
        assert!(
            !dir.join("_kaged").exists(),
            "passive MCP watch must not spawn kaged or create _kaged/"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

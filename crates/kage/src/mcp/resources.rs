//! Resources: kage:// URIs read through registry functions, and `kage://events`.

use std::time::Duration;

use kage_rpc::v1::WatchReq;
use rmcp::ErrorData as McpError;
use rmcp::model::{ReadResourceResult, Resource, ResourceContents, ResourceTemplate};
use serde_json::{Value, json};
use tokio_stream::StreamExt as _;

use super::Inner;
use super::events::{redact_event, redact_text};
use super::tools::call_fn;
use crate::client::connect;

/// `kage://events` stops reading after this long without an event…
const EVENTS_QUIET: Duration = Duration::from_millis(300);
/// …or after this many events (oldest first; `more` asks to read on from `next`).
const EVENTS_PAGE: usize = 200;

fn json_resource(uri: &str, name: &str, description: &str) -> Resource {
    Resource::new(uri, name)
        .with_description(description)
        .with_mime_type("application/json")
}

pub(super) fn list() -> Vec<Resource> {
    vec![
        json_resource(
            "kage://events",
            "events",
            "Watch events after ?since=SEQ (default: every kept one), oldest first, at most 200 per read: held, oast, job, issue, pool-backoff…, credentials redacted. Returns {events, next, more}; read again with since=next while more.",
        ),
        json_resource(
            "kage://issues",
            "issues",
            "Findings, most severe first (issue.ls).",
        ),
        json_resource(
            "kage://jobs",
            "jobs",
            "Background jobs, newest first (job.ls).",
        ),
        json_resource(
            "kage://map",
            "site map",
            "Hosts and URL templates seen (history.map).",
        ),
        json_resource(
            "kage://session",
            "session",
            "This client's session: tag, scope view, settings (session.info).",
        ),
    ]
}

pub(super) fn templates() -> Vec<ResourceTemplate> {
    let t = |uri: &str, name: &str, description: &str| {
        ResourceTemplate::new(uri, name)
            .with_description(description)
            .with_mime_type("application/json")
    };
    vec![
        t(
            "kage://ex/{id}",
            "exchange",
            "One recorded exchange, clipped text view (history.show).",
        ),
        t(
            "kage://iss/{id}",
            "issue",
            "One finding with evidence, CWE and remediation (issue.show).",
        ),
        t(
            "kage://job/{id}",
            "job",
            "One job: state, progress and top anomalies (job.show).",
        ),
        t(
            "kage://out/{id}",
            "out",
            "A spilled exec result (out.read).",
        ),
    ]
}

/// The registry call behind a kage:// URI.
pub(super) fn resource_call(uri: &str) -> Option<(&'static str, Value)> {
    let rest = uri.strip_prefix("kage://")?;
    let (kind, id) = rest.split_once('/').unwrap_or((rest, ""));
    let id = id.trim_end_matches('/');
    Some(match (kind, id.is_empty()) {
        ("issues", true) => ("issue.ls", json!({"limit": 200})),
        ("jobs", true) => ("job.ls", json!({})),
        ("map", true) => ("history.map", json!({})),
        ("session", true) => ("session.info", json!({})),
        ("ex", false) => ("history.show", json!({"id": uri})),
        ("iss", false) => ("issue.show", json!({"id": id})),
        ("job", false) => ("job.show", json!({"job": id})),
        ("out", false) => ("out.read", json!({"id": uri})),
        _ => return None,
    })
}

/// `since` of `kage://events?since=N`; `None` for another URI.
fn events_since(uri: &str) -> Option<i64> {
    let rest = uri.strip_prefix("kage://events")?;
    if rest.is_empty() || rest == "/" {
        return Some(-1);
    }
    let q = rest.strip_prefix('?')?;
    Some(
        form_pairs(q)
            .find(|(k, _)| *k == "since")
            .and_then(|(_, v)| v.parse::<i64>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(-1),
    )
}

fn form_pairs(q: &str) -> impl Iterator<Item = (&str, &str)> {
    q.split('&').filter_map(|kv| kv.split_once('='))
}

fn contents(uri: &str, v: &Value) -> ReadResourceResult {
    ReadResourceResult::new(vec![ResourceContents::TextResourceContents {
        uri: uri.to_owned(),
        mime_type: Some("application/json".to_owned()),
        text: serde_json::to_string_pretty(v).unwrap_or_default(),
        meta: None,
    }])
}

pub(super) async fn read(sh: &Inner, uri: &str) -> Result<ReadResourceResult, McpError> {
    if let Some(since) = events_since(uri) {
        let v = recent_events(sh, since).await.map_err(|e| read_err(&e))?;
        return Ok(contents(uri, &v));
    }
    let (func, args) = resource_call(uri)
        .ok_or_else(|| McpError::resource_not_found(format!("unknown resource {uri}"), None))?;
    match call_fn(sh, sh.key.clone(), func, args, None).await {
        Ok(v) => Ok(contents(uri, &v)),
        Err(e) => Err(read_err(&e)),
    }
}

/// The MCP error of a failed resource read.
fn read_err(e: &kage_rpc::RpcError) -> McpError {
    match e.code.as_str() {
        "not_found" => McpError::resource_not_found(e.message.clone(), None),
        "usage" => McpError::invalid_params(e.message.clone(), None),
        _ => McpError::internal_error(format!("{}: {}", e.code, e.message), None),
    }
}

/// Up to [`EVENTS_PAGE`] events after `since` (every kept one when negative), oldest first,
/// redacted: `{events, next, more}`.
async fn recent_events(sh: &Inner, since: i64) -> Result<Value, kage_rpc::RpcError> {
    let c = connect(&sh.data, sh.key.clone(), true).await?;
    let mut api = c.api.clone();
    let mut stream = api
        .watch(WatchReq {
            // The connection's own handle: `#ro` for a read-only client.
            session: c.session.clone(),
            since_seq: since,
            types: Vec::new(),
            scope: String::new(),
            exchanges: false,
            rows: false,
        })
        .await
        .map_err(|s| kage_rpc::RpcError::from_status(&s))?
        .into_inner();
    let mut events: Vec<Value> = Vec::with_capacity(EVENTS_PAGE);
    let mut next = since.max(0);
    while events.len() < EVENTS_PAGE {
        let Ok(Some(Ok(ev))) = tokio::time::timeout(EVENTS_QUIET, stream.next()).await else {
            break;
        };
        // The stream's own readiness lines carry no sequence.
        if ev.seq <= 0 {
            continue;
        }
        next = ev.seq;
        let mut data: Value = serde_json::from_str(&ev.json).unwrap_or(Value::Null);
        redact_event(&mut data);
        events.push(
            json!({"seq": ev.seq, "kind": ev.kind, "line": redact_text(&ev.line), "data": data}),
        );
    }
    let more = events.len() == EVENTS_PAGE;
    Ok(json!({"events": events, "next": next, "more": more}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_errors_map_to_mcp_codes() {
        use rmcp::model::ErrorCode;
        let e = |code: &str| read_err(&kage_rpc::RpcError::new(code, "x", 1)).code;
        assert_eq!(e("not_found"), ErrorCode::RESOURCE_NOT_FOUND);
        assert_eq!(e("usage"), ErrorCode::INVALID_PARAMS);
        assert_eq!(e("runtime"), ErrorCode::INTERNAL_ERROR);
    }

    #[test]
    fn resource_uris_map_to_functions() {
        assert_eq!(
            resource_call("kage://issues").map(|c| c.0),
            Some("issue.ls")
        );
        assert_eq!(
            resource_call("kage://iss/4").map(|c| c.1),
            Some(json!({"id": "4"}))
        );
        assert_eq!(
            resource_call("kage://ex/1-a/resp").map(|c| c.0),
            Some("history.show")
        );
        assert_eq!(
            resource_call("kage://job/9").map(|c| c.1),
            Some(json!({"job": "9"}))
        );
        assert!(resource_call("kage://nope").is_none());
        assert!(resource_call("http://x").is_none());
        assert_eq!(events_since("kage://events"), Some(-1));
        assert_eq!(events_since("kage://events?since=42"), Some(42));
        assert_eq!(events_since("kage://events?since=x"), Some(-1));
        assert_eq!(events_since("kage://eventsx"), None);
    }
}

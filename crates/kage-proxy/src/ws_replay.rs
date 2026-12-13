//! WebSocket repeater: opens a fresh WebSocket connection to the target (directly, not through
//! the capture proxy), sends a list of messages, collects what comes back until the connection
//! goes idle, and records the conversation as one `websocket` exchange.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use futures_util::{SinkExt, StreamExt};
use http::Uri;
use http::header::{HeaderName, HeaderValue};
use kage_engine::Headers;
use serde::Serialize;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use crate::capture::stream::{StreamMessage, WS_BINARY, WS_TEXT};
use crate::error::{InvalidReplay, ReplayError, ReplayFailure};
use crate::repeater::{ReplayHeader, StoredClientFp, fp_tls_h1};
use crate::store::{RequestView, Traffic};

/// Messages one replay may send.
pub const MAX_WS_REPLAY_MESSAGES: usize = 200;
/// Messages one replay collects before it closes the connection.
pub const MAX_WS_REPLAY_RECEIVED: usize = 500;
/// Bytes one replay collects before it closes the connection.
const MAX_WS_REPLAY_RECEIVED_BYTES: usize = 32 << 20;
/// Quiet time after the last message before the replay closes, by default.
pub const DEFAULT_WS_IDLE_MS: u64 = 2_000;
/// Longest accepted idle window.
pub const MAX_WS_IDLE_MS: u64 = 30_000;
/// Largest WebSocket message read.
const MAX_WS_MESSAGE_BYTES: usize = 16 << 20;
/// Bound of a replay without a deadline.
const DEFAULT_WS_REPLAY_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest dial.
const WS_DIAL_TIMEOUT: Duration = Duration::from_secs(30);
/// Handshake headers the WebSocket client sets itself.
const CLIENT_SET: [&str; 7] = [
    "host",
    "upgrade",
    "connection",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-extensions",
    "content-length",
];

/// One message a replay sends.
#[derive(Debug, Clone, Default)]
pub struct WsReplayMessage {
    pub data: Vec<u8>,
    /// Sent as a binary frame; a text message whose data is not UTF-8 is sent binary too.
    pub binary: bool,
    /// Wait before sending, after the previous message.
    pub delay_ms: u64,
}

/// Input of [`Traffic::replay_ws`].
#[derive(Clone, Default)]
pub struct WsReplayRequest {
    /// `ws://`, `wss://`, `http://` or `https://`.
    pub url: String,
    /// Handshake headers (`Origin`, `Cookie`, `Authorization`, `Sec-WebSocket-Protocol`, …); the
    /// client sets `Host`, `Upgrade`, `Connection` and the `Sec-WebSocket-Key`/`-Version`.
    pub headers: Vec<ReplayHeader>,
    pub messages: Vec<WsReplayMessage>,
    /// 0 = [`DEFAULT_WS_IDLE_MS`]; capped at [`MAX_WS_IDLE_MS`].
    pub idle_ms: u64,
    /// Pins the addresses the replay may connect to (the target gate's approval).
    pub resolve: Option<kage_wire::Resolve>,
    pub parent_id: String,
    pub tag: String,
    /// Empty = `repeater`.
    pub origin: String,
}

/// Outcome of [`Traffic::replay_ws`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct WsReplayResult {
    /// 101, or the HTTP status of a refused upgrade.
    pub status: i32,
    /// The recorded exchange; empty when the upgrade was refused.
    pub exchange_id: String,
    pub sent: usize,
    pub received: usize,
    /// The server closed the connection (or it broke) before the idle window ended.
    pub closed: bool,
    pub close_code: Option<u16>,
    pub duration_ms: i64,
    /// The recorded conversation, both directions, in order.
    pub messages: Vec<StreamMessage>,
}

/// One message of the conversation: `(from_client, kind, payload, at)`.
type Logged = (bool, i32, Vec<u8>, SystemTime);

impl Traffic {
    /// Opens a WebSocket to `req.url`, sends `req.messages` in order and collects incoming
    /// messages until none arrives for the idle window, the server closes, enough arrived, or
    /// `deadline` passes; then records the conversation (origin `repeater` by default).
    pub async fn replay_ws(
        self: &Arc<Self>,
        req: WsReplayRequest,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<WsReplayResult, ReplayError> {
        if req.messages.len() > MAX_WS_REPLAY_MESSAGES {
            return Err(InvalidReplay::RawRequest {
                reason: "too many messages".into(),
            }
            .into());
        }
        let start = Instant::now();
        let deadline =
            deadline.unwrap_or_else(|| tokio::time::Instant::now() + DEFAULT_WS_REPLAY_TIMEOUT);
        let (ws, target, sent_headers) = match self
            .ws_connect(&req.url, &req.headers, req.resolve.as_ref(), None, deadline)
            .await?
        {
            Upgrade::Open { ws, target, sent } => (*ws, target, sent),
            Upgrade::Refused(status) => {
                return Ok(WsReplayResult {
                    status,
                    duration_ms: elapsed_ms(start),
                    ..WsReplayResult::default()
                });
            }
        };
        let fail = |source: ReplayFailure| ReplayError::Failed {
            method: "GET".to_owned(),
            target: req.url.clone(),
            source,
        };

        let idle = Duration::from_millis(match req.idle_ms {
            0 => DEFAULT_WS_IDLE_MS,
            ms => ms.min(MAX_WS_IDLE_MS),
        });
        let convo = converse(ws, req.messages, idle, deadline).await;

        let rq = RequestView {
            method: "GET".to_owned(),
            url: Some(target),
            proto: "HTTP/1.1".to_owned(),
            header: to_headers(&sent_headers),
            ..RequestView::default()
        };
        let origin = if req.origin.is_empty() {
            crate::origin::REPEATER.to_owned()
        } else {
            req.origin
        };
        let (tag, parent_id) = (req.tag, req.parent_id);
        let store = Arc::clone(self);
        let log = convo.log;
        let id = tokio::task::spawn_blocking(move || {
            store
                .record_ws_replay(&rq, &tag, &origin, &parent_id, log)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| fail(ReplayFailure::Wire(format!("record: {e}"))))?
        .map_err(|e| fail(ReplayFailure::Wire(format!("record: {e}"))))?;
        let store = Arc::clone(self);
        let read_id = id.clone();
        let messages = tokio::task::spawn_blocking(move || {
            store.stream_messages(
                &read_id,
                0,
                i32::try_from(MAX_WS_REPLAY_MESSAGES + MAX_WS_REPLAY_RECEIVED).unwrap_or(i32::MAX),
            )
        })
        .await
        .ok()
        .and_then(Result::ok)
        .map(|(m, _)| m)
        .unwrap_or_default();
        Ok(WsReplayResult {
            status: 101,
            exchange_id: id,
            sent: convo.sent,
            received: convo.received,
            closed: convo.closed,
            close_code: convo.close_code,
            duration_ms: elapsed_ms(start),
            messages,
        })
    }
}

/// A WebSocket handshake's outcome.
pub(crate) enum Upgrade<S> {
    /// Upgraded: the connection, the `http(s)` form of the URL and the handshake headers sent.
    Open {
        ws: Box<WebSocketStream<S>>,
        target: Uri,
        sent: http::HeaderMap,
    },
    /// The server answered the upgrade with this HTTP status.
    Refused(i32),
}

impl Traffic {
    /// Dials `url` (`ws`, `wss`, `http` or `https`; through the upstream proxy when one is
    /// set) and runs the WebSocket handshake with `headers`, by `deadline`. With `fingerprint`
    /// a `wss` handshake mirrors that browser's TLS hello (unless a client certificate is
    /// configured for the host: the mirroring stack presents none).
    pub(crate) async fn ws_connect(
        self: &Arc<Self>,
        url: &str,
        headers: &[ReplayHeader],
        resolve: Option<&kage_wire::Resolve>,
        fingerprint: Option<StoredClientFp>,
        deadline: tokio::time::Instant,
    ) -> Result<Upgrade<kage_engine::BoxUpstreamIo>, ReplayError> {
        let (http_url, ws_url) = urls(url)?;
        let target: Uri = http_url
            .parse()
            .map_err(|source| InvalidReplay::InvalidUri { source })?;
        let authority = target
            .authority()
            .map(|a| a.as_str().to_owned())
            .filter(|a| !a.is_empty())
            .ok_or(InvalidReplay::NoHost)?;
        if authority.contains('@') {
            return Err(InvalidReplay::UserInfo.into());
        }
        let host = target.host().unwrap_or_default().to_owned();
        if host.is_empty() {
            return Err(InvalidReplay::NoHost.into());
        }
        let https = target.scheme_str() == Some("https");
        let fail = |source: ReplayFailure| ReplayError::Failed {
            method: "GET".to_owned(),
            target: ws_url.clone(),
            source,
        };
        let wire_fail = |e: kage_wire::WireError| match e {
            kage_wire::WireError::Timeout => fail(ReplayFailure::Timeout),
            other => fail(ReplayFailure::Wire(other.to_string())),
        };

        let mut request =
            ws_url
                .as_str()
                .into_client_request()
                .map_err(|e| InvalidReplay::RawRequest {
                    reason: e.to_string(),
                })?;
        for h in headers {
            if CLIENT_SET.iter().any(|c| h.name.eq_ignore_ascii_case(c)) {
                continue;
            }
            let name = HeaderName::from_bytes(h.name.as_bytes()).map_err(|_| {
                InvalidReplay::InvalidHeaderName {
                    name: h.name.clone(),
                }
            })?;
            // from_bytes keeps a captured non-ASCII value (obs-text) and still rejects CR, LF, NUL.
            let value = HeaderValue::from_bytes(h.value.as_bytes()).map_err(|_| {
                InvalidReplay::InvalidHeaderValue {
                    name: h.name.clone(),
                }
            })?;
            request.headers_mut().append(name, value);
        }
        let sent = request.headers().clone();

        let budget = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| fail(ReplayFailure::Timeout))?;
        let ep = kage_wire::Endpoint::parse(&format!(
            "{}://{authority}",
            if https { "https" } else { "http" }
        ))
        .map_err(|e| InvalidReplay::RawRequest {
            reason: e.to_string(),
        })?;
        let tls_target = ep.target();
        let upstream = self.upstream_for(&tls_target);
        let policy = self.upstream_tls();
        let io = kage_wire::dial(
            &ep,
            resolve,
            upstream.as_ref(),
            &policy,
            budget.min(WS_DIAL_TIMEOUT),
        )
        .await
        .map_err(wire_fail)?;
        let io = if https {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match fingerprint.filter(|_| policy.client_cert(&tls_target).is_none()) {
                Some(fp) => {
                    tokio::time::timeout(remaining, fp_tls_h1(io, &fp, &host, &policy))
                        .await
                        .map_err(|_| fail(ReplayFailure::Timeout))?
                        .map_err(|e| fail(ReplayFailure::Wire(e)))?
                        .0
                }
                None => {
                    tokio::time::timeout(
                        remaining,
                        kage_wire::tls_with_policy(
                            io,
                            &host,
                            &tls_target,
                            &[b"http/1.1"],
                            &policy,
                            remaining,
                        ),
                    )
                    .await
                    .map_err(|_| fail(ReplayFailure::Timeout))?
                    .map_err(wire_fail)?
                    .0
                }
            }
        } else {
            io
        };
        let cfg = WebSocketConfig::default()
            .max_message_size(Some(MAX_WS_MESSAGE_BYTES))
            .max_frame_size(Some(MAX_WS_MESSAGE_BYTES));
        let handshake = tokio::time::timeout_at(
            deadline,
            tokio_tungstenite::client_async_with_config(request, io, Some(cfg)),
        )
        .await
        .map_err(|_| fail(ReplayFailure::Timeout))?;
        match handshake {
            Ok((ws, _)) => Ok(Upgrade::Open {
                ws: Box::new(ws),
                target,
                sent,
            }),
            Err(WsError::Http(resp)) => Ok(Upgrade::Refused(i32::from(resp.status().as_u16()))),
            Err(e) => Err(fail(ReplayFailure::Wire(e.to_string()))),
        }
    }
}

/// `(http(s) URL, ws(s) URL)` of a replay target.
fn urls(raw: &str) -> Result<(String, String), InvalidReplay> {
    let raw = raw.trim();
    let (scheme, rest) = raw.split_once("://").ok_or(InvalidReplay::NotHttp)?;
    let (http, ws) = match scheme.to_ascii_lowercase().as_str() {
        "ws" | "http" => ("http", "ws"),
        "wss" | "https" => ("https", "wss"),
        _ => return Err(InvalidReplay::NotHttp),
    };
    Ok((format!("{http}://{rest}"), format!("{ws}://{rest}")))
}

fn elapsed_ms(start: Instant) -> i64 {
    i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX)
}

fn to_headers(h: &http::HeaderMap) -> Headers {
    let mut out = Headers::new();
    for (name, value) in h {
        if name == http::header::HOST {
            continue;
        }
        out.add(name.as_str(), value.as_bytes().to_vec());
    }
    out
}

struct Conversation {
    log: Vec<Logged>,
    sent: usize,
    received: usize,
    closed: bool,
    close_code: Option<u16>,
}

/// Sleeps until `at`, or forever without one.
async fn sleep_opt(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Sends `messages` and reads replies until idle, close, the receive cap or `deadline`.
async fn converse<S>(
    ws: tokio_tungstenite::WebSocketStream<S>,
    messages: Vec<WsReplayMessage>,
    idle: Duration,
    deadline: tokio::time::Instant,
) -> Conversation
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut sink, mut stream) = ws.split();
    let mut queue: VecDeque<WsReplayMessage> = messages.into();
    let mut out = Conversation {
        log: Vec::new(),
        sent: 0,
        received: 0,
        closed: false,
        close_code: None,
    };
    let delay_of = |m: &WsReplayMessage| Duration::from_millis(m.delay_ms);
    let mut send_at = queue
        .front()
        .map(|m| tokio::time::Instant::now() + delay_of(m));
    let mut last_activity = tokio::time::Instant::now();
    let mut received_bytes = 0usize;
    while out.received < MAX_WS_REPLAY_RECEIVED && received_bytes < MAX_WS_REPLAY_RECEIVED_BYTES {
        let idle_at = queue.is_empty().then_some(last_activity + idle);
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => break,
            frame = stream.next() => {
                let (kind, payload) = match frame {
                    Some(Ok(Message::Text(t))) => (WS_TEXT, t.as_bytes().to_vec()),
                    Some(Ok(Message::Binary(b))) => (WS_BINARY, b.to_vec()),
                    Some(Ok(Message::Close(cf))) => {
                        out.closed = true;
                        out.close_code = cf.map(|c| u16::from(c.code));
                        break;
                    }
                    Some(Ok(_)) => continue,
                    Some(Err(_)) | None => {
                        out.closed = true;
                        break;
                    }
                };
                received_bytes += payload.len();
                out.log.push((false, kind, payload, SystemTime::now()));
                out.received += 1;
                last_activity = tokio::time::Instant::now();
            }
            () = sleep_opt(send_at) => {
                let Some(m) = queue.pop_front() else {
                    send_at = None;
                    continue;
                };
                let (kind, frame) = match (m.binary, String::from_utf8(m.data.clone())) {
                    (false, Ok(text)) => (WS_TEXT, Message::Text(text.into())),
                    _ => (WS_BINARY, Message::Binary(m.data.clone().into())),
                };
                if sink.send(frame).await.is_err() {
                    out.closed = true;
                    break;
                }
                out.log.push((true, kind, m.data, SystemTime::now()));
                out.sent += 1;
                last_activity = tokio::time::Instant::now();
                send_at = queue.front().map(|m| last_activity + delay_of(m));
            }
            () = sleep_opt(idle_at) => break,
        }
    }
    if !out.closed {
        let _ = tokio::time::timeout(Duration::from_secs(1), sink.send(Message::Close(None))).await;
    }
    out
}

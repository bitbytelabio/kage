//! WebSockets Kage opens itself (`ws.open`): dialled directly like the WebSocket repeater, then
//! kept open. Messages sent with [`Traffic::ws_send`] go to the server; what the server sends
//! is recorded live, as for a proxied connection. There is no client side.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use kage_engine::{BoxUpstreamIo, WebSocketData, WebSocketMessage, WsInject};
use kage_rewrite as rewrite;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::capture::stream::{StreamStartMeta, StreamState};
use crate::error::{InvalidReplay, ReplayError, ReplayFailure};
use crate::repeater::{ReplayHeader, StoredClientFp, profile_fp};
use crate::rewrite::flow::ws_transform;
use crate::store::{RequestView, ResponseView, Traffic};
use crate::ws_replay::Upgrade;

/// How long a close waits for the server's Close reply.
const CLOSE_WAIT: Duration = Duration::from_secs(2);

/// Input of [`Traffic::ws_open`].
#[derive(Clone, Default)]
pub struct WsOpenRequest {
    /// `ws://`, `wss://`, `http://` or `https://`.
    pub url: String,
    /// Handshake headers; the client sets `Host`, `Upgrade`, `Connection` and the
    /// `Sec-WebSocket-Key`/`-Version`.
    pub headers: Vec<ReplayHeader>,
    /// Pins the addresses it may connect to (the target gate's approval).
    pub resolve: Option<kage_wire::Resolve>,
    /// The exchange it derives from (its handshake, its client fingerprint).
    pub parent_id: String,
    pub tag: String,
    /// Empty = `repeater`.
    pub origin: String,
    /// Run the `ws_message` rewrite rules and tamper hooks on every frame, both ways.
    pub hooks: bool,
    /// `source` (the TLS fingerprint recorded with `parent_id`) or `profile:<id>`.
    pub fingerprint: Option<String>,
    /// Handshake deadline; `0` = 30 s.
    pub timeout_ms: u64,
}

/// Outcome of [`Traffic::ws_open`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WsOpened {
    /// 101, or the HTTP status of a refused upgrade.
    pub status: i32,
    /// The recorded exchange; empty when refused.
    pub exchange_id: String,
    pub url: String,
}

impl Traffic {
    /// Opens a WebSocket to `req.url` and keeps it open: it is listed by
    /// [`Traffic::websockets`] (`owned`), takes [`Traffic::ws_send`] (to the server) and
    /// [`Traffic::ws_close`], and records both directions until either side closes.
    pub async fn ws_open(self: &Arc<Self>, req: WsOpenRequest) -> Result<WsOpened, ReplayError> {
        let fingerprint = self.open_fingerprint(&req).await?;
        let timeout = match req.timeout_ms {
            0 => Duration::from_secs(30),
            ms => Duration::from_millis(ms),
        };
        let deadline = tokio::time::Instant::now() + timeout;
        let (ws, target, sent, received) = match self
            .ws_connect(
                &req.tag,
                &req.url,
                &req.headers,
                req.resolve.as_ref(),
                fingerprint,
                deadline,
            )
            .await?
        {
            Upgrade::Open {
                ws,
                target,
                sent,
                received,
            } => (*ws, target, sent, received),
            Upgrade::Refused(status) => {
                return Ok(WsOpened {
                    status,
                    exchange_id: String::new(),
                    url: req.url,
                });
            }
        };
        let header = kage_engine::Headers::from_http_headers(&sent);
        let rq = RequestView::on_the_wire("GET", target.clone(), "HTTP/1.1", None, &sent);
        let rs = ResponseView::of(101, &received);
        let origin = if req.origin.is_empty() {
            crate::origin::REPEATER.to_owned()
        } else {
            req.origin.clone()
        };
        let store = Arc::clone(self);
        let meta = StreamStartMeta {
            tag: req.tag.clone(),
            origin,
            parent_id: req.parent_id.clone(),
            ..StreamStartMeta::default()
        };
        let id = tokio::task::spawn_blocking(move || {
            store
                .record_stream_start(&rq, &rs, "websocket", &meta)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r)
        .map_err(|e| ReplayError::Failed {
            method: "GET".to_owned(),
            target: req.url.clone(),
            source: ReplayFailure::Wire(format!("record: {e}")),
        })?;
        let ws_url = ws_form(&req.url);
        let data = Arc::new(WebSocketData::new());
        let rx = data.attach_injector();
        let link = Link {
            traffic: Arc::clone(self),
            data: Arc::clone(&data),
            handshake: Arc::new(rewrite::Request {
                method: "GET".to_owned(),
                url: target,
                header: header.0,
                body: Vec::new(),
            }),
            scope_url: ws_url.clone(),
            hooks: req.hooks,
            tag: req.tag.clone(),
            st: StreamState {
                id: id.clone(),
                ..StreamState::default()
            },
        };
        let handle = tokio::spawn(link.run(ws, rx));
        self.ws_register_owned(
            &id,
            ws_url.clone(),
            req.tag.clone(),
            data,
            handle.abort_handle(),
        );
        Ok(WsOpened {
            status: 101,
            exchange_id: id,
            url: ws_url,
        })
    }

    /// The fingerprint `req.fingerprint` names, if any.
    // Without the feature the fingerprint type is uninhabited.
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(unreachable_code))]
    async fn open_fingerprint(
        self: &Arc<Self>,
        req: &WsOpenRequest,
    ) -> Result<Option<StoredClientFp>, ReplayError> {
        let Some(which) = req.fingerprint.as_deref().filter(|f| !f.is_empty()) else {
            return Ok(None);
        };
        if which == "source" {
            if !cfg!(feature = "browser-fingerprint") {
                return Err(InvalidReplay::ProfileNeedsFingerprint.into());
            }
            return match self.load_fingerprint(&req.parent_id).await {
                Some(fp) => Ok(Some(fp)),
                None => Err(ReplayError::FingerprintUnavailable {
                    exchange_id: req.parent_id.clone(),
                }),
            };
        }
        match which.strip_prefix("profile:") {
            Some(id) => profile_fp(id).map(Some),
            None => Err(InvalidReplay::RawRequest {
                reason: "fingerprint must be source or profile:<id>".into(),
            }
            .into()),
        }
    }
}

/// `url` with a `ws`/`wss` scheme.
fn ws_form(url: &str) -> String {
    let url = url.trim();
    match url.split_once("://") {
        Some((s, rest)) if s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("wss") => {
            format!("wss://{rest}")
        }
        Some((_, rest)) => format!("ws://{rest}"),
        None => url.to_owned(),
    }
}

/// One open socket: its message log, recording state and the frame transform.
struct Link {
    traffic: Arc<Traffic>,
    data: Arc<WebSocketData>,
    handshake: Arc<rewrite::Request>,
    scope_url: String,
    hooks: bool,
    tag: String,
    st: StreamState,
}

impl Link {
    async fn run(
        mut self,
        mut ws: WebSocketStream<BoxUpstreamIo>,
        mut rx: UnboundedReceiver<WsInject>,
    ) {
        let stop = self.traffic.ws_stop.clone();
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                incoming = ws.next() => {
                    let (binary, content) = match incoming {
                        Some(Ok(Message::Text(t))) => (false, t.as_bytes().to_vec()),
                        Some(Ok(Message::Binary(b))) => (true, b.to_vec()),
                        // tungstenite queues the Pong: flush it out.
                        Some(Ok(Message::Ping(_))) => {
                            let _ = ws.flush().await;
                            continue;
                        }
                        Some(Ok(Message::Pong(_) | Message::Frame(_))) => continue,
                        Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                    };
                    let m = self.transform(false, binary, content, false).await;
                    self.data.log(m);
                    self.persist().await;
                }
                cmd = rx.recv() => match cmd {
                    Some(WsInject::Message { to_server: true, binary, content }) => {
                        let mut m = self.transform(true, binary, content, true).await;
                        if m.dropped {
                            self.data.log(m);
                            self.persist().await;
                            continue;
                        }
                        // A text message that is no longer UTF-8 goes out binary.
                        let (binary, msg) = match String::from_utf8(m.content.clone()) {
                            Ok(text) if !binary => (false, Message::Text(text.into())),
                            Ok(text) => (true, Message::Binary(text.into_bytes().into())),
                            Err(e) => (true, Message::Binary(e.into_bytes().into())),
                        };
                        if ws.send(msg).await.is_err() {
                            break;
                        }
                        m.msg_type = kind_of(binary);
                        self.data.log(m);
                        self.persist().await;
                    }
                    Some(WsInject::Ping { to_server: true, payload }) => {
                        if ws.send(Message::Ping(payload.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(WsInject::Pong { to_server: true, payload }) => {
                        if ws.send(Message::Pong(payload.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(WsInject::Close { code, reason, .. }) => {
                        let frame = CloseFrame {
                            code: CloseCode::from(code),
                            reason: reason.into(),
                        };
                        if ws.send(Message::Close(Some(frame))).await.is_ok() {
                            // The server's Close reply (or the end of the stream).
                            let _ = tokio::time::timeout(CLOSE_WAIT, async {
                                while let Some(Ok(m)) = ws.next().await {
                                    if matches!(m, Message::Close(_)) {
                                        break;
                                    }
                                }
                            })
                            .await;
                        }
                        break;
                    }
                    // `ws_live` refuses frames to the (absent) client.
                    Some(_) => {}
                    None => break,
                },
            }
        }
        self.data.detach_injector();
        self.traffic.ws_unregister(&self.st.id);
        if !stop.is_cancelled() {
            self.persist().await;
            let (t, st) = (Arc::clone(&self.traffic), self.st);
            let _ = tokio::task::spawn_blocking(move || t.finish_stream(&st)).await;
        }
    }

    /// The message `content` becomes after the `ws_message` rules and hooks (when on).
    async fn transform(
        &self,
        from_client: bool,
        binary: bool,
        content: Vec<u8>,
        injected: bool,
    ) -> WebSocketMessage {
        let mut m = WebSocketMessage {
            msg_type: kind_of(binary),
            content,
            original: None,
            edited_by: Vec::new(),
            from_client,
            timestamp: std::time::SystemTime::now(),
            dropped: false,
            injected,
        };
        if !self.hooks {
            return m;
        }
        let t = Arc::clone(&self.traffic);
        let handshake = Arc::clone(&self.handshake);
        let url = self.scope_url.clone();
        let tag = self.tag.clone();
        let content = m.content.clone();
        let change = tokio::task::spawn_blocking(move || {
            ws_transform(&t, &handshake, &url, from_client, binary, &content, &tag)
        })
        .await;
        match change {
            Ok(Some(c)) => {
                m.dropped = c.dropped;
                m.edited_by = c.by;
                if c.body != m.content {
                    m.original = Some(std::mem::replace(&mut m.content, c.body));
                }
            }
            Ok(None) => {}
            // The runtime is going down.
            Err(_) => m.dropped = true,
        }
        m
    }

    /// Records the messages logged since the last call.
    async fn persist(&mut self) {
        let (t, data) = (Arc::clone(&self.traffic), Arc::clone(&self.data));
        let mut st = std::mem::take(&mut self.st);
        st = tokio::task::spawn_blocking(move || {
            t.persist_ws(&data, &mut st);
            st
        })
        .await
        .unwrap_or_default();
        self.st = st;
    }
}

fn kind_of(binary: bool) -> i32 {
    if binary {
        crate::capture::stream::WS_BINARY
    } else {
        crate::capture::stream::WS_TEXT
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TrafficOptions;
    use tokio_tungstenite::tungstenite::protocol::Role;

    #[tokio::test]
    async fn traffic_close_stops_owned_ws_links_and_releases_arc() {
        let dir = std::env::temp_dir().join(format!(
            "kage-ws-close-{}-{}",
            std::process::id(),
            crate::store::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");

        let (c_io, _s_io) = tokio::io::duplex(4096);
        let ws = WebSocketStream::from_raw_socket(
            Box::new(crate::net::ConnIo(Box::new(c_io))) as BoxUpstreamIo,
            Role::Client,
            None,
        )
        .await;
        let data = Arc::new(WebSocketData::new());
        let rx = data.attach_injector();
        let link = Link {
            traffic: Arc::clone(&tr),
            data: Arc::clone(&data),
            handshake: Arc::new(rewrite::Request {
                method: "GET".into(),
                url: "ws://a.test/ws".parse().expect("uri"),
                header: Default::default(),
                body: Vec::new(),
            }),
            scope_url: "ws://a.test/ws".into(),
            hooks: false,
            tag: String::new(),
            st: StreamState {
                id: "ws-1".into(),
                ..StreamState::default()
            },
        };
        let handle = tokio::spawn(link.run(ws, rx));
        assert!(tr.ws_register_owned(
            "ws-1",
            "ws://a.test/ws".into(),
            String::new(),
            Arc::clone(&data),
            handle.abort_handle(),
        ));
        assert_eq!(tr.websockets().len(), 1);
        assert!(Arc::strong_count(&tr) >= 2);

        tr.close().expect("close");
        let _ = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("owned ws task must terminate on Traffic::close");
        assert!(tr.websockets().is_empty());
        assert!(!data.is_live());
        assert_eq!(
            Arc::strong_count(&tr),
            1,
            "Traffic::close must not leak Arc<Traffic> via ws_open tasks"
        );

        // Late registration after Traffic::close is rejected and aborts the task.
        let late_data = Arc::new(WebSocketData::new());
        let _late_rx = late_data.attach_injector();
        let late_handle = tokio::spawn(std::future::pending::<()>());
        assert!(!tr.ws_register_owned(
            "ws-late",
            "ws://a.test/late".into(),
            String::new(),
            Arc::clone(&late_data),
            late_handle.abort_handle(),
        ));
        let late_res = tokio::time::timeout(Duration::from_secs(2), late_handle)
            .await
            .expect("late task aborted");
        assert!(late_res.is_err());
        assert!(tr.websockets().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

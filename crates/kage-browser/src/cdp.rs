//! A full-duplex CDP client (a port of noruma-browser's `cdp.rs` without its LLM context: calls
//! take a timeout, events are broadcast). Profiles speak it over `--remote-debugging-pipe`, so
//! no TCP debugging port is open to other local processes; a WebSocket transport remains for
//! tests and external endpoints. Subscribers see the stream close when the browser goes away.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use serde::Deserialize;
use serde_json::{Map, Value};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::{Error, Result};

const MAX_MESSAGE_BYTES: usize = 64 << 20;
const EVENT_CAPACITY: usize = 1024;
/// Shortest wait of a paused-aware deadline (paused time moves it as fast as the clock).
pub(crate) const PAUSED_POLL: Duration = Duration::from_millis(100);

/// A CDP notification.
#[derive(Clone, Debug, PartialEq)]
pub struct CdpEvent {
    pub method: String,
    pub params: Value,
    pub session_id: Option<String>,
}

type Pending = HashMap<u64, oneshot::Sender<Result<Value>>>;
/// The event sender, dropped (closing every subscriber) when the transport ends.
type Events = Arc<Mutex<Option<broadcast::Sender<CdpEvent>>>>;

/// A CDP connection to one browser.
pub struct CdpClient {
    ws_url: String,
    next_id: AtomicU64,
    closed: Arc<AtomicBool>,
    pending: Arc<Mutex<Pending>>,
    tx: mpsc::UnboundedSender<String>,
    events: Events,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl std::fmt::Debug for CdpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CdpClient")
            .field("ws_url", &self.ws_url)
            .field("closed", &self.is_closed())
            .finish()
    }
}

#[derive(Deserialize)]
struct Frame {
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    error: Option<FrameError>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    params: Option<Value>,
    #[serde(default, rename = "sessionId")]
    session_id: Option<String>,
}

#[derive(Deserialize)]
struct FrameError {
    code: i64,
    message: String,
}

/// A call's pending entry, removed on drop (a no-op once its reply took it).
struct PendingGuard<'a> {
    pending: &'a Mutex<Pending>,
    id: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        lock(self.pending).remove(&self.id);
    }
}

fn lock(m: &Mutex<Pending>) -> std::sync::MutexGuard<'_, Pending> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Ends the client: waiting calls fail, subscribers see the stream close.
fn shut(closed: &AtomicBool, pending: &Mutex<Pending>, events: &Events, reason: &str) {
    fail_all(closed, pending, reason);
    events
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
}

fn fail_all(closed: &AtomicBool, pending: &Mutex<Pending>, reason: &str) {
    closed.store(true, Ordering::Release);
    for (_, tx) in lock(pending).drain() {
        let _ = tx.send(Err(Error::Transport(reason.to_owned())));
    }
}

fn incoming(text: &str, pending: &Mutex<Pending>, events: &Events) {
    let Ok(f) = serde_json::from_str::<Frame>(text) else {
        return;
    };
    if let Some(id) = f.id {
        if let Some(tx) = lock(pending).remove(&id) {
            let _ = tx.send(match f.error {
                Some(e) => Err(Error::Cdp {
                    code: e.code,
                    message: e.message,
                }),
                None => Ok(f.result.unwrap_or_else(|| Value::Object(Map::new()))),
            });
        }
    } else if let Some(method) = f.method
        && let Some(tx) = events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
    {
        let _ = tx.send(CdpEvent {
            method,
            params: f.params.unwrap_or_else(|| Value::Object(Map::new())),
            session_id: f.session_id,
        });
    }
}

impl CdpClient {
    /// Connects to a `ws://` debugger URL (loopback; no proxy, no TLS).
    pub async fn connect(ws_url: &str, timeout: Duration) -> Result<Self> {
        let cfg = WebSocketConfig::default()
            .max_message_size(Some(MAX_MESSAGE_BYTES))
            .max_frame_size(Some(MAX_MESSAGE_BYTES));
        let (ws, _) = tokio::time::timeout(
            timeout,
            tokio_tungstenite::connect_async_with_config(ws_url, Some(cfg), true),
        )
        .await
        .map_err(|_| Error::Timeout(format!("CDP connect to {ws_url}")))?
        .map_err(|e| Error::Transport(format!("CDP connect to {ws_url}: {e}")))?;
        let (mut sink, mut stream) = ws.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let events: Events = Arc::new(Mutex::new(Some(broadcast::channel(EVENT_CAPACITY).0)));
        let pending: Arc<Mutex<Pending>> = Arc::default();
        let closed = Arc::new(AtomicBool::new(false));
        let (wc, wp, we) = (
            Arc::clone(&closed),
            Arc::clone(&pending),
            Arc::clone(&events),
        );
        let writer = tokio::spawn(async move {
            while let Some(p) = rx.recv().await {
                if let Err(e) = sink.send(Message::Text(p.into())).await {
                    shut(&wc, &wp, &we, &format!("CDP write: {e}"));
                    break;
                }
            }
            let _ = sink.close().await;
        });
        let (rc, rp, re) = (
            Arc::clone(&closed),
            Arc::clone(&pending),
            Arc::clone(&events),
        );
        let reader = tokio::spawn(async move {
            let reason = loop {
                match stream.next().await {
                    Some(Ok(Message::Text(t))) => incoming(t.as_str(), &rp, &re),
                    Some(Ok(Message::Binary(b))) => {
                        if let Ok(t) = std::str::from_utf8(&b) {
                            incoming(t, &rp, &re);
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break "CDP connection closed".to_owned(),
                    Some(Ok(_)) => {}
                    Some(Err(e)) => break format!("CDP read: {e}"),
                }
            };
            shut(&rc, &rp, &re, &reason);
        });
        Ok(Self {
            ws_url: ws_url.to_owned(),
            next_id: AtomicU64::new(1),
            closed,
            pending,
            tx,
            events,
            tasks: Mutex::new(vec![writer, reader]),
        })
    }

    /// Speaks CDP over a `--remote-debugging-pipe` pair (NUL-terminated JSON).
    #[cfg(unix)]
    pub fn from_pipe(
        to_browser: std::os::fd::OwnedFd,
        from_browser: std::os::fd::OwnedFd,
    ) -> Result<Self> {
        use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::unix::pipe;

        let perr = |e: std::io::Error| Error::Transport(format!("CDP pipe: {e}"));
        let mut sink = pipe::Sender::from_owned_fd(to_browser).map_err(perr)?;
        let mut source =
            tokio::io::BufReader::new(pipe::Receiver::from_owned_fd(from_browser).map_err(perr)?);
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let events: Events = Arc::new(Mutex::new(Some(broadcast::channel(EVENT_CAPACITY).0)));
        let pending: Arc<Mutex<Pending>> = Arc::default();
        let closed = Arc::new(AtomicBool::new(false));
        let (wc, wp, we) = (
            Arc::clone(&closed),
            Arc::clone(&pending),
            Arc::clone(&events),
        );
        let writer = tokio::spawn(async move {
            while let Some(p) = rx.recv().await {
                let sent = match sink.write_all(p.as_bytes()).await {
                    Ok(()) => sink.write_all(&[0]).await,
                    Err(e) => Err(e),
                };
                if let Err(e) = sent {
                    shut(&wc, &wp, &we, &format!("CDP pipe write: {e}"));
                    break;
                }
            }
        });
        let (rc, rp, re) = (
            Arc::clone(&closed),
            Arc::clone(&pending),
            Arc::clone(&events),
        );
        let reader = tokio::spawn(async move {
            let limit = MAX_MESSAGE_BYTES as u64 + 1;
            let mut buf = Vec::new();
            let reason = loop {
                buf.clear();
                match (&mut source).take(limit).read_until(0, &mut buf).await {
                    Ok(_) if buf.last() == Some(&0) => {
                        buf.pop();
                        if let Ok(t) = std::str::from_utf8(&buf) {
                            incoming(t, &rp, &re);
                        }
                    }
                    Ok(_) if buf.len() > MAX_MESSAGE_BYTES => {
                        break "CDP pipe message exceeds 64 MiB".to_owned();
                    }
                    Ok(_) => break "CDP pipe closed".to_owned(),
                    Err(e) => break format!("CDP pipe read: {e}"),
                }
            };
            shut(&rc, &rp, &re, &reason);
        });
        Ok(Self {
            ws_url: String::new(),
            next_id: AtomicU64::new(1),
            closed,
            pending,
            tx,
            events,
            tasks: Mutex::new(vec![writer, reader]),
        })
    }

    /// The WebSocket debugger URL; empty over a pipe.
    pub fn ws_url(&self) -> &str {
        &self.ws_url
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Events from now on; the stream closes when the browser goes away (or already has).
    pub fn subscribe(&self) -> broadcast::Receiver<CdpEvent> {
        match self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            Some(tx) => tx.subscribe(),
            None => broadcast::channel(1).1,
        }
    }

    /// One CDP request; `session` targets a flattened target session.
    pub async fn call(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value> {
        self.call_ext(session, method, params, timeout, &|| Duration::ZERO)
            .await
    }

    /// Like [`Self::call`], extending `timeout` by any pause duration reported by `paused`.
    pub async fn call_ext(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
        timeout: Duration,
        paused: &(dyn Fn() -> Duration + Send + Sync),
    ) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut msg = Map::with_capacity(4);
        msg.insert("id".into(), id.into());
        msg.insert("method".into(), method.into());
        if !params.is_null() {
            msg.insert("params".into(), params);
        }
        if let Some(s) = session {
            msg.insert("sessionId".into(), s.into());
        }
        let (tx, mut rx) = oneshot::channel();
        {
            // Check `closed` under the same lock as `pending.insert` so a concurrent `shut()`
            // cannot drain `pending` just before we insert.
            let mut pending = lock(&self.pending);
            if self.is_closed() {
                return Err(Error::Transport("CDP connection is closed".into()));
            }
            pending.insert(id, tx);
        }
        // Removes the entry however this call ends, a dropped future included.
        let _pending = PendingGuard {
            pending: &self.pending,
            id,
        };
        if self.tx.send(Value::Object(msg).to_string()).is_err() {
            return Err(Error::Transport("CDP writer closed".into()));
        }
        let (start, p0) = (tokio::time::Instant::now(), paused());
        loop {
            // While paused the deadline keeps moving with the clock: wait in steps, not a spin.
            let deadline = (start + timeout + paused().saturating_sub(p0))
                .max(tokio::time::Instant::now() + PAUSED_POLL);
            match tokio::time::timeout_at(deadline, &mut rx).await {
                Ok(r) => {
                    return r.unwrap_or_else(|_| Err(Error::Transport("CDP reply dropped".into())));
                }
                Err(_)
                    if tokio::time::Instant::now()
                        < start + timeout + paused().saturating_sub(p0) => {}
                Err(_) => return Err(Error::Timeout(format!("CDP {method}"))),
            }
        }
    }

    pub fn close(&self) {
        shut(
            &self.closed,
            &self.pending,
            &self.events,
            "CDP client closed",
        );
        for t in self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
        {
            t.abort();
        }
    }
}

impl Drop for CdpClient {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A fake browser: answers `Browser.getVersion`, then pushes one event.
    async fn fake() -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(s).await.unwrap();
            while let Some(Ok(Message::Text(t))) = ws.next().await {
                let v: Value = serde_json::from_str(t.as_str()).unwrap();
                let reply = if v["method"] == "Bad.method" {
                    json!({"id": v["id"], "error": {"code": -32601, "message": "'Bad.method' wasn't found"}})
                } else {
                    json!({"id": v["id"], "result": {"product": "ShardX/158", "session": v["sessionId"]}})
                };
                ws.send(Message::Text(reply.to_string().into()))
                    .await
                    .unwrap();
                ws.send(Message::Text(json!({"method": "Target.targetCreated", "params": {"targetInfo": {"type": "page"}}}).to_string().into())).await.unwrap();
            }
        });
        format!("ws://{addr}/devtools/browser/x")
    }

    #[tokio::test]
    async fn calls_errors_and_events() {
        let c = CdpClient::connect(&fake().await, Duration::from_secs(5))
            .await
            .unwrap();
        let mut ev = c.subscribe();
        let v = c
            .call(
                Some("S1"),
                "Browser.getVersion",
                json!({}),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(
            (v["product"].as_str(), v["session"].as_str()),
            (Some("ShardX/158"), Some("S1"))
        );
        assert_eq!(ev.recv().await.unwrap().method, "Target.targetCreated");
        let e = c
            .call(None, "Bad.method", json!({}), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Cdp { code: -32601, .. }), "{e:?}");
        c.close();
        assert!(
            c.call(
                None,
                "Browser.getVersion",
                json!({}),
                Duration::from_secs(1)
            )
            .await
            .is_err()
        );
        // Subscribers see the stream end, and late subscribers get a closed stream.
        loop {
            match ev.recv().await {
                Err(broadcast::error::RecvError::Closed) => break,
                Err(broadcast::error::RecvError::Lagged(_)) | Ok(_) => {}
            }
        }
        assert!(matches!(
            c.subscribe().recv().await,
            Err(broadcast::error::RecvError::Closed)
        ));
    }
}

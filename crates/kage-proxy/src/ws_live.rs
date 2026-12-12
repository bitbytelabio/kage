//! Live WebSocket connections of the proxy, by recorded exchange id: listing them and
//! injecting operator messages (or a close) into a running relay.

use std::sync::Arc;

use kage_engine::{WebSocketData, WsInject};
use serde::Serialize;

use crate::store::{Traffic, unix_now};

/// A WebSocket the proxy is relaying.
#[derive(Debug, Clone, Serialize)]
pub struct LiveWebSocket {
    /// The recorded exchange (`kage://ex/<id>`).
    pub exchange_id: String,
    pub url: String,
    /// Traffic source tag.
    pub tag: String,
    /// Unix seconds.
    pub started: i64,
    /// Messages relayed so far (retained in memory, at most 4096).
    pub messages: usize,
    /// The relay runs (`false` briefly while it starts).
    pub live: bool,
}

pub(crate) struct LiveWs {
    url: String,
    tag: String,
    started: i64,
    data: Arc<WebSocketData>,
}

/// Why a message could not be injected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WsSendError {
    #[error("no live WebSocket with that exchange id (closed, or not relayed by this proxy)")]
    NotLive,
}

impl Traffic {
    pub(crate) fn ws_register(
        &self,
        exchange_id: &str,
        url: String,
        tag: String,
        data: Arc<WebSocketData>,
    ) {
        if exchange_id.is_empty() {
            return;
        }
        self.ws_live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                exchange_id.to_owned(),
                LiveWs {
                    url,
                    tag,
                    started: unix_now(),
                    data,
                },
            );
    }

    pub(crate) fn ws_unregister(&self, exchange_id: &str) {
        self.ws_live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(exchange_id);
    }

    /// The WebSockets being relayed, oldest first.
    pub fn websockets(&self) -> Vec<LiveWebSocket> {
        let g = self.ws_live.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<LiveWebSocket> = g
            .iter()
            .map(|(id, w)| LiveWebSocket {
                exchange_id: id.clone(),
                url: w.url.clone(),
                tag: w.tag.clone(),
                started: w.started,
                messages: w
                    .data
                    .messages
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .len(),
                live: w.data.is_live(),
            })
            .collect();
        out.sort_by(|a, b| {
            a.started
                .cmp(&b.started)
                .then_with(|| a.exchange_id.cmp(&b.exchange_id))
        });
        out
    }

    fn ws_inject(&self, exchange_id: &str, m: WsInject) -> Result<(), WsSendError> {
        let data = self
            .ws_live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(exchange_id)
            .map(|w| Arc::clone(&w.data))
            .ok_or(WsSendError::NotLive)?;
        if data.inject(m) {
            Ok(())
        } else {
            Err(WsSendError::NotLive)
        }
    }

    /// Sends a message into the live WebSocket of `exchange_id`, to the server or to the
    /// client. It is recorded like a relayed one; tamper hooks and intercept skip it.
    pub fn ws_send(
        &self,
        exchange_id: &str,
        to_server: bool,
        binary: bool,
        content: Vec<u8>,
    ) -> Result<(), WsSendError> {
        self.ws_inject(
            exchange_id,
            WsInject::Message {
                to_server,
                binary,
                content,
            },
        )
    }

    /// Closes both sides of the live WebSocket of `exchange_id` with `code` and `reason`.
    pub fn ws_close(
        &self,
        exchange_id: &str,
        code: u16,
        reason: String,
    ) -> Result<(), WsSendError> {
        self.ws_inject(exchange_id, WsInject::Close { code, reason })
    }

    /// Sends a control frame (a ping, pong or close) into the live WebSocket of
    /// `exchange_id`. Pings and pongs are not recorded.
    pub fn ws_control(&self, exchange_id: &str, inject: WsInject) -> Result<(), WsSendError> {
        self.ws_inject(exchange_id, inject)
    }
}

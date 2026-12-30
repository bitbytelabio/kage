//! Live WebSocket connections of the proxy, by recorded exchange id: listing them and
//! injecting operator messages (or a close) into a running relay.

use std::collections::HashSet;
use std::sync::Arc;

use kage_engine::{WebSocketData, WsInject};
use rusqlite::ToSql;
use serde::Serialize;

use crate::error::Result;
use crate::store::agent::parse_cursor;
use crate::store::query::escape_like;
use crate::store::sqlite_pool::row_string;
use crate::store::views::TagsOrHosts;
use crate::store::{Traffic, unix_now};

/// What [`Traffic::websocket_page_of`] selects.
#[derive(Debug, Clone, Copy, Default)]
pub struct WsPageQuery<'a> {
    /// `ws` (also when empty), `sse` or `all`.
    pub kind: &'a str,
    /// Part of the URL, ASCII case ignored; empty matches every URL.
    pub url: &'a str,
    /// As [`PageQuery::tag_prefix`](crate::PageQuery::tag_prefix).
    pub tag_prefix: &'a str,
    /// Only exchanges without a source tag.
    pub untagged: bool,
    /// As [`PageQuery::any_of`](crate::PageQuery::any_of).
    pub any_of: Option<&'a TagsOrHosts>,
}

/// A recorded WebSocket exchange ([`Traffic::websocket_page`]).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct WsRow {
    pub id: String,
    /// Unix seconds of the handshake.
    pub ts: i64,
    pub url: String,
    pub tag: String,
    pub origin: String,
    /// Recorded messages (both directions).
    pub messages: i64,
    /// `ws` (WebSocket) or `sse` (server-sent events).
    pub kind: String,
}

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
    /// Kage opened it (`ws.open`): there is no client side.
    pub owned: bool,
}

pub(crate) struct LiveWs {
    url: String,
    tag: String,
    started: i64,
    data: Arc<WebSocketData>,
    owned: bool,
    abort: Option<tokio::task::AbortHandle>,
}

impl LiveWs {
    pub(crate) fn shutdown(self) {
        self.data.detach_injector();
        if let Some(abort) = self.abort {
            abort.abort();
        }
    }
}

/// Why a message could not be injected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WsSendError {
    #[error("no live WebSocket with that exchange id (closed, or not relayed by this proxy)")]
    NotLive,
    #[error("this WebSocket was opened by Kage (ws.open): it has no client side")]
    NoClient,
}

impl Traffic {
    pub(crate) fn ws_register(
        &self,
        exchange_id: &str,
        url: String,
        tag: String,
        data: Arc<WebSocketData>,
        owned: bool,
    ) {
        if exchange_id.is_empty() {
            return;
        }
        let mut g = self.ws_live.lock().unwrap_or_else(|e| e.into_inner());
        if self.ws_stop.is_cancelled() {
            drop(g);
            data.detach_injector();
            return;
        }
        g.insert(
            exchange_id.to_owned(),
            LiveWs {
                url,
                tag,
                started: unix_now(),
                data,
                owned,
                abort: None,
            },
        );
    }

    /// Atomically registers an owned `ws_open` relay task, aborting it immediately if
    /// [`Traffic::close`] has already cancelled `ws_stop` (or skipping if the relay already ended).
    pub(crate) fn ws_register_owned(
        &self,
        exchange_id: &str,
        url: String,
        tag: String,
        data: Arc<WebSocketData>,
        abort: tokio::task::AbortHandle,
    ) -> bool {
        if exchange_id.is_empty() {
            data.detach_injector();
            abort.abort();
            return false;
        }
        let mut g = self.ws_live.lock().unwrap_or_else(|e| e.into_inner());
        if self.ws_stop.is_cancelled() {
            drop(g);
            data.detach_injector();
            abort.abort();
            return false;
        }
        if !data.is_live() {
            return false;
        }
        g.insert(
            exchange_id.to_owned(),
            LiveWs {
                url,
                tag,
                started: unix_now(),
                data,
                owned: true,
                abort: Some(abort),
            },
        );
        true
    }

    pub(crate) fn ws_unregister(&self, exchange_id: &str) {
        self.ws_live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(exchange_id);
    }

    /// Recorded WebSocket (`kind` `ws`), event-stream (`sse`) or both (`all`) exchanges, newest
    /// first: those whose URL contains `url` (ASCII case ignored), only `live_only_ids` when
    /// given, from `cursor` (`"{ts}:{id}"`). Also returns the next page's cursor.
    pub fn websocket_page(
        &self,
        kind: &str,
        url: &str,
        live_only_ids: Option<&HashSet<String>>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<WsRow>, Option<String>)> {
        let q = WsPageQuery {
            kind,
            url,
            ..WsPageQuery::default()
        };
        self.websocket_page_of(&q, live_only_ids, cursor, limit)
    }

    /// [`Traffic::websocket_page`] of the exchanges `q` selects.
    pub fn websocket_page_of(
        &self,
        q: &WsPageQuery<'_>,
        live_only_ids: Option<&HashSet<String>>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<WsRow>, Option<String>)> {
        let WsPageQuery { kind, url, .. } = *q;
        self.flush();
        let limit = limit.clamp(1, 500);
        const WS: &str = "(status = 101 AND content_type = 'websocket')";
        const SSE: &str = "(content_type LIKE '%text/event-stream%')";
        let filter = match kind {
            "sse" => SSE.to_owned(),
            "all" => format!("({WS} OR {SSE})"),
            _ => WS.to_owned(),
        };
        let mut sql = format!(
            "SELECT id, ts, url, tag, origin, (SELECT COUNT(*) FROM stream_messages s WHERE s.exchange_id = exchanges.id AND s.direction <> 'meta'), CASE WHEN content_type = 'websocket' THEN 'ws' ELSE 'sse' END FROM exchanges WHERE {filter}",
        );
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        if !url.is_empty() {
            sql.push_str(" AND url LIKE ? ESCAPE '\\'");
            args.push(Box::new(format!("%{}%", escape_like(url))));
        }
        let (senders, sent) = self.senders_where(q.tag_prefix, q.untagged, q.any_of)?;
        if !senders.is_empty() {
            sql.push_str(" AND ");
            sql.push_str(&senders);
            args.extend(sent);
        }
        if let Some(ids) = live_only_ids {
            if ids.is_empty() {
                return Ok((Vec::new(), None));
            }
            sql.push_str(&format!(" AND id IN ({})", vec!["?"; ids.len()].join(",")));
            for id in ids {
                args.push(Box::new(id.clone()));
            }
        }
        if let Some(c) = cursor.filter(|c| !c.is_empty()) {
            let (ts, id) = parse_cursor(c)?;
            sql.push_str(" AND (ts < ? OR (ts = ? AND id < ?))");
            args.push(Box::new(ts));
            args.push(Box::new(ts));
            args.push(Box::new(id));
        }
        sql.push_str(" ORDER BY ts DESC, id DESC LIMIT ?");
        args.push(Box::new(limit as i64 + 1));
        let refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        let mut rows = self.db.with_conn(|c| {
            let mut stmt = c.prepare(&sql)?;
            let mut rs = stmt.query(refs.as_slice())?;
            let mut out = Vec::new();
            while let Some(r) = rs.next()? {
                out.push(WsRow {
                    id: row_string(r, 0)?,
                    ts: r.get(1)?,
                    url: row_string(r, 2)?,
                    tag: row_string(r, 3)?,
                    origin: row_string(r, 4)?,
                    messages: r.get(5)?,
                    kind: row_string(r, 6)?,
                });
            }
            Ok(out)
        })?;
        let mut next = None;
        if rows.len() > limit {
            rows.truncate(limit);
            next = rows.last().map(|r| format!("{}:{}", r.ts, r.id));
        }
        Ok((rows, next))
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
                owned: w.owned,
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
        let (data, owned) = self
            .ws_live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(exchange_id)
            .map(|w| (Arc::clone(&w.data), w.owned))
            .ok_or(WsSendError::NotLive)?;
        let to_client = match &m {
            WsInject::Message { to_server, .. }
            | WsInject::Ping { to_server, .. }
            | WsInject::Pong { to_server, .. } => !to_server,
            WsInject::Close { to, .. } => *to == Some(false),
        };
        if owned && to_client {
            return Err(WsSendError::NoClient);
        }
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

    /// Sends a Close with `code` and `reason` into the live WebSocket of `exchange_id`: to
    /// both sides (`to: None`), or to the server (`Some(true)`) or client (`Some(false)`) only.
    pub fn ws_close(
        &self,
        exchange_id: &str,
        code: u16,
        reason: String,
        to: Option<bool>,
    ) -> Result<(), WsSendError> {
        self.ws_inject(exchange_id, WsInject::Close { code, reason, to })
    }

    /// Sends a control frame (a ping, pong or close) into the live WebSocket of
    /// `exchange_id`. Pings and pongs are not recorded.
    pub fn ws_control(&self, exchange_id: &str, inject: WsInject) -> Result<(), WsSendError> {
        self.ws_inject(exchange_id, inject)
    }
}

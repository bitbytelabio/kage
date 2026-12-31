//! WebSocket and SSE stream recording using `kage-engine`'s
//! public `Mutex` (zero reflection / zero `unsafe`), limits + `'meta'` row, and pagination.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use http::Uri;
use http::uri::Authority;
use kage_engine::{Flow, MessageEditor, SseData, WebSocketData, uri_host_port, uri_hostname};
use kage_query::url::template_path;
use kage_rewrite as rewrite;
use rusqlite::{ToSql, params};
use serde::{Deserialize, Serialize};
use tracing::error;

use crate::error::{Error, RecordError, RecordStep, Result};
use crate::rewrite::edits;
use crate::rewrite::flow::{Sink, applied_rules, flow_server_ip, write_trace};
use crate::rewrite::mask::MASK;
use crate::rewrite::secrets::Secrets;
use crate::store::sqlite_pool::{
    DbError, TextBytes, TxGuard, row_bytes, row_opt_string, row_string,
};
use crate::store::text_index::{BodyText, IndexText};
use crate::store::versions::META_COLS;
use crate::store::views::scan_exchange_meta;
use crate::store::{
    Changes, EditedBy, ExchangeEvent, INSERT_EXCHANGE_SQL, MAX_STREAM_BYTES, MAX_STREAM_MESSAGES,
    MAX_STREAM_PAYLOAD, PreparedBody, RequestView, ResponseView, StoredBody, Traffic, Version,
    binary_tag, clip_bytes, head_header, opt_nonempty, truncate_utf8, unix_now,
};

pub(crate) const WS_TEXT: i32 = 1;
pub(crate) const WS_BINARY: i32 = 2;
pub(crate) const STREAM_PREVIEW: usize = 4 * 1024;
pub(crate) const MAX_STREAM_INLINE: usize = STREAM_PREVIEW;
pub(crate) const TOOL_STREAM_PREVIEW: usize = 1024;

/// Provenance and metadata of a recorded stream exchange (WebSocket / SSE).
#[derive(Debug, Default)]
pub(crate) struct StreamStartMeta {
    pub tag: String,
    pub origin: String,
    pub parent_id: String,
    pub ip: String,
    pub annotation: crate::intercept::Annotation,
    pub changes: Changes,
}

#[derive(Debug, Default)]
pub(crate) struct StreamState {
    pub id: String,
    pub consumed: usize,
    pub seq: i64,
    pub stored: usize,
    pub stored_bytes: i64,
    pub dropped: bool,
    pub dropped_msgs: i64,
    pub dropped_bytes: i64,
    pub req_bytes: i64,
    pub resp_bytes: i64,
    /// What sensitive rules wrote to the request or its messages, not to be stored of those that
    /// follow.
    pub secrets: Secrets,
}

struct StreamRow {
    ts: i64,
    direction: &'static str,
    kind: i32,
    event: String,
    event_id: String,
    retry: i32,
    size: i32,
    payload: Vec<u8>,
    truncated: bool,
    ctype: &'static str,
    edit: Option<RowEdit>,
}

/// What happened to a WebSocket message on its way.
#[derive(Default)]
struct RowEdit {
    dropped: bool,
    /// The proxy wrote it to the client: the server never sent it.
    injected: bool,
    /// A value of a sensitive rule was hidden in what its sender sent.
    hid: bool,
    by: Vec<MessageEditor>,
    /// The other version: what the client sent, or got.
    other: Option<Vec<u8>>,
}

/// One recorded WebSocket message or SSE event: a message to the server as it got it, one from
/// the server as it sent it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamMessage {
    pub seq: i64,
    pub ts: i64,
    pub direction: String,
    pub kind: i32,
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub retry: i32,
    pub size: i32,
    pub payload: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub encoding: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub blob: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    /// Changed on its way: [`Version::Original`] and [`Version::Edited`] differ.
    #[serde(default, skip_serializing_if = "is_false")]
    pub edited: bool,
    /// Not passed on to the other side.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dropped: bool,
    /// A sensitive rule changed it, or it repeats what one wrote: [`MASK`](crate::MASK) stands
    /// for the changed version or the repeated value.
    #[serde(default, skip_serializing_if = "is_false")]
    pub masked: bool,
    /// Who changed or dropped it, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edited_by: Vec<EditedBy>,
}

/// Paginated stream messages with separate row total (`total`, incl. `meta`) and `message_total`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamMessagePage {
    pub items: Vec<StreamMessage>,
    pub total: i32,
    pub message_total: i32,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Sink {
    pub(crate) fn start_stream_readonly(&self, flow: &Flow, kind: &str) {
        let Some(t) = self.t.upgrade() else {
            return;
        };
        let st_arc = Arc::new(Mutex::new(StreamState::default()));
        let mut st = st_arc.lock().unwrap_or_else(|e| e.into_inner());
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(flow.id, Arc::clone(&st_arc));

        let (replay, bypass) = self.take_replay(flow);
        let (origin, parent_id, replay_tx) = match replay {
            Some(info) => (info.origin, info.parent_id, info.replay_tx),
            None => (crate::origin::PROXY.to_owned(), String::new(), None),
        };
        let annotation = t.intercept().take_note(&flow.id);
        // Capture paused: proxied streams are not recorded; tool replays always are.
        if origin == crate::origin::PROXY && !t.capture_on() {
            return;
        }
        // Rules, hooks and Intercept never change a handshake.
        let rq = RequestView::sent(flow);
        let rs = ResponseView::received(flow);
        let lines = if bypass {
            Vec::new()
        } else {
            self.handshake_trace(&t, flow)
        };
        let meta = StreamStartMeta {
            tag: self.conn_tag(flow),
            origin,
            parent_id,
            ip: flow_server_ip(flow),
            annotation,
            changes: Changes {
                lines,
                ..Changes::default()
            },
        };
        match t.record_stream_start(&rq, &rs, kind, &meta) {
            Ok(id) => {
                if let Some(tx) = replay_tx {
                    let _ = tx.send(id.clone());
                }
                if kind == "websocket"
                    && let Some(ws) = &flow.websocket
                {
                    t.ws_register(
                        &id,
                        flow.request.url.to_string(),
                        meta.tag,
                        Arc::clone(ws),
                        false,
                    );
                }
                st.id = id;
            }
            Err(err) => {
                let (rewritten, rule_ids) = applied_rules(&meta.changes.lines);
                if rewritten {
                    let host = uri_hostname(&flow.request.url);
                    error!(
                        kind = %kind,
                        host = %host,
                        step = %err.step.as_str(),
                        rules = ?rule_ids,
                        "[traffic] failed to record rewritten stream"
                    );
                } else {
                    error!(
                        kind = %kind,
                        url = %flow.request.url.to_string(),
                        err = %err,
                        "[traffic] failed to record stream"
                    );
                }
            }
        }
    }

    pub(crate) fn start_sse_stream(&self, flow: &mut Flow) {
        let Some(t) = self.t.upgrade() else {
            return;
        };
        let st_arc = Arc::new(Mutex::new(StreamState::default()));
        let mut st = st_arc.lock().unwrap_or_else(|e| e.into_inner());
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(flow.id, Arc::clone(&st_arc));
        if flow.response.is_none() {
            self.forget_flow_by_ref(flow);
            return;
        }
        let (replay, bypass) = self.take_replay(flow);
        let ip = flow_server_ip(flow);
        if !bypass {
            self.rewrite_sse_head(&t, flow);
        }
        let (origin, parent_id, replay_tx) = match replay {
            Some(info) => (info.origin, info.parent_id, info.replay_tx),
            None => (crate::origin::PROXY.to_owned(), String::new(), None),
        };
        let annotation = t.intercept().take_note(&flow.id);
        // Capture paused: proxied streams are rewritten, not recorded; tool replays always are.
        if origin == crate::origin::PROXY && !t.capture_on() {
            return;
        }
        if let Some(e) = flow.ext.get::<edits::FlowEdits>() {
            st.secrets = e.secrets.clone();
        }
        let (rq, rs, changes) = edits::take_record(flow);
        let meta = StreamStartMeta {
            tag: self.conn_tag(flow),
            origin,
            parent_id,
            ip,
            annotation,
            changes,
        };
        match t.record_stream_start(&rq, &rs, "sse", &meta) {
            Ok(id) => {
                if let Some(tx) = replay_tx {
                    let _ = tx.send(id.clone());
                }
                st.id = id;
                st.req_bytes = rq.body.len() as i64;
            }
            Err(err) => {
                let (rewritten, rule_ids) = applied_rules(&meta.changes.lines);
                if rewritten {
                    let host = uri_hostname(&flow.request.url);
                    error!(
                        kind = "sse",
                        host = %host,
                        step = %err.step.as_str(),
                        rules = ?rule_ids,
                        "[traffic] failed to record rewritten stream"
                    );
                } else {
                    error!(
                        kind = "sse",
                        url = %flow.request.url.to_string(),
                        err = %err,
                        "[traffic] failed to record stream"
                    );
                }
            }
        }
    }

    pub(crate) fn on_ws_message(&self, flow: &Flow) {
        let Some(t) = self.t.upgrade() else {
            return;
        };
        let Some(ws) = &flow.websocket else {
            return;
        };
        let Some(st_arc) = self
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&flow.id)
            .cloned()
        else {
            return;
        };
        let mut st = st_arc.lock().unwrap_or_else(|e| e.into_inner());
        let rows = ws_messages_since(ws, &mut st);
        t.persist_stream(&mut st, rows);
    }

    pub(crate) fn on_sse_message(&self, flow: &Flow) {
        let Some(t) = self.t.upgrade() else {
            return;
        };
        let Some(sse) = &flow.sse else {
            return;
        };
        let Some(st_arc) = self
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&flow.id)
            .cloned()
        else {
            return;
        };
        let mut st = st_arc.lock().unwrap_or_else(|e| e.into_inner());
        let rows = sse_events_since(sse, &mut st);
        t.persist_stream(&mut st, rows);
    }

    pub(crate) fn on_ws_end(&self, flow: &Flow) {
        let Some(t) = self.t.upgrade() else {
            return;
        };
        let Some(st_arc) = self
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&flow.id)
        else {
            return;
        };
        let mut st = st_arc.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ws) = &flow.websocket {
            let rows = ws_messages_since(ws, &mut st);
            t.persist_stream(&mut st, rows);
        }
        t.ws_unregister(&st.id);
        t.finish_stream(&st);
    }

    pub(crate) fn on_sse_end(&self, flow: &Flow) {
        let Some(t) = self.t.upgrade() else {
            return;
        };
        let Some(st_arc) = self
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&flow.id)
        else {
            return;
        };
        let mut st = st_arc.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sse) = &flow.sse {
            let rows = sse_events_since(sse, &mut st);
            t.persist_stream(&mut st, rows);
        }
        t.finish_stream(&st);
    }
}

/// Messages added since the last call, each in the version the server got or sent.
fn ws_messages_since(ws: &WebSocketData, st: &mut StreamState) -> Vec<StreamRow> {
    let fresh = ws.messages_since(&mut st.consumed);
    let mut rows = Vec::with_capacity(fresh.len());
    for m in fresh {
        // Whatever a sensitive rule made of it: none of it is stored.
        let masked = m.edited_by.iter().any(|b| b.sensitive) && m.original.is_some();
        let mut hid = false;
        let mut hide = |b: &mut Vec<u8>| hid |= st.secrets.hide_in(b);
        let mut edited = m.content;
        let mut original = m.original;
        // What the client itself sent stays as it came.
        if !m.from_client {
            hide(original.as_mut().unwrap_or(&mut edited));
        }
        if masked {
            let made = std::mem::replace(&mut edited, MASK.as_bytes().to_vec());
            let configured = m.edited_by.iter().flat_map(|b| b.secrets.iter().cloned());
            let configured: Vec<String> = configured.collect();
            let before = original.as_deref().unwrap_or_default();
            st.secrets.learn_message(&made, before, &configured);
        } else if original.is_some() {
            hide(&mut edited);
        }
        let (wire, other) = match original {
            // Nothing went out: what its sender sent is all there is.
            Some(original) if m.dropped => (original, None),
            Some(original) if m.from_client => (edited, Some(original)),
            Some(original) => (original, Some(edited)),
            None => (edited, None),
        };
        if !m.from_client {
            st.resp_bytes += wire.len() as i64;
        } else if !m.dropped {
            st.req_bytes += wire.len() as i64;
        }
        let mut row = ws_row(m.from_client, m.msg_type, wire, m.timestamp);
        let injected = m.injected && !m.from_client;
        row.edit = (m.dropped || injected || hid || other.is_some()).then_some(RowEdit {
            dropped: m.dropped,
            injected,
            hid,
            by: m.edited_by,
            other,
        });
        rows.push(row);
    }
    rows
}

/// The stored row of one WebSocket message.
fn ws_row(from_client: bool, kind: i32, payload: Vec<u8>, at: SystemTime) -> StreamRow {
    let ctype = if kind == WS_BINARY {
        "application/octet-stream"
    } else {
        "text/plain; charset=utf-8"
    };
    let ts = at
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    StreamRow {
        ts,
        direction: if from_client { "c2s" } else { "s2c" },
        kind,
        event: String::new(),
        event_id: String::new(),
        retry: 0,
        size: i32::try_from(payload.len()).unwrap_or(i32::MAX),
        payload,
        truncated: false,
        ctype,
        edit: None,
    }
}

fn sse_events_since(sse: &SseData, st: &mut StreamState) -> Vec<StreamRow> {
    let fresh = sse.events_since(&mut st.consumed);
    let mut rows = Vec::with_capacity(fresh.len());
    for e in fresh {
        st.resp_bytes += e.raw.len() as i64;
        let ts = e
            .time
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut payload = e.data.into_bytes();
        let hid = st.secrets.hide_in(&mut payload);
        let size = i32::try_from(payload.len()).unwrap_or(i32::MAX);
        rows.push(StreamRow {
            ts,
            direction: "s2c",
            kind: 0,
            event: e.event,
            event_id: e.id,
            retry: e.retry,
            size,
            payload,
            truncated: false,
            ctype: "text/event-stream",
            edit: hid.then(|| RowEdit {
                hid,
                ..RowEdit::default()
            }),
        });
    }
    rows
}

fn stream_display_url(req_method: &str, req_url: &Uri, kind: &str) -> (String, String, String) {
    if kind == "websocket" && req_method.eq_ignore_ascii_case("CONNECT") {
        let pq = rewrite::request_uri(req_url);
        let display = format!("ws://{}{pq}", uri_host_port(req_url));
        let path = if req_url.path().is_empty() {
            "/"
        } else {
            req_url.path()
        };
        return ("GET".to_owned(), display, template_path(path));
    }
    let ws_scheme = match req_url.scheme_str() {
        _ if kind != "websocket" => None,
        None => Some("ws"),
        Some(s) if s.eq_ignore_ascii_case("http") => Some("ws"),
        Some(s) if s.eq_ignore_ascii_case("https") => Some("wss"),
        Some(_) => None,
    };
    let display = match ws_scheme {
        Some(scheme) => format!(
            "{scheme}://{}{}",
            req_url.authority().map_or("", Authority::as_str),
            rewrite::request_uri(req_url)
        ),
        None => req_url.to_string(),
    };
    (
        req_method.to_owned(),
        display,
        template_path(req_url.path()),
    )
}

impl Traffic {
    pub(crate) fn record_stream_start(
        &self,
        rq: &RequestView,
        rs: &ResponseView,
        kind: &str,
        meta: &StreamStartMeta,
    ) -> Result<String, RecordError> {
        let changes = &meta.changes;
        let marks = changes.marks();
        let now = unix_now();
        let id = self.new_exchange_id(now);
        let (method, display, tmpl, host) = if let Some(u) = &rq.url {
            let (m, d, tm) = stream_display_url(&rq.method, u, kind);
            let h = uri_hostname(u).to_ascii_lowercase();
            (m, d, tm, h)
        } else {
            (
                rq.method.clone(),
                String::new(),
                String::new(),
                String::new(),
            )
        };
        let req_head = rq.head.as_str();
        let (status, ct, resp_head) = if kind == "sse" {
            (
                rs.status,
                head_header(&rs.head, "Content-Type"),
                rs.head.clone(),
            )
        } else {
            (
                101,
                "websocket".to_owned(),
                // The answer's header lines, when it was seen.
                format!(
                    "HTTP/1.1 101 Switching Protocols\n{}",
                    rs.head.split_once('\n').map_or("", |(_, fields)| fields)
                ),
            )
        };

        let req_b = self.prepare_body(&rq.body, &head_header(req_head, "Content-Type"));
        let trace = self.prepare_trace(&changes.lines);
        let others = self.prepare_others(changes, &rq.body, &[]);
        // The messages are stored apart: the response has no body.
        let index = self.fts.then(|| {
            IndexText::new(
                &display,
                req_head,
                Cow::Owned(BodyText::of(req_head, &rq.body)),
                &resp_head,
                Cow::Owned(BodyText::none()),
            )
        });

        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let req_b = self.adopt_body(req_b);
        let trace: Vec<_> = trace.into_iter().map(|b| self.adopt_body(b)).collect();
        let mut tx = self
            .db
            .begin()
            .map_err(RecordError::at(RecordStep::BeginTx))?;
        crate::store::clear_replaced_exchange(&mut tx, &id, self.fts)?;
        tx.exec(
            INSERT_EXCHANGE_SQL,
            params![
                id,
                now,
                host,
                method,
                tmpl,
                display,
                status,
                ct,
                rq.body.len() as i64,
                0i64,
                meta.origin,
                meta.tag,
                meta.parent_id,
                "",
                rq.proto,
                meta.ip,
                0i64,
                -1i64,
                -1i64,
                -1i64,
                index.as_ref().map_or(0, |i| i.rev),
                marks.bits(),
                "",
                "",
                0i64
            ],
        )
        .map_err(RecordError::at(RecordStep::WriteIndex))?;
        let rowid = tx.last_insert_rowid();
        tx.exec(
            "INSERT INTO open_streams(exchange_id) VALUES(?)",
            params![id],
        )
        .map_err(RecordError::at(RecordStep::WriteIndex))?;
        tx.exec(
            "INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)\nVALUES(?,?,?,?,?,NULL,NULL)",
            params![
                id,
                TextBytes(req_head.as_bytes()),
                req_b.inline.as_deref(),
                opt_nonempty(&req_b.hash),
                TextBytes(resp_head.as_bytes())
            ],
        )
        .map_err(RecordError::at(RecordStep::WriteBody))?;
        if !req_b.hash.is_empty() {
            tx.exec(
                "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                params![req_b.hash, id],
            )
            .map_err(RecordError::at(RecordStep::RegisterBlobRef))?;
        }
        write_trace(&mut tx, &id, &changes.lines, &trace)?;
        self.write_others(&tx, &id, changes, others)?;
        if let Some(index) = &index {
            index
                .insert(&tx, rowid)
                .map_err(RecordError::at(RecordStep::WriteFullText))?;
        }
        tx.commit().map_err(RecordError::at(RecordStep::Commit))?;
        drop(_guard);
        self.emit(ExchangeEvent {
            id: id.clone(),
            ts: now,
            tag: meta.tag.clone(),
            origin: meta.origin.clone(),
            parent_id: meta.parent_id.clone(),
            proto: rq.proto.clone(),
            ip: meta.ip.clone(),
            host,
            method,
            url: display,
            url_template: tmpl,
            status,
            content_type: ct,
            resp_len: 0,
            rewritten: !marks.edited.is_empty(),
            edited: marks.edited,
            dropped: marks.dropped,
            hl: meta.annotation.hl.clone(),
            note: meta.annotation.note.clone(),
        });
        Ok(id)
    }

    /// Records a finished WebSocket replay: the handshake `rq` and its messages
    /// `(from_client, kind, payload, at)` in order, under the stream limits of a capture.
    pub(crate) fn record_ws_replay(
        &self,
        rq: &RequestView,
        rs: &ResponseView,
        tag: &str,
        origin: &str,
        parent_id: &str,
        msgs: Vec<(bool, i32, Vec<u8>, SystemTime)>,
    ) -> Result<String, RecordError> {
        let meta = StreamStartMeta {
            tag: tag.to_owned(),
            origin: origin.to_owned(),
            parent_id: parent_id.to_owned(),
            ..StreamStartMeta::default()
        };
        let id = self.record_stream_start(rq, rs, "websocket", &meta)?;
        let mut st = StreamState {
            id: id.clone(),
            ..StreamState::default()
        };
        let rows = msgs
            .into_iter()
            .map(|(from_client, kind, payload, at)| {
                if from_client {
                    st.req_bytes += payload.len() as i64;
                } else {
                    st.resp_bytes += payload.len() as i64;
                }
                ws_row(from_client, kind, payload, at)
            })
            .collect();
        self.persist_stream(&mut st, rows);
        self.finish_stream(&st);
        Ok(id)
    }

    /// Stores the messages `ws` logged since the last call (a socket Kage relays itself).
    pub(crate) fn persist_ws(&self, ws: &WebSocketData, st: &mut StreamState) {
        let rows = ws_messages_since(ws, st);
        self.persist_stream(st, rows);
    }

    fn persist_stream(&self, st: &mut StreamState, rows: Vec<StreamRow>) {
        if st.id.is_empty() || rows.is_empty() {
            return;
        }
        let mut keep = Vec::with_capacity(rows.len());
        let mut add_meta = false;
        for mut r in rows {
            if r.payload.len() > MAX_STREAM_PAYLOAD {
                r.payload.truncate(MAX_STREAM_PAYLOAD);
                r.truncated = true;
            }
            let cost = stream_stored_cost(&r);
            if st.dropped
                || st.stored >= MAX_STREAM_MESSAGES
                || st.stored_bytes + cost > MAX_STREAM_BYTES
            {
                if !st.dropped {
                    st.dropped = true;
                    add_meta = true;
                }
                st.dropped_msgs += 1;
                st.dropped_bytes += i64::from(r.size);
                continue;
            }
            st.stored += 1;
            st.stored_bytes += cost;
            keep.push(r);
        }
        let meta = if add_meta {
            Some(stream_meta_payload(st))
        } else {
            None
        };
        if keep.is_empty() && meta.is_none() {
            return;
        }

        // Hashing and compression need no lock.
        let bodies: Vec<_> = keep
            .iter()
            .map(|r| {
                let other = r.edit.as_ref().and_then(|e| e.other.as_deref());
                (
                    self.prepare_body_at(&r.payload, r.ctype, MAX_STREAM_INLINE),
                    other.map(|o| self.prepare_body_at(o, r.ctype, MAX_STREAM_INLINE)),
                )
            })
            .collect();

        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let mut prepared = Vec::with_capacity(keep.len());
        for (r, (body, other)) in keep.iter().zip(bodies) {
            st.seq += 1;
            let body = self.adopt_message(r.kind, body, &r.payload);
            let other = other.map(|o| {
                let payload = r.edit.as_ref().and_then(|e| e.other.as_deref());
                self.adopt_message(r.kind, o, payload.unwrap_or_default())
            });
            prepared.push((r, st.seq, body, other));
        }
        let meta_seq = if meta.is_some() {
            st.seq += 1;
            st.seq
        } else {
            0
        };

        let mut tx = match self.db.begin() {
            Ok(tx) => tx,
            Err(err) => {
                error!(exchange_id = %st.id, step = "begin tx", err = %err, "[traffic] failed to record stream messages");
                return;
            }
        };
        for (p, seq, body, other) in prepared {
            let inline: &[u8] = body.inline.as_deref().unwrap_or(&[]);
            if let Err(err) = self.write_message_edit(&tx, &st.id, seq, p, other) {
                error!(seq = seq, exchange_id = %st.id, err = %err, "[traffic] failed to record stream message edit");
                return;
            }
            if let Err(err) = tx.exec(
                "INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated)\nVALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                params![
                    st.id,
                    seq,
                    p.ts,
                    p.direction,
                    p.kind,
                    p.event,
                    p.event_id,
                    p.retry,
                    p.size,
                    inline,
                    opt_nonempty(&body.hash),
                    i32::from(p.truncated)
                ],
            ) {
                error!(seq = seq, exchange_id = %st.id, err = %err, "[traffic] failed to record stream message");
                return;
            }
            if !body.hash.is_empty()
                && let Err(err) = tx.exec(
                    "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                    params![body.hash, st.id],
                )
            {
                error!(seq = seq, exchange_id = %st.id, err = %err, "[traffic] failed to register stream message blob ref");
                return;
            }
        }
        if let Some(m) = meta
            && let Err(err) = tx.exec(
                "INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload)\nVALUES(?,?,?,'meta',0,?,?)",
                params![st.id, meta_seq, unix_now(), m.len() as i64, m.as_slice()],
            )
        {
            error!(exchange_id = %st.id, err = %err, "[traffic] failed to record stream limit marker");
            return;
        }
        if let Err(err) = tx.commit() {
            error!(exchange_id = %st.id, step = "commit", err = %err, "[traffic] failed to record stream messages");
        }
    }

    /// Stores a prepared message payload. A spilled text WS or SSE frame keeps a UTF-8 preview
    /// inline even when it contains NUL bytes (avoiding `prepare_body_at`'s synthetic
    /// `[binary ...]` tag).
    fn adopt_message<'p>(
        &self,
        kind: i32,
        body: PreparedBody<'p>,
        payload: &[u8],
    ) -> StoredBody<'p> {
        let mut body = self.adopt_body(body);
        if !body.hash.is_empty() && kind != WS_BINARY {
            body.inline = Some(truncate_utf8(payload, STREAM_PREVIEW).into_bytes().into());
        }
        body
    }

    /// Writes what happened to message `seq` on its way, if anything did.
    fn write_message_edit(
        &self,
        tx: &TxGuard,
        id: &str,
        seq: i64,
        row: &StreamRow,
        other: Option<StoredBody<'_>>,
    ) -> Result<(), DbError> {
        let Some(e) = &row.edit else {
            return Ok(());
        };
        let by: Vec<EditedBy> =
            e.by.iter()
                .map(|b| EditedBy {
                    kind: b.kind.to_owned(),
                    id: b.id,
                    name: b.name.clone(),
                    fields: Vec::new(),
                    sensitive: b.sensitive,
                })
                .chain(
                    [(e.hid, KIND_HIDDEN), (e.injected, KIND_INJECTED)]
                        .into_iter()
                        .filter(|(is, _)| *is)
                        .map(|(_, kind)| EditedBy {
                            kind: kind.to_owned(),
                            ..EditedBy::default()
                        }),
                )
                .collect();
        let hash = other.as_ref().and_then(|b| opt_nonempty(&b.hash));
        tx.exec(
            "INSERT OR REPLACE INTO stream_message_edits(exchange_id,seq,dropped,edited_by,size,payload,payload_blob) VALUES(?,?,?,?,?,?,?)",
            params![
                id,
                seq,
                e.dropped,
                serde_json::to_string(&by).unwrap_or_else(|_| "[]".to_owned()),
                e.other.as_ref().map_or(0, Vec::len) as i64,
                // An empty payload is not NULL, which says there is no other version.
                other.as_ref().map(|b| b.inline.as_deref().unwrap_or_default()),
                hash
            ],
        )?;
        if let Some(hash) = hash {
            tx.exec(
                "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                params![hash, id],
            )?;
        }
        Ok(())
    }

    pub(crate) fn finish_stream(&self, st: &StreamState) {
        if st.id.is_empty() {
            return;
        }
        let guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(err) = self.db.exec(
            "UPDATE exchanges SET req_len=?, resp_len=? WHERE id=?",
            params![st.req_bytes, st.resp_bytes, st.id],
        ) {
            error!(exchange_id = %st.id, err = %err, "[traffic] failed to record stream sizes");
        }
        if st.dropped {
            let meta = stream_meta_payload(st);
            match self.db.exec(
                "UPDATE stream_messages SET payload=?, size=? WHERE exchange_id=? AND direction='meta'",
                params![meta.as_slice(), meta.len() as i64, st.id],
            ) {
                Ok(0) => {
                    let meta_seq = st.seq + 1;
                    if let Err(err) = self.db.exec(
                        "INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload)\nVALUES(?,?,?,'meta',0,?,?)",
                        params![st.id, meta_seq, unix_now(), meta.len() as i64, meta.as_slice()],
                    ) {
                        error!(exchange_id = %st.id, err = %err, "[traffic] failed to insert stream limit marker");
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    error!(exchange_id = %st.id, err = %err, "[traffic] failed to update stream limit marker");
                }
            }
        }
        // Last: readers take a stream that is not open for whole.
        if let Err(err) = self.db.exec(
            "DELETE FROM open_streams WHERE exchange_id=?",
            params![st.id],
        ) {
            error!(exchange_id = %st.id, err = %err, "[traffic] failed to record the end of a stream");
        }
        drop(guard);
        if self.stream_ends.receiver_count() == 0 {
            return;
        }
        match self.db.query_row(
            &format!("SELECT {META_COLS} FROM exchanges WHERE id=?"),
            params![st.id],
            scan_exchange_meta,
        ) {
            Ok(meta) => {
                let _ = self.stream_ends.send(meta.into());
            }
            // Deleted while it was open.
            Err(DbError::NoRows) => {}
            Err(err) => {
                error!(exchange_id = %st.id, err = %err, "[traffic] failed to announce the end of a stream");
            }
        }
    }

    /// Returns one page of an exchange's stream messages in arrival order.
    pub fn stream_messages(
        &self,
        exchange_id: &str,
        offset: i32,
        limit: i32,
    ) -> Result<(Vec<StreamMessage>, i32)> {
        self.stream_messages_by_direction(exchange_id, "", offset, limit)
    }

    /// Returns one direction-filtered page (`""`, `"c2s"`, or `"s2c"`) of stream messages.
    pub fn stream_messages_by_direction(
        &self,
        exchange_id: &str,
        direction: &str,
        offset: i32,
        limit: i32,
    ) -> Result<(Vec<StreamMessage>, i32)> {
        let page = self.stream_message_page_by_direction(exchange_id, direction, offset, limit)?;
        Ok((page.items, page.total))
    }

    /// Returns stream message page with both pagination `total` and `message_total` (excl. `meta`).
    pub fn stream_message_page_by_direction(
        &self,
        exchange_id: &str,
        direction: &str,
        offset: i32,
        limit: i32,
    ) -> Result<StreamMessagePage> {
        self.stream_message_page_at(exchange_id, direction, Version::Wire, offset, limit)
    }

    /// [`Traffic::stream_message_page_by_direction`] with edited messages in `version`.
    pub fn stream_message_page_at(
        &self,
        exchange_id: &str,
        direction: &str,
        version: Version,
        offset: i32,
        limit: i32,
    ) -> Result<StreamMessagePage> {
        let (cond, dir_arg) = match direction {
            "" => ("", None),
            "c2s" | "s2c" => (" AND m.direction IN (?, 'meta')", Some(direction)),
            _ => return Err(Error::BadStreamDirection),
        };
        let limit = if limit <= 0 { 50 } else { limit.min(1000) };
        let offset = offset.max(0);

        let mut base_args: Vec<Box<dyn ToSql>> = vec![Box::new(exchange_id.to_owned())];
        if let Some(d) = dir_arg {
            base_args.push(Box::new(d.to_owned()));
        }
        let base_refs: Vec<&dyn ToSql> = base_args.iter().map(Box::as_ref).collect();

        let (total, message_total): (i32, i32) = self.db.query_row(
            &format!(
                "SELECT COUNT(*), COUNT(CASE WHEN m.direction <> 'meta' THEN 1 END)\nFROM stream_messages m WHERE m.exchange_id=?{cond}"
            ),
            base_refs.as_slice(),
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        let mut qargs = base_args;
        qargs.push(Box::new(i64::from(limit)));
        qargs.push(Box::new(i64::from(offset)));
        let qrefs: Vec<&dyn ToSql> = qargs.iter().map(Box::as_ref).collect();

        let raw_rows = self.db.with_conn(|c| {
            let mut stmt = c.prepare(&format!(
                "SELECT {MESSAGE_COLS} FROM stream_messages m LEFT JOIN stream_message_edits e ON e.exchange_id=m.exchange_id AND e.seq=m.seq WHERE m.exchange_id=?{cond} ORDER BY m.seq LIMIT ? OFFSET ?"
            ))?;
            let mut rows = stmt.query(qrefs.as_slice())?;
            let mut list = Vec::new();
            while let Some(r) = rows.next()? {
                list.push(MessageRow::read(r, version)?);
            }
            Ok(list)
        })?;

        let mut items = Vec::with_capacity(raw_rows.len());
        for row in raw_rows {
            let msg_type = row.msg_type();
            let mut payload = row.payload;
            let (payload_str, encoding) = if msg_type == "binary" {
                if !row.blob.is_empty() {
                    payload = self
                        .blob_range(&row.blob, 0, STREAM_PREVIEW as i64)
                        .map(|(b, _)| b)
                        .unwrap_or_default();
                }
                (
                    base64::engine::general_purpose::STANDARD
                        .encode(clip_bytes(&payload, STREAM_PREVIEW)),
                    "base64".to_owned(),
                )
            } else {
                if msg_type != "meta"
                    && !row.blob.is_empty()
                    && let Ok((b, _)) = self.blob_range(&row.blob, 0, (STREAM_PREVIEW + 1) as i64)
                {
                    payload = b;
                }
                (truncate_utf8(&payload, STREAM_PREVIEW), String::new())
            };
            items.push(StreamMessage {
                payload: payload_str,
                encoding,
                blob: row.blob,
                msg_type: msg_type.to_owned(),
                ..row.message
            });
        }

        Ok(StreamMessagePage {
            items,
            total,
            message_total,
        })
    }

    /// One whole stream message (pages clip payloads to 4 KiB); `None` when `seq` is not
    /// recorded for the exchange.
    pub fn stream_message(&self, exchange_id: &str, seq: i64) -> Result<Option<StreamMessage>> {
        self.stream_message_at(exchange_id, seq, Version::Wire)
    }

    /// [`Traffic::stream_message`] in `version`.
    pub fn stream_message_at(
        &self,
        exchange_id: &str,
        seq: i64,
        version: Version,
    ) -> Result<Option<StreamMessage>> {
        let row = match self.db.query_row(
            &format!(
                "SELECT {MESSAGE_COLS} FROM stream_messages m LEFT JOIN stream_message_edits e ON e.exchange_id=m.exchange_id AND e.seq=m.seq WHERE m.exchange_id=? AND m.seq=?"
            ),
            params![exchange_id, seq],
            |r| MessageRow::read(r, version),
        ) {
            Ok(row) => row,
            Err(DbError::NoRows) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let msg_type = row.msg_type();
        let payload = if row.blob.is_empty() {
            row.payload
        } else {
            self.read_blob(&row.blob)?
        };
        let (payload, encoding) = if msg_type == "binary" {
            (
                base64::engine::general_purpose::STANDARD.encode(&payload),
                "base64".to_owned(),
            )
        } else {
            (
                String::from_utf8_lossy(&payload).into_owned(),
                String::new(),
            )
        };
        Ok(Some(StreamMessage {
            payload,
            encoding,
            blob: row.blob,
            msg_type: msg_type.to_owned(),
            ..row.message
        }))
    }

    /// Reports `(message_count, kind)` where `kind` is `"websocket"`, `"sse"`, or `""`.
    pub fn stream_info(&self, exchange_id: &str) -> Result<(i32, String)> {
        let ct = match self.db.query_row(
            "SELECT content_type FROM exchanges WHERE id=?",
            params![exchange_id],
            |r| row_opt_string(r, 0),
        ) {
            Ok(v) => v.unwrap_or_default(),
            Err(DbError::NoRows) => String::new(),
            Err(e) => return Err(e.into()),
        };
        let lower = ct.to_lowercase();
        let kind = if lower == "websocket" {
            "websocket".to_owned()
        } else if lower.contains("text/event-stream") {
            "sse".to_owned()
        } else {
            String::new()
        };
        let count: i32 = self.db.query_row(
            "SELECT COUNT(*) FROM stream_messages WHERE exchange_id=?",
            params![exchange_id],
            |r| r.get(0),
        )?;
        Ok((count, kind))
    }
}

/// The entry among a message's editors that marks a hidden value of a sensitive rule in it.
const KIND_HIDDEN: &str = "hidden";
/// The entry that marks a message the proxy wrote to the client itself.
const KIND_INJECTED: &str = "injected";

pub(crate) const MESSAGE_COLS: &str = "m.seq,m.ts,m.direction,m.kind,m.event,m.event_id,m.retry,m.size,m.payload,m.payload_blob,m.truncated,e.dropped,e.edited_by,e.size,e.payload,e.payload_blob,e.payload IS NOT NULL";

/// A row of [`MESSAGE_COLS`]: the message without its payload, and that as stored.
pub(crate) struct MessageRow {
    pub message: StreamMessage,
    pub payload: Vec<u8>,
    pub blob: String,
    /// The proxy wrote it to the client: the server never sent it.
    pub injected: bool,
}

impl MessageRow {
    pub(crate) fn read(r: &rusqlite::Row<'_>, version: Version) -> rusqlite::Result<Self> {
        let direction = row_string(r, 2)?;
        // `stream_messages` holds what the server got or sent.
        let other = match version {
            Version::Wire => false,
            Version::Original => direction == "c2s",
            Version::Edited => direction == "s2c",
        };
        let edited: bool = r.get(16)?;
        let at = if other && edited { 13 } else { 7 };
        let mut edited_by: Vec<EditedBy> = row_opt_string(r, 12)?
            .and_then(|j| serde_json::from_str(&j).ok())
            .unwrap_or_default();
        let marked = |kind| edited_by.iter().any(|b| b.kind == kind);
        let (hid, injected) = (marked(KIND_HIDDEN), marked(KIND_INJECTED));
        edited_by.retain(|b| b.kind != KIND_HIDDEN && b.kind != KIND_INJECTED);
        Ok(Self {
            message: StreamMessage {
                seq: r.get(0)?,
                ts: r.get(1)?,
                direction,
                kind: r.get(3)?,
                event: row_string(r, 4)?,
                event_id: row_string(r, 5)?,
                retry: r.get(6)?,
                size: r.get(at)?,
                truncated: r.get(10)?,
                edited,
                dropped: r.get::<_, Option<bool>>(11)?.unwrap_or(false),
                masked: hid || (edited && edited_by.iter().any(|b| b.sensitive)),
                edited_by,
                ..StreamMessage::default()
            },
            payload: row_bytes(r, at + 1)?,
            blob: row_opt_string(r, at + 2)?.unwrap_or_default(),
            injected,
        })
    }

    pub(crate) fn msg_type(&self) -> &'static str {
        match (self.message.direction.as_str(), self.message.kind) {
            ("meta", _) => "meta",
            (_, WS_BINARY) => "binary",
            (_, WS_TEXT) => "text",
            _ => "event",
        }
    }
}

fn stream_stored_cost(r: &StreamRow) -> i64 {
    let n = r.payload.len() as i64;
    if r.payload.len() <= MAX_STREAM_INLINE {
        return n;
    }
    if r.kind == WS_BINARY {
        return n + binary_tag(r.ctype, &r.payload).len() as i64;
    }
    n + truncate_utf8(&r.payload, STREAM_PREVIEW).len() as i64
}

fn stream_meta_payload(st: &StreamState) -> Vec<u8> {
    #[derive(Serialize)]
    struct Meta {
        dropped_bytes: i64,
        dropped_messages: i64,
    }
    serde_json::to_vec(&Meta {
        dropped_bytes: st.dropped_bytes,
        dropped_messages: st.dropped_msgs,
    })
    .unwrap_or_default()
}

pub fn stream_tool_preview(m: &StreamMessage) -> String {
    if m.encoding == "base64" {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&m.payload)
            .unwrap_or_default();
        return format!(
            "hex:{}",
            hex::encode(clip_bytes(&raw, TOOL_STREAM_PREVIEW / 2))
        );
    }
    if m.payload.len() > TOOL_STREAM_PREVIEW {
        truncate_utf8(m.payload.as_bytes(), TOOL_STREAM_PREVIEW)
    } else {
        m.payload.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TrafficOptions;
    use crate::intercept::Annotation;
    use crate::pace::NoopPacer;
    use crate::repeater::{NonceInfo, register_replay_nonce};
    use crate::rewrite::flow::Sink;
    use http::Uri;
    use kage_engine::{
        Addon, ClientConn, ConnContext, FlowRequest, FlowResponse, Headers, ReceivedHead,
    };
    use std::collections::HashMap;

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kage-stream-{name}-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn plain_ws_inside_connect_keeps_path_and_query() {
        let uri: Uri = "ws://example.com:8080/chat/42?room=1".parse().expect("uri");
        let (method, url, tpl) = stream_display_url("CONNECT", &uri, "websocket");
        assert_eq!(method, "GET");
        assert_eq!(url, "ws://example.com:8080/chat/42?room=1");
        assert_eq!(tpl, "/chat/{id}");
    }

    #[test]
    fn record_stream_start_persists_ip_and_emits_event_with_annotation() {
        let dir = tmp_dir("stream-emit");
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        let mut evs = tr.subscribe();

        let mut resp_h = http::HeaderMap::new();
        resp_h.insert(
            "content-type",
            http::HeaderValue::from_static("text/event-stream"),
        );
        let rq = RequestView::on_the_wire(
            "GET",
            "https://sse.test/events".parse().expect("uri"),
            "HTTP/1.1",
            None,
            &http::HeaderMap::new(),
        );
        let rs = ResponseView::of(200, &resp_h);
        let meta = StreamStartMeta {
            tag: "tab-1".into(),
            origin: crate::origin::REPEATER.into(),
            parent_id: "parent-1".into(),
            ip: "203.0.113.10".into(),
            annotation: Annotation {
                hl: "red".into(),
                note: "watch this".into(),
            },
            changes: Changes::default(),
        };
        let id = tr
            .record_stream_start(&rq, &rs, "sse", &meta)
            .expect("record_stream_start");
        let stored = tr.meta(&id).expect("meta");
        assert_eq!(stored.ip, "203.0.113.10");
        assert_eq!(stored.origin, crate::origin::REPEATER);
        assert_eq!(stored.parent_id, "parent-1");
        assert_eq!(stored.tag, "tab-1");

        let ev = evs.try_recv().expect("stream start emits ExchangeEvent");
        assert_eq!(ev.id, id);
        assert_eq!(ev.ip, "203.0.113.10");
        assert_eq!(ev.proto, "HTTP/1.1");
        assert_eq!(ev.origin, crate::origin::REPEATER);
        assert_eq!(ev.parent_id, "parent-1");
        assert_eq!(ev.hl, "red");
        assert_eq!(ev.note, "watch this");

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sse_replay_preserves_origin_parent_and_records_when_capture_paused() {
        let dir = tmp_dir("sse-replay-paused");
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        tr.set_capture(false);
        let mut evs = tr.subscribe();

        let tags = Arc::new(Mutex::new(HashMap::new()));
        let sink = Sink::new(Arc::downgrade(&tr), Arc::new(NoopPacer), tags);

        let (tx, rx) = tokio::sync::oneshot::channel();
        let nonce = register_replay_nonce(NonceInfo {
            bypass_rules: true,
            origin: crate::origin::REPEATER.into(),
            parent_id: "parent-sse".into(),
            replay_tx: Some(tx),
            ..NonceInfo::default()
        })
        .expect("nonce");

        let mut req_h = Headers::new();
        req_h.set("Host", "sse.test");
        req_h.set(crate::REPLAY_NONCE_HEADER, nonce.as_str());
        let req = FlowRequest::new(
            "GET".into(),
            "https://sse.test/feed".parse().expect("uri"),
            "HTTP/1.1".into(),
            req_h,
            "sse.test".into(),
        );
        let conn = Arc::new(ConnContext::new(Arc::new(ClientConn::new(None))));
        let mut flow = Flow::new(conn, req);
        flow.received = Some(ReceivedHead {
            status: 200,
            headers: http::HeaderMap::new(),
            peer: Some("198.51.100.7:443".parse().expect("sa")),
        });
        let mut resp_h = Headers::new();
        resp_h.set("Content-Type", "text/event-stream");
        flow.response = Some(FlowResponse::with_body(200, resp_h, Vec::new()));

        sink.request_headers(&mut flow);
        sink.sse_start(&mut flow);

        let id = tokio::time::timeout(std::time::Duration::from_secs(2), rx)
            .await
            .expect("replay_tx resolved promptly")
            .expect("id sent");
        let meta = tr
            .meta(&id)
            .expect("SSE replay recorded despite paused capture");
        assert_eq!(meta.origin, crate::origin::REPEATER);
        assert_eq!(meta.parent_id, "parent-sse");
        assert_eq!(meta.ip, "198.51.100.7");
        let ev = evs.try_recv().expect("SSE replay emitted event");
        assert_eq!(ev.id, id);
        assert_eq!(ev.origin, crate::origin::REPEATER);
        assert_eq!(ev.parent_id, "parent-sse");

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spilled_text_stream_frames_with_nul_show_text_preview_and_heal_legacy_rows() {
        let dir = tmp_dir("stream-nul");
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");

        let rq = RequestView::on_the_wire(
            "GET",
            "ws://chat.test/ws".parse().expect("uri"),
            "HTTP/1.1",
            None,
            &http::HeaderMap::new(),
        );
        let mut payload = b"hello\0world ".to_vec();
        payload.extend(std::iter::repeat_n(b'x', STREAM_PREVIEW + 500));
        // Put a 3-byte UTF-8 rune spanning the 4096-byte preview boundary.
        let mut utf8_payload = vec![b'a'; STREAM_PREVIEW - 1];
        utf8_payload[10] = 0;
        utf8_payload.extend_from_slice("€tail".as_bytes());
        utf8_payload.extend(std::iter::repeat_n(b'z', 100));

        let id = tr
            .record_ws_replay(
                &rq,
                &ResponseView::default(),
                "",
                crate::origin::PROXY,
                "",
                vec![
                    (true, WS_TEXT, payload, SystemTime::now()),
                    (false, WS_TEXT, utf8_payload, SystemTime::now()),
                ],
            )
            .expect("record_ws_replay");

        let (msgs, total) = tr.stream_messages(&id, 0, 10).expect("stream_messages");
        assert_eq!(total, 2);
        assert!(
            msgs[0].payload.starts_with("hello\0world "),
            "got {:?}",
            &msgs[0].payload[..msgs[0].payload.len().min(40)]
        );
        assert!(
            !msgs[0].payload.starts_with("[binary "),
            "must not show synthetic binary tag"
        );
        assert!(!msgs[0].blob.is_empty());
        // Multi-byte UTF-8 rune at boundary must be trimmed cleanly without U+FFFD.
        assert!(
            !msgs[1].payload.contains('\u{FFFD}'),
            "boundary rune should not produce replacement char"
        );

        // Simulate a legacy DB row storing `binary_tag` inline: page read must heal it from blob.
        tr.db()
            .exec(
                "UPDATE stream_messages SET payload=? WHERE exchange_id=? AND seq=1",
                params![
                    b"[binary text/plain; charset=utf-8, 5000 bytes, magic=68656c6c]".as_slice(),
                    id
                ],
            )
            .expect("corrupt legacy row");
        let (healed, _) = tr.stream_messages(&id, 0, 10).expect("healed page");
        assert!(
            healed[0].payload.starts_with("hello\0world "),
            "legacy row must heal from blob, got {:?}",
            &healed[0].payload[..healed[0].payload.len().min(40)]
        );

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

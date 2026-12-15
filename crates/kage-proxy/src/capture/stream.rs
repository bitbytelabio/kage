//! WebSocket and SSE stream recording using `kage-engine`'s
//! public `Mutex` (zero reflection / zero `unsafe`), limits + `'meta'` row, and pagination.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use http::Uri;
use http::uri::Authority;
use kage_engine::{Flow, Headers, SseData, WebSocketData, uri_host_port, uri_hostname};
use kage_query::url::template_path;
use kage_rewrite::{self as rewrite, TraceLine};
use rusqlite::{ToSql, params};
use serde::{Deserialize, Serialize};
use tracing::error;

use crate::error::{Error, RecordError, RecordStep, Result};
use crate::rewrite::flow::{Sink, applied_rules, flow_server_ip, write_trace};
use crate::store::sqlite_pool::{DbError, TextBytes, row_bytes, row_opt_string, row_string};
use crate::store::{
    ExchangeEvent, INSERT_EXCHANGE_SQL, MAX_STREAM_BYTES, MAX_STREAM_MESSAGES, MAX_STREAM_PAYLOAD,
    RequestView, ResponseView, Traffic, binary_tag, clip_bytes, header_lines, opt_nonempty,
    request_head, truncate_utf8, unix_now,
};

pub(crate) const WS_TEXT: i32 = 1;
pub(crate) const WS_BINARY: i32 = 2;
pub(crate) const STREAM_PREVIEW: usize = 4 * 1024;
pub(crate) const MAX_STREAM_INLINE: usize = STREAM_PREVIEW;
pub(crate) const TOOL_STREAM_PREVIEW: usize = 1024;

/// Provenance and metadata of a recorded stream exchange (WebSocket / SSE).
#[derive(Debug, Clone, Default)]
pub(crate) struct StreamStartMeta {
    pub tag: String,
    pub origin: String,
    pub parent_id: String,
    pub ip: String,
    pub annotation: crate::intercept::Annotation,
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
}

/// One recorded WebSocket message or SSE event.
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

        let (rq, rs, lines, _res, replay) = self.rewrite_stream(&t, flow, kind);
        let (origin, parent_id, replay_tx) = match replay {
            Some(info) => (info.origin, info.parent_id, info.replay_tx),
            None => (crate::origin::PROXY.to_owned(), String::new(), None),
        };
        let annotation = t.intercept().take_note(&flow.id);
        // Capture paused: proxied streams are not recorded; tool replays always are.
        if origin == crate::origin::PROXY && !t.capture_on() {
            return;
        }
        let meta = StreamStartMeta {
            tag: self.conn_tag(flow),
            origin,
            parent_id,
            ip: flow_server_ip(flow),
            annotation,
        };
        match t.record_stream_start(&rq, &rs, kind, &lines, &meta) {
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
                if kind == "sse" {
                    st.req_bytes = rq.body.len() as i64;
                }
            }
            Err(err) => {
                let (rewritten, rule_ids) = applied_rules(&lines);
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
        let (rq, rs, lines, res, replay) = self.rewrite_stream(&t, flow, "sse");
        let (origin, parent_id, replay_tx) = match replay {
            Some(info) => (info.origin, info.parent_id, info.replay_tx),
            None => (crate::origin::PROXY.to_owned(), String::new(), None),
        };
        let annotation = t.intercept().take_note(&flow.id);
        let should_record = origin != crate::origin::PROXY || t.capture_on();
        let meta = StreamStartMeta {
            tag: self.conn_tag(flow),
            origin,
            parent_id,
            ip: flow_server_ip(flow),
            annotation,
        };
        // Capture paused: proxied streams are rewritten, not recorded; tool replays always are.
        let rec_res = should_record.then(|| t.record_stream_start(&rq, &rs, "sse", &lines, &meta));
        if res.changed
            && let Some(resp) = flow.response.as_mut()
        {
            resp.status_code = u16::try_from(res.response.status).unwrap_or(resp.status_code);
            resp.header = Headers(res.response.header);
        }
        let Some(rec_res) = rec_res else {
            return;
        };
        match rec_res {
            Ok(id) => {
                if let Some(tx) = replay_tx {
                    let _ = tx.send(id.clone());
                }
                st.id = id;
                st.req_bytes = rq.body.len() as i64;
            }
            Err(err) => {
                let (rewritten, rule_ids) = applied_rules(&lines);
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

/// Messages added since the last call, without those a tamper hook dropped (never sent).
fn ws_messages_since(ws: &WebSocketData, st: &mut StreamState) -> Vec<StreamRow> {
    let fresh = ws.messages_since(&mut st.consumed);
    let mut rows = Vec::with_capacity(fresh.len());
    for m in fresh.into_iter().filter(|m| !m.dropped) {
        if m.from_client {
            st.req_bytes += m.content.len() as i64;
        } else {
            st.resp_bytes += m.content.len() as i64;
        }
        rows.push(ws_row(m.from_client, m.msg_type, m.content, m.timestamp));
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
        let payload = e.data.into_bytes();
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
        lines: &[TraceLine],
        meta: &StreamStartMeta,
    ) -> Result<String, RecordError> {
        let now = unix_now();
        let id = self.new_exchange_id(now);
        let (method, display, tmpl, host, target) = if let Some(u) = &rq.url {
            let (m, d, tm) = stream_display_url(&rq.method, u, kind);
            let h = uri_hostname(u).to_ascii_lowercase();
            let tgt = if rq.method.eq_ignore_ascii_case("CONNECT") {
                uri_host_port(u).to_owned()
            } else {
                rewrite::request_uri(u).to_owned()
            };
            (m, d, tm, h, tgt)
        } else {
            (
                rq.method.clone(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            )
        };
        let req_head = request_head(rq, &target);
        let (status, ct, resp_head) = if kind == "sse" {
            (
                rs.status,
                rs.header.get("Content-Type"),
                format!("HTTP {}\n{}", rs.status, header_lines(&rs.header)),
            )
        } else {
            (
                101,
                "websocket".to_owned(),
                "HTTP/1.1 101 Switching Protocols\n".to_owned(),
            )
        };

        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let req_b = self.spill(&rq.body, &rq.header.get("Content-Type"));
        let trace = self.spill_trace(lines);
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
                -1i64
            ],
        )
        .map_err(RecordError::at(RecordStep::WriteIndex))?;
        let rowid = tx.last_insert_rowid();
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
        write_trace(&mut tx, &id, lines, &trace)?;
        if self.fts {
            let idx = [
                display.as_str(),
                req_head.as_str(),
                req_b.index.as_str(),
                resp_head.as_str(),
            ]
            .join("\n");
            tx.exec(
                "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
                params![rowid, TextBytes(idx.as_bytes())],
            )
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
            rewritten: lines
                .iter()
                .any(|l| l.outcome == kage_rewrite::OUTCOME_APPLIED),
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
        let id = self.record_stream_start(rq, &ResponseView::default(), "websocket", &[], &meta)?;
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

        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let mut prepared = Vec::with_capacity(keep.len());
        for r in keep {
            st.seq += 1;
            let mut body = self.spill_at(&r.payload, r.ctype, MAX_STREAM_INLINE);
            if !body.hash.is_empty() && r.kind != WS_BINARY {
                // Keep a UTF-8 preview inline for spilled text WS and SSE frames even when
                // they contain NUL bytes (avoiding `spill_at`'s synthetic `[binary ...]` tag).
                body.inline = Some(truncate_utf8(&r.payload, STREAM_PREVIEW).into_bytes());
            }
            prepared.push((r, st.seq, body));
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
        for (p, seq, body) in prepared {
            let inline: &[u8] = body.inline.as_deref().unwrap_or(&[]);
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

    pub(crate) fn finish_stream(&self, st: &StreamState) {
        if st.id.is_empty() {
            return;
        }
        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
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
        let (cond, dir_arg) = match direction {
            "" => ("", None),
            "c2s" | "s2c" => (" AND direction IN (?, 'meta')", Some(direction)),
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
                "SELECT COUNT(*), COUNT(CASE WHEN direction <> 'meta' THEN 1 END)\nFROM stream_messages WHERE exchange_id=?{cond}"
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
                "SELECT seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated\nFROM stream_messages WHERE exchange_id=?{cond} ORDER BY seq LIMIT ? OFFSET ?"
            ))?;
            let mut rows = stmt.query(qrefs.as_slice())?;
            let mut list = Vec::new();
            while let Some(r) = rows.next()? {
                list.push((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    row_string(r, 2)?,
                    r.get::<_, i32>(3)?,
                    row_string(r, 4)?,
                    row_string(r, 5)?,
                    r.get::<_, i32>(6)?,
                    r.get::<_, i32>(7)?,
                    row_bytes(r, 8)?,
                    row_opt_string(r, 9)?,
                    r.get::<_, i32>(10)?,
                ));
            }
            Ok(list)
        })?;

        let mut items = Vec::with_capacity(raw_rows.len());
        for (
            seq,
            ts,
            direction,
            kind,
            event,
            event_id,
            retry,
            size,
            mut payload,
            blob_opt,
            truncated,
        ) in raw_rows
        {
            let blob = blob_opt.unwrap_or_default();
            let msg_type = if direction == "meta" {
                "meta"
            } else if kind == WS_BINARY {
                "binary"
            } else if kind == WS_TEXT {
                "text"
            } else {
                "event"
            };
            let (payload_str, encoding) = if msg_type == "binary" {
                if !blob.is_empty() {
                    payload = self
                        .blob_range(&blob, 0, STREAM_PREVIEW as i64)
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
                    && !blob.is_empty()
                    && let Ok((b, _)) = self.blob_range(&blob, 0, (STREAM_PREVIEW + 1) as i64)
                {
                    payload = b;
                }
                (truncate_utf8(&payload, STREAM_PREVIEW), String::new())
            };
            items.push(StreamMessage {
                seq,
                ts,
                direction,
                kind,
                msg_type: msg_type.to_owned(),
                event,
                event_id,
                retry,
                size,
                payload: payload_str,
                encoding,
                blob,
                truncated: truncated != 0,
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
        let row = match self.db.query_row(
            "SELECT seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated\nFROM stream_messages WHERE exchange_id=? AND seq=?",
            params![exchange_id, seq],
            |r| {
                Ok((
                    r.get::<_, i64>(1)?,
                    row_string(r, 2)?,
                    r.get::<_, i32>(3)?,
                    row_string(r, 4)?,
                    row_string(r, 5)?,
                    r.get::<_, i32>(6)?,
                    r.get::<_, i32>(7)?,
                    row_bytes(r, 8)?,
                    row_opt_string(r, 9)?,
                    r.get::<_, i32>(10)?,
                ))
            },
        ) {
            Ok(row) => row,
            Err(DbError::NoRows) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let (ts, direction, kind, event, event_id, retry, size, inline, blob, truncated) = row;
        let blob = blob.unwrap_or_default();
        let payload = if blob.is_empty() {
            inline
        } else {
            self.read_blob(&blob)?
        };
        let msg_type = if direction == "meta" {
            "meta"
        } else if kind == WS_BINARY {
            "binary"
        } else if kind == WS_TEXT {
            "text"
        } else {
            "event"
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
            seq,
            ts,
            direction,
            kind,
            msg_type: msg_type.to_owned(),
            event,
            event_id,
            retry,
            size,
            payload,
            encoding,
            blob,
            truncated: truncated != 0,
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
    use kage_engine::{Addon, ClientConn, ConnContext, FlowRequest, FlowResponse, ServerConn};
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

        let mut resp_h = Headers::new();
        resp_h.set("Content-Type", "text/event-stream");
        let rq = RequestView {
            method: "GET".into(),
            url: Some("https://sse.test/events".parse().expect("uri")),
            proto: "HTTP/1.1".into(),
            header: Headers::new(),
            raw_host: "sse.test".into(),
            ..RequestView::default()
        };
        let rs = ResponseView {
            status: 200,
            header: resp_h,
            body: Vec::new(),
        };
        let meta = StreamStartMeta {
            tag: "tab-1".into(),
            origin: crate::origin::REPEATER.into(),
            parent_id: "parent-1".into(),
            ip: "203.0.113.10".into(),
            annotation: Annotation {
                hl: "red".into(),
                note: "watch this".into(),
            },
        };
        let id = tr
            .record_stream_start(&rq, &rs, "sse", &[], &meta)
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
        *conn.server_conn.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(Arc::new(ServerConn::new(
                "sse.test:443".into(),
                None,
                Some("198.51.100.7:443".parse().expect("sa")),
            )));
        let mut flow = Flow::new(conn, req);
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

        let rq = RequestView {
            method: "GET".into(),
            url: Some("ws://chat.test/ws".parse().expect("uri")),
            proto: "HTTP/1.1".into(),
            header: Headers::new(),
            raw_host: "chat.test".into(),
            ..RequestView::default()
        };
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

//! `Sink` (`kage-engine::Addon` uniting pacing, rewrite rules/hooks, streams, and recording),
//! `write_trace` and `rewrite_info`.

use std::collections::{HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use kage_engine::{
    Addon, BodyStream, ClientConn, ConnContext, Flow, FlowRequest, FlowResponse, Headers,
    MessageEditor, ProxyError, uri_hostname,
};
use kage_query::Sides;
use kage_rewrite::{
    self as rewrite, ApplyResult, ERR_CLASS_PANIC, ERR_CLASS_TRANSPORT, FIELD_RESPONSE, Input,
    OUTCOME_APPLIED, PHASE_REQUEST, PHASE_RESPONSE, PHASE_WS_MESSAGE, SOURCE_KIND_HOOK,
    SOURCE_KIND_RULE, TraceLine,
};
use rusqlite::params;
use serde::Serialize;
use tokio::sync::oneshot;
use tracing::{error, warn};

use crate::capture::spool::{self, SpoolOutcome};
use crate::capture::stream::StreamState;
use crate::error::{Error, RecordError, RecordStep, Result};
use crate::guard::{GuardedRequest, refusal};
use crate::intercept::{InterceptPhase, TagMap, item_url};
use crate::pace::{Pacer, pace_flow};
use crate::query::mask_text;
use crate::repeater::{NonceInfo, REPLAY_NONCE_HEADER, consume_replay_nonce, tunnel_failed};
use crate::rewrite::edits::{self, FlowEdits};
use crate::rewrite::hooks::HookSet;
use crate::rewrite::secrets::{Before, CUT, Secrets, without_field};
use crate::store::sqlite_pool::{DbError, TxGuard};
use crate::store::{
    Changes, RecordMeta, RecordTiming, RequestView, ResponseView, StoredBody, StoredFp, Traffic,
    micros, opt_nonempty,
};

pub(crate) type FlowKey = [u8; 16];

fn key_of(f: &Flow) -> FlowKey {
    f.id
}

impl Traffic {
    /// Reports whether an exchange was edited (by Intercept, a rule or a hook) and which
    /// `rule_id`s did; [`Traffic::edits`] tells the rest.
    pub fn rewrite_info(&self, id: &str) -> Result<(bool, Vec<i64>)> {
        let edits = self.committed_edits(id);
        if matches!(edits, Err(Error::Db(DbError::NoRows))) {
            return Ok((false, Vec::new()));
        }
        Ok(edits?.rewritten_by())
    }

    /// An exchange's rewrite trace lines in order: the values of credential headers redacted as
    /// in a head, the others clipped to 256 bytes.
    pub fn rewrite_trace(&self, id: &str) -> Result<Vec<RewriteTraceRow>> {
        self.rewrite_trace_masked(id, None)
    }

    /// [`Traffic::rewrite_trace`] with the plaintexts of `mask` replaced before a value is
    /// clipped ([`mask_text`]).
    pub fn rewrite_trace_masked(
        &self,
        id: &str,
        mask: Option<&[(String, String)]>,
    ) -> Result<Vec<RewriteTraceRow>> {
        Ok(self.db.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT seq,phase,source_kind,COALESCE(rule_id,0),COALESCE(hook_id,0),COALESCE(hook_version,0),COALESCE(action,''),COALESCE(field,''),outcome,reason,COALESCE(after_inline,X''),COALESCE(rule_snapshot,'') FROM exchange_rewrites WHERE exchange_id=? ORDER BY seq",
            )?;
            let mut rows = stmt.query(params![id])?;
            let mut out: Vec<RewriteTraceRow> = Vec::new();
            while let Some(r) = rows.next()? {
                let after: Vec<u8> = r.get(10)?;
                let (rule_id, hook_id): (i64, i64) = (r.get(3)?, r.get(4)?);
                // Only the first line of a rule or hook carries its snapshot.
                let name = match rewrite::snapshot_name(&r.get::<_, String>(11)?) {
                    n if n.is_empty() => out
                        .iter()
                        .rev()
                        .find(|l| (l.rule_id, l.hook_id) == (rule_id, hook_id))
                        .map(|l| l.name.clone())
                        .unwrap_or_default(),
                    n => n,
                };
                let field: String = r.get(7)?;
                let credential = field
                    .strip_prefix("header:")
                    .is_some_and(kage_view::is_credential_header);
                let after = if credential && !after.is_empty() {
                    kage_view::redact_value(&String::from_utf8_lossy(&after))
                } else {
                    let after = String::from_utf8_lossy(&after);
                    crate::store::truncate_utf8(mask_text(&after, mask).as_bytes(), 256)
                };
                out.push(RewriteTraceRow {
                    seq: r.get(0)?,
                    phase: r.get(1)?,
                    source_kind: r.get(2)?,
                    rule_id,
                    hook_id,
                    name,
                    hook_version: r.get(5)?,
                    action: r.get(6)?,
                    field,
                    outcome: r.get(8)?,
                    reason: r.get(9)?,
                    after,
                });
            }
            Ok(out)
        })?)
    }
}

/// One line of an exchange's rewrite trace (see [`Traffic::rewrite_trace`]).
#[derive(Debug, Clone, Default, Serialize)]
pub struct RewriteTraceRow {
    pub seq: i64,
    pub phase: String,
    /// `rule`, `hook` or `intercept` (by hand).
    pub source_kind: String,
    pub rule_id: i64,
    pub hook_id: i64,
    /// The name the rule or hook had then; empty for `intercept`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub hook_version: i64,
    pub action: String,
    pub field: String,
    /// `applied`, `skipped` or `error`.
    pub outcome: String,
    pub reason: String,
    /// The new value as stored (empty for sensitive actions and hand edits), clipped; of a
    /// credential header the first characters.
    pub after: String,
}

pub(crate) fn engine_request(r: &FlowRequest) -> rewrite::Request {
    rewrite::Request {
        body: r.body.clone(),
        ..engine_request_head(r)
    }
}

/// [`engine_request`] without the body.
fn engine_request_head(r: &FlowRequest) -> rewrite::Request {
    rewrite::Request {
        method: r.method.clone(),
        url: r.url.clone(),
        header: r.header.0.clone(),
        body: Vec::new(),
    }
}

/// Whether a rule or a hook of `phase` accepts the message as far as its matchers need no body.
/// When none does, none runs: nothing any of them writes could make another match.
fn head_matches(
    sets: (Option<&rewrite::Set>, Option<&HookSet>),
    phase: &str,
    req: &rewrite::Request,
    resp: &rewrite::Response,
    in_scope: Option<bool>,
    tag: &str,
) -> bool {
    let (set, hooks) = sets;
    set.is_some_and(|s| s.head_matches(phase, req, resp, in_scope))
        || hooks.is_some_and(|h| h.head_matches(phase, req, resp, Some(tag)))
}

/// Whether the URL `url` builds is in the project scope, for the rules' scope matcher; `None`
/// without an active scope (no include rule), where `url` is not built.
/// Runs the `ws_message` rewrite rules, then the `ws_message` tamper hooks, on one message of
/// the WebSocket whose handshake is `handshake` (`scope_url` decides the scope matcher). The
/// outcome; `None` when nothing changed it.
pub(crate) fn ws_transform(
    t: &Traffic,
    handshake: &rewrite::Request,
    scope_url: &str,
    from_client: bool,
    binary: bool,
    body: &[u8],
    tag: &str,
) -> Option<WsChange> {
    let set = t.rewrite_rules().filter(|s| !s.is_empty(PHASE_WS_MESSAGE));
    let hooks = t.tamper_hooks().filter(|h| !h.is_empty(PHASE_WS_MESSAGE));
    if set.is_none() && hooks.is_none() {
        return None;
    }
    // Rules: their output (or the message) goes on to the hooks.
    let ruled = set.and_then(|s| {
        let scope = in_scope(t, || scope_url.to_owned());
        catch_unwind(AssertUnwindSafe(|| {
            s.apply_ws(handshake, from_client, binary, body, scope)
        }))
        .unwrap_or_else(|_| {
            error!(
                host = %uri_hostname(&handshake.url),
                class = ERR_CLASS_PANIC,
                "[traffic] rewrite rules panicked on a WebSocket message, sent as-is"
            );
            None
        })
    });
    let hooked = hooks.and_then(|h| {
        let input = ruled.as_ref().map_or(body, |r| r.body.as_slice());
        match catch_unwind(AssertUnwindSafe(|| {
            h.apply_ws_tagged(handshake, from_client, binary, input, Some(tag))
        })) {
            Ok(r) if r.changed => Some(r),
            Ok(_) => None,
            Err(_) => {
                error!(
                    host = %uri_hostname(&handshake.url),
                    class = ERR_CLASS_PANIC,
                    "[traffic] tamper hooks panicked on a WebSocket message, sent as-is"
                );
                None
            }
        }
    });
    if hooked.is_none() && ruled.is_none() {
        return None;
    }
    let mut out = WsChange::default();
    if let Some(r) = ruled {
        out.by.extend(r.rules.into_iter().map(|r| MessageEditor {
            kind: SOURCE_KIND_RULE,
            id: r.id,
            name: r.name,
            sensitive: r.sensitive,
            secrets: r.secrets,
        }));
        out.body = r.body;
    }
    if let Some(h) = hooked {
        out.by
            .extend(h.hooks.into_iter().map(|(id, name)| MessageEditor {
                kind: SOURCE_KIND_HOOK,
                id,
                name,
                sensitive: false,
                secrets: Vec::new(),
            }));
        out.body = h.body;
        out.dropped = h.dropped;
    }
    Some(out)
}

/// What the `ws_message` rules and hooks made of a message.
#[derive(Debug, Default)]
pub(crate) struct WsChange {
    pub body: Vec<u8>,
    pub dropped: bool,
    /// Who changed or dropped it, in order.
    pub by: Vec<MessageEditor>,
}

pub(crate) fn in_scope(t: &Traffic, url: impl FnOnce() -> String) -> Option<bool> {
    let scope = t.scope.load();
    let s = scope.as_ref().filter(|s| s.rules.has_includes())?;
    Some(s.rules.url_in(&url()))
}

/// Unconditionally strips `X-Kage-Replay-Nonce` from `h` and returns `(nonce, present)`
/// with non-empty `nonce` only when exactly one value was present.
pub(crate) fn take_replay_nonce(h: &mut Headers) -> (String, bool) {
    let mut present = false;
    let mut count = 0usize;
    let mut nonce = String::new();
    let keys_to_remove: Vec<String> =
        h.0.keys()
            .filter(|k| k.eq_ignore_ascii_case(REPLAY_NONCE_HEADER))
            .cloned()
            .collect();
    for k in keys_to_remove {
        present = true;
        if let Some(vs) = h.0.remove(&k) {
            for v in vs {
                count += 1;
                if count == 1 {
                    nonce = String::from_utf8_lossy(&v).trim().to_owned();
                }
            }
        }
    }
    if count != 1 {
        return (String::new(), present);
    }
    (nonce, present)
}

pub(crate) fn applied_rules(lines: &[TraceLine]) -> (bool, Vec<i64>) {
    let mut rewritten = false;
    let mut ids = Vec::new();
    for l in lines {
        if l.outcome != OUTCOME_APPLIED {
            continue;
        }
        rewritten = true;
        if l.rule_id != 0 && !ids.contains(&l.rule_id) {
            ids.push(l.rule_id);
        }
    }
    (rewritten, ids)
}

pub(crate) fn write_trace(
    tx: &mut TxGuard,
    id: &str,
    lines: &[TraceLine],
    trace: &[StoredBody<'_>],
) -> Result<(), RecordError> {
    for b in trace {
        if b.hash.is_empty() {
            continue;
        }
        tx.exec(
            "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
            params![b.hash, id],
        )
        .map_err(RecordError::at(RecordStep::RegisterBlobRef))?;
    }
    for (i, l) in lines.iter().enumerate() {
        let rule_id = (l.rule_id != 0).then_some(l.rule_id);
        let hook_id = (l.hook_id != 0).then_some(l.hook_id);
        let hook_ver = (l.hook_version != 0).then_some(l.hook_version);
        let source_kind = if l.source_kind.is_empty() {
            SOURCE_KIND_RULE
        } else {
            l.source_kind.as_str()
        };
        let after_inline = trace.get(i).and_then(|b| b.inline.as_deref());
        let after_blob = trace.get(i).and_then(|b| opt_nonempty(&b.hash));
        tx.exec(
            "INSERT INTO exchange_rewrites(exchange_id,seq,phase,source_kind,rule_id,hook_id,hook_version,rule_snapshot,action,field,outcome,reason,before_hash,after_hash,after_inline,after_blob)\nVALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                id,
                i as i64,
                l.phase,
                source_kind,
                rule_id,
                hook_id,
                hook_ver,
                opt_nonempty(&l.rule_snapshot),
                opt_nonempty(&l.action),
                opt_nonempty(&l.field),
                l.outcome,
                l.reason,
                opt_nonempty(&l.before_hash),
                opt_nonempty(&l.after_hash),
                after_inline,
                after_blob
            ],
        )
        .map_err(RecordError::at(RecordStep::WriteRewriteTrace))?;
    }
    Ok(())
}

/// Standard base64 that also accepts non-zero trailing bits, as proxy clients may send.
const LENIENT_STD_BASE64: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

/// The client fingerprint of `flow`'s connection, keyed by its client configuration
/// (`ClientFingerprint::id`).
#[cfg(feature = "browser-fingerprint")]
pub(crate) fn flow_fingerprint(flow: &Flow) -> Option<StoredFp> {
    flow.conn_context.client_fingerprint().map(StoredFp::from)
}

#[cfg(not(feature = "browser-fingerprint"))]
pub(crate) fn flow_fingerprint(_flow: &Flow) -> Option<StoredFp> {
    None
}

/// Returns the source tag in `Proxy-Authorization` value `auth`: the password of `Basic`
/// credentials when it is 1-64 characters of `[A-Za-z0-9._-]`.
pub(crate) fn proxy_tag(auth: &str) -> Option<String> {
    use base64::Engine as _;
    let (scheme, enc) = auth.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let enc: String = enc
        .trim()
        .chars()
        .filter(|&c| c != '\r' && c != '\n')
        .collect();
    let dec = LENIENT_STD_BASE64.decode(enc).ok()?;
    let colon = dec.iter().position(|&b| b == b':')?;
    let tag = std::str::from_utf8(&dec[colon + 1..]).ok()?;
    let valid = (1..=64).contains(&tag.len())
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    valid.then(|| tag.to_owned())
}

/// Recording + pacing + rewrite + stream addon wired onto `kage-engine::Proxy`.
pub(crate) struct Sink {
    pub(crate) t: Weak<Traffic>,
    pub(crate) pacer: Arc<dyn Pacer>,
    pub(crate) paced: Mutex<HashSet<[u8; 16]>>,
    pub(crate) streams: Mutex<HashMap<FlowKey, Arc<Mutex<StreamState>>>>,
    pub(crate) bypass: Mutex<HashSet<FlowKey>>,
    /// Replay nonce info of flows sent by `Traffic::replay`, taken when recorded.
    pub(crate) replays: Mutex<HashMap<FlowKey, NonceInfo>>,
    /// Source tag (`Proxy-Authorization` password) of each client connection.
    pub(crate) tags: TagMap,
    /// Disk spools of streamed request bodies, taken when the exchange is recorded.
    req_spools: Arc<Mutex<HashMap<FlowKey, oneshot::Receiver<SpoolOutcome>>>>,
}

/// Appends `line` to the exchange note.
fn note(meta: &mut RecordMeta, line: String) {
    let n = &mut meta.annotation.note;
    if !n.is_empty() {
        n.push('\n');
    }
    n.push_str(&line);
}

impl Sink {
    pub(crate) fn new(t: Weak<Traffic>, pacer: Arc<dyn Pacer>, tags: TagMap) -> Self {
        Self {
            t,
            pacer,
            tags,
            paced: Mutex::new(HashSet::new()),
            streams: Mutex::new(HashMap::new()),
            bypass: Mutex::new(HashSet::new()),
            replays: Mutex::new(HashMap::new()),
            req_spools: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Source tag of `flow`'s client connection; empty if it sent none.
    pub(crate) fn conn_tag(&self, flow: &Flow) -> String {
        self.tags
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&flow.conn_context.client_conn.id)
            .cloned()
            .unwrap_or_default()
    }

    /// Provenance of `flow` as recorded: its tag, replay lineage and client fingerprint.
    fn record_meta(&self, flow: &Flow) -> RecordMeta {
        let replay = self
            .replays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key_of(flow));
        let (origin, parent_id, replay_tx) = match replay {
            Some(info) => (info.origin, info.parent_id, info.replay_tx),
            None => (crate::origin::PROXY.to_owned(), String::new(), None),
        };
        RecordMeta {
            origin,
            tag: self.conn_tag(flow),
            parent_id,
            fp: flow_fingerprint(flow),
            replay_tx,
            annotation: self
                .t
                .upgrade()
                .map(|t| t.intercept().take_note(&flow.id))
                .unwrap_or_default(),
            proto: flow.request.proto.clone(),
            // Through an upstream proxy this is the proxy's address.
            ip: flow_server_ip(flow),
            timing: RecordTiming::from_flow(flow),
            release: None,
        }
    }

    /// The request-body spool of a flow whose request streamed.
    fn take_req_spool(&self, fk: &FlowKey) -> Option<oneshot::Receiver<SpoolOutcome>> {
        self.req_spools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(fk)
    }

    /// Records an exchange whose request (and maybe response) body streamed, once the spools
    /// report how the bodies ended. `headers_at` is when the response head arrived.
    #[allow(clippy::too_many_arguments)]
    fn record_later(
        &self,
        t: &Arc<Traffic>,
        rq: RequestView,
        mut rs: ResponseView,
        mut changes: Changes,
        mut meta: RecordMeta,
        req: Option<oneshot::Receiver<SpoolOutcome>>,
        resp: Option<oneshot::Receiver<SpoolOutcome>>,
        headers_at: Option<Instant>,
    ) {
        let weak = Arc::downgrade(t);
        tokio::runtime::Handle::current().spawn(async move {
            let resp = match resp {
                Some(rx) => match rx.await {
                    Ok(o) => Some(o),
                    // The traffic store closed.
                    Err(_) => return,
                },
                None => None,
            };
            let req = match req {
                Some(rx) => match rx.await {
                    Ok(o) => Some(o),
                    Err(_) => {
                        note(
                            &mut meta,
                            "request body not stored: capture stopped".to_owned(),
                        );
                        None
                    }
                },
                None => None,
            };
            if resp.as_ref().is_some_and(|o| o.hid) {
                changes.masked = changes.masked.or(Sides::RESP);
            }
            if resp.as_ref().is_some_and(|o| o.decoded) {
                rs.head = without_field(&rs.head, "Content-Encoding");
                if let Some(o) = &mut changes.edited_response {
                    o.head = without_field(&o.head, "Content-Encoding");
                }
            }
            if resp.as_ref().is_some_and(|o| o.cut) {
                note(&mut meta, format!("response body cut: {CUT}"));
            }
            if let Some(o) = &resp {
                meta.timing.receive_us =
                    headers_at.map_or(-1, |h| micros(o.ended.saturating_duration_since(h)));
            }
            for (side, o) in [("request", &req), ("response", &resp)] {
                let Some(o) = o else { continue };
                let len = o.body.len;
                if let Some(e) = &o.error {
                    note(
                        &mut meta,
                        format!("{side} body not stored ({len} bytes): {e}"),
                    );
                } else if !o.complete {
                    note(
                        &mut meta,
                        format!("{side} body incomplete: transfer ended after {len} bytes"),
                    );
                }
            }
            let Some(t) = weak.upgrade() else {
                return;
            };
            let _ = tokio::task::spawn_blocking(move || {
                t.record(
                    rq,
                    rs,
                    changes,
                    meta,
                    req.map(|o| o.body),
                    resp.map(|o| o.body),
                );
            })
            .await;
        });
    }

    /// Records `flow` with its buffered response, once nothing changes it any more: now, or
    /// once the streamed request body is on disk.
    fn record_flow(&self, t: &Arc<Traffic>, fk: FlowKey, flow: &mut Flow) {
        let meta = self.record_meta(flow);
        let (rq, rs, changes) = edits::take_record(flow);
        match self.take_req_spool(&fk) {
            None => t.record(rq, rs, changes, meta, None, None),
            Some(rx) => self.record_later(t, rq, rs, changes, meta, Some(rx), None, None),
        }
    }

    /// The persona the traffic of `flow`'s source tag teaches, with the flow's URL.
    fn learning_persona(&self, flow: &Flow) -> Option<(Arc<Traffic>, String, url::Url)> {
        // Replays send persona credentials themselves: learning them would merge identities.
        if self
            .replays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&key_of(flow))
        {
            return None;
        }
        let t = self.t.upgrade()?;
        let key = t.sessions.key_for_tag(&self.conn_tag(flow))?;
        let url = url::Url::parse(&flow.request.url.to_string()).ok()?;
        Some((t, key, url))
    }

    /// Learns `Authorization` and cookies a request of a persona-bound source sent. Persona
    /// headers are never injected into live traffic.
    fn learn_persona_request(&self, flow: &Flow) {
        let Some((t, key, url)) = self.learning_persona(flow) else {
            return;
        };
        let headers: Vec<(String, String)> = flow
            .request
            .header
            .iter()
            .filter(|(n, _)| {
                n.eq_ignore_ascii_case("authorization") || n.eq_ignore_ascii_case("cookie")
            })
            .flat_map(|(n, vs)| {
                vs.iter()
                    .map(move |v| (n.to_owned(), String::from_utf8_lossy(v).into_owned()))
            })
            .collect();
        t.sessions.learn_request(&key, &url, &headers);
    }

    /// Learns the `Set-Cookie` values a response to a persona-bound source carried.
    fn learn_persona_response(&self, flow: &Flow) {
        let Some(resp) = &flow.response else {
            return;
        };
        let Some((t, key, url)) = self.learning_persona(flow) else {
            return;
        };
        let values: Vec<String> = resp
            .header
            .values("Set-Cookie")
            .iter()
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .collect();
        if !values.is_empty() {
            let refs: Vec<&str> = values.iter().map(String::as_str).collect();
            t.sessions.learn_response(&key, &url, &refs);
        }
    }

    fn note_replay(&self, flow: &mut Flow, info: NonceInfo) {
        let fk = key_of(flow);
        if !info.known.is_empty() {
            let e = FlowEdits::of(flow);
            e.known = info.known.clone();
            e.secrets = info.known.clone();
        }
        if !info.bypass_rules {
            FlowEdits::of(flow).tell = Some(Arc::clone(&info.tell));
        } else {
            self.bypass
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(fk);
        }
        self.replays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(fk, info);
    }

    fn forget_flow(&self, fk: &FlowKey) {
        self.bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(fk);
        self.replays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(fk);
    }

    pub(crate) fn forget_flow_by_ref(&self, flow: &Flow) {
        self.forget_flow(&key_of(flow));
    }

    fn apply_response(
        &self,
        f: &Flow,
        set: Option<&rewrite::Set>,
        hooks: Option<&HookSet>,
        input: Input<'_>,
        secrets: &mut Secrets,
    ) -> ApplyResult {
        let set_len = set.map_or(0, |s| s.len(PHASE_RESPONSE));
        let hook_len = hooks.map_or(0, |h| h.len(PHASE_RESPONSE));
        if set_len == 0 && hook_len == 0 {
            return ApplyResult::default();
        }
        let host = shown_host(f).to_owned();
        let tag = self.conn_tag(f);
        let res = catch_unwind(AssertUnwindSafe(|| {
            let Input {
                request,
                response,
                stream,
                is_binary,
                in_scope,
            } = input;
            let mut r = match set {
                Some(s) if set_len > 0 => {
                    let before = response.clone();
                    let r = s.apply(
                        PHASE_RESPONSE,
                        Input {
                            request,
                            response,
                            stream,
                            is_binary,
                            in_scope,
                        },
                    );
                    secrets.learn(&r, false, &Before::response(&before));
                    r
                }
                _ => ApplyResult {
                    request,
                    response,
                    ..ApplyResult::default()
                },
            };
            if let Some(hs) = hooks
                && hook_len > 0
            {
                // Unchanged, both come back as they went in.
                let h_res = hs.apply_tagged(
                    PHASE_RESPONSE,
                    Input {
                        request: std::mem::take(&mut r.request),
                        response: std::mem::take(&mut r.response),
                        stream,
                        is_binary,
                        in_scope,
                    },
                    r.tainted.as_ref(),
                    Some(tag.as_str()),
                );
                r.changed |= h_res.changed;
                r.request = h_res.request;
                r.response = h_res.response;
                r.lines.extend(h_res.lines);
            }
            r
        }));
        match res {
            Ok(r) => r,
            Err(_) => {
                error!(
                    host = %host,
                    class = ERR_CLASS_PANIC,
                    "[traffic] rewrite rules panicked on response, sent as-is"
                );
                ApplyResult::default()
            }
        }
    }

    fn apply_request_trace(
        &self,
        f: &Flow,
        set: Option<&rewrite::Set>,
        hooks: Option<&HookSet>,
        req: rewrite::Request,
        in_scope: Option<bool>,
    ) -> Vec<TraceLine> {
        let host = uri_hostname(&f.request.url).to_owned();
        let tag = self.conn_tag(f);
        let res = catch_unwind(AssertUnwindSafe(|| {
            let mut out = Vec::new();
            if let Some(s) = set
                && s.len(PHASE_REQUEST) > 0
            {
                out.extend(
                    s.apply(
                        PHASE_REQUEST,
                        Input {
                            request: req.clone(),
                            response: rewrite::Response::default(),
                            stream: false,
                            is_binary: None,
                            in_scope,
                        },
                    )
                    .lines,
                );
            }
            if let Some(hs) = hooks
                && hs.len(PHASE_REQUEST) > 0
            {
                out.extend(
                    hs.apply_tagged(
                        PHASE_REQUEST,
                        Input {
                            request: req,
                            response: rewrite::Response::default(),
                            stream: false,
                            is_binary: None,
                            in_scope,
                        },
                        None,
                        Some(tag.as_str()),
                    )
                    .lines,
                );
            }
            out
        }));
        match res {
            Ok(lines) => lines,
            Err(_) => {
                error!(
                    host = %host,
                    class = ERR_CLASS_PANIC,
                    "[traffic] rewrite rules panicked on request"
                );
                Vec::new()
            }
        }
    }

    /// Runs the `ws_message` rewrite rules, then the `ws_message` tamper hooks, on the message
    /// just added to `flow`. The engine holds its relay lock across `add_message` and this
    /// call, so the last message is that one.
    fn tamper_ws_message(&self, flow: &Flow) {
        let Some(t) = self.t.upgrade() else {
            return;
        };
        let set = t.rewrite_rules().filter(|s| !s.is_empty(PHASE_WS_MESSAGE));
        let hooks = t.tamper_hooks().filter(|h| !h.is_empty(PHASE_WS_MESSAGE));
        if set.is_none() && hooks.is_none() {
            return;
        }
        let Some(ws) = flow.websocket.as_deref() else {
            return;
        };
        let (from_client, binary, body) = {
            let guard = ws.messages.lock().unwrap_or_else(|e| e.into_inner());
            // An operator's injected message goes out as written; a dropped one goes nowhere.
            let Some(last) = guard.last().filter(|m| !m.injected && !m.dropped) else {
                return;
            };
            (last.from_client, last.msg_type == 2, last.content.clone())
        };
        let handshake = engine_request(&flow.request);
        let url = item_url(flow, InterceptPhase::Ws);
        let tag = self.conn_tag(flow);
        let Some(change) = ws_transform(&t, &handshake, &url, from_client, binary, &body, &tag)
        else {
            return;
        };
        if change.by.iter().any(|b| b.sensitive) {
            t.intercept().learn_ws(flow.id, &change, &body);
        }
        let mut guard = ws.messages.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = guard.last_mut() {
            last.dropped = change.dropped;
            last.edited_by.extend(change.by);
            if change.body != last.content {
                let before = std::mem::replace(&mut last.content, change.body);
                last.original.get_or_insert(before);
            }
        }
    }

    /// Takes the replay info of `flow` and whether rules and hooks leave it alone.
    pub(crate) fn take_replay(&self, flow: &Flow) -> (Option<NonceInfo>, bool) {
        let fk = key_of(flow);
        let replay = self
            .replays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&fk);
        let bypass = self
            .bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&fk);
        (replay, bypass)
    }

    /// Runs the response rules and hooks on the head of the event stream `flow` starts; its
    /// events are not rewritten.
    pub(crate) fn rewrite_sse_head(&self, t: &Traffic, flow: &mut Flow) {
        self.rewrite_response(t, flow, true);
    }

    /// The trace of the rules and hooks a WebSocket handshake matched: they never rewrite one.
    pub(crate) fn handshake_trace(&self, t: &Traffic, f: &Flow) -> Vec<TraceLine> {
        let (set, hooks) = (t.rewrite_rules(), t.tamper_hooks());
        let (set, hooks) = (set.as_deref(), hooks.as_deref());
        let runs =
            |phase: &str| set.map_or(0, |s| s.len(phase)) + hooks.map_or(0, |h| h.len(phase)) > 0;
        if !runs(PHASE_REQUEST) && !runs(PHASE_RESPONSE) {
            return Vec::new();
        }
        let mut cur = engine_request(&f.request);
        if rewrite::header_get(&cur.header, "Upgrade").is_empty() {
            cur.header
                .insert("Upgrade".to_owned(), vec![b"websocket".to_vec()]);
        }
        let scope = in_scope(t, || f.request.url.to_string());
        let mut lines = self.apply_request_trace(f, set, hooks, cur.clone(), scope);
        let r = self.apply_response(
            f,
            set,
            hooks,
            Input {
                request: cur,
                response: rewrite::Response {
                    status: 101,
                    header: Default::default(),
                    body: Vec::new(),
                },
                stream: true,
                is_binary: None,
                in_scope: scope,
            },
            &mut Secrets::default(),
        );
        lines.extend(r.lines);
        lines
    }

    /// Runs the response rules and hooks on the response of `flow` (its head only when it is a
    /// `stream`) and logs what they changed.
    fn rewrite_response(&self, t: &Traffic, flow: &mut Flow, stream: bool) {
        let (set, hooks) = match flow.ext.get::<FlowEdits>().and_then(|e| e.sets.clone()) {
            Some(sets) => sets,
            None => (t.rewrite_rules(), t.tamper_hooks()),
        };
        let set_len = set.as_deref().map_or(0, |s| s.len(PHASE_RESPONSE));
        let hook_len = hooks.as_deref().map_or(0, |h| h.len(PHASE_RESPONSE));
        let Some(resp) = flow.response.as_ref().filter(|_| set_len + hook_len > 0) else {
            return;
        };
        // Most responses match nothing: their bodies are not copied to find that out.
        let mut request = engine_request_head(&flow.request);
        let mut response = rewrite::Response {
            status: i64::from(resp.status_code),
            header: resp.header.0.clone(),
            body: Vec::new(),
        };
        let scope = in_scope(t, || flow.request.url.to_string());
        if !head_matches(
            (set.as_deref(), hooks.as_deref()),
            PHASE_RESPONSE,
            &request,
            &response,
            scope,
            &self.conn_tag(flow),
        ) {
            return;
        }
        request.body.clone_from(&flow.request.body);
        if !stream {
            response.body = resp.body.clone().unwrap_or_default();
        }
        let known = flow.ext.get::<FlowEdits>().map(|e| e.secrets.clone());
        let mut secrets = known.unwrap_or_default();
        let res = self.apply_response(
            flow,
            set.as_deref(),
            hooks.as_deref(),
            Input {
                request,
                response,
                stream,
                is_binary: None,
                in_scope: scope,
            },
            &mut secrets,
        );
        if !res.lines.is_empty() {
            let e = FlowEdits::of(flow);
            e.lines.extend(res.lines);
            e.tainted_response.extend(res.tainted.into_iter().flatten());
            e.learned(secrets);
        }
        let Some(resp) = flow.response.as_mut().filter(|_| res.changed) else {
            return;
        };
        let status = u16::try_from(res.response.status).unwrap_or(resp.status_code);
        let mut changed = status != resp.status_code || resp.header.0 != res.response.header;
        resp.status_code = status;
        resp.header = Headers(res.response.header);
        let mut replaced = None;
        if !stream {
            let before = resp.body.replace(res.response.body);
            if before != resp.body {
                replaced = Some(before.unwrap_or_default());
                changed = true;
            }
        }
        if changed {
            edits::response_changed(flow, replaced);
        }
    }
}

/// The host the request of `flow` goes to, for the log.
fn shown_host(flow: &Flow) -> &str {
    if edits::target_hidden(flow) {
        crate::MASK
    } else {
        uri_hostname(&flow.request.url)
    }
}

/// Address of the server that answered `flow`, or `""` when unknown or a sensitive rule's.
pub(crate) fn flow_server_ip(flow: &Flow) -> String {
    if edits::target_hidden(flow) {
        return String::new();
    }
    let peer = flow.received.as_ref().and_then(|r| r.peer);
    peer.map(|a| a.ip().to_string()).unwrap_or_default()
}

impl Addon for Sink {
    fn request_headers(&self, flow: &mut Flow) {
        let id = flow.conn_context.client_conn.id;
        let auth = flow.request.header.get("Proxy-Authorization");
        let pacer = self.pacer.as_ref();
        if pacer.is_pace_marker(&auth) {
            self.paced
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id);
        }
        // What the port says wins over what the client says of itself.
        if flow.conn_context.client_conn.source.is_none()
            && let Some(tag) = proxy_tag(&auth)
        {
            self.tags
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id, tag);
        }
        flow.request.header.del("Proxy-Authorization");

        // P1-3: unconditionally strip X-Kage-Replay-Nonce in Requestheaders so >= 5 MiB
        // streaming requests, CONNECT, and wss:// upgrades NEVER forward a live replay nonce
        // upstream. Only non-CONNECT, non-WebSocket flows can activate the replay bypass.
        let (nonce, present) = take_replay_nonce(&mut flow.request.header);
        let refused = self.t.upgrade().and_then(|t| {
            let tag = self.conn_tag(flow);
            let ask = |url| {
                t.guarded(&GuardedRequest {
                    tag: &tag,
                    method: &flow.request.method,
                    url,
                    headers: &flow.request.header,
                    body: None,
                })
            };
            let url = flow.request.url.to_string();
            if flow.request.method == "CONNECT" && ask(format!("tcp://{url}")).is_err() {
                flow.conn_context.require_inspection();
            }
            ask(url).err()
        });
        if let Some(why) = refused {
            flow.response = Some(refusal(why));
            return;
        }
        let is_ws_upgrade = flow
            .request
            .header
            .get("Upgrade")
            .eq_ignore_ascii_case("websocket");
        if flow.request.method != "CONNECT"
            && !is_ws_upgrade
            && present
            && let Some(info) = consume_replay_nonce(&nonce)
        {
            self.note_replay(flow, info);
        }
        if flow.request.method != "CONNECT" {
            self.learn_persona_request(flow);
        }

        if flow.request.method == "CONNECT" {
            return;
        }
        let marked = self
            .paced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&id);
        if marked {
            pace_flow(pacer, flow);
        }
    }

    fn client_connected(&self, client: &ClientConn) {
        if let Some(source) = &client.source {
            self.tags
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(client.id, source.to_string());
        }
    }

    fn client_disconnected(&self, client: &ClientConn) {
        self.paced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&client.id);
        self.tags
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&client.id);
    }

    fn request(&self, flow: &mut Flow) {
        let Some(t) = self.t.upgrade() else {
            return;
        };
        // Strip defensively in case a caller invoked `request` directly without `request_headers`.
        let (nonce, present) = take_replay_nonce(&mut flow.request.header);
        let fk = key_of(flow);
        if self
            .bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&fk)
        {
            return;
        }
        if present && let Some(info) = consume_replay_nonce(&nonce) {
            let bypass = info.bypass_rules;
            self.note_replay(flow, info);
            if bypass {
                return;
            }
        }

        let set = t.rewrite_rules();
        let hooks = t.tamper_hooks();
        let set_len = set.as_deref().map_or(0, |s| s.len(PHASE_REQUEST));
        let hook_len = hooks.as_deref().map_or(0, |h| h.len(PHASE_REQUEST));
        if set_len == 0 && hook_len == 0 {
            return;
        }

        let host = uri_hostname(&flow.request.url).to_owned();
        let tag = self.conn_tag(flow);
        let scope = in_scope(&t, || flow.request.url.to_string());
        // Most requests match nothing: their bodies are not copied to find that out.
        let mut req = engine_request_head(&flow.request);
        if !head_matches(
            (set.as_deref(), hooks.as_deref()),
            PHASE_REQUEST,
            &req,
            &rewrite::Response::default(),
            scope,
            &tag,
        ) {
            return;
        }
        req.body.clone_from(&flow.request.body);
        let edits = flow.ext.get::<FlowEdits>();
        let mut secrets = edits.map(|e| e.known.clone()).unwrap_or_default();
        let applied = catch_unwind(AssertUnwindSafe(|| {
            let mut res = match set.as_deref() {
                Some(s) if set_len > 0 => s.apply(
                    PHASE_REQUEST,
                    Input {
                        request: req,
                        response: rewrite::Response::default(),
                        stream: false,
                        is_binary: None,
                        in_scope: scope,
                    },
                ),
                _ => ApplyResult {
                    request: req,
                    ..ApplyResult::default()
                },
            };
            // Before a hook copies them.
            if res.tainted.is_some() {
                let before = engine_request(&flow.request);
                secrets.learn(&res, true, &Before::request(&before));
            }
            if let Some(hs) = hooks.as_deref()
                && hook_len > 0
            {
                let h_res = hs.apply_tagged(
                    PHASE_REQUEST,
                    Input {
                        // Unchanged, it comes back as it went in.
                        request: std::mem::take(&mut res.request),
                        response: rewrite::Response::default(),
                        stream: false,
                        is_binary: None,
                        in_scope: scope,
                    },
                    res.tainted.as_ref(),
                    Some(tag.as_str()),
                );
                res.changed |= h_res.changed;
                res.request = h_res.request;
                res.lines.extend(h_res.lines);
            }
            res
        }));

        let res = match applied {
            Ok(r) => r,
            Err(_) => {
                error!(
                    host = %host,
                    class = ERR_CLASS_PANIC,
                    "[traffic] rewrite rules panicked on request, sent as-is"
                );
                return;
            }
        };
        if res.lines.is_empty() {
            return;
        }
        let answered = res.respond.is_some();
        let e = FlowEdits::of(flow);
        e.lines.extend(res.lines);
        e.learned(secrets);
        for field in res.tainted.into_iter().flatten() {
            if field == FIELD_RESPONSE {
                e.tainted_response.insert(field);
            } else {
                e.tainted_request.insert(field);
            }
        }
        e.sets = Some((set, hooks));
        e.answered = answered;
        if res.changed {
            let before = RequestView::as_it_stands(&flow.request);
            let r = &mut flow.request;
            r.method = res.request.method;
            r.url = res.request.url;
            r.header = Headers(res.request.header);
            let body = std::mem::replace(&mut r.body, res.request.body);
            edits::request_changed(flow, before, body);
        }
        // Map local: the engine answers with this response and runs no response addon, so the
        // response path (response rules, recording with the request trace) runs here.
        if let Some(r) = res.respond {
            let status = u16::try_from(r.status).unwrap_or(200);
            flow.response = Some(FlowResponse::with_body(status, Headers(r.header), r.body));
            self.response(flow);
        }
    }

    fn response(&self, flow: &mut Flow) {
        let Some(t) = self.t.upgrade() else {
            return;
        };
        if flow.response.is_none() {
            return;
        }
        self.learn_persona_response(flow);
        let fk = key_of(flow);
        if self
            .bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&fk)
        {
            self.record_flow(&t, fk, flow);
            return;
        }
        self.rewrite_response(&t, flow, false);
        self.record_flow(&t, fk, flow);
    }

    fn client_tls_failed(&self, _conn: &ConnContext, authority: &str, err: &std::io::Error) {
        if let Some(t) = self.t.upgrade() {
            t.note_client_tls_failure(authority, err);
        }
    }

    fn http_connect_error(&self, flow: &Flow, err: &ProxyError) {
        tunnel_failed(&kage_engine::uri_addr(&flow.request.url), err);
    }

    fn request_error(&self, flow: &Flow, err: &ProxyError) {
        let Some(t) = self.t.upgrade() else {
            return;
        };
        let fk = key_of(flow);
        let edits = flow.ext.get::<FlowEdits>();
        if edits.is_some_and(|e| !e.dropped.is_empty()) {
            let meta = self.record_meta(flow);
            self.forget_flow(&fk);
            self.take_req_spool(&fk);
            let (rq, rs, changes) = edits::record(flow);
            t.record(rq, rs, changes, meta, None, None);
            return;
        }
        let tag = self.conn_tag(flow);
        t.failed(&tag, flow, err);
        if let (Some(replay), _) = self.take_replay(flow) {
            let _ = replay.unanswered.set(err.to_string());
        }
        self.forget_flow(&fk);
        self.take_req_spool(&fk);
        let (rewritten, ids) = edits.map_or_else(Default::default, |e| applied_rules(&e.lines));
        if rewritten {
            if let Some((Some(rules), _)) = edits.and_then(|e| e.sets.as_ref()) {
                for &id in &ids {
                    rules.note_error(id, ERR_CLASS_TRANSPORT);
                }
            }
            warn!(
                host = %shown_host(flow),
                rules = ?ids,
                class = ERR_CLASS_TRANSPORT,
                "[traffic] rewritten request failed, host stays intercepted"
            );
            return;
        }
        t.maybe_passthrough(flow, err);
    }

    /// A streamed request body (at or over `stream_large_bodies`) is teed to disk so the
    /// exchange is recorded in full.
    fn stream_request_modifier(&self, flow: &Flow, body: BodyStream) -> BodyStream {
        if !flow.stream {
            return body;
        }
        let Some(t) = self.t.upgrade() else {
            return body;
        };
        let fk = key_of(flow);
        if !t.capture_on()
            && !self
                .replays
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&fk)
        {
            return body;
        }
        let (s, rx) = spool::tee(
            &t,
            body,
            RequestView::as_it_stands(&flow.request).head,
            Secrets::default(),
        );
        self.req_spools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(fk, rx);
        // A flow dropped mid-way (client reset) reaches no hook that takes the spool: release
        // it when the flow ends, so its temp blob goes with it.
        let spools = Arc::downgrade(&self.req_spools);
        let done = flow.done();
        tokio::runtime::Handle::current().spawn(async move {
            done.wait().await;
            if let Some(spools) = spools.upgrade() {
                spools.lock().unwrap_or_else(|e| e.into_inner()).remove(&fk);
            }
        });
        s
    }

    /// A streamed response body is forwarded unchanged (not rewritten) and teed to disk; the
    /// exchange is recorded once both streamed sides ended. Trailers are not recorded.
    fn stream_response_modifier(&self, flow: &Flow, body: BodyStream) -> BodyStream {
        if !flow.stream {
            return body;
        }
        let fk = key_of(flow);
        // The request spool of an SSE exchange is not recorded: the stream recorder owns it.
        let req = self.take_req_spool(&fk);
        if flow.sse.is_some() {
            return body;
        }
        let Some(t) = self.t.upgrade() else {
            return body;
        };
        // While the replay info is still there: replays teach no persona.
        self.learn_persona_response(flow);
        // Before forget_flow: it takes the replay info.
        let meta = self.record_meta(flow);
        self.forget_flow(&fk);
        if meta.origin == crate::origin::PROXY && !t.capture_on() {
            return body;
        }
        let (rq, rs, changes) = edits::record(flow);
        let secrets = flow.ext.get::<FlowEdits>().map(|e| e.secrets.clone());
        let secrets = secrets.unwrap_or_default();
        let (s, resp) = spool::tee(&t, body, rs.head.clone(), secrets);
        self.record_later(
            &t,
            rq,
            rs,
            changes,
            meta,
            req,
            Some(resp),
            flow.timings.response_headers,
        );
        s
    }

    fn websocket_start(&self, flow: &Flow) {
        self.start_stream_readonly(flow, "websocket");
    }

    fn websocket_message(&self, flow: &Flow) {
        self.tamper_ws_message(flow);
        self.on_ws_message(flow);
    }

    fn websocket_end(&self, flow: &Flow) {
        if let Some(t) = self.t.upgrade() {
            t.intercept().forget_ws(&flow.id);
        }
        self.on_ws_end(flow);
    }

    fn sse_start(&self, flow: &mut Flow) {
        self.start_sse_stream(flow);
    }

    fn sse_message(&self, flow: &Flow) {
        self.on_sse_message(flow);
    }

    fn sse_end(&self, flow: &Flow) {
        self.on_sse_end(flow);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RawExchange, TrafficOptions};

    /// The cut after 256 bytes would leave the start of a value, which no mask finds then.
    #[test]
    fn a_trace_is_masked_before_it_is_cut() {
        let dir = std::env::temp_dir().join(format!("kage-trace-{}", uuid::Uuid::new_v4()));
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        let id = tr
            .record_raw(RawExchange {
                method: "GET".into(),
                url: "https://a.test/".into(),
                ..RawExchange::default()
            })
            .expect("record");
        let written = format!("pad={}&pw=hunter2secret&x=1", "a".repeat(236));
        tr.db()
            .exec(
                "INSERT INTO exchange_rewrites(exchange_id,seq,phase,source_kind,field,outcome,reason,after_inline) VALUES(?,0,'request','rule','body','applied','',?)",
                params![id, written.as_bytes()],
            )
            .expect("trace line");
        let pairs = [("hunter2secret".to_owned(), "‹M›".to_owned())];
        let after = |mask| {
            tr.rewrite_trace_masked(&id, mask).expect("trace")[0]
                .after
                .clone()
        };
        let masked = written.replace("hunter2secret", "‹M›");
        assert_eq!(after(Some(&pairs[..])), masked);
        assert_eq!(
            after(None),
            written[..256],
            "without a mask the value stays"
        );
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

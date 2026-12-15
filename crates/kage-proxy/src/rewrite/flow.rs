//! `SnapTable`, `Sink` (`kage-engine::Addon` uniting
//! pacing, rewrite rules/hooks, streams, and recording), `write_trace`, `rewrite_info`,
//! and `rewrite_stats`.

use std::collections::{HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use http::Uri;
use kage_engine::{
    Addon, BodyStream, ClientConn, ConnContext, Flow, FlowDone, FlowRequest, FlowResponse, Headers,
    ProxyError, uri_hostname,
};
use kage_rewrite::{
    self as rewrite, ApplyResult, ERR_CLASS_PANIC, ERR_CLASS_TRANSPORT, Input, MAX_BODY_SIZE,
    OUTCOME_APPLIED, OUTCOME_ERROR, OUTCOME_SKIPPED, PHASE_REQUEST, PHASE_RESPONSE,
    PHASE_WS_MESSAGE, SOURCE_KIND_RULE, TraceLine,
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use tracing::{error, warn};

use crate::capture::spool::{self, SpoolOutcome};
use crate::capture::stream::StreamState;
use crate::error::{RecordError, RecordStep, Result};
use crate::intercept::{InterceptPhase, TagMap, item_url};
use crate::pace::{Pacer, pace_flow};
use crate::repeater::{NonceInfo, REPLAY_NONCE_HEADER, consume_replay_nonce};
use crate::rewrite::hooks::HookSet;
use crate::store::sqlite_pool::TxGuard;
use crate::store::{
    RecordMeta, RecordTiming, RequestView, ResponseView, StoredBody, StoredFp, Traffic,
    flow_request_view, flow_response_view, is_binary_body, micros, opt_nonempty,
};

pub(crate) const MAX_SNAP_ENTRIES: usize = 1024;
pub(crate) const MAX_SNAP_BYTES: i64 = 64 << 20;
pub(crate) const MAX_SNAP_TOMBS: usize = 4096;
pub(crate) const SNAP_TTL: Duration = Duration::from_secs(15 * 60);
pub(crate) const SWEEP_DEBOUNCE: Duration = Duration::from_secs(1);
pub(crate) const SWEEP_PERIOD: Duration = Duration::from_secs(60);
pub(crate) const REASON_SNAPSHOT_CAPACITY: &str = "not rewritten: snapshot capacity";
pub(crate) const REASON_ORIGINAL_UNAVAILABLE: &str = "original request unavailable";

pub(crate) type FlowKey = [u8; 16];

fn key_of(f: &Flow) -> FlowKey {
    f.id
}

pub(crate) struct ReqSnap {
    done: FlowDone,
    rules: Option<Arc<rewrite::Set>>,
    hooks: Option<Arc<HookSet>>,
    host: String,
    tomb: bool,

    // Entry fields
    created: Instant,
    cost: i64,
    rewritten: bool,
    method: String,
    url: Uri,
    header: Headers,
    raw_host: String,
    body: Vec<u8>,
    keep_body: bool,
    lines: Vec<TraceLine>,

    // Tombstone fields
    reason: &'static str,
    rule_ids: Vec<i64>,
}

impl ReqSnap {
    fn request_rewritten(&self) -> bool {
        if self.tomb {
            self.reason == REASON_ORIGINAL_UNAVAILABLE
        } else {
            self.rewritten
        }
    }

    fn applied_rule_ids(&self) -> Vec<i64> {
        if self.tomb {
            self.rule_ids.clone()
        } else {
            applied_rules(&self.lines).1
        }
    }
}

struct SnapTableInner {
    slots: HashMap<FlowKey, ReqSnap>,
    entries: usize,
    bytes: i64,
    tombs: usize,
    last_sweep: Option<Instant>,
    last_full_log: Option<Instant>,
}

/// Bounded table holding original client requests while a rewritten flow is in flight.
pub struct SnapTable {
    inner: Mutex<SnapTableInner>,
    sweep_wanted: AtomicBool,
    max_entries: usize,
    max_bytes: i64,
    max_tombs: usize,
    ttl: Duration,
    sweeps: AtomicI64,
    capacity: AtomicI64,
    tomb_drops: AtomicI64,
    conversions: AtomicI64,
}

impl SnapTable {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(SnapTableInner {
                slots: HashMap::new(),
                entries: 0,
                bytes: 0,
                tombs: 0,
                last_sweep: None,
                last_full_log: None,
            }),
            sweep_wanted: AtomicBool::new(false),
            max_entries: MAX_SNAP_ENTRIES,
            max_bytes: MAX_SNAP_BYTES,
            max_tombs: MAX_SNAP_TOMBS,
            ttl: SNAP_TTL,
            sweeps: AtomicI64::new(0),
            capacity: AtomicI64::new(0),
            tomb_drops: AtomicI64::new(0),
            conversions: AtomicI64::new(0),
        }
    }

    fn fits(inner: &SnapTableInner, max_entries: usize, max_bytes: i64, cost: i64) -> bool {
        inner.entries < max_entries && inner.bytes + cost <= max_bytes
    }

    pub(crate) fn reserve(&self, k: FlowKey, mut e: ReqSnap) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        Self::remove_locked(&mut g, k);
        if !Self::fits(&g, self.max_entries, self.max_bytes, e.cost) {
            let now = Instant::now();
            if g.last_sweep
                .is_some_and(|ls| now.saturating_duration_since(ls) < SWEEP_DEBOUNCE)
            {
                self.refuse_locked(&mut g, k, &e, now);
                return false;
            }
            self.sweep_locked(&mut g, now);
            if !Self::fits(&g, self.max_entries, self.max_bytes, e.cost)
                && !self.convert_locked(&mut g, e.cost, now)
            {
                self.refuse_locked(&mut g, k, &e, now);
                return false;
            }
        }
        e.created = Instant::now();
        let cost = e.cost;
        g.slots.insert(k, e);
        g.entries += 1;
        g.bytes += cost;
        true
    }

    fn convert_locked(&self, g: &mut SnapTableInner, cost: i64, now: Instant) -> bool {
        let mut victim_key: Option<FlowKey> = None;
        let mut victim_created: Option<Instant> = None;
        for (&k, s) in &g.slots {
            if s.tomb || s.done.is_done() || now.saturating_duration_since(s.created) < self.ttl {
                continue;
            }
            if g.entries.saturating_sub(1) >= self.max_entries
                || g.bytes - s.cost + cost > self.max_bytes
            {
                continue;
            }
            if victim_created.is_none_or(|vc| s.created < vc) {
                victim_key = Some(k);
                victim_created = Some(s.created);
            }
        }
        let Some(vk) = victim_key else {
            return false;
        };
        if g.tombs >= self.max_tombs {
            Self::evict_finished_tombs_locked(g);
        }
        if g.tombs >= self.max_tombs {
            return false;
        }
        if let Some(s) = g.slots.get_mut(&vk) {
            let ids = s.applied_rule_ids();
            g.entries -= 1;
            g.bytes -= s.cost;
            g.tombs += 1;
            let host = s.host.clone();
            *s = ReqSnap {
                done: s.done.clone(),
                rules: s.rules.clone(),
                hooks: s.hooks.clone(),
                host: host.clone(),
                tomb: true,
                created: s.created,
                cost: 0,
                rewritten: false,
                method: String::new(),
                url: Uri::default(),
                header: Headers::new(),
                raw_host: String::new(),
                body: Vec::new(),
                keep_body: false,
                lines: Vec::new(),
                reason: REASON_ORIGINAL_UNAVAILABLE,
                rule_ids: ids.clone(),
            };
            self.conversions.fetch_add(1, Ordering::Relaxed);
            warn!(
                host = %host,
                rules = ?ids,
                "[traffic] rewrite snapshot released under pressure, exchange recorded as original request unavailable"
            );
            true
        } else {
            false
        }
    }

    fn refuse_locked(&self, g: &mut SnapTableInner, k: FlowKey, e: &ReqSnap, now: Instant) {
        self.capacity.fetch_add(1, Ordering::Relaxed);
        if g.tombs >= self.max_tombs {
            Self::evict_finished_tombs_locked(g);
        }
        if g.tombs >= self.max_tombs {
            self.tomb_drops.fetch_add(1, Ordering::Relaxed);
        } else {
            g.slots.insert(
                k,
                ReqSnap {
                    done: e.done.clone(),
                    rules: e.rules.clone(),
                    hooks: e.hooks.clone(),
                    host: e.host.clone(),
                    tomb: true,
                    created: now,
                    cost: 0,
                    rewritten: false,
                    method: String::new(),
                    url: Uri::default(),
                    header: Headers::new(),
                    raw_host: String::new(),
                    body: Vec::new(),
                    keep_body: false,
                    lines: Vec::new(),
                    reason: REASON_SNAPSHOT_CAPACITY,
                    rule_ids: Vec::new(),
                },
            );
            g.tombs += 1;
        }
        if g.last_full_log
            .is_none_or(|lf| now.saturating_duration_since(lf) >= Duration::from_secs(60))
        {
            g.last_full_log = Some(now);
            warn!(
                refused = self.capacity.load(Ordering::Relaxed),
                without_trace = self.tomb_drops.load(Ordering::Relaxed),
                "[traffic] rewrite snapshot table full, requests sent without rewriting"
            );
        }
    }

    fn evict_finished_tombs_locked(g: &mut SnapTableInner) {
        let finished: Vec<FlowKey> = g
            .slots
            .iter()
            .filter_map(|(&k, s)| (s.tomb && s.done.is_done()).then_some(k))
            .collect();
        for k in finished {
            Self::remove_locked(g, k);
        }
    }

    fn sweep_locked(&self, g: &mut SnapTableInner, now: Instant) {
        let finished: Vec<FlowKey> = g
            .slots
            .iter()
            .filter_map(|(&k, s)| s.done.is_done().then_some(k))
            .collect();
        for k in finished {
            Self::remove_locked(g, k);
        }
        g.last_sweep = Some(now);
        self.sweep_wanted.store(false, Ordering::Relaxed);
        self.sweeps.fetch_add(1, Ordering::Relaxed);
    }

    fn remove_locked(g: &mut SnapTableInner, k: FlowKey) -> Option<ReqSnap> {
        let s = g.slots.remove(&k)?;
        if s.tomb {
            g.tombs = g.tombs.saturating_sub(1);
        } else {
            g.entries = g.entries.saturating_sub(1);
            g.bytes -= s.cost;
        }
        Some(s)
    }

    pub(crate) fn take(&self, k: FlowKey) -> Option<ReqSnap> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::remove_locked(&mut g, k)
    }

    pub(crate) fn request_sweep(&self) {
        self.sweep_wanted.store(true, Ordering::Relaxed);
    }

    pub(crate) fn tick(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.slots.is_empty() {
            self.sweep_wanted.store(false, Ordering::Relaxed);
            return;
        }
        let now = Instant::now();
        let since = g
            .last_sweep
            .map_or(SWEEP_PERIOD, |ls| now.saturating_duration_since(ls));
        if (self.sweep_wanted.load(Ordering::Relaxed) && since >= SWEEP_DEBOUNCE)
            || since >= SWEEP_PERIOD
        {
            self.sweep_locked(&mut g, now);
        }
    }

    pub fn stats(&self) -> RewriteStats {
        RewriteStats {
            capacity_refusals: self.capacity.load(Ordering::Relaxed),
            tombstone_drops: self.tomb_drops.load(Ordering::Relaxed),
            conversions: self.conversions.load(Ordering::Relaxed),
            sweeps: self.sweeps.load(Ordering::Relaxed),
        }
    }
}

impl Default for SnapTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteStats {
    pub capacity_refusals: i64,
    pub tombstone_drops: i64,
    pub conversions: i64,
    pub sweeps: i64,
}

impl Traffic {
    /// Returns proxy-side rewrite counters since start.
    pub fn rewrite_stats(&self) -> RewriteStats {
        self.snaps.stats()
    }

    /// Reports whether rules rewrote an exchange (`outcome='applied'`) and which `rule_id`s did.
    pub fn rewrite_info(&self, id: &str) -> Result<(bool, Vec<i64>)> {
        let rewritten: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM exchange_rewrites r WHERE r.exchange_id=? AND r.outcome='applied')",
            params![id],
            |r| Ok(r.get::<_, i32>(0)? != 0),
        )?;
        if !rewritten {
            return Ok((false, Vec::new()));
        }
        let ids = self.db.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT DISTINCT rule_id FROM exchange_rewrites WHERE exchange_id=? AND outcome='applied' AND rule_id IS NOT NULL ORDER BY rule_id",
            )?;
            let mut rows = stmt.query(params![id])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(r.get::<_, i64>(0)?);
            }
            Ok(out)
        })?;
        Ok((true, ids))
    }

    /// An exchange's rewrite trace lines in order (new values clipped to 256 bytes).
    pub fn rewrite_trace(&self, id: &str) -> Result<Vec<RewriteTraceRow>> {
        Ok(self.db.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT seq,phase,source_kind,COALESCE(rule_id,0),COALESCE(hook_id,0),COALESCE(hook_version,0),COALESCE(action,''),COALESCE(field,''),outcome,reason,COALESCE(after_inline,X'') FROM exchange_rewrites WHERE exchange_id=? ORDER BY seq",
            )?;
            let mut rows = stmt.query(params![id])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let after: Vec<u8> = r.get(10)?;
                out.push(RewriteTraceRow {
                    seq: r.get(0)?,
                    phase: r.get(1)?,
                    source_kind: r.get(2)?,
                    rule_id: r.get(3)?,
                    hook_id: r.get(4)?,
                    hook_version: r.get(5)?,
                    action: r.get(6)?,
                    field: r.get(7)?,
                    outcome: r.get(8)?,
                    reason: r.get(9)?,
                    after: crate::store::truncate_utf8(&after, 256),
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
    /// `rule` or `hook`.
    pub source_kind: String,
    pub rule_id: i64,
    pub hook_id: i64,
    pub hook_version: i64,
    pub action: String,
    pub field: String,
    /// `applied`, `skipped` or `error`.
    pub outcome: String,
    pub reason: String,
    /// The new value as stored (empty for sensitive actions), clipped.
    pub after: String,
}

fn rules_is_binary(ct: &[u8], body: &[u8]) -> bool {
    is_binary_body(&String::from_utf8_lossy(ct), body)
}

fn new_entry(
    f: &Flow,
    set: Option<Arc<rewrite::Set>>,
    hooks: Option<Arc<HookSet>>,
    res: &ApplyResult,
) -> ReqSnap {
    let r = &f.request;
    let mut keep_body = false;
    let mut body = Vec::new();
    for l in &res.lines {
        if l.outcome == OUTCOME_APPLIED && l.field == "body" && r.body.len() <= MAX_BODY_SIZE {
            body = r.body.clone();
            keep_body = true;
            break;
        }
    }
    let mut cost =
        (r.method.len() + r.url.to_string().len() + r.raw.host.len() + body.len()) as i64;
    for (k, vs) in r.header.iter() {
        for v in vs {
            cost += (k.len() + v.len()) as i64;
        }
    }
    for l in &res.lines {
        cost += (l.after.len() + l.rule_snapshot.len()) as i64;
    }
    ReqSnap {
        done: f.done(),
        rules: set,
        hooks,
        host: uri_hostname(&r.url).to_owned(),
        tomb: false,
        created: Instant::now(),
        cost,
        rewritten: res.changed,
        method: r.method.clone(),
        url: r.url.clone(),
        header: r.header.clone(),
        raw_host: r.raw.host.clone(),
        body,
        keep_body,
        lines: res.lines.clone(),
        reason: "",
        rule_ids: Vec::new(),
    }
}

fn original_request(f: &Flow, snap: Option<ReqSnap>) -> (RequestView, Vec<TraceLine>) {
    let Some(snap) = snap else {
        return (flow_request_view(&f.request), Vec::new());
    };
    if !snap.tomb {
        let mut v = RequestView {
            method: snap.method,
            url: Some(snap.url),
            proto: f.request.proto.clone(),
            header: snap.header,
            raw_host: snap.raw_host,
            body: f.request.body.clone(),
            unavailable: false,
        };
        if snap.keep_body {
            v.body = snap.body;
        }
        return (v, snap.lines);
    }
    if snap.reason == REASON_SNAPSHOT_CAPACITY {
        return (
            flow_request_view(&f.request),
            vec![TraceLine {
                phase: PHASE_REQUEST.to_owned(),
                outcome: OUTCOME_SKIPPED.to_owned(),
                reason: REASON_SNAPSHOT_CAPACITY.to_owned(),
                ..TraceLine::default()
            }],
        );
    }
    let v = RequestView {
        method: f.request.raw.method.clone(),
        url: Some(f.request.raw.url.clone()),
        proto: f.request.raw.proto.clone(),
        header: Headers::new(),
        raw_host: f.request.raw.host.clone(),
        body: Vec::new(),
        unavailable: true,
    };
    let mut lines = vec![TraceLine {
        phase: PHASE_REQUEST.to_owned(),
        outcome: OUTCOME_ERROR.to_owned(),
        reason: REASON_ORIGINAL_UNAVAILABLE.to_owned(),
        ..TraceLine::default()
    }];
    for id in snap.rule_ids {
        lines.push(TraceLine {
            phase: PHASE_REQUEST.to_owned(),
            rule_id: id,
            outcome: OUTCOME_APPLIED.to_owned(),
            ..TraceLine::default()
        });
    }
    (v, lines)
}

pub(crate) fn engine_request(r: &FlowRequest) -> rewrite::Request {
    rewrite::Request {
        method: r.method.clone(),
        url: r.url.clone(),
        header: r.header.0.clone(),
        body: r.body.clone(),
    }
}

/// Whether the URL `url` builds is in the project scope, for the rules' scope matcher; `None`
/// without an active scope (no include rule), where `url` is not built.
/// Runs the `ws_message` rewrite rules, then the `ws_message` tamper hooks, on one message of
/// the WebSocket whose handshake is `handshake` (`scope_url` decides the scope matcher). The
/// new content and whether a hook dropped it; `None` when nothing changed it.
pub(crate) fn ws_transform(
    t: &Traffic,
    handshake: &rewrite::Request,
    scope_url: &str,
    from_client: bool,
    binary: bool,
    body: &[u8],
) -> Option<(Vec<u8>, bool)> {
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
        let input = ruled.as_deref().unwrap_or(body);
        match catch_unwind(AssertUnwindSafe(|| {
            h.apply_ws(handshake, from_client, binary, input)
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
    match (hooked, ruled) {
        (Some(r), _) => Some((r.body, r.dropped)),
        (None, Some(b)) => Some((b, false)),
        (None, None) => None,
    }
}

fn in_scope(t: &Traffic, url: impl FnOnce() -> String) -> Option<bool> {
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
    trace: &[StoredBody],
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
fn proxy_tag(auth: &str) -> Option<String> {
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
        rs: ResponseView,
        lines: Vec<TraceLine>,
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
                t.record_spooled(
                    rq,
                    rs,
                    &lines,
                    meta,
                    req.map(|o| o.body),
                    resp.map(|o| o.body),
                );
            })
            .await;
        });
    }

    /// [`Sink::commit_record`] of `flow` as it stands (no rewrite trace).
    fn record_flow(&self, t: &Arc<Traffic>, fk: FlowKey, flow: &Flow) {
        let Some(resp) = &flow.response else {
            return;
        };
        let meta = self.record_meta(flow);
        self.commit_record(
            t,
            fk,
            flow_request_view(&flow.request),
            flow_response_view(resp),
            Vec::new(),
            meta,
        );
    }

    /// Records a buffered response: now, or once the streamed request body is on disk.
    fn commit_record(
        &self,
        t: &Arc<Traffic>,
        fk: FlowKey,
        rq: RequestView,
        rs: ResponseView,
        lines: Vec<TraceLine>,
        meta: RecordMeta,
    ) {
        match self.take_req_spool(&fk) {
            None => t.record_views(rq, rs, &lines, meta),
            Some(rx) => self.record_later(t, rq, rs, lines, meta, Some(rx), None, None),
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

    fn note_replay(&self, fk: FlowKey, info: NonceInfo) {
        if info.bypass_rules {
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
    ) -> ApplyResult {
        let set_len = set.map_or(0, |s| s.len(PHASE_RESPONSE));
        let hook_len = hooks.map_or(0, |h| h.len(PHASE_RESPONSE));
        if set_len == 0 && hook_len == 0 {
            return ApplyResult::default();
        }
        let host = uri_hostname(&f.request.url).to_owned();
        let res = catch_unwind(AssertUnwindSafe(|| {
            let mut r = match set {
                Some(s) if set_len > 0 => s.apply(
                    PHASE_RESPONSE,
                    Input {
                        request: input.request.clone(),
                        response: input.response.clone(),
                        stream: input.stream,
                        is_binary: input.is_binary,
                        in_scope: input.in_scope,
                    },
                ),
                _ => ApplyResult {
                    request: input.request.clone(),
                    response: input.response.clone(),
                    ..ApplyResult::default()
                },
            };
            if let Some(hs) = hooks
                && hook_len > 0
            {
                let h_res = hs.apply(
                    PHASE_RESPONSE,
                    Input {
                        request: input.request.clone(),
                        response: r.response.clone(),
                        stream: input.stream,
                        is_binary: input.is_binary,
                        in_scope: input.in_scope,
                    },
                    r.tainted.as_ref(),
                );
                if h_res.changed {
                    r.changed = true;
                    r.response = h_res.response;
                }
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
                            is_binary: Some(&rules_is_binary),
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
                    hs.apply(
                        PHASE_REQUEST,
                        Input {
                            request: req,
                            response: rewrite::Response::default(),
                            stream: false,
                            is_binary: Some(&rules_is_binary),
                            in_scope,
                        },
                        None,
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
            // An operator's injected message goes out as written.
            let Some(last) = guard.last().filter(|m| !m.injected) else {
                return;
            };
            (last.from_client, last.msg_type == 2, last.content.clone())
        };
        let handshake = engine_request(&flow.request);
        let url = item_url(flow, InterceptPhase::Ws);
        let Some((content, dropped)) =
            ws_transform(&t, &handshake, &url, from_client, binary, &body)
        else {
            return;
        };
        let mut guard = ws.messages.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = guard.last_mut() {
            last.content = content;
            last.dropped = dropped;
        }
    }

    pub(crate) fn rewrite_stream(
        &self,
        t: &Traffic,
        f: &Flow,
        kind: &str,
    ) -> (
        RequestView,
        ResponseView,
        Vec<TraceLine>,
        ApplyResult,
        Option<NonceInfo>,
    ) {
        let fk = key_of(f);
        let replay = self
            .replays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&fk);
        if self
            .bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&fk)
        {
            let rq = flow_request_view(&f.request);
            let rs = if kind == "sse" {
                f.response
                    .as_ref()
                    .map(flow_response_view)
                    .unwrap_or_default()
            } else {
                ResponseView::default()
            };
            return (rq, rs, Vec::new(), ApplyResult::default(), replay);
        }
        let snap = t.snaps.take(fk);
        let (set, hooks) = if let Some(ref s) = snap {
            (s.rules.clone(), s.hooks.clone())
        } else {
            (t.rewrite_rules(), t.tamper_hooks())
        };
        let has_snap = snap.is_some();
        let (rq, mut lines) = original_request(f, snap);
        let rs = if kind == "sse" {
            f.response
                .as_ref()
                .map(flow_response_view)
                .unwrap_or_default()
        } else {
            ResponseView::default()
        };
        let mut cur = engine_request(&f.request);
        let scope = in_scope(t, || f.request.url.to_string());
        if kind != "websocket" {
            let res = self.apply_response(
                f,
                set.as_deref(),
                hooks.as_deref(),
                Input {
                    request: cur,
                    response: rewrite::Response {
                        status: i64::from(rs.status),
                        header: rs.header.0.clone(),
                        body: Vec::new(),
                    },
                    stream: true,
                    is_binary: Some(&rules_is_binary),
                    in_scope: scope,
                },
            );
            lines.extend(res.lines.clone());
            return (rq, rs, lines, res, replay);
        }

        let total_rules = set
            .as_deref()
            .map_or(0, |s| s.len(PHASE_REQUEST) + s.len(PHASE_RESPONSE))
            + hooks
                .as_deref()
                .map_or(0, |h| h.len(PHASE_REQUEST) + h.len(PHASE_RESPONSE));
        if total_rules == 0 {
            return (rq, rs, lines, ApplyResult::default(), replay);
        }
        if rewrite::header_get(&cur.header, "Upgrade").is_empty() {
            cur.header
                .insert("Upgrade".to_owned(), vec![b"websocket".to_vec()]);
        }
        if !has_snap {
            lines.extend(self.apply_request_trace(
                f,
                set.as_deref(),
                hooks.as_deref(),
                cur.clone(),
                scope,
            ));
        }
        let r = self.apply_response(
            f,
            set.as_deref(),
            hooks.as_deref(),
            Input {
                request: cur,
                response: rewrite::Response {
                    status: 101,
                    header: Default::default(),
                    body: Vec::new(),
                },
                stream: true,
                is_binary: Some(&rules_is_binary),
                in_scope: scope,
            },
        );
        lines.extend(r.lines);
        (rq, rs, lines, ApplyResult::default(), replay)
    }
}

/// Address of the upstream server `flow` connected to, or `""` when unknown.
pub(crate) fn flow_server_ip(flow: &Flow) -> String {
    flow.conn_context
        .server_conn
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|s| s.remote_addr)
        .map(|a| a.ip().to_string())
        .unwrap_or_default()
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
        if let Some(tag) = proxy_tag(&auth) {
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
            self.note_replay(key_of(flow), info);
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

    fn client_disconnected(&self, client: &ClientConn) {
        self.paced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&client.id);
        self.tags
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&client.id);
        if let Some(t) = self.t.upgrade() {
            t.snaps.request_sweep();
        }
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
            self.note_replay(fk, info);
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
        let scope = in_scope(&t, || flow.request.url.to_string());
        let applied = catch_unwind(AssertUnwindSafe(|| {
            let req = engine_request(&flow.request);
            let mut res = match set.as_deref() {
                Some(s) if set_len > 0 => s.apply(
                    PHASE_REQUEST,
                    Input {
                        request: req.clone(),
                        response: rewrite::Response::default(),
                        stream: false,
                        is_binary: Some(&rules_is_binary),
                        in_scope: scope,
                    },
                ),
                _ => ApplyResult {
                    request: req,
                    ..ApplyResult::default()
                },
            };
            if let Some(hs) = hooks.as_deref()
                && hook_len > 0
            {
                let h_res = hs.apply(
                    PHASE_REQUEST,
                    Input {
                        request: res.request.clone(),
                        response: rewrite::Response::default(),
                        stream: false,
                        is_binary: Some(&rules_is_binary),
                        in_scope: scope,
                    },
                    res.tainted.as_ref(),
                );
                if h_res.changed {
                    res.changed = true;
                    res.request = h_res.request;
                }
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
        let entry = new_entry(flow, set, hooks, &res);
        let reserved = t.snaps.reserve(key_of(flow), entry);
        if !reserved && res.respond.is_none() {
            return;
        }
        if res.changed {
            flow.request.method = res.request.method;
            flow.request.url = res.request.url;
            flow.request.header = Headers(res.request.header);
            flow.request.body = res.request.body;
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
        let snap = t.snaps.take(fk);
        let (set, hooks) = if let Some(ref s) = snap {
            (s.rules.clone(), s.hooks.clone())
        } else {
            (t.rewrite_rules(), t.tamper_hooks())
        };
        let set_len = set.as_deref().map_or(0, |s| s.len(PHASE_RESPONSE));
        let hook_len = hooks.as_deref().map_or(0, |h| h.len(PHASE_RESPONSE));
        if snap.is_none() && set_len == 0 && hook_len == 0 {
            self.record_flow(&t, fk, flow);
            return;
        }

        let (rq, mut lines) = original_request(flow, snap);
        let rs = flow
            .response
            .as_ref()
            .map(flow_response_view)
            .unwrap_or_default();
        let res = self.apply_response(
            flow,
            set.as_deref(),
            hooks.as_deref(),
            Input {
                request: engine_request(&flow.request),
                response: rewrite::Response {
                    status: i64::from(rs.status),
                    header: rs.header.0.clone(),
                    body: rs.body.clone(),
                },
                stream: false,
                is_binary: Some(&rules_is_binary),
                in_scope: in_scope(&t, || flow.request.url.to_string()),
            },
        );
        lines.extend(res.lines);
        let meta = self.record_meta(flow);
        self.commit_record(&t, fk, rq, rs, lines, meta);
        if res.changed
            && let Some(resp) = flow.response.as_mut()
        {
            resp.status_code = u16::try_from(res.response.status).unwrap_or(resp.status_code);
            resp.header = Headers(res.response.header);
            resp.body = Some(res.response.body);
        }
    }

    fn client_tls_failed(&self, _conn: &ConnContext, authority: &str, err: &std::io::Error) {
        if let Some(t) = self.t.upgrade() {
            t.note_client_tls_failure(authority, err);
        }
    }

    fn request_error(&self, flow: &Flow, err: &ProxyError) {
        let Some(t) = self.t.upgrade() else {
            return;
        };
        let fk = key_of(flow);
        self.forget_flow(&fk);
        self.take_req_spool(&fk);
        if let Some(snap) = t.snaps.take(fk)
            && snap.request_rewritten()
        {
            let ids = snap.applied_rule_ids();
            if let Some(rules) = &snap.rules {
                for &id in &ids {
                    rules.note_error(id, ERR_CLASS_TRANSPORT);
                }
            }
            warn!(
                host = %snap.host,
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
        let (s, rx) = spool::tee(&t, body, flow.request.header.clone());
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
        let snap = t.snaps.take(fk);
        if meta.origin == crate::origin::PROXY && !t.capture_on() {
            return body;
        }
        let (rq, lines) = original_request(flow, snap);
        let rs = flow
            .response
            .as_ref()
            .map(flow_response_view)
            .unwrap_or_default();
        let (s, resp) = spool::tee(&t, body, rs.header.clone());
        self.record_later(
            &t,
            rq,
            rs,
            lines,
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

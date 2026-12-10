//! Burp-style intercept: holds buffered requests and responses of selected traffic sources
//! until an operator forwards (optionally edited) or drops them.
//!
//! A source is the tag a client sends as the password of its `Proxy-Authorization` Basic
//! credentials (see `Sink::request_headers`); connections without one are the source `""`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use kage_engine::{Breakpoint, BreakpointFuture, Flow, Headers, Verdict};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::encoding::decode_body_exact;

/// Source tags by client connection id, filled by `Sink` from `Proxy-Authorization`.
pub(crate) type TagMap = Arc<Mutex<HashMap<[u8; 16], String>>>;

/// How long a source stays listed after its last flow.
const SEEN_TTL: chrono::TimeDelta = chrono::TimeDelta::minutes(10);
/// Seen-source count above which stale entries are pruned on insert.
const SEEN_PRUNE_AT: usize = 4096;
/// Cap on a decompressed response body shown to the operator.
const MAX_DECODED_BODY: usize = 16 << 20;

/// Which sources to hold and for how long.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterceptConfig {
    /// Source tags to hold; `""` is every connection without a tag.
    pub sources: BTreeSet<String>,
    /// Also hold responses of the selected sources.
    pub responses: bool,
    /// Seconds after which a held item is forwarded unchanged; `0` waits forever.
    pub timeout_secs: u64,
}

impl Default for InterceptConfig {
    fn default() -> Self {
        Self {
            sources: BTreeSet::new(),
            responses: false,
            timeout_secs: 120,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InterceptPhase {
    Request,
    Response,
}

/// A held request or response as shown to the operator.
#[derive(Debug, Clone, Serialize)]
pub struct InterceptItem {
    pub id: u64,
    pub tag: String,
    pub phase: InterceptPhase,
    pub created_at: DateTime<Utc>,
    /// When the item is forwarded unchanged; `None` when it waits forever.
    pub deadline_at: Option<DateTime<Utc>>,
    pub method: String,
    pub url: String,
    /// Response status; `0` for requests.
    pub status: u16,
    /// One pair per header value (names canonical, values lossy UTF-8).
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// Whether `body` is base64 because the bytes are not UTF-8.
    pub body_base64: bool,
}

/// Operator changes applied when forwarding; `None` fields stay unchanged. `method` and `url`
/// apply to requests, `status` to responses.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct InterceptEdit {
    pub method: Option<String>,
    pub url: Option<String>,
    pub status: Option<u16>,
    /// Replaces every header.
    pub headers: Option<Vec<(String, String)>>,
    pub body: Option<String>,
    /// Whether `body` is base64.
    #[serde(default)]
    pub body_base64: bool,
}

/// A traffic source seen recently or selected in the config.
#[derive(Debug, Clone, Serialize)]
pub struct InterceptSource {
    pub tag: String,
    /// Last flow from the source within the last 10 minutes; `None` when only configured.
    pub last_seen: Option<DateTime<Utc>>,
    /// Items of the source currently held.
    pub held: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum InterceptError {
    #[error("intercept item not found")]
    NotFound,
    #[error("invalid URL: {0}")]
    BadUrl(String),
    #[error("invalid HTTP method")]
    BadMethod,
    #[error("body is not valid base64")]
    BadBase64,
    #[error("invalid header: {0}")]
    BadHeader(String),
    #[error("status must be between 100 and 999")]
    BadStatus,
}

/// A validated [`InterceptEdit`].
struct Edit {
    method: Option<String>,
    url: Option<http::Uri>,
    status: Option<u16>,
    headers: Option<Vec<(String, Vec<u8>)>>,
    body: Option<Vec<u8>>,
}

impl Edit {
    fn parse(e: InterceptEdit) -> Result<Self, InterceptError> {
        let method = match e.method {
            Some(m) => {
                http::Method::from_bytes(m.as_bytes()).map_err(|_| InterceptError::BadMethod)?;
                Some(m)
            }
            None => None,
        };
        let url = match e.url {
            Some(raw) => {
                let u =
                    url::Url::parse(&raw).map_err(|err| InterceptError::BadUrl(err.to_string()))?;
                if !matches!(u.scheme(), "http" | "https") {
                    return Err(InterceptError::BadUrl(format!(
                        "unsupported scheme {:?}",
                        u.scheme()
                    )));
                }
                // Keep the text as typed (host case, explicit port): a changed authority moves the
                // request off its client connection.
                let uri = raw
                    .parse::<http::Uri>()
                    .or_else(|_| u.as_str().parse::<http::Uri>())
                    .map_err(|err| InterceptError::BadUrl(err.to_string()))?;
                Some(uri)
            }
            None => None,
        };
        if let Some(s) = e.status
            && !(100..=999).contains(&s)
        {
            return Err(InterceptError::BadStatus);
        }
        let headers = match e.headers {
            Some(hs) => {
                let mut out = Vec::with_capacity(hs.len());
                for (k, v) in hs {
                    if http::HeaderName::from_bytes(k.as_bytes()).is_err() {
                        return Err(InterceptError::BadHeader(k));
                    }
                    if http::HeaderValue::from_bytes(v.as_bytes()).is_err() {
                        return Err(InterceptError::BadHeader(k));
                    }
                    out.push((k, v.into_bytes()));
                }
                Some(out)
            }
            None => None,
        };
        let body = match e.body {
            Some(b) if e.body_base64 => Some(
                STANDARD
                    .decode(b.trim())
                    .map_err(|_| InterceptError::BadBase64)?,
            ),
            Some(b) => Some(b.into_bytes()),
            None => None,
        };
        Ok(Self {
            method,
            url,
            status: e.status,
            headers,
            body,
        })
    }

    fn apply(self, flow: &mut Flow, phase: InterceptPhase) {
        match phase {
            InterceptPhase::Request => {
                let r = &mut flow.request;
                if let Some(m) = self.method {
                    r.method = m;
                }
                if let Some(u) = self.url
                    && u != r.url
                {
                    if let Some(auth) = u.authority() {
                        r.raw.host = auth.as_str().to_owned();
                    }
                    r.url = u;
                }
                if let Some(hs) = self.headers {
                    let (h, order) = build_headers(hs);
                    r.header = h;
                    r.header_order = order;
                }
                if let Some(b) = self.body {
                    r.body = b;
                    r.header.del("Content-Length");
                }
            }
            InterceptPhase::Response => {
                let Some(r) = flow.response.as_mut() else {
                    return;
                };
                if let Some(s) = self.status {
                    r.status_code = s;
                }
                if let Some(hs) = self.headers {
                    r.header = build_headers(hs).0;
                }
                if let Some(b) = self.body {
                    r.body = Some(b);
                    r.header.del("Content-Length");
                    r.header.del("ETag");
                    r.header.del("Content-Md5");
                }
            }
        }
    }
}

/// Builds headers from `pairs` and the canonical names in first-seen order.
fn build_headers(pairs: Vec<(String, Vec<u8>)>) -> (Headers, Vec<String>) {
    let mut h = Headers::new();
    for (k, v) in &pairs {
        h.add(k, v.clone());
    }
    let mut order: Vec<String> = Vec::with_capacity(h.0.len());
    for (k, _) in &pairs {
        if let Some(c) = h.0.keys().find(|c| c.eq_ignore_ascii_case(k))
            && !order.contains(c)
        {
            order.push(c.clone());
        }
    }
    (h, order)
}

enum Decision {
    Forward(Option<Edit>),
    Drop,
}

struct Held {
    item: InterceptItem,
    tx: oneshot::Sender<Decision>,
}

struct State {
    cfg: InterceptConfig,
    next_id: u64,
    held: BTreeMap<u64, Held>,
    seen: HashMap<String, DateTime<Utc>>,
}

impl State {
    fn selects(&self, tag: &str, phase: InterceptPhase) -> bool {
        self.cfg.sources.contains(tag) && (phase == InterceptPhase::Request || self.cfg.responses)
    }

    fn prune_seen(&mut self) {
        let cutoff = Utc::now() - SEEN_TTL;
        self.seen.retain(|_, t| *t >= cutoff);
    }
}

/// Holds flows of the configured sources; installed on the proxy as its
/// [`kage_engine::Breakpoint`]. Configuration lives in memory only.
pub struct Intercept {
    state: Mutex<State>,
    tags: TagMap,
    /// Called with every newly held item (outside the state lock).
    on_hold: Mutex<Option<HoldHook>>,
    /// Further narrows what selected sources hold: `(tag, url) -> hold?`.
    filter: Mutex<Option<HoldFilter>>,
}

/// Decides per flow whether a selected source's flow is held: `(tag, url) -> hold?`.
pub type HoldFilter = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;

/// Notified of every newly held item (see [`Intercept::set_on_hold`]).
pub type HoldHook = Arc<dyn Fn(&InterceptItem) + Send + Sync>;

impl Intercept {
    pub(crate) fn new(tags: TagMap) -> Self {
        Self {
            state: Mutex::new(State {
                cfg: InterceptConfig::default(),
                next_id: 1,
                held: BTreeMap::new(),
                seen: HashMap::new(),
            }),
            tags,
            on_hold: Mutex::new(None),
            filter: Mutex::new(None),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn config(&self) -> InterceptConfig {
        self.lock().cfg.clone()
    }

    /// Replaces the config and forwards unchanged every held item it no longer selects.
    pub fn set_config(&self, mut cfg: InterceptConfig) {
        cfg.timeout_secs = cfg.timeout_secs.min(MAX_TIMEOUT_SECS);
        let mut st = self.lock();
        st.cfg = cfg;
        let release: Vec<u64> = st
            .held
            .iter()
            .filter(|(_, h)| !st.selects(&h.item.tag, h.item.phase))
            .map(|(id, _)| *id)
            .collect();
        for id in release {
            if let Some(h) = st.held.remove(&id) {
                let _ = h.tx.send(Decision::Forward(None));
            }
        }
    }

    /// Installs (or clears) the hook told about every newly held item.
    pub fn set_on_hold(&self, hook: Option<HoldHook>) {
        *self.on_hold.lock().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    /// Installs (or clears) a per-flow filter on top of the source selection (e.g. hold only
    /// in-scope URLs).
    pub fn set_hold_filter(&self, filter: Option<HoldFilter>) {
        *self.filter.lock().unwrap_or_else(|e| e.into_inner()) = filter;
    }

    /// How many items are held (without copying them).
    pub fn held_len(&self) -> usize {
        self.lock().held.len()
    }

    /// Held items in arrival order.
    pub fn items(&self) -> Vec<InterceptItem> {
        self.lock().held.values().map(|h| h.item.clone()).collect()
    }

    /// Sources seen in the last 10 minutes plus configured ones, sorted by tag.
    pub fn sources(&self) -> Vec<InterceptSource> {
        let mut st = self.lock();
        st.prune_seen();
        let mut out: BTreeMap<&str, InterceptSource> = BTreeMap::new();
        let tags = st.seen.keys().chain(st.cfg.sources.iter());
        for tag in tags {
            out.entry(tag.as_str()).or_insert_with(|| InterceptSource {
                tag: tag.clone(),
                last_seen: st.seen.get(tag).copied(),
                held: 0,
            });
        }
        for h in st.held.values() {
            if let Some(s) = out.get_mut(h.item.tag.as_str()) {
                s.held += 1;
            }
        }
        out.into_values().collect()
    }

    /// Forwards held item `id`, applying `edit` when given. An invalid edit leaves the item
    /// held.
    pub fn forward(&self, id: u64, edit: Option<InterceptEdit>) -> Result<(), InterceptError> {
        let edit = edit.map(Edit::parse).transpose()?;
        self.release(id, Decision::Forward(edit))
    }

    /// Drops held item `id`: its client gets an empty `502`.
    pub fn drop_item(&self, id: u64) -> Result<(), InterceptError> {
        self.release(id, Decision::Drop)
    }

    /// Forwards every held item unchanged.
    pub fn forward_all(&self) {
        let held = std::mem::take(&mut self.lock().held);
        for h in held.into_values() {
            let _ = h.tx.send(Decision::Forward(None));
        }
    }

    fn release(&self, id: u64, d: Decision) -> Result<(), InterceptError> {
        let h = self
            .lock()
            .held
            .remove(&id)
            .ok_or(InterceptError::NotFound)?;
        // The client may be gone; its flow then needs no decision.
        let _ = h.tx.send(d);
        Ok(())
    }

    fn tag_of(&self, flow: &Flow) -> String {
        self.tags
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&flow.conn_context.client_conn.id)
            .cloned()
            .unwrap_or_default()
    }

    async fn hold(&self, flow: &mut Flow, phase: InterceptPhase) -> Verdict {
        let tag = self.tag_of(flow);
        {
            let mut st = self.lock();
            if st.seen.len() >= SEEN_PRUNE_AT {
                st.prune_seen();
                if st.seen.len() >= SEEN_PRUNE_AT && !st.seen.contains_key(&tag) {
                    // Evict oldest entry so adversarial unique tags cannot grow `seen` unboundedly.
                    if let Some(oldest) = st
                        .seen
                        .iter()
                        .min_by_key(|(_, ts)| *ts)
                        .map(|(k, _)| k.clone())
                    {
                        st.seen.remove(&oldest);
                    }
                }
            }
            st.seen.insert(tag.clone(), Utc::now());
            if !st.selects(&tag, phase) {
                return Verdict::Forward;
            }
        }
        let filter = self
            .filter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(f) = filter
            && !f(&tag, &flow.request.url.to_string())
        {
            return Verdict::Forward;
        }
        // The operator edits plaintext; a flow forwarded unchanged gets its encoded body back.
        let mut encoded: Option<Encoded> = None;
        if phase == InterceptPhase::Response
            && let Some(r) = flow.response.as_mut()
            && r.header.has("Content-Encoding")
            && let Some(plain) = r
                .body
                .as_deref()
                .and_then(|b| decode_body_exact(&r.header, b, MAX_DECODED_BODY))
        {
            let body = r.body.replace(plain).unwrap_or_default();
            let encoding = r.header.values("Content-Encoding").to_vec();
            r.header.del("Content-Encoding");
            encoded = Some(Encoded { body, encoding });
        }
        let (tx, rx) = oneshot::channel();
        let (id, timeout_secs) = {
            let mut st = self.lock();
            // The config may have changed while decoding.
            if !st.selects(&tag, phase) {
                restore_encoding(flow, encoded);
                return Verdict::Forward;
            }
            let id = st.next_id;
            st.next_id += 1;
            let timeout_secs = st.cfg.timeout_secs;
            let item = new_item(id, tag, phase, flow, timeout_secs);
            let notify = item.clone();
            st.held.insert(id, Held { item, tx });
            drop(st);
            let hook = self
                .on_hold
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(h) = hook {
                h(&notify);
            }
            (id, timeout_secs)
        };
        // Removes the item when the flow is abandoned (client disconnect) or times out.
        let _guard = HeldGuard { ic: self, id };
        let decision = if timeout_secs > 0 {
            tokio::time::timeout(Duration::from_secs(timeout_secs), rx)
                .await
                .ok()
                .and_then(Result::ok)
        } else {
            rx.await.ok()
        };
        match decision {
            None | Some(Decision::Forward(None)) => {
                restore_encoding(flow, encoded);
                Verdict::Forward
            }
            Some(Decision::Forward(Some(edit))) => {
                edit.apply(flow, phase);
                Verdict::Forward
            }
            Some(Decision::Drop) => Verdict::Drop,
        }
    }
}

/// A response body and `Content-Encoding` values as received, before decoding.
struct Encoded {
    body: Vec<u8>,
    encoding: Vec<Vec<u8>>,
}

fn restore_encoding(flow: &mut Flow, encoded: Option<Encoded>) {
    if let Some(Encoded { body, encoding }) = encoded
        && let Some(r) = flow.response.as_mut()
    {
        r.body = Some(body);
        for v in encoding {
            r.header.add("Content-Encoding", v);
        }
    }
}

struct HeldGuard<'a> {
    ic: &'a Intercept,
    id: u64,
}

impl Drop for HeldGuard<'_> {
    fn drop(&mut self) {
        self.ic.lock().held.remove(&self.id);
    }
}

/// Maximum allowed intercept hold timeout (1 year), avoiding `chrono::TimeDelta` / `Instant` overflow.
const MAX_TIMEOUT_SECS: u64 = 365 * 86_400;

fn new_item(
    id: u64,
    tag: String,
    phase: InterceptPhase,
    flow: &Flow,
    timeout_secs: u64,
) -> InterceptItem {
    let created_at = Utc::now();
    let timeout_secs = timeout_secs.min(MAX_TIMEOUT_SECS);
    let deadline_at = (timeout_secs > 0)
        .then(|| {
            chrono::TimeDelta::try_seconds(timeout_secs as i64)
                .and_then(|d| created_at.checked_add_signed(d))
        })
        .flatten();
    let req = &flow.request;
    let (status, headers, body) = match (phase, flow.response.as_ref()) {
        (InterceptPhase::Response, Some(r)) => (
            r.status_code,
            header_pairs(&r.header, &[]),
            r.body.as_deref().unwrap_or_default(),
        ),
        _ => (
            0,
            header_pairs(&req.header, &req.header_order),
            req.body.as_slice(),
        ),
    };
    let (body, body_base64) = match std::str::from_utf8(body) {
        Ok(s) => (s.to_owned(), false),
        Err(_) => (STANDARD.encode(body), true),
    };
    InterceptItem {
        id,
        tag,
        phase,
        created_at,
        deadline_at,
        method: req.method.clone(),
        url: req.url.to_string(),
        status,
        headers,
        body,
        body_base64,
    }
}

/// Lists `h` one pair per value: names in `order` first, then the rest sorted.
fn header_pairs(h: &Headers, order: &[String]) -> Vec<(String, String)> {
    let extra = h
        .iter()
        .map(|(k, _)| k)
        .filter(|k| !order.iter().any(|o| o == k));
    let mut out = Vec::new();
    for k in order.iter().map(String::as_str).chain(extra) {
        for v in h.values(k) {
            out.push((k.to_owned(), String::from_utf8_lossy(v).into_owned()));
        }
    }
    out
}

impl Breakpoint for Intercept {
    fn request<'a>(&'a self, flow: &'a mut Flow) -> BreakpointFuture<'a> {
        Box::pin(self.hold(flow, InterceptPhase::Request))
    }

    fn response<'a>(&'a self, flow: &'a mut Flow) -> BreakpointFuture<'a> {
        Box::pin(self.hold(flow, InterceptPhase::Response))
    }
}

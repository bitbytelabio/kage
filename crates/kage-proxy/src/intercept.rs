//! Burp-style intercept: holds buffered requests and responses of selected traffic sources
//! until an operator forwards (optionally edited) or drops them.
//!
//! A source is the tag a client sends as the password of its `Proxy-Authorization` Basic
//! credentials (see `Sink::request_headers`); connections without one are the source `""`.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use jiff::{SignedDuration, Timestamp};
use kage_engine::{Breakpoint, BreakpointFuture, Flow, Headers, MessageEditor, Verdict, WsFrame};
use kage_hook::{Filter, FilterInput};
use kage_query::Sides;
use kage_rewrite::{
    ACTION_DROP, ACTION_EDIT, OUTCOME_APPLIED, PHASE_REQUEST, PHASE_RESPONSE,
    SOURCE_KIND_INTERCEPT, TraceLine,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::encoding::decode_body_exact;
use crate::rewrite::cover::{Cover, cover, cover_message};
use crate::rewrite::edits::{self, FlowEdits};
use crate::rewrite::flow::WsChange;
use crate::rewrite::secrets::Secrets;
use crate::store::RequestView;

/// Source tags by client connection id, filled by `Sink` from `Proxy-Authorization`.
pub(crate) type TagMap = Arc<Mutex<HashMap<[u8; 16], String>>>;

/// How long a source stays listed after its last flow.
const SEEN_TTL: SignedDuration = SignedDuration::from_mins(10);
/// Seen-source count above which stale entries are pruned on insert.
const SEEN_PRUNE_AT: usize = 4096;
/// How long a "hold this request's response" mark waits for its response.
const WANT_RESPONSE_TTL: SignedDuration = SignedDuration::from_mins(10);
/// Cap on a decompressed response body shown to the operator.
const MAX_DECODED_BODY: usize = 16 << 20;
/// Bounded log of recent `(epoch, owner)` disowns used to avoid dropping holds on unrelated disowns.
const DISOWN_LOG_CAP: usize = 256;

/// Which sources to hold and for how long.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterceptConfig {
    /// Source tags to hold; `""` is every connection without a tag. An entry ending in `*`
    /// selects every tag starting with what precedes it; only a trailing `*` is a wildcard.
    pub sources: BTreeSet<String>,
    /// Also hold responses of the selected sources.
    pub responses: bool,
    /// Also hold WebSocket messages of the selected sources.
    pub websocket: bool,
    /// Seconds after which a held item is forwarded unchanged; `0` waits forever. A hold
    /// filter (see [`Intercept::set_hold_filter`]) decides per item instead.
    pub timeout_secs: u64,
}

impl Default for InterceptConfig {
    fn default() -> Self {
        Self {
            sources: BTreeSet::new(),
            responses: false,
            websocket: false,
            timeout_secs: 120,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InterceptPhase {
    Request,
    Response,
    /// A WebSocket message.
    Ws,
}

/// A held request or response as shown to the operator: [`MASK`](crate::MASK) stands for what a
/// sensitive rule wrote.
#[derive(Debug, Clone, Serialize)]
pub struct InterceptItem {
    pub id: u64,
    pub tag: String,
    pub phase: InterceptPhase,
    pub created_at: Timestamp,
    /// When the item is forwarded unchanged; `None` when it waits forever.
    pub deadline_at: Option<Timestamp>,
    pub method: String,
    pub url: String,
    /// Response status; `0` for requests.
    pub status: u16,
    /// One pair per header value (names canonical, values lossy UTF-8).
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// Whether `body` is base64 because the bytes are not UTF-8.
    pub body_base64: bool,
    /// WebSocket messages: `c2s` or `s2c`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub direction: String,
    /// WebSocket messages: a binary message.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub binary: bool,
    /// The `Content-Encoding` the body was decoded from for editing (`gzip`, …); empty when
    /// it was not encoded.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub encoding: String,
}

/// Operator changes applied when forwarding; `None` fields stay unchanged, and so does what a
/// placeholder left in a field stands for. `method` and `url`
/// apply to requests, `status` to responses; a WebSocket message takes `body` only.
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
    /// Send the `Content-Length` in `headers` as typed instead of the body's length.
    #[serde(default)]
    pub keep_length: bool,
    /// Compress a changed body with the `Content-Encoding` it was decoded from (else it goes
    /// out decoded).
    #[serde(default)]
    pub reencode: bool,
}

/// A highlight and note set on a held request or response; the exchange is recorded with
/// them.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Annotation {
    pub hl: String,
    pub note: String,
}

/// Why [`Intercept::annotate`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AnnotateError {
    #[error("intercept item not found")]
    NotHeld,
    #[error("a held WebSocket message has no exchange of its own")]
    WebSocket,
}

/// Flows whose annotation waits for recording, at most.
const MAX_NOTES: usize = 4096;

/// A traffic source seen recently or selected in the config.
#[derive(Debug, Clone, Serialize)]
pub struct InterceptSource {
    pub tag: String,
    /// Last flow from the source within the last 10 minutes; `None` when only configured.
    pub last_seen: Option<Timestamp>,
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
    #[error("a WebSocket message takes a body edit only")]
    WsEdit,
    #[error("only a held request can have its response held")]
    NotRequest,
    /// A placeholder of a sensitive rule's value cannot be replaced; the message stays held.
    #[error(
        "<sensitive> in {0} stands for a value that cannot be told there. Nothing was sent, the message is still held: type the value itself, or leave the field as it was shown"
    )]
    Placeholder(String),
}

/// A validated [`InterceptEdit`].
struct Edit {
    method: Option<String>,
    url: Option<http::Uri>,
    status: Option<u16>,
    headers: Option<Vec<(String, Vec<u8>)>>,
    body: Option<Vec<u8>>,
    keep_length: bool,
    reencode: bool,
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
            keep_length: e.keep_length,
            reencode: e.reencode,
        })
    }

    fn is_body_only(&self) -> bool {
        self.method.is_none()
            && self.url.is_none()
            && self.status.is_none()
            && self.headers.is_none()
            && !self.keep_length
            && !self.reencode
    }

    /// Whether the edited headers set a `Content-Encoding` of their own.
    fn sets_encoding(&self) -> bool {
        self.headers.as_ref().is_some_and(|hs| {
            hs.iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        })
    }

    /// The stale headers a changed body drops: all of [`kage_http::BODY_DEPENDENT_HEADERS`],
    /// except `Content-Length` when the edit keeps the typed one and `Content-Encoding` when
    /// the edited headers set their own.
    fn stale(&self) -> impl Iterator<Item = &'static str> {
        let keep = self.keep_length;
        let caller_set_ce = self.sets_encoding();
        kage_http::BODY_DEPENDENT_HEADERS
            .into_iter()
            .filter(move |&h| {
                !((keep && h == "Content-Length") || (caller_set_ce && h == "Content-Encoding"))
            })
    }

    fn apply(self, flow: &mut Flow, phase: InterceptPhase) {
        let stale: Vec<&str> = self.stale().collect();
        match phase {
            InterceptPhase::Ws => {}
            InterceptPhase::Request => {
                let r = &mut flow.request;
                if let Some(m) = self.method {
                    r.method = m;
                }
                let old_host = r.header.get_bytes("Host").to_vec();
                // The `Host` a URL edit moves the request to (outgoing H1 prefers the header).
                let mut new_auth = None;
                if let Some(u) = self.url
                    && u != r.url
                {
                    if let Some(auth) = u.authority() {
                        if !auth.as_str().as_bytes().eq_ignore_ascii_case(&old_host) {
                            new_auth = Some(auth.as_str().to_owned());
                        }
                        r.raw.host = auth.as_str().to_owned();
                    }
                    r.url = u;
                }
                let headers_given = self.headers.is_some();
                r.keep_length |= self.keep_length;
                if let Some(hs) = self.headers {
                    let (h, order) = build_headers(hs);
                    r.header = h;
                    r.header_order = order;
                }
                // A `Host` the operator typed wins over the URL's.
                if let Some(auth) = new_auth
                    && r.header.has("Host")
                    && (!headers_given || r.header.get_bytes("Host") == old_host.as_slice())
                {
                    r.header.set("Host", auth);
                }
                let effective_host = r.header.get("Host");
                if !effective_host.trim().is_empty() {
                    r.raw.host = effective_host;
                }
                // The app sends the body back with every edit: an unchanged one keeps the
                // headers that describe it (a typed `Content-Length`, digests).
                if let Some(b) = self.body
                    && b != r.body
                {
                    r.body = b;
                    for h in &stale {
                        r.header.del(h);
                    }
                }
            }
            InterceptPhase::Response => {
                let Some(r) = flow.response.as_mut() else {
                    return;
                };
                if let Some(s) = self.status {
                    r.status_code = s;
                }
                r.keep_length |= self.keep_length;
                if let Some(hs) = self.headers {
                    r.header = build_headers(hs).0;
                }
                if let Some(b) = self.body
                    && Some(&b) != r.body.as_ref()
                {
                    r.body = Some(b);
                    for h in &stale {
                        r.header.del(h);
                    }
                }
            }
        }
    }
}

/// How often an item is re-filtered when its owners changed while it was being filtered.
const MAX_REFILTER: usize = 4;

/// What [`Intercept::park`] did.
enum Park {
    Held(u64, oneshot::Receiver<Decision>),
    /// The config stopped selecting it.
    Unselected,
    /// At least one matching owner was disowned since the filter ran (or the log overflowed).
    /// Carries `(current_epoch, disowned_owners)` where `None` signals log overflow.
    Stale(u64, Option<BTreeSet<String>>),
}

enum DisownCheck {
    Clean,
    Disowned(BTreeSet<String>),
    Overflow,
}

struct PreparedHold {
    forced: Option<Hold>,
    selected_timeout: Option<u64>,
    epoch: u64,
}

fn merge_holds(forced: Option<Hold>, filtered: Option<Hold>) -> Option<Hold> {
    match (forced, filtered) {
        (Some(mut f), Some(g)) => {
            let timeout_secs = if f.timeout_secs == 0 || g.timeout_secs == 0 {
                0
            } else {
                f.timeout_secs.max(g.timeout_secs)
            };
            let owners = if f.owners.is_empty() || g.owners.is_empty() {
                BTreeSet::new()
            } else {
                f.owners.extend(g.owners);
                f.owners
            };
            Some(Hold {
                timeout_secs,
                owners,
            })
        }
        (Some(f), None) => Some(f),
        (None, Some(g)) => Some(g),
        (None, None) => None,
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
    item: Arc<InterceptItem>,
    tx: oneshot::Sender<Decision>,
    /// Who holds it (filter-defined, e.g. sessions); empty: held by the source selection.
    owners: BTreeSet<String>,
    /// The [`Flow::id`] it belongs to.
    flow: [u8; 16],
    /// Held on request ([`Intercept::forward_and_hold_response`]), not by the config: a config
    /// change does not release it.
    forced: bool,
    /// What sensitive rules wrote to it, which `item` does not show.
    cover: Option<Cover>,
}

struct State {
    cfg: InterceptConfig,
    held: BTreeMap<u64, Held>,
    /// Counts [`Intercept::disown`] calls: paired with `disown_log` to check whether a hold's
    /// actual owners were disowned while deciding.
    disowns: u64,
    disown_log: VecDeque<(u64, String)>,
    seen: HashMap<String, Timestamp>,
    /// Flows whose response is held whatever the config says, and when that was asked.
    want_response: HashMap<[u8; 16], (Hold, Timestamp)>,
}

/// Whether `sources` selects `tag`: an exact entry, or an entry ending in `*` whose prefix
/// starts `tag` (`profile-*` = every browser profile, `*` = everything). `""` is untagged traffic.
pub fn source_selected(sources: &BTreeSet<String>, tag: &str) -> bool {
    sources.contains(tag)
        || sources
            .iter()
            .any(|s| s.strip_suffix('*').is_some_and(|p| tag.starts_with(p)))
}

impl State {
    fn selects(&self, tag: &str, phase: InterceptPhase) -> bool {
        source_selected(&self.cfg.sources, tag)
            && match phase {
                InterceptPhase::Request => true,
                InterceptPhase::Response => self.cfg.responses,
                InterceptPhase::Ws => self.cfg.websocket,
            }
    }

    fn prune_seen(&mut self) {
        let cutoff = Timestamp::now() - SEEN_TTL;
        self.seen.retain(|_, t| *t >= cutoff);
    }

    fn record_seen(&mut self, tag: &str) {
        if self.seen.len() >= SEEN_PRUNE_AT {
            self.prune_seen();
            if self.seen.len() >= SEEN_PRUNE_AT && !self.seen.contains_key(tag) {
                // Evict oldest entry so adversarial unique tags cannot grow `seen` unboundedly.
                if let Some(oldest) = self
                    .seen
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k.clone())
                {
                    self.seen.remove(&oldest);
                }
            }
        }
        self.seen.insert(tag.to_owned(), Timestamp::now());
    }

    fn check_disowns(&self, epoch: u64, owners: &BTreeSet<String>) -> DisownCheck {
        if owners.is_empty() {
            return DisownCheck::Clean;
        }
        let delta = self.disowns.wrapping_sub(epoch);
        if delta == 0 {
            return DisownCheck::Clean;
        }
        let Ok(delta_usize) = usize::try_from(delta) else {
            return DisownCheck::Overflow;
        };
        if delta_usize > self.disown_log.len() {
            return DisownCheck::Overflow;
        }
        let start = self.disown_log.len() - delta_usize;
        let mut hit = BTreeSet::new();
        for (_, who) in self.disown_log.range(start..) {
            if owners.contains(who) {
                hit.insert(who.clone());
            }
        }
        if hit.is_empty() {
            DisownCheck::Clean
        } else {
            DisownCheck::Disowned(hit)
        }
    }
}

/// Holds flows of the configured sources; installed on the proxy as its
/// [`kage_engine::Breakpoint`]. Configuration lives in memory only.
pub struct Intercept {
    state: Mutex<State>,
    next_id: AtomicU64,
    tags: TagMap,
    /// Called with every newly held item (outside the state lock).
    on_hold: Mutex<Option<HoldHook>>,
    /// Further narrows what selected sources hold and for how long.
    filter: Mutex<Option<HoldFilter>>,
    /// What sensitive rules wrote to the messages of open WebSockets.
    ws_secrets: Mutex<HashMap<[u8; 16], Secrets>>,
    /// Annotations set on held flows, until their exchange is recorded (or dropped).
    notes: Mutex<HashMap<[u8; 16], (Annotation, std::time::Instant)>>,
}

/// What a [`HoldFilter`] decides on.
pub struct HoldCtx<'a> {
    /// The traffic source.
    pub tag: &'a str,
    pub phase: InterceptPhase,
    /// The flow; its response is set in the response phase, and it is the handshake of a
    /// WebSocket message.
    pub flow: &'a Flow,
    /// The WebSocket message ([`InterceptPhase::Ws`]).
    pub ws: Option<&'a WsFrame>,
}

/// How a [`HoldFilter`] holds an item.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hold {
    /// Seconds until it is forwarded unchanged; `0` waits until released.
    pub timeout_secs: u64,
    /// Who holds it; once [`Intercept::disown`] removed them all, it is forwarded.
    pub owners: BTreeSet<String>,
}

/// Decides per item of a selected source whether it is held: `None` forwards it at once.
/// A response is decided on its decoded body. Called off the async runtime's worker threads
/// (it may block briefly).
pub type HoldFilter = Arc<dyn Fn(&HoldCtx<'_>) -> Option<Hold> + Send + Sync>;

/// How long a [`PhaseRules`] Rhai filter may run on one item.
pub const HOLD_FILTER_BUDGET: Duration = Duration::from_millis(50);

/// The matchers a [`HoldFilter`] holds the items of one phase by; every set matcher must
/// match.
#[derive(Debug, Clone, Default)]
pub struct PhaseRules {
    /// Hold out-of-scope URLs too. [`PhaseRules::matches`] does not check scope: the embedder
    /// does, by this flag.
    pub scope_all: bool,
    /// Host names (exact or `*.suffix`, lower case); empty: any.
    pub hosts: Vec<String>,
    /// Host names never held (same patterns); wins over `hosts`.
    pub skip_hosts: Vec<String>,
    /// Upper-case methods; empty: any.
    pub methods: Vec<String>,
    /// Matched against the whole URL.
    pub url_regex: Option<Regex>,
    /// A Rhai flow filter (see [`kage_hook::Filter`]).
    pub filter: Option<Filter>,
    /// WebSocket messages: only those the client sent (`true`) or the server sent; `None`:
    /// both.
    pub ws_from_client: Option<bool>,
}

impl PhaseRules {
    /// Whether `host` (lower case) matches [`hosts`](Self::hosts) (any when empty) and none of
    /// [`skip_hosts`](Self::skip_hosts).
    pub fn host_ok(&self, host: &str) -> bool {
        (self.hosts.is_empty() || self.hosts.iter().any(|h| host_matches(h, host)))
            && !self.skip_hosts.iter().any(|h| host_matches(h, host))
    }

    /// Whether the item `ctx`, shown at `url`, matches the host, method, URL regex, WebSocket
    /// direction and Rhai filter (run for at most [`HOLD_FILTER_BUDGET`]; a failing script does
    /// not match). The phase and scope are not checked.
    pub fn matches(&self, ctx: &HoldCtx<'_>, url: &str) -> bool {
        let req = &ctx.flow.request;
        // A plain WebSocket inside CONNECT shows (and matches) as its GET handshake.
        let method =
            if ctx.phase == InterceptPhase::Ws && req.method.eq_ignore_ascii_case("CONNECT") {
                "GET"
            } else {
                req.method.as_str()
            };
        if !self.host_ok(&kage_engine::uri_hostname(&req.url).to_ascii_lowercase())
            || (!self.methods.is_empty()
                && !self.methods.iter().any(|m| m.eq_ignore_ascii_case(method)))
            || self.url_regex.as_ref().is_some_and(|re| !re.is_match(url))
        {
            return false;
        }
        if ctx.phase == InterceptPhase::Ws
            && let (Some(want), Some(w)) = (self.ws_from_client, ctx.ws)
            && w.from_client != want
        {
            return false;
        }
        let Some(f) = &self.filter else {
            return true;
        };
        let req_headers = pairs(&req.header);
        let (status, resp_headers, resp_body) = match (ctx.phase, ctx.flow.response.as_ref()) {
            (InterceptPhase::Response, Some(r)) => (
                i64::from(r.status_code),
                pairs(&r.header),
                r.body.as_deref().unwrap_or_default(),
            ),
            _ => (0, Vec::new(), &[][..]),
        };
        let input = FilterInput {
            phase: match ctx.phase {
                InterceptPhase::Request => "request",
                InterceptPhase::Response => "response",
                InterceptPhase::Ws => "ws",
            },
            tag: ctx.tag,
            origin: "proxy",
            method,
            url,
            req_headers: &req_headers,
            req_body: &req.body,
            status,
            resp_headers: &resp_headers,
            resp_body,
            ws: ctx
                .ws
                .map(|w| (w.from_client, w.binary, w.content.as_slice())),
        };
        f.matches(&input, Some(Instant::now() + HOLD_FILTER_BUDGET))
            .unwrap_or(false)
    }
}

/// `host` is `pattern` or, for `*.suffix`, the suffix or one of its subdomains.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => {
            host == suffix
                || host
                    .strip_suffix(suffix)
                    .is_some_and(|rest| rest.ends_with('.'))
        }
        None => host == pattern,
    }
}

/// Header name and value pairs, one per value, as a Rhai filter sees them.
fn pairs(h: &Headers) -> Vec<(String, String)> {
    h.iter()
        .flat_map(|(k, vs)| {
            vs.iter()
                .map(move |v| (k.to_owned(), String::from_utf8_lossy(v).into_owned()))
        })
        .collect()
}

/// Runs `f`, which may block, without stalling a multi-threaded runtime's worker.
fn blocking<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// Notified of every newly held item (see [`Intercept::set_on_hold`]).
pub type HoldHook = Arc<dyn Fn(&InterceptItem) + Send + Sync>;

impl Intercept {
    pub(crate) fn new(tags: TagMap) -> Self {
        Self {
            state: Mutex::new(State {
                cfg: InterceptConfig::default(),
                held: BTreeMap::new(),
                disowns: 0,
                disown_log: VecDeque::new(),
                seen: HashMap::new(),
                want_response: HashMap::new(),
            }),
            next_id: AtomicU64::new(1),
            tags,
            on_hold: Mutex::new(None),
            filter: Mutex::new(None),
            notes: Mutex::new(HashMap::new()),
            ws_secrets: Mutex::new(HashMap::new()),
        }
    }

    /// Notes what a sensitive rule wrote to a message (`before` it did) of the WebSocket `flow`.
    pub(crate) fn learn_ws(&self, flow: [u8; 16], change: &WsChange, before: &[u8]) {
        let configured = change.by.iter().flat_map(|b| b.secrets.iter().cloned());
        let configured: Vec<String> = configured.collect();
        let mut all = self.ws_secrets.lock().unwrap_or_else(|e| e.into_inner());
        let secrets = all.entry(flow).or_default();
        secrets.learn_message(&change.body, before, &configured);
    }

    pub(crate) fn forget_ws(&self, flow: &[u8; 16]) {
        let mut all = self.ws_secrets.lock().unwrap_or_else(|e| e.into_inner());
        all.remove(flow);
    }

    fn notes(&self) -> MutexGuard<'_, HashMap<[u8; 16], (Annotation, std::time::Instant)>> {
        self.notes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Sets the highlight and/or note of held item `id`'s exchange (`Some("")` clears one,
    /// `None` leaves it); recorded with the exchange. Returns the annotation now set.
    pub fn annotate(
        &self,
        id: u64,
        hl: Option<String>,
        note: Option<String>,
    ) -> Result<Annotation, AnnotateError> {
        let flow = {
            let st = self.lock();
            let h = st.held.get(&id).ok_or(AnnotateError::NotHeld)?;
            if h.item.phase == InterceptPhase::Ws {
                return Err(AnnotateError::WebSocket);
            }
            h.flow
        };
        let mut notes = self.notes();
        if !notes.contains_key(&flow)
            && notes.len() >= MAX_NOTES
            && let Some(oldest) = notes.iter().min_by_key(|(_, (_, at))| *at).map(|(k, _)| *k)
        {
            notes.remove(&oldest);
        }
        let entry = notes
            .entry(flow)
            .or_insert_with(|| (Annotation::default(), std::time::Instant::now()));
        if let Some(hl) = hl {
            entry.0.hl = hl;
        }
        if let Some(note) = note {
            entry.0.note = note;
        }
        let out = entry.0.clone();
        if out == Annotation::default() {
            notes.remove(&flow);
        }
        Ok(out)
    }

    /// The annotation of held item `id`'s exchange (empty when none).
    pub fn note(&self, id: u64) -> Annotation {
        let Some(flow) = self.lock().held.get(&id).map(|h| h.flow) else {
            return Annotation::default();
        };
        self.notes()
            .get(&flow)
            .map(|(a, _)| a.clone())
            .unwrap_or_default()
    }

    /// Takes `flow`'s annotation for recording.
    pub(crate) fn take_note(&self, flow: &[u8; 16]) -> Annotation {
        self.notes()
            .remove(flow)
            .map(|(a, _)| a)
            .unwrap_or_default()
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
            .filter(|(_, h)| !h.forced && !st.selects(&h.item.tag, h.item.phase))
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

    /// Held items in arrival order (shared via `Arc`, avoiding deep-cloning large bodies under
    /// the global intercept mutex).
    pub fn items(&self) -> Vec<Arc<InterceptItem>> {
        self.lock()
            .held
            .values()
            .map(|h| Arc::clone(&h.item))
            .collect()
    }

    /// Sources seen in the last 10 minutes plus configured ones, sorted by tag.
    pub fn sources(&self) -> Vec<InterceptSource> {
        let mut st = self.lock();
        st.prune_seen();
        let mut out: BTreeMap<&str, InterceptSource> = BTreeMap::new();
        let tags = st
            .seen
            .keys()
            .chain(st.cfg.sources.iter().filter(|s| !s.ends_with('*')));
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
        let edit = self.uncovered(id, edit)?.map(Edit::parse).transpose()?;
        if let Some(e) = &edit
            && !e.is_body_only()
            && self
                .lock()
                .held
                .get(&id)
                .is_some_and(|h| h.item.phase == InterceptPhase::Ws)
        {
            return Err(InterceptError::WsEdit);
        }
        self.release(id, Decision::Forward(edit))
    }

    /// `edit` with what sensitive rules wrote to item `id` where its placeholders still stand.
    fn uncovered(
        &self,
        id: u64,
        mut edit: Option<InterceptEdit>,
    ) -> Result<Option<InterceptEdit>, InterceptError> {
        let st = self.lock();
        if let (Some(edit), Some(h)) = (&mut edit, st.held.get(&id))
            && let Some(cover) = &h.cover
        {
            cover.uncover(edit).map_err(InterceptError::Placeholder)?;
        }
        Ok(edit)
    }

    /// Drops held item `id`: its client gets an empty `502`, and the exchange is recorded as
    /// dropped (a dropped WebSocket message goes nowhere and is recorded as such).
    pub fn drop_item(&self, id: u64) -> Result<(), InterceptError> {
        self.release(id, Decision::Drop)
    }

    /// Forwards held request `id` (applying `edit` when given) and holds its response per
    /// `hold`, whether or not the config holds responses. An invalid edit or an item that is not
    /// a request leaves it held.
    pub fn forward_and_hold_response(
        &self,
        id: u64,
        edit: Option<InterceptEdit>,
        hold: Hold,
    ) -> Result<(), InterceptError> {
        let edit = self.uncovered(id, edit)?.map(Edit::parse).transpose()?;
        let h = {
            let mut st = self.lock();
            let h = st.held.get(&id).ok_or(InterceptError::NotFound)?;
            if h.item.phase != InterceptPhase::Request {
                return Err(InterceptError::NotRequest);
            }
            let flow = h.flow;
            let now = Timestamp::now();
            st.want_response
                .retain(|_, (_, at)| now.duration_since(*at) < WANT_RESPONSE_TTL);
            st.want_response.insert(flow, (hold, now));
            st.held.remove(&id).ok_or(InterceptError::NotFound)?
        };
        // The client may be gone; its flow then needs no decision.
        let _ = h.tx.send(Decision::Forward(edit));
        Ok(())
    }

    /// Forwards every held item unchanged; how many.
    pub fn forward_all(&self) -> usize {
        self.release_all(|| Decision::Forward(None))
    }

    /// Drops every held item; how many.
    pub fn drop_all(&self) -> usize {
        self.release_all(|| Decision::Drop)
    }

    fn release_all(&self, d: impl Fn() -> Decision) -> usize {
        let held = std::mem::take(&mut self.lock().held);
        let n = held.len();
        for h in held.into_values() {
            let _ = h.tx.send(d());
        }
        n
    }

    /// Removes `owner` from every held item; items it was the last owner of are forwarded
    /// unchanged. Items held without owners are not touched.
    pub fn disown(&self, owner: &str) {
        let mut st = self.lock();
        st.disowns = st.disowns.wrapping_add(1);
        let epoch = st.disowns;
        if st.disown_log.len() >= DISOWN_LOG_CAP {
            st.disown_log.pop_front();
        }
        st.disown_log.push_back((epoch, owner.to_owned()));
        // A response asked for by `owner` alone is not held once it is gone.
        st.want_response
            .retain(|_, (h, _)| !(h.owners.remove(owner) && h.owners.is_empty()));
        let orphaned: Vec<u64> = st
            .held
            .iter_mut()
            .filter_map(|(id, h)| (h.owners.remove(owner) && h.owners.is_empty()).then_some(*id))
            .collect();
        for id in orphaned {
            if let Some(h) = st.held.remove(&id) {
                let _ = h.tx.send(Decision::Forward(None));
            }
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

    pub(crate) fn tag_of(&self, flow: &Flow) -> String {
        self.tags
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&flow.conn_context.client_conn.id)
            .cloned()
            .unwrap_or_default()
    }

    /// Notes `tag` as seen; the default hold timeout and the disown epoch when the config
    /// selects it.
    fn selected(&self, tag: &str, phase: InterceptPhase) -> Option<(u64, u64)> {
        let mut st = self.lock();
        st.record_seen(tag);
        st.selects(tag, phase)
            .then_some((st.cfg.timeout_secs, st.disowns))
    }

    /// Atomically consumes any forced response hold, checks config selection, and snapshots the
    /// disown epoch under one state lock.
    fn prepare_hold(
        &self,
        tag: &str,
        phase: InterceptPhase,
        flow: &[u8; 16],
    ) -> Option<PreparedHold> {
        let mut st = self.lock();
        st.record_seen(tag);
        let forced = if phase == InterceptPhase::Response {
            st.want_response.remove(flow).map(|(h, _)| h)
        } else {
            None
        };
        let selected_timeout = st.selects(tag, phase).then_some(st.cfg.timeout_secs);
        if forced.is_none() && selected_timeout.is_none() {
            return None;
        }
        Some(PreparedHold {
            forced,
            selected_timeout,
            epoch: st.disowns,
        })
    }

    /// How a selected item is held: the filter's decision, else `default_timeout`.
    fn filtered(&self, ctx: &HoldCtx<'_>, default_timeout: u64) -> Option<Hold> {
        let filter = self
            .filter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match filter {
            Some(f) => f(ctx),
            None => Some(Hold {
                timeout_secs: default_timeout,
                owners: BTreeSet::new(),
            }),
        }
    }

    /// Queues `item` unless the config stopped selecting it (unless `forced`) or one of the
    /// owners the filter named (at disown epoch `epoch`) may have been disowned since, and tells
    /// the hold hook.
    #[allow(clippy::too_many_arguments)]
    fn park(
        &self,
        tag: &str,
        phase: InterceptPhase,
        epoch: u64,
        owners: BTreeSet<String>,
        flow: [u8; 16],
        forced: bool,
        item: Arc<InterceptItem>,
        cover: Option<Cover>,
    ) -> Park {
        let (tx, rx) = oneshot::channel();
        let id = item.id;
        let mut st = self.lock();
        // The config may have changed while deciding.
        if !forced && !st.selects(tag, phase) {
            return Park::Unselected;
        }
        match st.check_disowns(epoch, &owners) {
            DisownCheck::Clean => {}
            DisownCheck::Disowned(hit) => return Park::Stale(st.disowns, Some(hit)),
            DisownCheck::Overflow => return Park::Stale(st.disowns, None),
        }
        st.held.insert(
            id,
            Held {
                item: Arc::clone(&item),
                tx,
                owners,
                flow,
                forced,
                cover,
            },
        );
        drop(st);
        let hook = self
            .on_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(h) = hook {
            h(&item);
        }
        Park::Held(id, rx)
    }

    /// Parks the item `build(id)` per `hold`, re-running `refilter` (at most
    /// [`MAX_REFILTER`] times) when matching owners were disowned meanwhile; `None`: forward unchanged.
    #[allow(clippy::too_many_arguments)]
    fn park_filtered(
        &self,
        tag: &str,
        phase: InterceptPhase,
        flow: [u8; 16],
        mut forced: bool,
        mut epoch: u64,
        mut hold: Option<Hold>,
        mut build: impl FnMut(u64, u64) -> (InterceptItem, Option<Cover>),
        mut refilter: impl FnMut(Option<&BTreeSet<String>>) -> (bool, Option<Hold>),
    ) -> Option<(u64, oneshot::Receiver<Decision>, u64)> {
        for _ in 0..MAX_REFILTER {
            let h = hold?;
            let timeout_secs = h.timeout_secs.min(MAX_TIMEOUT_SECS);
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let (item, cover) = blocking(|| build(id, timeout_secs));
            let item = Arc::new(item);
            match self.park(tag, phase, epoch, h.owners, flow, forced, item, cover) {
                Park::Held(id, rx) => return Some((id, rx, timeout_secs)),
                Park::Unselected => return None,
                Park::Stale(e, disowned) => {
                    epoch = e;
                    (forced, hold) = blocking(|| refilter(disowned.as_ref()));
                }
            }
        }
        None
    }

    /// Waits for the operator's decision on item `id`; `None` when it timed out or was
    /// abandoned (forward unchanged).
    async fn decision(
        &self,
        id: u64,
        rx: oneshot::Receiver<Decision>,
        timeout_secs: u64,
    ) -> Option<Decision> {
        // Removes the item when the flow is abandoned (client disconnect) or times out.
        let _guard = HeldGuard { ic: self, id };
        if timeout_secs > 0 {
            tokio::time::timeout(Duration::from_secs(timeout_secs), rx)
                .await
                .ok()
                .and_then(Result::ok)
        } else {
            rx.await.ok()
        }
    }

    async fn hold(&self, flow: &mut Flow, phase: InterceptPhase) -> Verdict {
        let tag = self.tag_of(flow);
        let Some(prep) = self.prepare_hold(&tag, phase, &flow.id) else {
            return Verdict::Forward;
        };
        let mut forced_hold = prep.forced;
        let selected_timeout = prep.selected_timeout;
        let epoch = prep.epoch;
        // Decoding and the filter (regexes, scripts, scope) may take a while: off the async
        // worker. Keep `Content-Encoding` intact on `flow` until `park_filtered` succeeds so any
        // `Park::Stale` refilter sees the exact received headers; the held `InterceptItem` hides
        // `Content-Encoding` when decoded so the operator edits plaintext cleanly.
        let (encoded, hold) = blocking(|| {
            let encoded = decode_for_hold(flow, phase);
            let filter_hold = selected_timeout.and_then(|default_timeout| {
                let ctx = HoldCtx {
                    tag: &tag,
                    phase,
                    flow,
                    ws: None,
                };
                self.filtered(&ctx, default_timeout)
            });
            let hold = merge_holds(forced_hold.clone(), filter_hold);
            (encoded, hold)
        });
        let was_decoded = encoded.is_some();
        let encoding_text = encoded.as_ref().map_or_else(String::new, |e| {
            e.encoding
                .iter()
                .map(|v| String::from_utf8_lossy(v).into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        });
        let flow_id = flow.id;
        let parked = {
            let flow_ref: &Flow = flow;
            self.park_filtered(
                &tag,
                phase,
                flow_id,
                forced_hold.is_some(),
                epoch,
                hold,
                |id, timeout_secs| {
                    let mut item = new_item(id, tag.clone(), phase, flow_ref, timeout_secs);
                    if was_decoded {
                        item.headers
                            .retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"));
                        item.encoding.clone_from(&encoding_text);
                    }
                    let edits = flow_ref.ext.get::<FlowEdits>();
                    let cover = edits.and_then(|e| cover(&mut item, e));
                    (item, cover)
                },
                |disowned| {
                    if let Some(fh) = &mut forced_hold
                        && !fh.owners.is_empty()
                    {
                        match disowned {
                            Some(hit) => {
                                fh.owners.retain(|o| !hit.contains(o));
                                if fh.owners.is_empty() {
                                    forced_hold = None;
                                }
                            }
                            None => {
                                // Disown log overflowed: conservatively drop owned forced holds.
                                forced_hold = None;
                            }
                        }
                    }
                    let cur_timeout = {
                        let st = self.lock();
                        st.selects(&tag, phase).then_some(st.cfg.timeout_secs)
                    };
                    let filter_hold = cur_timeout.and_then(|default_timeout| {
                        let ctx = HoldCtx {
                            tag: &tag,
                            phase,
                            flow: flow_ref,
                            ws: None,
                        };
                        self.filtered(&ctx, default_timeout)
                    });
                    (
                        forced_hold.is_some(),
                        merge_holds(forced_hold.clone(), filter_hold),
                    )
                },
            )
        };
        // A flow forwarded unchanged gets its encoded body back.
        let Some((id, rx, timeout_secs)) = parked else {
            restore_encoding(flow, phase, encoded);
            return Verdict::Forward;
        };
        let received = Received::of(flow, phase);
        if was_decoded && let Some(h) = phase_headers(flow, phase) {
            h.del("Content-Encoding");
        }
        match self.decision(id, rx, timeout_secs).await {
            None | Some(Decision::Forward(None)) => {
                restore_encoding(flow, phase, encoded);
                Verdict::Forward
            }
            Some(Decision::Forward(Some(edit))) => {
                let body = match &encoded {
                    Some(e) => e.body.clone(),
                    None => phase_body(flow, phase).unwrap_or_default().to_vec(),
                };
                forward_edit(flow, phase, edit, encoded);
                received.log_edit(flow, body);
                Verdict::Forward
            }
            Some(Decision::Drop) => {
                restore_encoding(flow, phase, encoded);
                let e = FlowEdits::of(flow);
                e.dropped = received.side;
                e.lines.push(hand_line(received.side, ACTION_DROP, ""));
                Verdict::Drop
            }
        }
    }

    async fn hold_ws(&self, flow: &Flow, frame: &mut WsFrame) -> Verdict {
        let tag = self.tag_of(flow);
        let phase = InterceptPhase::Ws;
        let Some((default_timeout, epoch)) = self.selected(&tag, phase) else {
            return Verdict::Forward;
        };
        let filter = |frame: &WsFrame| {
            let ctx = HoldCtx {
                tag: &tag,
                phase,
                flow,
                ws: Some(frame),
            };
            self.filtered(&ctx, default_timeout)
        };
        let hold = blocking(|| filter(frame));
        let parked = {
            let frame_ref: &WsFrame = frame;
            self.park_filtered(
                &tag,
                phase,
                flow.id,
                false,
                epoch,
                hold,
                |id, timeout_secs| {
                    let mut item = new_item(id, tag.clone(), phase, flow, timeout_secs);
                    item.direction = if frame_ref.from_client { "c2s" } else { "s2c" }.to_owned();
                    item.binary = frame_ref.binary;
                    (item.body, item.body_base64) = body_text(&frame_ref.content);
                    let all = self.ws_secrets.lock().unwrap_or_else(|e| e.into_inner());
                    let secrets = all.get(&flow.id).cloned();
                    drop(all);
                    let cover = secrets.and_then(|s| cover_message(&mut item, &s));
                    (item, cover)
                },
                |_| (false, filter(frame_ref)),
            )
        };
        let Some((id, rx, timeout_secs)) = parked else {
            return Verdict::Forward;
        };
        match self.decision(id, rx, timeout_secs).await {
            None | Some(Decision::Forward(None)) => Verdict::Forward,
            Some(Decision::Forward(Some(edit))) => {
                if let Some(b) = edit.body.filter(|b| *b != frame.content) {
                    frame.original = Some(std::mem::replace(&mut frame.content, b));
                    frame.edited_by.push(by_hand());
                }
                Verdict::Forward
            }
            Some(Decision::Drop) => {
                frame.edited_by.push(by_hand());
                Verdict::Drop
            }
        }
    }
}

/// Who edits and drops messages held in Intercept.
fn by_hand() -> MessageEditor {
    MessageEditor {
        kind: SOURCE_KIND_INTERCEPT,
        id: 0,
        name: String::new(),
        sensitive: false,
        secrets: Vec::new(),
    }
}

/// The trace line of an edit (of `field`) or a drop by hand. It names what changed, not the
/// new value: that is in the recorded message, where credentials are redacted.
fn hand_line(side: Sides, action: &str, field: &str) -> TraceLine {
    TraceLine {
        phase: if side == Sides::RESP {
            PHASE_RESPONSE
        } else {
            PHASE_REQUEST
        }
        .to_owned(),
        source_kind: SOURCE_KIND_INTERCEPT.to_owned(),
        action: action.to_owned(),
        field: field.to_owned(),
        outcome: OUTCOME_APPLIED.to_owned(),
        ..TraceLine::default()
    }
}

/// A held request or response as it came in, to tell what the operator changed.
struct Received {
    side: Sides,
    request: RequestView,
    status: u16,
    header: Headers,
}

impl Received {
    fn of(flow: &Flow, phase: InterceptPhase) -> Self {
        match (phase, &flow.response) {
            (InterceptPhase::Response, Some(r)) => Self {
                side: Sides::RESP,
                request: RequestView::default(),
                status: r.status_code,
                header: r.header.clone(),
            },
            _ => Self {
                side: Sides::REQ,
                request: RequestView::as_it_stands(&flow.request),
                status: 0,
                header: flow.request.header.clone(),
            },
        }
    }

    /// Logs the edit that made this (with body `body`) what `flow` now holds.
    fn log_edit(self, flow: &mut Flow, body: Vec<u8>) {
        let mut fields: Vec<String> = Vec::new();
        let (header, new_body) = if self.side == Sides::REQ {
            let r = &flow.request;
            if r.method != self.request.method {
                fields.push("method".to_owned());
            }
            if Some(&r.url) != self.request.url.as_ref() {
                fields.push("url".to_owned());
            }
            (&r.header, r.body.as_slice())
        } else {
            let Some(r) = &flow.response else { return };
            if r.status_code != self.status {
                fields.push("status".to_owned());
            }
            (&r.header, r.body.as_deref().unwrap_or_default())
        };
        let names: BTreeSet<&String> = header.0.keys().chain(self.header.0.keys()).collect();
        for k in names {
            if header.0.get(k) != self.header.0.get(k) {
                fields.push(format!("header:{k}"));
            }
        }
        if new_body != body {
            fields.push("body".to_owned());
        }
        let changed = if self.side == Sides::REQ {
            edits::request_changed(flow, self.request, body)
        } else {
            let replaced = fields.last().is_some_and(|f| f == "body");
            if !fields.is_empty() {
                edits::response_changed(flow, replaced.then_some(body));
            }
            !fields.is_empty()
        };
        if !changed {
            return;
        }
        if fields.is_empty() {
            // Only the order of the headers.
            fields.push("headers".to_owned());
        }
        let lines = &mut FlowEdits::of(flow).lines;
        lines.extend(fields.iter().map(|f| hand_line(self.side, ACTION_EDIT, f)));
    }
}

/// The body of the message `phase` holds.
fn phase_body(flow: &Flow, phase: InterceptPhase) -> Option<&[u8]> {
    match phase {
        InterceptPhase::Request => Some(&flow.request.body),
        InterceptPhase::Response => flow.response.as_ref()?.body.as_deref(),
        InterceptPhase::Ws => None,
    }
}

/// A body and its `Content-Encoding` values as received, before decoding.
struct Encoded {
    body: Vec<u8>,
    encoding: Vec<Vec<u8>>,
}

/// The headers of the message `phase` holds.
fn phase_headers(flow: &mut Flow, phase: InterceptPhase) -> Option<&mut Headers> {
    match phase {
        InterceptPhase::Request => Some(&mut flow.request.header),
        InterceptPhase::Response => flow.response.as_mut().map(|r| &mut r.header),
        InterceptPhase::Ws => None,
    }
}

/// Decodes the held message's body in place when it has a `Content-Encoding` (the header is
/// left as is); the encoded body to restore.
fn decode_for_hold(flow: &mut Flow, phase: InterceptPhase) -> Option<Encoded> {
    let (header, body): (&Headers, &mut Vec<u8>) = match phase {
        InterceptPhase::Request => (&flow.request.header, &mut flow.request.body),
        InterceptPhase::Response => {
            let r = flow.response.as_mut()?;
            // A 206 slice not starting the representation cannot be decoded.
            if crate::encoding::range_slice(r.status_code, &r.header) {
                return None;
            }
            (&r.header, r.body.as_mut()?)
        }
        InterceptPhase::Ws => return None,
    };
    if !header.has("Content-Encoding") {
        return None;
    }
    // All or nothing: an undecodable or oversized body is held as it is.
    let plain = decode_body_exact(header, body, MAX_DECODED_BODY)
        .ok()?
        .filter(|d| !d.truncated)?
        .body;
    Some(Encoded {
        body: std::mem::replace(body, plain),
        encoding: header.values("Content-Encoding").to_vec(),
    })
}

/// Applies `edit` to the held message; when it leaves the (decoded) body as it was (the app
/// sends the body back with every edit), the encoded body and its `Content-Encoding` go back
/// too, so a header-only edit never sends the decoded body under the encoded one's headers.
fn forward_edit(flow: &mut Flow, phase: InterceptPhase, edit: Edit, encoded: Option<Encoded>) {
    let unchanged = match (&edit.body, phase) {
        (None, _) => true,
        (Some(b), InterceptPhase::Request) => *b == flow.request.body,
        (Some(b), InterceptPhase::Response) => {
            flow.response.as_ref().and_then(|r| r.body.as_ref()) == Some(b)
        }
        (Some(_), InterceptPhase::Ws) => false,
    };
    let reencode = !unchanged && edit.reencode && !edit.sets_encoding();
    edit.apply(flow, phase);
    if unchanged {
        restore_encoding(flow, phase, encoded);
    } else if reencode && let Some(Encoded { encoding, .. }) = encoded {
        reencode_body(flow, phase, &encoding);
    }
}

/// Compresses the edited body with `encoding` (the values it was decoded from) and puts the
/// header back; an unknown coding leaves the body plain.
fn reencode_body(flow: &mut Flow, phase: InterceptPhase, encoding: &[Vec<u8>]) {
    let body = match phase {
        InterceptPhase::Request => Some(&mut flow.request.body),
        InterceptPhase::Response => flow.response.as_mut().and_then(|r| r.body.as_mut()),
        InterceptPhase::Ws => None,
    };
    let Some(body) = body else {
        return;
    };
    let Some(packed) = crate::encoding::encode_body(encoding, body) else {
        return;
    };
    *body = packed;
    if let Some(h) = phase_headers(flow, phase) {
        h.del("Content-Encoding");
        for v in encoding {
            h.add("Content-Encoding", v.clone());
        }
    }
}

/// Puts the encoded body and its `Content-Encoding` back (once).
fn restore_encoding(flow: &mut Flow, phase: InterceptPhase, encoded: Option<Encoded>) {
    let Some(Encoded { body, encoding }) = encoded else {
        return;
    };
    match phase {
        InterceptPhase::Request => flow.request.body = body,
        InterceptPhase::Response => match flow.response.as_mut() {
            Some(r) => r.body = Some(body),
            None => return,
        },
        InterceptPhase::Ws => return,
    }
    if let Some(h) = phase_headers(flow, phase) {
        h.del("Content-Encoding");
        for v in encoding {
            h.add("Content-Encoding", v);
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

/// Maximum allowed intercept hold timeout (1 year), avoiding `jiff::Timestamp` / `Instant` overflow.
const MAX_TIMEOUT_SECS: u64 = 365 * 86_400;

fn new_item(
    id: u64,
    tag: String,
    phase: InterceptPhase,
    flow: &Flow,
    timeout_secs: u64,
) -> InterceptItem {
    let created_at = Timestamp::now();
    let timeout_secs = timeout_secs.min(MAX_TIMEOUT_SECS);
    let deadline_at = (timeout_secs > 0)
        .then(|| {
            created_at
                .checked_add(SignedDuration::from_secs(timeout_secs as i64))
                .ok()
        })
        .flatten();
    let req = &flow.request;
    let (status, headers, body) = match (phase, flow.response.as_ref()) {
        (InterceptPhase::Ws, _) => (0, Vec::new(), &[][..]),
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
    let (body, body_base64) = body_text(body);
    let ws_connect = phase == InterceptPhase::Ws && req.method.eq_ignore_ascii_case("CONNECT");
    InterceptItem {
        id,
        tag,
        phase,
        created_at,
        deadline_at,
        method: if ws_connect {
            "GET".to_owned()
        } else {
            req.method.clone()
        },
        url: item_url(flow, phase),
        status,
        headers,
        body,
        body_base64,
        direction: String::new(),
        binary: false,
        encoding: String::new(),
    }
}

/// A body as text: UTF-8 as is, else base64 (`true`).
pub(crate) fn body_text(body: &[u8]) -> (String, bool) {
    match std::str::from_utf8(body) {
        Ok(s) => (s.to_owned(), false),
        Err(_) => (STANDARD.encode(body), true),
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

    fn websocket_message<'a>(
        &'a self,
        flow: &'a Flow,
        msg: &'a mut WsFrame,
    ) -> BreakpointFuture<'a> {
        Box::pin(self.hold_ws(flow, msg))
    }
}

/// The URL of an intercepted item as recorded: a WebSocket message shows its `ws://` or
/// `wss://` URL (a plain WebSocket inside `CONNECT` only knows its authority).
pub fn item_url(flow: &Flow, phase: InterceptPhase) -> String {
    let u = &flow.request.url;
    if phase != InterceptPhase::Ws {
        return u.to_string();
    }
    if flow.request.method.eq_ignore_ascii_case("CONNECT") {
        // A plain WebSocket inside a tunnel: the upgrade's path and query, as history shows it.
        return format!(
            "ws://{}{}",
            kage_engine::uri_host_port(u),
            kage_rewrite::request_uri(u)
        );
    }
    let scheme = match u.scheme_str() {
        Some(s) if s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("wss") => "wss",
        _ => "ws",
    };
    let authority = u.authority().map_or("", |a| a.as_str());
    let pq = u.path_and_query().map_or("/", |p| p.as_str());
    format!("{scheme}://{authority}{pq}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_selected_matches_exact_and_prefix() {
        let set: BTreeSet<String> = ["", "profile-*"].into_iter().map(String::from).collect();
        assert!(source_selected(&set, ""));
        assert!(source_selected(&set, "profile-desktop"));
        assert!(!source_selected(&set, "profile"));
        assert!(!source_selected(&set, "t1-i2"));

        let all: BTreeSet<String> = ["*".to_owned()].into_iter().collect();
        assert!(source_selected(&all, "x"));
        assert!(source_selected(&all, ""));
    }

    fn held_flow() -> Flow {
        let mut h = Headers::new();
        h.set("Host", "a.test");
        h.set("Content-Length", "99");
        h.set("Digest", "sha-256=x");
        h.set("Content-Digest", "sha-256=:x:");
        h.set("Repr-Digest", "sha-256=:x:");
        let mut req = kage_engine::FlowRequest::new(
            "POST".to_owned(),
            "http://a.test/x".parse().expect("uri"),
            "HTTP/1.1".to_owned(),
            h.clone(),
            "a.test".to_owned(),
        );
        req.body = b"abc".to_vec();
        let mut flow = Flow::new(
            Arc::new(kage_engine::ConnContext::new(Arc::new(
                kage_engine::ClientConn::new(None),
            ))),
            req,
        );
        h.set("ETag", "\"1\"");
        flow.response = Some(kage_engine::FlowResponse::with_body(
            200,
            h,
            b"abc".to_vec(),
        ));
        flow
    }

    #[test]
    fn host_patterns() {
        let o = PhaseRules {
            hosts: vec!["*.example.com".into(), "api.test".into()],
            ..PhaseRules::default()
        };
        assert!(o.host_ok("a.example.com"));
        assert!(o.host_ok("example.com"));
        assert!(o.host_ok("api.test"));
        assert!(!o.host_ok("badexample.com"));
        assert!(PhaseRules::default().host_ok("anything"));
        let skip = PhaseRules {
            skip_hosts: vec!["*.google.com".into()],
            ..PhaseRules::default()
        };
        assert!(!skip.host_ok("www.google.com"));
        assert!(!skip.host_ok("google.com"));
        assert!(skip.host_ok("example.org"));
        assert!(skip.host_ok("notgoogle.com"));
        let both = PhaseRules {
            hosts: vec!["*.google.com".into()],
            ..skip
        };
        assert!(!both.host_ok("a.google.com"), "skip_host wins over host");
        assert!(host_matches("*.a.test", "b.c.a.test"));
        assert!(!host_matches("a.test", "b.a.test"));
    }

    #[test]
    fn phase_rules_match_method_regex_direction_and_filter() {
        let flow = held_flow();
        let ctx = |phase, ws| HoldCtx {
            tag: "agent",
            phase,
            flow: &flow,
            ws,
        };
        let url = "http://a.test/x";
        let req = ctx(InterceptPhase::Request, None);
        assert!(PhaseRules::default().matches(&req, url));
        let methods = |m: &str| PhaseRules {
            methods: vec![m.to_owned()],
            ..PhaseRules::default()
        };
        assert!(
            methods("post").matches(&req, url),
            "methods match in any case"
        );
        assert!(!methods("GET").matches(&req, url));
        let hosts = PhaseRules {
            hosts: vec!["b.test".to_owned()],
            ..PhaseRules::default()
        };
        assert!(!hosts.matches(&req, url));
        let regex = |re: &str| PhaseRules {
            url_regex: Some(Regex::new(re).expect("regex")),
            ..PhaseRules::default()
        };
        assert!(regex("/x$").matches(&req, url));
        assert!(!regex("/y$").matches(&req, url));

        let s2c = PhaseRules {
            ws_from_client: Some(false),
            ..PhaseRules::default()
        };
        let frame = |from_client| WsFrame {
            from_client,
            binary: false,
            content: b"x".to_vec(),
            ..WsFrame::default()
        };
        let (down, up) = (frame(false), frame(true));
        assert!(s2c.matches(&ctx(InterceptPhase::Ws, Some(&down)), url));
        assert!(!s2c.matches(&ctx(InterceptPhase::Ws, Some(&up)), url));
        assert!(
            s2c.matches(&req, url),
            "the direction only narrows messages"
        );

        let filter = |src: &str| PhaseRules {
            filter: Some(Filter::compile(src).expect("filter")),
            ..PhaseRules::default()
        };
        let resp = ctx(InterceptPhase::Response, None);
        assert!(filter(r#"f.method == "POST" && f.req_body == "abc""#).matches(&req, url));
        assert!(filter("f.status == 200").matches(&resp, url));
        assert!(
            !filter("f.status == 200").matches(&req, url),
            "no status before a response"
        );
        assert!(
            !filter("nope_fn(f)").matches(&req, url),
            "a failing script holds nothing"
        );
    }

    fn body_edit(b: &str) -> Edit {
        Edit::parse(InterceptEdit {
            body: Some(b.to_owned()),
            ..InterceptEdit::default()
        })
        .expect("edit")
    }

    #[test]
    fn intercept_header_edit_restores_encoding() {
        let edit = |body: &str| {
            Edit::parse(InterceptEdit {
                headers: Some(vec![
                    ("Content-Length".into(), "99".into()),
                    ("ETag".into(), "\"1\"".into()),
                    ("X-New".into(), "1".into()),
                ]),
                body: Some(body.to_owned()),
                ..InterceptEdit::default()
            })
            .expect("edit")
        };
        let gz = || {
            Some(Encoded {
                body: b"GZ".to_vec(),
                encoding: vec![b"gzip".to_vec()],
            })
        };
        let mut flow = held_flow();
        forward_edit(&mut flow, InterceptPhase::Response, edit("abc"), gz());
        let resp = flow.response.as_ref().expect("response");
        assert_eq!(resp.body.as_deref(), Some(&b"GZ"[..]), "encoded body back");
        assert_eq!(resp.header.get("Content-Encoding"), "gzip");
        assert_eq!(resp.header.get("ETag"), "\"1\"");
        assert_eq!(resp.header.get("X-New"), "1");
        let mut flow = held_flow();
        forward_edit(&mut flow, InterceptPhase::Response, edit("abcd"), gz());
        let resp = flow.response.as_ref().expect("response");
        assert_eq!(resp.body.as_deref(), Some(&b"abcd"[..]));
        assert!(
            !resp.header.has("Content-Encoding"),
            "the edited body is sent plain"
        );
    }

    #[test]
    fn held_range_slice_stays_encoded_but_a_200_decodes() {
        let gz = crate::encoding::encode_body(&[b"gzip".to_vec()], b"plain").expect("gzip");
        let held = |status: u16| {
            let mut flow = held_flow();
            let resp = flow.response.as_mut().expect("response");
            resp.status_code = status;
            resp.header.set("Content-Encoding", "gzip");
            resp.header.set("Content-Range", "bytes 100-199/1000");
            resp.body = Some(gz.clone());
            let encoded = decode_for_hold(&mut flow, InterceptPhase::Response);
            let body = flow.response.and_then(|r| r.body).expect("body");
            (encoded.is_some(), body)
        };
        assert_eq!(held(206), (false, gz.clone()), "a mid-representation slice");
        assert_eq!(
            held(200),
            (true, b"plain".to_vec()),
            "Content-Range means nothing"
        );
    }

    #[test]
    fn intercept_unchanged_body_keeps_its_framing_headers() {
        let mut flow = held_flow();
        body_edit("abc").apply(&mut flow, InterceptPhase::Request);
        body_edit("abc").apply(&mut flow, InterceptPhase::Response);
        assert_eq!(flow.request.header.get("Content-Length"), "99");
        assert_eq!(flow.request.header.get("Digest"), "sha-256=x");
        let resp = flow.response.as_ref().expect("response");
        assert_eq!(resp.header.get("Content-Length"), "99");
        assert_eq!(resp.header.get("ETag"), "\"1\"");
    }

    #[test]
    fn intercept_changed_body_reencodes_when_asked() {
        let reencode = |body: &str| {
            Edit::parse(InterceptEdit {
                body: Some(body.to_owned()),
                reencode: true,
                ..InterceptEdit::default()
            })
            .expect("edit")
        };
        let gz = || {
            Some(Encoded {
                body: b"GZ".to_vec(),
                encoding: vec![b"gzip".to_vec()],
            })
        };
        let mut flow = held_flow();
        forward_edit(
            &mut flow,
            InterceptPhase::Response,
            reencode("edited"),
            gz(),
        );
        let resp = flow.response.as_ref().expect("response");
        assert_eq!(resp.header.get("Content-Encoding"), "gzip");
        assert!(
            !resp.header.has("Content-Length"),
            "the proxy sets it from the body"
        );
        let plain = crate::encoding::decode_body(
            &resp.header,
            resp.body.as_deref().expect("body"),
            1 << 20,
        );
        assert_eq!(plain.as_deref(), Some(&b"edited"[..]));
        // An unchanged body goes back as received.
        let mut flow = held_flow();
        forward_edit(&mut flow, InterceptPhase::Response, reencode("abc"), gz());
        let resp = flow.response.as_ref().expect("response");
        assert_eq!(resp.body.as_deref(), Some(&b"GZ"[..]));
        // An unknown coding leaves the edited body plain.
        let mut flow = held_flow();
        let odd = Some(Encoded {
            body: b"X".to_vec(),
            encoding: vec![b"compress".to_vec()],
        });
        forward_edit(&mut flow, InterceptPhase::Request, reencode("plain"), odd);
        assert_eq!(flow.request.body, b"plain");
        assert!(!flow.request.header.has("Content-Encoding"));
    }

    #[test]
    fn keep_length_keeps_the_typed_content_length() {
        let edit = Edit::parse(InterceptEdit {
            headers: Some(vec![
                ("Host".into(), "a.test".into()),
                ("Content-Length".into(), "3".into()),
            ]),
            body: Some("abcdef".to_owned()),
            keep_length: true,
            ..InterceptEdit::default()
        })
        .expect("edit");
        let mut flow = held_flow();
        edit.apply(&mut flow, InterceptPhase::Request);
        assert_eq!(flow.request.header.get("Content-Length"), "3");
        assert!(flow.request.keep_length);
        assert_eq!(flow.request.body, b"abcdef");
    }

    #[test]
    fn intercept_changed_body_drops_its_stale_headers() {
        let mut flow = held_flow();
        body_edit("abcd").apply(&mut flow, InterceptPhase::Request);
        body_edit("abcd").apply(&mut flow, InterceptPhase::Response);
        assert_eq!(flow.request.body, b"abcd");
        let stale = |h: &Headers| {
            [
                "Content-Length",
                "Digest",
                "Content-Digest",
                "Repr-Digest",
                "ETag",
            ]
            .map(|k| h.has(k))
        };
        assert_eq!(stale(&flow.request.header), [false; 5], "request");
        let resp = flow.response.as_ref().expect("response");
        assert_eq!(resp.body.as_deref(), Some(&b"abcd"[..]));
        assert_eq!(stale(&resp.header), [false; 5], "response");
    }

    #[test]
    fn edit_apply_syncs_raw_host_when_host_header_edited() {
        let mut flow = held_flow();
        let edit = Edit::parse(InterceptEdit {
            headers: Some(vec![("Host".into(), "evil.test".into())]),
            ..InterceptEdit::default()
        })
        .expect("edit");
        edit.apply(&mut flow, InterceptPhase::Request);
        assert_eq!(flow.request.header.get("Host"), "evil.test");
        assert_eq!(flow.request.raw.host, "evil.test");
    }

    #[test]
    fn disown_log_distinguishes_unrelated_matching_and_overflow() {
        let ic = Intercept::new(Arc::new(Mutex::new(HashMap::new())));
        let epoch0 = ic.lock().disowns;
        ic.disown("other");
        let a = BTreeSet::from(["alice".to_owned()]);
        assert!(matches!(
            ic.lock().check_disowns(epoch0, &a),
            DisownCheck::Clean
        ));

        ic.disown("alice");
        match ic.lock().check_disowns(epoch0, &a) {
            DisownCheck::Disowned(hit) => assert_eq!(hit, a),
            _ => panic!("expected Disowned(alice)"),
        }

        let epoch1 = ic.lock().disowns;
        for i in 0..=DISOWN_LOG_CAP {
            ic.disown(&format!("s-{i}"));
        }
        assert!(matches!(
            ic.lock().check_disowns(epoch1, &a),
            DisownCheck::Overflow
        ));
    }

    #[test]
    fn merge_holds_unions_owners_and_zero_timeout_wins() {
        let f = Hold {
            timeout_secs: 15,
            owners: BTreeSet::from(["a".to_owned()]),
        };
        let g = Hold {
            timeout_secs: 45,
            owners: BTreeSet::from(["b".to_owned()]),
        };
        let merged = merge_holds(Some(f.clone()), Some(g)).expect("merged");
        assert_eq!(merged.timeout_secs, 45);
        assert_eq!(
            merged.owners,
            BTreeSet::from(["a".to_owned(), "b".to_owned()])
        );

        let zero = Hold {
            timeout_secs: 0,
            owners: BTreeSet::from(["b".to_owned()]),
        };
        let merged_zero = merge_holds(Some(f), Some(zero)).expect("merged zero");
        assert_eq!(merged_zero.timeout_secs, 0);
    }

    #[tokio::test]
    async fn forced_response_hold_survives_unrelated_disown_and_merges_other_session() {
        let ic = Arc::new(Intercept::new(Arc::new(Mutex::new(HashMap::new()))));
        ic.set_config(InterceptConfig {
            sources: BTreeSet::from([String::new()]),
            responses: true,
            websocket: false,
            timeout_secs: 30,
        });

        // Session B has a response filter; inside the filter callback, unrelated Session C disowns.
        let ic_f = Arc::clone(&ic);
        let b_alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let b_alive_f = Arc::clone(&b_alive);
        ic.set_hold_filter(Some(Arc::new(move |ctx| {
            if ctx.phase == InterceptPhase::Request {
                return Some(Hold {
                    timeout_secs: 30,
                    owners: BTreeSet::from(["session-a".to_owned()]),
                });
            }
            // Simulate unrelated session C disconnecting during response filtering/decoding!
            ic_f.disown("session-c");
            b_alive_f.load(Ordering::Acquire).then(|| Hold {
                timeout_secs: 60,
                owners: BTreeSet::from(["session-b".to_owned()]),
            })
        })));

        let mut flow = held_flow();
        // Hold request first, then forward_and_hold_response owned by session-a.
        let ic_req = Arc::clone(&ic);
        let req_task = tokio::spawn(async move {
            let v = ic_req.hold(&mut flow, InterceptPhase::Request).await;
            (v, flow)
        });
        let req_id = loop {
            if let Some(item) = ic.items().into_iter().next() {
                break item.id;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        ic.forward_and_hold_response(
            req_id,
            None,
            Hold {
                timeout_secs: 20,
                owners: BTreeSet::from(["session-a".to_owned()]),
            },
        )
        .expect("forward_and_hold_response");
        let (v_req, mut flow) = req_task.await.expect("req task");
        assert!(matches!(v_req, Verdict::Forward));

        // Hold response: session-c disowns during filter, yet BOTH session-a and session-b must hold it.
        let ic_resp = Arc::clone(&ic);
        let resp_task =
            tokio::spawn(async move { ic_resp.hold(&mut flow, InterceptPhase::Response).await });
        let resp_item = loop {
            if let Some(item) = ic.items().into_iter().next() {
                break item;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        // Merged timeout is max(20, 60) = 60s and both owners are present.
        let deadline = resp_item.deadline_at.expect("finite deadline");
        let span = deadline.duration_since(resp_item.created_at);
        assert_eq!(span, SignedDuration::from_secs(60));
        assert_eq!(
            ic.lock().held.get(&resp_item.id).expect("held").owners,
            BTreeSet::from(["session-a".to_owned(), "session-b".to_owned()])
        );

        // Disowning session-a must keep the response held because session-b also owns it.
        ic.disown("session-a");
        assert_eq!(ic.held_len(), 1);

        // Disowning session-b releases the last owner and forwards the response.
        b_alive.store(false, Ordering::Release);
        ic.disown("session-b");
        let v_resp = tokio::time::timeout(Duration::from_secs(2), resp_task)
            .await
            .expect("resp released")
            .expect("join");
        assert!(matches!(v_resp, Verdict::Forward));
    }
}

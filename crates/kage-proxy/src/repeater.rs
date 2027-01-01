//! Repeater: operator HTTP replay through the local MITM proxy, with the single-use
//! `X-Kage-Replay-Nonce` registry that lets a replay bypass the rewrite rules.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::future::Future;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use http::Uri;
use kage_engine::{uri_host_port, uri_hostname};
use kage_http::canonical_key;
use reqwest::header::{HOST, HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use reqwest::{Certificate, Method, Proxy, Url};
use serde::{Deserialize, Serialize};

use crate::error::{InvalidReplay, ReplayError, ReplayFailure};
use crate::rewrite::secrets::{Secrets, SharedSecrets};
use crate::rewrite::unmask::MaskedRequest;
use crate::store::{StoredFp, Traffic, host_only, valid_header_name};

/// Default `repeater.max_request_mib`.
pub const DEFAULT_MAX_REPLAY_BODY: usize = 64 << 20;
/// Default `repeater.max_response_mib`.
pub const DEFAULT_MAX_REPLAY_RESPONSE: usize = 32 << 20;
/// Largest value either limit takes (fits kaged's RPC message cap once base64-encoded).
pub const MAX_REPLAY_LIMIT: usize = 512 << 20;

/// Request and response body caps of one replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayLimits {
    /// Largest request body (or raw request, less 64 KiB of head) a replay sends.
    pub body: usize,
    /// Largest decoded response body a replay keeps; the rest is cut and marked truncated.
    pub response: usize,
}

impl Default for ReplayLimits {
    fn default() -> Self {
        Self {
            body: DEFAULT_MAX_REPLAY_BODY,
            response: DEFAULT_MAX_REPLAY_RESPONSE,
        }
    }
}

pub const MAX_REPLAY_HEADERS: usize = 200;
pub const REPLAY_NONCE_HEADER: &str = "X-Kage-Replay-Nonce";

/// Connect timeout of the replay client (to the local proxy).
const REPLAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest wait for a proxy-mode replay's recording oneshot to resolve.
const REPLAY_RECORD_TIMEOUT: Duration = Duration::from_secs(10);

static REPLAY_NONCES: LazyLock<Mutex<HashMap<String, NonceInfo>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// What a replay nonce tells the recording addon about its request.
#[derive(Debug, Default)]
pub(crate) struct NonceInfo {
    /// Skip rewrite rules and tamper hooks.
    pub bypass_rules: bool,
    /// `exchanges.origin` of the recorded exchange.
    pub origin: String,
    /// `exchanges.parent_id` of the recorded exchange.
    pub parent_id: String,
    /// Resolves to the committed exchange id once recording finishes (dropped on skip/error).
    pub replay_tx: Option<tokio::sync::oneshot::Sender<String>>,
    /// Filled with what sensitive rules write to the request and its answer.
    pub tell: SharedSecrets,
    /// What they wrote to the requests this one follows from.
    pub known: Secrets,
    /// Told why no server answered, when none did.
    pub unanswered: Arc<Unanswered>,
}

/// What a replay waits on to learn why no server answered it ([`NonceInfo::unanswered`]).
pub(crate) type Unanswered = OnceLock<String>;

/// The `host:port` each running https replay tunnels to: a tunnel that fails has no request yet
/// whose nonce would tell the replay.
static TUNNELS: Mutex<Vec<(String, Weak<Unanswered>)>> = Mutex::new(Vec::new());

fn await_tunnel(addr: String, unanswered: &Arc<Unanswered>) {
    let mut tunnels = TUNNELS.lock().unwrap_or_else(|e| e.into_inner());
    tunnels.retain(|(_, waiting)| waiting.strong_count() > 0);
    tunnels.push((addr, Arc::downgrade(unanswered)));
}

/// Tells the replays that tunnel to `addr` why there is no tunnel.
pub(crate) fn tunnel_failed(addr: &str, why: &dyn std::fmt::Display) {
    let tunnels = TUNNELS.lock().unwrap_or_else(|e| e.into_inner());
    for (_, waiting) in tunnels.iter().filter(|(a, _)| a == addr) {
        if let Some(unanswered) = waiting.upgrade() {
            let _ = unanswered.set(why.to_string());
        }
    }
}

pub(crate) fn register_replay_nonce(info: NonceInfo) -> Result<String, ReplayError> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|source| ReplayError::Nonce { source })?;
    let nonce = hex::encode(raw);
    REPLAY_NONCES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(nonce.clone(), info);
    Ok(nonce)
}

pub(crate) fn delete_replay_nonce(nonce: &str) {
    REPLAY_NONCES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(nonce);
}

pub(crate) fn consume_replay_nonce(nonce: &str) -> Option<NonceInfo> {
    if nonce.is_empty() {
        return None;
    }
    REPLAY_NONCES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(nonce)
}

#[allow(dead_code)]
pub(crate) fn replay_nonce_count() -> usize {
    REPLAY_NONCES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .len()
}

struct NonceGuard(Option<String>);

impl Drop for NonceGuard {
    fn drop(&mut self) {
        if let Some(n) = self.0.take() {
            delete_replay_nonce(&n);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayHeader {
    pub name: String,
    pub value: String,
}

/// How a replay reaches the target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayMode {
    /// Through the local recording proxy (rewrite rules and tamper hooks may apply).
    #[default]
    Proxy,
    /// `Fingerprint` when the parent exchange has a recorded client fingerprint (https only),
    /// else the stealth browser profile over https when stealth ([`ReplayRequest::stealth`]) and
    /// fingerprint mirroring are on and the request is not raw; otherwise `Raw`.
    Auto,
    /// Direct, byte-faithful: the request goes out exactly as built or given.
    Raw,
    /// Direct, with the parent exchange's client TLS / HTTP/2 fingerprint.
    Fingerprint,
}

impl ReplayMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ReplayMode::Proxy => "proxy",
            ReplayMode::Auto => "auto",
            ReplayMode::Raw => "raw",
            ReplayMode::Fingerprint => "fingerprint",
        }
    }
}

/// HTTP version of a replay.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplayHttp {
    #[default]
    #[serde(rename = "1.1")]
    Http1,
    #[serde(rename = "2")]
    Http2,
    /// HTTP/3 over QUIC (direct modes, https only).
    #[serde(rename = "3")]
    Http3,
}

/// Approves a persona's login macro step before it is sent: given the step's full URL and
/// method, admits it (the resolver it is dialed with, and a permit held while it runs), or
/// says why it may not run.
pub type MacroGate = Arc<
    dyn Fn(&Url, &str) -> std::pin::Pin<Box<dyn Future<Output = Result<MacroAdmit, String>> + Send>>
        + Send
        + Sync,
>;

/// What a [`MacroGate`] grants one macro step.
pub struct MacroAdmit {
    /// The scope gate the step is dialed with; without one the upstream resolves the target's
    /// name, or the system resolver when there is no upstream.
    pub resolve: Option<kage_wire::Resolve>,
    /// Vets the step's final HTTP/1 bytes (an enforced scope).
    pub wire_check: Option<WireCheck>,
    /// Held until the step's response is read (a pool slot, say).
    pub permit: Option<Box<dyn Send>>,
}

/// Expands placeholders (`{{acct:…}}`, `{{secret:…}}`) in a login macro step's URL, body and
/// header values at send time. Runs on a blocking thread (vault reads).
pub type MacroExpand = Arc<dyn Fn(&str) -> Result<String, String> + Send + Sync>;

/// Runs a persona's browser login (kaged drives the browser): the login and the refresh
/// deadline in, the cookies and headers it yields out.
pub type MacroBrowser = Arc<
    dyn Fn(
            kage_session::BrowserLogin,
            Option<tokio::time::Instant>,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = Result<kage_session::BrowserHarvest, String>> + Send>,
        > + Send
        + Sync,
>;

/// Edits a raw HTTP/1 request after the persona's lines are applied (a scan probe's shape: it
/// wins over the persona).
pub type RawEdit = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync>;

/// Vets the HTTP/1 bytes a direct replay is about to send, given the scheme and authority of the
/// server they go to: an enforced scope checks that server and the path asked of it, as they are
/// after persona, probe and macro edits. A `Host`, an absolute target or a pipelined request that
/// names another one does not count. An error refuses the send ([`ReplayError::Blocked`]).
pub type WireCheck = Arc<dyn Fn(&str, &str, &[u8]) -> Result<(), String> + Send + Sync>;

/// How far a replay got, to tell a caller that gave up on it.
#[derive(Debug, Default)]
pub struct ReplayProgress(AtomicU8);

/// See [`ReplayProgress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayStage {
    /// Nothing went to the target yet.
    Waiting,
    /// A direct replay is opening its connection (TCP, TLS).
    Connecting,
    /// Handed to the capture proxy, which does not say how far it got.
    Proxied,
    /// The connection is open and the request on its way or sent.
    Sent,
}

impl ReplayProgress {
    pub fn stage(&self) -> ReplayStage {
        match self.0.load(Ordering::Relaxed) {
            0 => ReplayStage::Waiting,
            1 => ReplayStage::Connecting,
            2 => ReplayStage::Proxied,
            _ => ReplayStage::Sent,
        }
    }

    fn set(&self, stage: ReplayStage) {
        self.0.store(stage as u8, Ordering::Relaxed);
    }
}

#[derive(Clone, Default)]
pub struct ReplayRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<ReplayHeader>,
    pub body: Vec<u8>,
    pub apply_rules: bool,
    /// Transport; `apply_rules` forces [`ReplayMode::Proxy`].
    pub mode: ReplayMode,
    /// HTTP version to offer in direct modes (ALPN, HTTP/2 prior knowledge over http, or
    /// HTTP/3 over QUIC for https).
    pub http_version: Option<ReplayHttp>,
    /// A verbatim HTTP/1 message sent instead of `method`/`headers`/`body` (raw and fingerprint
    /// modes); `url` still names the target it is sent to.
    pub raw: Option<Vec<u8>>,
    /// Scope gate of direct modes: the addresses the target may be reached at.
    pub resolve: Option<kage_wire::Resolve>,
    /// Scope check of direct modes on the final request bytes (HTTP/2 and HTTP/3 are derived
    /// from them).
    pub wire_check: Option<WireCheck>,
    /// Persona (registry key) the request is sent as: its headers and cookies replace the
    /// request's, its jar learns the response, and a refresh-trigger status refreshes it
    /// once and resends (only with `macro_gate`).
    pub persona: Option<String>,
    /// Gate of the persona's login macro; without one a refresh-trigger status is returned
    /// as is.
    pub macro_gate: Option<MacroGate>,
    /// Placeholder expansion of the persona's login macro steps.
    pub macro_expand: Option<MacroExpand>,
    /// Runner of the persona's browser login, when its macro is one.
    pub macro_browser: Option<MacroBrowser>,
    /// Browser profile id (`kage_engine::browser_profiles`): fingerprint and auto modes send
    /// with its fingerprint instead of the parent exchange's.
    pub profile: Option<String>,
    /// Whether an https [`ReplayMode::Auto`] replay without a fingerprint of its own presents the
    /// stealth browser profile; `None` takes [`crate::TrafficOptions::stealth`]. Proxy mode ignores
    /// it: the proxy normalizes by its own setting.
    pub stealth: Option<bool>,
    /// The exchange this replay derives from (`exchanges.parent_id`); empty if none.
    pub parent_id: String,
    /// Source tag the replay is attributed to (sent as the proxy password); empty if none.
    pub tag: String,
    /// `exchanges.origin` of the recorded replay; empty records `repeater`.
    pub origin: String,
    /// Reapplied to `raw` after every persona application (refresh retries too).
    pub after_persona: Option<RawEdit>,
    /// The fields [`Traffic::put_back`] replaced a placeholder in; the reply names them.
    pub put_back: Vec<String>,
    /// What sensitive rules wrote to the requests this one follows from
    /// ([`ReplayResult::secrets`]): a redirect may repeat it, and it is neither stored nor shown.
    pub known: Secrets,
    /// Told how far the replay gets.
    pub progress: Option<Arc<ReplayProgress>>,
}

impl ReplayRequest {
    fn reached(&self, stage: ReplayStage) {
        if let Some(p) = &self.progress {
            p.set(stage);
        }
    }
}

impl std::fmt::Debug for ReplayRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplayRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &self.headers)
            .field("body_len", &self.body.len())
            .field("apply_rules", &self.apply_rules)
            .field("mode", &self.mode)
            .field("http_version", &self.http_version)
            .field("raw_len", &self.raw.as_ref().map(Vec::len))
            .field("parent_id", &self.parent_id)
            .field("tag", &self.tag)
            .field("origin", &self.origin)
            .field("persona", &self.persona)
            .field("profile", &self.profile)
            .field("stealth", &self.stealth)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayResult {
    pub status: i32,
    pub headers: Vec<ReplayHeader>,
    pub raw: String,
    pub duration_ms: i64,
    pub truncated: bool,
    pub recorded: bool,
    /// Response body, decoded of a single gzip/deflate/br/zstd Content-Encoding in all modes
    /// (capped like `raw`); not serialized.
    #[serde(skip)]
    pub body: Vec<u8>,
    /// Id of the recorded exchange in direct modes; empty in proxy mode (recorded
    /// asynchronously by the proxy) or when recording failed.
    #[serde(default)]
    pub exchange_id: String,
    /// The transport actually used (`mode` on the wire).
    #[serde(default, rename = "mode")]
    pub mode_used: ReplayMode,
    #[serde(default)]
    pub http_version: ReplayHttp,
    /// JA4 of the mirrored client hello in fingerprint mode.
    #[serde(default)]
    pub ja4: String,
    /// The response bytes as received (HTTP/1) or synthesized (HTTP/2); not serialized.
    #[serde(skip)]
    pub raw_bytes: Vec<u8>,
    /// Fields of the request that held the placeholder of a value of a sensitive rule
    /// ([`MASK`](crate::MASK)) and were sent with the client's value instead, or in a raw request
    /// to where the rule sends it with the rule's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub put_back: Vec<String>,
    /// The response headers as received, when a value of a sensitive rule was hidden in
    /// `headers`: read [`ReplayResult::received_headers`]. Never shown; not serialized.
    #[serde(skip)]
    pub received: Vec<ReplayHeader>,
    /// What sensitive rules wrote to the request, those it follows from and the answer; for
    /// [`ReplayRequest::known`] of the next one, and to show its URL.
    #[serde(skip)]
    pub secrets: Secrets,
}

impl ReplayResult {
    /// The response headers as received, to act on them (follow a `Location`, keep a cookie);
    /// they may hold what a sensitive rule wrote, so what is shown is `headers`.
    pub fn received_headers(&self) -> &[ReplayHeader] {
        if self.received.is_empty() {
            &self.headers
        } else {
            &self.received
        }
    }

    /// Hides what the rules wrote to a request filled in from `m` in the answer to it.
    #[must_use]
    pub fn without_secrets_of(self, m: &MaskedRequest) -> Self {
        self.without(m.secrets().clone())
    }

    fn without(mut self, secrets: Secrets) -> Self {
        if secrets.is_empty() {
            return self;
        }
        let before = self.headers.clone();
        for h in &mut self.headers {
            secrets.hide_text(&mut h.value);
        }
        if self.headers != before && self.received.is_empty() {
            self.received = before;
        }
        secrets.hide_text(&mut self.raw);
        let in_body = secrets.hide_in(&mut self.body);
        if !secrets.hide_in(&mut self.raw_bytes) && in_body && !self.raw_bytes.is_empty() {
            // Compressed: only the decoded body can go without the value.
            let head = kage_wire::http1::split_message(&self.raw_bytes).map_or(0, |m| m.2);
            self.raw_bytes.truncate(head);
            self.raw_bytes.extend_from_slice(&self.body);
        }
        self.secrets = secrets;
        self
    }
}

/// `e` without `secrets`: its URL may repeat them, and a malformed answer is quoted in it.
fn error_without(e: ReplayError, secrets: &Secrets) -> ReplayError {
    match e {
        ReplayError::Failed {
            method,
            target,
            source,
        } => ReplayError::Failed {
            method,
            target: secrets.shown_url(&target),
            source: match source {
                ReplayFailure::Wire(text) => ReplayFailure::Wire(secrets.shown(text)),
                other => other,
            },
        },
        e => e,
    }
}

fn is_replay_dropped(canonical: &str) -> bool {
    matches!(
        canonical,
        "Content-Length"
            | "Transfer-Encoding"
            | "Connection"
            | "Proxy-Connection"
            | "Proxy-Authorization"
            | "Keep-Alive"
            | "Te"
            | "Trailer"
            | "Expect"
    ) || canonical.eq_ignore_ascii_case(REPLAY_NONCE_HEADER)
}

/// What is left of a replay's time to hand back the answer it already has.
const ANSWER_MARGIN: Duration = Duration::from_millis(250);

/// Runs `fut` until `deadline`; `None` when the deadline passed first.
async fn until<F: Future>(deadline: Option<tokio::time::Instant>, fut: F) -> Option<F::Output> {
    match deadline {
        Some(d) => tokio::time::timeout_at(d, fut).await.ok(),
        None => Some(fut.await),
    }
}

impl Traffic {
    /// Whether a proxy-mode replay to `addr` (`host:port`) is MITMed and so recorded: plain
    /// http always is; https only when the host is not tunneled after a failed handshake and
    /// the passthrough / intercept-only rules let the proxy MITM it.
    pub(crate) fn replay_recorded(&self, scheme: &str, addr: &str) -> bool {
        scheme != "https"
            || (!self.tunneling(&host_only(addr))
                && self
                    .net
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .mitm_allowed(addr))
    }

    /// Sends an edited HTTP request through the local recording proxy and returns the response.
    ///
    /// Header names are sent title-cased; values keep their order and duplicates. Hop-by-hop
    /// headers (and those named in `Connection`) are dropped, a `Host` header must match the URL
    /// host, and redirects are returned rather than followed. Past `deadline` the replay fails
    /// with a "context deadline exceeded" error.
    pub async fn replay(
        self: &Arc<Self>,
        req: ReplayRequest,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<ReplayResult, ReplayError> {
        let Some(key) = req.persona.clone() else {
            return self.replay_once(req, deadline).await;
        };
        let persona_err = |reason: &str| ReplayError::Persona {
            key: key.clone(),
            reason: reason.to_owned(),
        };
        let (_, generation) = self
            .sessions
            .snapshot(&key)
            .ok_or_else(|| persona_err("not found"))?;
        let url =
            url::Url::parse(req.url.trim()).map_err(|source| InvalidReplay::ParseUrl { source })?;
        let base = req.clone();
        let mut sent = req;
        self.apply_persona(&key, &url, &mut sent)?;
        let res = self.replay_once(sent, deadline).await?;
        self.learn_persona(&key, &url, &res);
        let status = u16::try_from(res.status).unwrap_or(0);
        let Some(gate) = base.macro_gate.clone() else {
            return Ok(res);
        };
        let Some(mac) = self.sessions.refresh_macro(&key) else {
            return Ok(res);
        };
        let logged_out = self.sessions.refresh_on(&key).contains(&status) || {
            let headers: Vec<(String, String)> = res
                .headers
                .iter()
                .map(|h| (h.name.clone(), h.value.clone()))
                .collect();
            mac.logged_out_by(url.as_str(), status, &headers, &res.body)
        };
        if !logged_out || self.sessions.just_refreshed(&key, generation) {
            return Ok(res);
        }
        let refreshed = self.refresh_persona(
            &key,
            Some(gate),
            base.macro_expand.clone(),
            base.macro_browser.clone(),
            Some(generation),
            deadline,
        );
        // The answer received is still the answer, so it is not lost to a sign-in that takes too
        // long: a denial stays a denial.
        let give_up = deadline.map(|d| d.checked_sub(ANSWER_MARGIN).unwrap_or(d));
        match until(give_up, refreshed).await {
            Some(Ok(_)) => {}
            Some(Err(err)) => {
                tracing::warn!(persona = %key, err = %err, "[traffic] persona refresh failed");
                return Ok(res);
            }
            None => {
                tracing::warn!(persona = %key, "[traffic] persona refresh ran out of time");
                return Ok(res);
            }
        }
        let mut retry = base;
        self.apply_persona(&key, &url, &mut retry)?;
        let res = self.replay_once(retry, deadline).await?;
        self.learn_persona(&key, &url, &res);
        Ok(res)
    }

    /// Sends `req` as persona `key`: raw requests get its header lines, others its headers.
    fn apply_persona(
        &self,
        key: &str,
        url: &url::Url,
        req: &mut ReplayRequest,
    ) -> Result<(), ReplayError> {
        let missing = || ReplayError::Persona {
            key: key.to_owned(),
            reason: "not found".to_owned(),
        };
        if let Some(raw) = &req.raw {
            if self.sessions.snapshot(key).is_none() {
                return Err(missing());
            }
            let applied = self.sessions.apply_raw_h1(key, url, raw).ok_or_else(|| {
                InvalidReplay::RawRequest {
                    reason: "no blank line ends the request head".to_owned(),
                }
            })?;
            req.raw = Some(match &req.after_persona {
                Some(edit) => {
                    edit(&applied).map_err(|reason| InvalidReplay::RawRequest { reason })?
                }
                None => applied,
            });
            return Ok(());
        }
        let mut headers: Vec<(String, String)> =
            req.headers.drain(..).map(|h| (h.name, h.value)).collect();
        if !self.sessions.apply_headers(key, url, &mut headers) {
            return Err(missing());
        }
        req.headers = headers
            .into_iter()
            .map(|(name, value)| ReplayHeader { name, value })
            .collect();
        Ok(())
    }

    fn learn_persona(&self, key: &str, url: &url::Url, res: &ReplayResult) {
        let cookies: Vec<&str> = res
            .received_headers()
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
            .map(|h| h.value.as_str())
            .collect();
        if !cookies.is_empty() {
            self.sessions.learn_response(key, url, &cookies);
        }
    }

    /// Refreshes persona `key` by replaying its login macro and extracting the new
    /// credentials, unless another refresh happened since `seen_generation` (`None`: refresh
    /// now). Returns the persona's generation afterwards.
    pub async fn refresh_persona(
        self: &Arc<Self>,
        key: &str,
        gate: Option<MacroGate>,
        expand: Option<MacroExpand>,
        browser: Option<MacroBrowser>,
        seen_generation: Option<u64>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<u64, ReplayError> {
        let persona_err = |reason: String| ReplayError::Persona {
            key: key.to_owned(),
            reason,
        };
        let seen = match seen_generation {
            Some(g) => g,
            None => {
                self.sessions
                    .snapshot(key)
                    .ok_or_else(|| persona_err("not found".to_owned()))?
                    .1
            }
        };
        let mac = self
            .sessions
            .refresh_macro(key)
            .ok_or_else(|| persona_err("no refresh macro".to_owned()))?;
        self.sessions
            .refresh(key, seen, |state| async move {
                if let Some(login) = mac.browser.clone() {
                    let run = browser.ok_or_else(|| {
                        "persona logs in with a browser and none is attached here; refresh the persona first".to_owned()
                    })?;
                    let harvest = run(login, deadline).await?;
                    let mut next = state;
                    if next.merge_harvest(harvest) == 0 {
                        return Err("browser login yielded no new cookies or headers".to_owned());
                    }
                    return Ok(next);
                }
                // A macro without steps replays its one recorded request: the same loop, so
                // its Set-Cookie is learned too.
                let steps: std::borrow::Cow<'_, [kage_session::MacroStep]> = if mac.steps.is_empty()
                {
                    std::borrow::Cow::Owned(vec![kage_session::MacroStep {
                        exchange_id: mac.exchange_id.clone(),
                        ..kage_session::MacroStep::default()
                    }])
                } else {
                    std::borrow::Cow::Borrowed(&mac.steps)
                };
                // The jar is carried from step to step; captures fill later steps.
                let mut next = state;
                let mut vars = std::collections::HashMap::new();
                let mut learned = 0usize;
                let last = steps.len() - 1;
                for (i, step) in steps.iter().enumerate() {
                    let (url, headers, body) = self
                        .macro_step(
                            step,
                            Some(&next),
                            &vars,
                            gate.as_ref(),
                            expand.as_ref(),
                            deadline,
                        )
                        .await
                        .map_err(|e| format!("step {}: {e}", i + 1))?;
                    let cookies: Vec<&str> = headers
                        .iter()
                        .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
                        .map(|(_, v)| v.as_str())
                        .collect();
                    learned += usize::from(next.learn_set_cookies(&url, &cookies));
                    for c in &step.capture {
                        let value = kage_session::read_value(&c.from, &headers, &body, &url)?
                            .ok_or_else(|| {
                                format!("step {}: capture {} found nothing", i + 1, c.name)
                            })?;
                        vars.insert(c.name.clone(), value);
                    }
                    learned +=
                        kage_session::extract(&headers, &body, &step.extract, &url, &mut next)?;
                    if i == last {
                        // The macro's own rules read the final response.
                        learned +=
                            kage_session::extract(&headers, &body, &mac.extract, &url, &mut next)?;
                    }
                }
                if learned == 0 {
                    return Err(
                        "refresh macro learned nothing (no Set-Cookie, no extraction)".to_owned(),
                    );
                }
                Ok(next)
            })
            .await
            .map_err(|e| persona_err(e.to_string()))
    }

    /// Replays one login macro step: the recorded request with the step's overrides and
    /// variables, sent with `state`'s headers and cookies when given. Returns the URL and the
    /// response headers and body.
    async fn macro_step(
        self: &Arc<Self>,
        step: &kage_session::MacroStep,
        state: Option<&kage_session::PersonaState>,
        vars: &std::collections::HashMap<String, String>,
        gate: Option<&MacroGate>,
        expand: Option<&MacroExpand>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<(url::Url, Vec<(String, String)>, Vec<u8>), String> {
        let t = Arc::clone(self);
        let id = step.exchange_id.clone();
        let view = tokio::task::spawn_blocking(move || t.base_view(&id, MACRO_MAX_BODY))
            .await
            .map_err(|e| format!("macro exchange read: {e}"))?
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("macro exchange {} not found", step.exchange_id))?;
        // Expand vault placeholders on the step's static templates *before* substituting
        // target-captured `{{var:…}}` values so a server response cannot inject `{{secret:…}}`.
        let step_url = step.url.clone();
        let step_body = step.body.clone();
        let step_headers = step.set_headers.clone();
        let (step_url, step_body, step_headers) = match expand {
            Some(ex) => {
                let ex = Arc::clone(ex);
                tokio::task::spawn_blocking(move || -> Result<_, String> {
                    let url = step_url.map(|u| ex(&u)).transpose()?;
                    let body = step_body.map(|b| ex(&b)).transpose()?;
                    let headers = step_headers
                        .into_iter()
                        .map(|(n, v)| ex(&v).map(|v| (n, v)))
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok((url, body, headers))
                })
                .await
                .map_err(|e| format!("macro expansion: {e}"))??
            }
            None => (step_url, step_body, step_headers),
        };
        let step_url = step_url
            .as_deref()
            .map(|u| kage_session::fill_vars(u, vars))
            .transpose()?;
        let step_body = step_body
            .as_deref()
            .map(|b| kage_session::fill_vars(b, vars))
            .transpose()?;
        let mut filled_headers = Vec::with_capacity(step_headers.len());
        for (n, v) in step_headers {
            filled_headers.push((n, kage_session::fill_vars(&v, vars)?));
        }
        let step_headers = filled_headers;
        let target = step_url.clone().unwrap_or_else(|| view.url.clone());
        let url = url::Url::parse(&target).map_err(|e| format!("macro url: {e}"))?;
        let admit = match gate {
            Some(gate) => Some(gate(&url, &view.method).await?),
            None => None,
        };
        let resolve = admit.as_ref().and_then(|a| a.resolve.clone());
        let wire_check = admit.as_ref().and_then(|a| a.wire_check.clone());
        let mut headers: Vec<(String, String)> = view
            .req_head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
            .filter(|(n, _)| {
                // The old connection's, and what would turn a fresh token into a 304.
                const STALE: [&str; 5] = [
                    "Content-Length",
                    "Transfer-Encoding",
                    "Expect",
                    "If-None-Match",
                    "If-Modified-Since",
                ];
                let is_any = |names: &[&str]| names.iter().any(|d| n.eq_ignore_ascii_case(d));
                !is_any(&STALE)
                    && !(step_body.is_some() && is_any(&kage_http::BODY_DEPENDENT_HEADERS))
            })
            .collect();
        if step_url.is_some() {
            // Another target: the recorded Host would point at the old one.
            headers.retain(|(h, _)| !h.eq_ignore_ascii_case("host"));
        }
        // The persona first: a step's own headers (a captured token) win over it.
        if let Some(s) = state {
            s.apply(&url, &mut headers);
        }
        for (n, v) in step_headers {
            headers.retain(|(h, _)| !h.eq_ignore_ascii_case(&n));
            headers.push((n, v));
        }
        let body = match step_body {
            Some(b) => b.into_bytes(),
            None => view.req_body,
        };
        let res = self
            .replay_once(
                ReplayRequest {
                    method: view.method.clone(),
                    url: url.to_string(),
                    headers: headers
                        .into_iter()
                        .map(|(name, value)| ReplayHeader { name, value })
                        .collect(),
                    body,
                    mode: ReplayMode::Auto,
                    parent_id: step.exchange_id.clone(),
                    origin: crate::origin::MACRO.to_owned(),
                    resolve,
                    wire_check,
                    ..ReplayRequest::default()
                },
                deadline,
            )
            .await
            .map_err(|e| format!("macro replay: {e}"))?;
        drop(admit);
        let resp_headers = res
            .received_headers()
            .iter()
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect();
        Ok((url, resp_headers, res.body))
    }

    /// Awaits the committed exchange id of a proxy-mode replay (resolved only after SQLite
    /// commit + FTS queue + event emission, or closed immediately when skipped/failed).
    async fn recorded_replay_id(
        &self,
        rx: Option<tokio::sync::oneshot::Receiver<String>>,
    ) -> String {
        let Some(rx) = rx else {
            return String::new();
        };
        tokio::time::timeout(REPLAY_RECORD_TIMEOUT, rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default()
    }

    /// The parent exchange of `req` when values of sensitive rules are masked in it. A raw request
    /// goes past the rules, so what they write is worked out for it.
    async fn masked_parent(self: &Arc<Self>, req: &ReplayRequest) -> Option<Arc<MaskedRequest>> {
        if req.parent_id.is_empty() {
            return None;
        }
        let (t, id, rules) = (Arc::clone(self), req.parent_id.clone(), req.raw.is_some());
        let read = tokio::task::spawn_blocking(move || t.masked_request(&id, rules)).await;
        let err = match read {
            Ok(Ok(m)) => return m,
            Ok(Err(e)) => e.to_string(),
            Err(e) => e.to_string(),
        };
        tracing::warn!(%err, "[traffic] cannot read the parent exchange, sent as given");
        None
    }

    async fn replay_once(
        self: &Arc<Self>,
        mut req: ReplayRequest,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<ReplayResult, ReplayError> {
        let written = self.masked_parent(&req).await;
        if let Some(m) = &written {
            let unclear = |reason| InvalidReplay::Placeholder { reason };
            m.put_back(&mut req).map_err(unclear)?;
            if let Some(raw) = req.raw.take() {
                let raw = m.fill_raw(raw, &req.url, &mut req.put_back);
                req.raw = Some(raw.map_err(unclear)?);
            }
        }
        let put_back = std::mem::take(&mut req.put_back);
        let (mode, fp) = self.resolve_mode(&req).await?;
        let known = req.known.clone();
        let (res, wrote) = match mode {
            ReplayMode::Proxy => {
                if req.raw.is_some() {
                    return Err(InvalidReplay::RawNeedsDirect {
                        mode: mode.as_str(),
                    }
                    .into());
                }
                let tell = SharedSecrets::default();
                let res = self.replay_proxy(req, deadline, &tell).await;
                let wrote = tell.lock().unwrap_or_else(|e| e.into_inner()).clone();
                (res, wrote)
            }
            _ => {
                let wrote = written.as_ref().map(|m| m.secrets().clone());
                let res = self.send_direct(req, mode, fp, written, deadline).await;
                (res, wrote.unwrap_or_default())
            }
        };
        let wrote = wrote.and(&known);
        let res = match res {
            Ok(r) => Ok(r.without(wrote)),
            Err(e) => Err(error_without(e, &wrote)),
        };
        res.map(|r| ReplayResult { put_back, ..r })
    }

    async fn replay_proxy(
        &self,
        req: ReplayRequest,
        deadline: Option<tokio::time::Instant>,
        tell: &SharedSecrets,
    ) -> Result<ReplayResult, ReplayError> {
        let limits = self.replay_limits();
        let method = req.method.trim();
        if method.is_empty() || method.eq_ignore_ascii_case("CONNECT") {
            return Err(InvalidReplay::MissingMethod.into());
        }
        let invalid_method = || InvalidReplay::InvalidMethod {
            method: method.to_owned(),
        };
        if !valid_header_name(method) {
            return Err(invalid_method().into());
        }
        // The target as written: its authority is what a `Host` header must match.
        let target: Uri = req
            .url
            .trim()
            .parse()
            .map_err(|source| InvalidReplay::InvalidUri { source })?;
        let scheme = target.scheme_str().unwrap_or("").to_ascii_lowercase();
        let scheme = scheme.as_str();
        if scheme != "http" && scheme != "https" {
            return Err(InvalidReplay::NotHttp.into());
        }
        let target_host = uri_host_port(&target).to_owned();
        if target_host.is_empty() || uri_hostname(&target).is_empty() {
            return Err(InvalidReplay::NoHost.into());
        }
        if target.authority().is_some_and(|a| a.as_str().contains('@')) {
            return Err(InvalidReplay::UserInfo.into());
        }
        if req.body.len() > limits.body {
            return Err(ReplayError::BodyTooLarge {
                len: req.body.len(),
                limit: limits.body,
            });
        }
        if req.headers.len() > MAX_REPLAY_HEADERS {
            return Err(InvalidReplay::TooManyHeaders {
                count: req.headers.len(),
            }
            .into());
        }

        let mut connection_named: HashSet<String> = HashSet::new();
        for h in &req.headers {
            if canonical_key(h.name.trim()) != "Connection" {
                continue;
            }
            for token in h.value.split(',') {
                let tok = token.trim();
                if !tok.is_empty() {
                    connection_named.insert(canonical_key(tok));
                }
            }
        }

        let mut header = HeaderMap::new();
        let mut host = String::new();
        for h in &req.headers {
            let name = h.name.trim();
            let invalid_name = || InvalidReplay::InvalidHeaderName {
                name: h.name.clone(),
            };
            if !valid_header_name(name) {
                return Err(invalid_name().into());
            }
            if h.value.contains(['\r', '\n', '\0']) {
                return Err(InvalidReplay::HeaderLineBreak {
                    name: name.to_owned(),
                }
                .into());
            }
            let canonical = canonical_key(name);
            if canonical == "Upgrade" {
                return Err(InvalidReplay::Upgrade.into());
            }
            if canonical == "Host" {
                h.value.trim().clone_into(&mut host);
                if !host.eq_ignore_ascii_case(&target_host) {
                    return Err(InvalidReplay::HostMismatch { host, target_host }.into());
                }
                continue;
            }
            if is_replay_dropped(&canonical) || connection_named.contains(&canonical) {
                continue;
            }
            let name = HeaderName::from_bytes(canonical.as_bytes()).map_err(|_| invalid_name())?;
            let Ok(value) = HeaderValue::from_bytes(h.value.as_bytes()) else {
                return Err(InvalidReplay::InvalidHeaderValue { name: canonical }.into());
            };
            header.append(name, value);
        }
        if !host.is_empty() {
            let Ok(value) = HeaderValue::from_str(&host) else {
                return Err(InvalidReplay::InvalidHost { host }.into());
            };
            header.insert(HOST, value);
        }

        // reqwest sends a parsed URL, so the path is normalized as the WHATWG URL rules say.
        let url =
            Url::parse(&target.to_string()).map_err(|source| InvalidReplay::ParseUrl { source })?;
        let client = self.replay_client(&req.tag)?;
        let http_method = Method::from_bytes(method.as_bytes()).map_err(|_| invalid_method())?;

        let mut _nonce_guard = NonceGuard(None);
        let unanswered: Arc<Unanswered> = Arc::default();
        if scheme == "https" {
            await_tunnel(kage_engine::uri_addr(&target), &unanswered);
        }
        let mut replay_rx: Option<tokio::sync::oneshot::Receiver<String>> = None;
        // A passthrough host is tunneled, not recorded: no nonce to wait for.
        if self.replay_recorded(scheme, &kage_engine::uri_addr(&target)) {
            let origin = if req.origin.is_empty() {
                crate::origin::REPEATER.to_owned()
            } else {
                req.origin.clone()
            };
            let (tx, rx) = tokio::sync::oneshot::channel();
            let nonce = register_replay_nonce(NonceInfo {
                bypass_rules: !req.apply_rules,
                origin,
                parent_id: req.parent_id.clone(),
                replay_tx: Some(tx),
                tell: Arc::clone(tell),
                known: req.known.clone(),
                unanswered: Arc::clone(&unanswered),
            })?;
            let value = HeaderValue::from_str(&nonce)
                .map_err(|source| ReplayError::NonceHeader { source })?;
            // REPLAY_NONCE_HEADER, lowercased as `HeaderName` requires.
            header.insert(HeaderName::from_static("x-kage-replay-nonce"), value);
            replay_rx = Some(rx);
            _nonce_guard = NonceGuard(Some(nonce));
        }

        let mut http_req = client.request(http_method, url).headers(header);
        if !req.body.is_empty() {
            http_req = http_req.body(req.body);
        }

        let fail = |source| ReplayError::Failed {
            method: method.to_owned(),
            target: target.to_string(),
            source,
        };
        if let Some(p) = &req.progress {
            p.set(ReplayStage::Proxied);
        }
        let start = Instant::now();
        let mut resp = until(deadline, http_req.send())
            .await
            .ok_or_else(|| fail(ReplayFailure::Timeout))?
            .map_err(|e| {
                fail(match unanswered.get() {
                    Some(why) => ReplayFailure::Wire(why.clone()),
                    None => ReplayFailure::Send(e.without_url()),
                })
            })?;

        let compressed = resp
            .headers()
            .contains_key(reqwest::header::CONTENT_ENCODING);
        let wire_cap = if compressed {
            limits.response.saturating_mul(4)
        } else {
            limits.response
        };
        let read = until(deadline, async {
            let mut data = Vec::new();
            while let Some(chunk) = resp.chunk().await? {
                let remain = (wire_cap + 1).saturating_sub(data.len());
                data.extend_from_slice(&chunk[..chunk.len().min(remain)]);
                if data.len() > wire_cap {
                    break;
                }
            }
            Ok::<_, reqwest::Error>(data)
        })
        .await
        .ok_or_else(|| fail(ReplayFailure::ReadTimeout))?;
        let mut data = read.map_err(|e| fail(ReplayFailure::Read(e.without_url())))?;

        // Canonical names in sorted order, each with its values in arrival order.
        let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (k, v) in resp.headers() {
            by_name
                .entry(canonical_key(k.as_str()))
                .or_default()
                .push(String::from_utf8_lossy(v.as_bytes()).into_owned());
        }
        let mut headers = Vec::new();
        let mut hdr_lines = String::new();
        for (k, vs) in by_name {
            for v in vs {
                let _ = writeln!(hdr_lines, "{k}: {v}");
                headers.push(ReplayHeader {
                    name: k.clone(),
                    value: v,
                });
            }
        }

        let mut truncated = false;
        if data.len() > wire_cap {
            data.truncate(wire_cap);
            truncated = true;
        }
        // The client asks for no transparent decompression (the raw bytes are recorded), so
        // the body is decoded here, as in the direct modes.
        let pairs: Vec<(String, String)> = headers
            .iter()
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect();
        let (data, dec_trunc, _) =
            decode_replay_body(resp.status().as_u16(), &pairs, data, limits.response);
        truncated |= dec_trunc;
        let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
        // Drop any unconsumed nonce (e.g. host entered passthrough mid-flight) so its sender
        // closes immediately instead of stalling until `REPLAY_RECORD_TIMEOUT`.
        drop(_nonce_guard);
        let status = resp.status();
        let version = resp.version();
        // A body cut at the cap still streams through the proxy, which records the exchange only
        // once that stream ends: drop it before waiting for the record.
        drop(resp);
        let exchange_id = self.recorded_replay_id(replay_rx).await;
        let recorded = !exchange_id.is_empty();
        // The proxy's own `502` (or `407`) for a request no server answered is not an answer.
        if !recorded && let Some(why) = unanswered.get() {
            return Err(fail(ReplayFailure::Wire(why.clone())));
        }
        let content_type = pairs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map_or("", |(_, v)| v.as_str());
        let raw = format!(
            "{:?} {} {}\n{}\n{}",
            version,
            status.as_str(),
            status.canonical_reason().unwrap_or_default(),
            hdr_lines,
            kage_charset::decode(content_type, &data)
        );
        Ok(ReplayResult {
            status: i32::from(status.as_u16()),
            headers,
            raw,
            duration_ms,
            truncated,
            recorded,
            body: data,
            exchange_id,
            mode_used: ReplayMode::Proxy,
            http_version: if version == reqwest::Version::HTTP_2 {
                ReplayHttp::Http2
            } else {
                ReplayHttp::Http1
            },
            ja4: String::new(),
            raw_bytes: Vec::new(),
            put_back: Vec::new(),
            received: Vec::new(),
            secrets: Secrets::default(),
        })
    }

    /// The replay client: every request through the local proxy (a `0.0.0.0` listen address
    /// is dialed on loopback), trusting the proxy CA besides the platform roots, without
    /// transparent decompression, returning redirects instead of following them.
    fn replay_client(&self, tag: &str) -> Result<reqwest::Client, ReplayError> {
        let mut proxy_url = Url::parse(&self.proxy_addr())
            .map_err(|source| ReplayError::ProxyAddress { source })?;
        if proxy_url.host_str() == Some("0.0.0.0") {
            proxy_url
                .set_host(Some("127.0.0.1"))
                .map_err(|source| ReplayError::ProxyAddress { source })?;
        }
        let ca_path = self.ca_cert_path();
        let pem_bytes = fs::read(&ca_path).map_err(|source| ReplayError::ReadProxyCa { source })?;
        let certs = match pem::parse_many(&pem_bytes) {
            Ok(parsed) => parsed
                .iter()
                .filter(|b| b.tag() == "CERTIFICATE")
                .map(|b| Certificate::from_der(b.contents()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| ReplayError::ProxyCaCert {
                    source: e.without_url(),
                })?,
            Err(_) => Vec::new(),
        };
        if certs.is_empty() {
            return Err(ReplayError::NoProxyCaCert { path: ca_path });
        }
        let mut proxy = Proxy::all(proxy_url).map_err(|e| ReplayError::ProxyConfig {
            source: e.without_url(),
        })?;
        if !tag.is_empty() {
            // The recording addon attributes the exchange to the proxy password.
            proxy = proxy.basic_auth("kage-tag", tag);
        }
        reqwest::Client::builder()
            .proxy(proxy)
            .tls_certs_merge(certs)
            .no_gzip()
            .redirect(Policy::none())
            .connect_timeout(REPLAY_CONNECT_TIMEOUT)
            .http1_title_case_headers()
            .build()
            .map_err(|e| ReplayError::BuildClient {
                source: e.without_url(),
            })
    }
}

/// Largest recorded body a login macro replays.
const MACRO_MAX_BODY: usize = 8 * 1024 * 1024;

/// Default bound of a direct replay without a deadline.
const DIRECT_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest dial of a direct replay.
const DIRECT_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(feature = "browser-fingerprint")]
pub(crate) type StoredClientFp = kage_engine::ClientFingerprint;
/// Without the `browser-fingerprint` feature no fingerprint is ever loaded.
#[cfg(not(feature = "browser-fingerprint"))]
pub(crate) type StoredClientFp = std::convert::Infallible;

/// The client fingerprint of a recorded exchange, for display.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FingerprintSummary {
    pub ja4: String,
    pub akamai: String,
    pub quic_ja4: String,
    /// HTTP/3 SETTINGS as `id=value` pairs joined by commas, GREASE ids shown as `GREASE`.
    pub h3_settings: String,
}

/// The SETTINGS of the `h3` client spec in a stored QUIC spec JSON.
fn h3_settings_text(quic_spec: &str) -> String {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(quic_spec) else {
        return String::new();
    };
    let Some(settings) = v.pointer("/h3/settings").and_then(|s| s.as_array()) else {
        return String::new();
    };
    settings
        .iter()
        .filter_map(|e| {
            if let Some(k) = e.get("known") {
                Some(format!("{}={}", k.get("id")?, k.get("value")?))
            } else {
                // The value is random per connection.
                e.get("grease").map(|_| "GREASE".to_owned())
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// The response side of a direct replay.
struct DirectOutcome {
    status: u16,
    headers: Vec<(String, String)>,
    /// Body with transfer and content encodings removed.
    body: Vec<u8>,
    /// Response bytes as received (HTTP/1) or synthesized (HTTP/2, HTTP/3).
    raw: Vec<u8>,
    truncated: bool,
    http: ReplayHttp,
    /// A `Content-Encoding` was removed from `body`: the recorded head drops it.
    decoded: bool,
}

impl DirectOutcome {
    /// A multiplexed response, with `raw` synthesized as `HTTP/<v> <status>` + fields + body.
    fn multiplexed(
        http: ReplayHttp,
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        truncated: bool,
        decoded: bool,
    ) -> Self {
        let v = if http == ReplayHttp::Http3 { "3" } else { "2" };
        let mut raw = format!("HTTP/{v} {status}\r\n");
        for (n, val) in &headers {
            let _ = write!(raw, "{n}: {val}\r\n");
        }
        raw.push_str("\r\n");
        let mut raw = raw.into_bytes();
        raw.extend_from_slice(&body);
        Self {
            status,
            headers,
            body,
            raw,
            truncated,
            http,
            decoded,
        }
    }
}

/// The request line, header fields and body of a direct replay as they go on the wire.
struct WireRequest {
    method: String,
    bytes: Vec<u8>,
    head_end: usize,
}

impl Traffic {
    /// The client fingerprint recorded with exchange `id`.
    #[cfg(feature = "browser-fingerprint")]
    pub(crate) fn exchange_fingerprint(
        &self,
        id: &str,
    ) -> crate::error::Result<Option<StoredClientFp>> {
        use crate::store::sqlite_pool::{DbError, row_bytes, row_string};
        if id.is_empty() {
            return Ok(None);
        }
        self.flush();
        let row = self.db.query_row(
            "SELECT f.id,f.raw_hello,f.ja4,f.h2_spec,f.akamai,f.quic_hello,f.quic_ja4,f.quic_spec FROM exchanges e JOIN client_fingerprints f ON f.id=e.fp_id WHERE e.id=?",
            rusqlite::params![id],
            |r| {
                let quic_hello = row_bytes(r, 5)?;
                Ok(kage_engine::ClientFingerprint {
                    id: row_string(r, 0)?,
                    raw_hello: row_bytes(r, 1)?,
                    ja4: row_string(r, 2)?,
                    h2_spec: Some(row_string(r, 3)?).filter(|s| !s.is_empty()),
                    akamai: row_string(r, 4)?,
                    quic: if quic_hello.is_empty() {
                        None
                    } else {
                        Some(kage_engine::QuicFingerprint {
                            raw_hello: quic_hello,
                            ja4: row_string(r, 6)?,
                            spec: row_string(r, 7)?,
                        })
                    },
                })
            },
        );
        match row {
            Ok(fp) => Ok(Some(fp)),
            Err(DbError::NoRows) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// The client fingerprint recorded with exchange `id` (blocking store read), for engines
    /// outside the Repeater that present it.
    #[cfg(feature = "browser-fingerprint")]
    pub fn fingerprint_of(
        &self,
        id: &str,
    ) -> crate::error::Result<Option<kage_engine::ClientFingerprint>> {
        self.exchange_fingerprint(id)
    }

    /// The TLS / HTTP-2 / QUIC / HTTP-3 fingerprint summary recorded with exchange `id`.
    pub fn exchange_fingerprint_summary(
        &self,
        id: &str,
    ) -> crate::error::Result<Option<FingerprintSummary>> {
        use crate::store::sqlite_pool::{DbError, row_string};
        if id.is_empty() {
            return Ok(None);
        }
        self.flush();
        let row = self.db.query_row(
            "SELECT f.ja4,f.akamai,f.quic_ja4,f.quic_spec FROM exchanges e JOIN client_fingerprints f ON f.id=e.fp_id WHERE e.id=?",
            rusqlite::params![id],
            |r| {
                Ok(FingerprintSummary {
                    ja4: row_string(r, 0)?,
                    akamai: row_string(r, 1)?,
                    quic_ja4: row_string(r, 2)?,
                    h3_settings: h3_settings_text(&row_string(r, 3)?),
                })
            },
        );
        match row {
            Ok(s) => Ok(Some(s)),
            Err(DbError::NoRows) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// The client fingerprint recorded with exchange `id`, read on the blocking pool; `None`
    /// when there is none or the read failed (logged).
    #[cfg(feature = "browser-fingerprint")]
    pub(crate) async fn load_fingerprint(self: &Arc<Self>, id: &str) -> Option<StoredClientFp> {
        if id.is_empty() {
            return None;
        }
        let t = Arc::clone(self);
        let id = id.to_owned();
        match tokio::task::spawn_blocking(move || t.exchange_fingerprint(&id)).await {
            Ok(Ok(fp)) => fp,
            Ok(Err(err)) => {
                tracing::warn!(err = %err, "[traffic] loading the parent fingerprint failed");
                None
            }
            Err(err) => {
                tracing::warn!(err = %err, "[traffic] loading the parent fingerprint failed");
                None
            }
        }
    }

    #[cfg(not(feature = "browser-fingerprint"))]
    #[allow(clippy::unused_async)]
    pub(crate) async fn load_fingerprint(self: &Arc<Self>, _id: &str) -> Option<StoredClientFp> {
        None
    }

    /// The transport of `req` and, for fingerprint mode, the parent's fingerprint.
    // Without the feature the fingerprint type is uninhabited.
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(unreachable_code))]
    async fn resolve_mode(
        self: &Arc<Self>,
        req: &ReplayRequest,
    ) -> Result<(ReplayMode, Option<StoredClientFp>), ReplayError> {
        if req.apply_rules {
            return Ok((ReplayMode::Proxy, None));
        }
        let https = req.url.trim().to_ascii_lowercase().starts_with("https://");
        let profile = match (&req.profile, req.mode) {
            (Some(id), ReplayMode::Fingerprint | ReplayMode::Auto) if https => {
                Some(profile_fp(id)?)
            }
            _ => None,
        };
        if matches!(req.mode, ReplayMode::Proxy | ReplayMode::Raw) {
            return Ok((req.mode, None));
        }
        let fp = match profile {
            Some(fp) => Some(fp),
            None if https => self.load_fingerprint(&req.parent_id).await,
            None => None,
        };
        match (fp, req.mode) {
            (Some(fp), _) => Ok((ReplayMode::Fingerprint, Some(fp))),
            (None, ReplayMode::Auto) => {
                // HTTPS auto replay without a captured fingerprint presents the stealth browser
                // profile only when stealth and fingerprint mirroring are on and the request is
                // structured; raw requests stay byte-faithful.
                #[cfg(feature = "browser-fingerprint")]
                if use_stealth_fallback(
                    https,
                    req.stealth.unwrap_or(self.stealth),
                    kage_engine::fingerprint_mirroring(),
                    req.raw.is_some(),
                ) && let Ok(fp) = profile_fp(kage_engine::stealth::PROFILE_ID)
                {
                    return Ok((ReplayMode::Fingerprint, Some(fp)));
                }
                Ok((ReplayMode::Raw, None))
            }
            (None, _) => Err(ReplayError::FingerprintUnavailable {
                exchange_id: req.parent_id.clone(),
            }),
        }
    }

    /// Sends `req` straight to the target (no proxy, no rules) and records the exchange.
    async fn send_direct(
        self: &Arc<Self>,
        req: ReplayRequest,
        mode: ReplayMode,
        fp: Option<StoredClientFp>,
        written: Option<Arc<MaskedRequest>>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<ReplayResult, ReplayError> {
        let limits = self.replay_limits();
        let target: Uri = req
            .url
            .trim()
            .parse()
            .map_err(|source| InvalidReplay::InvalidUri { source })?;
        let scheme = target.scheme_str().unwrap_or("").to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(InvalidReplay::NotHttp.into());
        }
        let authority = uri_host_port(&target).to_owned();
        if authority.is_empty() || uri_hostname(&target).is_empty() {
            return Err(InvalidReplay::NoHost.into());
        }
        if target.authority().is_some_and(|a| a.as_str().contains('@')) {
            return Err(InvalidReplay::UserInfo.into());
        }
        let wire = build_wire_request(&req, &target, &authority, limits.body)?;
        if let Some(check) = &req.wire_check {
            check(&scheme, &authority, &wire.bytes)
                .map_err(|reason| ReplayError::Blocked { reason })?;
        }
        if !req.tag.is_empty()
            && let Some((start, fields, _)) = kage_wire::http1::split_message(&wire.bytes)
        {
            let mut headers = kage_engine::Headers::new();
            for (name, value) in fields {
                headers.add(&String::from_utf8_lossy(name), value.to_vec());
            }
            // Where the connection goes, and what an absolute request line asks a proxy there for.
            // Behind a `/` a `://` is data. Servers read past tabs and several spaces.
            let start = String::from_utf8_lossy(start);
            let words = start
                .split(|c: char| c <= ' ')
                .filter(|word| !word.is_empty());
            let asked: Vec<&str> = words.skip(1).collect();
            let path = asked
                .first()
                .filter(|path| path.starts_with('/'))
                .unwrap_or(&"/");
            let body = &wire.bytes[wire.head_end..];
            let there = format!("{scheme}://{authority}{path}");
            self.guard_direct(&req.tag, &wire.method, there, &headers, body)?;
            for absolute in asked
                .iter()
                .filter(|word| !word.starts_with('/') && word.contains("://"))
            {
                self.guard_direct(
                    &req.tag,
                    &wire.method,
                    (*absolute).to_owned(),
                    &headers,
                    body,
                )?;
            }
        }
        let fail = |source: ReplayFailure| ReplayError::Failed {
            method: wire.method.clone(),
            target: target.to_string(),
            source,
        };
        let wire_fail = |e: kage_wire::WireError| match e {
            kage_wire::WireError::Timeout => fail(ReplayFailure::Timeout),
            other => fail(ReplayFailure::Wire(other.to_string())),
        };
        let ep = kage_wire::Endpoint::parse(&format!("{scheme}://{authority}")).map_err(|e| {
            InvalidReplay::RawRequest {
                reason: e.to_string(),
            }
        })?;
        let budget = match deadline {
            Some(d) => match d.checked_duration_since(tokio::time::Instant::now()) {
                Some(rem) if !rem.is_zero() => rem,
                _ => return Err(fail(ReplayFailure::Timeout)),
            },
            None => DIRECT_TIMEOUT,
        };
        let start = Instant::now();
        let tls_target = ep.target();
        let upstream = self.upstream_for(&tls_target);
        let policy = self.upstream_tls();
        let remaining = || {
            budget
                .saturating_sub(start.elapsed())
                .max(Duration::from_millis(1))
        };
        let body = &wire.bytes[wire.head_end..];
        req.reached(ReplayStage::Connecting);
        let mut sent_fp = stored_fp(fp.as_ref(), req.http_version == Some(ReplayHttp::Http3));
        if req.http_version == Some(ReplayHttp::Http3) {
            if scheme != "https" {
                return Err(InvalidReplay::Http3NeedsHttps.into());
            }
            let (mut fields, _) = kage_wire::h1_to_h2_fields(&wire.bytes, &scheme, &authority)
                .map_err(|e| InvalidReplay::RawRequest {
                    reason: e.to_string(),
                })?;
            if req.raw.is_none() {
                normalize_multiplexed_fields(&mut fields);
            }
            let (outcome, ja4) = match &fp {
                Some(fp) => {
                    let socket = kage_engine::h3_socket(upstream.as_ref())
                        .map_err(|e| wire_fail(kage_wire::WireError::Dial(e.to_string())))?;
                    let addrs = tokio::time::timeout(
                        remaining(),
                        kage_wire::resolve_addrs(&ep, req.resolve.as_ref()),
                    )
                    .await
                    .map_err(|_| fail(ReplayFailure::Timeout))?
                    .map_err(wire_fail)?;
                    let host = uri_hostname(&target).to_owned();
                    // Dials and sends in one: counted as sent, which is the careful answer.
                    req.reached(ReplayStage::Sent);
                    let ((status, headers, data, truncated, decoded), ja4) = fp_h3_send(
                        addrs,
                        &host,
                        &tls_target,
                        fp,
                        &fields,
                        body,
                        &policy,
                        remaining(),
                        limits.response,
                        socket,
                    )
                    .await
                    .map_err(|e| fail(ReplayFailure::Wire(e)))?;
                    (
                        DirectOutcome::multiplexed(
                            ReplayHttp::Http3,
                            status,
                            headers,
                            data,
                            truncated,
                            decoded,
                        ),
                        ja4,
                    )
                }
                None => {
                    let conn = kage_wire::dial_quic(
                        &ep,
                        req.resolve.as_ref(),
                        upstream.as_ref(),
                        &policy,
                        budget.min(DIRECT_DIAL_TIMEOUT),
                    )
                    .await
                    .map_err(wire_fail)?;
                    req.reached(ReplayStage::Sent);
                    let r = kage_wire::send_h3(conn, &fields, body, remaining(), limits.response)
                        .await
                        .map_err(wire_fail)?;
                    (
                        DirectOutcome::multiplexed(
                            ReplayHttp::Http3,
                            r.status,
                            r.headers,
                            r.body,
                            r.truncated,
                            r.decoded,
                        ),
                        String::new(),
                    )
                }
            };
            if ja4.is_empty() {
                sent_fp = None;
            }
            return Ok(self
                .direct_result(
                    &req, &wire, &target, mode, start, outcome, ja4, sent_fp, written,
                )
                .await);
        }
        let io = kage_wire::dial(
            &ep,
            req.resolve.as_ref(),
            upstream.as_ref(),
            &policy,
            budget.min(DIRECT_DIAL_TIMEOUT),
        )
        .await
        .map_err(wire_fail)?;
        let host = uri_hostname(&target).to_owned();
        let want_h2 = req.http_version == Some(ReplayHttp::Http2);
        let mut ja4 = String::new();
        let (io, h2) = if scheme == "https" {
            let (io, alpn) = match &fp {
                // The mirroring stack presents no client certificate.
                Some(fp) if policy.client_cert(&tls_target).is_none() => {
                    ja4 = fp_ja4(fp);
                    // Raw requests default to HTTP/1.1 even with a captured fingerprint so
                    // verbatim bytes are never translated into HTTP/2 fields unless asked.
                    let tls_http = req
                        .http_version
                        .or_else(|| req.raw.is_some().then_some(ReplayHttp::Http1));
                    tokio::time::timeout(remaining(), fp_tls(io, fp, &host, &policy, tls_http))
                        .await
                        .map_err(|_| fail(ReplayFailure::Timeout))?
                        .map_err(|e| fail(ReplayFailure::Wire(e)))?
                }
                _ => {
                    // Without the mirrored hello (none, or a client certificate is needed) the
                    // exchange records no fingerprint.
                    sent_fp = None;
                    let alpn: &[&[u8]] = if want_h2 { &[b"h2"] } else { &[b"http/1.1"] };
                    tokio::time::timeout(
                        remaining(),
                        kage_wire::tls_with_policy(
                            io,
                            &host,
                            &tls_target,
                            alpn,
                            &policy,
                            remaining(),
                        ),
                    )
                    .await
                    .map_err(|_| fail(ReplayFailure::Timeout))?
                    .map_err(wire_fail)?
                }
            };
            (io, alpn.as_deref() == Some(b"h2"))
        } else {
            // Plain http: HTTP/2 only with prior knowledge, when asked.
            (io, want_h2 && fp.is_none())
        };

        req.reached(ReplayStage::Sent);
        let outcome = if h2 {
            let (mut fields, _) = kage_wire::h1_to_h2_fields(&wire.bytes, &scheme, &authority)
                .map_err(|e| InvalidReplay::RawRequest {
                    reason: e.to_string(),
                })?;
            if req.raw.is_none() {
                normalize_multiplexed_fields(&mut fields);
            }
            let (status, headers, data, truncated, decoded) = match &fp {
                Some(fp) => fp_h2_send(io, fp, &fields, body, remaining(), limits.response)
                    .await
                    .map_err(|e| fail(ReplayFailure::Wire(e)))?,
                None => {
                    let r = kage_wire::send_h2(io, &fields, body, remaining(), limits.response)
                        .await
                        .map_err(wire_fail)?;
                    (r.status, r.headers, r.body, r.truncated, r.decoded)
                }
            };
            DirectOutcome::multiplexed(ReplayHttp::Http2, status, headers, data, truncated, decoded)
        } else {
            let head_request = wire.method.eq_ignore_ascii_case("HEAD");
            let r = kage_wire::send_h1(io, &wire.bytes, head_request, remaining(), limits.response)
                .await
                .map_err(wire_fail)?;
            DirectOutcome {
                status: r.status,
                headers: r.headers,
                body: r.body,
                raw: r.raw,
                truncated: r.truncated,
                http: ReplayHttp::Http1,
                decoded: r.decoded,
            }
        };
        Ok(self
            .direct_result(
                &req, &wire, &target, mode, start, outcome, ja4, sent_fp, written,
            )
            .await)
    }

    /// Records a direct exchange and builds its result.
    #[allow(clippy::too_many_arguments)]
    async fn direct_result(
        self: &Arc<Self>,
        req: &ReplayRequest,
        wire: &WireRequest,
        target: &Uri,
        mode: ReplayMode,
        start: Instant,
        outcome: DirectOutcome,
        ja4: String,
        sent_fp: Option<StoredFp>,
        written: Option<Arc<MaskedRequest>>,
    ) -> ReplayResult {
        let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
        let exchange_id = self
            .record_direct(
                req,
                wire,
                target,
                &outcome,
                sent_fp,
                written,
                duration_ms.saturating_mul(1000),
            )
            .await;
        ReplayResult {
            status: i32::from(outcome.status),
            headers: outcome
                .headers
                .iter()
                .map(|(n, v)| ReplayHeader {
                    name: n.clone(),
                    value: v.clone(),
                })
                .collect(),
            raw: kage_charset::decode_message(&outcome.raw),
            duration_ms,
            truncated: outcome.truncated,
            recorded: !exchange_id.is_empty(),
            body: outcome.body,
            exchange_id,
            mode_used: mode,
            http_version: outcome.http,
            ja4,
            raw_bytes: outcome.raw,
            put_back: Vec::new(),
            received: Vec::new(),
            secrets: Secrets::default(),
        }
    }

    /// Records a direct replay on the blocking pool; returns its id, or `""` when recording
    /// failed (logged).
    #[allow(clippy::too_many_arguments)]
    async fn record_direct(
        self: &Arc<Self>,
        req: &ReplayRequest,
        wire: &WireRequest,
        target: &Uri,
        outcome: &DirectOutcome,
        sent_fp: Option<StoredFp>,
        written: Option<Arc<MaskedRequest>>,
        wait_us: i64,
    ) -> String {
        let (status, resp_headers, resp_body) = (outcome.status, &outcome.headers, &outcome.body);
        let head = &wire.bytes[..wire.head_end];
        let request_headers = kage_wire::http1::split_message(&wire.bytes)
            .map(|(_, fields, _)| {
                fields
                    .into_iter()
                    .map(|(n, v)| {
                        (
                            String::from_utf8_lossy(n).into_owned(),
                            String::from_utf8_lossy(v).into_owned(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut head_text = String::from_utf8_lossy(head.strip_suffix(b"\r\n").unwrap_or(head))
            .replace("\r\n", "\n");
        let proto = match outcome.http {
            ReplayHttp::Http2 => "HTTP/2",
            ReplayHttp::Http3 => "HTTP/3",
            ReplayHttp::Http1 => "",
        };
        if !proto.is_empty() {
            // History shows the protocol actually spoken on the start line.
            set_start_line_proto(&mut head_text, proto);
        }
        let origin = if req.origin.is_empty() {
            crate::origin::REPEATER.to_owned()
        } else {
            req.origin.clone()
        };
        // A corrupt body is kept encoded, so its Content-Encoding stays with it.
        let decoded_ce = outcome.decoded;
        let exchange = crate::RawExchange {
            release: None,
            method: wire.method.clone(),
            url: target.to_string(),
            status: i32::from(status),
            request_headers,
            request_body: wire.bytes[wire.head_end..].to_vec(),
            // Strip `Content-Encoding` only when the body was actually decoded; always strip
            // hop-by-hop `Transfer-Encoding`.
            response_headers: resp_headers
                .iter()
                .filter(|(n, _)| {
                    !n.eq_ignore_ascii_case("transfer-encoding")
                        && !(decoded_ce && n.eq_ignore_ascii_case("content-encoding"))
                })
                .cloned()
                .collect(),
            response_body: resp_body.clone(),
            origin,
            tag: req.tag.clone(),
            parent_id: req.parent_id.clone(),
            request_head_raw: Some(head_text),
            proto: proto.to_owned(),
            wait_us: Some(wait_us),
            written,
            known: req.known.clone(),
        };
        let t = Arc::clone(self);
        match tokio::task::spawn_blocking(move || t.record_raw_with_fp(exchange, sent_fp)).await {
            Ok(Ok(id)) => id,
            Ok(Err(err)) => {
                tracing::warn!(err = %err, "[traffic] failed to record a direct replay");
                String::new()
            }
            Err(err) => {
                tracing::warn!(err = %err, "[traffic] failed to record a direct replay");
                String::new()
            }
        }
    }
}

/// Rewrites the request-line version token of `head_text` to `ver` (e.g. `HTTP/2` or `HTTP/3`):
/// replaces the trailing version token on >=3-token lines, or appends ` {ver}` on 2-token lines
/// so the request target is never overwritten.
fn set_start_line_proto(head_text: &mut String, ver: &str) {
    let line_end = head_text.find('\n').unwrap_or(head_text.len());
    let line = &head_text[..line_end];
    let trimmed_end = line.trim_end_matches(' ').len();
    let trimmed = &line[..trimmed_end];
    let lead = trimmed.len() - trimmed.trim_start_matches(' ').len();
    let core = &trimmed[lead..];
    let mut gaps = core
        .match_indices(' ')
        .filter(|(i, _)| *i > 0 && core.as_bytes()[*i - 1] != b' ');
    let Some((_sp1, _)) = gaps.next() else {
        return;
    };
    if let Some((sp2, _)) = gaps.next() {
        let last_sp = core.rfind(' ').unwrap_or(sp2);
        if last_sp > sp2
            && core[last_sp + 1..]
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case("HTTP/"))
        {
            head_text.replace_range(lead + last_sp + 1..line_end, ver);
        } else if last_sp == sp2 {
            let tok_start = lead + sp2 + core[sp2..].find(|c: char| c != ' ').unwrap_or(1);
            head_text.replace_range(tok_start..line_end, ver);
        } else {
            head_text.replace_range(trimmed_end..line_end, &format!(" {ver}"));
        }
    } else {
        head_text.replace_range(trimmed_end..line_end, &format!(" {ver}"));
    }
}

/// The bytes a direct replay sends: `req.raw` as given, or a request built from the method,
/// URL, headers (in order, names as given) and body.
fn build_wire_request(
    req: &ReplayRequest,
    target: &Uri,
    authority: &str,
    max_body: usize,
) -> Result<WireRequest, ReplayError> {
    let raw_err = |reason: &str| InvalidReplay::RawRequest {
        reason: reason.to_owned(),
    };
    if let Some(raw) = &req.raw {
        if raw.len() > max_body + 64 * 1024 {
            return Err(ReplayError::BodyTooLarge {
                len: raw.len(),
                limit: max_body,
            });
        }
        let (start, _, head_end) = kage_wire::http1::split_message(raw)
            .ok_or_else(|| raw_err("no blank line ends the request head"))?;
        let method = start
            .split(|&b| b == b' ')
            .next()
            .map(|m| String::from_utf8_lossy(m).into_owned())
            .unwrap_or_default();
        if method.is_empty() || method.eq_ignore_ascii_case("CONNECT") {
            return Err(InvalidReplay::MissingMethod.into());
        }
        return Ok(WireRequest {
            method,
            bytes: raw.clone(),
            head_end,
        });
    }
    let method = req.method.trim();
    if method.is_empty() || method.eq_ignore_ascii_case("CONNECT") {
        return Err(InvalidReplay::MissingMethod.into());
    }
    if !valid_header_name(method) {
        return Err(InvalidReplay::InvalidMethod {
            method: method.to_owned(),
        }
        .into());
    }
    if req.body.len() > max_body {
        return Err(ReplayError::BodyTooLarge {
            len: req.body.len(),
            limit: max_body,
        });
    }
    if req.headers.len() > MAX_REPLAY_HEADERS {
        return Err(InvalidReplay::TooManyHeaders {
            count: req.headers.len(),
        }
        .into());
    }
    for h in &req.headers {
        if !valid_header_name(&h.name) {
            return Err(InvalidReplay::InvalidHeaderName {
                name: h.name.clone(),
            }
            .into());
        }
        if h.value.contains(['\r', '\n', '\0']) {
            return Err(InvalidReplay::HeaderLineBreak {
                name: h.name.clone(),
            }
            .into());
        }
    }
    let raw_path = target.path_and_query().map_or("/", |p| p.as_str());
    let path = if raw_path.starts_with('?') {
        format!("/{raw_path}")
    } else {
        raw_path.to_owned()
    };
    let mut head = format!("{method} {path} HTTP/1.1\r\n");
    let is = |h: &ReplayHeader, name: &str| h.name.eq_ignore_ascii_case(name);
    match req.headers.iter().find(|h| is(h, "host")) {
        Some(h) => {
            let _ = write!(head, "{}: {}\r\n", h.name, h.value);
        }
        None => {
            let _ = write!(head, "Host: {authority}\r\n");
        }
    }
    let mut host_written = false;
    for h in &req.headers {
        if is(h, "host") && !host_written {
            host_written = true;
            continue;
        }
        let _ = write!(head, "{}: {}\r\n", h.name, h.value);
    }
    let framed = req
        .headers
        .iter()
        .any(|h| is(h, "content-length") || is(h, "transfer-encoding"));
    if !framed
        && (!req.body.is_empty()
            || method.eq_ignore_ascii_case("POST")
            || method.eq_ignore_ascii_case("PUT")
            || method.eq_ignore_ascii_case("PATCH"))
    {
        let _ = write!(head, "Content-Length: {}\r\n", req.body.len());
    }
    head.push_str("\r\n");
    let head_end = head.len();
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(&req.body);
    Ok(WireRequest {
        method: method.to_owned(),
        bytes,
        head_end,
    })
}

/// Normalizes structured (non-raw) HTTP/2 and HTTP/3 request headers per RFC 9113 §8.2 /
/// RFC 9114 §4.2: lowercase field names and drop connection-specific headers.
fn normalize_multiplexed_fields(fields: &mut Vec<(Vec<u8>, Vec<u8>)>) {
    fields.retain_mut(|(name, value)| {
        name.make_ascii_lowercase();
        match name.as_slice() {
            b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding"
            | b"upgrade" => false,
            b"te" => value.eq_ignore_ascii_case(b"trailers"),
            _ => true,
        }
    });
}

/// Whether an HTTPS `auto` replay without a captured fingerprint falls back to the
/// embedded stealth browser profile instead of sending a raw request.
#[cfg(any(feature = "browser-fingerprint", test))]
fn use_stealth_fallback(https: bool, stealth: bool, mirroring: bool, has_raw: bool) -> bool {
    https && stealth && mirroring && !has_raw
}

/// The fingerprint of browser profile `id`.
#[cfg(feature = "browser-fingerprint")]
pub(crate) fn profile_fp(id: &str) -> Result<StoredClientFp, ReplayError> {
    kage_engine::profile_fingerprint(id)
        .ok_or_else(|| InvalidReplay::UnknownProfile { id: id.to_owned() }.into())
}

#[cfg(not(feature = "browser-fingerprint"))]
pub(crate) fn profile_fp(_id: &str) -> Result<StoredClientFp, ReplayError> {
    Err(InvalidReplay::ProfileNeedsFingerprint.into())
}

/// Sends a translated request over HTTP/3 with `fp`'s QUIC fingerprint; also returns the QUIC
/// JA4 presented.
#[cfg(feature = "browser-fingerprint")]
#[allow(clippy::too_many_arguments)]
async fn fp_h3_send(
    addrs: Vec<std::net::SocketAddr>,
    host: &str,
    target: &str,
    fp: &StoredClientFp,
    fields: &[(Vec<u8>, Vec<u8>)],
    body: &[u8],
    policy: &kage_engine::UpstreamTlsPolicy,
    timeout: Duration,
    max_response: usize,
    socket: Option<kage_engine::SocketFactory>,
) -> Result<(H2Outcome, String), String> {
    let req = fields_request(fields, body)?;
    let (parts, data, truncated, ja4) = kage_engine::fingerprinted_h3_send(
        fp,
        addrs,
        host,
        target,
        req,
        max_response,
        policy,
        timeout,
        socket,
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok((decode_parts(&parts, data, truncated, max_response), ja4))
}

#[cfg(not(feature = "browser-fingerprint"))]
#[allow(clippy::too_many_arguments)]
async fn fp_h3_send(
    _addrs: Vec<std::net::SocketAddr>,
    _host: &str,
    _target: &str,
    fp: &StoredClientFp,
    _fields: &[(Vec<u8>, Vec<u8>)],
    _body: &[u8],
    _policy: &kage_engine::UpstreamTlsPolicy,
    _timeout: Duration,
    _max_response: usize,
    _socket: Option<kage_engine::SocketFactory>,
) -> Result<(H2Outcome, String), String> {
    match *fp {}
}

/// An `http::Request` from HTTP/2-style fields (pseudo-headers first) and a body.
#[cfg(feature = "browser-fingerprint")]
fn fields_request(
    fields: &[(Vec<u8>, Vec<u8>)],
    body: &[u8],
) -> Result<http::Request<bytes::Bytes>, String> {
    let field = |name: &[u8]| {
        fields
            .iter()
            .find(|(n, _)| n.as_slice() == name)
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_default()
    };
    let scheme = field(b":scheme");
    let authority = field(b":authority");
    let path = field(b":path");
    let uri = if path == "*" {
        http::Uri::from_static("*")
    } else {
        http::Uri::builder()
            .scheme(scheme.as_str())
            .authority(authority.as_str())
            .path_and_query(if path.is_empty() { "/" } else { path.as_str() })
            .build()
            .map_err(|e| format!("request uri: {e}"))?
    };
    let mut b = http::Request::builder()
        .method(field(b":method").as_str())
        .uri(uri);
    if path == "*" && !authority.is_empty() {
        b = b.header(http::header::HOST, authority);
    }
    for (n, v) in fields.iter().filter(|(n, _)| !n.starts_with(b":")) {
        b = b.header(n.as_slice(), v.as_slice());
    }
    b.body(bytes::Bytes::copy_from_slice(body))
        .map_err(|e| format!("request: {e}"))
}

/// `data` with a single gzip/deflate/br/zstd `Content-Encoding` undone, capped at
/// `max` either way (a body read under the larger compressed-wire cap that
/// did not decode is cut too), whether the cap cut it, and whether a coding was removed.
fn decode_replay_body(
    status: u16,
    headers: &[(String, String)],
    data: Vec<u8>,
    max: usize,
) -> (Vec<u8>, bool, bool) {
    let mut head = format!("HTTP/1.1 {status}\r\n").into_bytes();
    for (n, v) in headers {
        head.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
    }
    head.extend_from_slice(b"\r\n");
    let (mut body, dec_trunc, decoded) = kage_wire::http1::decode_body_checked(&head, data, max);
    let cut = body.len() > max;
    body.truncate(max);
    (body, dec_trunc || cut, decoded)
}

/// Status, fields and decoded body of a fingerprinted multiplexed response.
#[cfg(feature = "browser-fingerprint")]
fn decode_parts(
    parts: &http::response::Parts,
    data: Vec<u8>,
    mut truncated: bool,
    max: usize,
) -> H2Outcome {
    let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .map(|(n, v)| {
            (
                n.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let (data, dec_trunc, decoded) = decode_replay_body(parts.status.as_u16(), &headers, data, max);
    truncated |= dec_trunc;
    (parts.status.as_u16(), headers, data, truncated, decoded)
}

/// The stored form of the fingerprint a direct replay is sent with (over HTTP/3 the one
/// QUIC actually presents), linked to its record.
#[cfg(feature = "browser-fingerprint")]
fn stored_fp(fp: Option<&StoredClientFp>, h3: bool) -> Option<StoredFp> {
    let fp = fp?;
    let sent = if h3 {
        kage_engine::h3_fingerprint(fp)?
    } else {
        fp.clone()
    };
    Some(StoredFp::from(sent))
}

#[cfg(not(feature = "browser-fingerprint"))]
fn stored_fp(fp: Option<&StoredClientFp>, _h3: bool) -> Option<StoredFp> {
    fp.map(|fp| match *fp {})
}

#[cfg(feature = "browser-fingerprint")]
fn fp_ja4(fp: &StoredClientFp) -> String {
    fp.ja4.clone()
}

#[cfg(not(feature = "browser-fingerprint"))]
fn fp_ja4(fp: &StoredClientFp) -> String {
    match *fp {}
}

/// The mirrored TLS hello of `fp`, its ALPN narrowed to an explicit `http` version.
#[cfg(feature = "browser-fingerprint")]
async fn fp_tls(
    io: kage_engine::BoxUpstreamIo,
    fp: &StoredClientFp,
    host: &str,
    policy: &kage_engine::UpstreamTlsPolicy,
    http: Option<ReplayHttp>,
) -> Result<(kage_engine::BoxUpstreamIo, Option<Vec<u8>>), String> {
    match http {
        Some(ReplayHttp::Http1) => {
            kage_engine::connect_fingerprinted_tls_h1(io, fp, host, policy).await
        }
        Some(ReplayHttp::Http2) => {
            kage_engine::connect_fingerprinted_tls_h2(io, fp, host, policy).await
        }
        Some(ReplayHttp::Http3) | None => {
            kage_engine::connect_fingerprinted_tls(io, fp, host, policy).await
        }
    }
    .map_err(|e| e.to_string())
}

/// [`fp_tls`] offering only `http/1.1` (a WebSocket upgrade).
#[cfg(feature = "browser-fingerprint")]
pub(crate) async fn fp_tls_h1(
    io: kage_engine::BoxUpstreamIo,
    fp: &StoredClientFp,
    host: &str,
    policy: &kage_engine::UpstreamTlsPolicy,
) -> Result<(kage_engine::BoxUpstreamIo, Option<Vec<u8>>), String> {
    kage_engine::connect_fingerprinted_tls_h1(io, fp, host, policy)
        .await
        .map_err(|e| e.to_string())
}

#[cfg(not(feature = "browser-fingerprint"))]
#[allow(clippy::unused_async)]
pub(crate) async fn fp_tls_h1(
    _io: kage_engine::BoxUpstreamIo,
    fp: &StoredClientFp,
    _host: &str,
    _policy: &kage_engine::UpstreamTlsPolicy,
) -> Result<(kage_engine::BoxUpstreamIo, Option<Vec<u8>>), String> {
    match *fp {}
}

#[cfg(not(feature = "browser-fingerprint"))]
async fn fp_tls(
    _io: kage_engine::BoxUpstreamIo,
    fp: &StoredClientFp,
    _host: &str,
    _policy: &kage_engine::UpstreamTlsPolicy,
    _http: Option<ReplayHttp>,
) -> Result<(kage_engine::BoxUpstreamIo, Option<Vec<u8>>), String> {
    match *fp {}
}

/// Status, headers, body, truncation and content decoding of a fingerprinted multiplexed send.
type H2Outcome = (u16, Vec<(String, String)>, Vec<u8>, bool, bool);

#[cfg(feature = "browser-fingerprint")]
async fn fp_h2_send(
    io: kage_engine::BoxUpstreamIo,
    fp: &StoredClientFp,
    fields: &[(Vec<u8>, Vec<u8>)],
    body: &[u8],
    timeout: Duration,
    max_response: usize,
) -> Result<H2Outcome, String> {
    let req = fields_request(fields, body)?;
    let (parts, data, truncated) = tokio::time::timeout(
        timeout,
        kage_engine::fingerprinted_h2_send(io, fp, req, max_response),
    )
    .await
    .map_err(|_| "context deadline exceeded".to_owned())?
    .map_err(|e| e.to_string())?;
    Ok(decode_parts(&parts, data, truncated, max_response))
}

#[cfg(not(feature = "browser-fingerprint"))]
async fn fp_h2_send(
    _io: kage_engine::BoxUpstreamIo,
    fp: &StoredClientFp,
    _fields: &[(Vec<u8>, Vec<u8>)],
    _body: &[u8],
    _timeout: Duration,
    _max_response: usize,
) -> Result<H2Outcome, String> {
    match *fp {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_undecoded_body_read_under_the_compressed_cap_is_cut_to_the_replay_cap() {
        for coding in ["identity", "x-unknown", "gzip"] {
            let headers = vec![("Content-Encoding".to_owned(), coding.to_owned())];
            let (body, truncated, _) = decode_replay_body(
                200,
                &headers,
                vec![b'a'; DEFAULT_MAX_REPLAY_RESPONSE * 3],
                DEFAULT_MAX_REPLAY_RESPONSE,
            );
            assert!(
                body.len() <= DEFAULT_MAX_REPLAY_RESPONSE,
                "{coding}: {}",
                body.len()
            );
            assert!(truncated, "{coding}");
        }
    }

    #[test]
    fn set_start_line_proto_handles_2_3_and_space_target_lines() {
        let mut h = "GET /v1 HTTP/1.1\nHost: a.test\n".to_owned();
        set_start_line_proto(&mut h, "HTTP/2");
        assert_eq!(h, "GET /v1 HTTP/2\nHost: a.test\n");

        // 2-token raw start line must append version instead of clobbering target.
        let mut h2 = "GET /v1\nHost: a.test\n".to_owned();
        set_start_line_proto(&mut h2, "HTTP/3");
        assert_eq!(h2, "GET /v1 HTTP/3\nHost: a.test\n");

        // Target containing spaces followed by version replaces only the trailing version.
        let mut h3 = "GET /a b HTTP/1.1\nHost: a.test\n".to_owned();
        set_start_line_proto(&mut h3, "HTTP/2");
        assert_eq!(h3, "GET /a b HTTP/2\nHost: a.test\n");
    }

    #[tokio::test]
    async fn record_direct_records_h2_h3_proto_and_emits_event() {
        let dir = std::env::temp_dir().join(format!(
            "kage-direct-proto-{}-{}",
            std::process::id(),
            crate::store::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let mut evs = tr.subscribe();

        let target: Uri = "https://a.test/path".parse().expect("uri");
        let req = ReplayRequest {
            method: "GET".into(),
            url: target.to_string(),
            ..ReplayRequest::default()
        };

        // Direct HTTP/2 replay built from HTTP/1.1 wire bytes must record HTTP/2.
        let raw_h2 = b"GET /path HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec();
        let wire_h2 = WireRequest {
            method: "GET".into(),
            head_end: raw_h2.len(),
            bytes: raw_h2,
        };
        let out_h2 = DirectOutcome::multiplexed(
            ReplayHttp::Http2,
            200,
            vec![("content-type".into(), "text/plain".into())],
            b"ok".to_vec(),
            false,
            false,
        );
        let id_h2 = tr
            .record_direct(&req, &wire_h2, &target, &out_h2, None, None, 0)
            .await;
        assert!(!id_h2.is_empty());
        let parts_h2 = tr.exchange_parts(&id_h2).expect("parts h2");
        assert_eq!(parts_h2.meta.proto, "HTTP/2");
        assert!(
            parts_h2.req_head.starts_with("GET /path HTTP/2\n"),
            "{}",
            parts_h2.req_head
        );
        let ev_h2 = evs.try_recv().expect("ev h2");
        assert_eq!(ev_h2.id, id_h2);
        assert_eq!(ev_h2.proto, "HTTP/2");

        // 2-token raw HTTP/3 start line must preserve `/path` and append `HTTP/3`.
        let raw_h3 = b"GET /path\r\nHost: a.test\r\n\r\n".to_vec();
        let wire_h3 = WireRequest {
            method: "GET".into(),
            head_end: raw_h3.len(),
            bytes: raw_h3,
        };
        let out_h3 = DirectOutcome::multiplexed(
            ReplayHttp::Http3,
            200,
            vec![],
            b"ok".to_vec(),
            false,
            false,
        );
        let id_h3 = tr
            .record_direct(&req, &wire_h3, &target, &out_h3, None, None, 0)
            .await;
        let parts_h3 = tr.exchange_parts(&id_h3).expect("parts h3");
        assert_eq!(parts_h3.meta.proto, "HTTP/3");
        assert!(
            parts_h3.req_head.starts_with("GET /path HTTP/3\n"),
            "{}",
            parts_h3.req_head
        );
        let ev_h3 = evs.try_recv().expect("ev h3");
        assert_eq!(ev_h3.id, id_h3);
        assert_eq!(ev_h3.proto, "HTTP/3");

        // Dropped replay_tx resolves recorded_replay_id immediately (no 2s polling stall).
        let (tx, rx) = tokio::sync::oneshot::channel();
        drop(tx);
        let t0 = Instant::now();
        let empty = tr.recorded_replay_id(Some(rx)).await;
        assert!(empty.is_empty());
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "dropped replay_tx must return immediately"
        );

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn use_stealth_fallback_requires_https_stealth_mirroring_and_structured_request() {
        assert!(use_stealth_fallback(true, true, true, false));
        assert!(!use_stealth_fallback(true, true, true, true));
        assert!(!use_stealth_fallback(true, false, true, true));
        assert!(!use_stealth_fallback(true, false, true, false));
        assert!(!use_stealth_fallback(true, true, false, false));
        assert!(!use_stealth_fallback(false, true, true, false));
    }

    #[cfg(feature = "browser-fingerprint")]
    #[tokio::test]
    async fn resolve_mode_gates_stealth_fallback_and_keeps_raw_requests_raw() {
        let stamp = format!("{}-{}", std::process::id(), crate::store::unix_now());
        let stealth_dir = std::env::temp_dir().join(format!("kage-stealth-on-{stamp}"));
        let plain_dir = std::env::temp_dir().join(format!("kage-stealth-off-{stamp}"));
        let _ = std::fs::remove_dir_all(&stealth_dir);
        let _ = std::fs::remove_dir_all(&plain_dir);

        let mut stealth_opts = crate::TrafficOptions::new("");
        stealth_opts.stealth = true;
        let tr_stealth = Traffic::open(&stealth_dir, stealth_opts).expect("open stealth");
        let tr_plain = Traffic::open(&plain_dir, crate::TrafficOptions::new("")).expect("open");
        assert!(tr_stealth.stealth);
        assert!(!tr_plain.stealth);

        let structured_https = ReplayRequest {
            mode: ReplayMode::Auto,
            method: "GET".into(),
            url: "https://a.test/".into(),
            ..ReplayRequest::default()
        };
        let raw_https = ReplayRequest {
            raw: Some(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec()),
            ..structured_https.clone()
        };
        let structured_http = ReplayRequest {
            url: "http://a.test/".into(),
            ..structured_https.clone()
        };

        let with_stealth = |stealth: bool| ReplayRequest {
            stealth: Some(stealth),
            ..structured_https.clone()
        };
        let (asked_on, asked_off) = (with_stealth(true), with_stealth(false));

        for (label, tr, req) in [
            ("stealth on, not asked", &tr_stealth, &structured_https),
            ("stealth on, asked on", &tr_stealth, &asked_on),
            ("stealth off, asked on", &tr_plain, &asked_on),
        ] {
            let (mode, fp) = tr.resolve_mode(req).await.expect(label);
            if kage_engine::fingerprint_mirroring() {
                assert_eq!(mode, ReplayMode::Fingerprint, "{label}");
                assert!(fp.is_some(), "{label}: expected the chrome stealth profile");
            } else {
                assert_eq!(mode, ReplayMode::Raw, "{label}");
                assert!(fp.is_none(), "{label}");
            }
        }

        // A profile the caller names is sent whatever the request says about stealth.
        let profiled = ReplayRequest {
            profile: Some(kage_engine::stealth::PROFILE_ID.to_owned()),
            ..asked_off.clone()
        };
        let (mode, fp) = tr_stealth.resolve_mode(&profiled).await.expect("profile");
        assert_eq!(mode, ReplayMode::Fingerprint);
        assert!(fp.is_some(), "stealth off dropped the named profile");

        for (label, tr, req) in [
            ("stealth on, asked off", &tr_stealth, &asked_off),
            ("stealth off structured https", &tr_plain, &structured_https),
            ("stealth on raw https", &tr_stealth, &raw_https),
            ("stealth off raw https", &tr_plain, &raw_https),
            ("stealth on structured http", &tr_stealth, &structured_http),
        ] {
            let (mode, fp) = tr.resolve_mode(req).await.expect(label);
            assert_eq!(mode, ReplayMode::Raw, "{label}");
            assert!(fp.is_none(), "{label}");
        }

        tr_stealth.close().expect("close stealth");
        tr_plain.close().expect("close plain");
        let _ = std::fs::remove_dir_all(&stealth_dir);
        let _ = std::fs::remove_dir_all(&plain_dir);
    }
}

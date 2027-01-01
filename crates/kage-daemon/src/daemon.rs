//! The daemon state and its run loop.

use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::Duration;

use kage_proxy::{CancellationToken, Socks5Config, Traffic, TrafficOptions};
use kage_rpc::paths::{DaemonPaths, Record};
use kage_rpc::{RpcError, exit};
use kage_script::Registry;
use kage_script::engine::Engine;
use kage_view::spans::{self, Span};
use memchr::memmem;
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::UnixListenerStream;
use tracing::{info, warn};

use crate::events::EventBus;
use crate::lifecycle;
use crate::scope::ScopeMgr;
use crate::service::Service;
use crate::sessions::{OpenReq, Session, Sessions};
use crate::util::now;

/// Shortest vault value masked in output (shorter ones would mask common text).
const MIN_MASKED: usize = 6;
/// Most derived secrets the vault keeps.
const MAX_DERIVED_SECRETS: usize = 4096;

/// How `kaged` runs.
pub struct DaemonOptions {
    pub data: PathBuf,
    /// Spawned by `kage`; exits when idle.
    pub managed: bool,
    pub idle_exit: Duration,
    pub lease_ttl: Duration,
    pub listeners: ListenerOptions,
    /// `--control-tcp`: also serve the API on this loopback address (gRPC-Web + bearer token).
    pub control_tcp: Option<std::net::SocketAddr>,
    /// Browser origins allowed to call the control port.
    pub control_origins: Vec<String>,
    /// `--hook-rpc`: the helper tamper hooks reach with `local_rpc`.
    pub hook_rpc: Option<kage_hook::LocalRpc>,
    /// `--pkcs11-module`: PKCS#11 modules net.cert_add may load (DR-6).
    pub pkcs11_modules: Vec<PathBuf>,
}

/// When HTTP/1 and HTTP/2 client requests go upstream over HTTP/3.
#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
pub enum UpstreamH3Opt {
    #[default]
    Off,
    AltSvc,
    Force,
}

/// Listener flags (the same as the old `kage proxy`).
#[derive(Default)]
pub struct ListenerOptions {
    pub listen: Option<String>,
    pub upstream: Option<String>,
    pub socks5: Option<String>,
    pub socks5_udp: bool,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub transparent: Option<String>,
    #[cfg(target_os = "linux")]
    pub transparent_udp: Option<String>,
    pub upstream_h3: UpstreamH3Opt,
    pub quic_reverse: Option<String>,
    /// `LISTEN=URL` reverse HTTP(S) listeners.
    pub reverse: Vec<String>,
    /// `LISTEN=HOST:PORT` TCP reverse listeners.
    pub tcp_reverse: Vec<String>,
    /// `NAME[=CIDR]` TUN mode.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub tun: Option<String>,
    /// `LISTEN[=UPSTREAM]` DNS mode.
    pub dns: Option<String>,
    pub wireguard: Option<String>,
    pub wireguard_endpoint: Option<String>,
}

/// Call context of registry functions: the daemon, the calling session and whether the call
/// comes from a script (whose `Secret` values never print) or from `Call` (whose results
/// print, so vault values stay masked unless revealed).
#[derive(Clone)]
pub(crate) struct Cx {
    pub d: Arc<Daemon>,
    pub s: Arc<Session>,
    pub exec: bool,
    /// The persona a job sends as (active scan), used when a call names none.
    pub persona: Option<Arc<str>>,
    /// The job this call runs for: its requests wait while it is paused.
    pub job: Option<Arc<crate::jobs::JobCtl>>,
    /// Send rate of the job this call runs for (None: `pacer.rps`).
    pub rps: Option<f64>,
    /// Confidence threshold of an active scan job (persisted on OAST probes for blind hits).
    pub scan_threshold: Option<kage_scan::Confidence>,
    /// The browser profile an active scan job traces DOM checks in (`--browser`).
    pub browser: Option<Arc<str>>,
    /// Collects the requests sent while set (one scan check run).
    pub sent: Option<Arc<std::sync::Mutex<SentLog>>>,
}

/// Requests one active-scan check run sent (Dashboard › Audit items): the first
/// [`SENT_CAP`] recorded ones and the count of all.
#[derive(Default)]
pub(crate) struct SentLog {
    pub items: Vec<serde_json::Value>,
    pub total: u64,
}

pub(crate) const SENT_CAP: usize = 100;

/// In-flight 2Captcha solve reservations (total and per-session).
#[allow(dead_code)] // Used by fns/captcha.rs in Stage 6.2.
#[derive(Default)]
pub(crate) struct CaptchaInFlight {
    pub total: i64,
    pub by_session: std::collections::HashMap<String, i64>,
}

/// Everything `kaged` owns.
pub struct Daemon {
    pub(crate) traffic: Arc<Traffic>,
    pub(crate) paths: DaemonPaths,
    pub(crate) managed: bool,
    pub(crate) started_at: i64,
    pub(crate) sessions: Sessions,
    pub(crate) events: EventBus,
    pub(crate) scope: ScopeMgr,
    pub(crate) engine: Engine<Cx>,
    /// Unix second of the last proxied exchange.
    pub(crate) last_traffic: AtomicI64,
    /// Execs in flight.
    pub(crate) execs: AtomicUsize,
    pub(crate) shutdown: CancellationToken,
    pub(crate) idle_exit: Duration,
    /// Spilled exec outputs (`kage://out/<n>`).
    pub(crate) out_seq: AtomicI64,
    /// The protocol advertised in `Hello` (`KAGED_PROTOCOL_OVERRIDE` exercises clients' skew
    /// policy in tests; the served API does not change).
    pub(crate) protocol: u32,
    pub(crate) vault: Arc<kage_vault::Vault>,
    pub(crate) state: Arc<crate::state::StateDb>,
    pub(crate) config: Arc<crate::config::ConfigFile>,
    pub(crate) oast: crate::oast::Oast,
    /// Per-session intercept configs; their union is installed on the proxy.
    pub(crate) icpt: std::sync::Mutex<std::collections::BTreeMap<String, crate::fns::icpt::Owner>>,
    /// Run-time errors of rewrite rules, kept across rule reloads.
    pub(crate) rewrite_errors: crate::fns::rewrite::RuleErrors,
    /// Serializes rewrite/hook snapshot reloads so the last install is the newest read.
    pub(crate) rewrite_reload: std::sync::Mutex<()>,
    /// Live Rhai filters over recorded traffic (`tap.*`).
    pub(crate) taps: crate::fns::tap::Taps,
    /// WebSockets `ws.open` opened (exchange id) and the session that opened each.
    pub(crate) ws_owned: std::sync::Mutex<std::collections::HashMap<String, String>>,
    pub(crate) jobs: crate::jobs::Jobs,
    pub(crate) pacer: crate::pacer::Pacer,
    /// Resource pools (`[pools]`), synced from kage.toml.
    pub(crate) pools: crate::pools::Pools,
    pub(crate) passive: crate::fns::issues::Passive,
    /// The browser engine (created on first use) and the running profiles.
    pub(crate) browser: tokio::sync::OnceCell<kage_browser::Engine>,
    /// Held while a browser profile starts (`browser.max_running` and the map stay exact).
    pub(crate) browser_start: tokio::sync::Mutex<()>,
    pub(crate) browsers:
        std::sync::Mutex<std::collections::HashMap<String, Arc<kage_browser::Running>>>,
    /// Login recordings in progress, by profile (`browser.record_*`).
    pub(crate) recordings:
        std::sync::Mutex<std::collections::HashMap<String, crate::fns::browser_login::Recording>>,
    /// The bound `--control-tcp` address.
    pub(crate) control: std::sync::Mutex<Option<std::net::SocketAddr>>,
    /// Vault values to mask in outputs: (vault mask generation, loaded at, table); reloaded on
    /// a vault write, and every 2 s for writes by another process.
    pub(crate) masks: std::sync::Mutex<(u64, std::time::Instant, MaskTable)>,
    /// Canonical paths of the `--pkcs11-module` modules (DR-6).
    pub(crate) pkcs11_modules: Vec<PathBuf>,
    /// kaged's `--upstream`, used while `net.upstream` is empty.
    pub(crate) cli_upstream: Option<String>,
    /// Running listeners beside the proxy (`listen.*`).
    pub(crate) listeners: tokio::sync::Mutex<Vec<crate::fns::listen::Listener>>,
    /// The number of the next `listen.add` id (`l1`, `l2`…).
    pub(crate) next_listener: std::sync::atomic::AtomicU64,
    /// Serializes `[net]` read-modify-apply-save.
    pub(crate) net_lock: std::sync::Mutex<()>,
    /// Serializes `[scan]` policy read-modify-apply-save.
    pub(crate) scan_lock: std::sync::Mutex<()>,
    /// Serializes backup creation and retention pruning.
    pub(crate) backup_lock: std::sync::Mutex<()>,
    /// Reserved in-flight 2Captcha solves counted against daily/session caps.
    pub(crate) captcha_inflight: std::sync::Mutex<CaptchaInFlight>,
    /// Idempotency keys of calls in flight (`session\0key\0fn`).
    pub(crate) idem_inflight: std::sync::Mutex<std::collections::HashSet<String>>,
}

/// `(plaintext, mask)` pairs, longest plaintext first.
pub(crate) type MaskTable = Arc<Vec<(String, String)>>;

/// Replaces every plaintext of `pairs` in each string and object key of `v`. Working on the
/// decoded value means JSON escaping (`\"`, `\n`, `\u…`) cannot hide a value from the mask.
pub(crate) fn mask_json(v: &mut serde_json::Value, pairs: &[(String, String)]) {
    use serde_json::Value;
    match v {
        Value::String(s) => {
            if let Some(m) = mask_plain(s, pairs) {
                *s = m;
            }
        }
        Value::Array(items) => {
            for x in items {
                mask_json(x, pairs);
            }
        }
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (k, mut x) in old {
                mask_json(&mut x, pairs);
                map.insert(mask_plain(&k, pairs).unwrap_or(k), x);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Replaces every plaintext (plain, JSON-escaped, or URL-encoded) of `pairs` in each string
/// and object key of `v`, preserving valid JSON structure.
pub(crate) fn mask_json_with_url(v: &mut serde_json::Value, pairs: &[(String, String)]) {
    use serde_json::Value;
    match v {
        Value::String(s) => {
            let m = mask_text_with_url(s, pairs);
            if m != *s {
                *s = m;
            }
        }
        Value::Array(items) => {
            for x in items {
                mask_json_with_url(x, pairs);
            }
        }
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (k, mut x) in old {
                mask_json_with_url(&mut x, pairs);
                map.insert(mask_text_with_url(&k, pairs), x);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// `s` with every plaintext replaced, or `None` when nothing matched.
fn mask_plain(s: &str, pairs: &[(String, String)]) -> Option<String> {
    spans::replace(s, spelled_in(s.as_bytes(), pairs), memmem::find)
}

/// WHATWG URL query percent-encode set (`CONTROLS` plus space, `"`, `#`, `<`, `>`).
const QUERY_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>');

/// WHATWG URL path percent-encode set (`QUERY_ENCODE_SET` plus `?`, `` ` ``, `{`, `}`).
const PATH_ENCODE_SET: &percent_encoding::AsciiSet =
    &QUERY_ENCODE_SET.add(b'?').add(b'`').add(b'{').add(b'}');

/// What JavaScript's `encodeURIComponent` encodes.
const COMPONENT_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

/// Percent-encoded spellings of `plain` when encoding changes it (uppercase `%XX`, lowercase
/// `%xx`, form `+` for spaces, plus URL path/query percent-encoded forms), longest first.
pub(crate) fn url_encoded_variants(plain: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |v: String| {
        if v != plain && !out.contains(&v) {
            out.push(v);
        }
    };
    let form: String = url::form_urlencoded::byte_serialize(plain.as_bytes()).collect();
    if form != plain {
        let form_lo = lowercase_percent(&form);
        let pct = form.replace('+', "%20");
        let pct_lo = lowercase_percent(&pct);
        for v in [form, form_lo, pct, pct_lo] {
            push(v);
        }
    }
    for set in [PATH_ENCODE_SET, QUERY_ENCODE_SET] {
        let enc = percent_encoding::utf8_percent_encode(plain, set).to_string();
        if enc != plain {
            let lo = lowercase_percent(&enc);
            push(enc);
            push(lo);
        }
    }
    out.sort_by_key(|v| std::cmp::Reverse(v.len()));
    out
}

fn lowercase_percent(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            out.push('%');
            out.push(char::from(b[i + 1].to_ascii_lowercase()));
            out.push(char::from(b[i + 2].to_ascii_lowercase()));
            i += 3;
        } else {
            let ch = s[i..].chars().next().unwrap_or_default();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// The longest run of `plain` that all its [`spellings`] hold as it is.
fn unescaped_run(plain: &str) -> &str {
    plain
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .max_by_key(|run| run.len())
        .unwrap_or_default()
}

/// How traffic spells `plain`: as it is, escaped in JSON (some write `/` as `\/`) and
/// percent-encoded. None is shorter than `plain`.
fn spellings(plain: &str) -> Vec<Cow<'_, str>> {
    let mut out = vec![Cow::Borrowed(plain)];
    if unescaped_run(plain).len() == plain.len() {
        return out;
    }
    let json = json_escaped(plain);
    if plain.contains('/') {
        let slashes = json.as_deref().unwrap_or(plain).replace('/', r"\/");
        out.push(Cow::Owned(slashes));
    }
    out.extend(json.map(Cow::Owned));
    out.extend(url_encoded_variants(plain).into_iter().map(Cow::Owned));
    out.push(percent_encoding::utf8_percent_encode(plain, COMPONENT_ENCODE_SET).into());
    out
}

/// The [`spellings`] of the values of `pairs` that `text` may hold, each with its mask.
fn spelled_in<'p>(
    text: &'p [u8],
    pairs: &'p [(String, String)],
) -> impl Iterator<Item = (Cow<'p, str>, &'p str)> {
    pairs
        .iter()
        // One search rules out every spelling of a value, and few values stand in a text.
        .filter(move |(plain, _)| {
            plain.len() <= text.len()
                && memmem::find(text, unescaped_run(plain).as_bytes()).is_some()
        })
        .flat_map(|(plain, masked)| spellings(plain).into_iter().map(move |s| (s, &**masked)))
}

/// `text` with every plaintext of `pairs` replaced, in any of its [`spellings`].
pub(crate) fn mask_text(text: &str, pairs: &[(String, String)]) -> String {
    mask_plain(text, pairs).unwrap_or_else(|| text.to_owned())
}

/// `text` with every plaintext of `pairs` replaced, in any of its [`spellings`] and in its
/// WHATWG URL-normalized forms (ASCII-lowercased hosts and `\` → `/` paths).
pub(crate) fn mask_text_with_url(text: &str, pairs: &[(String, String)]) -> String {
    let mut needles: Vec<(String, &str)> = Vec::new();
    for (plain, masked) in pairs {
        let m = masked.as_str();
        needles.extend(spellings(plain).into_iter().map(|s| (s.into_owned(), m)));
        let slash = plain.replace('\\', "/");
        let mut spellings = vec![
            plain.clone(),
            plain.to_ascii_lowercase(),
            slash.to_ascii_lowercase(),
            slash,
        ];
        spellings.sort_unstable();
        spellings.dedup();
        for spelling in spellings {
            let encoded = url_encoded_variants(&spelling);
            needles.extend(encoded.into_iter().map(|e| (e, m)));
            needles.push((spelling, m));
        }
    }
    // Of two plaintexts with a form in common, the first one's mask stays.
    needles.sort_by(|a, b| a.0.cmp(&b.0));
    needles.dedup_by(|a, b| a.0 == b.0);
    spans::replace(text, needles, memmem::find).unwrap_or_else(|| text.to_owned())
}

/// The `[lo, hi)` window of `ext` with every masked value replaced by its mask, found in all
/// of `ext` first: a window cutting a value in part masks that part too, so paging a body in
/// small ranges cannot rebuild a value piece by piece. `ext` must extend the window on both
/// sides by [`mask_margin`] where the body allows.
pub(crate) fn mask_window(ext: &[u8], lo: usize, hi: usize, pairs: &[(String, String)]) -> Vec<u8> {
    let hi = hi.min(ext.len());
    let lo = lo.min(hi);
    let mut hits = Vec::new();
    for (form, tag) in spelled_in(ext, pairs) {
        for r in spans::find(ext, form.as_bytes(), memmem::find, |_| true) {
            if r.end > lo && r.start < hi {
                hits.push(Span {
                    start: r.start,
                    end: r.end,
                    tag,
                });
            }
        }
    }
    let mut out = Vec::with_capacity(hi - lo);
    let mut cur = lo;
    for s in spans::join(hits) {
        if s.start > cur {
            out.extend_from_slice(&ext[cur..s.start]);
        }
        out.extend_from_slice(s.tag.as_bytes());
        cur = s.end.min(hi);
    }
    out.extend_from_slice(&ext[cur..hi]);
    out
}

/// `b` with every masked value replaced by its mask, byte-wise (any encoding).
pub(crate) fn mask_bytes(b: &[u8], pairs: &[(String, String)]) -> Vec<u8> {
    mask_window(b, 0, b.len(), pairs)
}

/// How far a window read must extend on each side for [`mask_window`] to see every value
/// that overlaps it.
pub(crate) fn mask_margin(pairs: &[(String, String)]) -> usize {
    pairs
        .iter()
        .flat_map(|(plain, _)| spellings(plain))
        .map(|s| s.len())
        .max()
        .unwrap_or(1)
        .saturating_sub(1)
}

/// The JSON-escaped form of `plain` (no quotes) when it differs from `plain`.
pub(crate) fn json_escaped(plain: &str) -> Option<String> {
    let escaped = serde_json::to_string(plain).ok()?;
    let escaped = escaped.strip_prefix('"')?.strip_suffix('"')?;
    (!escaped.is_empty() && escaped != plain).then(|| escaped.to_owned())
}

impl Daemon {
    pub(crate) fn registry(&self) -> &Arc<Registry<Cx>> {
        self.engine.registry()
    }

    /// The live session `r` names, or one opened implicitly with key `r`.
    pub(crate) fn session_for(&self, r: &str) -> Result<Arc<Session>, RpcError> {
        if r.trim().is_empty() {
            return Err(RpcError::new("usage", "no session", exit::USAGE)
                .with_hint("pass --session, set KAGE_SESSION, or run under omp (PI_SESSION_ID)"));
        }
        let (s, created) = self
            .sessions
            .open(OpenReq {
                key: r.trim().to_owned(),
                reuse: true,
                ..OpenReq::default()
            })
            .map_err(|e| RpcError::new("usage", e, exit::USAGE))?;
        if created {
            // A failed record leaves a missing row, which budget_spend refuses.
            if let Err(e) = crate::fns::http::budget_record(self, &s) {
                warn!(
                    "[kaged] session {} budget not recorded: {}",
                    s.handle(),
                    e.message
                );
            }
            self.events.emit(
                "session",
                &s.id,
                &format!("{} opened key={} tag={}", s.handle(), s.key, s.tag),
                json!({"handle": s.handle(), "tag": s.tag}),
            );
        }
        Ok(s)
    }

    /// Lines naming the work that keeps the daemon busy.
    pub(crate) fn active_work(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .sessions
            .live()
            .iter()
            .map(|s| format!("lease {} key={}", s.handle(), s.key))
            .collect();
        let held = self.traffic.intercept().held_len();
        if held > 0 {
            out.push(format!("intercept {held} held item(s)"));
        }
        let execs = self.execs.load(Ordering::Relaxed);
        if execs > 0 {
            out.push(format!("exec {execs} running"));
        }
        for j in self.jobs.active() {
            out.push(format!("job kage://job/{j} running"));
        }
        for (name, r) in self
            .browsers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            if r.alive() {
                out.push(format!("browser profile {name} running pid={}", r.pid));
            }
        }
        out
    }

    /// Whether a managed daemon may exit.
    fn idle(&self) -> bool {
        self.sessions.live().is_empty()
            && self.traffic.intercept().held_len() == 0
            && self.execs.load(Ordering::Relaxed) == 0
            && self.jobs.running().is_empty()
            // A paused job waits for job.resume, even across restarts.
            && self.state.count("SELECT COUNT(*) FROM jobs WHERE state='paused'") == 0
            && self
                .browsers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .all(|r| !r.alive())
            && idle_elapsed_reached(
                now(),
                self.last_traffic.load(Ordering::Relaxed),
                self.idle_exit,
            )
    }

    /// Every `(plaintext, mask)` to hide from `s`: the vault's values and the values `s` sent
    /// through placeholders, longest plaintext first.
    /// Keeps the plaintexts a script sent of its secrets (a hex or a composite of a vault value)
    /// in the vault as `derived` secrets: masked for every session, across restarts, sealed
    /// with the vault. At most [`MAX_DERIVED_SECRETS`]; past that the send is refused rather
    /// than an older value forgotten.
    pub(crate) fn remember_derived(
        &self,
        pairs: &[(String, String)],
    ) -> Result<(), kage_script::CallError> {
        use kage_script::CallError;
        use sha2::Digest as _;
        let known = self.mask_pairs_vault();
        // A composite holding a vault value as is ("Bearer " + token, a login body) is masked
        // where the value sits already: only transforms (a hex, a base64) need keeping.
        let mut fresh: Vec<&String> = pairs
            .iter()
            .map(|(plain, _)| plain)
            .filter(|p| p.len() >= MIN_MASKED && mask_text(p, &known) == **p)
            .collect();
        fresh.dedup();
        if fresh.is_empty() {
            return Ok(());
        }
        for plain in fresh {
            let label = hex::encode(&sha2::Sha256::digest(plain.as_bytes())[..12]);
            let kept = self
                .vault
                .derived_put(&label, plain.as_bytes(), MAX_DERIVED_SECRETS)
                .map_err(|e| CallError::runtime(format!("remember a sent secret: {e}")))?;
            if !kept {
                return Err(CallError::usage(format!(
                    "the vault keeps {MAX_DERIVED_SECRETS} values derived from secrets already: send vault values themselves (or placeholders), or forget them (secret.forget_derived)"
                )));
            }
        }
        Ok(())
    }

    /// The vault's mask table (cached; see [`Self::mask_pairs`]).
    pub(crate) fn mask_pairs_vault(&self) -> Arc<Vec<(String, String)>> {
        let mut g = self.masks.lock().unwrap_or_else(|e| e.into_inner());
        let generation = self.vault.mask_generation();
        if g.0 != generation || g.1.elapsed() > Duration::from_secs(2) {
            // The vault is small; a short-lived cache keeps every output cheap.
            g.2 = Arc::new(self.vault.mask_table(MIN_MASKED).unwrap_or_default());
            g.0 = generation;
            g.1 = std::time::Instant::now();
        }
        Arc::clone(&g.2)
    }

    pub(crate) fn mask_pairs(&self, s: &Session) -> Vec<(String, String)> {
        let table = self.mask_pairs_vault();
        let mut pairs: Vec<(String, String)> = table.iter().cloned().collect();
        pairs.extend(
            s.masked
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .cloned(),
        );
        pairs.retain(|(plain, _)| !plain.is_empty());
        pairs.sort_by_key(|p| std::cmp::Reverse(p.0.len()));
        pairs
    }

    /// Mask pairs for a `Watch` stream bound to `session_ref`: `None` only when `session_ref`
    /// resolves to a live, unexpired, writable session with `vault.reveal=always`.
    pub(crate) fn watch_mask_pairs(&self, session_ref: &str) -> Option<Vec<(String, String)>> {
        if !session_ref.is_empty()
            && let Some(s) = self.sessions.resolve(session_ref)
            && s.expires_at() > now()
        {
            if !s.ro && s.reveal_always() {
                return None;
            }
            return Some(self.mask_pairs(&s));
        }
        Some((*self.mask_pairs_vault()).clone())
    }

    /// Masks any vault secret (plain, JSON-escaped, or URL-encoded) in `e.message` and
    /// `e.hint`, unless `s` reveals (`vault.reveal=always`).
    pub(crate) fn mask_error(
        &self,
        s: &Session,
        mut e: kage_script::CallError,
    ) -> kage_script::CallError {
        if s.reveal_always() {
            return e;
        }
        let pairs = self.mask_pairs(s);
        if pairs.is_empty() {
            return e;
        }
        e.message = mask_text_with_url(&e.message, &pairs);
        if !e.hint.is_empty() {
            e.hint = mask_text_with_url(&e.hint, &pairs);
        }
        e
    }

    /// Masks every vault value in `v`, whatever the session's reveal setting.
    pub(crate) fn mask_value(&self, s: &Session, v: &mut serde_json::Value) {
        mask_json(v, &self.mask_pairs(s));
    }

    /// `v` with every vault value (and every value `s` sent through a placeholder) replaced by
    /// its mask, unless the session reveals (`vault.reveal=always`).
    pub(crate) fn mask_output(&self, s: &Session, mut v: serde_json::Value) -> serde_json::Value {
        if !s.reveal_always() {
            self.mask_value(s, &mut v);
        }
        v
    }

    pub(crate) fn hello(&self) -> kage_rpc::v0::HelloResp {
        kage_rpc::v0::HelloResp {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol: self.protocol,
            pid: std::process::id(),
            mode: if self.managed { "managed" } else { "user" }.to_owned(),
            data_dir: self.paths.data.display().to_string(),
            proxy_addr: self.traffic.proxy_addr(),
            active_work: self.active_work(),
            started_at: self.started_at,
            ca_cert: self.traffic.ca_cert_path().display().to_string(),
        }
    }

    /// Closes a session: its held items are forwarded and its Rhai state dropped.
    pub(crate) fn close_session(&self, s: &Session) {
        // Releases the items this session held (others' holds stay).
        crate::fns::icpt::forget(self, &s.id);
        self.taps.forget(&s.id);
        crate::fns::ws::close_owned(self, &s.id);
    }
}

/// The pf rules that send this Mac's web traffic (and, on `en0`, other devices') to the
/// transparent listener `bound`; kaged's own connections are exempt by uid.
#[cfg(target_os = "macos")]
pub(crate) fn pf_hint(bound: &str) -> String {
    let port = bound.rsplit(':').next().unwrap_or(bound);
    let uid = nix::unistd::geteuid();
    format!(
        "pf (macOS): load the redirect, then enable pf:\n  sudo pfctl -a com.apple/kage -f - <<'EOF'\n  rdr pass on lo0 inet proto tcp from any to any port {{80, 443}} -> 127.0.0.1 port {port}\n  pass out route-to (lo0 127.0.0.1) inet proto tcp from any to any port {{80, 443}} user != {uid} keep state\n  EOF\n  sudo pfctl -E\nother devices through this Mac: rdr pass on en0 inet proto tcp to any port {{80, 443}} -> 127.0.0.1 port {port}"
    )
}

fn start_err(what: &str, e: impl std::fmt::Display) -> RpcError {
    RpcError::new("start", format!("{what}: {e}"), exit::RUNTIME)
}

/// A listener [`start_one`] started.
pub(crate) struct Started {
    pub bound: String,
    /// What the operator still has to do (pf rules for `transparent` on macOS, the device's
    /// config for `wireguard`).
    pub hint: Option<String>,
}

fn idle_elapsed_reached(now_secs: i64, last_traffic: i64, idle_exit: Duration) -> bool {
    u64::try_from(now_secs.saturating_sub(last_traffic)).is_ok_and(|e| e >= idle_exit.as_secs())
}

/// Whether a listener address binds loopback only (`127.0.0.0/8`, `::1`, `localhost`).
fn is_loopback_listen(addr: &str) -> bool {
    let addr = addr.trim();
    if addr.is_empty() {
        return true;
    }
    if let Ok(sa) = addr.parse::<std::net::SocketAddr>() {
        return match sa.ip() {
            std::net::IpAddr::V4(v4) => v4.is_loopback(),
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        };
    }
    let host = addr
        .rsplit_once(':')
        .map_or(addr, |(h, _)| h)
        .trim_matches(['[', ']']);
    host.eq_ignore_ascii_case("localhost")
}

/// Removes registry/socket files and signals shutdown if startup fails after binding the UDS.
struct UnpublishGuard {
    paths: DaemonPaths,
    shutdown: CancellationToken,
    armed: bool,
}

impl Drop for UnpublishGuard {
    fn drop(&mut self) {
        if self.armed {
            self.shutdown.cancel();
            lifecycle::unpublish(&self.paths);
        }
    }
}

/// Starts one listener of kind `c.kind` (see [`crate::fns::listen::KINDS`]).
pub(crate) async fn start_one(
    tr: &Arc<Traffic>,
    c: &crate::config::ListenerConfig,
) -> Result<Started, String> {
    let err = |what: &str, e: kage_proxy::Error| format!("{what}: {e}");
    let bound = match c.kind.as_str() {
        "socks5" => tr
            .start_socks5(Socks5Config {
                addr: c.listen.clone(),
                enable_udp: c.udp,
                allow_non_loopback: c.public,
                ..Socks5Config::default()
            })
            .await
            .map_err(|e| err("socks5", e))?,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        "transparent" => tr
            .start_transparent_tcp(kage_proxy::TransparentTcpConfig {
                addr: c.listen.clone(),
                ..kage_proxy::TransparentTcpConfig::default()
            })
            .await
            .map_err(|e| err("transparent", e))?,
        #[cfg(target_os = "linux")]
        "transparent_udp" => tr
            .start_transparent_udp(kage_proxy::TransparentUdpConfig {
                addr: c.listen.clone(),
                ..kage_proxy::TransparentUdpConfig::default()
            })
            .await
            .map_err(|e| err("transparent udp", e))?,
        "quic_reverse" => tr
            .start_quic_reverse(kage_proxy::QuicReverseConfig {
                listen: c.listen.clone(),
                target: c.target.clone(),
            })
            .await
            .map_err(|e| err("quic reverse", e))?,
        "reverse" => tr
            .start_reverse(&c.listen, &c.target)
            .await
            .map_err(|e| err("reverse", e))?,
        "tcp_reverse" => tr
            .start_tcp_reverse(kage_proxy::TcpReverseConfig {
                listen: c.listen.clone(),
                target: c.target.clone(),
                ..kage_proxy::TcpReverseConfig::default()
            })
            .await
            .map_err(|e| err("tcp reverse", e))?,
        "dns" => {
            let upstream = match c.upstream.trim() {
                "" => kage_proxy::system_dns_upstream(),
                u => u
                    .parse::<std::net::SocketAddr>()
                    .map_err(|e| format!("dns upstream {u:?}: {e}"))?,
            };
            tr.start_dns(kage_proxy::DnsConfig {
                listen: c.listen.clone(),
                upstream,
            })
            .await
            .map_err(|e| err("dns", e))?
        }
        "wireguard" => {
            // A device to connect with.
            let keys = tr.wireguard_status().map_err(|e| err("wireguard", e))?;
            if keys.peers.is_empty() {
                tr.add_wireguard_peer("device-1")
                    .map_err(|e| err("wireguard", e))?;
            }
            tr.start_wireguard(kage_proxy::WireGuardConfig {
                addr: c.listen.clone(),
                ..kage_proxy::WireGuardConfig::default()
            })
            .await
            .map_err(|e| err("wireguard", e))?
        }
        k => return Err(format!("{k} listeners are not supported on this system")),
    };
    let hint = match c.kind.as_str() {
        // macOS transparent listeners need pf rules the operator adds.
        #[cfg(target_os = "macos")]
        "transparent" => Some(pf_hint(&bound)),
        "wireguard" => Some(
            "Import a device's config in its WireGuard app: kage listen devices --reveal shows it"
                .to_owned(),
        ),
        _ => None,
    };
    Ok(Started { bound, hint })
}

/// The listener configs of kaged's flags, in start order; a flag missing its `=` is a usage
/// error.
fn cli_listeners(l: &ListenerOptions) -> Result<Vec<crate::config::ListenerConfig>, RpcError> {
    use crate::config::ListenerConfig;
    let at = |kind: &str, listen: &str| ListenerConfig {
        kind: kind.to_owned(),
        listen: listen.to_owned(),
        ..ListenerConfig::default()
    };
    fn pair<'a>(spec: &'a str, flag: &str, what: &str) -> Result<(&'a str, &'a str), RpcError> {
        spec.split_once('=').ok_or_else(|| {
            RpcError::new("usage", format!("{flag} takes LISTEN={what}"), exit::USAGE)
        })
    }
    let mut out = Vec::new();
    if let Some(addr) = &l.socks5 {
        out.push(ListenerConfig {
            udp: l.socks5_udp,
            public: !is_loopback_listen(addr),
            ..at("socks5", addr)
        });
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(addr) = &l.transparent {
        out.push(at("transparent", addr));
    }
    #[cfg(target_os = "linux")]
    if let Some(addr) = &l.transparent_udp {
        out.push(at("transparent_udp", addr));
    }
    if let Some(spec) = &l.quic_reverse {
        let (listen, url) = pair(spec, "--quic-reverse", "URL")?;
        out.push(ListenerConfig {
            target: url.to_owned(),
            ..at("quic_reverse", listen)
        });
    }
    for spec in &l.reverse {
        let (listen, url) = pair(spec, "--reverse", "URL")?;
        out.push(ListenerConfig {
            target: url.to_owned(),
            ..at("reverse", listen)
        });
    }
    for spec in &l.tcp_reverse {
        let (listen, target) = pair(spec, "--tcp-reverse", "HOST:PORT")?;
        out.push(ListenerConfig {
            target: target.to_owned(),
            ..at("tcp_reverse", listen)
        });
    }
    if let Some(spec) = &l.dns {
        let (listen, upstream) = spec.split_once('=').unwrap_or((spec.as_str(), ""));
        out.push(ListenerConfig {
            upstream: upstream.to_owned(),
            ..at("dns", listen)
        });
    }
    Ok(out)
}

/// Starts the listeners of kaged's flags; returns them as `source: "cli"` entries.
async fn start_listeners(
    tr: &Arc<Traffic>,
    l: &ListenerOptions,
) -> Result<Vec<crate::fns::listen::Listener>, RpcError> {
    let mut started = Vec::new();
    for (i, c) in cli_listeners(l)?.into_iter().enumerate() {
        let s = start_one(tr, &c)
            .await
            .map_err(|e| RpcError::new("start", e, exit::RUNTIME))?;
        let arrow = match c.kind.as_str() {
            "dns" => format!(
                " (udp+tcp) → {}",
                if c.upstream.is_empty() {
                    "system resolver"
                } else {
                    &c.upstream
                }
            ),
            _ if !c.target.is_empty() => format!(" → {}", c.target),
            _ => String::new(),
        };
        eprintln!("{} listening on {}{arrow}", c.kind, s.bound);
        if let Some(h) = &s.hint {
            eprintln!("{h}");
        }
        started.push(crate::fns::listen::Listener::new(
            format!("c{}", i + 1),
            &c,
            s,
            "cli",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(spec) = &l.tun {
        let (name, cidr) = spec.split_once('=').unwrap_or((spec.as_str(), ""));
        let mut cfg = kage_proxy::TunConfig {
            name: name.to_owned(),
            ..kage_proxy::TunConfig::default()
        };
        if !cidr.is_empty() {
            cidr.clone_into(&mut cfg.cidr);
        }
        let cidr = cfg.cidr.clone();
        let dev = tr.start_tun(cfg).await.map_err(|e| start_err("tun", e))?;
        eprintln!("TUN {dev} up ({cidr})");
        let euid = nix::unistd::geteuid();
        #[cfg(target_os = "linux")]
        eprintln!(
            "route a user's traffic: sudo ip route add default dev {dev} table 25447 && sudo ip rule add uidrange UID-UID lookup 25447 (never kaged's uid {euid})"
        );
        #[cfg(target_os = "macos")]
        eprintln!(
            "route a range: sudo route -n add -net <CIDR> -interface {dev} (kaged's own connections to it would loop; kaged runs as uid {euid})"
        );
    }
    if let Some(addr) = &l.wireguard {
        let c = crate::config::ListenerConfig {
            kind: "wireguard".to_owned(),
            listen: addr.clone(),
            target: l.wireguard_endpoint.clone().unwrap_or_default(),
            public: !is_loopback_listen(addr),
            ..crate::config::ListenerConfig::default()
        };
        let s = start_one(tr, &c)
            .await
            .map_err(|e| RpcError::new("start", e, exit::RUNTIME))?;
        eprintln!("WireGuard listening on {}", s.bound);
        let endpoint = wireguard_endpoint(l.wireguard_endpoint.as_deref(), &s.bound);
        let rule = "-".repeat(60);
        for peer in tr
            .wireguard_status()
            .map_err(|e| start_err("wireguard", e))?
            .peers
        {
            let name = &peer.peer.name;
            eprintln!("{rule}\nWireGuard peer {name}:\n");
            eprint!(
                "{}",
                tr.wireguard_client_config(name, &endpoint)
                    .map_err(|e| start_err("wireguard", e))?
            );
            eprintln!("{rule}");
        }
        let id = format!("c{}", started.len() + 1);
        started.push(crate::fns::listen::Listener::new(id, &c, s, "cli"));
    }
    Ok(started)
}

/// The `Endpoint` of the printed WireGuard configs: `flag` with the bound port added when it
/// names none, else the bound address itself.
pub(crate) fn wireguard_endpoint(flag: Option<&str>, bound: &str) -> String {
    let Some(host) = flag.map(str::trim).filter(|h| !h.is_empty()) else {
        return bound.to_owned();
    };
    let port = bound.rsplit_once(':').map_or("51820", |(_, p)| p);
    if host.parse::<std::net::SocketAddr>().is_ok() {
        return host.to_owned();
    }
    if let Ok(v6) = host.trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>() {
        return format!("[{v6}]:{port}");
    }
    match host.rsplit_once(':') {
        Some((_, p)) if p.parse::<u16>().is_ok() => host.to_owned(),
        _ => format!("{host}:{port}"),
    }
}

/// Runs `kaged` until shutdown (signal, `Shutdown` RPC, or idle exit when managed).
pub async fn run(opts: DaemonOptions) -> Result<(), RpcError> {
    let data = lifecycle::canonical_data(&opts.data)?;
    let paths = DaemonPaths::new(&data);
    paths
        .ensure_dirs()
        .map_err(|e| start_err("create registry dirs", e))?;
    let _lock = lifecycle::acquire(&paths)?;
    // Remove any stale kaged.json left behind by a crashed daemon so clients probing readiness
    // never mistake it for this starting instance.
    let _ = std::fs::remove_file(&paths.record);
    // Before any hook compiles: hook budgets read the call timeout.
    if let Some(rpc) = opts.hook_rpc {
        eprintln!(
            "KAGED-HOOK-RPC socket={} timeout={}s",
            rpc.socket.display(),
            rpc.timeout.as_secs()
        );
        if kage_hook::enable_local_rpc(rpc).is_err() {
            warn!("[kaged] local_rpc was already enabled in this process");
        }
    }
    let pkcs11_modules = crate::fns::net::pkcs11_allowlist(&opts.pkcs11_modules)
        .map_err(|e| start_err("--pkcs11-module", e))?;
    for m in &pkcs11_modules {
        eprintln!("KAGED-PKCS11 module={}", m.display());
    }
    let config = Arc::new(crate::config::ConfigFile::load(
        data.join("kage.toml"),
        kage_rpc::paths::user_config_dir().map(|d| d.join("config.toml")),
    ));
    let configured = config.get().proxy.listen;
    let (std_listener, listen_warning) = lifecycle::bind_proxy(
        &paths,
        opts.listeners.listen.as_deref(),
        Some(configured.as_str()).filter(|s| !s.is_empty()),
    )?;
    let local = std_listener
        .local_addr()
        .map_err(|e| start_err("proxy address", e))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| start_err("proxy listener", e))?;
    let listener = tokio::net::TcpListener::from_std(std_listener)
        .map_err(|e| start_err("proxy listener", e))?;

    let mut topts = TrafficOptions::new(local.to_string());
    topts.upstream_h3 = match opts.listeners.upstream_h3 {
        UpstreamH3Opt::Off => kage_engine::UpstreamH3::Off,
        UpstreamH3Opt::AltSvc => kage_engine::UpstreamH3::AltSvc,
        UpstreamH3Opt::Force => kage_engine::UpstreamH3::Force,
    };
    let ca = crate::ca::ensure().map_err(|e| start_err("CA", e))?;
    topts.ca_dir = Some(ca.dir);
    let traffic = Traffic::open(&data, topts).map_err(|e| start_err("open store", e))?;
    if let Some(up) = &opts.listeners.upstream {
        traffic
            .set_upstream_proxy(up)
            .map_err(|e| start_err("upstream", e))?;
    }

    let scope = ScopeMgr::load(data.join("scope.toml"), Arc::clone(&traffic));
    let events = EventBus::new(Arc::clone(&traffic));
    if let Some(w) = &listen_warning {
        warn!("[kaged] {w}");
        events.emit("net-warning", "", w, json!({"key": "proxy.listen"}));
    }
    let sessions = Sessions::load(paths.dir.join("sessions.json"), opts.lease_ttl);
    let registry = Arc::new(crate::fns::build());
    let vault = Arc::new(
        kage_vault::Vault::open(&data.join("_vault")).map_err(|e| start_err("open vault", e))?,
    );
    let state = Arc::new(
        crate::state::StateDb::open(&paths.dir.join("state.sqlite"))
            .map_err(|e| start_err("open state", e))?,
    );
    let oast = crate::oast::Oast::new(Arc::clone(&state), Arc::clone(&config), Arc::clone(&vault));
    let (passive, passive_warnings) = crate::fns::issues::Passive::load(&data, &config.get().scan);
    registry.guard(crate::fns::call_guard());
    registry.gate(crate::fns::call_gate());
    // What a script sends of its secrets is masked in what the session reads back.
    registry.on_secrets(std::sync::Arc::new(
        |cx: &Cx, pairs: &[(String, String)]| {
            if cx.s.ro {
                return Ok(());
            }
            cx.s.remember_secrets(pairs);
            cx.d.remember_derived(pairs)
        },
    ));
    registry.on_error(Arc::new(|cx: &Cx, e| cx.d.mask_error(&cx.s, e)));
    registry.observe(crate::fns::audit::observer());
    let engine = Engine::new(registry, tokio::runtime::Handle::current());
    let shutdown = CancellationToken::new();
    let d = Arc::new(Daemon {
        traffic: Arc::clone(&traffic),
        paths: paths.clone(),
        managed: opts.managed,
        started_at: now(),
        sessions,
        events,
        scope,
        engine,
        last_traffic: AtomicI64::new(now()),
        execs: AtomicUsize::new(0),
        shutdown: shutdown.clone(),
        idle_exit: opts.idle_exit,
        out_seq: AtomicI64::new(0),
        protocol: std::env::var("KAGED_PROTOCOL_OVERRIDE")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(kage_rpc::PROTOCOL),
        vault,
        state,
        config,
        oast,
        icpt: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        rewrite_errors: Arc::default(),
        rewrite_reload: std::sync::Mutex::new(()),
        taps: crate::fns::tap::Taps::default(),
        ws_owned: std::sync::Mutex::default(),
        jobs: crate::jobs::Jobs::default(),
        pacer: crate::pacer::Pacer::default(),
        pools: crate::pools::Pools::default(),
        passive,
        browser: tokio::sync::OnceCell::new(),
        browsers: std::sync::Mutex::new(std::collections::HashMap::new()),
        browser_start: tokio::sync::Mutex::new(()),
        recordings: crate::fns::browser_login::recordings(),
        control: std::sync::Mutex::new(None),
        idem_inflight: std::sync::Mutex::default(),
        pkcs11_modules,
        cli_upstream: opts.listeners.upstream.clone(),
        listeners: tokio::sync::Mutex::new(Vec::new()),
        next_listener: std::sync::atomic::AtomicU64::new(1),
        net_lock: std::sync::Mutex::new(()),
        scan_lock: std::sync::Mutex::new(()),
        backup_lock: std::sync::Mutex::new(()),
        captcha_inflight: std::sync::Mutex::default(),
        masks: std::sync::Mutex::new((
            u64::MAX,
            // Generation `u64::MAX` forces the first load; subtracting from `now` can underflow
            // the monotonic clock shortly after boot.
            std::time::Instant::now(),
            Arc::new(Vec::new()),
        )),
    });
    for w in passive_warnings {
        warn!("[kaged] passive scan: {w}");
    }
    d.pools.sync(&d.config.get().pools);
    // The tunnels and upstreams first: a listener must not send anything around them.
    crate::fns::net::apply_at_start(&d);
    *d.listeners.lock().await = start_listeners(&traffic, &opts.listeners).await?;
    crate::fns::listen::start_configured(&d).await;
    crate::fns::persona::restore(&d);
    crate::fns::icpt::install_hooks(&d);
    d.traffic
        .set_capture(d.config.get().proxy.capture.unwrap_or(true));
    d.traffic
        .set_replay_limits(crate::config::replay_limits(&d.config.get()));
    // Sessions restored from disk may predate their budget rows (an older kaged): record them
    // now, while their ancestors are still live, so their sends are not refused later.
    for s in d.sessions.live() {
        if let Err(e) = crate::fns::http::budget_record(&d, &s) {
            warn!(
                "[kaged] session {} budget not recorded: {}",
                s.handle(),
                e.message
            );
        }
    }
    match crate::fns::rewrite::reload(&d) {
        Ok((rules, hooks)) => {
            for (id, e) in rules {
                warn!("[kaged] rewrite rule {id} not loaded: {e}");
            }
            for (id, e) in hooks {
                warn!("[kaged] tamper hook {id} not loaded: {e}");
            }
        }
        Err(e) => warn!("[kaged] load rewrite rules and hooks: {}", e.message),
    }

    // The capture proxy.
    let serve = Arc::clone(&traffic);
    let proxy_task = tokio::spawn(async move {
        if let Err(e) = serve.serve_listener(listener).await {
            warn!(err = %e, "[kaged] proxy stopped");
        }
    });
    tokio::spawn(pump(Arc::clone(&d)));
    tokio::spawn(housekeeping(Arc::clone(&d)));
    tokio::spawn(assist_loop(Arc::clone(&d)));
    tokio::spawn(progress_loop(Arc::clone(&d)));
    tokio::spawn(signals(shutdown.clone()));

    // The control socket: same user only.
    let _ = std::fs::remove_file(&paths.socket);
    let uds = UnixListener::bind(&paths.socket).map_err(|e| start_err("bind control socket", e))?;
    let mut unpublish = UnpublishGuard {
        paths: paths.clone(),
        shutdown: d.shutdown.clone(),
        armed: true,
    };
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&paths.socket, std::fs::Permissions::from_mode(0o600));
    }
    let uid = kage_rpc::uds::current_uid();
    let incoming = UnixListenerStream::new(uds).filter(move |c| match c {
        Ok(s) => s.peer_cred().is_ok_and(|cred| cred.uid() == uid),
        Err(_) => true,
    });

    // Validate and bind --control-tcp before publishing kaged.json or printing KAGED-READY so a
    // startup error never leaks registry files or claims readiness.
    let control_bound = if let Some(addr) = opts.control_tcp {
        let token = crate::control::token(&paths.dir).map_err(|e| start_err("control token", e))?;
        let bound =
            crate::control::serve(Arc::clone(&d), addr, opts.control_origins.clone(), token)
                .await
                .map_err(|e| start_err("control listener", e))?;
        *d.control.lock().unwrap_or_else(|e| e.into_inner()) = Some(bound);
        Some(bound)
    } else {
        None
    };

    let rec = Record {
        pid: std::process::id(),
        socket: paths.socket.clone(),
        proxy_addr: traffic.proxy_addr(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol: kage_rpc::PROTOCOL,
        managed: opts.managed,
        started_at: d.started_at,
        data_dir: data.clone(),
    };
    lifecycle::publish(&paths, &rec).map_err(|e| start_err("publish registry record", e))?;
    info!(data = %data.display(), proxy = %rec.proxy_addr, "[kaged] ready");
    eprintln!(
        "KAGED-READY pid={} proxy={} data={}",
        rec.pid,
        rec.proxy_addr,
        data.display()
    );
    if let Some(bound) = control_bound {
        eprintln!(
            "KAGED-CONTROL addr={bound} token-file={}",
            paths.dir.join("control.token").display()
        );
    }

    let svc = Service::new(Arc::clone(&d));
    let res = tonic::transport::Server::builder()
        .add_service(kage_rpc::v0::bootstrap_server::BootstrapServer::new(
            svc.clone(),
        ))
        .add_service(
            kage_rpc::v1::kage_server::KageServer::new(svc)
                .max_decoding_message_size(kage_rpc::MAX_MESSAGE)
                .max_encoding_message_size(kage_rpc::MAX_MESSAGE),
        )
        .serve_with_incoming_shutdown(incoming, shutdown.clone().cancelled_owned());
    tokio::pin!(res);
    // Graceful shutdown waits for clients to hang up; long-lived ones (watchers, idle
    // channels) get two seconds.
    let grace = async {
        shutdown.cancelled().await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    };
    let res = tokio::select! {
        r = &mut res => r,
        () = grace => Ok(()),
    };

    // Background work ends with the daemon: jobs are cancelled and given time to flush cursors
    // and final rows before browsers and the traffic store close.
    let dones = d.jobs.cancel_all();
    if !dones.is_empty() {
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            futures_util::future::join_all(dones.into_iter().map(|mut rx| async move {
                let _ = rx.wait_for(|&v| v).await;
            })),
        )
        .await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(10), crate::fns::browser::stop_all(&d)).await;
    crate::fns::persona::persist_dirty(&d);
    lifecycle::unpublish(&paths);
    unpublish.armed = false;
    d.sessions.save();
    proxy_task.abort();
    let _ = traffic.close();
    res.map_err(|e| start_err("serve", e))
}

async fn signals(shutdown: CancellationToken) {
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            shutdown.cancel();
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    shutdown.cancel();
}

/// Exchange events: lease renewal by tag, idle tracking, coalesced batch lines and scope
/// first sights.
async fn pump(d: Arc<Daemon>) {
    let mut rx = d.traffic.subscribe();
    let mut ended = d.traffic.subscribe_stream_ends();
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    let mut batch_hosts: std::collections::BTreeMap<String, u64> = Default::default();
    let mut batch_n: u64 = 0;
    let mut last_batch = now();
    let mut dirty = false;
    let mut to_scan: Vec<String> = Vec::new();
    let mut to_tap: Vec<kage_proxy::ExchangeEvent> = Vec::new();
    // New rows pushed to `rows` watchers every 250 ms.
    let mut rows: Vec<Value> = Vec::new();
    let mut rows_overflow = false;
    let mut row_tick = tokio::time::interval(Duration::from_millis(250));
    loop {
        tokio::select! {
            () = d.shutdown.cancelled() => return,
            ev = rx.recv() => match ev {
                Ok(ev) => {
                    d.last_traffic.store(now(), Ordering::Relaxed);
                    if !ev.tag.is_empty() {
                        d.sessions.touch_tag(&ev.tag);
                    }
                    if to_scan.len() < 5000 && crate::fns::issues::scanned_live(&ev) {
                        to_scan.push(ev.id.clone());
                    }
                    if to_tap.len() < crate::fns::tap::MAX_PENDING && !d.taps.is_empty() {
                        to_tap.push(ev.clone());
                    }
                    if rows.len() < 5_000 {
                        rows.push(crate::fns::history::event_row(&ev));
                    } else {
                        rows_overflow = true;
                    }
                    // A highlight or note set while Intercept held it: stored like history.annotate.
                    if !ev.hl.is_empty() || !ev.note.is_empty() {
                        let d2 = Arc::clone(&d);
                        let x = crate::fns::history::Annotate {
                            ids: vec![ev.id.clone()],
                            hl: (!ev.hl.is_empty()).then(|| ev.hl.clone()),
                            note: (!ev.note.is_empty()).then(|| ev.note.clone()),
                        };
                        tokio::spawn(async move {
                            let d3 = Arc::clone(&d2);
                            let done = tokio::task::spawn_blocking(move || {
                                let r = x.write(&d3.state.conn(), now());
                                (x, r)
                            })
                            .await;
                            match done {
                                Ok((x, Ok(_))) => {
                                    d2.events.emit(
                                        "history-annotate",
                                        "",
                                        "n=1",
                                        json!({"ids": x.ids, "hl": x.hl, "note": x.note}),
                                    );
                                }
                                Ok((_, Err(e))) => warn!(err = %e.message, "[kaged] intercept annotation"),
                                Err(e) => warn!(err = %e, "[kaged] intercept annotation"),
                            }
                        });
                    }
                    *batch_hosts.entry(ev.host).or_default() += 1;
                    batch_n += 1;
                    dirty = true;
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    batch_n += n;
                    dirty = true;
                    rows_overflow = true;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            },
            // The scan of its record event came before its messages.
            ev = ended.recv() => {
                if let Ok(ev) = ev
                    && to_scan.len() < 5000
                    && crate::fns::issues::scanned_live(&ev)
                    && !to_scan.contains(&ev.id)
                {
                    to_scan.push(ev.id);
                }
            }
            _ = row_tick.tick() => {
                if !rows.is_empty() || rows_overflow {
                    d.events.rows(std::mem::take(&mut rows), std::mem::take(&mut rows_overflow));
                }
            }
            _ = tick.tick() => {
                // Paused (`scan.passive = false`): queued exchanges wait for the resume.
                if d.config.get().scan.passive.unwrap_or(true) {
                    crate::fns::issues::passive_step(&d, std::mem::take(&mut to_scan)).await;
                }
                crate::fns::tap::step(&d, std::mem::take(&mut to_tap)).await;
                if dirty {
                    dirty = false;
                    let d2 = Arc::clone(&d);
                    let fresh = tokio::task::spawn_blocking(move || d2.traffic.scope_sync()).await;
                    if let Ok(Ok(hosts)) = fresh {
                        for h in hosts.into_iter().filter(|h| !h.in_scope) {
                            d.events.emit(
                                "scope-hidden",
                                "",
                                &format!("host={} (first sight; kage scope add {} to show)", h.host, h.host),
                                json!({"host": h.host, "scope": "out"}),
                            );
                        }
                    }
                }
                if batch_n > 0 && now() - last_batch >= 10 {
                    let mut top: Vec<(String, u64)> = std::mem::take(&mut batch_hosts).into_iter().collect();
                    top.sort_by_key(|x| std::cmp::Reverse(x.1));
                    let hosts: Vec<String> = top.iter().take(5).map(|(h, n)| format!("{h}({n})")).collect();
                    d.events.batch(
                        &format!("n={batch_n} hosts={}", hosts.join(",")),
                        json!({"n": batch_n, "hosts": top.into_iter().take(5).collect::<Vec<_>>()}),
                    );
                    batch_n = 0;
                    last_batch = now();
                }
            }
        }
    }
}

/// Tracks per-task cooldowns in [`assist_loop`] so slow polls never build a burst backlog or
/// skew sibling periodic tasks.
struct AssistTimers {
    backup: tokio::time::Instant,
    oast: tokio::time::Instant,
    fumi: tokio::time::Instant,
    persona: tokio::time::Instant,
}

impl AssistTimers {
    fn new(now: tokio::time::Instant) -> Self {
        Self {
            backup: now,
            oast: now,
            fumi: now,
            persona: now,
        }
    }
}

/// Background work outside traffic: OAST polling while probes are live, fumi pulls while
/// fumi mailboxes exist, and persona jar persistence.
async fn assist_loop(d: Arc<Daemon>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut timers = AssistTimers::new(tokio::time::Instant::now());
    // The exchange count at the last automatic backup.
    let mut backed_up: Option<i32> = None;
    loop {
        tokio::select! {
            () = d.shutdown.cancelled() => return,
            _ = tick.tick() => {}
        }
        let every = d.config.get().backup.interval_min.saturating_mul(60);
        if every > 0 && timers.backup.elapsed() >= Duration::from_secs(every) {
            let d2 = Arc::clone(&d);
            let last = backed_up;
            backed_up = tokio::task::spawn_blocking(move || {
                let count = d2.traffic.count().ok()?;
                // A failed backup keeps the previous count, so the next interval retries.
                if Some(count) != last {
                    crate::fns::pack::backup_now(&d2).ok()?;
                }
                Some(count)
            })
            .await
            .ok()
            .flatten()
            .or(backed_up);
            timers.backup = tokio::time::Instant::now();
        }
        let poll = d.config.get().oast.poll_secs.max(1);
        if timers.oast.elapsed() >= Duration::from_secs(poll) {
            let d2 = Arc::clone(&d);
            let live = tokio::task::spawn_blocking(move || d2.oast.live_probes())
                .await
                .unwrap_or(false);
            // After a restart the saved session resumes, so hits on live probes still land.
            let mut active = d.oast.active().await;
            if live && !active {
                let rules = crate::egress::background_rules(&d);
                match d
                    .oast
                    .resume(crate::fns::expand::token_of(&d).await, rules.as_ref())
                    .await
                {
                    Ok(ok) => active = ok,
                    Err(e) => tracing::debug!("oast resume: {e}"),
                }
            }
            if live
                && active
                && let Err(e) = crate::fns::oast::poll_and_emit(
                    &d,
                    crate::egress::background_rules(&d).as_ref(),
                )
                .await
            {
                tracing::debug!("oast poll: {e}");
            }
            timers.oast = tokio::time::Instant::now();
        }
        if timers.fumi.elapsed() >= Duration::from_secs(30) {
            let d2 = Arc::clone(&d);
            let fumi = tokio::task::spawn_blocking(move || {
                d2.state
                    .count("SELECT COUNT(*) FROM mail_boxes WHERE provider='fumi'")
                    > 0
            })
            .await
            .unwrap_or(false);
            if fumi
                && let Err(e) =
                    crate::fns::mail::fetch_fumi(&d, crate::egress::background_rules(&d).as_ref())
                        .await
            {
                tracing::debug!("fumi pull: {e}");
            }
            timers.fumi = tokio::time::Instant::now();
        }
        if timers.persona.elapsed() >= Duration::from_secs(5) {
            let d2 = Arc::clone(&d);
            let _ =
                tokio::task::spawn_blocking(move || crate::fns::persona::persist_dirty(&d2)).await;
            timers.persona = tokio::time::Instant::now();
        }
    }
}

/// How often running jobs' row counts are checked for `job-progress`.
const PROGRESS_TICK: Duration = Duration::from_secs(1);
/// The least time between two `job-progress` events of one job.
const PROGRESS_EVERY: Duration = Duration::from_secs(2);

/// Emits `job-progress` for running jobs, apart from [`assist_loop`] so slow OAST, mail or
/// backup work never delays it.
async fn progress_loop(d: Arc<Daemon>) {
    let mut tick = tokio::time::interval(PROGRESS_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last = std::collections::HashMap::new();
    loop {
        tokio::select! {
            () = d.shutdown.cancelled() => return,
            _ = tick.tick() => {}
        }
        let d2 = Arc::clone(&d);
        let prev = std::mem::take(&mut last);
        last = tokio::task::spawn_blocking(move || job_progress(&d2, &prev))
            .await
            .unwrap_or_default();
    }
}

/// Whether a running job at `done` rows gets a `job-progress` at `now`: `last` is its rows
/// and time at its previous event (none yet: any row is news); rows must have moved, at most
/// one event per [`PROGRESS_EVERY`].
fn progress_due(
    last: Option<(i64, std::time::Instant)>,
    done: i64,
    now: std::time::Instant,
) -> bool {
    match last {
        None => done != 0,
        Some((was, at)) => was != done && now.duration_since(at) >= PROGRESS_EVERY,
    }
}

/// Reaps expired leases and stops an idle managed daemon.
async fn housekeeping(d: Arc<Daemon>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            () = d.shutdown.cancelled() => return,
            _ = tick.tick() => {
                for s in d.sessions.reap() {
                    d.close_session(&s);
                    d.events.emit("session", &s.id, &format!("{} expired", s.handle()), json!({"handle": s.handle()}));
                }
                if d.managed && d.idle() {
                    info!("[kaged] idle; exiting");
                    d.events.emit("daemon-exit", "", "idle", json!({"reason": "idle"}));
                    d.shutdown.cancel();
                    return;
                }
            }
        }
    }
}

/// Emits `job-progress` for each running job whose row count moved since its event in `last`
/// (see [`progress_due`]); returns each running job's rows and time at its latest event.
fn job_progress(
    d: &Daemon,
    last: &std::collections::HashMap<i64, (i64, std::time::Instant)>,
) -> std::collections::HashMap<i64, (i64, std::time::Instant)> {
    let now = std::time::Instant::now();
    let mut sent = std::collections::HashMap::new();
    for id in d.jobs.running() {
        let Ok(Some(j)) = crate::jobs::get(&d.state, id) else {
            continue;
        };
        // A job that just ended has had its job-done event.
        if j["state"] != "running" {
            continue;
        }
        let done = j["done"].as_i64().unwrap_or(0);
        let planned = j["planned"].as_i64().unwrap_or(0);
        let prev = last.get(&id).copied();
        if !progress_due(prev, done, now) {
            if let Some(p) = prev {
                sent.insert(id, p);
            }
            continue;
        }
        sent.insert(id, (done, now));
        let pct = if planned > 0 {
            format!(" ({}%)", done * 100 / planned)
        } else {
            String::new()
        };
        d.events.emit(
            "job-progress",
            j["session"].as_str().unwrap_or_default(),
            &format!(
                "kage://job/{id} {} {done}/{planned}{pct}",
                j["kind"].as_str().unwrap_or_default()
            ),
            json!({"job": id, "kind": j["kind"], "done": done, "planned": planned}),
        );
    }
    sent
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        json_escaped, mask_json, mask_json_with_url, mask_margin, mask_text, mask_text_with_url,
        mask_window,
    };

    /// What each masker makes of `text`.
    fn masked(text: &str, pairs: &[(String, String)]) -> [(&'static str, String); 5] {
        let in_json = |mask: fn(&mut serde_json::Value, &[(String, String)])| {
            let mut v = json!(text);
            mask(&mut v, pairs);
            v.as_str().expect("still a string").to_owned()
        };
        let window = mask_window(text.as_bytes(), 0, text.len(), pairs);
        [
            ("mask_json", in_json(mask_json)),
            ("mask_json_with_url", in_json(mask_json_with_url)),
            ("mask_text", mask_text(text, pairs)),
            ("mask_text_with_url", mask_text_with_url(text, pairs)),
            ("mask_window", String::from_utf8(window).expect("UTF-8")),
        ]
    }

    /// `secrets` as [`super::Daemon::mask_pairs`] gives them.
    fn pairs_of<S: AsRef<str>>(secrets: &[S]) -> Vec<(String, String)> {
        let mut pairs: Vec<(String, String)> = secrets
            .iter()
            .map(|s| (s.as_ref().to_owned(), "‹M›".to_owned()))
            .collect();
        pairs.sort_by_key(|p| std::cmp::Reverse(p.0.len()));
        pairs
    }

    #[test]
    fn a_value_is_hidden_whole_where_matches_overlap() {
        for (secrets, text, shown) in [
            // A secret an agent adds to cut another one's value short, before and behind it.
            (
                vec!["hunter2secret", r#"{"access_token":"h"#],
                r#"{"access_token":"hunter2secret"}"#,
                r#"‹M›"}"#,
            ),
            (
                vec!["hunter2secret", "t&state=0123456789"],
                "token=hunter2secret&state=0123456789",
                "token=‹M›",
            ),
            // One that overlaps itself.
            (vec!["1a1a1a"], "x1a1a1a1ay", "x‹M›y"),
            (vec!["hunter2"], "hunter2hunter2", "‹M›‹M›"),
        ] {
            for (masker, out) in masked(text, &pairs_of(&secrets)) {
                assert_eq!(out, shown, "{masker}");
            }
        }
    }

    /// No masker gives out any part of a value that lies inside a match, whatever the secrets
    /// are, and each gives out everything else.
    #[test]
    fn only_what_lies_inside_no_match_is_shown() {
        let mut seed = 7_u64;
        let mut next = |below: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(seed >> 33).expect("31 bits") % below
        };
        // Few letters, so that values overlap each other and themselves. The second ones have a
        // JSON-escaped form; the maskers that read URLs take a `\` for a `/` as well.
        for letters in ["ab1", "a\"\\"] {
            for _ in 0..1_000 {
                let mut word = |len: usize| -> String {
                    let letter = |_| char::from(letters.as_bytes()[next(letters.len())]);
                    (0..len).map(letter).collect()
                };
                let text = word(40);
                let secrets = [word(3), word(4), word(7)];
                let pairs = pairs_of(&secrets);
                let mut shown: Vec<Option<char>> = text.chars().map(Some).collect();
                for form in secrets
                    .iter()
                    .cloned()
                    .chain(secrets.iter().filter_map(|s| json_escaped(s)))
                {
                    for at in 0..text.len() {
                        if text[at..].starts_with(&form) {
                            shown[at..at + form.len()].fill(None);
                        }
                    }
                }
                let left =
                    |lo: usize, hi: usize| shown[lo..hi].iter().flatten().collect::<String>();
                for (masker, out) in masked(&text, &pairs) {
                    if letters == "ab1" || !masker.ends_with("with_url") {
                        let out = out.replace("‹M›", "");
                        assert_eq!(out, left(0, text.len()), "{masker}: {text} {secrets:?}");
                    }
                }
                // Read in pages, each with the margin around it.
                let margin = mask_margin(&pairs);
                for lo in (0..text.len()).step_by(5) {
                    let (from, to) = (lo.saturating_sub(margin), (lo + 5 + margin).min(text.len()));
                    let page = &text.as_bytes()[from..to];
                    let out = mask_window(page, lo - from, lo - from + 5, &pairs);
                    let out = String::from_utf8(out).expect("UTF-8").replace("‹M›", "");
                    assert_eq!(out, left(lo, lo + 5), "{lo}: {text} {secrets:?}");
                }
            }
        }
    }

    #[test]
    fn masks_values_that_json_escaping_would_hide() {
        let pairs = vec![("p\"w\\x\n1".to_owned(), "‹password…›".to_owned())];
        let mut v = json!({"a": "p\"w\\x\n1", "b": ["xp\"w\\x\n1y"], "p\"w\\x\n1": 1});
        mask_json(&mut v, &pairs);
        assert_eq!(
            v,
            json!({"a": "‹password…›", "b": ["x‹password…›y"], "‹password…›": 1})
        );
        let text = json!({"a": "p\"w\\x\n1"}).to_string();
        assert_eq!(mask_text(&text, &pairs), r#"{"a":"‹password…›"}"#);
    }

    #[test]
    fn a_value_is_masked_as_urls_and_json_spell_it() {
        for (secret, text, shown) in [
            (
                "wJalr/K7MD+bPx=",
                r#"/s?sig=wJalr%2FK7MD%2BbPx%3D&l=wJalr%2fK7MD%2bbPx%3d {"k":"wJalr\/K7MD+bPx="}"#,
                r#"/s?sig=‹M›&l=‹M› {"k":"‹M›"}"#,
            ),
            (
                "Hunter2! a@b",
                "form=Hunter2%21+a%40b component=Hunter2!%20a%40b",
                "form=‹M› component=‹M›",
            ),
            // Only a spelling of all of it counts.
            (
                "a+b/c1",
                "a%2Bb a b/c1 a%2Bb%2Fc2 a-b/c1",
                "a%2Bb a b/c1 a%2Bb%2Fc2 a-b/c1",
            ),
        ] {
            let pairs = pairs_of(&[secret]);
            for (masker, out) in masked(text, &pairs) {
                assert_eq!(out, shown, "{masker}");
            }
            let margin = mask_margin(&pairs);
            for lo in 0..text.len() - 4 {
                let (from, to) = (lo.saturating_sub(margin), (lo + 4 + margin).min(text.len()));
                let page =
                    mask_window(&text.as_bytes()[from..to], lo - from, lo - from + 4, &pairs);
                let page = String::from_utf8(page).expect("UTF-8");
                assert!(shown.contains(&page.replace("‹M›", "")), "{lo}: {page}");
            }
        }
    }

    #[test]
    fn a_window_cutting_a_value_masks_the_cut_part() {
        let pairs = vec![("hunter2secret".to_owned(), "‹M›".to_owned())];
        let body = b"token=hunter2secret&x=1";
        let margin = mask_margin(&pairs);
        assert_eq!(margin, 12);
        assert_eq!(mask_window(body, 0, 6, &pairs), b"token=");
        assert_eq!(mask_window(body, 4, 9, &pairs), "n=‹M›".as_bytes());
        assert_eq!(mask_window(body, 19, 23, &pairs), b"&x=1");
    }

    #[test]
    fn idle_elapsed_handles_huge_idle_exit_and_clock_skew() {
        use std::time::Duration;
        assert!(!super::idle_elapsed_reached(
            1_700_000_010,
            1_700_000_000,
            Duration::from_secs(i64::MAX as u64 + 1)
        ));
        assert!(!super::idle_elapsed_reached(
            1_700_000_010,
            1_700_000_000,
            Duration::from_secs(u64::MAX)
        ));
        assert!(!super::idle_elapsed_reached(
            1_700_000_000,
            1_700_000_050,
            Duration::from_secs(1)
        ));
        assert!(super::idle_elapsed_reached(
            1_700_000_600,
            1_700_000_000,
            Duration::from_secs(600)
        ));
    }

    #[test]
    fn cli_socks5_sets_public_for_non_loopback_only() {
        for addr in [
            "127.0.0.1:1080",
            "127.0.0.2:1080",
            "[::1]:1080",
            "localhost:1080",
            "LOCALHOST:1080",
            "[::ffff:127.0.0.1]:1080",
        ] {
            let ls = super::cli_listeners(&super::ListenerOptions {
                socks5: Some(addr.into()),
                ..super::ListenerOptions::default()
            })
            .expect("cli_listeners");
            assert_eq!(ls.len(), 1);
            assert!(!ls[0].public, "{addr} should be loopback-only");
        }
        for addr in ["0.0.0.0:1080", "[::]:1080", "192.168.1.5:1080", ":1080"] {
            let ls = super::cli_listeners(&super::ListenerOptions {
                socks5: Some(addr.into()),
                ..super::ListenerOptions::default()
            })
            .expect("cli_listeners");
            assert_eq!(ls.len(), 1);
            assert!(ls[0].public, "{addr} should set public=true");
        }
    }

    #[test]
    fn unpublish_guard_cleans_up_when_armed_and_skips_when_disarmed() {
        let dir = std::env::temp_dir().join(format!("kage-unpub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = super::DaemonPaths::new(&dir);
        paths.ensure_dirs().expect("dirs");
        std::fs::write(&paths.record, b"{}").expect("record");
        std::fs::write(&paths.socket, b"").expect("socket");

        let tok = super::CancellationToken::new();
        {
            let mut g = super::UnpublishGuard {
                paths: paths.clone(),
                shutdown: tok.clone(),
                armed: true,
            };
            g.armed = false;
        }
        assert!(!tok.is_cancelled());
        assert!(paths.record.exists());
        assert!(paths.socket.exists());

        {
            let _g = super::UnpublishGuard {
                paths: paths.clone(),
                shutdown: tok.clone(),
                armed: true,
            };
        }
        assert!(tok.is_cancelled());
        assert!(!paths.record.exists());
        assert!(!paths.socket.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn progress_is_due_on_first_rows_then_throttled() {
        use std::time::Duration;

        use super::{PROGRESS_EVERY, progress_due};
        let t = std::time::Instant::now();
        assert!(!progress_due(None, 0, t));
        assert!(progress_due(None, 3, t));
        assert!(!progress_due(Some((3, t)), 3, t + Duration::from_secs(9)));
        assert!(!progress_due(Some((3, t)), 5, t + Duration::from_secs(1)));
        assert!(progress_due(Some((3, t)), 5, t + PROGRESS_EVERY));
    }

    #[tokio::test(start_paused = true)]
    async fn assist_timers_with_skip_enforce_full_cooldown_after_slow_poll() {
        use std::time::Duration;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut timers = super::AssistTimers::new(tokio::time::Instant::now());
        let mut poll_times = Vec::new();
        let start = tokio::time::Instant::now();

        for _ in 0..12 {
            tick.tick().await;
            if timers.oast.elapsed() >= Duration::from_secs(5) {
                poll_times.push(start.elapsed());
                // Simulate a 15-second OAST timeout.
                tokio::time::sleep(Duration::from_secs(15)).await;
                timers.oast = tokio::time::Instant::now();
            }
        }
        assert!(poll_times.len() >= 2, "{poll_times:?}");
        // First poll starts at 5s and finishes at 20s; with Skip + post-task timestamp update,
        // the second poll must not start until at least 25s (full 5s cooldown after completion).
        assert!(
            poll_times[1] >= poll_times[0] + Duration::from_secs(20),
            "expected full cooldown after 15s slow poll: {poll_times:?}"
        );
    }

    #[test]
    fn mask_text_with_url_and_mask_json_with_url_cover_plain_escaped_and_url_forms() {
        let pairs = vec![
            ("tok+a/b=1".to_owned(), "‹T›".to_owned()),
            (r#"pass12\"#.to_owned(), "‹P›".to_owned()),
            ("a/b c".to_owned(), "‹S›".to_owned()),
        ];
        assert_eq!(
            super::mask_text_with_url(
                "plain=tok+a/b=1 pct=tok%2Ba%2Fb%3D1 lo=tok%2ba%2fb%3d1 path=a/b%20c form=a%2Fb+c",
                &pairs
            ),
            "plain=‹T› pct=‹T› lo=‹T› path=‹S› form=‹S›"
        );
        // Trailing backslash in JSON text must not corrupt the closing quote.
        let raw_json = json!({"pw": r#"pass12\"#}).to_string();
        assert_eq!(super::mask_text(&raw_json, &pairs), r#"{"pw":"‹P›"}"#);

        let mut v = json!({
            "url": "https://t.test/?k=tok%2Ba%2Fb%3D1&s=a/b%20c",
            "pw": r#"pass12\"#,
            "nested": ["tok%2ba%2fb%3d1"],
        });
        super::mask_json_with_url(&mut v, &pairs);
        assert_eq!(
            v,
            json!({
                "url": "https://t.test/?k=‹T›&s=‹S›",
                "pw": "‹P›",
                "nested": ["‹T›"],
            })
        );
    }

    #[tokio::test]
    async fn mask_error_and_watch_mask_pairs_enforce_session_reveal_policy() {
        let td = crate::fns::http::test_support::TestDaemon::new("daemon-mask-policy");
        td.cx
            .d
            .vault
            .secret_set(None, "token", "api_key", b"sk_live_a+b/c=123", &json!({}))
            .expect("secret");
        let err = kage_script::CallError::runtime(
            "failed https://out.test/?k=sk_live_a%2Bb%2Fc%3D123 raw=sk_live_a+b/c=123",
        )
        .with_hint("try sk_live_a+b/c=123");

        // Default session: masked in both message and hint.
        let masked = td.cx.d.mask_error(&td.cx.s, err.clone());
        assert!(!masked.message.contains("sk_live_a"), "{}", masked.message);
        assert!(!masked.hint.contains("sk_live_a"), "{}", masked.hint);
        assert!(masked.message.contains("‹"), "{}", masked.message);

        // watch_mask_pairs: empty, unknown, default, vault.reveal=never, and RO all return Some.
        assert!(td.cx.d.watch_mask_pairs("").is_some());
        assert!(td.cx.d.watch_mask_pairs("nonexistent").is_some());
        assert!(td.cx.d.watch_mask_pairs(&td.cx.s.id).is_some());

        let (ro_s, _) = td
            .cx
            .d
            .sessions
            .open(super::OpenReq {
                name: "ro".into(),
                ro: true,
                ..super::OpenReq::default()
            })
            .expect("ro session");
        assert!(td.cx.d.watch_mask_pairs(&ro_s.id).is_some());

        // Writable session with vault.reveal=always unmasks error and returns None for watch.
        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "always".into());
        let revealed = td.cx.d.mask_error(&td.cx.s, err.clone());
        assert!(revealed.message.contains("sk_live_a+b/c=123"));
        assert!(td.cx.d.watch_mask_pairs(&td.cx.s.id).is_none());

        // Closing the session immediately reverts watch_mask_pairs to Some(vault pairs).
        td.cx.d.sessions.close(&td.cx.s.id);
        assert!(td.cx.d.watch_mask_pairs(&td.cx.s.id).is_some());
    }

    #[test]
    fn mask_text_with_url_masks_whatwg_lowercased_hosts_and_backslashes_without_corrupting_masks() {
        let pairs = vec![
            (
                "Sk_Live_Secret_99".to_owned(),
                "‹secret len=17 sha256:abcdef›".to_owned(),
            ),
            (
                "Secret".to_owned(),
                "‹secret len=6 sha256:123456›".to_owned(),
            ),
            (
                r"Dir\Pass_42".to_owned(),
                "‹password len=11 sha256:999999›".to_owned(),
            ),
        ];
        let out = super::mask_text_with_url(
            "http://sk_live_secret_99.invalid/Dir/Pass_42?a=Secret&b=dir/pass_42",
            &pairs,
        );
        assert_eq!(
            out,
            "http://‹secret len=17 sha256:abcdef›.invalid/‹password len=11 sha256:999999›?a=‹secret len=6 sha256:123456›&b=‹password len=11 sha256:999999›"
        );
    }
}

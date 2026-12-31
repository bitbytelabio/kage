//! Traffic store: the `Traffic` subsystem handle, its lifecycle, passthrough tracking and
//! address helpers.

pub(crate) mod agent;
mod body_index;
pub(crate) mod cleanup;
pub(crate) mod evidence;
pub(crate) mod fts_queue;
pub(crate) mod perms;
pub(crate) mod query;
mod schema;
mod site_map;
pub(crate) mod sqlite_pool;
pub(crate) mod text_index;
mod transcript;
mod upgrade;
pub(crate) mod versions;
pub(crate) mod views;
mod write;
mod writer;

#[allow(unused_imports)]
pub(crate) use agent::head_header;
pub use agent::{
    BlobLocation, BodyRead, BodySide, ExchangeParts, IssueQuery, IssueRow, ListPage, NewHost,
    NewIssue, ScopeAuditRow, StoredEvent, severity_rank,
};
pub use agent::{MAX_DECODED_TOTAL, clamp_range};
pub(crate) use perms::{
    create_dir_0700, enforce_mode_0600, enforce_mode_0700, tighten_blob_perms, write_file_0600,
};
pub(crate) use query::{BLOB_REF_RE, is_valid_blob_hash};
pub use query::{REWRITE_FILTER_ALL, REWRITE_FILTER_ORIGINAL, REWRITE_FILTER_REWRITTEN};
pub use schema::MAX_BLOB_READ;
pub(crate) use schema::{
    AUTO_VACUUM_INCREMENTAL, BLOB_PREVIEW, MAX_INDEX_BODY, MAX_STREAM_BYTES, MAX_STREAM_MESSAGES,
    MAX_STREAM_PAYLOAD, MIN_TRIGRAM, RECLAIM_BUDGET, RECLAIM_CHUNK_PAGES, RECLAIM_MAX_STEPS,
    RECLAIM_MERGE_PAGES, RECLAIM_MERGE_STEPS,
};
pub use text_index::{Narrowing, SearchView};
pub use transcript::{StreamTranscript, TranscriptMessage, read_transcript};
pub(crate) use versions::{Changes, OtherVersion};
pub use versions::{EditedBy, Edits, Version};
pub use views::{
    ExchangeEvent, ExchangeMeta, HostCount, PageQuery, ScopeFilter, SiteMap, SiteMapNode,
    SiteMapQuery, TagsOrHosts, clip_bytes, truncate_utf8,
};
pub(crate) use views::{
    RequestView, ResponseView, binary_tag, cut_to_length, opt_nonempty, valid_header_name,
};
pub(crate) use write::{
    INSERT_EXCHANGE_SQL, NewExchange, PreparedBody, RecordMeta, RecordTiming, SpoolTmp,
    SpooledBody, StoredBody, StoredFp, WriteLock, WriteLockErr, WriteLockGuard,
    clear_replaced_exchange, head_proto, micros, sha256_hex,
};

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use http::Uri;
use kage_engine::{Flow, Proxy, ProxyError, ProxyErrorKind, ProxyOptions, uri_hostname};
use kage_rewrite as rewrite;
use kage_scope::ScopeGate;
use tracing::{debug, warn};

use schema::init_index;

use crate::error::{Error, ProxyUrlError, Result};
use crate::intercept::{Intercept, InterceptConfig, TagMap};
use crate::internal_page::InternalPage;
use crate::listener::socks5::Socks5Server;
use crate::listener::transparent::TransparentServer;
use crate::pace::{NoopPacer, Pacer};
use crate::rewrite::flow::Sink;
use crate::rewrite::hooks::HookSet;
use crate::store::fts_queue::FtsQueue;
use crate::store::sqlite_pool::SqlitePool;
use crate::store::writer::WriteQueue;

/// Buffered record events per receiver before it lags.
const EVENT_CAPACITY: usize = 4096;

pub(crate) const PASSTHROUGH_TTL: Duration = Duration::from_secs(60);
/// How long a host stays tunneled after its client rejected the MITM certificate.
pub(crate) const PINNED_PASSTHROUGH_TTL: Duration = Duration::from_secs(600);
/// Two aborted client handshakes to one host within this window count as a rejection.
const PIN_STRIKE_WINDOW: Duration = Duration::from_secs(30);
/// Hosts remembered by `Store::pass_warned`; past this the set restarts, so a host may warn again.
const PASS_WARNED_CAP: usize = 4096;

/// Core Traffic subsystem: owns the MITM proxy (`kage-engine`), SQLite index, blob store,
/// rewrite rules, tamper hooks, background FTS queue, and optional
/// SOCKS5 / transparent / WireGuard listeners.
pub struct Traffic {
    pub(crate) dir: PathBuf,
    /// Directory of the MITM CA files (`kage_engine::CA_KEY_FILE`, `CA_CERT_FILE`).
    pub(crate) ca_dir: PathBuf,
    pub(crate) addr: String,
    pub(crate) db: SqlitePool,
    pub(crate) wmu: Arc<WriteLock>,
    pub(crate) seq: AtomicI64,
    pub(crate) proxy: Arc<Proxy>,
    pub(crate) fts: bool,
    /// Opt-in stealth normalization (including the browser profile fallback for HTTPS `auto`
    /// replay without a captured fingerprint).
    #[cfg_attr(not(feature = "browser-fingerprint"), allow(dead_code))]
    pub(crate) stealth: bool,
    pub(crate) ftsq: Option<Arc<FtsQueue>>,
    pub(crate) incremental_vacuum: AtomicBool,
    pub(crate) reclaiming: Arc<AtomicBool>,
    pub(crate) closed: Arc<(Mutex<bool>, Condvar)>,
    pub(crate) reaping: Mutex<Vec<JoinHandle<()>>>,
    pub(crate) pass: Mutex<HashMap<String, Instant>>,
    /// Hosts whose passthrough fallback was already logged at WARN; repeats log at DEBUG.
    pub(crate) pass_warned: Mutex<HashSet<String>>,
    /// Host to the time of its last aborted client handshake (see `note_client_tls_failure`).
    pub(crate) pin_strikes: Mutex<HashMap<String, Instant>>,
    pub(crate) upstream: RwLock<Option<url::Url>>,
    pub(crate) rewrite_rules: ArcSwapOption<rewrite::Set>,
    pub(crate) tamper_hooks: ArcSwapOption<HookSet>,
    pub(crate) socks: Mutex<Option<Arc<Socks5Server>>>,
    pub(crate) transparent: Mutex<Option<Arc<TransparentServer>>>,
    pub(crate) tcp_reverse: Mutex<Vec<Arc<crate::listener::tcp_reverse::TcpReverseServer>>>,
    pub(crate) reverse: Mutex<Vec<crate::net_rules::ReverseServer>>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) tun: Mutex<crate::listener::tun::TunSlot>,
    #[cfg(target_os = "linux")]
    pub(crate) local: crate::listener::local::LocalServers,
    pub(crate) quic_reverse: Mutex<Option<Arc<crate::listener::quic_reverse::QuicReverseServer>>>,
    pub(crate) transparent_udp:
        Mutex<Option<Arc<crate::listener::transparent_udp::TransparentUdpServer>>>,
    pub(crate) wireguard: Mutex<Option<Arc<crate::listener::wireguard::WireGuardServer>>>,
    pub(crate) dns: Mutex<Option<Arc<crate::listener::dns::DnsServer>>>,
    /// Names DNS mode answers itself and whether it strips ECH ([`Traffic::set_dns_rules`]).
    pub(crate) dns_rules: arc_swap::ArcSwap<crate::listener::dns::DnsRules>,
    /// Serialises read-modify-write of the WireGuard key file.
    pub(crate) wireguard_keys: Mutex<()>,
    /// Tunnels `wireguard://` upstreams go through ([`Traffic::set_wireguard_upstreams`]).
    pub(crate) wg_upstreams: crate::wg_upstream::WgUpstreams,
    pub(crate) pacer: Arc<dyn Pacer>,
    pub(crate) intercept: Arc<Intercept>,
    pub(crate) events: tokio::sync::broadcast::Sender<ExchangeEvent>,
    pub(crate) stream_ends: tokio::sync::broadcast::Sender<ExchangeEvent>,
    pub(crate) writer: WriteQueue,
    pub(crate) sessions: Arc<kage_session::Registry>,
    /// The scope view (`set_scope`); `None` hides nothing.
    pub(crate) scope: ArcSwapOption<agent::ScopeState>,
    /// Live WebSockets by recorded exchange id (see `ws_live`).
    pub(crate) ws_live: Mutex<HashMap<String, crate::ws_live::LiveWs>>,
    /// Cancelled by [`Traffic::close`] to stop owned `ws_open` tasks and reject late inserts.
    pub(crate) ws_stop: tokio_util::sync::CancellationToken,
    /// Operator network rules (passthrough lists, upstream routes).
    pub(crate) net: RwLock<crate::net_rules::NetRules>,
    /// Vetoes requests of tagged clients.
    pub(crate) guard: RwLock<Option<crate::guard::RequestGuard>>,
    /// Notified of failed requests of tagged clients.
    pub(crate) failure_hook: RwLock<Option<crate::failure::FailureHook>>,
    /// Proxied traffic is recorded ([`Traffic::set_capture`]); tool traffic always is.
    capture: std::sync::atomic::AtomicBool,
    /// [`crate::repeater::ReplayLimits::body`] ([`Traffic::set_replay_limits`]).
    replay_body: std::sync::atomic::AtomicUsize,
    /// [`crate::repeater::ReplayLimits::response`].
    replay_response: std::sync::atomic::AtomicUsize,
}

/// Options of [`Traffic::open`].
pub struct TrafficOptions {
    /// Listen address of the MITM proxy.
    pub addr: String,
    /// Pacing policy of marked requests and listener dials.
    pub pacer: Arc<dyn Pacer>,
    /// Gate of the MITM proxy's upstream dials (see `kage_engine::ProxyOptions::scope_gate`);
    /// `None` dials directly.
    pub scope_gate: Option<Arc<dyn ScopeGate>>,
    /// When HTTP/1 and HTTP/2 clients' requests go upstream over HTTP/3.
    pub upstream_h3: kage_engine::UpstreamH3,
    /// Directory of the MITM CA; `None` keeps it in `<dir>/_ca`.
    pub ca_dir: Option<PathBuf>,
    /// Serve `http://kage/` ([`crate::INTERNAL_PAGE_URL`]) on the MITM proxy and record the TLS
    /// echo probes its check sends. Off, requests to `kage` go upstream like any other host.
    pub internal_page: bool,
    /// Stealth normalization of scanner User-Agents and non-browser TLS/HTTP-2 fingerprints on
    /// proxied traffic. Off by default; the server opts in.
    pub stealth: bool,
}

impl TrafficOptions {
    /// Options listening on `addr` with no pacing ([`NoopPacer`]), no upstream gate, the CA
    /// in `<dir>/_ca` and the internal page served.
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            pacer: Arc::new(NoopPacer),
            scope_gate: None,
            upstream_h3: kage_engine::UpstreamH3::Off,
            ca_dir: None,
            internal_page: true,
            stealth: false,
        }
    }
}

impl fmt::Debug for Traffic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Traffic")
            .field("dir", &self.dir)
            .field("addr", &self.addr)
            .field("fts", &self.fts)
            .finish()
    }
}

impl Traffic {
    /// Turns recording of proxied traffic on or off; it is still proxied (and rewritten)
    /// either way. Repeater, scanner, import and other tool traffic is always recorded.
    pub fn set_capture(&self, on: bool) {
        self.capture.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether proxied traffic is recorded.
    pub fn capture_on(&self) -> bool {
        self.capture.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Sets the body caps of every later replay, each clamped to `1..=MAX_REPLAY_LIMIT`.
    pub fn set_replay_limits(&self, l: crate::repeater::ReplayLimits) {
        let clamp = |v: usize| v.clamp(1, crate::repeater::MAX_REPLAY_LIMIT);
        self.replay_body
            .store(clamp(l.body), std::sync::atomic::Ordering::Relaxed);
        self.replay_response
            .store(clamp(l.response), std::sync::atomic::Ordering::Relaxed);
    }

    /// The body caps replays use now.
    pub fn replay_limits(&self) -> crate::repeater::ReplayLimits {
        crate::repeater::ReplayLimits {
            body: self.replay_body.load(std::sync::atomic::Ordering::Relaxed),
            response: self
                .replay_response
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// Initializes the traffic directory tree, blob store, SQLite index, and MITM proxy.
    pub fn open(dir: impl AsRef<Path>, opts: TrafficOptions) -> Result<Arc<Self>> {
        let dir = dir.as_ref().to_path_buf();
        let TrafficOptions {
            addr,
            pacer,
            scope_gate,
            upstream_h3,
            ca_dir,
            internal_page,
            stealth,
        } = opts;
        let ca_dir = ca_dir.unwrap_or_else(|| dir.join("_ca"));
        for sub in [dir.clone(), dir.join("_index"), ca_dir.clone()] {
            create_dir_0700(&sub)?;
        }
        let blobs_root = dir.join("_blobs");
        create_dir_0700(&blobs_root)?;
        tighten_blob_perms(&blobs_root);
        // Bodies a crashed or killed run was still teeing to disk (`capture::spool`).
        let _ = std::fs::remove_dir_all(blobs_root.join("spool"));

        let index_path = dir.join("_index").join("index.sqlite");
        let db = SqlitePool::open(&index_path)?;
        let _ = enforce_mode_0600(&index_path);
        let wmu = Arc::new(WriteLock::new());
        let (fts, inc_vac) = init_index(&db)?;

        let proxy = Proxy::new(ProxyOptions {
            addr: addr.clone(),
            ssl_insecure: true,
            ca_root_path: Some(ca_dir.clone()),
            scope_gate,
            upstream_h3,
            stealth,
            ..ProxyOptions::default()
        })?;

        // Enforce 0600 on the CA key (SelfSignCa already does this, double-check).
        let ca_key_path = ca_dir.join(kage_engine::CA_KEY_FILE);
        enforce_mode_0600(&ca_key_path).map_err(|source| Error::RestrictCaKey { source })?;

        let ftsq = if fts {
            let q = FtsQueue::new(db.clone(), Arc::clone(&wmu));
            q.resume();
            Some(q)
        } else {
            None
        };

        let closed = Arc::new((Mutex::new(false), Condvar::new()));
        let tags: TagMap = Arc::new(Mutex::new(HashMap::new()));
        let intercept = Arc::new(Intercept::new(Arc::clone(&tags)));

        let mut seed = [0u8; 4];
        // A restart within the same second must not reuse `{unix}-{seq}` ids.
        let seq0 = match getrandom::fill(&mut seed) {
            Ok(()) => i64::from(u32::from_le_bytes(seed)),
            Err(_) => 0,
        };
        let (events, _) = tokio::sync::broadcast::channel(EVENT_CAPACITY);
        let (stream_ends, _) = tokio::sync::broadcast::channel(EVENT_CAPACITY);
        let (writer, write_rx) = WriteQueue::new();
        let traffic = Arc::new(Self {
            dir,
            ca_dir,
            addr,
            db,
            wmu,
            seq: AtomicI64::new(seq0),
            proxy: Arc::clone(&proxy),
            fts,
            stealth,
            ftsq,
            incremental_vacuum: AtomicBool::new(inc_vac),
            reclaiming: Arc::new(AtomicBool::new(false)),
            closed: Arc::clone(&closed),
            reaping: Mutex::new(Vec::new()),
            pass: Mutex::new(HashMap::new()),
            pass_warned: Mutex::new(HashSet::new()),
            pin_strikes: Mutex::new(HashMap::new()),
            upstream: RwLock::new(None),
            rewrite_rules: ArcSwapOption::empty(),
            tamper_hooks: ArcSwapOption::empty(),
            socks: Mutex::new(None),
            transparent: Mutex::new(None),
            tcp_reverse: Mutex::new(Vec::new()),
            reverse: Mutex::new(Vec::new()),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tun: Mutex::new(crate::listener::tun::TunSlot::Stopped),
            #[cfg(target_os = "linux")]
            local: Mutex::new(HashMap::new()),
            quic_reverse: Mutex::new(None),
            transparent_udp: Mutex::new(None),
            wireguard: Mutex::new(None),
            dns: Mutex::new(None),
            dns_rules: arc_swap::ArcSwap::from_pointee(crate::listener::dns::DnsRules::default()),
            wireguard_keys: Mutex::new(()),
            wg_upstreams: crate::wg_upstream::WgUpstreams::default(),
            pacer: Arc::clone(&pacer),
            intercept: Arc::clone(&intercept),
            events,
            stream_ends,
            writer,
            sessions: Arc::new(kage_session::Registry::new()),
            scope: ArcSwapOption::empty(),
            ws_live: Mutex::new(HashMap::new()),
            ws_stop: tokio_util::sync::CancellationToken::new(),
            net: RwLock::new(crate::net_rules::NetRules::default()),
            guard: RwLock::new(None),
            failure_hook: RwLock::new(None),
            capture: std::sync::atomic::AtomicBool::new(true),
            replay_body: std::sync::atomic::AtomicUsize::new(
                crate::repeater::DEFAULT_MAX_REPLAY_BODY,
            ),
            replay_response: std::sync::atomic::AtomicUsize::new(
                crate::repeater::DEFAULT_MAX_REPLAY_RESPONSE,
            ),
        });
        traffic.writer.start(Arc::downgrade(&traffic), write_rx);

        // Wire upstream selector, passthrough fail-open rule, and recording addon.
        let t_up = Arc::downgrade(&traffic);
        proxy.set_upstream_proxy(Arc::new(move |info| {
            // Without its settings the route is unknown: fail rather than leak the real IP.
            let Some(t) = t_up.upgrade() else {
                return Err(ProxyError::UpstreamDial("the proxy is closed".to_owned()));
            };
            if info.url.scheme().is_some() {
                let target = info.url.to_string();
                return Ok(t.upstream_for(&target));
            }
            // A tunnel to an IP matched by its TLS SNI carries SNI in `host` and dialed IP in
            // `url`: prefer an explicit route on SNI, then an explicit route on the dialed IP
            // (e.g. CIDR), then the global upstream.
            let dialed = info
                .url
                .authority()
                .map(|a| a.as_str())
                .filter(|a| !a.eq_ignore_ascii_case(&info.host));
            let targets: Vec<&str> = std::iter::once(info.host.as_str()).chain(dialed).collect();
            Ok(t.upstream_for_any(&targets))
        }));
        let t_routes = Arc::downgrade(&traffic);
        proxy.set_host_routes(Arc::new(move || {
            t_routes.upgrade().is_some_and(|t| t.has_tunnel_routes())
        }));

        let t_int = Arc::downgrade(&traffic);
        proxy.set_should_intercept_rule(Arc::new(move |info| {
            let Some(t) = t_int.upgrade() else {
                return true;
            };
            // A tunnel to an IP matched by its TLS name carries the dialed address in `url`:
            // rules on either name apply (passthrough of either wins).
            let dialed = info
                .url
                .authority()
                .map(|a| a.as_str())
                .filter(|a| !a.eq_ignore_ascii_case(&info.host));
            let targets: Vec<&str> = std::iter::once(info.host.as_str()).chain(dialed).collect();
            // An IP tunnel's name and address together (see `note_client_tls_failure`).
            let pair = dialed.map(|d| format!("{}|{}", host_only(d), host_only(&info.host)));
            !targets.iter().any(|x| t.tunneling(&host_only(x)))
                && !pair.is_some_and(|p| t.tunneling(&p))
                && t.net
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .mitm_allowed_any(&targets)
        }));

        let page_tags = internal_page.then(|| Arc::clone(&tags));
        proxy.add_addon(Arc::new(Sink::new(Arc::downgrade(&traffic), pacer, tags)));
        // After `Sink`, which reads the source tag and strips `Proxy-Authorization`.
        if let Some(page_tags) = page_tags {
            proxy.add_addon(Arc::new(InternalPage::new(
                Arc::downgrade(&traffic),
                page_tags,
            )));
        }
        proxy.set_breakpoint(Some(Arc::new(crate::guard::GuardedIntercept {
            intercept,
            traffic: Arc::downgrade(&traffic),
        })));

        traffic.start_upgrade();

        Ok(traffic)
    }

    /// The personas replays, intruder runs and the authorization matrix send as.
    pub fn sessions(&self) -> &Arc<kage_session::Registry> {
        &self.sessions
    }

    /// Subscribes to record events: one [`ExchangeEvent`] per committed exchange row. A slow
    /// receiver lags (`RecvError::Lagged`) instead of blocking recording.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<ExchangeEvent> {
        self.events.subscribe()
    }

    /// Subscribes to ended streams: one [`ExchangeEvent`] per WebSocket or event stream, once
    /// all its messages are stored. Its record event ([`Self::subscribe`]) was sent before the
    /// first message. A slow receiver lags.
    pub fn subscribe_stream_ends(&self) -> tokio::sync::broadcast::Receiver<ExchangeEvent> {
        self.stream_ends.subscribe()
    }

    pub(crate) fn emit(&self, ev: ExchangeEvent) {
        // No receivers is fine.
        let _ = self.events.send(ev);
    }

    /// Returns the HTTP proxy address clients should configure as `HTTP(S)_PROXY`.
    pub fn proxy_addr(&self) -> String {
        if self.addr.starts_with(':') {
            format!("http://127.0.0.1{}", self.addr)
        } else {
            format!("http://{}", self.addr)
        }
    }

    /// Returns the intercept hub holding flows of selected traffic sources.
    pub fn intercept(&self) -> &Arc<Intercept> {
        &self.intercept
    }

    /// Returns the PEM CA certificate path clients must trust to verify HTTPS through MITM.
    pub fn ca_cert_path(&self) -> PathBuf {
        self.ca_dir.join(kage_engine::CA_CERT_FILE)
    }

    /// Returns the underlying SQLite pool (internal & tests).
    pub fn db(&self) -> &SqlitePool {
        &self.db
    }

    /// Returns the data root directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Starts the MITM proxy (runs until [`Self::close`]).
    pub async fn start(&self) -> Result<()> {
        Ok(self.proxy.start().await?)
    }

    /// Runs the MITM proxy on a pre-bound `TcpListener` (useful in tests).
    pub async fn serve_listener(&self, listener: tokio::net::TcpListener) -> Result<()> {
        Ok(self.proxy.serve_listener(listener).await?)
    }

    /// Serves `listener` as another port of the proxy, whose traffic all has the source tag
    /// `tag`: for browsers and apps, which do not send one as the password of the proxy. Ends
    /// with the proxy or when the future is dropped.
    pub async fn serve_tagged(&self, listener: tokio::net::TcpListener, tag: &str) {
        self.proxy.serve_tagged(listener, tag.into()).await;
    }

    /// Atomically configures or clears the global upstream egress proxy URL.
    pub fn set_upstream_proxy(&self, raw: &str) -> Result<()> {
        if raw.trim().is_empty() {
            *self.upstream.write().unwrap_or_else(|e| e.into_inner()) = None;
            return Ok(());
        }
        let u = validate_upstream_url(raw)?;
        *self.upstream.write().unwrap_or_else(|e| e.into_inner()) = Some(u);
        Ok(())
    }

    /// Atomically publishes a compiled rewrite rule snapshot (`None` clears rules).
    pub fn set_rewrite_rules(&self, set: Option<Arc<rewrite::Set>>) {
        self.rewrite_rules.store(set);
    }

    /// Returns the currently active rewrite rule snapshot.
    pub fn rewrite_rules(&self) -> Option<Arc<rewrite::Set>> {
        self.rewrite_rules.load_full()
    }

    /// Atomically publishes a compiled tampering hook snapshot (`None` disables hooks).
    pub fn set_tamper_hooks(&self, hooks: Option<Arc<HookSet>>) {
        self.tamper_hooks.store(hooks);
    }

    /// Returns the currently active tampering hook snapshot.
    pub fn tamper_hooks(&self) -> Option<Arc<HookSet>> {
        self.tamper_hooks.load_full()
    }

    /// Shuts down proxy, optional SOCKS5/transparent/WireGuard listeners, sweeper, background reaping,
    /// FTS queue, and SQLite pool cleanly.
    pub fn close(&self) -> Result<()> {
        {
            let (lock, cvar) = &*self.closed;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            *g = true;
            cvar.notify_all();
        }
        // Release held flows and hold no new ones.
        self.intercept.set_config(InterceptConfig::default());
        self.proxy.close();
        // Cancel, drain, and abort owned `ws_open` tasks before closing SQLite.
        let live_ws: Vec<crate::ws_live::LiveWs> = {
            let mut g = self.ws_live.lock().unwrap_or_else(|e| e.into_inner());
            self.ws_stop.cancel();
            g.drain().map(|(_, v)| v).collect()
        };
        for ws in live_ws {
            ws.shutdown();
        }
        if let Some(srv) = self.socks.lock().unwrap_or_else(|e| e.into_inner()).take() {
            srv.close();
        }
        if let Some(dns) = self.dns.lock().unwrap_or_else(|e| e.into_inner()).take() {
            dns.close();
        }
        if let Some(tsrv) = self
            .transparent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            tsrv.close();
        }
        for srv in self
            .tcp_reverse
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            srv.close();
        }
        for srv in self
            .reverse
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            srv.close();
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(tun) = self
            .tun
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take_running()
        {
            tun.close();
        }
        #[cfg(target_os = "linux")]
        for (_, srv) in self.local.lock().unwrap_or_else(|e| e.into_inner()).drain() {
            srv.close();
        }
        if let Some(q) = self
            .quic_reverse
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            q.close();
        }
        if let Some(u) = self
            .transparent_udp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            u.close();
        }
        if let Some(w) = self
            .wireguard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            // Aborted tasks release the socket on their own; nothing to wait for here.
            drop(w.close());
        }
        self.wg_upstreams.close();
        let handles: Vec<JoinHandle<()>> =
            std::mem::take(&mut *self.reaping.lock().unwrap_or_else(|e| e.into_inner()));
        for h in handles {
            let _ = h.join();
        }
        self.writer.close();
        if let Some(q) = &self.ftsq {
            q.close();
        }
        self.db.close();
        Ok(())
    }

    pub(crate) fn spawn_reaping(&self, f: impl FnOnce() + Send + 'static) -> bool {
        if let Ok(handle) = std::thread::Builder::new()
            .name("kage-proxy-reap".to_owned())
            .spawn(f)
        {
            let mut list = self.reaping.lock().unwrap_or_else(|e| e.into_inner());
            // P2-8: prune completed reaping handles so long-running instances don't grow unbounded.
            list.retain(|h| !h.is_finished());
            list.push(handle);
            true
        } else {
            false
        }
    }

    /// Tunnels `flow`'s host for a while when MITM broke at the HTTP protocol level.
    pub(crate) fn maybe_passthrough(&self, flow: &Flow, err: &ProxyError) {
        if err.kind() != ProxyErrorKind::Protocol {
            return;
        }
        let host = uri_hostname(&flow.request.url).to_ascii_lowercase();
        if host.is_empty() || self.tunneling(&host) {
            return;
        }
        self.enter_passthrough(
            host,
            PASSTHROUGH_TTL,
            err,
            "[traffic] MITM failed, falling back to passthrough",
        );
    }

    /// Tunnels the host of `authority` for `PINNED_PASSTHROUGH_TTL` when its client rejected the
    /// MITM certificate: at once on a certificate alert, or on the second abort within
    /// `PIN_STRIKE_WINDOW` (clients that drop the connection without an alert). The failing
    /// connection is lost; the next CONNECT to the host is tunneled.
    pub(crate) fn note_client_tls_failure(&self, authority: &str, err: &std::io::Error) {
        use std::io::ErrorKind;
        // `ip|name`: an IP tunnel matched by its hello's name, pinned as a pair.
        let host = if authority.contains('|') {
            authority.to_ascii_lowercase()
        } else {
            host_only(authority)
        };
        if host.is_empty() || self.tunneling(&host) {
            return;
        }
        let alert = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>())
            .is_some_and(|e| {
                matches!(
                    e,
                    rustls::Error::AlertReceived(
                        rustls::AlertDescription::BadCertificate
                            | rustls::AlertDescription::UnsupportedCertificate
                            | rustls::AlertDescription::CertificateUnknown
                            | rustls::AlertDescription::UnknownCA
                    )
                )
            });
        if !alert {
            if !matches!(
                err.kind(),
                ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
            ) {
                return;
            }
            let now = Instant::now();
            let mut strikes = self.pin_strikes.lock().unwrap_or_else(|e| e.into_inner());
            match strikes.get(&host) {
                Some(&at) if now.duration_since(at) < PIN_STRIKE_WINDOW => {
                    strikes.remove(&host);
                }
                _ => {
                    if strikes.len() >= PASS_WARNED_CAP {
                        strikes.clear();
                    }
                    strikes.insert(host, now);
                    return;
                }
            }
        }
        self.enter_passthrough(
            host,
            PINNED_PASSTHROUGH_TTL,
            err,
            "[traffic] client rejected the MITM certificate, falling back to passthrough",
        );
    }

    /// Tunnels `host` for `ttl`, warning the first time a host enters passthrough.
    fn enter_passthrough(
        &self,
        host: String,
        ttl: Duration,
        err: &dyn fmt::Display,
        msg: &'static str,
    ) {
        let now = Instant::now();
        let until = now + ttl;
        let mut guard = self.pass.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(&host) && guard.len() >= PASS_WARNED_CAP {
            guard.retain(|_, u| *u > now);
            if guard.len() >= PASS_WARNED_CAP {
                debug!(host = %host, "[traffic] passthrough table full, not adding");
                return;
            }
        }
        if !guard.contains_key(&host) {
            guard.insert(host.clone(), until);
            // A host that keeps failing re-enters passthrough every TTL: warn only the first time.
            let first = {
                let mut warned = self.pass_warned.lock().unwrap_or_else(|e| e.into_inner());
                if warned.len() >= PASS_WARNED_CAP {
                    warned.clear();
                }
                warned.insert(host.clone())
            };
            if first {
                warn!(host = %host, ttl_secs = ttl.as_secs(), err = %err, "{msg}");
            } else {
                debug!(host = %host, ttl_secs = ttl.as_secs(), err = %err, "{msg}");
            }
        }
    }

    pub(crate) fn tunneling(&self, host: &str) -> bool {
        let key = host
            .trim_matches(|c| c == '[' || c == ']')
            .to_ascii_lowercase();
        let mut guard = self.pass.lock().unwrap_or_else(|e| e.into_inner());
        let Some(&until) = guard.get(&key) else {
            return false;
        };
        if Instant::now() < until {
            true
        } else {
            guard.remove(&key);
            false
        }
    }
}

/// Validates an egress proxy URL (`http`, `https`, `socks5`, `socks5h`, `socks4` or
/// `socks4a`, non-empty host).
pub fn validate_proxy_url(raw: &str) -> Result<url::Url> {
    let raw = raw.trim();
    let u = match url::Url::parse(raw) {
        Ok(u) => u,
        Err(url::ParseError::RelativeUrlWithoutBase) => {
            return Err(ProxyUrlError::MissingScheme {
                raw: raw.to_owned(),
            }
            .into());
        }
        Err(source) => {
            return Err(ProxyUrlError::Parse {
                raw: raw.to_owned(),
                source,
            }
            .into());
        }
    };
    match u.scheme() {
        "http" | "https" | "socks5" | "socks5h" | "socks4" | "socks4a" => {}
        other => {
            return Err(ProxyUrlError::UnsupportedScheme {
                scheme: other.to_owned(),
            }
            .into());
        }
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err(ProxyUrlError::MissingHost {
            raw: raw.to_owned(),
        }
        .into());
    }
    Ok(u)
}

/// Validates an upstream of the proxy: a [`validate_proxy_url`] URL or
/// `wireguard://NAME[,NAME…][?mode=failover|rotate]`. A fragment is dropped: only the bridge of
/// the tunnels may carry the `#udp` marker.
pub fn validate_upstream_url(raw: &str) -> Result<url::Url> {
    if let Some(tunnels) = url::Url::parse(raw.trim())
        .ok()
        .and_then(crate::wg_upstream::validate_url)
    {
        return Ok(tunnels?);
    }
    let mut u = validate_proxy_url(raw)?;
    u.set_fragment(None);
    Ok(u)
}

pub(crate) fn host_only(hostport: &str) -> String {
    let raw = if let Some((h, _)) = split_host_port_strict(hostport) {
        h
    } else {
        hostport.to_owned()
    };
    raw.trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase()
}

pub(crate) fn split_host_port_strict(s: &str) -> Option<(String, String)> {
    if let Some(rest) = s.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = after.strip_prefix(':')?;
        if port.contains(':') {
            return None;
        }
        return Some((host.to_owned(), port.to_owned()));
    }
    let colon = s.rfind(':')?;
    // Multiple colons without brackets (bare IPv6) is not a valid host:port.
    if s[..colon].contains(':') {
        return None;
    }
    Some((s[..colon].to_owned(), s[colon + 1..].to_owned()))
}

pub(crate) fn normalize_search_host(raw: &str) -> Result<(String, String)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(Error::HostRequired);
    }
    let unparsable = || Error::UnparsableHost {
        raw: raw.to_owned(),
    };
    let (mut host, mut port) = if raw.contains("://") {
        // Parsed as recorded targets are (`http::Uri`), so an explicit default port stays.
        let u = raw.parse::<Uri>().map_err(|_| unparsable())?;
        let host = uri_hostname(&u);
        if host.is_empty() {
            return Err(unparsable());
        }
        (
            host.to_owned(),
            u.port().map(|p| p.as_str().to_owned()).unwrap_or_default(),
        )
    } else if let Some((h, p)) = split_host_port_strict(raw) {
        (h, p)
    } else if raw.starts_with('[') && raw.ends_with(']') && raw.len() >= 2 {
        (raw[1..raw.len() - 1].to_owned(), String::new())
    } else {
        (raw.to_owned(), String::new())
    };
    host = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_owned();
    if host.is_empty() {
        return Err(unparsable());
    }
    if !port.is_empty() {
        let p = port
            .parse::<i32>()
            .ok()
            .filter(|p| (1..=65535).contains(p))
            .ok_or_else(|| Error::InvalidPort { port: port.clone() })?;
        port = p.to_string();
    }
    Ok((host.to_lowercase(), port))
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(crate) fn unix_now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn is_loopback_addr(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

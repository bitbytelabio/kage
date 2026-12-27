//! State shared by an engine's script handle and its network workers.

pub(crate) mod http2;
pub(crate) mod http3;
pub(crate) mod single_packet;
pub(crate) mod single_packet_h3;
pub(crate) mod threaded;

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rhai::{Dynamic, FnPtr, Map};
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::Handle;
use tokio::sync::{Notify, OnceCell, watch};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::fingerprint::Learner;
use crate::gate::Gate;
use crate::log::Log;
use crate::record::ReqRecord;
use crate::script::Resolve;
use kage_wire::endpoint::{Endpoint, Scheme};
use kage_wire::http1::RawResponse;

pub(crate) const STATE_NEW: u8 = 0;
pub(crate) const STATE_LIVE: u8 = 1;
pub(crate) const STATE_QUEUED: u8 = 2;
pub(crate) const STATE_CANCELLED: u8 = 3;
pub(crate) const STATE_COMPLETED: u8 = 4;

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Signed microseconds from `from` to `to`.
pub(crate) fn signed_us(from: Instant, to: Instant) -> i64 {
    match to.checked_duration_since(from) {
        Some(d) => i64::try_from(d.as_micros()).unwrap_or(i64::MAX),
        None => -i64::try_from(from.duration_since(to).as_micros()).unwrap_or(i64::MAX),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EngineKind {
    Threaded,
    Http2,
    /// HTTP/3 over QUIC (https endpoints only).
    Http3,
}

impl EngineKind {
    /// Multiplexed engines: requests are translated to HTTP/2-style fields and gates fire as a
    /// single-packet batch.
    pub(crate) fn multiplexed(self) -> bool {
        matches!(self, Self::Http2 | Self::Http3)
    }
}

#[derive(Clone)]
pub(crate) struct EngineConfig {
    pub(crate) endpoint: Endpoint,
    pub(crate) kind: EngineKind,
    pub(crate) concurrent_connections: usize,
    pub(crate) requests_per_connection: usize,
    pub(crate) read_freq: usize,
    pub(crate) max_queue_size: usize,
    pub(crate) timeout: Duration,
    pub(crate) max_retries: u32,
    pub(crate) idle_timeout: Duration,
    pub(crate) callback: FnPtr,
    pub(crate) read_callback: Option<FnPtr>,
    pub(crate) read_size: usize,
    pub(crate) resume_ssl: bool,
    pub(crate) auto_start: bool,
    pub(crate) explode_on_early_read: bool,
    pub(crate) warm_local_connection: bool,
    pub(crate) fat_packet: bool,
    pub(crate) verify_certificates: bool,
}

enum Opt {
    Int(i64),
    Bool(bool),
    Str(String),
    Fn(FnPtr),
}

fn option(key: &str, value: &Dynamic, kind: &str) -> Result<Opt, String> {
    let wrong = || format!("request_engine: option '{key}' must be {kind}");
    match kind {
        "int" => value.as_int().map(Opt::Int).map_err(|_| wrong()),
        "bool" => value.as_bool().map(Opt::Bool).map_err(|_| wrong()),
        "string" => value
            .clone()
            .into_string()
            .map(Opt::Str)
            .map_err(|_| wrong()),
        _ => value
            .clone()
            .try_cast::<FnPtr>()
            .map(Opt::Fn)
            .ok_or_else(wrong),
    }
}

/// Largest `timeout` option, in seconds (an Intruder run's own ceiling): deadlines are
/// `now + timeout`.
const MAX_TIMEOUT_SECS: i64 = 86_400;
/// Largest `read_size` option: every connection allocates one read buffer this size.
const MAX_READ_SIZE: i64 = 1 << 20;

impl EngineConfig {
    /// `max_concurrent_connections` caps `concurrent_connections` (`0` = no cap).
    pub(crate) fn from_map(
        opts: &Map,
        max_concurrent_connections: usize,
    ) -> Result<EngineConfig, String> {
        let int = |key: &str, default: i64, min: i64, max: i64| -> Result<i64, String> {
            match opts.get(key) {
                None => Ok(default),
                Some(v) => match option(key, v, "int")? {
                    Opt::Int(i) if i < min => {
                        Err(format!("request_engine: option '{key}' must be >= {min}"))
                    }
                    Opt::Int(i) if i > max => {
                        Err(format!("request_engine: option '{key}' must be <= {max}"))
                    }
                    Opt::Int(i) => Ok(i),
                    _ => unreachable!("option() returns the requested kind"),
                },
            }
        };
        let boolean = |key: &str, default: bool| -> Result<bool, String> {
            match opts.get(key) {
                None => Ok(default),
                Some(v) => match option(key, v, "bool")? {
                    Opt::Bool(b) => Ok(b),
                    _ => unreachable!("option() returns the requested kind"),
                },
            }
        };
        let func = |key: &str| -> Result<Option<FnPtr>, String> {
            match opts.get(key) {
                None => Ok(None),
                Some(v) => match option(key, v, "function")? {
                    Opt::Fn(f) => Ok(Some(f)),
                    _ => unreachable!("option() returns the requested kind"),
                },
            }
        };
        const KNOWN: &[&str] = &[
            "endpoint",
            "engine",
            "concurrent_connections",
            "requests_per_connection",
            "pipeline",
            "max_queue_size",
            "timeout",
            "max_retries_per_request",
            "idle_timeout",
            "callback",
            "read_callback",
            "read_size",
            "resume_ssl",
            "auto_start",
            "explode_on_early_read",
            "warm_local_connection",
            "fat_packet",
            "verify_certificates",
        ];
        if let Some(key) = opts.keys().find(|k| !KNOWN.contains(&k.as_str())) {
            return Err(format!("request_engine: unknown option '{key}'"));
        }

        let endpoint = match opts.get("endpoint") {
            None => return Err("request_engine: option 'endpoint' is required".to_owned()),
            Some(v) => match option("endpoint", v, "string")? {
                Opt::Str(s) => Endpoint::parse(&s).map_err(|e| e.to_string())?,
                _ => unreachable!("option() returns the requested kind"),
            },
        };
        let kind = match opts.get("engine") {
            None => EngineKind::Threaded,
            Some(v) => match option("engine", v, "string")? {
                Opt::Str(s) => match s.to_ascii_lowercase().as_str() {
                    "threaded" | "burp" => EngineKind::Threaded,
                    "http2" | "burp2" | "spike" => EngineKind::Http2,
                    "http3" => EngineKind::Http3,
                    _ => {
                        return Err(format!(
                            "engine '{s}' is not supported; use threaded, http2 or http3"
                        ));
                    }
                },
                _ => unreachable!("option() returns the requested kind"),
            },
        };
        let requests_per_connection = int("requests_per_connection", 100, 1, i64::MAX)? as usize;
        let read_freq = match opts.get("pipeline") {
            None => 1,
            Some(v) => match (v.as_bool(), v.as_int()) {
                (Ok(true), _) => requests_per_connection,
                (Ok(false), _) => 1,
                (_, Ok(n)) if n > 1 => n as usize,
                (_, Ok(n)) if n >= 0 => 1,
                _ => {
                    return Err(
                        "request_engine: option 'pipeline' must be bool or int >= 0".to_owned()
                    );
                }
            },
        };
        let read_callback = func("read_callback")?;
        if read_callback.is_some() && kind != EngineKind::Threaded {
            return Err("read_callback needs the threaded engine".to_owned());
        }
        // Rejected, never clamped: the threaded gate check in `queue` compares against it.
        let cap = max_concurrent_connections;
        let default_conns = if cap == 0 { 50 } else { cap.min(50) as i64 };
        let concurrent_connections =
            int("concurrent_connections", default_conns, 1, i64::MAX)? as usize;
        if cap > 0 && concurrent_connections > cap {
            return Err(format!(
                "request_engine: option 'concurrent_connections' must be <= {cap}"
            ));
        }
        Ok(EngineConfig {
            endpoint,
            kind,
            concurrent_connections,
            requests_per_connection,
            read_freq,
            max_queue_size: int("max_queue_size", 100, 0, i64::MAX)? as usize,
            timeout: Duration::from_secs(int("timeout", 10, 1, MAX_TIMEOUT_SECS)? as u64),
            max_retries: u32::try_from(int("max_retries_per_request", 3, 0, i64::MAX)?)
                .unwrap_or(u32::MAX),
            idle_timeout: Duration::from_secs(int("idle_timeout", 0, 0, i64::MAX)? as u64),
            callback: match func("callback")? {
                Some(f) => f,
                None => FnPtr::new("handle_response").map_err(|e| e.to_string())?,
            },
            read_callback,
            read_size: int("read_size", 1024, 1, MAX_READ_SIZE)? as usize,
            resume_ssl: boolean("resume_ssl", true)?,
            auto_start: boolean("auto_start", true)?,
            explode_on_early_read: boolean("explode_on_early_read", false)?,
            warm_local_connection: boolean("warm_local_connection", true)?,
            fat_packet: boolean("fat_packet", false)?,
            verify_certificates: boolean("verify_certificates", false)?,
        })
    }
}

/// Who handles a completed request.
#[derive(Clone)]
pub(crate) enum Callback {
    /// The engine's `callback` (default `handle_response`); decorators apply to `handle_response`.
    Default(FnPtr),
    /// A per-queue `callback`; decorators never apply.
    Custom(FnPtr),
    /// An `engine.send` waiting on the script thread; no script callback.
    Sync(Arc<AtomicBool>),
}

pub(crate) struct Job {
    pub(crate) record: Arc<Mutex<ReqRecord>>,
    pub(crate) bytes: Arc<[u8]>,
    pub(crate) callback: Callback,
    pub(crate) gate: Option<Arc<Gate>>,
    /// The job was counted as ready on its gate.
    pub(crate) gate_reached: bool,
    pub(crate) pause_before: i64,
    pub(crate) pause_time_ms: u64,
    pub(crate) pause_markers: Vec<Vec<u8>>,
    pub(crate) delay_ms: u64,
    pub(crate) attempts: u32,
    pub(crate) head_request: bool,
    /// Translate to HTTP/2 the kettled way (`to_h2`).
    pub(crate) kettled: bool,
    /// The run's shared slot while the job is out for sending.
    pub(crate) slot: Option<crate::script::SendSlot>,
}

impl Job {
    /// Its gate has not released it: it takes a slot from the gate, not one of its own.
    pub(crate) fn awaits_gate(&self) -> bool {
        self.gate.as_ref().is_some_and(|g| !g.is_open())
    }

    /// Frees the slot of a job that goes back to the queue. One that still waits for its gate
    /// keeps it: the others of the gate hold theirs, so it must not wait for a slot again.
    pub(crate) fn release_slot(&mut self) {
        if !self.awaits_gate() {
            self.slot = None;
        }
    }
}

pub(crate) enum Event {
    Completed {
        engine: Arc<EngineCore>,
        record: Arc<Mutex<ReqRecord>>,
        callback: Callback,
        gate: Option<Arc<Gate>>,
    },
    Read {
        callback: FnPtr,
        data: String,
    },
}

#[derive(Default)]
struct Queues {
    retry: VecDeque<Job>,
    main: VecDeque<Job>,
}

#[derive(Default)]
pub(crate) struct JobQueue {
    inner: Mutex<Queues>,
    notify: Notify,
}

impl JobQueue {
    pub(crate) fn push(&self, job: Job) {
        lock(&self.inner).main.push_back(job);
        self.notify.notify_one();
    }

    pub(crate) fn push_retry(&self, job: Job) {
        lock(&self.inner).retry.push_back(job);
        self.notify.notify_one();
    }

    pub(crate) fn try_next(&self) -> Option<Job> {
        let mut q = lock(&self.inner);
        q.retry.pop_front().or_else(|| q.main.pop_front())
    }

    /// The next job when it waits for its gate.
    fn try_next_gated(&self) -> Option<Job> {
        let mut q = lock(&self.inner);
        if q.retry.is_empty() {
            q.main.pop_front_if(|j| j.awaits_gate())
        } else {
            q.retry.pop_front_if(|j| j.awaits_gate())
        }
    }

    pub(crate) fn main_len(&self) -> usize {
        lock(&self.inner).main.len()
    }

    fn is_empty(&self) -> bool {
        let q = lock(&self.inner);
        q.retry.is_empty() && q.main.is_empty()
    }

    fn clear(&self) {
        let mut q = lock(&self.inner);
        q.retry.clear();
        q.main.clear();
    }

    /// Waits until a job is queued, without taking it; `false` once `cancel` fires.
    pub(crate) async fn ready(&self, cancel: &CancellationToken) -> bool {
        loop {
            let mut notified = pin!(self.notify.notified());
            notified.as_mut().enable();
            if cancel.is_cancelled() {
                return false;
            }
            {
                let q = lock(&self.inner);
                if !(q.retry.is_empty() && q.main.is_empty()) {
                    return true;
                }
            }
            tokio::select! {
                () = notified => {}
                () = cancel.cancelled() => return false,
            }
        }
    }

    /// Waits for the next job; `None` once `cancel` fires. Cancel-safe.
    pub(crate) async fn next_job(&self, cancel: &CancellationToken) -> Option<Job> {
        loop {
            let mut notified = pin!(self.notify.notified());
            notified.as_mut().enable();
            if cancel.is_cancelled() {
                return None;
            }
            if let Some(job) = self.try_next() {
                return Some(job);
            }
            tokio::select! {
                () = notified => {}
                () = cancel.cancelled() => return None,
            }
        }
    }
}

pub(crate) trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

pub(crate) type BoxIo = Box<dyn Io>;

/// What a run gives its engines: the pause flag and the response observer.
#[derive(Clone, Default)]
pub(crate) struct RunHooks {
    pub(crate) pause: Option<watch::Receiver<bool>>,
    pub(crate) on_response: Option<crate::script::OnResponse>,
    pub(crate) slots: Option<Arc<dyn crate::script::SendSlots>>,
    pub(crate) upstream: Option<crate::script::UpstreamFor>,
    pub(crate) upstream_tls: Option<Arc<kage_engine::UpstreamTlsPolicy>>,
    #[cfg(feature = "browser-fingerprint")]
    pub(crate) fingerprint: Option<Arc<kage_engine::ClientFingerprint>>,
}

pub(crate) struct EngineCore {
    pub(crate) cfg: EngineConfig,
    tls: Option<Arc<ClientConfig>>,
    /// QUIC crypto of the HTTP/3 engine (built once, under the upstream TLS policy).
    quic_crypto: Option<Arc<dyn kage_quic::quinn::crypto::ClientConfig>>,
    pub(crate) run_state: AtomicU8,
    pub(crate) queue: JobQueue,
    pub(crate) gates: Mutex<HashMap<String, Arc<Gate>>>,
    /// Queued jobs whose completion has not been dispatched yet; touched on the script thread.
    pub(crate) outstanding: AtomicUsize,
    pub(crate) sent: AtomicU64,
    pub(crate) connections: AtomicU64,
    pub(crate) retries: AtomicU64,
    pub(crate) perma_fails: AtomicU64,
    pub(crate) start: Instant,
    pub(crate) last_life: Mutex<Instant>,
    pub(crate) cancel: CancellationToken,
    events: mpsc::Sender<Event>,
    pub(crate) rt: Handle,
    pub(crate) ignore_length: AtomicBool,
    /// Set when a non-streaming run lifted `max_queue_size`.
    pub(crate) unbounded: AtomicBool,
    pub(crate) user_state: Mutex<Map>,
    /// Bytes held in the `user_state` of every engine of the run.
    pub(crate) user_state_bytes: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) learner: Mutex<Learner>,
    pub(crate) log: Log,
    resolve: Option<Resolve>,
    /// What `resolve` answered for the endpoint; asked once per engine.
    addrs: OnceCell<Result<Vec<SocketAddr>, String>>,
    /// While `true`, workers take no new job (a paused run).
    pause: Option<watch::Receiver<bool>>,
    on_response: Option<crate::script::OnResponse>,
    /// The run's shared cap on requests in flight.
    slots: Option<Arc<dyn crate::script::SendSlots>>,
    /// The upstream proxy route of the run.
    upstream: Option<crate::script::UpstreamFor>,
    upstream_tls: Option<Arc<kage_engine::UpstreamTlsPolicy>>,
    /// The TLS hello HTTPS connections present and the policy they verify with.
    #[cfg(feature = "browser-fingerprint")]
    fingerprint: Option<(
        Arc<kage_engine::ClientFingerprint>,
        kage_engine::UpstreamTlsPolicy,
    )>,
}

impl EngineCore {
    pub(crate) fn new(
        cfg: EngineConfig,
        events: mpsc::Sender<Event>,
        rt: Handle,
        log: Log,
        resolve: Option<Resolve>,
        tls_policy: Option<&kage_engine::UpstreamTlsPolicy>,
        hooks: RunHooks,
    ) -> Result<EngineCore, String> {
        let target = cfg.endpoint.target();
        let quic_crypto = match (cfg.endpoint.scheme, cfg.kind) {
            (Scheme::Https, EngineKind::Http3) => Some(match tls_policy {
                Some(p) => kage_engine::quic_crypto(&p.or_verify(cfg.verify_certificates), &target)
                    .map_err(|e| format!("request_engine: TLS setup: {e}"))?,
                None => kage_quic::quic::rustls_client_crypto(
                    !cfg.verify_certificates,
                    vec![b"h3".to_vec()],
                ),
            }),
            _ => None,
        };
        let tls = match (cfg.endpoint.scheme, cfg.kind) {
            (Scheme::Http, EngineKind::Http3) => {
                return Err("request_engine: http3 needs an https endpoint".to_owned());
            }
            (Scheme::Http, _) | (Scheme::Https, EngineKind::Http3) => None,
            (Scheme::Https, kind) => {
                let alpn = match kind {
                    EngineKind::Threaded => b"http/1.1".to_vec(),
                    EngineKind::Http2 | EngineKind::Http3 => b"h2".to_vec(),
                };
                let mut tls = match tls_policy {
                    Some(p) => p
                        .or_verify(cfg.verify_certificates)
                        .client_config(&target, vec![alpn]),
                    None => {
                        kage_engine::build_upstream_tls_config(!cfg.verify_certificates, vec![alpn])
                    }
                }
                .map_err(|e| format!("request_engine: TLS setup: {e}"))?;
                if !cfg.resume_ssl {
                    tls.resumption = rustls::client::Resumption::disabled();
                }
                Some(Arc::new(tls))
            }
        };
        #[cfg(feature = "browser-fingerprint")]
        let fingerprint = match (hooks.fingerprint, cfg.endpoint.scheme, cfg.kind) {
            (Some(_), _, EngineKind::Http3) => {
                return Err("fingerprint is not supported with the http3 engine".to_owned());
            }
            (Some(fp), Scheme::Https, _) => Some((
                fp,
                tls_policy
                    .cloned()
                    .unwrap_or_else(kage_engine::UpstreamTlsPolicy::insecure)
                    .or_verify(cfg.verify_certificates),
            )),
            _ => None,
        };
        let now = Instant::now();
        Ok(EngineCore {
            cfg,
            tls,
            quic_crypto,
            run_state: AtomicU8::new(STATE_NEW),
            queue: JobQueue::default(),
            gates: Mutex::new(HashMap::new()),
            outstanding: AtomicUsize::new(0),
            sent: AtomicU64::new(0),
            connections: AtomicU64::new(0),
            retries: AtomicU64::new(0),
            perma_fails: AtomicU64::new(0),
            start: now,
            last_life: Mutex::new(now),
            cancel: CancellationToken::new(),
            events,
            rt,
            ignore_length: AtomicBool::new(false),
            unbounded: AtomicBool::new(false),
            user_state: Mutex::new(Map::new()),
            user_state_bytes: Arc::default(),
            learner: Mutex::new(Learner::default()),
            log,
            resolve,
            addrs: OnceCell::new(),
            pause: hooks.pause,
            on_response: hooks.on_response,
            slots: hooks.slots,
            upstream: hooks.upstream,
            upstream_tls: hooks.upstream_tls,
            #[cfg(feature = "browser-fingerprint")]
            fingerprint,
        })
    }

    /// Shows a response head to the run's `on_response` observer.
    pub(crate) fn responded(&self, head: &[u8]) {
        if let Some(cb) = &self.on_response {
            cb(&self.cfg.endpoint.host, head);
        }
    }

    /// Waits while the run is paused; returns `false` if cancelled while waiting.
    async fn wait_unpaused(&self) -> bool {
        if let Some(p) = &self.pause {
            let mut p = p.clone();
            tokio::select! {
                // A dropped sender cannot pause any more: go on.
                _ = p.wait_for(|paused| !*paused) => {}
                () = self.cancel.cancelled() => return false,
            }
        }
        !self.cancel.is_cancelled()
    }

    /// The next job to send, once the run is not paused and (with shared slots) a slot is
    /// free; `None` when cancelled. A job that waits for its gate comes without a slot, see
    /// [`EngineCore::seat`]. Cancel-safe: dropping it can only drop a slot, never a job.
    pub(crate) async fn next_job(&self) -> Option<Job> {
        loop {
            if !self.wait_unpaused().await {
                return None;
            }
            let Some(slots) = &self.slots else {
                return self.queue.next_job(&self.cancel).await;
            };
            if !self.queue.ready(&self.cancel).await {
                return None;
            }
            if let Some(job) = self.queue.try_next_gated() {
                return Some(job);
            }
            let slot = tokio::select! {
                s = slots.acquire(&self.cfg.endpoint.host) => s,
                () = self.cancel.cancelled() => return None,
            };
            let slot = match slot {
                Ok(s) => s,
                Err(e) => {
                    self.cancel(&format!("Pool: {e}"));
                    return None;
                }
            };
            // Another worker may have taken the job meanwhile: the slot goes back.
            if let Some(mut job) = self.queue.try_next() {
                if !job.awaits_gate() {
                    job.slot = Some(slot);
                }
                return Some(job);
            }
        }
    }

    /// Acquires one shared send slot per job in a single-packet batch. Returns `false` if
    /// cancelled/errored.
    pub(crate) async fn acquire_batch_slots(self: &Arc<Self>, jobs: &mut Vec<Job>) -> bool {
        if jobs.is_empty() || self.slots.is_none() {
            return self.wait_unpaused().await;
        }
        let Some(got) = self.acquire_slots(jobs.len()).await else {
            return false;
        };
        let cap = got.len();
        if jobs.len() > cap {
            for job in jobs.split_off(cap) {
                self.fail_permanently(job, over_capacity(cap));
            }
        }
        for (job, slot) in jobs.iter_mut().zip(got) {
            job.slot = Some(slot);
        }
        true
    }

    /// Gives `gate`, which starts to open, the shared slots of all its requests. Takes them only
    /// once no request queued ahead of those can need one, or neither would ever go out.
    pub(crate) async fn seat_gate(self: Arc<Self>, gate: Arc<Gate>) {
        tokio::select! {
            () = gate.all_arrived() => {}
            () = self.cancel.cancelled() => return,
        }
        if let Some(slots) = self.acquire_slots(gate.size()).await {
            gate.set_seats(slots);
        }
    }

    /// Whether `job` may go out: one waiting for its gate first waits for a slot of that gate.
    /// Fails the job when the gate has none left for it.
    pub(crate) async fn seat(self: &Arc<Self>, mut job: Job) -> Option<Job> {
        if self.slots.is_some()
            && job.slot.is_none()
            && job.awaits_gate()
            && let Some(gate) = job.gate.clone()
        {
            job.slot = gate.seat().await;
            if job.slot.is_none() {
                let cap = self.slots.as_ref().map_or(0, |s| s.capacity());
                self.fail_permanently(job, over_capacity(cap));
                return None;
            }
        }
        Some(job)
    }

    /// Takes `need` shared slots at once (waiting out pause and host back-off first), so gated
    /// requests respect resource pool concurrency without deadlocking across concurrent gates:
    /// a gate never holds some of its slots while it waits for the others. Fewer when the pool
    /// became smaller than `need`; `None` if cancelled/errored.
    async fn acquire_slots(&self, need: usize) -> Option<Vec<crate::script::SendSlot>> {
        let slots = self.slots.as_ref()?;
        // Paced (rate, spacing, back-off) once per gate: a retry after contention takes plain
        // slots, so waiting for room never spends the host's rate tokens.
        let mut paced = false;
        loop {
            if !self.wait_unpaused().await {
                return None;
            }
            // The pool may shrink while the gate waits.
            let need = need.min(slots.capacity().max(1));
            let mut got = Vec::with_capacity(need);
            if !paced {
                let first = tokio::select! {
                    s = slots.acquire(&self.cfg.endpoint.host) => s,
                    () = self.cancel.cancelled() => return None,
                };
                match first {
                    Ok(s) => got.push(s),
                    Err(e) => {
                        self.cancel(&format!("Pool: {e}"));
                        return None;
                    }
                }
                paced = true;
            }
            while got.len() < need {
                match slots.try_acquire_burst() {
                    Some(s) => got.push(s),
                    None => break,
                }
            }
            if got.len() == need {
                return Some(got);
            }
            // Another concurrent job holds some permits: drop ours and retry shortly so two
            // concurrent gates cannot deadlock each other.
            drop(got);
            tokio::select! {
                () = tokio::time::sleep(Duration::from_millis(15)) => {}
                () = self.cancel.cancelled() => return None,
            }
        }
    }

    /// Another queued job for a pipelined batch; with shared slots only while one is free now
    /// and the host is not backed off (attached to the job).
    pub(crate) fn try_next_slotted(&self) -> Option<Job> {
        let Some(slots) = &self.slots else {
            return self.queue.try_next();
        };
        // A slot takes a rate token and a start: only when there is a job to spend them on.
        if self.queue.is_empty() {
            return None;
        }
        let slot = slots.try_acquire(&self.cfg.endpoint.host)?;
        let mut job = self.queue.try_next()?;
        if !job.awaits_gate() {
            job.slot = Some(slot);
        }
        Some(job)
    }

    pub(crate) fn state(&self) -> u8 {
        self.run_state.load(Ordering::SeqCst)
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.state() == STATE_CANCELLED
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.state() >= STATE_CANCELLED
    }

    pub(crate) fn touch(&self) {
        *lock(&self.last_life) = Instant::now();
    }

    pub(crate) fn us_since_start(&self, at: Instant) -> i64 {
        signed_us(self.start, at)
    }

    /// Spawns the connection workers once; connections open when a worker holds a job.
    pub(crate) fn start(self: &Arc<Self>) {
        if self
            .run_state
            .compare_exchange(STATE_NEW, STATE_LIVE, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        self.log.line(&format!(
            "Establishing {} connections to {}",
            self.cfg.concurrent_connections, self.cfg.endpoint
        ));
        for _ in 0..self.cfg.concurrent_connections {
            let core = Arc::clone(self);
            match self.cfg.kind {
                EngineKind::Threaded => self.rt.spawn(threaded::worker(core)),
                EngineKind::Http2 => self.rt.spawn(http2::worker(core)),
                EngineKind::Http3 => self.rt.spawn(http3::worker(core)),
            };
        }
    }

    /// Sends a finished (or permanently failed) job to the script thread.
    pub(crate) fn complete(self: &Arc<Self>, job: Job) {
        self.touch();
        let _ = self.events.send(Event::Completed {
            engine: Arc::clone(self),
            record: job.record,
            callback: job.callback,
            gate: job.gate,
        });
    }

    pub(crate) fn read_event(&self, data: &[u8]) {
        if let Some(cb) = &self.cfg.read_callback {
            let _ = self.events.send(Event::Read {
                callback: cb.clone(),
                data: kage_wire::bytes::latin1_decode(data),
            });
        }
    }

    /// Stores the response of `job` and completes it.
    pub(crate) fn finish(
        self: &Arc<Self>,
        job: Job,
        connection_id: &str,
        sent: Instant,
        resp: RawResponse,
    ) {
        {
            let mut rec = lock(&job.record);
            rec.connection_id = connection_id.to_owned();
            rec.sent_us = self.us_since_start(sent);
            rec.ttfb_us = signed_us(sent, resp.header_end_at);
            rec.ttlb_us = signed_us(sent, resp.body_end_at);
            rec.arrival_us = self.us_since_start(resp.header_end_at);
            self.responded(&resp.head);
            let mut response = resp.head;
            response.extend_from_slice(&resp.body);
            rec.set_response(Some(response));
            rec.error = None;
            if let Some(gate) = &job.gate {
                gate.record_answer(rec.id, rec.ttfb_us);
            }
        }
        self.complete(job);
    }

    /// A retried gated HTTP/2 or HTTP/3 job would go out on an ordinary stream, without its
    /// gate.
    fn retry_breaks_gate(&self, job: &Job) -> bool {
        self.cfg.kind.multiplexed() && job.gate.is_some()
    }

    /// Puts back a job that the server never processed, without counting an attempt.
    pub(crate) fn requeue(self: &Arc<Self>, mut job: Job) {
        if self.is_cancelled() {
            return;
        }
        if self.retry_breaks_gate(&job) {
            return self.fail_permanently(job, "not processed by the server".to_owned());
        }
        unreach_gate(&mut job);
        job.release_slot();
        self.queue.push_retry(job);
    }

    /// Fails `job` permanently without retrying (even when `max_retries == u32::MAX`).
    pub(crate) fn fail_permanently(self: &Arc<Self>, job: Job, err: String) {
        if self.is_cancelled() {
            return;
        }
        let id = lock(&job.record).id;
        self.perma_fails.fetch_add(1, Ordering::Relaxed);
        self.log.line(&format!(
            "Skipping word due to multiple failures: {id} ({err})"
        ));
        if let Some(gate) = &job.gate
            && !job.gate_reached
        {
            gate.report_ready_without_waiting();
        }
        {
            let mut rec = lock(&job.record);
            rec.error = Some(err);
            rec.set_response(None);
        }
        self.complete(job);
    }

    pub(crate) fn retry_or_fail(self: &Arc<Self>, mut job: Job, err: String) {
        if self.is_cancelled() {
            return;
        }
        if self.retry_breaks_gate(&job) {
            return self.fail_permanently(job, err);
        }
        job.attempts = job.attempts.saturating_add(1);
        let id = lock(&job.record).id;
        if job.attempts <= self.cfg.max_retries {
            self.retries.fetch_add(1, Ordering::Relaxed);
            self.log.line(&format!(
                "Autorecovering error ({err}); retrying request {id}"
            ));
            unreach_gate(&mut job);
            job.release_slot();
            self.queue.push_retry(job);
            return;
        }
        self.fail_permanently(job, err);
    }

    /// Total active (not yet completed) requests sitting on gates that were never opened.
    pub(crate) fn unopened_gate_active(&self) -> usize {
        lock(&self.gates)
            .values()
            .filter(|g| !g.is_opening())
            .map(|g| g.active())
            .sum()
    }

    pub(crate) fn cancel(&self, reason: &str) {
        if self.is_finished() {
            return;
        }
        self.log.line(reason);
        self.run_state.store(STATE_CANCELLED, Ordering::SeqCst);
        self.cancel.cancel();
        self.queue.clear();
        for gate in lock(&self.gates).values() {
            lock(&gate.pending).clear();
        }
        self.outstanding.store(0, Ordering::SeqCst);
    }

    pub(crate) fn finish_summary(&self) {
        let secs = self.start.elapsed().as_secs_f64();
        let sent = self.sent.load(Ordering::Relaxed);
        self.log
            .line(&format!("Completed run on {}", self.cfg.endpoint));
        self.log.line(&format!(
            "Sent {sent} requests over {} connections in {secs:.1} seconds",
            self.connections.load(Ordering::Relaxed)
        ));
        self.log.line(&format!(
            "RPS: {:.0}",
            if secs > 0.0 { sent as f64 / secs } else { 0.0 }
        ));
    }

    /// The addresses `resolve` allows for the endpoint, asked once per engine. Not under the
    /// connect timeout: the answer may wait on a human approval.
    async fn allowed_addrs(&self, resolve: &Resolve) -> Result<Vec<SocketAddr>, String> {
        let ep = &self.cfg.endpoint;
        let ask = self.addrs.get_or_init(|| resolve(ep.host.clone(), ep.port));
        let addrs = tokio::select! {
            res = ask => res.clone()?,
            () = self.cancel.cancelled() => return Err("engine cancelled".to_owned()),
        };
        if addrs.is_empty() {
            return Err(format!("no address allowed for {}", ep.host));
        }
        Ok(addrs)
    }

    /// Opens a QUIC connection to the endpoint offering ALPN `h3` (HTTP/3 engine).
    /// The upstream proxy this engine's TCP connections go through.
    fn proxy(&self) -> Option<url::Url> {
        let ep = &self.cfg.endpoint;
        self.upstream
            .as_ref()
            .and_then(|f| f(&kage_scope::join_host_port(&ep.host, &ep.port.to_string())))
    }

    pub(crate) async fn connect_quic(&self) -> Result<kage_quic::quinn::Connection, String> {
        let socket = kage_engine::h3_socket(self.proxy().as_ref()).map_err(|e| e.to_string())?;
        let ep = &self.cfg.endpoint;
        let addrs = match &self.resolve {
            Some(resolve) => self.allowed_addrs(resolve).await?,
            None => tokio::time::timeout(
                self.cfg.timeout,
                tokio::net::lookup_host((ep.host.as_str(), ep.port)),
            )
            .await
            .map_err(|_| format!("resolve {} timed out", ep.host))?
            .map_err(|e| format!("resolve {}: {e}", ep.host))?
            .collect(),
        };
        let crypto = self
            .quic_crypto
            .clone()
            .ok_or("request_engine: QUIC needs the http3 engine")?;
        let host = ep.host.trim_matches(|c| c == '[' || c == ']');
        let mut opts = kage_quic::quic::DialOptions::new(addrs, host, crypto, self.cfg.timeout);
        opts.socket = socket;
        kage_quic::quic::dial(opts).await.map_err(|e| e.to_string())
    }

    /// Opens a TCP connection to the endpoint, plus TLS for https. Returns the negotiated ALPN.
    pub(crate) async fn connect(&self) -> Result<(BoxIo, Option<Vec<u8>>), String> {
        let ep = &self.cfg.endpoint;
        let addrs = match &self.resolve {
            Some(resolve) => Some(self.allowed_addrs(resolve).await?),
            None => None,
        };
        let tcp: BoxIo = match self.proxy() {
            Some(proxy) => {
                // Through the route's proxy: each allowed address (or the name), one deadline.
                let targets: Vec<String> = match &addrs {
                    Some(a) => a.iter().map(ToString::to_string).collect(),
                    None => vec![kage_scope::join_host_port(&ep.host, &ep.port.to_string())],
                };
                // An HTTPS upstream proxy is verified like the target when the engine asks to.
                let tls = Arc::new(
                    self.upstream_tls
                        .as_deref()
                        .cloned()
                        .unwrap_or_else(kage_engine::UpstreamTlsPolicy::insecure)
                        .or_verify(self.cfg.verify_certificates),
                );
                let deadline = tokio::time::Instant::now() + self.cfg.timeout;
                let mut last = "the route allows no address".to_owned();
                let mut io = None;
                for t in targets {
                    match tokio::time::timeout_at(
                        deadline,
                        kage_engine::dial_upstream(Some(&proxy), &t, &tls),
                    )
                    .await
                    {
                        Ok(Ok(c)) => {
                            io = Some(c);
                            break;
                        }
                        Ok(Err(e)) => last = e.to_string(),
                        Err(_) => return Err("connect timed out".to_owned()),
                    }
                }
                Box::new(io.ok_or(last)?)
            }
            None => Box::new(
                kage_wire::connect_tcp(addrs.as_deref(), &ep.host, ep.port, self.cfg.timeout)
                    .await
                    .map_err(|e| match e {
                        kage_wire::WireError::Timeout => "connect timed out".to_owned(),
                        kage_wire::WireError::Dial(e) => e,
                        other => other.to_string(),
                    })?,
            ),
        };
        #[cfg(feature = "browser-fingerprint")]
        if let Some((fp, policy)) = &self.fingerprint {
            let host = ep.host.trim_matches(|c| c == '[' || c == ']');
            let io: kage_engine::BoxUpstreamIo = Box::new(UpIo(tcp));
            let handshake = async {
                match self.cfg.kind {
                    EngineKind::Http2 => {
                        kage_engine::connect_fingerprinted_tls_h2(io, fp, host, policy).await
                    }
                    _ => kage_engine::connect_fingerprinted_tls_h1(io, fp, host, policy).await,
                }
            };
            let (stream, alpn) = tokio::time::timeout(self.cfg.timeout, handshake)
                .await
                .map_err(|_| "TLS handshake timed out".to_owned())?
                .map_err(|e| format!("TLS (fingerprint): {e}"))?;
            if self.cfg.kind == EngineKind::Http2 && alpn.as_deref() != Some(b"h2") {
                return Err("TLS (fingerprint): the server did not choose h2".to_owned());
            }
            return Ok((Box::new(stream), alpn));
        }
        let Some(tls) = &self.tls else {
            return Ok((tcp, None));
        };
        let name =
            kage_engine::server_name_for_upstream("", &ep.host).map_err(|e| e.to_string())?;
        let stream = tokio::time::timeout(
            self.cfg.timeout,
            TlsConnector::from(Arc::clone(tls)).connect(name, tcp),
        )
        .await
        .map_err(|_| "TLS handshake timed out".to_owned())?
        .map_err(|e| format!("TLS: {e}"))?;
        let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Ok((Box::new(stream), alpn))
    }
}

/// An engine connection handed to kage-engine's fingerprinted TLS client.
#[cfg(feature = "browser-fingerprint")]
struct UpIo(BoxIo);

#[cfg(feature = "browser-fingerprint")]
impl AsyncRead for UpIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

#[cfg(feature = "browser-fingerprint")]
impl AsyncWrite for UpIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(feature = "browser-fingerprint")]
impl kage_engine::UpstreamIo for UpIo {}

/// A job that reached its gate and must be sent again waits on the gate again.
fn over_capacity(cap: usize) -> String {
    format!("gate exceeds pool max_concurrent ({cap})")
}

fn unreach_gate(job: &mut Job) {
    if job.gate_reached
        && let Some(gate) = &job.gate
        && !gate.is_open()
    {
        gate.rewait();
    }
    job.gate_reached = false;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn quic_never_goes_around_the_upstream() {
        let origin = kage_quic::testing::spawn_origin(|_| http::Response::default());
        let mut opts = Map::new();
        opts.insert("endpoint".into(), format!("https://{origin}").into());
        opts.insert("engine".into(), "http3".into());
        for (proxy, want) in [
            (
                "http://127.0.0.1:1",
                "HTTP/3 cannot go through an upstream proxy",
            ),
            (
                "socks5h://us:token@127.0.0.1:1#udp",
                "socks5 dial 127.0.0.1:1",
            ),
        ] {
            let proxy = url::Url::parse(proxy).expect("url");
            let hooks = RunHooks {
                upstream: Some(Arc::new(move |_: &str| Some(proxy.clone()))),
                ..RunHooks::default()
            };
            let cfg = EngineConfig::from_map(&opts, 0).expect("config");
            let (events, _rx) = mpsc::channel();
            let core =
                EngineCore::new(cfg, events, Handle::current(), Log(None), None, None, hooks)
                    .expect("engine");
            let err = core
                .connect_quic()
                .await
                .expect_err("the origin answers a direct dial");
            assert!(err.contains(want), "{err}");
        }
    }
}

//! Running an attack script: compile, run `queue_requests`, dispatch completions, collect rows.

mod api;
mod dispatch;
pub(crate) mod http;
pub(crate) mod insertion;

use std::collections::HashMap;
use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};

use rhai::{AST, Array, CallFnOptions, Dynamic, Engine, Map, Scope};
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

use crate::Error;
use crate::engine::{EngineCore, Event, lock};
use crate::filters::Filters;
use crate::log::{Log, LogSink};
use crate::record::TableRow;
use crate::template::normalize_line_endings;
use api::{ReqHandle, TargetHandle, WordlistsHandle};
use kage_wire::bytes::latin1_decode;

/// Called with each row as soon as the script adds it to the table.
pub type TableSink = Arc<dyn Fn(&TableRow) + Send + Sync>;

/// Opens a file for `read_lines` / `read_file`; the error becomes the script error's text.
pub type OpenFile = Arc<dyn Fn(&str) -> Result<File, String> + Send + Sync>;

/// Resolves an engine endpoint's host and port to the only addresses the engine may connect
/// to. Called once per engine, before its first connection and outside the connect timeout.
pub use kage_wire::Resolve;

/// Vets each request as it is queued, with the engine endpoint and the request bytes after
/// payload substitution; an error fails that `queue` call.
pub type CheckRequest =
    Arc<dyn Fn(&kage_wire::endpoint::Endpoint, &[u8]) -> Result<(), String> + Send + Sync>;

/// The upstream proxy for an engine's `host:port` (`--upstream`/`net.routes`); `None`: direct.
pub type UpstreamFor = Arc<dyn Fn(&str) -> Option<url::Url> + Send + Sync>;

/// A slot in a shared cap on requests in flight; dropping it frees the slot.
pub type SendSlot = Box<dyn Send + Sync>;

/// A shared cap on requests in flight (a kage resource pool): engines take a slot before
/// sending a job and hold it until the job completes or goes back to the queue.
pub trait SendSlots: Send + Sync {
    /// Slots in total (more unopened gated requests would deadlock).
    fn capacity(&self) -> usize;
    /// Waits for a slot for `host` (including back-off and spacing); an error cancels the engine.
    fn acquire<'a>(
        &'a self,
        host: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<SendSlot, String>> + Send + 'a>>;
    /// A slot for `host` if one is free now and `host` is not backed off (pipelined batch).
    fn try_acquire(&self, host: &str) -> Option<SendSlot>;
    /// A concurrency slot for an additional request in an already-admitted single-packet burst
    /// (does not re-apply inter-request spacing between requests in the same packet).
    fn try_acquire_burst(&self) -> Option<SendSlot> {
        self.try_acquire("")
    }
}

/// Sees every response as it arrives: the engine endpoint's host and the response head (status
/// line and headers), e.g. to back off a host that answers 429.
pub type OnResponse = Arc<dyn Fn(&str, &[u8]) + Send + Sync>;

/// The identity a run sends as (a FUJIN task persona).
pub trait RunPersona: Send + Sync {
    /// Rewrites each request as it is queued or sent, after payload substitution and before
    /// `CheckRequest`, with the engine endpoint's scheme; an error fails that call.
    fn apply(&self, scheme: &str, request: Vec<u8>) -> Result<Vec<u8>, String>;
    /// `persona_learn(req)`: the `Set-Cookie` values of the response to `request`.
    fn learn(&self, scheme: &str, request: &[u8], set_cookies: &[&str]);
    /// `persona_refresh()`: blocks the script thread until the persona refreshed.
    fn refresh(&self) -> Result<(), String>;
}

/// Following 3xx answers like Burp's Redirections: at most `max` hops per request, to URLs
/// `allow` accepts. A followed request's row shows the final response; its hops are kept.
#[derive(Clone)]
pub struct Redirects {
    pub max: u32,
    pub allow: Arc<dyn Fn(&str) -> bool + Send + Sync>,
}

#[derive(Default)]
pub struct RunConfig {
    /// Rhai source defining `queue_requests(target, wordlists)` and `handle_response(req, interesting)`.
    pub script: String,
    /// The base request (`target.req`), raw HTTP/1.
    pub request: Vec<u8>,
    /// More raw HTTP/1 requests (`target.reqs`), e.g. a Repeater send group.
    pub requests: Vec<Vec<u8>>,
    /// `target.endpoint`.
    pub endpoint: String,
    /// `target.base_input`.
    pub base_input: String,
    pub on_table_add: Option<TableSink>,
    /// Diagnostics and script output; stderr and stdout when `None`.
    pub log: Option<LogSink>,
    /// `None` lets `read_lines` / `read_file` open any path.
    pub open_file: Option<OpenFile>,
    /// `None` connects by host name.
    pub resolve: Option<Resolve>,
    /// Optional UDP/QUIC resolver for HTTP/3 engines (falls back to `scope_gate` `"udp"`, then
    /// `resolve`).
    pub resolve_udp: Option<Resolve>,
    /// Optional scope gate used to route TCP (`"tcp"`) and HTTP/3 (`"udp"`) connections with the
    /// exact transport network.
    pub scope_gate: Option<Arc<dyn kage_scope::ScopeGate>>,
    /// Upstream TLS (verification, extra CAs, client certificates) of HTTP/1 and HTTP/2
    /// engines; `None` uses each engine's `verify_certificates` alone.
    pub tls_policy: Option<kage_engine::UpstreamTlsPolicy>,
    /// `None` queues every request.
    pub check_request: Option<CheckRequest>,
    /// `None` sends requests as queued; `persona_learn` / `persona_refresh` throw.
    pub persona: Option<Arc<dyn RunPersona>>,
    /// Caps on what the script may use; the default caps nothing.
    pub limits: Limits,
    /// Cancelling it cancels every engine and stops the script.
    pub cancel: CancellationToken,
    /// While it reads `true`, engines take no new request from their queues (requests in
    /// flight finish): a paused run.
    pub pause: Option<tokio::sync::watch::Receiver<bool>>,
    /// `None` lets responses pass unobserved.
    pub on_response: Option<OnResponse>,
    /// `None` sends without a shared cap.
    pub slots: Option<Arc<dyn SendSlots>>,
    /// Upstream proxy for an engine's `host:port` (`--upstream`/`net.routes`); `None` or a
    /// `None` answer dials directly; HTTP/3 engines refuse a proxy.
    pub upstream: Option<UpstreamFor>,
    /// TLS policy for an `https://` upstream proxy; `None`: insecure.
    pub upstream_tls: Option<Arc<kage_engine::UpstreamTlsPolicy>>,
    /// Wordlists added to the bundled ones as `wordlists.<name>`, iterated line by line like
    /// them. A name must match `[a-z][a-z0-9_]*` and differ from every bundled wordlist and from
    /// `observed_words`, `clipboard`, `bruteforce`; otherwise `run` fails with `Error::Wordlist`.
    pub extra_wordlists: Vec<(String, Arc<str>)>,
    /// `None` delivers 3xx answers as they are.
    pub redirects: Option<Redirects>,
    /// HTTPS connections of HTTP/1 and HTTP/2 engines present this TLS ClientHello (the
    /// HTTP/2 frames stay the engine's own); an HTTP/3 engine refuses it.
    #[cfg(feature = "browser-fingerprint")]
    pub fingerprint: Option<kage_engine::ClientFingerprint>,
}

/// Getters on `wordlists` other than the bundled lists.
const FIXED_WORDLIST_GETTERS: [&str; 3] = ["observed_words", "clipboard", "bruteforce"];

fn check_extra_wordlists(extra: &[(String, Arc<str>)]) -> Result<(), Error> {
    for (name, _) in extra {
        let mut chars = name.chars();
        let valid = chars.next().is_some_and(|c| c.is_ascii_lowercase())
            && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !valid {
            return Err(Error::Wordlist(format!("invalid name '{name}'")));
        }
        let reserved = FIXED_WORDLIST_GETTERS.contains(&name.as_str())
            || crate::bundled::WORDLISTS.iter().any(|&(n, _)| n == name);
        if reserved {
            return Err(Error::Wordlist(format!("'{name}' is reserved")));
        }
    }
    Ok(())
}

/// Caps on what a script may use; `0` in any field caps nothing (the default).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    /// Most `concurrent_connections` one `request_engine` may use; an omitted option then
    /// defaults to `min(50, cap)`, a larger requested value fails `request_engine`.
    pub max_concurrent_connections: usize,
    /// Rhai operations per top-level evaluation (the script body, `decorators`,
    /// `queue_requests`, `completed`, each callback call): `Engine::set_max_operations`.
    pub max_operations: u64,
    /// Rhai expression nesting at global level: first argument of `Engine::set_max_expr_depths`.
    pub max_expr_depth: usize,
    /// Rhai expression nesting inside functions: second argument of `Engine::set_max_expr_depths`.
    pub max_function_expr_depth: usize,
    /// Longest `randstr(len)` / `randstr(len, allow_digits)`; `randstr()` (12 chars) is unaffected.
    pub max_randstr_len: usize,
    /// Wall-clock time the whole run may take; past it the run is cancelled.
    pub max_duration: Option<std::time::Duration>,
}

#[derive(Debug)]
pub struct RunOutcome {
    /// What the script added to the table, in `table.add` order.
    pub rows: Vec<TableRow>,
    /// Set when `queue_requests` threw; every engine was cancelled.
    pub script_error: Option<String>,
    /// Callbacks (`handle_response`, `completed`, ...) that threw; the run went on.
    pub callback_errors: u64,
    /// The run reached [`Limits::max_duration`] and was cancelled for it.
    pub timed_out: bool,
}

/// State one run's script handles and dispatcher share.
pub(crate) struct RunShared {
    ast: OnceLock<Arc<AST>>,
    events_tx: mpsc::Sender<Event>,
    events_rx: Mutex<mpsc::Receiver<Event>>,
    engines: Mutex<Vec<Arc<EngineCore>>>,
    table: Mutex<Vec<ReqHandle>>,
    sink: Option<TableSink>,
    filters: OnceLock<Filters>,
    callback_errors: AtomicU64,
    next_id: Arc<AtomicU64>,
    rt: Handle,
    log: Log,
    open_file: Option<OpenFile>,
    resolve: Option<Resolve>,
    resolve_udp: Option<Resolve>,
    scope_gate: Option<Arc<dyn kage_scope::ScopeGate>>,
    tls_policy: Option<kage_engine::UpstreamTlsPolicy>,
    check_request: Option<CheckRequest>,
    persona: Option<Arc<dyn RunPersona>>,
    limits: Limits,
    cancel: CancellationToken,
    pause: Option<tokio::sync::watch::Receiver<bool>>,
    on_response: Option<OnResponse>,
    pub(crate) slots: Option<Arc<dyn SendSlots>>,
    pub(crate) upstream: Option<UpstreamFor>,
    pub(crate) upstream_tls: Option<Arc<kage_engine::UpstreamTlsPolicy>>,
    #[cfg(feature = "browser-fingerprint")]
    pub(crate) fingerprint: Option<Arc<kage_engine::ClientFingerprint>>,
    /// `read_lines` files open now.
    pub(crate) open_lines: Arc<std::sync::atomic::AtomicUsize>,
    /// Bytes `set_state` holds across the run's engines.
    pub(crate) state_bytes: Arc<std::sync::atomic::AtomicUsize>,
    /// Milliseconds the script thread spent blocked in request checks (a paused job holds it
    /// there): not active time of `complete` or `sleep`.
    pub(crate) blocked_ms: AtomicU64,
    pub(crate) redirects: Option<Redirects>,
    /// Engines made for redirects to another endpoint, by `scheme://host:port`.
    pub(crate) hop_engines: Mutex<HashMap<String, Arc<EngineCore>>>,
    /// A redirect chain that left its first engine keeps one count of that engine's
    /// `outstanding` (so `complete()` waits for it), by the id of the chain's newest request.
    pub(crate) hop_owner: Mutex<HashMap<u64, Arc<EngineCore>>>,
}

impl RunShared {
    fn ast(&self) -> &AST {
        self.ast
            .get()
            .expect("the AST is stored right after compiling, before any script code runs")
    }

    fn resolve_for(&self, kind: crate::engine::EngineKind) -> Option<Resolve> {
        match kind {
            crate::engine::EngineKind::Http3 => self
                .resolve_udp
                .clone()
                .or_else(|| {
                    self.scope_gate
                        .as_ref()
                        .map(|g| crate::scope::gated_resolve_udp(Arc::clone(g)))
                })
                .or_else(|| self.resolve.clone()),
            _ => self.resolve.clone().or_else(|| {
                self.scope_gate
                    .as_ref()
                    .map(|g| crate::scope::gated_resolve(Arc::clone(g)))
            }),
        }
    }

    fn engines(&self) -> Vec<Arc<EngineCore>> {
        lock(&self.engines).clone()
    }

    fn callback_failed(&self, err: &dyn std::fmt::Display) {
        self.log
            .line(&format!("Error in user-defined callback: {err}"));
        self.callback_errors.fetch_add(1, Ordering::Relaxed);
    }
}

fn has_fn(ast: &AST, name: &str, params: usize) -> bool {
    ast.iter_functions()
        .any(|f| f.name == name && f.params.len() == params)
}

/// The two entry points every script defines.
fn required(ast: &AST) -> Result<(), Error> {
    if !has_fn(ast, "queue_requests", 2) {
        return Err(Error::MissingFunction(
            "script must define fn queue_requests(target, wordlists)",
        ));
    }
    if !has_fn(ast, "handle_response", 2) {
        return Err(Error::MissingFunction(
            "script must define fn handle_response(req, interesting)",
        ));
    }
    Ok(())
}

/// Compiles `script` without running it: syntax plus `queue_requests(target, wordlists)` and
/// `handle_response(req, interesting)`.
///
/// # Errors
///
/// [`Error::Compile`] on a syntax error, [`Error::MissingFunction`] when an entry point is
/// missing.
pub fn check(script: &str) -> Result<(), Error> {
    let mut engine = Engine::new_raw();
    engine.set_max_expr_depths(128, 64);
    engine.disable_symbol("eval");
    let ast = engine.compile(script)?;
    required(&ast)
}

/// Runs a script to the end on the calling thread; network tasks run on `rt`. Blocks, so call
/// it through `spawn_blocking` from async code.
pub fn run(config: RunConfig, rt: Handle) -> Result<RunOutcome, Error> {
    check_extra_wordlists(&config.extra_wordlists)?;
    let log = Log(config.log);
    let (request, changed) = normalize_line_endings(&config.request);
    if changed {
        log.line(
            "TURBO NOTICE: the base request uses \\n instead of \\r\\n line endings; normalising",
        );
    }
    let (events_tx, events_rx) = mpsc::channel();
    let shared = Arc::new(RunShared {
        ast: OnceLock::new(),
        events_tx,
        events_rx: Mutex::new(events_rx),
        engines: Mutex::new(Vec::new()),
        table: Mutex::new(Vec::new()),
        sink: config.on_table_add,
        filters: OnceLock::new(),
        callback_errors: AtomicU64::new(0),
        next_id: Arc::new(AtomicU64::new(0)),
        rt,
        log,
        open_file: config.open_file,
        resolve: config.resolve,
        resolve_udp: config.resolve_udp,
        scope_gate: config.scope_gate,
        tls_policy: config.tls_policy,
        check_request: config.check_request,
        persona: config.persona,
        limits: config.limits,
        cancel: config.cancel,
        pause: config.pause,
        on_response: config.on_response,
        slots: config.slots,
        upstream: config.upstream,
        upstream_tls: config.upstream_tls,
        #[cfg(feature = "browser-fingerprint")]
        fingerprint: config.fingerprint.map(Arc::new),
        open_lines: Arc::default(),
        state_bytes: Arc::default(),
        blocked_ms: AtomicU64::new(0),
        redirects: config.redirects,
        hop_engines: Mutex::default(),
        hop_owner: Mutex::default(),
    });
    let target = TargetHandle {
        req: latin1_decode(&request).into(),
        reqs: config
            .requests
            .iter()
            .map(|r| Dynamic::from(rhai::ImmutableString::from(latin1_decode(r))))
            .collect(),
        raw: config.request,
        endpoint: config.endpoint.into(),
        base_input: config.base_input.into(),
    };
    let engine = api::build(&shared, target.clone(), &config.extra_wordlists);

    let ast = engine.compile(&config.script)?;
    required(&ast)?;
    let ast = Arc::new(ast);
    let _ = shared.ast.set(Arc::clone(&ast));
    // A deadline cancels like `job.cancel`: every wait (sleep, queue, gates) already ends on it.
    // Time paused does not count.
    let timed_out = Arc::new(AtomicBool::new(false));
    let deadline = shared.limits.max_duration.map(|d| {
        let cancel = shared.cancel.clone();
        let log = shared.log.clone();
        let pause = shared.pause.clone();
        let hit = Arc::clone(&timed_out);
        shared.rt.spawn(async move {
            active_sleep(d, pause).await;
            hit.store(true, Ordering::Release);
            log.line(&format!(
                "Run stopped: past its {}s time limit",
                d.as_secs()
            ));
            cancel.cancel();
        })
    });
    let mut outcome = run_compiled(&engine, &shared, &ast, target);
    if let Some(t) = deadline {
        t.abort();
    }
    if let Ok(o) = &mut outcome {
        o.timed_out = timed_out.load(Ordering::Acquire);
    }
    for core in shared.engines() {
        core.cancel.cancel();
    }
    outcome
}

/// Sleeps `d` of unpaused time: the clock stops while `pause` is `true`.
async fn active_sleep(
    mut left: std::time::Duration,
    pause: Option<tokio::sync::watch::Receiver<bool>>,
) {
    let Some(mut rx) = pause else {
        tokio::time::sleep(left).await;
        return;
    };
    loop {
        if *rx.borrow_and_update() {
            if rx.wait_for(|p| !*p).await.is_err() {
                // No one can resume the run: it stays paused.
                std::future::pending::<()>().await;
            }
            continue;
        }
        let start = tokio::time::Instant::now();
        tokio::select! {
            () = tokio::time::sleep(left) => return,
            r = rx.changed() => {
                left = left.saturating_sub(start.elapsed());
                if r.is_err() {
                    tokio::time::sleep(left).await;
                    return;
                }
            }
        }
    }
}

fn run_compiled(
    engine: &Engine,
    shared: &Arc<RunShared>,
    ast: &AST,
    target: TargetHandle,
) -> Result<RunOutcome, Error> {
    let mut scope = Scope::new();
    engine
        .run_ast_with_scope(&mut scope, ast)
        .map_err(|e| Error::Script(e.to_string()))?;
    let call = || CallFnOptions::new().eval_ast(false);
    if has_fn(ast, "decorators", 0) {
        let map = engine
            .call_fn_with_options::<Dynamic>(call(), &mut scope, ast, "decorators", ())
            .map_err(|e| Error::Script(format!("decorators(): {e}")))?
            .try_cast::<Map>()
            .ok_or_else(|| Error::Script("decorators() must return a map".to_owned()))?;
        let filters = Filters::from_map(&map).map_err(Error::Script)?;
        let _ = shared.filters.set(filters);
    }

    let script_error = match engine.call_fn_with_options::<Dynamic>(
        call(),
        &mut scope,
        ast,
        "queue_requests",
        (target, WordlistsHandle),
    ) {
        Ok(_) => None,
        Err(e) => {
            let msg = e.to_string();
            shared.log.line(&format!("Script error: {msg}"));
            for core in shared.engines() {
                core.cancel("Run cancelled after a script error");
            }
            Some(msg)
        }
    };

    if script_error.is_none() {
        // Callbacks may create engines while earlier ones complete.
        let mut done = 0;
        loop {
            let engines = shared.engines();
            if done == engines.len() {
                break;
            }
            for core in &engines[done..] {
                if !core.is_finished() {
                    dispatch::complete(engine, shared, core, -1);
                }
            }
            done = engines.len();
        }
        if has_fn(ast, "completed", 1) {
            let requests: Array = lock(&shared.table)
                .iter()
                .cloned()
                .map(Dynamic::from)
                .collect();
            if let Err(e) = engine.call_fn_with_options::<Dynamic>(
                call(),
                &mut scope,
                ast,
                "completed",
                (requests,),
            ) {
                shared.callback_failed(&e);
            }
        }
    }

    let rows: Vec<TableRow> = lock(&shared.table).iter().map(ReqHandle::row).collect();
    Ok(RunOutcome {
        rows,
        script_error,
        callback_errors: shared.callback_errors.load(Ordering::Relaxed),
        timed_out: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_reports_syntax_and_missing_fns() {
        for (name, source) in crate::EXAMPLES {
            assert_eq!(check(source), Ok(()), "example {name}");
        }
        assert!(matches!(
            check("fn queue_requests(t, w) {}"),
            Err(Error::MissingFunction(_))
        ));
        assert!(matches!(
            check("fn queue_requests(t, w) {"),
            Err(Error::Compile { .. })
        ));
    }
}

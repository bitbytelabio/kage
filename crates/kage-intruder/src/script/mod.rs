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
use url::Url;

use crate::Error;
use crate::engine::{EngineCore, Event, lock};
use crate::filters::Filters;
use crate::log::{Log, LogSink};
use crate::record::TableRow;
use crate::template::{normalize_line_endings, random_string};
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
    /// Slots in total (more unopened gated requests could never go out together).
    fn capacity(&self) -> usize;
    /// Waits for a slot for `host` (including back-off and spacing); an error cancels the engine.
    fn acquire<'a>(
        &'a self,
        host: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<SendSlot, String>> + Send + 'a>>;
    /// A slot for `host` if one is free now and `host` is not backed off (pipelined batch).
    fn try_acquire(&self, host: &str) -> Option<SendSlot>;
    /// A concurrency slot for an additional request behind a gate whose first request was
    /// admitted (does not re-apply inter-request spacing between requests released together).
    fn try_acquire_burst(&self) -> Option<SendSlot> {
        self.try_acquire("")
    }
}

/// Sees every response as it arrives: the engine endpoint's host and the response head (status
/// line and headers), e.g. to back off a host that answers 429.
pub type OnResponse = Arc<dyn Fn(&str, &[u8]) + Send + Sync>;

/// The identity a run sends as (a SATO task persona).
pub trait RunPersona: Send + Sync {
    /// Rewrites each request as it is queued or sent to `to`, after payload substitution and
    /// before `CheckRequest`; an error fails that call.
    fn apply(&self, to: &Url, request: Vec<u8>) -> Result<Vec<u8>, String>;
    /// `persona_learn(req)`: the `Set-Cookie` values of the response of `to` to `request`.
    fn learn(&self, to: &Url, request: &[u8], set_cookies: &[&str]);
    /// `persona_refresh()`: blocks the script thread until the persona refreshed.
    fn refresh(&self) -> Result<(), String>;
}

/// Fills a request in for the `scheme://host:port` it goes to; an error fails the `queue` call.
pub type FillRequest = Arc<dyn Fn(Vec<u8>, &str) -> Result<Vec<u8>, String> + Send + Sync>;

/// A text without the secrets in it; `None` when it has none.
pub type HideSecrets = Arc<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

/// Puts secrets into the requests of a run and keeps them out of all it shows: rows, logs, errors
/// and what the script reads.
#[derive(Clone)]
pub struct EditRequest {
    /// The last edit of each request before [`CheckRequest`], after the persona's.
    pub fill: FillRequest,
    pub hide: HideSecrets,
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
    /// `target.exchange_id` (the captured exchange the run started from, empty for raw requests).
    pub exchange_id: String,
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
    /// `None` sends requests as queued.
    pub edit_request: Option<EditRequest>,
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
    /// `None` answer dials directly; HTTP/3 engines refuse a proxy that relays no UDP.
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

/// `(hop_engine, owner_engine)` tracked for a redirect chain running on another engine.
type HopOwner = (Arc<EngineCore>, Arc<EngineCore>);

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
    /// `target.run_id`, stored with the requests of a gate.
    run_id: String,
    rt: Handle,
    log: Log,
    open_file: Option<OpenFile>,
    resolve: Option<Resolve>,
    resolve_udp: Option<Resolve>,
    scope_gate: Option<Arc<dyn kage_scope::ScopeGate>>,
    tls_policy: Option<kage_engine::UpstreamTlsPolicy>,
    check_request: Option<CheckRequest>,
    persona: Option<Arc<dyn RunPersona>>,
    edit_request: Option<EditRequest>,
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
    /// `outstanding` (so `complete()` waits for it), by the id of the chain's newest request,
    /// stored as `(hop_engine, owner_engine)` so cancelled hop engines can be reaped.
    pub(crate) hop_owner: Mutex<HashMap<u64, HopOwner>>,
}

impl RunShared {
    /// `text` without the secrets filled into requests.
    pub(crate) fn shown(&self, text: String) -> String {
        let hidden = self
            .edit_request
            .as_ref()
            .and_then(|e| (e.hide)(text.as_bytes()));
        hidden.map_or(text, |h| String::from_utf8_lossy(&h).into_owned())
    }

    /// `sent` as the script and the rows get it.
    pub(crate) fn shown_request(&self, sent: &Arc<[u8]>) -> Arc<[u8]> {
        let hidden = self.edit_request.as_ref().and_then(|e| (e.hide)(sent));
        hidden.map_or_else(|| Arc::clone(sent), Arc::from)
    }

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

/// Compiles the shared prelude (helpers `atk_*`) and `script` separately and merges their
/// functions, so error positions name lines of the caller's script, not of the prelude.
pub(crate) fn compile_with_prelude(engine: &Engine, script: &str) -> Result<AST, rhai::ParseError> {
    let prelude = engine.compile(include_str!("prelude.rhai"))?;
    let body = engine.compile(script)?;
    Ok(prelude.merge(&body))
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
    let ast = compile_with_prelude(&engine, script)?;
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
        run_id: random_string(16, true),
        rt,
        log,
        open_file: config.open_file,
        resolve: config.resolve,
        resolve_udp: config.resolve_udp,
        scope_gate: config.scope_gate,
        tls_policy: config.tls_policy,
        check_request: config.check_request,
        persona: config.persona,
        edit_request: config.edit_request,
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
        exchange_id: config.exchange_id.into(),
        run_id: shared.run_id.as_str().into(),
    };
    let engine = api::build(&shared, target.clone(), &config.extra_wordlists);

    let ast = compile_with_prelude(&engine, &config.script)?;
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

    fn make_test_shared(
        rt: Handle,
        slots: Option<Arc<dyn SendSlots>>,
        sink: Option<TableSink>,
    ) -> Arc<RunShared> {
        let (events_tx, events_rx) = mpsc::channel();
        Arc::new(RunShared {
            ast: OnceLock::new(),
            events_tx,
            events_rx: Mutex::new(events_rx),
            engines: Mutex::new(Vec::new()),
            table: Mutex::new(Vec::new()),
            sink,
            filters: OnceLock::new(),
            callback_errors: AtomicU64::new(0),
            next_id: Arc::new(AtomicU64::new(1)),
            run_id: "run".to_owned(),
            rt,
            log: Log(None),
            open_file: None,
            resolve: None,
            resolve_udp: None,
            scope_gate: None,
            tls_policy: None,
            check_request: None,
            persona: None,
            edit_request: None,
            limits: Limits::default(),
            cancel: CancellationToken::new(),
            pause: None,
            on_response: None,
            slots,
            upstream: None,
            upstream_tls: None,
            #[cfg(feature = "browser-fingerprint")]
            fingerprint: None,
            open_lines: Arc::default(),
            state_bytes: Arc::default(),
            blocked_ms: AtomicU64::new(0),
            redirects: None,
            hop_engines: Mutex::default(),
            hop_owner: Mutex::default(),
        })
    }

    #[test]
    fn a_write_is_known_however_it_is_spelled() {
        let mut engine = Engine::new();
        engine.set_max_expr_depths(128, 64);
        kage_hook::register_stdlib(&mut engine);
        http::register(&mut engine);
        let ast = compile_with_prelude(&engine, "").expect("compiles");
        for (body, is_read) in [
            (r#"{"query":"{ orders { id } }"}"#, true),
            (r#"{"query":"query Q($f: String) { a(f: \"50%\") }"}"#, true),
            ("query=%7B+orders+%7D", true),
            (r#"{"query":"mutation { deleteAll }"}"#, false),
            (r#"{"query":"\u006dutation { deleteAll }"}"#, false),
            ("query=%6dutation+%7B+deleteAll+%7D", false),
            (r#"{"name":"bob"}"#, false),
        ] {
            let request = format!("POST /graphql HTTP/1.1\r\nHost: t\r\n\r\n{body}");
            let args = (request, rhai::Array::new());
            let got = engine.call_fn::<bool>(&mut rhai::Scope::new(), &ast, "atk_read_ok", args);
            assert_eq!(got.expect("runs"), is_read, "{body}");
        }
    }

    fn dummy_job() -> crate::engine::Job {
        crate::engine::Job {
            record: Arc::default(),
            bytes: Arc::from(&b"GET / HTTP/1.1\r\nHost: t\r\n\r\n"[..]),
            callback: crate::engine::Callback::Sync(Arc::default()),
            gate: None,
            gate_reached: false,
            pause_before: 0,
            pause_time_ms: 0,
            pause_markers: Vec::new(),
            delay_ms: 0,
            attempts: 0,
            head_request: false,
            kettled: false,
            slot: None,
        }
    }

    fn make_engine(
        shared: &RunShared,
        endpoint: &str,
        max_queue_size: i64,
        concurrent_connections: i64,
    ) -> Arc<EngineCore> {
        let mut opts = Map::new();
        opts.insert("endpoint".into(), endpoint.into());
        opts.insert("auto_start".into(), false.into());
        opts.insert("max_queue_size".into(), max_queue_size.into());
        opts.insert(
            "concurrent_connections".into(),
            concurrent_connections.into(),
        );
        let cfg = crate::engine::EngineConfig::from_map(&opts, 0).expect("cfg");
        let core = api::engine_from_cfg(shared, cfg).expect("engine_from_cfg");
        core.run_state
            .store(crate::engine::STATE_LIVE, Ordering::SeqCst);
        core
    }

    #[tokio::test]
    async fn cancelled_hop_engine_releases_owner_outstanding_without_deadlock() {
        let shared = make_test_shared(Handle::current(), None, None);
        let target = TargetHandle {
            req: "GET / HTTP/1.1\r\nHost: a\r\n\r\n".into(),
            reqs: Array::new(),
            raw: Vec::new(),
            endpoint: "http://a.test:80".into(),
            base_input: "".into(),
            exchange_id: "".into(),
            run_id: "".into(),
        };
        let engine = api::build(&shared, target, &[]);
        let ast = Arc::new(
            engine
                .compile("fn queue_requests(t, w) {} fn handle_response(r, i) {}")
                .unwrap(),
        );
        let _ = shared.ast.set(ast);

        let owner = make_engine(&shared, "http://a.test:80", 10, 2);
        let hop = make_engine(&shared, "http://b.test:80", 10, 2);

        // Case 1: hop engine is cancelled while a redirected job is still queued/in-flight ->
        // complete() reaps hop_owner and releases owner.outstanding without deadlocking.
        owner.outstanding.store(1, Ordering::SeqCst);
        hop.outstanding.store(1, Ordering::SeqCst);
        lock(&shared.hop_owner).insert(42, (Arc::clone(&hop), Arc::clone(&owner)));
        hop.cancel("cancelled by callback");

        dispatch::complete(&engine, &shared, &owner, 5);
        assert_eq!(owner.state(), crate::engine::STATE_COMPLETED);
        assert_eq!(owner.outstanding.load(Ordering::SeqCst), 0);
        assert!(lock(&shared.hop_owner).is_empty());

        // Case 2: Event::Completed for a cancelled hop engine arrives in dispatch() directly ->
        // dispatch removes hop_owner and decrements owner.outstanding before returning early.
        let owner2 = make_engine(&shared, "http://a.test:80", 10, 2);
        let hop2 = make_engine(&shared, "http://c.test:80", 10, 2);
        owner2.outstanding.store(1, Ordering::SeqCst);
        lock(&shared.hop_owner).insert(99, (Arc::clone(&hop2), Arc::clone(&owner2)));
        hop2.cancel("cancelled");

        let rec = Arc::new(Mutex::new(crate::record::ReqRecord {
            id: 99,
            ..Default::default()
        }));
        dispatch::dispatch(
            &engine,
            &shared,
            Event::Completed {
                engine: Arc::clone(&hop2),
                record: rec,
                callback: crate::engine::Callback::Sync(Arc::default()),
                gate: None,
            },
        );
        assert_eq!(owner2.outstanding.load(Ordering::SeqCst), 0);
        assert!(lock(&shared.hop_owner).is_empty());
        // Calling reap_cancelled_hops afterward must not underflow or double-release.
        dispatch::reap_cancelled_hops(&shared);
        assert_eq!(owner2.outstanding.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn queue_rejects_after_backpressure_pump_cancels_or_finishes_engine() {
        // Subcase A: callback cancels engine during backpressure pump().
        let shared = make_test_shared(Handle::current(), None, None);
        let target = TargetHandle {
            req: "GET / HTTP/1.1\r\nHost: a\r\n\r\n".into(),
            reqs: Array::new(),
            raw: Vec::new(),
            endpoint: "http://a.test:80".into(),
            base_input: "".into(),
            exchange_id: "".into(),
            run_id: "".into(),
        };
        let engine = api::build(&shared, target, &[]);
        let ast = Arc::new(
            engine
                .compile(
                    "fn queue_requests(t, w) {} fn handle_response(r, i) { r.engine.cancel(); }",
                )
                .unwrap(),
        );
        let _ = shared.ast.set(ast);
        let core = make_engine(&shared, "http://a.test:80", 1, 2);
        core.queue.push(dummy_job());
        assert_eq!(core.queue.main_len(), 1);
        shared
            .events_tx
            .send(Event::Completed {
                engine: Arc::clone(&core),
                record: Arc::default(),
                callback: crate::engine::Callback::Default(
                    rhai::FnPtr::new("handle_response").unwrap(),
                ),
                gate: None,
            })
            .unwrap();
        let err = api::queue(
            &engine,
            &shared,
            &core,
            "GET / HTTP/1.1\r\nHost: a\r\n\r\n".into(),
            Dynamic::UNIT,
            None,
            None,
        )
        .expect_err("queue must fail when engine was cancelled during pump()");
        assert!(err.to_string().contains("finished"), "{err}");
        assert_eq!(core.outstanding.load(Ordering::SeqCst), 0);
        assert_eq!(core.queue.main_len(), 0);

        // Subcase B: shared.cancel fires during backpressure pump().
        let shared = make_test_shared(Handle::current(), None, None);
        let target = TargetHandle {
            req: "GET / HTTP/1.1\r\nHost: a\r\n\r\n".into(),
            reqs: Array::new(),
            raw: Vec::new(),
            endpoint: "http://a.test:80".into(),
            base_input: "".into(),
            exchange_id: "".into(),
            run_id: "".into(),
        };
        let engine = api::build(&shared, target, &[]);
        let ast = Arc::new(
            engine
                .compile("fn queue_requests(t, w) {} fn handle_response(r, i) {}")
                .unwrap(),
        );
        let _ = shared.ast.set(ast);
        let core = make_engine(&shared, "http://a.test:80", 1, 2);
        core.queue.push(dummy_job());
        let cancel = shared.cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            cancel.cancel();
        });
        let err = api::queue(
            &engine,
            &shared,
            &core,
            "GET / HTTP/1.1\r\nHost: a\r\n\r\n".into(),
            Dynamic::UNIT,
            None,
            None,
        )
        .expect_err("queue must fail when run is cancelled during pump()");
        assert!(err.to_string().contains("cancelled"), "{err}");
        assert_eq!(core.outstanding.load(Ordering::SeqCst), 0);
    }

    struct FixedSlots(usize);

    impl SendSlots for FixedSlots {
        fn capacity(&self) -> usize {
            self.0
        }

        fn acquire<'a>(
            &'a self,
            _host: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<SendSlot, String>> + Send + 'a>,
        > {
            Box::pin(async { Ok(Box::new(()) as SendSlot) })
        }

        fn try_acquire(&self, _host: &str) -> Option<SendSlot> {
            Some(Box::new(()) as SendSlot)
        }
    }

    #[tokio::test]
    async fn queue_post_pump_gate_check_counts_sibling_engine_pool_slots() {
        let e1_slot: Arc<Mutex<Option<Arc<EngineCore>>>> = Arc::new(Mutex::new(None));
        let e1_for_sink = Arc::clone(&e1_slot);
        let sink: TableSink = Arc::new(move |_| {
            if let Some(e1) = lock(&e1_for_sink).as_ref() {
                let _ = e1.queue.try_next();
            }
        });
        let shared = make_test_shared(Handle::current(), Some(Arc::new(FixedSlots(2))), Some(sink));
        let target = TargetHandle {
            req: "GET / HTTP/1.1\r\nHost: a\r\n\r\n".into(),
            reqs: Array::new(),
            raw: Vec::new(),
            endpoint: "http://a.test:80".into(),
            base_input: "".into(),
            exchange_id: "".into(),
            run_id: "".into(),
        };
        let engine = api::build(&shared, target, &[]);
        let ast = Arc::new(
            engine
                .compile(
                    r#"
fn queue_requests(t, w) {}
fn handle_response(req, interesting) {
    let e2 = req.engine.state("e2");
    e2.queue(target.req, (), #{ gate: "g2" });
    e2.queue(target.req, (), #{ gate: "g2" });
    table.add(req);
}
"#,
                )
                .unwrap(),
        );
        let _ = shared.ast.set(ast);

        let e1 = make_engine(&shared, "http://a.test:80", 1, 4);
        let e2 = make_engine(&shared, "http://b.test:80", 10, 4);
        *lock(&e1_slot) = Some(Arc::clone(&e1));
        lock(&e1.user_state).insert("e2".into(), Dynamic::from(api::EngineHandle(e2)));
        // Fill e1's queue to max_queue_size=1 so a gated queue() on e1 enters backpressure pump().
        e1.queue.push(dummy_job());
        shared
            .events_tx
            .send(Event::Completed {
                engine: Arc::clone(&e1),
                record: Arc::default(),
                callback: crate::engine::Callback::Default(
                    rhai::FnPtr::new("handle_response").unwrap(),
                ),
                gate: None,
            })
            .unwrap();

        let mut opts = Map::new();
        opts.insert("gate".into(), "g1".into());
        let err = api::queue(
            &engine,
            &shared,
            &e1,
            "GET / HTTP/1.1\r\nHost: a\r\n\r\n".into(),
            Dynamic::UNIT,
            Some(&opts),
            None,
        )
        .expect_err("post-pump gate check must include sibling engine gates in pool capacity");
        assert!(err.to_string().contains("pool allows in flight"), "{err}");
    }

    #[tokio::test]
    async fn script_bruteforce_large_seed_and_randstr_default_cap() {
        // 06_intruder-10: huge base-27 gap seed + i64::MAX must finish instantaneously with non-negative next.
        let cfg = RunConfig {
            script: r#"
fn queue_requests(target, wordlists) {
    let r = wordlists.bruteforce.generate(205891132094649, 1);
    if r.words.len() != 1 || r.words[0] != "aaaaaaaaaaa" || r.next <= 0 {
        throw "unexpected result: " + r.to_string();
    }
    let m = wordlists.bruteforce.generate(9223372036854775807, 1);
    if m.next < 0 {
        throw "negative next";
    }
}
fn handle_response(req, interesting) {}
"#
            .to_owned(),
            request: b"GET / HTTP/1.1\r\nHost: t\r\n\r\n".to_vec(),
            endpoint: "http://t.test:80".to_owned(),
            ..RunConfig::default()
        };
        let rt = Handle::current();
        let out = tokio::task::spawn_blocking(move || run(cfg, rt))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out.script_error, None);

        // 06_intruder-11: randstr(len) rejects huge lengths even with Limits::default() (max_randstr_len == 0).
        let cfg = RunConfig {
            script: r#"
fn queue_requests(target, wordlists) {
    let _s = randstr(100000000000);
}
fn handle_response(req, interesting) {}
"#
            .to_owned(),
            request: b"GET / HTTP/1.1\r\nHost: t\r\n\r\n".to_vec(),
            endpoint: "http://t.test:80".to_owned(),
            ..RunConfig::default()
        };
        let rt = Handle::current();
        let out = tokio::task::spawn_blocking(move || run(cfg, rt))
            .await
            .unwrap()
            .unwrap();
        let err = out.script_error.expect("randstr above 16 MiB must error");
        assert!(err.contains("exceeds the limit"), "{err}");

        // Direct checks on api::randstr ceiling behavior.
        assert!(api::randstr(10, true, 5).is_err());
        assert_eq!(api::randstr(5, true, 5).unwrap().len(), 5);
        assert!(api::randstr((16 << 20) + 1, true, 0).is_err());
        assert!(api::randstr((16 << 20) + 1, true, 32 << 20).is_err());
    }
}

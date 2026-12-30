//! The Rhai API scripts see.

use std::borrow::Cow;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rhai::{
    Array, Blob, Dynamic, Engine, EvalAltResult, FnPtr, ImmutableString, Map, NativeCallContext,
};

use super::RunShared;
use super::dispatch::{self, pump};
use crate::bruteforce;
use crate::bundled;
use crate::engine::{
    Callback, EngineConfig, EngineCore, EngineKind, Job, STATE_NEW, STATE_QUEUED, lock,
};
use crate::engine::{single_packet, single_packet_h3};
use crate::gate::Gate;
use crate::h2::translate::to_h2;
use crate::record::{Filled, Release, ReqRecord, TableRow};
use crate::template::{expand, literal, random_string, substitute_random};
use kage_wire::bytes::{latin1_decode, wire_bytes};

/// Largest queue `delay` option, in ms (an hour): its deadline is `now + delay`.
const MAX_DELAY_MS: i64 = 3_600_000;

type Fallible<T> = Result<T, Box<EvalAltResult>>;

/// Most bytes `read_file` or a single `read_lines` line may hold (matches Rhai's string cap).
const MAX_SCRIPT_FILE_BYTES: u64 = 16 << 20;

const FINISHED: &str = "Cannot queue any more items - the run has finished";
const CANCELLED: &str = "run cancelled";

/// `RequestEngine` in scripts.
#[derive(Clone)]
pub(crate) struct EngineHandle(pub(super) Arc<EngineCore>);

/// `Request` in scripts.
#[derive(Clone)]
pub(crate) struct ReqHandle {
    pub(crate) rec: Arc<Mutex<ReqRecord>>,
    pub(crate) engine: Arc<EngineCore>,
}

impl ReqHandle {
    pub(crate) fn row(&self) -> TableRow {
        lock(&self.rec).row()
    }

    fn with<T>(&mut self, f: impl FnOnce(&ReqRecord) -> T) -> T {
        f(&lock(&self.rec))
    }
}

/// `table` in scripts.
#[derive(Clone)]
pub(crate) struct TableHandle(Arc<RunShared>);

/// `target` in scripts.
#[derive(Clone)]
pub(crate) struct TargetHandle {
    pub(crate) req: ImmutableString,
    pub(crate) reqs: Array,
    pub(crate) raw: Vec<u8>,
    pub(crate) endpoint: ImmutableString,
    pub(crate) base_input: ImmutableString,
    pub(crate) exchange_id: ImmutableString,
    pub(crate) run_id: ImmutableString,
}

/// `wordlists` in scripts.
#[derive(Clone)]
pub(crate) struct WordlistsHandle;

/// A wordlist (`wordlists.common`, ...): iterates its lines like `str::lines`.
#[derive(Clone)]
pub(crate) enum Wordlist {
    Bundled(&'static str),
    /// From `RunConfig::extra_wordlists`.
    Extra(Arc<str>),
}

impl Wordlist {
    fn text(&self) -> &str {
        match self {
            Wordlist::Bundled(text) => text,
            Wordlist::Extra(text) => text,
        }
    }
}

pub(crate) struct WordlistIter {
    text: Wordlist,
    pos: usize,
}

impl IntoIterator for Wordlist {
    type Item = String;
    type IntoIter = WordlistIter;

    fn into_iter(self) -> WordlistIter {
        WordlistIter { text: self, pos: 0 }
    }
}

impl Iterator for WordlistIter {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        let rest = self.text.text().get(self.pos..).filter(|r| !r.is_empty())?;
        let line = match rest.find('\n') {
            Some(end) => {
                self.pos += end + 1;
                let line = &rest[..end];
                line.strip_suffix('\r').unwrap_or(line)
            }
            None => {
                self.pos += rest.len();
                rest
            }
        };
        Some(line.to_owned())
    }
}

/// `wordlists.bruteforce` in scripts.
#[derive(Clone)]
pub(crate) struct BruteforceHandle;

/// Files one run may hold open through `read_lines` at once.
const MAX_OPEN_LINE_READERS: usize = 16;
/// Most words one `bruteforce.generate` call returns (the engine's array size).
const MAX_GENERATE: u64 = 65_536;
/// Most keys `set_state` keeps per engine.
const MAX_STATE_KEYS: usize = 10_000;
/// Most bytes `set_state` keeps across a run's engines (each value is also bounded on its own).
const MAX_STATE_BYTES: usize = 64 << 20;

/// One of a run's [`MAX_OPEN_LINE_READERS`] open-file slots, freed on drop.
struct LinesSlot(Arc<std::sync::atomic::AtomicUsize>);

impl LinesSlot {
    fn take(open: &Arc<std::sync::atomic::AtomicUsize>) -> Option<Self> {
        use std::sync::atomic::Ordering;
        open.try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < MAX_OPEN_LINE_READERS).then_some(n + 1)
        })
        .ok()
        .map(|_| Self(Arc::clone(open)))
    }
}

impl Drop for LinesSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// An open `read_lines` file; closing it (the last reference dropped) frees its slot.
pub(crate) struct OpenLines {
    file: Mutex<BufReader<File>>,
    _slot: LinesSlot,
}

/// What `read_lines(path)` returns: iterates the file's lines lazily.
#[derive(Clone)]
pub(crate) struct LineReader(Arc<OpenLines>);

pub(crate) struct LineIter(Arc<OpenLines>);

impl IntoIterator for LineReader {
    type Item = Fallible<String>;
    type IntoIter = LineIter;

    fn into_iter(self) -> LineIter {
        LineIter(self.0)
    }
}

impl Iterator for LineIter {
    type Item = Fallible<String>;

    fn next(&mut self) -> Option<Fallible<String>> {
        let mut line = Vec::new();
        let mut guard = lock(&self.0.file);
        match guard
            .by_ref()
            .take(MAX_SCRIPT_FILE_BYTES + 1)
            .read_until(b'\n', &mut line)
        {
            Ok(0) => None,
            Ok(_) if line.len() as u64 > MAX_SCRIPT_FILE_BYTES => Some(Err(format!(
                "read_lines: line exceeds {MAX_SCRIPT_FILE_BYTES} bytes"
            )
            .into())),
            Ok(_) => {
                if line.last() == Some(&b'\n') {
                    line.pop();
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                }
                Some(Ok(String::from_utf8(line).unwrap_or_else(|e| {
                    String::from_utf8_lossy(e.as_bytes()).into_owned()
                })))
            }
            Err(e) => Some(Err(format!("read_lines: {e}").into())),
        }
    }
}

/// Builds the per-run engine; its closures capture the run's state.
pub(super) fn build(
    shared: &Arc<RunShared>,
    target: TargetHandle,
    extra: &[(String, Arc<str>)],
) -> Engine {
    let mut engine = Engine::new();
    // Attack scripts loop over large wordlists: no operation limit unless the embedder sets one
    // (0 = unlimited), but always enforce safe stack/collection ceilings so malformed scripts
    // cannot stack-overflow or OOM the host process.
    let limits = shared.limits;
    engine.set_max_operations(limits.max_operations);
    let expr_depth = if limits.max_expr_depth > 0 {
        limits.max_expr_depth
    } else {
        128
    };
    let fn_expr_depth = if limits.max_function_expr_depth > 0 {
        limits.max_function_expr_depth
    } else {
        64
    };
    engine.set_max_expr_depths(expr_depth, fn_expr_depth);
    engine.set_max_call_levels(64);
    engine.set_max_variables(1024);
    engine.set_max_string_size(16 * 1024 * 1024);
    engine.set_max_array_size(65_536);
    engine.set_max_map_size(16_384);
    engine.disable_symbol("eval");
    let log = shared.log.clone();
    engine.on_print(move |s| log.out(s));
    let log = shared.log.clone();
    engine.on_debug(move |s, _, _| log.line(s));
    let cancel = shared.cancel.clone();
    engine.on_progress(move |_| {
        cancel
            .is_cancelled()
            .then(|| Dynamic::from("run cancelled"))
    });
    kage_hook::register_stdlib(&mut engine);

    let table = TableHandle(Arc::clone(shared));
    // Volatile, not deprecated, upstream; it is how the reserved names reach functions.
    #[allow(deprecated)]
    engine.on_var(move |name, _, _| {
        Ok(match name {
            "table" => Some(Dynamic::from(table.clone())),
            "target" => Some(Dynamic::from(target.clone())),
            "wordlists" => Some(Dynamic::from(WordlistsHandle)),
            _ => None,
        })
    });

    register_engine(&mut engine, shared);
    register_request(&mut engine);
    register_values(&mut engine, shared, extra);
    register_helpers(&mut engine, shared);
    engine
}

/// Longest a `queue` call waits for room in a full queue (paused time not counted).
const QUEUE_TIMEOUT: Duration = Duration::from_secs(1800);

fn validate_gate_capacity(
    shared: &RunShared,
    core: &EngineCore,
    kind: EngineKind,
    name: &str,
    slots: Option<usize>,
) -> Fallible<()> {
    let gates = lock(&core.gates);
    if let Some(gate) = gates.get(name)
        && gate.is_opening()
    {
        return Err(format!("gate '{name}' is already open").into());
    }
    let unopened = |gates: &std::collections::HashMap<String, Arc<Gate>>| -> usize {
        gates
            .values()
            .filter(|g| !g.is_opening())
            .map(|g| g.active())
            .sum()
    };
    let unopened_total = unopened(&gates);
    drop(gates);
    // The requests of a gate hold their pool slots together, and the pool is shared by
    // every engine of the run: their unopened gates count together.
    let pooled_total: usize = shared
        .engines()
        .iter()
        .filter(|c| !std::ptr::eq(Arc::as_ptr(c), core))
        .map(|c| unopened(&lock(&c.gates)))
        .sum::<usize>()
        + unopened_total;
    if let Some(cap) = slots
        && pooled_total + 1 > cap
    {
        return Err(format!(
            "You have queued more gated requests than the pool allows in flight (max_concurrent {cap}), so your run will deadlock"
        )
        .into());
    }
    if kind == EngineKind::Threaded && unopened_total + 1 > core.cfg.concurrent_connections {
        return Err(
            "You have queued more gated requests than concurrent_connections, so your run will deadlock"
                .into(),
        );
    }
    Ok(())
}

fn new_engine(shared: &RunShared, opts: &Map) -> Fallible<EngineHandle> {
    if shared.cancel.is_cancelled() {
        return Err(CANCELLED.into());
    }
    let cfg = EngineConfig::from_map(opts, shared.limits.max_concurrent_connections)?;
    engine_from_cfg(shared, cfg).map(EngineHandle)
}

/// A new engine of the run (cancelled with it, completed at its end) for `cfg`.
pub(super) fn engine_from_cfg(shared: &RunShared, cfg: EngineConfig) -> Fallible<Arc<EngineCore>> {
    let resolve = shared.resolve_for(cfg.kind);
    let mut core = EngineCore::new(
        cfg,
        shared.events_tx.clone(),
        shared.rt.clone(),
        shared.log.clone(),
        resolve,
        shared.tls_policy.as_ref(),
        crate::engine::RunHooks {
            pause: shared.pause.clone(),
            on_response: shared.on_response.clone(),
            slots: shared.slots.clone(),
            upstream: shared.upstream.clone(),
            upstream_tls: shared.upstream_tls.clone(),
            #[cfg(feature = "browser-fingerprint")]
            fingerprint: shared.fingerprint.clone(),
        },
    )?;
    core.user_state_bytes = Arc::clone(&shared.state_bytes);
    let core = Arc::new(core);
    lock(&shared.engines).push(Arc::clone(&core));
    if core.cfg.auto_start {
        core.start();
    }
    Ok(core)
}

struct QueueOpts {
    learn: u32,
    callback: Option<FnPtr>,
    gate: Option<String>,
    label: String,
    pause_before: i64,
    pause_time_ms: u64,
    pause_markers: Vec<Vec<u8>>,
    delay_ms: u64,
    fix_content_length: bool,
    kettled: bool,
    /// `send` only: the gate whose released requests this one repeats alone.
    repeat_of: Option<String>,
    /// The template is sent as-is: `%s` is not a payload marker and `$randomplz` stays.
    literal: bool,
}

impl QueueOpts {
    fn from_map(map: Option<&Map>, what: &str) -> Fallible<QueueOpts> {
        let mut o = QueueOpts {
            learn: 0,
            callback: None,
            gate: None,
            label: String::new(),
            pause_before: 0,
            pause_time_ms: 1000,
            pause_markers: Vec::new(),
            delay_ms: 0,
            fix_content_length: true,
            kettled: false,
            repeat_of: None,
            literal: false,
        };
        let Some(map) = map else {
            return Ok(o);
        };
        for (key, value) in map {
            let wrong = |kind: &str| -> Box<EvalAltResult> {
                format!("{what}: option '{key}' must be {kind}").into()
            };
            let int = |min: i64| {
                value
                    .as_int()
                    .ok()
                    .filter(|&i| i >= min)
                    .ok_or_else(|| wrong(&format!("an int >= {min}")))
            };
            let string = || value.clone().into_string().map_err(|_| wrong("a string"));
            match key.as_str() {
                "learn" => o.learn = u32::try_from(int(0)?).map_err(|_| wrong("a small int"))?,
                "callback" => {
                    o.callback = Some(
                        value
                            .clone()
                            .try_cast::<FnPtr>()
                            .ok_or_else(|| wrong("a function"))?,
                    )
                }
                "gate" => o.gate = Some(string()?),
                "label" => o.label = string()?,
                "repeat_of" => o.repeat_of = Some(string()?),
                "pause_before" => o.pause_before = int(i64::MIN)?,
                "pause_time" => o.pause_time_ms = int(0)? as u64,
                "pause_marker" => {
                    o.pause_markers = if let Ok(s) = value.clone().into_string() {
                        vec![wire_bytes(&s)]
                    } else if let Some(arr) = value.read_lock::<Array>() {
                        arr.iter()
                            .map(|v| v.clone().into_string().map(|s| wire_bytes(&s)))
                            .collect::<Result<_, _>>()
                            .map_err(|_| wrong("a string or an array of strings"))?
                    } else {
                        return Err(wrong("a string or an array of strings"));
                    }
                }
                "delay" => {
                    let d = int(0)?;
                    if d > MAX_DELAY_MS {
                        return Err(wrong(&format!("an int from 0 to {MAX_DELAY_MS}")));
                    }
                    o.delay_ms = d as u64;
                }
                "fix_content_length" => {
                    o.fix_content_length = value.as_bool().map_err(|_| wrong("a bool"))?
                }
                "kettled" => o.kettled = value.as_bool().map_err(|_| wrong("a bool"))?,
                "literal" => o.literal = value.as_bool().map_err(|_| wrong("a bool"))?,
                _ => return Err(format!("{what}: unknown option '{key}'").into()),
            }
        }
        Ok(o)
    }
}

fn payload_words(payloads: Dynamic) -> Vec<String> {
    if payloads.is_unit() {
        return Vec::new();
    }
    match payloads.try_cast_result::<Array>() {
        Ok(arr) => arr.iter().map(ToString::to_string).collect(),
        Err(other) => vec![other.to_string()],
    }
}

pub(super) fn queue(
    engine: &Engine,
    shared: &RunShared,
    core: &Arc<EngineCore>,
    template: ImmutableString,
    payloads: Dynamic,
    opts: Option<&Map>,
    sync: Option<Arc<AtomicBool>>,
) -> Fallible<Arc<Mutex<ReqRecord>>> {
    // Native loops such as `queue_forever` never reach the progress hook.
    if shared.cancel.is_cancelled() {
        return Err(CANCELLED.into());
    }
    if core.state() > STATE_QUEUED {
        return Err(FINISHED.into());
    }
    let what = if sync.is_some() { "send" } else { "queue" };
    if sync.is_some() {
        const NOT_FOR_SEND: [&str; 6] = [
            "gate",
            "callback",
            "delay",
            "pause_before",
            "pause_time",
            "pause_marker",
        ];
        if let Some(key) = opts
            .into_iter()
            .flat_map(Map::keys)
            .find(|k| NOT_FOR_SEND.contains(&k.as_str()))
        {
            return Err(format!("send: option '{key}' is not allowed").into());
        }
        if lock(&core.gates).values().any(|g| !g.is_open()) {
            return Err("send: engine has an unopened gate".into());
        }
    }
    let o = QueueOpts::from_map(opts, what)?;
    if let Some(name) = &o.repeat_of {
        if sync.is_none() {
            return Err("queue: option 'repeat_of' needs send".into());
        }
        let answered = lock(&core.gates).get(name).map(|g| g.active() == 0);
        match answered {
            None => return Err(format!("send: unknown gate '{name}'").into()),
            Some(false) => {
                return Err(format!("send: gate '{name}' still has unanswered requests").into());
            }
            Some(true) => {}
        }
    }
    let kind = core.cfg.kind;
    if kind.multiplexed() && (o.pause_before != 0 || !o.pause_markers.is_empty()) {
        return Err("pause_before/pause_marker need the threaded engine".into());
    }
    if o.delay_ms > 0 {
        if kind == EngineKind::Threaded {
            return Err("delay needs the http2 or http3 engine".into());
        }
        if o.gate.is_none() {
            return Err("delay only applies to gated requests".into());
        }
    }
    if o.kettled && kind == EngineKind::Threaded {
        return Err("kettled needs the http2 or http3 engine".into());
    }
    if let Some(name) = &o.gate {
        validate_gate_capacity(
            shared,
            core,
            kind,
            name,
            shared.slots.as_ref().map(|s| s.capacity()),
        )?;
    }

    let words: Vec<String> = payload_words(payloads)
        .into_iter()
        .map(|w| match substitute_random(&w) {
            Cow::Borrowed(_) => w,
            Cow::Owned(s) => s,
        })
        .collect();
    let mut expanded = if o.literal {
        if !words.is_empty() {
            return Err(format!("{what}: option 'literal' takes no payloads").into());
        }
        literal(&template, o.fix_content_length)
    } else {
        expand(&substitute_random(&template), &words, o.fix_content_length)?
    };
    if let Some(persona) = &shared.persona {
        let to = core.cfg.endpoint.url();
        expanded = to
            .map_err(|e| e.to_string())
            .and_then(|to| persona.apply(&to, expanded))
            .map_err(|e| format!("{what}: {e}"))?;
    }
    let refused = |e: String| format!("{what}: {}", shared.shown(e));
    let mut filled = None;
    let bytes: Arc<[u8]> = match &shared.edit_request {
        Some(edit) => {
            let before: Arc<[u8]> = expanded.as_slice().into();
            let sent = (edit.fill)(expanded, &core.cfg.endpoint.to_string()).map_err(refused)?;
            let sent: Arc<[u8]> = sent.into();
            if sent != before {
                filled = Some(Filled {
                    before,
                    sent: Arc::clone(&sent),
                });
            }
            sent
        }
        None => expanded.into(),
    };
    // A bad escape fails the queue call, not the row.
    if o.kettled {
        to_h2(&bytes, &core.cfg.endpoint, true).map_err(|e| refused(e.to_string()))?;
    }
    if let Some(check) = &shared.check_request {
        let started = Instant::now();
        let checked = check(&core.cfg.endpoint, &bytes);
        // The check may have held the script thread through a pause: time spent there is not
        // idle time of the engines (nothing pumped their watchdog meanwhile), nor active time.
        let held = started.elapsed();
        shared.blocked_ms.fetch_add(
            u64::try_from(held.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        if held > Duration::from_secs(1) {
            for c in shared.engines() {
                c.touch();
            }
        }
        checked.map_err(refused)?;
    }
    let head_request = bytes.starts_with(b"HEAD ");
    let record = ReqRecord {
        id: shared.next_id.fetch_add(1, Ordering::Relaxed),
        words,
        label: o.label,
        gate: o.gate.clone(),
        release: o.repeat_of.map(|gate| Release {
            run_id: shared.run_id.clone(),
            gate,
            copies: 0,
        }),
        learn: o.learn,
        template,
        request: shared.shown_request(&bytes),
        filled,
        endpoint: core.cfg.endpoint.to_string(),
        ..ReqRecord::default()
    };
    let is_sync = sync.is_some();
    let callback = match (sync, o.callback) {
        (Some(done), _) => Callback::Sync(done),
        (None, Some(f)) => Callback::Custom(f),
        (None, None) => Callback::Default(core.cfg.callback.clone()),
    };

    let gated_h2 = kind.multiplexed() && o.gate.is_some();
    let max = core.cfg.max_queue_size;
    if max > 0
        && !is_sync
        && !gated_h2
        && !core.unbounded.load(Ordering::Relaxed)
        && core.queue.main_len() >= max
    {
        if core.state() == STATE_NEW {
            shared
                .log
                .line("Looks like a non-streaming run, unlimiting the queue");
            core.unbounded.store(true, Ordering::Relaxed);
        } else {
            let mut began = Instant::now();
            while core.queue.main_len() >= max {
                if shared.cancel.is_cancelled() {
                    return Err(CANCELLED.into());
                }
                if core.is_finished() {
                    return Err(FINISHED.into());
                }
                // A paused run is not stuck: its wait starts over when it resumes.
                if shared.pause.as_ref().is_some_and(|p| *p.borrow()) {
                    began = Instant::now();
                }
                if began.elapsed() > QUEUE_TIMEOUT {
                    let msg = "Timeout queuing request. Aborting.";
                    core.cancel(msg);
                    return Err(msg.into());
                }
                pump(engine, shared, Duration::from_millis(100));
            }
        }
    }
    // Re-check after backpressure `pump()` (which may have cancelled or completed the engine,
    // clearing/draining the queue so the while loop exited cleanly).
    if shared.cancel.is_cancelled() {
        return Err(CANCELLED.into());
    }
    if core.is_finished() {
        return Err(FINISHED.into());
    }

    // Re-lookup and re-validate gate state *after* backpressure `pump()` (which may have invoked
    // callbacks that created or opened this gate or queued gated jobs on sibling engines).
    let gate = match &o.gate {
        None => None,
        Some(name) => {
            validate_gate_capacity(
                shared,
                core,
                kind,
                name,
                shared.slots.as_ref().map(|s| s.capacity()),
            )?;
            let mut gates = lock(&core.gates);
            match gates.get(name).cloned() {
                Some(gate) => {
                    gate.add_waiter();
                    Some(gate)
                }
                None => {
                    let gate = Arc::new(Gate::new());
                    gates.insert(name.clone(), Arc::clone(&gate));
                    Some(gate)
                }
            }
        }
    };
    let record = Arc::new(Mutex::new(record));
    let job = Job {
        record: Arc::clone(&record),
        bytes,
        callback,
        gate: gate.clone(),
        gate_reached: false,
        pause_before: o.pause_before,
        pause_time_ms: o.pause_time_ms,
        pause_markers: o.pause_markers,
        delay_ms: o.delay_ms,
        attempts: 0,
        head_request,
        kettled: o.kettled,
        slot: None,
    };
    core.outstanding.fetch_add(1, Ordering::SeqCst);
    match gate {
        Some(gate) if gated_h2 => lock(&gate.pending).push(job),
        _ if is_sync => core.queue.push_retry(job),
        _ => core.queue.push(job),
    }
    core.touch();
    Ok(record)
}

/// `engine.send(...)`: queues one request ahead of the backlog and pumps events (other
/// callbacks run) until it is answered. A failed request comes back with `error` set.
fn send(
    engine: &Engine,
    shared: &RunShared,
    core: &Arc<EngineCore>,
    template: ImmutableString,
    payloads: Dynamic,
    opts: Option<&Map>,
) -> Fallible<ReqHandle> {
    let done = Arc::new(AtomicBool::new(false));
    let rec = queue(
        engine,
        shared,
        core,
        template,
        payloads,
        opts,
        Some(Arc::clone(&done)),
    )?;
    core.start();
    while !done.load(Ordering::SeqCst) {
        if shared.cancel.is_cancelled() {
            return Err(CANCELLED.into());
        }
        if core.is_finished() {
            return Err("send: the engine finished before the response".into());
        }
        pump(engine, shared, Duration::from_millis(10));
    }
    Ok(ReqHandle {
        rec,
        engine: Arc::clone(core),
    })
}

fn open_gate(
    engine: &Engine,
    shared: &RunShared,
    core: &Arc<EngineCore>,
    name: &str,
) -> Fallible<()> {
    let gate = lock(&core.gates)
        .get(name)
        .cloned()
        .ok_or_else(|| format!("unknown gate '{name}'"))?;
    core.start();
    let first = gate.set_opening();
    match core.cfg.kind {
        EngineKind::Threaded => {
            if first && shared.slots.is_some() {
                core.rt.spawn(Arc::clone(core).seat_gate(Arc::clone(&gate)));
            }
            while gate.remaining() > 0 && !core.is_finished() {
                pump(engine, shared, Duration::from_millis(10));
            }
            gate.open();
        }
        EngineKind::Http2 => {
            let batch = std::mem::take(&mut *lock(&gate.pending));
            gate.open();
            if !batch.is_empty() {
                core.rt
                    .spawn(single_packet::run_batch(Arc::clone(core), batch));
            }
        }
        EngineKind::Http3 => {
            let batch = std::mem::take(&mut *lock(&gate.pending));
            gate.open();
            if !batch.is_empty() {
                core.rt
                    .spawn(single_packet_h3::run_batch(Arc::clone(core), batch));
            }
        }
    }
    Ok(())
}

fn register_engine(engine: &mut Engine, shared: &Arc<RunShared>) {
    engine.register_type_with_name::<EngineHandle>("RequestEngine");

    let s = Arc::clone(shared);
    engine.register_fn("request_engine", move |opts: Map| new_engine(&s, &opts));
    let s = Arc::clone(shared);
    engine.register_fn("request_engine", move |endpoint: &str| {
        let opts: Map = [("endpoint".into(), endpoint.into())].into_iter().collect();
        new_engine(&s, &opts)
    });

    let s = Arc::clone(shared);
    engine.register_fn(
        "queue",
        move |ctx: NativeCallContext, e: &mut EngineHandle, template: ImmutableString| {
            queue(ctx.engine(), &s, &e.0, template, Dynamic::UNIT, None, None).map(drop)
        },
    );
    let s = Arc::clone(shared);
    engine.register_fn(
        "queue",
        move |ctx: NativeCallContext,
              e: &mut EngineHandle,
              template: ImmutableString,
              payloads: Dynamic| {
            queue(ctx.engine(), &s, &e.0, template, payloads, None, None).map(drop)
        },
    );
    let s = Arc::clone(shared);
    engine.register_fn(
        "queue",
        move |ctx: NativeCallContext,
              e: &mut EngineHandle,
              template: ImmutableString,
              payloads: Dynamic,
              opts: Map| {
            queue(
                ctx.engine(),
                &s,
                &e.0,
                template,
                payloads,
                Some(&opts),
                None,
            )
            .map(drop)
        },
    );
    let s = Arc::clone(shared);
    engine.register_fn(
        "send",
        move |ctx: NativeCallContext, e: &mut EngineHandle, template: ImmutableString| {
            send(ctx.engine(), &s, &e.0, template, Dynamic::UNIT, None)
        },
    );
    let s = Arc::clone(shared);
    engine.register_fn(
        "send",
        move |ctx: NativeCallContext,
              e: &mut EngineHandle,
              template: ImmutableString,
              payloads: Dynamic| { send(ctx.engine(), &s, &e.0, template, payloads, None) },
    );
    let s = Arc::clone(shared);
    engine.register_fn(
        "send",
        move |ctx: NativeCallContext,
              e: &mut EngineHandle,
              template: ImmutableString,
              payloads: Dynamic,
              opts: Map| { send(ctx.engine(), &s, &e.0, template, payloads, Some(&opts)) },
    );
    let s = Arc::clone(shared);
    engine.register_fn(
        "open_gate",
        move |ctx: NativeCallContext, e: &mut EngineHandle, name: &str| {
            open_gate(ctx.engine(), &s, &e.0, name)
        },
    );
    let start = |e: &mut EngineHandle| {
        if e.0.state() == STATE_NEW {
            e.0.start();
        } else {
            e.0.log
                .line("start() ignored: the engine is already running");
        }
    };
    engine.register_fn("start", start);
    engine.register_fn("start", move |e: &mut EngineHandle, _timeout: i64| start(e));
    let s = Arc::clone(shared);
    engine.register_fn(
        "complete",
        move |ctx: NativeCallContext, e: &mut EngineHandle| {
            dispatch::complete(ctx.engine(), &s, &e.0, -1)
        },
    );
    let s = Arc::clone(shared);
    engine.register_fn(
        "complete",
        move |ctx: NativeCallContext, e: &mut EngineHandle, timeout: i64| {
            dispatch::complete(ctx.engine(), &s, &e.0, timeout)
        },
    );
    engine.register_fn("cancel", |e: &mut EngineHandle| {
        e.0.cancel("Run cancelled by script")
    });
    engine.register_fn(
        "apply_setting",
        |e: &mut EngineHandle, name: &str, value: Dynamic| -> Fallible<()> {
            match name {
                "ignore_length" if e.0.cfg.kind != EngineKind::Threaded => {
                    Err("ignore_length needs the threaded engine".into())
                }
                "ignore_length" => {
                    let v = value
                        .as_bool()
                        .map_err(|_| "apply_setting: ignore_length must be a bool")?;
                    e.0.ignore_length.store(v, Ordering::Relaxed);
                    Ok(())
                }
                _ => Err(format!("unrecognised setting name '{name}'").into()),
            }
        },
    );
    engine.register_fn("state", |e: &mut EngineHandle, key: &str| {
        lock(&e.0.user_state)
            .get(key)
            .cloned()
            .unwrap_or(Dynamic::UNIT)
    });
    engine.register_fn(
        "set_state",
        |e: &mut EngineHandle, key: &str, value: Dynamic| -> Fallible<()> {
            use std::sync::atomic::Ordering;
            let cost = kage_hook::value_bytes(&value, "set_state")? + key.len();
            let mut st = lock(&e.0.user_state);
            let old = match st.get(key) {
                Some(v) => kage_hook::value_bytes(v, "set_state").unwrap_or(0) + key.len(),
                None if st.len() >= MAX_STATE_KEYS => {
                    return Err(format!("set_state: more than {MAX_STATE_KEYS} keys").into());
                }
                None => 0,
            };
            // Shared by the run's engines: reserved atomically, only within the cap.
            e.0.user_state_bytes
                .try_update(Ordering::AcqRel, Ordering::Acquire, |t| {
                    let n = t.saturating_sub(old) + cost;
                    (n <= MAX_STATE_BYTES).then_some(n)
                })
                .map_err(|_| format!("set_state: state past {} MiB", MAX_STATE_BYTES >> 20))?;
            st.insert(key.into(), value);
            Ok(())
        },
    );
    let s = Arc::clone(shared);
    engine.register_get("max_gated", move |e: &mut EngineHandle| {
        let connections = match e.0.cfg.kind {
            EngineKind::Threaded => e.0.cfg.concurrent_connections,
            EngineKind::Http2 | EngineKind::Http3 => usize::MAX,
        };
        let slots = s.slots.as_ref().map_or(usize::MAX, |s| s.capacity());
        i64::try_from(connections.min(slots)).unwrap_or(i64::MAX)
    });
    engine.register_get("user_state", |e: &mut EngineHandle| {
        lock(&e.0.user_state).clone()
    });
}

fn opt_string(v: Option<&String>) -> Dynamic {
    v.map_or(Dynamic::UNIT, |s| s.clone().into())
}

fn register_request(engine: &mut Engine) {
    engine.register_type_with_name::<ReqHandle>("Request");
    engine
        .register_get("id", |r: &mut ReqHandle| r.with(|r| r.id as i64))
        .register_get("status", |r: &mut ReqHandle| r.with(ReqRecord::status))
        .register_get("code", |r: &mut ReqHandle| r.with(ReqRecord::status))
        .register_get("length", |r: &mut ReqHandle| r.with(ReqRecord::length))
        .register_get("word_count", |r: &mut ReqHandle| {
            r.with(ReqRecord::word_count)
        })
        .register_get("line_count", |r: &mut ReqHandle| {
            r.with(ReqRecord::line_count)
        })
        .register_get("redirects", |r: &mut ReqHandle| {
            r.with(|r| r.hops.len() as i64)
        })
        .register_get("response", |r: &mut ReqHandle| {
            r.with(|r| latin1_decode(r.response.as_deref().unwrap_or_default()))
        })
        .register_get("response_text", |r: &mut ReqHandle| {
            r.with(|r| kage_charset::decode_message(r.response.as_deref().unwrap_or_default()))
        })
        .register_get("response_bytes", |r: &mut ReqHandle| -> Blob {
            r.with(|r| r.response.clone().unwrap_or_default())
        })
        .register_get("request", |r: &mut ReqHandle| {
            r.with(|r| latin1_decode(&r.request))
        })
        .register_get("request_bytes", |r: &mut ReqHandle| -> Blob {
            r.with(|r| r.request.to_vec())
        })
        .register_get("template", |r: &mut ReqHandle| {
            r.with(|r| r.template.clone())
        })
        .register_get("order", |r: &mut ReqHandle| {
            // Copy what is needed and release the record before locking the gates.
            let (gate, answered, id, ttfb_us) =
                r.with(|r| (r.gate.clone(), r.response.is_some(), r.id, r.ttfb_us));
            match gate {
                None => 0,
                Some(_) if !answered => -1,
                Some(name) => lock(&r.engine.gates)
                    .get(&name)
                    .map_or(0, |gate| gate.rank(id, ttfb_us)),
            }
        })
        .register_get("label", |r: &mut ReqHandle| r.with(|r| r.label.clone()))
        .register_set("label", |r: &mut ReqHandle, v: &str| {
            lock(&r.rec).label = v.to_owned()
        })
        .register_get("words", |r: &mut ReqHandle| -> Array {
            r.with(|r| r.words.iter().map(|w| w.clone().into()).collect())
        })
        .register_get("time", |r: &mut ReqHandle| r.with(|r| r.ttfb_us))
        .register_get("ttfb", |r: &mut ReqHandle| r.with(|r| r.ttfb_us))
        .register_get("ttlb", |r: &mut ReqHandle| r.with(|r| r.ttlb_us))
        .register_get("arrival", |r: &mut ReqHandle| r.with(|r| r.arrival_us))
        .register_get("connection_id", |r: &mut ReqHandle| {
            r.with(|r| r.connection_id.clone())
        })
        .register_get("interesting", |r: &mut ReqHandle| r.with(|r| r.interesting))
        .register_get("error", |r: &mut ReqHandle| {
            r.with(|r| opt_string(r.error.as_ref()))
        })
        .register_get("gate", |r: &mut ReqHandle| {
            r.with(|r| opt_string(r.gate.as_ref()))
        })
        .register_get("engine", |r: &mut ReqHandle| {
            EngineHandle(Arc::clone(&r.engine))
        });
}

fn register_values(engine: &mut Engine, shared: &Arc<RunShared>, extra: &[(String, Arc<str>)]) {
    engine.register_type_with_name::<TableHandle>("Table");
    engine.register_fn("add", |t: &mut TableHandle, req: ReqHandle| {
        if let Some(sink) = &t.0.sink {
            sink(&req.row());
        }
        lock(&t.0.table).push(req);
    });

    engine
        .register_type_with_name::<TargetHandle>("Target")
        .register_get("req", |t: &mut TargetHandle| t.req.clone())
        .register_get("reqs", |t: &mut TargetHandle| t.reqs.clone())
        .register_get("raw_req", |t: &mut TargetHandle| -> Blob { t.raw.clone() })
        .register_get("endpoint", |t: &mut TargetHandle| t.endpoint.clone())
        .register_get("base_input", |t: &mut TargetHandle| t.base_input.clone())
        .register_get("exchange_id", |t: &mut TargetHandle| t.exchange_id.clone())
        .register_get("run_id", |t: &mut TargetHandle| t.run_id.clone());

    engine
        .register_type_with_name::<WordlistsHandle>("Wordlists")
        .register_get("observed_words", |_: &mut WordlistsHandle| Array::new())
        .register_get("clipboard", |_: &mut WordlistsHandle| Array::new())
        .register_get("bruteforce", |_: &mut WordlistsHandle| BruteforceHandle);
    engine
        .register_type_with_name::<Wordlist>("Wordlist")
        .register_iterator::<Wordlist>();
    for &(name, text) in bundled::WORDLISTS {
        engine.register_get(name, move |_: &mut WordlistsHandle| Wordlist::Bundled(text));
    }
    for (name, text) in extra {
        let text = Arc::clone(text);
        engine.register_get(name, move |_: &mut WordlistsHandle| {
            Wordlist::Extra(Arc::clone(&text))
        });
    }

    let cancel = shared.cancel.clone();
    engine
        .register_type_with_name::<BruteforceHandle>("Bruteforce")
        .register_fn(
            "generate",
            move |_: &mut BruteforceHandle, seed: i64, count: i64| -> Fallible<Map> {
                if cancel.is_cancelled() {
                    return Err(CANCELLED.into());
                }
                let (Ok(seed), Ok(count)) = (u64::try_from(seed), u64::try_from(count)) else {
                    return Err("bruteforce.generate: seed and count must be >= 0".into());
                };
                if count > MAX_GENERATE {
                    return Err(
                        format!("bruteforce.generate: count is at most {MAX_GENERATE}").into(),
                    );
                }
                let (next, words) = bruteforce::generate_cancellable(seed, count, &cancel);
                if cancel.is_cancelled() {
                    return Err(CANCELLED.into());
                }
                let mut map = Map::new();
                map.insert(
                    "next".into(),
                    Dynamic::from_int(i64::try_from(next).unwrap_or(i64::MAX)),
                );
                map.insert(
                    "words".into(),
                    words
                        .into_iter()
                        .map(Dynamic::from)
                        .collect::<Array>()
                        .into(),
                );
                Ok(map)
            },
        );

    engine
        .register_type_with_name::<LineReader>("LineReader")
        .register_iterator_result::<LineReader, String>();
}

fn numbers(arr: &Array, what: &str) -> Fallible<Vec<f64>> {
    arr.iter()
        .map(|v| {
            v.as_float()
                .or_else(|_| v.as_int().map(|i| i as f64))
                .map_err(|_| format!("{what}: array elements must be numbers").into())
        })
        .collect()
}

fn register_helpers(engine: &mut Engine, shared: &Arc<RunShared>) {
    let s = Arc::clone(shared);
    engine.register_fn(
        "queue_forever",
        move |ctx: NativeCallContext, e: EngineHandle, template: ImmutableString| -> Fallible<()> {
            let mut seed = 0;
            loop {
                let (next, words) = bruteforce::generate_cancellable(seed, 5000, &s.cancel);
                if s.cancel.is_cancelled() {
                    return if e.0.is_finished() {
                        Ok(())
                    } else {
                        Err(CANCELLED.into())
                    };
                }
                if words.is_empty() {
                    return Ok(());
                }
                seed = next;
                for word in words {
                    if let Err(err) = queue(
                        ctx.engine(),
                        &s,
                        &e.0,
                        template.clone(),
                        word.into(),
                        None,
                        None,
                    ) {
                        return if e.0.is_finished() { Ok(()) } else { Err(err) };
                    }
                }
            }
        },
    );

    let max_len = shared.limits.max_randstr_len;
    engine
        .register_fn("randstr", || random_string(12, true))
        .register_fn("randstr", move |len: i64| randstr(len, true, max_len))
        .register_fn("randstr", move |len: i64, digits: bool| {
            randstr(len, digits, max_len)
        });

    engine.register_fn("mean", |arr: Array| -> Fallible<f64> {
        let xs = numbers(&arr, "mean")?;
        if xs.is_empty() {
            return Err("mean: empty array".into());
        }
        Ok(xs.iter().sum::<f64>() / xs.len() as f64)
    });
    engine.register_fn("stddev", |arr: Array| -> Fallible<f64> {
        let xs = numbers(&arr, "stddev")?;
        if xs.len() <= 1 {
            return Ok(0.0);
        }
        let mean = xs.iter().sum::<f64>() / xs.len() as f64;
        let var = xs.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (xs.len() - 1) as f64;
        Ok(var.sqrt())
    });

    let s = Arc::clone(shared);
    engine.register_fn("sleep", move |ctx: NativeCallContext, ms: i64| {
        dispatch::sleep(ctx.engine(), &s, ms.max(0) as u64)
    });

    let s = Arc::clone(shared);
    engine.register_fn("read_lines", move |path: &str| -> Fallible<LineReader> {
        let slot = LinesSlot::take(&s.open_lines).ok_or_else(|| {
            format!("read_lines: {MAX_OPEN_LINE_READERS} files already open in this run")
        })?;
        let file = open(&s, path).map_err(|e| format!("read_lines: {path}: {e}"))?;
        Ok(LineReader(Arc::new(OpenLines {
            file: Mutex::new(BufReader::new(file)),
            _slot: slot,
        })))
    });
    let s = Arc::clone(shared);
    engine.register_fn("read_file", move |path: &str| -> Fallible<String> {
        let mut bytes = Vec::new();
        let file = open(&s, path).map_err(|e| format!("read_file: {path}: {e}"))?;
        file.take(MAX_SCRIPT_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("read_file: {path}: {e}"))?;
        if bytes.len() as u64 > MAX_SCRIPT_FILE_BYTES {
            return Err(format!("read_file: {path}: exceeds {MAX_SCRIPT_FILE_BYTES} bytes").into());
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    });

    super::http::register(engine);
    super::insertion::register(engine);

    let s = Arc::clone(shared);
    engine.register_fn("persona_learn", move |req: ReqHandle| -> Fallible<i64> {
        let persona = s.persona.as_ref().ok_or("persona_learn: no persona")?;
        let rec = lock(&req.rec);
        let Some(response) = rec.received() else {
            return Ok(0);
        };
        let values: Vec<&str> = kage_wire::http1::split_message(response)
            .map(|(_, headers, _)| {
                headers
                    .into_iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case(b"set-cookie"))
                    .filter_map(|(_, v)| std::str::from_utf8(v).ok())
                    .collect()
            })
            .unwrap_or_default();
        let to = req.engine.cfg.endpoint.url();
        let to = to.map_err(|e| format!("persona_learn: {e}"))?;
        persona.learn(&to, rec.sent(), &values);
        Ok(values.len() as i64)
    });
    let s = Arc::clone(shared);
    engine.register_fn("persona_refresh", move || -> Fallible<()> {
        let persona = s.persona.as_ref().ok_or("persona_refresh: no persona")?;
        persona
            .refresh()
            .map_err(|e| format!("persona_refresh: {e}").into())
    });
}

/// Unconditional ceiling on `randstr(len)` matching Rhai's 16 MiB `max_string_size`.
const MAX_RANDSTR_LEN: usize = 16 << 20;

/// `randstr(len, digits)` refusing a `len` above the effective limit (`max_len` capped at
/// [`MAX_RANDSTR_LEN`], or [`MAX_RANDSTR_LEN`] when `max_len == 0`).
pub(super) fn randstr(len: i64, digits: bool, max_len: usize) -> Fallible<String> {
    let len = usize::try_from(len.max(0)).unwrap_or(usize::MAX);
    let cap = if max_len > 0 {
        max_len.min(MAX_RANDSTR_LEN)
    } else {
        MAX_RANDSTR_LEN
    };
    if len > cap {
        return Err(format!("randstr: len {len} exceeds the limit of {cap}").into());
    }
    Ok(random_string(len, digits))
}

/// Opens `path` for a script, through the run's opener when it has one.
fn open(shared: &RunShared, path: &str) -> Result<File, String> {
    match &shared.open_file {
        Some(open_file) => open_file(path),
        None => File::open(path).map_err(|e| e.to_string()),
    }
}

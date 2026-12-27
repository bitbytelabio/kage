//! Delivering engine events to script callbacks, on the script thread only.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use rhai::{Dynamic, Engine};

use std::sync::Mutex;

use super::api::{ReqHandle, engine_from_cfg};
use super::{Redirects, RunShared};
use crate::engine::{
    Callback, EngineCore, EngineKind, Event, Job, STATE_COMPLETED, STATE_LIVE, STATE_QUEUED, lock,
};
use crate::fingerprint::Fingerprint;
use crate::record::{Filled, Release, ReqRecord};
use kage_wire::bytes::{latin1_decode, wire_bytes};
use kage_wire::endpoint::{Endpoint, Scheme};

/// Waits up to `wait` for one event and dispatches it; returns whether one arrived.
pub(super) fn pump(engine: &Engine, shared: &RunShared, wait: Duration) -> bool {
    // Never hold the receiver while a callback runs: callbacks pump again.
    let event = lock(&shared.events_rx).recv_timeout(wait);
    watchdog(shared);
    match event {
        Ok(event) => {
            dispatch(engine, shared, event);
            true
        }
        Err(_) => false,
    }
}

fn is_paused(shared: &RunShared) -> bool {
    shared.pause.as_ref().is_some_and(|p| *p.borrow())
}

/// Active (unpaused) time since it started: a tick while paused counts nothing, and neither
/// does time the script thread spent blocked in a request check (a pause held it there).
struct ActiveClock {
    elapsed: Duration,
    last: Instant,
    blocked_ms: u64,
}

impl ActiveClock {
    fn new(shared: &RunShared) -> Self {
        Self {
            elapsed: Duration::ZERO,
            last: Instant::now(),
            blocked_ms: shared.blocked_ms.load(Ordering::Relaxed),
        }
    }

    fn tick(&mut self, shared: &RunShared) -> Duration {
        let now = Instant::now();
        let blocked = shared.blocked_ms.load(Ordering::Relaxed);
        let held = Duration::from_millis(blocked.saturating_sub(self.blocked_ms));
        if !is_paused(shared) {
            self.elapsed += now
                .saturating_duration_since(self.last)
                .saturating_sub(held);
        }
        self.last = now;
        self.blocked_ms = blocked;
        self.elapsed
    }
}

pub(super) fn reap_cancelled_hops(shared: &RunShared) {
    let released: Vec<Arc<EngineCore>> = {
        let mut map = lock(&shared.hop_owner);
        let mut owners = Vec::new();
        map.retain(|_, (hop, owner)| {
            if hop.is_cancelled() {
                owners.push(Arc::clone(owner));
                false
            } else {
                true
            }
        });
        owners
    };
    for owner in released {
        let _ = owner
            .outstanding
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        owner.touch();
    }
}

fn watchdog(shared: &RunShared) {
    let cancelled = shared.cancel.is_cancelled();
    let paused = is_paused(shared);
    for core in shared.engines() {
        if cancelled {
            core.cancel("Run cancelled");
            continue;
        }
        // A paused run is not idle: keep `last_life` fresh so resuming does not trip idle_timeout.
        if paused {
            core.touch();
            continue;
        }
        let idle = core.cfg.idle_timeout;
        if !idle.is_zero()
            && core.outstanding.load(Ordering::SeqCst) > 0
            && lock(&core.last_life).elapsed() > idle
        {
            core.cancel("Cancelling run due to total timeout exceeded");
        }
    }
    reap_cancelled_hops(shared);
}

pub(super) fn dispatch(engine: &Engine, shared: &RunShared, event: Event) {
    match event {
        Event::Completed {
            engine: core,
            record,
            callback,
            gate,
        } => {
            if let Some(g) = &gate {
                let mut rec = lock(&record);
                rec.release = rec.gate.clone().map(|gate| Release {
                    run_id: shared.run_id.clone(),
                    gate,
                    copies: u32::try_from(g.size()).unwrap_or(u32::MAX),
                });
            }
            // The first engine of a redirect chain that left it: its held count goes when the
            // chain ends (or moves to the next hop), including when this hop engine was cancelled.
            let mut hold = {
                let id = lock(&record).id;
                lock(&shared.hop_owner).remove(&id).map(|(_, owner)| owner)
            };
            if let Some(edit) = &shared.edit_request {
                lock(&record).hide(&edit.hide);
            }
            if core.is_cancelled() {
                if let Some(owner) = hold {
                    let _ = owner
                        .outstanding
                        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
                    owner.touch();
                }
                return;
            }
            if !matches!(callback, Callback::Sync(_))
                && let Some(r) = &shared.redirects
                && follow(shared, &core, &record, &callback, &mut hold, r)
            {
                if let Some(g) = gate {
                    g.finish_one();
                }
                let _ = core
                    .outstanding
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
                core.touch();
                return;
            }
            if let Some(owner) = hold {
                let _ = owner
                    .outstanding
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
                owner.touch();
            }
            let interesting = {
                let mut rec = lock(&record);
                let interesting = rec.error.is_some()
                    || lock(&core.learner).process(rec.learn, || Fingerprint::of(&rec));
                rec.interesting = interesting;
                interesting
            };
            let filtered = match &callback {
                Callback::Default(f) if f.fn_name() == "handle_response" => shared
                    .filters
                    .get()
                    .is_some_and(|filters| !filters.admit(&lock(&record))),
                _ => false,
            };
            // Decrement outstanding and gate active count *before* invoking user callbacks so
            // re-entrant `engine.complete()` does not deadlock and callback sleep does not
            // falsely trip `idle_timeout` when no requests are in flight.
            if let Some(g) = gate {
                g.finish_one();
            }
            let _ = core
                .outstanding
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
            core.touch();
            match callback {
                Callback::Sync(done) => done.store(true, Ordering::SeqCst),
                Callback::Default(f) | Callback::Custom(f) => {
                    if !filtered {
                        let req = ReqHandle {
                            rec: record,
                            engine: Arc::clone(&core),
                        };
                        if let Err(e) = f.call::<Dynamic>(engine, shared.ast(), (req, interesting))
                        {
                            shared.callback_failed(&e);
                        }
                    }
                }
            }
        }
        Event::Read { callback, data } => {
            let data = match &shared.edit_request {
                // Latin-1: one char per byte received.
                Some(edit) => {
                    let hidden = (edit.hide)(&wire_bytes(&data));
                    hidden.map_or(data, |h| latin1_decode(&h))
                }
                None => data,
            };
            if let Err(e) = callback.call::<Dynamic>(engine, shared.ast(), (data,)) {
                shared.callback_failed(&e);
            }
        }
    }
}

/// Queues the request that follows `record`'s redirect, when it has one `r` allows; returns
/// whether it did. The new request keeps the words, label and callback, and the hops so far.
fn follow(
    shared: &RunShared,
    core: &Arc<EngineCore>,
    record: &Arc<Mutex<ReqRecord>>,
    callback: &Callback,
    hold: &mut Option<Arc<EngineCore>>,
    r: &Redirects,
) -> bool {
    let (url, bytes, mut next) = {
        let rec = lock(record);
        if rec.error.is_some() || rec.hops.len() >= r.max as usize {
            return false;
        }
        let Some(resp) = rec.received() else {
            return false;
        };
        // Secrets are filled in again, for where this one goes.
        let before = rec.filled.as_ref().map_or(&rec.request, |f| &f.before);
        let Some((url, text)) =
            super::http::redirect(&latin1_decode(before), &latin1_decode(resp), &rec.endpoint)
        else {
            return false;
        };
        if !(r.allow)(&url) {
            return false;
        }
        let before: Arc<[u8]> = wire_bytes(&text).into();
        let (bytes, filled) = match &shared.edit_request {
            Some(edit) => match (edit.fill)(before.to_vec(), &url) {
                Ok(sent) => {
                    let sent: Arc<[u8]> = sent.into();
                    let filled = Filled {
                        before,
                        sent: Arc::clone(&sent),
                    };
                    (sent, Some(filled))
                }
                Err(e) => {
                    let e = shared.shown(e);
                    shared.log.line(&format!("Not following redirect: {e}"));
                    return false;
                }
            },
            None => (before, None),
        };
        let mut hops = rec.hops.clone();
        let mut hop = rec.row();
        hop.hops.clear();
        hops.push(hop);
        let next = ReqRecord {
            id: shared.next_id.fetch_add(1, Ordering::Relaxed),
            words: rec.words.clone(),
            label: rec.label.clone(),
            learn: rec.learn,
            template: rec.template.clone(),
            request: shared.shown_request(&bytes),
            filled,
            hops,
            ..ReqRecord::default()
        };
        (url, bytes, next)
    };
    let Ok(ep) = Endpoint::parse(&url) else {
        return false;
    };
    if let Some(check) = &shared.check_request
        && let Err(e) = check(&ep, &bytes)
    {
        let e = shared.shown(e);
        shared.log.line(&format!("Not following redirect: {e}"));
        return false;
    }
    let target = if core.cfg.endpoint == ep && core.state() <= STATE_QUEUED {
        Arc::clone(core)
    } else {
        match hop_engine(shared, core, ep) {
            Ok(c) => c,
            Err(e) => {
                shared.log.line(&format!("Not following redirect: {e}"));
                return false;
            }
        }
    };
    next.endpoint = target.cfg.endpoint.to_string();
    let new_id = next.id;
    let job = Job {
        record: Arc::new(Mutex::new(next)),
        head_request: bytes.starts_with(b"HEAD "),
        bytes,
        callback: callback.clone(),
        gate: None,
        gate_reached: false,
        pause_before: 0,
        pause_time_ms: 0,
        pause_markers: Vec::new(),
        delay_ms: 0,
        attempts: 0,
        kettled: false,
        slot: None,
    };
    target.outstanding.fetch_add(1, Ordering::SeqCst);
    // The chain's first engine waits for it while it runs on another engine.
    let held = hold.is_some();
    let owner = hold.take().unwrap_or_else(|| Arc::clone(core));
    if Arc::ptr_eq(&owner, &target) {
        if held {
            let _ = owner
                .outstanding
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        }
    } else {
        if !held {
            owner.outstanding.fetch_add(1, Ordering::SeqCst);
        }
        lock(&shared.hop_owner).insert(new_id, (Arc::clone(&target), owner));
    }
    target.queue.push_retry(job);
    target.touch();
    true
}

/// The engine redirects to `ep` use: `core`'s settings with that endpoint, made once.
fn hop_engine(
    shared: &RunShared,
    core: &Arc<EngineCore>,
    ep: Endpoint,
) -> Result<Arc<EngineCore>, String> {
    let key = ep.to_string();
    if let Some(c) = lock(&shared.hop_engines)
        .get(&key)
        .filter(|c| c.state() <= STATE_QUEUED)
    {
        return Ok(Arc::clone(c));
    }
    let mut cfg = core.cfg.clone();
    if cfg.kind == EngineKind::Http3 && ep.scheme == Scheme::Http {
        cfg.kind = EngineKind::Threaded;
    }
    cfg.endpoint = ep;
    let c = engine_from_cfg(shared, cfg).map_err(|e| e.to_string())?;
    c.start();
    lock(&shared.hop_engines).insert(key, Arc::clone(&c));
    Ok(c)
}

/// `engine.complete(timeout)`: waits until every queued request was handled, or cancels the
/// engine once `timeout_secs` (when > 0) have passed.
pub(super) fn complete(
    engine: &Engine,
    shared: &RunShared,
    core: &Arc<EngineCore>,
    timeout_secs: i64,
) {
    if core.is_finished() {
        return;
    }
    core.start();
    let _ = core.run_state.compare_exchange(
        STATE_LIVE,
        STATE_QUEUED,
        Ordering::SeqCst,
        Ordering::SeqCst,
    );
    let mut active = ActiveClock::new(shared);
    let limit = (timeout_secs > 0).then(|| Duration::from_secs(timeout_secs as u64));
    while !core.is_finished() {
        reap_cancelled_hops(shared);
        let active_elapsed = active.tick(shared);
        let outstanding = core.outstanding.load(Ordering::SeqCst);
        if outstanding == 0 {
            break;
        }
        // If every remaining active request is blocked on an unopened gate, no callback can ever
        // run to open those gates: cancel cleanly instead of hanging forever.
        if outstanding <= core.unopened_gate_active() {
            core.cancel("Cancelling run due to unopened gate(s) remaining");
            return;
        }
        if limit.is_some_and(|l| active_elapsed >= l) {
            core.cancel("Aborting run due to timeout");
            return;
        }
        pump(engine, shared, Duration::from_millis(100));
    }
    if core.is_finished() {
        return;
    }
    core.run_state.store(STATE_COMPLETED, Ordering::SeqCst);
    core.cancel.cancel();
    core.finish_summary();
}

/// Pumps events until `ms` milliseconds of active (unpaused) time have passed or the run is cancelled.
pub(super) fn sleep(engine: &Engine, shared: &RunShared, ms: u64) {
    let target = Duration::from_millis(ms);
    let mut active = ActiveClock::new(shared);
    loop {
        let active_elapsed = active.tick(shared);
        if active_elapsed >= target || shared.cancel.is_cancelled() {
            return;
        }
        let rem = target.saturating_sub(active_elapsed);
        pump(engine, shared, rem.min(Duration::from_millis(100)));
    }
}

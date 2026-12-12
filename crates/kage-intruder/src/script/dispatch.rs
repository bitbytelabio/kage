//! Delivering engine events to script callbacks, on the script thread only.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use rhai::{Dynamic, Engine};

use super::RunShared;
use super::api::ReqHandle;
use crate::engine::{Callback, EngineCore, Event, STATE_COMPLETED, STATE_LIVE, STATE_QUEUED, lock};
use crate::fingerprint::Fingerprint;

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
}

fn dispatch(engine: &Engine, shared: &RunShared, event: Event) {
    match event {
        Event::Completed {
            engine: core,
            record,
            callback,
            gate,
        } => {
            if core.is_cancelled() {
                return;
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
            if let Err(e) = callback.call::<Dynamic>(engine, shared.ast(), (data,)) {
                shared.callback_failed(&e);
            }
        }
    }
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

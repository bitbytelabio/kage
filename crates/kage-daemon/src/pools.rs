//! Shared resource pools (`[pools.NAME]` in kage.toml): a concurrency cap, spacing between
//! request starts, and per-host back-off when a host answers 429/503, shared by every job and
//! send in the pool.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kage_intruder::CancellationToken;
use kage_script::CallError;
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::config::PoolConfig;
use crate::daemon::Daemon;
use crate::jobs::JobCtl;

/// Most strikes a host collects (the back-off doubles per strike up to `max_backoff_secs`).
const MAX_STRIKES: u32 = 16;
/// Answers in a row that take one strike back.
const RECOVER_AFTER: u32 = 5;
/// Per-host spacing per strike: `100 ms · 2^strikes`.
const SPACING_UNIT: Duration = Duration::from_millis(100);

#[derive(Default)]
pub(crate) struct Pools {
    pools: Mutex<HashMap<String, Arc<Pool>>>,
}

impl Pools {
    /// Updates changed pools in place (strikes, slots in flight and spacing kept), adds new
    /// ones and drops removed ones; requests in flight keep the pool they started in.
    pub(crate) fn sync(&self, cfg: &BTreeMap<String, PoolConfig>) {
        let mut m = self.pools.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|name, _| cfg.contains_key(name));
        for (name, c) in cfg {
            match m.get(name) {
                Some(p) if p.cfg() != *c => p.reconfigure(c.clone()),
                Some(_) => {}
                None => {
                    m.insert(name.clone(), Arc::new(Pool::new(name, c.clone())));
                }
            }
        }
    }

    pub(crate) fn get(&self, name: &str) -> Result<Arc<Pool>, CallError> {
        self.pools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
            .ok_or_else(|| {
                CallError::not_found(format!("no pool {name}")).with_hint("kage pool ls")
            })
    }

    /// Every pool by name: settings, requests in flight and hosts backing off.
    pub(crate) fn snapshot(&self) -> Value {
        let m = self.pools.lock().unwrap_or_else(|e| e.into_inner());
        let mut names: Vec<&String> = m.keys().collect();
        names.sort();
        let mut out = serde_json::Map::new();
        for n in names {
            out.insert(n.clone(), m[n].snapshot());
        }
        Value::Object(out)
    }
}

/// Back-off state of one host in a pool.
struct HostState {
    strikes: u32,
    ok_streak: u32,
    /// No request starts before this (the back-off of the last 429/503).
    until: Instant,
    /// Gap between request starts while the host has strikes.
    spacing: Duration,
    next_at: Instant,
    last_status: u16,
}

impl HostState {
    fn new(now: Instant) -> Self {
        Self {
            strikes: 0,
            ok_streak: 0,
            until: now,
            spacing: Duration::ZERO,
            next_at: now,
            last_status: 0,
        }
    }
}

pub(crate) struct Pool {
    pub(crate) name: String,
    cfg: Mutex<PoolConfig>,
    sem: Arc<Semaphore>,
    /// Slots still to retire after a shrink (taken by permits as they come back).
    debt: AtomicUsize,
    /// Slots held right now.
    in_flight: AtomicUsize,
    /// When the next request may start (`delay_ms` plus jitter after the last start).
    next_start: Mutex<Instant>,
    hosts: Mutex<HashMap<String, HostState>>,
}

/// A slot in a pool; dropping it frees the slot (or retires it after a shrink).
pub(crate) struct Permit {
    permit: Option<OwnedSemaphorePermit>,
    pool: Arc<Pool>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.pool.in_flight.fetch_sub(1, Ordering::SeqCst);
        if let Some(p) = self.permit.take()
            && self
                .pool
                .debt
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |d| d.checked_sub(1))
                .is_ok()
        {
            p.forget();
        }
    }
}

fn cancelled(ctl: Option<&JobCtl>) -> CallError {
    CallError::new(
        "cancelled",
        format!("job {} cancelled", ctl.map_or(0, |c| c.id)),
        kage_rpc::exit::CANCELLED,
    )
}

impl Pool {
    fn new(name: &str, cfg: PoolConfig) -> Self {
        Self {
            name: name.to_owned(),
            sem: Arc::new(Semaphore::new(cfg.max_concurrent.max(1) as usize)),
            cfg: Mutex::new(cfg),
            debt: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            next_start: Mutex::new(Instant::now()),
            hosts: Mutex::new(HashMap::new()),
        }
    }

    /// The pool's settings.
    pub(crate) fn cfg(&self) -> PoolConfig {
        self.cfg.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn max_concurrent(&self) -> usize {
        self.cfg
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .max_concurrent
            .max(1) as usize
    }

    /// New settings in place: the slot count grows at once, or shrinks as slots come back.
    fn reconfigure(&self, c: PoolConfig) {
        let mut cfg = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
        let old = cfg.max_concurrent.max(1) as usize;
        let new = c.max_concurrent.max(1) as usize;
        if new > old {
            let grow = new - old;
            let owed = self
                .debt
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |d| {
                    Some(d.saturating_sub(grow))
                })
                .unwrap_or(0);
            let rest = grow - owed.min(grow);
            if rest > 0 {
                self.sem.add_permits(rest);
            }
        } else if old > new {
            let shrink = old - new;
            let gone = self.sem.forget_permits(shrink);
            self.debt.fetch_add(shrink - gone, Ordering::SeqCst);
        }
        *cfg = c;
    }

    fn permit(self: &Arc<Self>, p: OwnedSemaphorePermit) -> Permit {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        Permit {
            permit: Some(p),
            pool: Arc::clone(self),
        }
    }

    /// A slot (no back-off or spacing wait); a cancel of `ctl`'s job while waiting is an error.
    pub(crate) async fn slot(self: &Arc<Self>, ctl: Option<&JobCtl>) -> Result<Permit, CallError> {
        let never = CancellationToken::new();
        let cancel = ctl.map_or(&never, |c| &c.cancel);
        let p = tokio::select! {
            p = Arc::clone(&self.sem).acquire_owned() => p.map_err(|_| CallError::runtime(format!("pool {} closed", self.name)))?,
            () = cancel.cancelled() => return Err(cancelled(ctl)),
        };
        Ok(self.permit(p))
    }

    /// A free slot now, if any.
    pub(crate) fn try_slot(self: &Arc<Self>) -> Option<Permit> {
        Arc::clone(&self.sem)
            .try_acquire_owned()
            .ok()
            .map(|p| self.permit(p))
    }

    /// Waits out the host's back-off (no slot taken). A cancel of `ctl`'s job while waiting
    /// is an error.
    pub(crate) async fn backoff(&self, host: &str, ctl: Option<&JobCtl>) -> Result<(), CallError> {
        let never = CancellationToken::new();
        let cancel = ctl.map_or(&never, |c| &c.cancel);
        while let Some(wait) = self.host_delay(host) {
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = cancel.cancelled() => return Err(cancelled(ctl)),
            }
        }
        Ok(())
    }

    /// Waits out the host's back-off and pool start spacing without holding a concurrency slot,
    /// then takes a slot. A cancel of `ctl`'s job while waiting is an error.
    pub(crate) async fn acquire(
        self: &Arc<Self>,
        host: &str,
        ctl: Option<&JobCtl>,
    ) -> Result<Permit, CallError> {
        let never = CancellationToken::new();
        let cancel = ctl.map_or(&never, |c| &c.cancel);
        loop {
            // Back-off and spacing are waited out without a slot...
            while let Some(wait) = self.host_delay(host).or_else(|| self.start_delay()) {
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    () = cancel.cancelled() => return Err(cancelled(ctl)),
                }
            }
            let permit = self.slot(ctl).await?;
            // ...and checked again once one is held, when the start is taken: requests that
            // queued for slots together still start `delay_ms` apart, and a 429/503 that landed
            // meanwhile gives the slot back.
            if self.try_start(host) {
                return Ok(permit);
            }
            drop(permit);
        }
    }

    /// Takes the pool's next start and `host`'s next slot when both are due now (never
    /// waiting): `false` when spacing or back-off says not yet.
    pub(crate) fn try_start(&self, host: &str) -> bool {
        if !host.is_empty() && self.host_delay(host).is_some() {
            return false;
        }
        if !self.take_start() {
            return false;
        }
        host.is_empty() || self.host_wait(host).is_none()
    }

    /// Whether a start for `host` is due now (pool and host spacing), reserving nothing.
    pub(crate) fn start_ready(&self, host: &str) -> bool {
        self.start_delay().is_none() && (host.is_empty() || self.host_delay(host).is_none())
    }

    /// How long until the pool's next start is due (reserving nothing).
    fn start_delay(&self) -> Option<Duration> {
        let now = Instant::now();
        let next = *self.next_start.lock().unwrap_or_else(|e| e.into_inner());
        (next > now).then(|| next - now)
    }

    /// Whether `host` is currently backed off or spaced after a 429/503.
    pub(crate) fn is_backed_off(&self, host: &str) -> bool {
        self.host_delay(host).is_some()
    }

    /// How long `host` must still wait (reserving nothing).
    fn host_delay(&self, host: &str) -> Option<Duration> {
        let now = Instant::now();
        let hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        let st = hosts.get(&host.to_ascii_lowercase())?;
        let at = st.until.max(st.next_at);
        (now < at).then(|| at - now)
    }

    /// How long `host` must still wait, or `None` (then its next slot is taken).
    fn host_wait(&self, host: &str) -> Option<Duration> {
        let now = Instant::now();
        let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        let st = hosts
            .entry(host.to_ascii_lowercase())
            .or_insert_with(|| HostState::new(now));
        let at = st.until.max(st.next_at);
        if now >= at {
            st.next_at = now + st.spacing;
            None
        } else {
            Some(at - now)
        }
    }

    /// Takes a start when one is due now (the next is then due `delay_ms` plus jitter later);
    /// `false` when the pool's spacing says not yet.
    fn take_start(&self) -> bool {
        let now = Instant::now();
        let (delay_ms, jitter_ms) = {
            let c = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
            (c.delay_ms, c.jitter_ms)
        };
        if delay_ms == 0 && jitter_ms == 0 {
            return true;
        }
        let jitter = if jitter_ms == 0 {
            0
        } else {
            getrandom::u64().unwrap_or(0) % (jitter_ms + 1)
        };
        let mut next = self.next_start.lock().unwrap_or_else(|e| e.into_inner());
        if *next > now {
            return false;
        }
        *next = now + Duration::from_millis(delay_ms.saturating_add(jitter));
        true
    }

    /// Records `host`'s answer. A back-off status adds a strike and returns the wait it set
    /// and the strike count; other answers take strikes back, one per 5 in a row.
    pub(crate) fn observe(
        &self,
        host: &str,
        status: u16,
        retry_after_header: Option<&str>,
    ) -> Option<(Duration, u32)> {
        let now = Instant::now();
        let (backs_off, max_backoff) = {
            let c = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
            (
                c.backoff && c.backoff_on.contains(&status),
                Duration::from_secs(c.max_backoff_secs.max(1)),
            )
        };
        let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        let st = hosts
            .entry(host.to_ascii_lowercase())
            .or_insert_with(|| HostState::new(now));
        st.last_status = status;
        if backs_off {
            st.strikes = (st.strikes + 1).min(MAX_STRIKES);
            st.ok_streak = 0;
            let exp = Duration::from_secs(1u64 << (st.strikes - 1));
            let wait = retry_after_header
                .and_then(retry_after)
                .unwrap_or(exp)
                .min(max_backoff);
            st.until = now + wait;
            st.spacing = (SPACING_UNIT * (1u32 << st.strikes)).min(max_backoff);
            return Some((wait, st.strikes));
        }
        if st.strikes > 0 {
            st.ok_streak += 1;
            if st.ok_streak >= RECOVER_AFTER {
                st.strikes -= 1;
                st.ok_streak = 0;
                st.spacing = if st.strikes == 0 {
                    Duration::ZERO
                } else {
                    (SPACING_UNIT * (1u32 << st.strikes)).min(max_backoff)
                };
            }
        }
        None
    }

    fn snapshot(&self) -> Value {
        let now = Instant::now();
        let hosts: Vec<Value> = {
            let m = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
            let mut v: Vec<(&String, &HostState)> = m
                .iter()
                .filter(|(_, s)| s.strikes > 0 || s.until > now)
                .collect();
            v.sort_by(|a, b| a.0.cmp(b.0));
            v.into_iter()
                .map(|(h, s)| {
                    json!({
                        "host": h,
                        "strikes": s.strikes,
                        "backoff_ms_left": s.until.saturating_duration_since(now).as_millis() as u64,
                        "spacing_ms": s.spacing.as_millis() as u64,
                        "last_status": s.last_status,
                    })
                })
                .collect()
        };
        let mut v = serde_json::to_value(self.cfg()).unwrap_or_else(|_| json!({}));
        v["name"] = json!(self.name);
        v["in_flight"] = json!(self.in_flight.load(Ordering::SeqCst));
        v["hosts"] = json!(hosts);
        v
    }
}

/// A `Retry-After` value: delay-seconds or an HTTP-date (RFC 9110 §10.2.3).
pub(crate) fn retry_after(v: &str) -> Option<Duration> {
    let v = v.trim();
    if let Ok(secs) = v.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let at = jiff::fmt::rfc2822::DateTimeParser::new()
        .parse_timestamp(v)
        .ok()?;
    let ms = at.duration_since(jiff::Timestamp::now()).as_millis();
    Some(Duration::from_millis(u64::try_from(ms).unwrap_or(0)))
}

/// The `Retry-After` header of a raw response head (its start line skipped).
pub(crate) fn retry_after_of(head: &[u8]) -> Option<String> {
    String::from_utf8_lossy(head).lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("retry-after")
            .then(|| v.trim().to_owned())
    })
}

/// Emits `pool-backoff` for a host that answered a back-off status.
pub(crate) fn backoff_event(
    d: &Daemon,
    session: &str,
    pool: &str,
    host: &str,
    status: u16,
    wait: Duration,
    strikes: u32,
) {
    d.events.emit(
        "pool-backoff",
        session,
        &format!(
            "pool {pool}: {host} answered {status}; backing off {:.1}s (strike {strikes})",
            wait.as_secs_f64()
        ),
        json!({"pool": pool, "host": host, "status": status, "wait_ms": wait.as_millis() as u64, "strikes": strikes}),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(cfg: PoolConfig) -> Arc<Pool> {
        Arc::new(Pool::new("t", cfg))
    }

    #[test]
    fn retry_after_parses_seconds_and_dates() {
        assert_eq!(retry_after(" 7 "), Some(Duration::from_secs(7)));
        let later = jiff::fmt::rfc2822::DateTimePrinter::new()
            .timestamp_to_string(&(jiff::Timestamp::now() + jiff::SignedDuration::from_secs(30)))
            .expect("rfc2822");
        let d = retry_after(&later).expect("an HTTP-date");
        assert!(
            d > Duration::from_secs(25) && d <= Duration::from_secs(30),
            "{d:?}"
        );
        assert_eq!(
            retry_after("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(Duration::ZERO),
            "a past date waits nothing"
        );
        assert_eq!(retry_after("soon"), None);
        assert_eq!(
            retry_after_of(b"HTTP/1.1 429 X\r\nretry-AFTER: 2\r\n\r\n").as_deref(),
            Some("2")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_429_backs_off_then_recovers() {
        let p = pool(PoolConfig::default());
        drop(p.acquire("h.test", None).await.expect("first"));
        assert_eq!(
            p.observe("H.test", 429, Some("2")),
            Some((Duration::from_secs(2), 1))
        );
        let t0 = Instant::now();
        drop(p.acquire("h.test", None).await.expect("after back-off"));
        assert!(t0.elapsed() >= Duration::from_secs(2), "{:?}", t0.elapsed());
        assert_eq!(p.acquire("other.test", None).await.map(drop).ok(), Some(()));
        for _ in 0..4 {
            assert_eq!(p.observe("h.test", 200, None), None);
        }
        assert_eq!(p.hosts.lock().expect("lock")["h.test"].strikes, 1);
        p.observe("h.test", 200, None);
        let st = &p.hosts.lock().expect("lock")["h.test"];
        assert_eq!((st.strikes, st.spacing), (0, Duration::ZERO));
    }

    #[tokio::test(start_paused = true)]
    async fn concurrency_is_shared_across_callers() {
        let p = pool(PoolConfig {
            max_concurrent: 2,
            ..PoolConfig::default()
        });
        let a = p.acquire("h", None).await.expect("a");
        let _b = p.acquire("h", None).await.expect("b");
        let third = tokio::spawn({
            let p = Arc::clone(&p);
            async move { p.acquire("h", None).await.map(drop) }
        });
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!third.is_finished(), "the third waits for a slot");
        assert_eq!(p.snapshot()["in_flight"], 2);
        drop(a);
        third
            .await
            .expect("join")
            .expect("third gets the freed slot");
    }

    #[tokio::test(start_paused = true)]
    async fn delay_spaces_request_starts() {
        let p = pool(PoolConfig {
            delay_ms: 250,
            ..PoolConfig::default()
        });
        let t0 = Instant::now();
        for _ in 0..4 {
            drop(p.acquire("h", None).await.expect("acquire"));
        }
        assert_eq!(t0.elapsed(), Duration::from_millis(750));
    }

    #[tokio::test(start_paused = true)]
    async fn requests_queued_for_slots_still_start_spaced() {
        let p = pool(PoolConfig {
            delay_ms: 250,
            max_concurrent: 1,
            ..PoolConfig::default()
        });
        let held = p.acquire("h", None).await.expect("first");
        let waiters: Vec<_> = (0..2)
            .map(|_| {
                let p = Arc::clone(&p);
                tokio::spawn(async move {
                    let s = p.acquire("h", None).await.expect("slot");
                    let at = Instant::now();
                    drop(s);
                    at
                })
            })
            .collect();
        // The slot frees long after both waited out the spacing.
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(held);
        let mut starts = Vec::new();
        for w in waiters {
            starts.push(w.await.expect("join"));
        }
        starts.sort();
        assert!(
            starts[1] - starts[0] >= Duration::from_millis(250),
            "{:?}",
            starts[1] - starts[0]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_slot_counts_in_flight() {
        let p = pool(PoolConfig::default());
        let s = p.slot(None).await.expect("slot");
        assert_eq!(p.snapshot()["in_flight"], 1);
        drop(s);
        assert_eq!(p.snapshot()["in_flight"], 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_backed_off_host_holds_no_slot() {
        let p = pool(PoolConfig {
            max_concurrent: 1,
            ..PoolConfig::default()
        });
        p.observe("bad", 503, Some("60"));
        let bad = tokio::spawn({
            let p = Arc::clone(&p);
            async move { p.acquire("bad", None).await.map(drop) }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(p.snapshot()["in_flight"], 0);
        let good = tokio::time::timeout(Duration::from_millis(10), p.acquire("good", None))
            .await
            .expect("not starved")
            .expect("slot");
        drop(good);
        tokio::time::sleep(Duration::from_secs(60)).await;
        bad.await
            .expect("join")
            .expect("the backed-off host goes later");
    }

    #[tokio::test(start_paused = true)]
    async fn pool_set_keeps_strikes_and_resizes() {
        let pools = Pools::default();
        let cfg = |n: u32| {
            BTreeMap::from([(
                "t".to_owned(),
                PoolConfig {
                    max_concurrent: n,
                    ..PoolConfig::default()
                },
            )])
        };
        pools.sync(&cfg(2));
        let p = pools.get("t").expect("pool");
        p.observe("h", 429, Some("5"));
        let a = p.slot(None).await.expect("a");
        let b = p.slot(None).await.expect("b");
        pools.sync(&cfg(1));
        assert!(Arc::ptr_eq(&p, &pools.get("t").expect("pool")));
        assert_eq!(p.hosts.lock().expect("lock")["h"].strikes, 1);
        drop(a);
        assert_eq!(p.sem.available_permits(), 0, "the shrink retired a");
        drop(b);
        assert_eq!(p.sem.available_permits(), 1);
        pools.sync(&cfg(3));
        assert_eq!(p.sem.available_permits(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_job_stops_waiting() {
        let p = pool(PoolConfig::default());
        p.observe("h", 503, Some("60"));
        let ctl = crate::jobs::JobCtl::for_test(3);
        ctl.cancel.cancel();
        let e = p.acquire("h", Some(&ctl)).await.err().expect("cancelled");
        assert_eq!(e.code, "cancelled");
    }
}

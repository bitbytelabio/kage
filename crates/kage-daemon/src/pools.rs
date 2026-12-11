//! Shared resource pools (`[pools.NAME]` in kage.toml): a concurrency cap, spacing between
//! request starts, and per-host back-off when a host answers 429/503, shared by every job and
//! send in the pool.

use std::collections::{BTreeMap, HashMap};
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
    /// Rebuilds pools whose settings changed and drops removed ones; requests in flight keep
    /// the pool they started in.
    pub(crate) fn sync(&self, cfg: &BTreeMap<String, PoolConfig>) {
        let mut m = self.pools.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|name, _| cfg.contains_key(name));
        for (name, c) in cfg {
            if m.get(name).is_none_or(|p| p.cfg != *c) {
                m.insert(name.clone(), Arc::new(Pool::new(name, c.clone())));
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
    pub(crate) cfg: PoolConfig,
    sem: Arc<Semaphore>,
    /// When the next request may start (`delay_ms` plus jitter after the last start).
    next_start: Mutex<Instant>,
    hosts: Mutex<HashMap<String, HostState>>,
}

/// A slot in a pool; dropping it frees the slot.
pub(crate) struct Permit {
    _permit: OwnedSemaphorePermit,
}

impl Pool {
    fn new(name: &str, cfg: PoolConfig) -> Self {
        Self {
            name: name.to_owned(),
            sem: Arc::new(Semaphore::new(cfg.max_concurrent.max(1) as usize)),
            cfg,
            next_start: Mutex::new(Instant::now()),
            hosts: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn max_concurrent(&self) -> usize {
        self.cfg.max_concurrent.max(1) as usize
    }

    /// Takes a slot, then waits out the host's back-off and the pool's start spacing. A cancel
    /// of `ctl`'s job while waiting is an error.
    pub(crate) async fn acquire(
        self: &Arc<Self>,
        host: &str,
        ctl: Option<&JobCtl>,
    ) -> Result<Permit, CallError> {
        let cancelled = || {
            CallError::new(
                "cancelled",
                format!("job {} cancelled", ctl.map_or(0, |c| c.id)),
                kage_rpc::exit::CANCELLED,
            )
        };
        let never = CancellationToken::new();
        let cancel = ctl.map_or(&never, |c| &c.cancel);
        let permit = tokio::select! {
            p = Arc::clone(&self.sem).acquire_owned() => p.map_err(|_| CallError::runtime(format!("pool {} closed", self.name)))?,
            () = cancel.cancelled() => return Err(cancelled()),
        };
        while let Some(wait) = self.host_wait(host) {
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = cancel.cancelled() => return Err(cancelled()),
            }
        }
        let start = self.reserve_start();
        tokio::select! {
            () = tokio::time::sleep_until(start) => {}
            () = cancel.cancelled() => return Err(cancelled()),
        }
        Ok(Permit { _permit: permit })
    }

    /// [`Self::acquire`]'s back-off and spacing for blocking threads (Intruder, whose own
    /// connections cap concurrency); sleeps in slices of 100 ms to notice `cancel`.
    pub(crate) fn acquire_blocking(
        &self,
        host: &str,
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        let sleep = |mut d: Duration| -> Result<(), String> {
            while !d.is_zero() {
                if cancel.is_cancelled() {
                    return Err("cancelled".to_owned());
                }
                let step = d.min(Duration::from_millis(100));
                std::thread::sleep(step);
                d -= step;
            }
            Ok(())
        };
        while let Some(wait) = self.host_wait(host) {
            sleep(wait)?;
        }
        let start = self.reserve_start();
        sleep(start.saturating_duration_since(Instant::now()))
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

    /// Reserves the next start time of the pool (`delay_ms` plus jitter apart).
    fn reserve_start(&self) -> Instant {
        let now = Instant::now();
        if self.cfg.delay_ms == 0 && self.cfg.jitter_ms == 0 {
            return now;
        }
        let jitter = if self.cfg.jitter_ms == 0 {
            0
        } else {
            getrandom::u64().unwrap_or(0) % (self.cfg.jitter_ms + 1)
        };
        let mut next = self.next_start.lock().unwrap_or_else(|e| e.into_inner());
        let at = (*next).max(now);
        *next = at + Duration::from_millis(self.cfg.delay_ms.saturating_add(jitter));
        at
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
        let max_backoff = Duration::from_secs(self.cfg.max_backoff_secs.max(1));
        let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        let st = hosts
            .entry(host.to_ascii_lowercase())
            .or_insert_with(|| HostState::new(now));
        st.last_status = status;
        if self.cfg.backoff && self.cfg.backoff_on.contains(&status) {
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
        let mut v = serde_json::to_value(&self.cfg).unwrap_or_else(|_| json!({}));
        v["name"] = json!(self.name);
        v["in_flight"] =
            json!(self.max_concurrent() - self.sem.available_permits().min(self.max_concurrent()));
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
    let at = chrono::DateTime::parse_from_rfc2822(v).ok()?;
    let ms = (at.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_milliseconds();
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
        let later = (chrono::Utc::now() + chrono::Duration::seconds(30)).to_rfc2822();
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
    async fn a_cancelled_job_stops_waiting() {
        let p = pool(PoolConfig::default());
        p.observe("h", 503, Some("60"));
        let ctl = crate::jobs::JobCtl::for_test(3);
        ctl.cancel.cancel();
        let e = p.acquire("h", Some(&ctl)).await.err().expect("cancelled");
        assert_eq!(e.code, "cancelled");
    }
}

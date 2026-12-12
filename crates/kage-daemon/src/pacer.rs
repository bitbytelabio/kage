//! Token-bucket pacing of agent sends per host (`pacer.rps`, default 10/s, burst = rate).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use kage_script::CallError;

/// Slowest pace a rate may ask for (one send in ~17 minutes).
pub(crate) const MIN_RPS: f64 = 0.001;
/// Fastest pace; higher rates are clamped to it.
pub(crate) const MAX_RPS: f64 = 10_000.0;

/// A valid rate: `0` (unpaced) or a finite value in `MIN_RPS..=MAX_RPS`.
pub(crate) fn check_rps(v: f64) -> Result<f64, CallError> {
    if v == 0.0 || (MIN_RPS..=MAX_RPS).contains(&v) {
        Ok(v)
    } else {
        Err(CallError::usage(format!(
            "rps must be 0 (unpaced) or between {MIN_RPS} and {MAX_RPS}, got {v}"
        )))
    }
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

#[derive(Default)]
pub(crate) struct Pacer {
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl Pacer {
    /// Takes one token for `host` at `rps` and returns how long to wait before sending.
    /// A rate below [`MIN_RPS`] (0, negative, NaN) never waits; one above [`MAX_RPS`] is
    /// clamped, so the wait always fits a `Duration`.
    pub(crate) fn reserve(&self, host: &str, rps: f64) -> Duration {
        if rps.is_nan() || rps < MIN_RPS {
            return Duration::ZERO;
        }
        let rps = rps.min(MAX_RPS);
        let burst = rps.max(1.0);
        let now = Instant::now();
        let mut m = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 4096 {
            m.retain(|_, b| now.duration_since(b.last) < Duration::from_secs(60));
        }
        let b = m.entry(host.to_ascii_lowercase()).or_insert(Bucket {
            tokens: burst,
            last: now,
        });
        b.tokens = (b.tokens + now.duration_since(b.last).as_secs_f64() * rps).min(burst);
        b.last = now;
        b.tokens -= 1.0;
        if b.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-b.tokens / rps)
        }
    }

    /// Takes one token for `host` at `rps` only when one is there now (never goes into
    /// debt): `false` means sending now would exceed the rate.
    pub(crate) fn try_take(&self, host: &str, rps: f64) -> bool {
        if rps.is_nan() || rps < MIN_RPS {
            return true;
        }
        let rps = rps.min(MAX_RPS);
        let burst = rps.max(1.0);
        let now = Instant::now();
        let mut m = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let b = m.entry(host.to_ascii_lowercase()).or_insert(Bucket {
            tokens: burst,
            last: now,
        });
        b.tokens = (b.tokens + now.duration_since(b.last).as_secs_f64() * rps).min(burst);
        b.last = now;
        if b.tokens < 1.0 {
            return false;
        }
        b.tokens -= 1.0;
        true
    }

    pub(crate) async fn acquire(&self, host: &str, rps: f64) {
        let w = self.reserve(host, rps);
        if !w.is_zero() {
            tokio::time::sleep(w).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bursts_then_paces() {
        let p = Pacer::default();
        for _ in 0..5 {
            assert_eq!(p.reserve("a.t", 5.0), Duration::ZERO);
        }
        let w = p.reserve("a.t", 5.0);
        assert!(
            w > Duration::from_millis(150) && w <= Duration::from_millis(200),
            "{w:?}"
        );
        assert_eq!(p.reserve("b.t", 5.0), Duration::ZERO, "per host");
        assert_eq!(p.reserve("a.t", 0.0), Duration::ZERO, "unpaced");
    }

    #[test]
    fn try_take_never_goes_into_debt() {
        let p = Pacer::default();
        assert!(p.try_take("t.t", 2.0) && p.try_take("t.t", 2.0));
        assert!(!p.try_take("t.t", 2.0), "the burst is spent");
        assert!(
            p.reserve("t.t", 2.0) <= Duration::from_millis(500),
            "no debt left"
        );
        assert!(p.try_take("u.t", 0.0), "unpaced");
    }

    #[test]
    fn odd_rates_never_panic() {
        let p = Pacer::default();
        for _ in 0..3 {
            assert_eq!(p.reserve("n.t", f64::NAN), Duration::ZERO);
            assert_eq!(p.reserve("d.t", 1e-320), Duration::ZERO);
            let _ = p.reserve("i.t", f64::INFINITY);
        }
        assert!(check_rps(f64::NAN).is_err());
        assert!(check_rps(1e-320).is_err());
        assert!(check_rps(f64::INFINITY).is_err());
        assert!(check_rps(-1.0).is_err());
        assert_eq!(check_rps(0.0).ok(), Some(0.0));
        assert_eq!(check_rps(2.5).ok(), Some(2.5));
    }
}

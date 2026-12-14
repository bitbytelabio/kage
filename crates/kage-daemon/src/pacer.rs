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

    /// Returns a reserved token for `host` (e.g. when a wait is cancelled before sending),
    /// capped at the host's burst so debt is released without over-crediting.
    pub(crate) fn refund(&self, host: &str, rps: f64) {
        if rps.is_nan() || rps < MIN_RPS {
            return;
        }
        let rps = rps.min(MAX_RPS);
        let burst = rps.max(1.0);
        let now = Instant::now();
        let mut m = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(b) = m.get_mut(&host.to_ascii_lowercase()) {
            b.tokens = (b.tokens + now.duration_since(b.last).as_secs_f64() * rps + 1.0).min(burst);
            b.last = now;
        }
    }

    /// Waits for a token for `host` at `rps`, cancelling promptly (and refunding the reserved
    /// token) when `ctl` is cancelled before or during the wait.
    pub(crate) async fn acquire_ctl(
        &self,
        host: &str,
        rps: f64,
        ctl: Option<&crate::jobs::JobCtl>,
    ) -> Result<(), CallError> {
        let cancelled = |c: &crate::jobs::JobCtl| {
            CallError::new(
                "cancelled",
                format!("job {} cancelled", c.id),
                kage_rpc::exit::CANCELLED,
            )
        };
        if let Some(c) = ctl
            && c.cancel.is_cancelled()
        {
            return Err(cancelled(c));
        }
        let w = self.reserve(host, rps);
        if w.is_zero() {
            return Ok(());
        }
        match ctl {
            Some(c) => {
                tokio::select! {
                    biased;
                    () = c.cancel.cancelled() => {
                        self.refund(host, rps);
                        Err(cancelled(c))
                    }
                    () = tokio::time::sleep(w) => Ok(()),
                }
            }
            None => {
                tokio::time::sleep(w).await;
                Ok(())
            }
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

    #[test]
    fn refund_releases_debt_and_caps_at_burst() {
        let p = Pacer::default();
        assert_eq!(p.reserve("r.t", 1.0), Duration::ZERO);
        let w1 = p.reserve("r.t", 1.0);
        assert!(w1 > Duration::from_millis(800), "{w1:?}");
        p.refund("r.t", 1.0);
        // After refunding the second reservation, the next reserve only waits ~1s, not ~2s.
        let w2 = p.reserve("r.t", 1.0);
        assert!(
            w2 <= Duration::from_secs(1),
            "debt should be refunded: {w2:?}"
        );

        // Over-refunding never exceeds burst (1.0 token at rps=1.0).
        p.refund("r.t", 1.0);
        p.refund("r.t", 1.0);
        p.refund("r.t", 1.0);
        assert_eq!(p.reserve("r.t", 1.0), Duration::ZERO);
        assert!(p.reserve("r.t", 1.0) > Duration::from_millis(800));
    }

    #[tokio::test]
    async fn acquire_ctl_cancels_promptly_and_refunds_token() {
        let p = std::sync::Arc::new(Pacer::default());
        // Drain the burst (1 token at 0.05 rps = 20s per token).
        assert_eq!(p.reserve("slow.t", 0.05), Duration::ZERO);

        // Pre-cancelled ctl returns immediately without taking a token.
        let pre = crate::jobs::JobCtl::for_test(1);
        pre.cancel.cancel();
        let err = p
            .acquire_ctl("slow.t", 0.05, Some(&pre))
            .await
            .expect_err("cancelled");
        assert_eq!(err.code, "cancelled");

        // Cancelling mid-wait wakes immediately and refunds the reserved token.
        let ctl = std::sync::Arc::new(crate::jobs::JobCtl::for_test(2));
        let p2 = std::sync::Arc::clone(&p);
        let c2 = std::sync::Arc::clone(&ctl);
        let task = tokio::spawn(async move { p2.acquire_ctl("slow.t", 0.05, Some(&c2)).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task.is_finished(), "should be waiting on pacer");
        ctl.cancel.cancel();
        let err = tokio::time::timeout(Duration::from_millis(200), task)
            .await
            .expect("cancel must wake promptly")
            .expect("join")
            .expect_err("cancelled");
        assert_eq!(err.code, "cancelled");

        // Refund restored the bucket so the next reserve waits ~20s, not ~40s.
        let w = p.reserve("slow.t", 0.05);
        assert!(
            w <= Duration::from_secs(21),
            "cancelled wait leaked debt: {w:?}"
        );
    }
}

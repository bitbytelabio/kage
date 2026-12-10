//! Token-bucket pacing of agent sends per host (`pacer.rps`, default 10/s, burst = rate).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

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
    /// `rps <= 0` never waits.
    pub(crate) fn reserve(&self, host: &str, rps: f64) -> Duration {
        if rps <= 0.0 {
            return Duration::ZERO;
        }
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

    pub(crate) async fn acquire(&self, host: &str, rps: f64) {
        let w = self.reserve(host, rps);
        if !w.is_zero() {
            tokio::time::sleep(w).await;
        }
    }

    /// For blocking threads (Intruder's request check).
    pub(crate) fn acquire_blocking(&self, host: &str, rps: f64) {
        let w = self.reserve(host, rps);
        if !w.is_zero() {
            std::thread::sleep(w);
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
}

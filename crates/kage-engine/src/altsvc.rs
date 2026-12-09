//! Upstream HTTP/3 for HTTP/1 and HTTP/2 clients: the policy and the `Alt-Svc` (RFC 7838)
//! cache it learns from.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// When requests of TCP clients go upstream over HTTP/3.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UpstreamH3 {
    /// Never (the client's own transport).
    #[default]
    Off,
    /// Once the origin advertised `h3` on the same host in `Alt-Svc`.
    AltSvc,
    /// Always try HTTP/3 first, on the CONNECT port.
    Force,
}

const MAX_ENTRIES: usize = 4096;
const DEFAULT_MAX_AGE: u64 = 86_400;
/// Cap `Alt-Svc` `ma` parameter to prevent `Instant + Duration` overflow panics.
const MAX_MAX_AGE: u64 = 365 * 86_400;
/// How long a failed QUIC dial keeps an authority on TCP.
const BACKOFF: Duration = Duration::from_secs(300);

struct Entry {
    h3_port: u16,
    expires: Instant,
}

/// `host:port` → advertised HTTP/3 port, plus authorities whose QUIC dial failed recently.
#[derive(Default)]
pub(crate) struct AltSvcCache {
    entries: Mutex<HashMap<String, Entry>>,
    failed: Mutex<HashMap<String, Instant>>,
}

/// The cache key of `host` and `port`.
pub(crate) fn key(host: &str, port: u16) -> String {
    let host = host
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

impl AltSvcCache {
    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.entries
            .lock()
            .expect("alt-svc cache lock holders never panic")
    }

    fn failed(&self) -> std::sync::MutexGuard<'_, HashMap<String, Instant>> {
        self.failed
            .lock()
            .expect("alt-svc cache lock holders never panic")
    }

    /// Applies one `Alt-Svc` header value received from `authority` (a [`key`]).
    pub(crate) fn learn(&self, authority: &str, value: &str) {
        let value = value.trim();
        if value.eq_ignore_ascii_case("clear") {
            self.entries().remove(authority);
            return;
        }
        let now = Instant::now();
        for alt in split_outside_quotes(value, ',') {
            let mut parts = split_outside_quotes(alt, ';').into_iter();
            let Some(first) = parts.next() else { continue };
            let Some((proto, target)) = first.trim().split_once('=') else {
                continue;
            };
            if proto.trim() != "h3" {
                continue;
            }
            let target = target.trim().trim_matches('"');
            // Only alternatives on the same host (`":port"`), rejecting port 0.
            let Some(port) = target
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p != 0)
            else {
                continue;
            };
            let mut max_age = DEFAULT_MAX_AGE;
            for param in parts {
                if let Some((k, v)) = param.trim().split_once('=')
                    && k.trim().eq_ignore_ascii_case("ma")
                    && let Ok(ma) = v.trim().trim_matches('"').parse::<u64>()
                {
                    max_age = ma;
                }
            }
            let Some(expires) = now.checked_add(Duration::from_secs(max_age.min(MAX_MAX_AGE)))
            else {
                continue;
            };
            let mut entries = self.entries();
            if entries.len() >= MAX_ENTRIES
                && !entries.contains_key(authority)
                && let Some(soonest) = entries
                    .iter()
                    .min_by_key(|(_, e)| e.expires)
                    .map(|(k, _)| k.clone())
            {
                entries.remove(&soonest);
            }
            entries.insert(
                authority.to_owned(),
                Entry {
                    h3_port: port,
                    expires,
                },
            );
            return;
        }
    }

    /// The fresh advertised HTTP/3 port of `authority`.
    pub(crate) fn h3_port(&self, authority: &str) -> Option<u16> {
        let mut entries = self.entries();
        match entries.get(authority) {
            Some(e) if e.expires > Instant::now() => Some(e.h3_port),
            Some(_) => {
                entries.remove(authority);
                None
            }
            None => None,
        }
    }

    pub(crate) fn mark_failed(&self, authority: &str) {
        let now = Instant::now();
        let mut failed = self.failed();
        if failed.len() >= MAX_ENTRIES && !failed.contains_key(authority) {
            failed.retain(|_, at| now.saturating_duration_since(*at) < BACKOFF);
            if failed.len() >= MAX_ENTRIES
                && let Some(oldest) = failed
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(k, _)| k.clone())
            {
                failed.remove(&oldest);
            }
        }
        failed.insert(authority.to_owned(), now);
    }

    pub(crate) fn in_backoff(&self, authority: &str) -> bool {
        let mut failed = self.failed();
        match failed.get(authority) {
            Some(at) if at.elapsed() < BACKOFF => true,
            Some(_) => {
                failed.remove(authority);
                false
            }
            None => false,
        }
    }
}

fn split_outside_quotes(s: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut quoted = false;
    let mut start = 0;
    for (i, c) in s.char_indices() {
        match c {
            '"' => quoted = !quoted,
            c if c == sep && !quoted => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn learns_same_host_h3_and_clear() {
        let c = AltSvcCache::default();
        let k = key("Example.com", 443);
        c.learn(
            &k,
            r#"h3-29=":443", h3=":8443"; ma=60, h2="alt.example:443""#,
        );
        assert_eq!(c.h3_port(&k), Some(8443));
        c.learn(&k, r#"h3="other.example:443""#);
        assert_eq!(
            c.h3_port(&k),
            Some(8443),
            "alternatives on another host are ignored"
        );
        c.learn(&k, "clear");
        assert_eq!(c.h3_port(&k), None);
        c.learn(&k, r#"h3=":443"; ma=0"#);
        assert_eq!(c.h3_port(&k), None, "ma=0 expires at once");
        assert!(!c.in_backoff(&k));
        c.mark_failed(&k);
        assert!(c.in_backoff(&k));
    }

    #[test]
    fn huge_max_age_and_port_zero_do_not_panic_or_poison() {
        let c = AltSvcCache::default();
        let k = key("example.com", 443);
        c.learn(&k, r#"h3=":0"; ma=60"#);
        assert_eq!(c.h3_port(&k), None, "port 0 must be ignored");
        c.learn(&k, r#"h3=":443"; ma=18446744073709551615"#);
        assert_eq!(c.h3_port(&k), Some(443), "u64::MAX ma must clamp cleanly");
        for i in 0..(MAX_ENTRIES + 64) {
            c.mark_failed(&format!("host-{i}.example:443"));
        }
        assert!(c.failed().len() <= MAX_ENTRIES);
    }
}

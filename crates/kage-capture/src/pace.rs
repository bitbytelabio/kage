//! Egress pacing hook. The capture layer asks a [`Pacer`] before forwarding a marked request
//! and before each SOCKS5/transparent dial; the embedder decides how long to wait.

use futures_util::future::BoxFuture;

use crate::error::BoxError;
use crate::net::CancellationToken;

/// Held for the duration of one governed dial; dropping it releases the pacer's slot.
pub type PaceGuard = Box<dyn Send>;

/// Pacing policy injected through [`crate::TrafficOptions`].
pub trait Pacer: Send + Sync + 'static {
    /// `true` skips every pacing call.
    fn is_off(&self) -> bool;
    /// The bucket key of one destination (`port` is `None` when the URL has none).
    fn key(&self, scheme: &str, host: &str, port: Option<u16>) -> String;
    /// Waits for one request token of `key` without holding a concurrency slot.
    fn wait<'a>(
        &'a self,
        cancel: &'a CancellationToken,
        key: &'a str,
    ) -> BoxFuture<'a, Result<(), BoxError>>;
    /// Waits for a concurrency slot of `key`, held until the returned guard drops.
    fn acquire<'a>(
        &'a self,
        cancel: &'a CancellationToken,
        key: &'a str,
    ) -> BoxFuture<'a, Result<PaceGuard, BoxError>>;
    /// Whether a `Proxy-Authorization` value marks the connection for pacing.
    fn is_pace_marker(&self, proxy_authorization: &str) -> bool;
    /// The SOCKS5 username that marks a connection for pacing.
    fn pace_user(&self) -> &str;
}

/// A [`Pacer`] that never waits and recognizes no marker.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopPacer;

impl Pacer for NoopPacer {
    fn is_off(&self) -> bool {
        true
    }

    fn key(&self, scheme: &str, host: &str, port: Option<u16>) -> String {
        match port {
            Some(port) => format!("{scheme}://{host}:{port}"),
            None => format!("{scheme}://{host}"),
        }
    }

    fn wait<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
        _key: &'a str,
    ) -> BoxFuture<'a, Result<(), BoxError>> {
        Box::pin(async { Ok(()) })
    }

    fn acquire<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
        _key: &'a str,
    ) -> BoxFuture<'a, Result<PaceGuard, BoxError>> {
        Box::pin(async { Ok(Box::new(()) as PaceGuard) })
    }

    fn is_pace_marker(&self, _proxy_authorization: &str) -> bool {
        false
    }

    fn pace_user(&self) -> &str {
        "kage-pace"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_key_omits_missing_port() {
        assert_eq!(
            NoopPacer.key("https", "a.test", Some(8443)),
            "https://a.test:8443"
        );
        assert_eq!(NoopPacer.key("tcp", "a.test", None), "tcp://a.test");
    }

    #[tokio::test]
    async fn noop_never_waits() {
        let cancel = CancellationToken::new();
        NoopPacer.wait(&cancel, "k").await.unwrap();
        let _guard = NoopPacer.acquire(&cancel, "k").await.unwrap();
        assert!(NoopPacer.is_off());
        assert!(!NoopPacer.is_pace_marker("Basic a2FnZS1wYWNlOg=="));
    }
}

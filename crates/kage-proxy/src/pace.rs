//! Egress pacing: the [`Pacer`] hook the embedder injects, plus how the proxy applies it:
//! `Proxy-Authorization` pace marking, bounded waits before forwarding a marked request
//! ([`PACE_WAIT_MAX`]) and governed dials of the SOCKS5/transparent listeners.

use std::time::Duration;

use futures_util::future::BoxFuture;
use kage_engine::{Flow, uri_hostname};
use tracing::warn;

use crate::error::BoxError;
use crate::net::{BoxConn, CancellationToken, DialError, DialFn};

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
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let display = if bare.contains(':') {
            format!("[{bare}]")
        } else {
            bare.to_owned()
        };
        match port {
            Some(port) => format!("{scheme}://{display}:{port}"),
            None => format!("{scheme}://{display}"),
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

/// Bounds the pacing wait of one request (`paceWaitMax = 30s`).
pub const PACE_WAIT_MAX: Duration = Duration::from_secs(30);

/// [`Pacer::key`] of the `host:port` dial address `addr`.
pub(crate) fn addr_host_key(pacer: &dyn Pacer, scheme: &str, addr: &str) -> String {
    if let Some(rest) = addr.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok());
        return pacer.key(scheme, host, port);
    }
    if let Some((host, port)) = addr.rsplit_once(':')
        && !host.contains(':')
    {
        return pacer.key(scheme, host, port.parse().ok());
    }
    pacer.key(scheme, addr, None)
}

/// Waits for `flow.request.url`'s host under `pacer`, bounded by [`PACE_WAIT_MAX`]. Returns
/// immediately when the pacer is off.
pub(crate) fn pace_flow(pacer: &dyn Pacer, flow: &Flow) {
    if pacer.is_off() {
        return;
    }
    let u = &flow.request.url;
    let host = pacer.key(u.scheme_str().unwrap_or(""), uri_hostname(u), u.port_u16());
    let fut = async {
        let cancel = CancellationToken::new();
        match tokio::time::timeout(PACE_WAIT_MAX, pacer.wait(&cancel, &host)).await {
            Ok(res) => res,
            Err(_) => Err(BoxError::from("pace wait deadline exceeded")),
        }
    };
    let res = match tokio::runtime::Handle::try_current() {
        Ok(h) => h.block_on(fut),
        Err(_) => match tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
        {
            Ok(rt) => rt.block_on(fut),
            Err(_) => return,
        },
    };
    if let Err(err) = res {
        warn!(
            host = %host,
            err = %err,
            "[traffic] pacing request stopped waiting, sending unpaced"
        );
    }
}

/// Failure of [`governed_dial`].
pub(crate) enum GovernedDialError {
    /// The pacer refused or timed out before the dial started.
    Paced,
    /// The dial itself failed.
    Dial(DialError),
}

/// Takes a pacer slot for `key` (bounded by `pace_timeout`), then dials `addr` bounded by
/// `dial_timeout`; the slot is held until the dial finishes.
pub(crate) async fn governed_dial(
    pacer: &dyn Pacer,
    cancel: &CancellationToken,
    key: &str,
    pace_timeout: Duration,
    dial: &DialFn,
    dial_timeout: Duration,
    addr: String,
) -> Result<BoxConn, GovernedDialError> {
    let _guard = if pacer.is_off() {
        None
    } else {
        match tokio::time::timeout(pace_timeout, pacer.acquire(cancel, key)).await {
            Ok(Ok(guard)) => Some(guard),
            Ok(Err(_)) | Err(_) => return Err(GovernedDialError::Paced),
        }
    };
    match tokio::time::timeout(
        dial_timeout,
        dial(cancel.child_token(), "tcp".to_owned(), addr),
    )
    .await
    {
        Ok(res) => res.map_err(GovernedDialError::Dial),
        Err(_) => Err(GovernedDialError::Dial(DialError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "dial deadline exceeded: timed out",
        )))),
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

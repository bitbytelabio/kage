//! `Proxy-Authorization` stripping, connection pace marking, bounded pacing before forwarding
//! requests upstream, and governed dials of the SOCKS5/transparent listeners.

use std::time::Duration;

use kage_mitm::{Flow, uri_hostname};
use tracing::warn;

use crate::error::BoxError;
use crate::net::{BoxConn, CancellationToken, DialError, DialFn};
use crate::pace::Pacer;

/// Bounds the pacing wait of one request (`paceWaitMax = 30s`).
pub const PACE_WAIT_MAX: Duration = Duration::from_secs(30);

/// [`Pacer::key`] of the `host:port` dial address `addr`.
pub(crate) fn addr_host_key(pacer: &dyn Pacer, scheme: &str, addr: &str) -> String {
    match addr.rsplit_once(':') {
        Some((host, port)) => pacer.key(scheme, host, port.parse().ok()),
        None => pacer.key(scheme, addr, None),
    }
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

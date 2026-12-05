//! Dial and resolve hooks of the SOCKS5 and transparent listeners. An embedder injects its own
//! [`DialFn`] / [`Udp4ResolverFn`] (target gating, pinning); the defaults connect directly.

use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use tokio::net::TcpStream;
pub use tokio_util::sync::CancellationToken;

use crate::error::BoxError;

/// Bidirectional async stream returned by a [`DialFn`].
pub trait AsyncConn: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncConn for T {}

/// Boxed connection returned by a [`DialFn`].
pub type BoxConn = Box<dyn AsyncConn>;

/// Why a dial or resolve failed.
#[derive(Debug, thiserror::Error)]
pub enum DialError {
    /// The embedder's policy refused the target before dialing (SOCKS5 reply `0x02`).
    #[error("blocked by policy: {0}")]
    Blocked(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Other(BoxError),
}

/// Dial callback: `(cancel, network, "host:port")`.
pub type DialFn = Arc<
    dyn Fn(CancellationToken, String, String) -> BoxFuture<'static, Result<BoxConn, DialError>>
        + Send
        + Sync,
>;

/// Per-datagram IPv4 resolver callback: `(cancel, "host:port")`.
pub type Udp4ResolverFn = Arc<
    dyn Fn(CancellationToken, String) -> BoxFuture<'static, Result<SocketAddrV4, DialError>>
        + Send
        + Sync,
>;

/// Connect timeout of [`direct_dialer`] (`http.DefaultTransport`'s 30 s).
const DIRECT_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// A dialer connecting straight to the target with a 30 s timeout.
pub fn direct_dialer() -> DialFn {
    Arc::new(
        |cancel: CancellationToken, _network: String, addr: String| {
            Box::pin(async move {
                let connect = tokio::time::timeout(DIRECT_DIAL_TIMEOUT, TcpStream::connect(&addr));
                tokio::select! {
                    () = cancel.cancelled() => Err(DialError::Io(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        format!("dial {addr}: cancelled"),
                    ))),
                    res = connect => match res {
                        Err(_) => Err(DialError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("dial {addr}: timed out"),
                        ))),
                        Ok(Ok(stream)) => Ok(Box::new(stream) as BoxConn),
                        Ok(Err(err)) => Err(DialError::Io(err)),
                    },
                }
            })
        },
    )
}

/// A resolver using the system resolver and taking the first IPv4 address.
pub fn system_udp4_resolver() -> Udp4ResolverFn {
    Arc::new(|cancel: CancellationToken, addr: String| {
        Box::pin(async move {
            let lookup = tokio::net::lookup_host(addr.clone());
            let addrs = tokio::select! {
                () = cancel.cancelled() => return Err(DialError::Io(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    format!("lookup {addr}: cancelled"),
                ))),
                res = lookup => res?,
            };
            for a in addrs {
                if let SocketAddr::V4(v4) = a {
                    return Ok(v4);
                }
                if let SocketAddr::V6(v6) = a
                    && let Some(ip4) = v6.ip().to_ipv4_mapped()
                {
                    return Ok(SocketAddrV4::new(ip4, v6.port()));
                }
            }
            Err(DialError::Other("no IPv4 address".into()))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn system_udp4_resolver_returns_literal_ipv4() {
        let r = system_udp4_resolver();
        let got = r(CancellationToken::new(), "127.0.0.1:53".to_owned())
            .await
            .unwrap();
        assert_eq!(got, "127.0.0.1:53".parse::<SocketAddrV4>().unwrap());
    }

    #[tokio::test]
    async fn direct_dialer_reports_cancellation() {
        let d = direct_dialer();
        let cancel = CancellationToken::new();
        cancel.cancel();
        // 192.0.2.1 (TEST-NET-1) never answers, so only the cancel can end the dial.
        let res = d(cancel, "tcp".to_owned(), "192.0.2.1:9".to_owned()).await;
        assert!(res.is_err());
    }
}

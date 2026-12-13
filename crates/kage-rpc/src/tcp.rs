//! gRPC over TCP: a kaged control port (`--control-tcp`), reached directly or through a tunnel.

use std::time::Duration;

use tonic::transport::{Channel, Endpoint};

/// Connects a channel to the control port at `addr` (`host:port`).
pub async fn connect(addr: &str) -> Result<Channel, tonic::transport::Error> {
    Endpoint::from_shared(format!("http://{addr}"))?
        .connect_timeout(Duration::from_secs(5))
        .connect()
        .await
}

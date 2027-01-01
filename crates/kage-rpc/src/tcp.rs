//! gRPC over TCP: a kaged control port (`--control-tcp`), reached directly or through a tunnel.

use std::time::Duration;

use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Status};

/// Connects a channel to the control port at `addr` (`host:port`).
pub async fn connect(addr: &str) -> Result<Channel, tonic::transport::Error> {
    Endpoint::from_shared(format!("http://{addr}"))?
        .connect_timeout(Duration::from_secs(5))
        .connect()
        .await
}

/// What a client sends with every call: the bearer token of a control port, or nothing (the
/// default) on a Unix socket. Its `Debug` output never shows the token.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Auth(Option<MetadataValue<Ascii>>);

impl Auth {
    /// The control token `token`; `None` when it has characters a header cannot carry.
    pub fn bearer(token: &str) -> Option<Self> {
        let mut value = MetadataValue::try_from(format!("Bearer {token}")).ok()?;
        value.set_sensitive(true);
        Some(Self(Some(value)))
    }
}

impl Interceptor for Auth {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status> {
        if let Some(v) = &self.0 {
            req.metadata_mut().insert("authorization", v.clone());
        }
        Ok(req)
    }
}

/// A channel to a daemon that is reached either way.
pub type AuthChannel = InterceptedService<Channel, Auth>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_sent_and_never_printed() {
        let mut auth = Auth::bearer("s3cret-token").expect("a valid token");
        assert!(!format!("{auth:?}").contains("s3cret"));
        let req = auth.call(Request::new(())).expect("intercept");
        let sent = req.metadata().get("authorization").expect("a header");
        assert_eq!(sent, "Bearer s3cret-token");
        assert!(Auth::bearer("two\nlines").is_none());
        let plain = Auth::default().call(Request::new(())).expect("intercept");
        assert!(plain.metadata().is_empty());
    }
}

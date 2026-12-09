//! [`Resolve`] from an embedder's [`ScopeGate`]: the engine connects only where the gate
//! routes it.

use std::sync::Arc;

use kage_scope::{ScopeGate, join_host_port, resolve_route};

use crate::script::Resolve;

/// A [`Resolve`] asking `gate` where a connection for `network` (`"tcp"` or `"udp"`) may go:
/// a refusal fails the engine with the gate's message; a pinned route yields the pinned
/// addresses; a system route resolves the name with the system resolver.
pub fn gated_resolve_for(gate: Arc<dyn ScopeGate>, network: &'static str) -> Resolve {
    Arc::new(move |host: String, port: u16| {
        let gate = Arc::clone(&gate);
        Box::pin(async move {
            let route = gate
                .route(network.to_owned(), join_host_port(&host, &port.to_string()))
                .await
                .map_err(|e| e.to_string())?;
            resolve_route(route, &host, port)
                .await
                .map_err(|e| e.to_string())
        })
    })
}

/// A [`Resolve`] asking `gate` where a TCP connection to the endpoint may go.
pub fn gated_resolve(gate: Arc<dyn ScopeGate>) -> Resolve {
    gated_resolve_for(gate, "tcp")
}

/// A [`Resolve`] asking `gate` where a UDP/QUIC connection to the endpoint may go.
pub fn gated_resolve_udp(gate: Arc<dyn ScopeGate>) -> Resolve {
    gated_resolve_for(gate, "udp")
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use kage_scope::{BoxFuture, GateError, Route};

    use super::*;

    /// Answers every route with the same decision; `Err(code)` is a refusal.
    struct FixedGate(Result<Route, String>);

    impl ScopeGate for FixedGate {
        fn route(
            &self,
            _network: String,
            _addr: String,
        ) -> BoxFuture<'static, Result<Route, GateError>> {
            let res = self.0.clone().map_err(|code| GateError::Blocked {
                message: code.clone(),
                code,
            });
            Box::pin(async move { res })
        }
    }

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter()
            .map(|a| a.parse().expect("test socket address"))
            .collect()
    }

    #[tokio::test]
    async fn gated_resolve_returns_pinned_addresses() {
        let gate = Arc::new(FixedGate(Ok(Route::Pinned(vec![
            "198.51.100.7".parse().expect("test IP"),
        ]))));
        let got = gated_resolve(gate)("x.example".to_owned(), 8443).await;
        assert_eq!(got, Ok(addrs(&["198.51.100.7:8443"])));
    }

    #[tokio::test]
    async fn gated_resolve_system_route_resolves_literal() {
        let gate = Arc::new(FixedGate(Ok(Route::System)));
        let got = gated_resolve(gate)("127.0.0.1".to_owned(), 80).await;
        assert_eq!(got, Ok(addrs(&["127.0.0.1:80"])));
    }

    #[tokio::test]
    async fn gated_resolve_refusal_is_the_gate_message() {
        let gate = Arc::new(FixedGate(Err("TARGET_RULE_BLOCKED".to_owned())));
        let got = gated_resolve(gate)("blocked.example".to_owned(), 443).await;
        assert_eq!(got, Err("TARGET_RULE_BLOCKED".to_owned()));
    }
}

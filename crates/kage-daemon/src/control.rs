//! `--control-tcp`: the same gRPC services on a loopback TCP port for a browser UI, as gRPC-Web
//! (tonic-web, HTTP/1.1 and HTTP/2) or plain gRPC, behind a bearer token kept in
//! `_kaged/control.token` (0600). Browsers need their origin listed with `--control-origin`.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use http::HeaderValue;
use tonic::service::Interceptor;
use tonic::{Request, Status};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing::warn;

use crate::daemon::Daemon;
use crate::service::Service;

/// The control token: the existing file's, else a new random one.
pub(crate) fn token(dir: &Path) -> std::io::Result<String> {
    let path = dir.join("control.token");
    if let Ok(t) = std::fs::read_to_string(&path)
        && t.trim().len() >= 32
    {
        return Ok(t.trim().to_owned());
    }
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| std::io::Error::other(e.to_string()))?;
    let t = hex::encode(b);
    kage_rpc::paths::write_atomic_0600(&path, t.as_bytes())?;
    Ok(t)
}

/// Checks `authorization: Bearer <token>` in constant time.
#[derive(Clone)]
struct Bearer(Arc<Vec<u8>>);

impl Interceptor for Bearer {
    fn call(&mut self, req: Request<()>) -> Result<Request<()>, Status> {
        let got = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::as_bytes)
            .unwrap_or_default();
        let want = self.0.as_slice();
        let mut diff = u8::from(got.len() != want.len());
        for (a, b) in got.iter().zip(want.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(req)
        } else {
            Err(Status::unauthenticated(
                "missing or wrong bearer token (see _kaged/control.token)",
            ))
        }
    }
}

/// Serves the control API on `addr` (loopback only) until `shutdown`.
pub(crate) async fn serve(
    d: Arc<Daemon>,
    addr: SocketAddr,
    origins: Vec<String>,
    token: String,
) -> Result<SocketAddr, String> {
    if !addr.ip().is_loopback() {
        return Err(format!(
            "--control-tcp {addr}: only loopback addresses are served"
        ));
    }
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("bind {addr}: {e}"))?;
    let bound = listener.local_addr().map_err(|e| e.to_string())?;
    let allowed: Vec<HeaderValue> = origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o.trim_end_matches('/')).ok())
        .collect();
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(allowed))
        .allow_methods([http::Method::POST, http::Method::OPTIONS])
        // `*` does not cover Authorization: list what gRPC-Web clients send.
        .allow_headers(
            [
                "authorization",
                "content-type",
                "x-grpc-web",
                "x-user-agent",
                "grpc-timeout",
            ]
            .map(|h| h.parse::<http::HeaderName>().expect("static header name")),
        )
        .expose_headers(
            [
                "grpc-status",
                "grpc-message",
                "kage-code-bin",
                "kage-hint-bin",
                "kage-exit-bin",
            ]
            .map(|h| h.parse::<http::HeaderName>().expect("static header name")),
        );
    let auth = Bearer(Arc::new(token.into_bytes()));
    let svc = Service::new(Arc::clone(&d));
    let shutdown = d.shutdown.clone();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    tokio::spawn(async move {
        let res = tonic::transport::Server::builder()
            .accept_http1(true)
            .layer(cors)
            .layer(tonic_web::GrpcWebLayer::new())
            .add_service(
                kage_rpc::v0::bootstrap_server::BootstrapServer::with_interceptor(
                    svc.clone(),
                    auth.clone(),
                ),
            )
            .add_service(tonic::service::interceptor::InterceptedService::new(
                kage_rpc::v1::kage_server::KageServer::new(svc)
                    .max_decoding_message_size(kage_rpc::MAX_MESSAGE)
                    .max_encoding_message_size(kage_rpc::MAX_MESSAGE),
                auth,
            ))
            .serve_with_incoming_shutdown(incoming, shutdown.cancelled_owned())
            .await;
        if let Err(e) = res {
            warn!(err = %e, "[kaged] control listener stopped");
        }
    });
    Ok(bound)
}

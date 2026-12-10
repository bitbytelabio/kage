//! Test helpers: a self-signed loopback QUIC server and a closure-driven HTTP/3 origin.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, Method, Response, Uri};
use http_body_util::{BodyExt, Full};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// A rustls QUIC server config with a fresh self-signed certificate for `names`, ALPN `h3`.
pub fn server_config(names: &[&str]) -> quinn::ServerConfig {
    server_config_with_cert(names).0
}

/// [`server_config`] and its certificate (a trust anchor for clients that verify).
pub fn server_config_with_cert(names: &[&str]) -> (quinn::ServerConfig, CertificateDer<'static>) {
    let ck = rcgen::generate_simple_self_signed(
        names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>(),
    )
    .expect("self-signed certificate");
    let cert = CertificateDer::from(ck.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("server certificate");
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    let server = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(cfg).expect("QUIC server config"),
    ));
    (server, cert)
}

/// A request as the origin handler sees it (body and trailers fully read).
#[derive(Debug)]
pub struct OriginRequest {
    pub method: Method,
    pub uri: Uri,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub trailers: Option<HeaderMap>,
    /// The connection's client capture, when published before the request completed.
    pub capture: Option<crate::h3::ClientH3Capture>,
}

/// Put into a response's extensions to send these trailers after the body.
#[derive(Clone, Debug)]
pub struct Trailers(pub HeaderMap);

/// Spawns an HTTP/3 origin on `127.0.0.1:0` (certificate for `localhost` and `127.0.0.1`).
pub fn spawn_origin<F>(handler: F) -> SocketAddr
where
    F: Fn(OriginRequest) -> Response<Bytes> + Send + Sync + 'static,
{
    spawn_origin_with_cert(handler).0
}

/// [`spawn_origin`] and the origin's self-signed certificate.
pub fn spawn_origin_with_cert<F>(handler: F) -> (SocketAddr, CertificateDer<'static>)
where
    F: Fn(OriginRequest) -> Response<Bytes> + Send + Sync + 'static,
{
    let (server, cert) = server_config_with_cert(&["localhost", "127.0.0.1"]);
    let ep = quinn::Endpoint::server(server, SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind origin");
    let addr = ep.local_addr().expect("origin address");
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Some(inc) = ep.accept().await {
            let handler = handler.clone();
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                let Ok(mut sc) =
                    crate::h3::accept(conn, crate::h3::default_server_settings()).await
                else {
                    return;
                };
                let capture = sc.capture();
                while let Some(Ok((req, respond))) = sc.next_request().await {
                    let handler = handler.clone();
                    let capture = capture.clone();
                    tokio::spawn(async move {
                        let (parts, body) = req.into_parts();
                        let Ok(collected) = body.collect().await else {
                            return;
                        };
                        let trailers = collected.trailers().cloned();
                        let resp = handler(OriginRequest {
                            method: parts.method,
                            uri: parts.uri,
                            headers: parts.headers,
                            body: collected.to_bytes(),
                            trailers,
                            capture: capture.borrow().clone(),
                        });
                        let (mut parts, body) = resp.into_parts();
                        let trailers = parts.extensions.remove::<Trailers>().map(|t| t.0);
                        let body =
                            Full::new(body).with_trailers(async move { trailers.map(Ok::<_, !>) });
                        let _ = respond.send(Response::from_parts(parts, body)).await;
                    });
                }
            });
        }
    });
    (addr, cert)
}

/// A client endpoint on a virtual socket at `local`: outgoing datagrams call `send`; push
/// `(source, datagram)` into the returned sender to deliver replies.
pub fn virtual_client(
    local: SocketAddr,
    send: crate::quic::SendFn,
) -> (
    quinn::Endpoint,
    tokio::sync::mpsc::UnboundedSender<(SocketAddr, Bytes)>,
) {
    let (sock, inbound) = crate::quic::virtual_socket(local, send);
    let ep = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        sock,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client endpoint");
    (ep, inbound)
}

/// Connects `ep` to `server` as `server_name` offering `alpn` (no certificate verification).
pub fn connect(
    ep: &quinn::Endpoint,
    server: SocketAddr,
    server_name: &str,
    alpn: &[&[u8]],
) -> quinn::Connecting {
    let crypto = crate::quic::rustls_client_crypto(true, alpn.iter().map(|p| p.to_vec()).collect());
    ep.connect_with(quinn::ClientConfig::new(crypto), server, server_name)
        .expect("connect")
}

/// GETs `url` over HTTP/3 on `conn`: `(status, body)`.
pub async fn h3_get(conn: quinn::Connection, url: &str) -> (u16, Bytes) {
    let (sender, driver) = crate::h3::handshake(conn, &crate::h3::ClientSpec::raw())
        .await
        .expect("h3 handshake");
    tokio::spawn(driver);
    let req = http::Request::get(url)
        .body(http_body_util::Empty::<Bytes>::new())
        .expect("request");
    let resp = sender.send(req).await.expect("h3 send");
    let status = resp.status().as_u16();
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("h3 body")
        .to_bytes();
    (status, body)
}

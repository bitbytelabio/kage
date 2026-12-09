#![allow(dead_code, unreachable_pub)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kage_quic::quic::{self, DialOptions};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

pub fn server_crypto() -> Arc<QuicServerConfig> {
    let ck =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("self-signed cert");
    let cert = CertificateDer::from(ck.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server cert");
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    Arc::new(QuicServerConfig::try_from(cfg).expect("quic server config"))
}

/// A loopback QUIC server endpoint.
pub fn server_endpoint() -> (quinn::Endpoint, SocketAddr) {
    let cfg = quinn::ServerConfig::with_crypto(server_crypto());
    let ep = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().expect("addr")).expect("bind");
    let addr = ep.local_addr().expect("local addr");
    (ep, addr)
}

pub async fn dial(addr: SocketAddr) -> quinn::Connection {
    quic::dial(DialOptions::new(
        vec![addr],
        "localhost",
        quic::rustls_client_crypto(true, vec![b"h3".to_vec()]),
        Duration::from_secs(5),
    ))
    .await
    .expect("dial")
}

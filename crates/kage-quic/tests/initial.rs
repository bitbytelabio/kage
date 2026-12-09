//! Client Initial decryption: RFC 9001 A.2 and a real multi-datagram quinn hello.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use kage_quic::quic::{self, InitialParser, InitialStatus, QuicVersion};
use tokio::sync::mpsc;

#[test]
fn rfc9001_a2_client_initial() {
    let hexs = include_str!("fixtures/rfc9001-a2-client-initial.hex");
    let datagram = hex::decode(hexs.trim()).expect("fixture hex");
    let mut p = InitialParser::new();
    let InitialStatus::Complete(ci) = p.feed(&datagram) else {
        panic!("the A.2 packet holds the whole ClientHello");
    };
    assert_eq!(ci.version, QuicVersion::V1);
    assert_eq!(hex::encode(&ci.dcid), "8394c8f03e515708");
    assert!(ci.scid.is_empty());
    assert_eq!(ci.first_datagram_len, 1200);
    // The A.2 CRYPTO frame: type 0x06, offset 0, 2-byte length 0x00f1, then the message.
    let frame = hex::decode(include_str!("fixtures/rfc9001-a2-crypto-frame.hex").trim())
        .expect("fixture hex");
    assert_eq!(ci.client_hello, frame[4..]);
}

#[tokio::test]
async fn multi_datagram_post_quantum_hello() {
    // quinn + rustls offer X25519MLKEM768 first: the ClientHello spans two Initial datagrams.
    let (tx, mut rx) = mpsc::unbounded_channel::<Bytes>();
    let local: SocketAddr = "127.0.0.1:40000".parse().expect("addr");
    let (sock, _inbound) = quic::virtual_socket(
        local,
        Arc::new(move |_, b| {
            let _ = tx.send(b);
        }),
    );
    let ep = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        sock,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("endpoint");
    let mut cfg = quinn::ClientConfig::new(quic::rustls_client_crypto(true, vec![b"h3".to_vec()]));
    cfg.version(1);
    let _connecting = ep
        .connect_with(cfg, "127.0.0.1:443".parse().expect("addr"), "example.com")
        .expect("connect");
    let mut p = InitialParser::new();
    let mut fed = 0;
    let ci = loop {
        let d = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("client sends its first flight")
            .expect("channel open");
        fed += 1;
        match p.feed(&d) {
            InitialStatus::NeedMore => {}
            InitialStatus::Complete(ci) => break ci,
            InitialStatus::NotQuic => panic!("quinn's Initial must parse"),
        }
    };
    assert!(
        fed >= 2,
        "an ML-KEM key share needs more than one datagram, got {fed}"
    );
    assert_eq!(ci.client_hello[0], 0x01);
    assert!(ci.client_hello.len() > 1200);
    let sni = b"example.com";
    assert!(ci.client_hello.windows(sni.len()).any(|w| w == sni));
}

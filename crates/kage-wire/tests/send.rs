//! Wire-level tests against local raw-socket servers.

use std::time::Duration;

use kage_wire::{Endpoint, dial, frame, hpack, send_h1, send_h2};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const T: Duration = Duration::from_secs(5);

#[tokio::test]
async fn send_h1_preserves_duplicate_te_and_bad_cl() {
    let request: &[u8] = b"POST /x HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding : identity\r\nContent-Length: abc\r\n\r\n0\r\n\r\n";
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = ln.local_addr().expect("addr").port();
    let want = request.len();
    let server = tokio::spawn(async move {
        let (mut s, _) = ln.accept().await.expect("accept");
        let mut got = vec![0u8; want];
        s.read_exact(&mut got).await.expect("read request");
        s.write_all(b"HTTP/1.1 200 OK\r\nX-A: 1\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write");
        got
    });
    let ep = Endpoint::parse(&format!("http://127.0.0.1:{port}")).expect("endpoint");
    let io = dial(&ep, None, None, T).await.expect("dial");
    let resp = send_h1(io, request, false, T, 1 << 20).await.expect("send");
    assert_eq!(server.await.expect("server"), request);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"ok");
    assert_eq!(
        resp.raw,
        b"HTTP/1.1 200 OK\r\nX-A: 1\r\nContent-Length: 2\r\n\r\nok"
    );
    assert_eq!(resp.headers[0], ("X-A".to_owned(), "1".to_owned()));
}

#[tokio::test]
async fn send_h2_sends_uppercase_header_verbatim() {
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = ln.local_addr().expect("addr").port();
    let server = tokio::spawn(async move {
        let (mut s, _) = ln.accept().await.expect("accept");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut preface_seen = false;
        let fields = loop {
            let n = s.read(&mut chunk).await.expect("read");
            assert!(n > 0, "client closed early");
            buf.extend_from_slice(&chunk[..n]);
            if !preface_seen {
                if buf.len() < frame::PREFACE.len() {
                    continue;
                }
                assert!(buf.starts_with(frame::PREFACE));
                buf.drain(..frame::PREFACE.len());
                preface_seen = true;
            }
            let mut found = None;
            while let Some(f) = frame::parse(&mut buf) {
                if f.kind == frame::HEADERS {
                    found = Some(
                        loona_hpack::Decoder::new()
                            .decode(&f.payload)
                            .expect("hpack"),
                    );
                }
            }
            if let Some(fields) = found {
                break fields;
            }
        };
        let block = hpack::encode(&[(&b":status"[..], &b"200"[..]), (b"x-reply", b"1")]);
        let mut out = frame::settings(&[]);
        out.extend(frame::headers(1, &block, false, 16_384));
        out.extend(frame::data(1, b"hi", true));
        s.write_all(&out).await.expect("write");
        // Keep the socket open until the client is done.
        let _ = s.read(&mut chunk).await;
        fields
    });
    let ep = Endpoint::parse(&format!("http://127.0.0.1:{port}")).expect("endpoint");
    let io = dial(&ep, None, None, T).await.expect("dial");
    let fields = vec![
        (b":method".to_vec(), b"GET".to_vec()),
        (b":scheme".to_vec(), b"http".to_vec()),
        (b":authority".to_vec(), b"h.test".to_vec()),
        (b":path".to_vec(), b"/".to_vec()),
        (b"X-Upper".to_vec(), b"Value".to_vec()),
    ];
    let resp = send_h2(io, &fields, b"", T, 1 << 20).await.expect("send");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hi");
    assert_eq!(resp.headers, [("x-reply".to_owned(), "1".to_owned())]);
    let got = server.await.expect("server");
    assert!(
        got.iter()
            .any(|(n, v)| n.as_slice() == b"X-Upper" && v.as_slice() == b"Value"),
        "server saw {got:?}"
    );
}

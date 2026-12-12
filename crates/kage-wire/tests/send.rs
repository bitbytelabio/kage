//! Wire-level tests against local raw-socket servers.

use std::time::Duration;

use kage_http::hpack;
use kage_wire::{Endpoint, dial, frame, send_h1, send_h2};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const T: Duration = Duration::from_secs(5);

fn insecure() -> kage_engine::UpstreamTlsPolicy {
    kage_engine::UpstreamTlsPolicy::insecure()
}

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
    let io = dial(&ep, None, None, &insecure(), T).await.expect("dial");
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
    let io = dial(&ep, None, None, &insecure(), T).await.expect("dial");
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

#[tokio::test]
async fn send_h3_round_trip() {
    let addr = kage_quic::testing::spawn_origin(|req| {
        let ua = req
            .headers
            .get("X-Kage")
            .map(|v| v.to_str().unwrap_or("").to_owned())
            .unwrap_or_default();
        http::Response::builder()
            .status(200)
            .header(
                "x-echo",
                format!("{} {} {ua} {}", req.method, req.uri, req.body.len()),
            )
            .body(bytes::Bytes::from_static(b"ok"))
            .expect("response")
    });
    let ep = Endpoint::parse(&format!("https://127.0.0.1:{}", addr.port())).expect("endpoint");
    let conn = kage_wire::dial_quic(&ep, None, None, &insecure(), T)
        .await
        .expect("dial quic");
    let raw = b"POST /x?y=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nx-kage: 1\r\n\r\nbody";
    let (fields, body) = kage_wire::h1_to_h2_fields(raw, "https", "127.0.0.1").expect("fields");
    let resp = kage_wire::send_h3(conn, &fields, &body, T, 1 << 20)
        .await
        .expect("send h3");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"ok");
    assert!(
        resp.headers.contains(&(
            "x-echo".to_owned(),
            "POST https://127.0.0.1/x?y=1 1 4".to_owned()
        )),
        "{:?}",
        resp.headers
    );
    let proxy = url::Url::parse("http://127.0.0.1:1").expect("url");
    assert!(matches!(
        kage_wire::dial_quic(&ep, None, Some(&proxy), &insecure(), T).await,
        Err(kage_wire::WireError::Dial(_))
    ));
}

#[tokio::test]
async fn dial_quic_trusts_the_policys_extra_cas() {
    let (addr, cert) = kage_quic::testing::spawn_origin_with_cert(|_| {
        http::Response::builder()
            .status(204)
            .body(bytes::Bytes::new())
            .expect("response")
    });
    let ep = Endpoint::parse(&format!("https://127.0.0.1:{}", addr.port())).expect("endpoint");
    let with_ca = kage_engine::UpstreamTlsPolicy::new(true, vec![cert], Vec::new());
    kage_wire::dial_quic(&ep, None, None, &with_ca, T)
        .await
        .expect("the extra CA verifies the origin");
    let system_only = kage_engine::UpstreamTlsPolicy::new(true, Vec::new(), Vec::new());
    assert!(
        kage_wire::dial_quic(&ep, None, None, &system_only, T)
            .await
            .is_err(),
        "a self-signed origin fails against the system roots"
    );
}

#[tokio::test]
async fn send_h2_body_larger_than_default_window_does_not_deadlock() {
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = ln.local_addr().expect("addr").port();
    let payload = vec![b'A'; 100_000];
    let want_len = payload.len();
    let server = tokio::spawn(async move {
        let (mut s, _) = ln.accept().await.expect("accept");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16_384];
        let mut preface_seen = false;
        let mut received = 0usize;
        let mut expanded = false;
        loop {
            let n = s.read(&mut chunk).await.expect("read");
            assert!(n > 0, "client closed with {received}/{want_len} bytes");
            buf.extend_from_slice(&chunk[..n]);
            if !preface_seen {
                if buf.len() < frame::PREFACE.len() {
                    continue;
                }
                buf.drain(..frame::PREFACE.len());
                preface_seen = true;
            }
            let mut done = false;
            while let Some(f) = frame::parse(&mut buf) {
                if f.kind == frame::DATA && f.stream == 1 {
                    received += f.payload.len();
                    if f.has(frame::END_STREAM) {
                        done = true;
                    }
                }
            }
            if !expanded && received >= 65_535 {
                expanded = true;
                let mut out = frame::settings(&[]);
                out.extend(frame::window_update(0, 1 << 20));
                out.extend(frame::window_update(1, 1 << 20));
                s.write_all(&out).await.expect("write window updates");
            }
            if done {
                break;
            }
        }
        let block = hpack::encode(&[(&b":status"[..], &b"200"[..])]);
        let mut out = frame::headers(1, &block, false, 16_384);
        out.extend(frame::data(1, received.to_string().as_bytes(), true));
        s.write_all(&out).await.expect("write reply");
        let _ = s.read(&mut chunk).await;
        received
    });

    let ep = Endpoint::parse(&format!("http://127.0.0.1:{port}")).expect("endpoint");
    let io = dial(&ep, None, None, &insecure(), T).await.expect("dial");
    let (fields, _) = kage_wire::h1_to_h2_fields(
        b"POST /redirect?next=https://app.example/cb HTTP/1.1\r\nHost: h.test\r\n\r\n",
        "http",
        "h.test",
    )
    .expect("fields");
    assert!(
        fields
            .iter()
            .any(|(n, v)| n == b":path" && v == b"/redirect?next=https://app.example/cb"),
        "origin-form path containing :// must stay intact: {fields:?}"
    );
    let resp = send_h2(io, &fields, &payload, T, 1 << 20)
        .await
        .expect("large h2 POST must not deadlock");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, want_len.to_string().as_bytes());
    assert_eq!(server.await.expect("server"), want_len);
}

//! Wire-level tests against local raw-socket servers.

use std::time::Duration;

use kage_http::hpack;
use kage_wire::{Endpoint, WireError, dial, frame, send_h1, send_h2};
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
            while let Some(f) = frame::parse(&mut buf).expect("padding") {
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

/// Answers one request on a fresh connection with `reply` and returns the request bytes
/// received in the first read.
async fn reply_once(reply: Vec<u8>) -> (Endpoint, tokio::task::JoinHandle<Vec<u8>>) {
    let ln = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = ln.local_addr().expect("addr").port();
    let server = tokio::spawn(async move {
        let (mut s, _) = ln.accept().await.expect("accept");
        let mut got = vec![0u8; 4096];
        let n = s.read(&mut got).await.expect("read request");
        got.truncate(n);
        s.write_all(&reply).await.expect("write reply");
        // Keep the socket open until the client is done.
        let _ = s.read(&mut [0u8; 64]).await;
        got
    });
    let ep = Endpoint::parse(&format!("http://127.0.0.1:{port}")).expect("endpoint");
    (ep, server)
}

#[tokio::test]
async fn send_h1_sends_a_signed_length_and_accepts_none() {
    let request: &[u8] = b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: +3\r\n\r\nabc";
    for (head, body, want) in [
        (
            "Content-Length: +2",
            "ok",
            "can't parse content length \"+2\"",
        ),
        (
            "Transfer-Encoding: chunked",
            "+2\r\nok\r\n0\r\n\r\n",
            "can't parse chunk size \"+2\"",
        ),
    ] {
        let reply = format!("HTTP/1.1 200 OK\r\n{head}\r\n\r\n{body}").into_bytes();
        let (ep, server) = reply_once(reply).await;
        let io = dial(&ep, None, None, &insecure(), T).await.expect("dial");
        let err = send_h1(io, request, false, T, 1 << 20)
            .await
            .expect_err("a signed length is no length");
        assert!(
            matches!(&err, WireError::Protocol(m) if m == want),
            "{head}: {err}"
        );
        assert_eq!(server.await.expect("server"), request);
    }
}

#[tokio::test]
async fn send_h2_fails_on_bad_padding() {
    let block = hpack::encode(&[(&b":status"[..], &b"200"[..])]);
    let padded = |kind: u8, flags: u8| {
        let mut f = vec![0, 0, 3, kind, frame::PADDED | flags, 0, 0, 0, 1];
        // Three padding octets announced, two left.
        f.extend_from_slice(&[3, b'h', b'i']);
        f
    };
    let replies = [
        padded(frame::HEADERS, frame::END_HEADERS | frame::END_STREAM),
        [
            frame::headers(1, &block, false, 16_384),
            padded(frame::DATA, frame::END_STREAM),
        ]
        .concat(),
    ];
    let fields = vec![
        (b":method".to_vec(), b"GET".to_vec()),
        (b":scheme".to_vec(), b"http".to_vec()),
        (b":authority".to_vec(), b"h.test".to_vec()),
        (b":path".to_vec(), b"/".to_vec()),
    ];
    for reply in replies {
        let (ep, _server) = reply_once([frame::settings(&[]), reply].concat()).await;
        let io = dial(&ep, None, None, &insecure(), T).await.expect("dial");
        let err = send_h2(io, &fields, b"", T, 1 << 20)
            .await
            .expect_err("bad padding is a connection error");
        assert!(
            matches!(&err, WireError::Protocol(m) if m.contains("padding")),
            "{err}"
        );
    }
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
            while let Some(f) = frame::parse(&mut buf).expect("padding") {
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

struct EarlyH3Server {
    addr: std::net::SocketAddr,
    done: tokio::sync::oneshot::Sender<()>,
    handle: tokio::task::JoinHandle<Result<Vec<u8>, kage_quic::quinn::ReadToEndError>>,
}

fn spawn_raw_h3_early_responder(
    status: &'static [u8],
    body: &'static [u8],
    stop_sending: bool,
) -> EarlyH3Server {
    use kage_quic::{h3, qpack, quinn};

    let mut server_cfg = kage_quic::testing::server_config(&["localhost", "127.0.0.1"]);
    let mut transport = quinn::TransportConfig::default();
    // Small stream window so a 256 KiB upload blocks on flow control until drained or stopped.
    transport.stream_receive_window(quinn::VarInt::from_u32(16 * 1024));
    transport.receive_window(quinn::VarInt::from_u32(32 * 1024));
    server_cfg.transport_config(std::sync::Arc::new(transport));

    let ep = quinn::Endpoint::server(server_cfg, std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind raw h3 server");
    let addr = ep.local_addr().expect("server addr");
    let (done, done_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let inc = ep.accept().await.expect("incoming");
        let conn = inc.await.expect("accept conn");
        // Send valid HTTP/3 server control stream (STREAM_CONTROL + empty SETTINGS).
        let mut ctrl = conn.open_uni().await.expect("open control");
        let mut ctrl_bytes = Vec::new();
        kage_quic::varint::put(&mut ctrl_bytes, h3::frame::STREAM_CONTROL);
        ctrl_bytes.extend_from_slice(&h3::frame::frame(h3::frame::SETTINGS, &[]));
        ctrl.write_all(&ctrl_bytes).await.expect("write settings");

        let (mut send, mut recv) = conn.accept_bi().await.expect("accept bi");
        // Read just the start of the request without draining the large body.
        let mut peek = [0u8; 64];
        let _ = recv.read(&mut peek).await.expect("peek request");

        if stop_sending {
            let _ = recv.stop(h3::frame::code(h3::frame::H3_REQUEST_CANCELLED));
            // Let STOP_SENDING reach the client first so write_all fails before the reply arrives.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let resp_fields = vec![
            (b":status".to_vec(), status.to_vec()),
            (b"content-type".to_vec(), b"text/plain".to_vec()),
        ];
        let mut out = h3::frame::frame(h3::frame::HEADERS, &qpack::encode_literal(&resp_fields));
        out.extend_from_slice(&h3::frame::frame(h3::frame::DATA, body));
        send.write_all(&out).await.expect("write early response");
        send.finish().expect("finish early response");

        // Do not advance the request stream window until the client has finished receiving.
        let _ = done_rx.await;
        let read_res = if stop_sending {
            conn.closed().await;
            Err(quinn::ReadToEndError::Read(quinn::ReadError::ClosedStream))
        } else {
            let res = recv.read_to_end(1024 * 1024).await;
            conn.closed().await;
            res
        };
        drop(ctrl);
        drop(ep);
        read_res
    });
    EarlyH3Server { addr, done, handle }
}

#[tokio::test]
async fn send_h3_returns_early_response_on_stop_sending() {
    let srv = spawn_raw_h3_early_responder(b"413", b"payload too large", true);
    let ep = Endpoint::parse(&format!("https://127.0.0.1:{}", srv.addr.port())).expect("endpoint");
    let conn = kage_wire::dial_quic(&ep, None, None, &insecure(), T)
        .await
        .expect("dial quic");
    let (fields, _) = kage_wire::h1_to_h2_fields(
        b"POST /upload HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "https",
        "127.0.0.1",
    )
    .expect("fields");
    let large_body = vec![b'X'; 256 * 1024];
    let resp = kage_wire::send_h3(conn, &fields, &large_body, T, 1 << 20)
        .await
        .expect("early 413 response must not be lost on STOP_SENDING");
    let _ = srv.done.send(());
    assert_eq!(resp.status, 413);
    assert_eq!(resp.body, b"payload too large");
    let _ = srv.handle.await.expect("server task");
}

#[tokio::test]
async fn send_h3_returns_early_response_without_deadlock_and_resets_send_stream() {
    use kage_quic::{h3, quinn};

    let srv = spawn_raw_h3_early_responder(b"401", b"unauthorized", false);
    let ep = Endpoint::parse(&format!("https://127.0.0.1:{}", srv.addr.port())).expect("endpoint");
    let conn = kage_wire::dial_quic(&ep, None, None, &insecure(), T)
        .await
        .expect("dial quic");
    let (fields, _) = kage_wire::h1_to_h2_fields(
        b"POST /protected HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "https",
        "127.0.0.1",
    )
    .expect("fields");
    let large_body = vec![b'Y'; 256 * 1024];
    let resp = kage_wire::send_h3(conn, &fields, &large_body, T, 1 << 20)
        .await
        .expect("early 401 response must not deadlock on flow control");
    let _ = srv.done.send(());
    assert_eq!(resp.status, 401);
    assert_eq!(resp.body, b"unauthorized");

    let recv_res = srv.handle.await.expect("server task");
    assert!(
        matches!(
            recv_res,
            Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(c)))
                if c == h3::frame::code(h3::frame::H3_REQUEST_CANCELLED)
        ) || matches!(
            recv_res,
            Err(quinn::ReadToEndError::Read(
                quinn::ReadError::ConnectionLost(_)
            ))
        ),
        "unfinished send stream must reset or close without clean truncated-DATA FIN, got {recv_res:?}"
    );
}

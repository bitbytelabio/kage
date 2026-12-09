//! HTTP/3 interop against the `h3` crate in both directions.

mod common;

use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use http::{HeaderMap, HeaderValue, Request, Response};
use http_body::Frame;
use http_body_util::{BodyExt, Empty};
use kage_quic::h3::{self, ClientSpec, ExtraFrame, SettingEntry, UniKind};

const BIG: usize = 1 << 20;

/// A body made of fixed frames.
struct Frames(VecDeque<Frame<Bytes>>);

impl http_body::Body for Frames {
    type Data = Bytes;
    type Error = !;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Poll::Ready(self.0.pop_front().map(Ok))
    }
}

fn upload() -> Frames {
    let mut t = HeaderMap::new();
    t.insert("x-trailer", HeaderValue::from_static("up"));
    Frames(VecDeque::from([
        Frame::data(Bytes::from(vec![7u8; BIG / 2])),
        Frame::data(Bytes::from(vec![7u8; BIG / 2])),
        Frame::trailers(t),
    ]))
}

fn chrome_like() -> ClientSpec {
    ClientSpec {
        settings: vec![
            SettingEntry::Known {
                id: 0x01,
                value: 65_536,
            },
            SettingEntry::Known {
                id: 0x06,
                value: 262_144,
            },
            SettingEntry::Known {
                id: 0x07,
                value: 100,
            },
            SettingEntry::Grease { value: 3 },
        ],
        uni_order: vec![
            UniKind::Control,
            UniKind::QpackEncoder,
            UniKind::QpackDecoder,
            UniKind::Grease,
        ],
        control_extra: vec![ExtraFrame::Grease { len: 4 }],
        pseudo_order: [":method", ":authority", ":scheme", ":path"]
            .map(String::from)
            .to_vec(),
        huffman: true,
        priority_update: Some("u=0, i".into()),
    }
}

/// An `h3` origin answering `"{method} {path} {body bytes} {x-trailer}"` with trailer `x-done: 1`.
fn h3_origin() -> std::net::SocketAddr {
    let (ep, addr) = common::server_endpoint();
    tokio::spawn(async move {
        while let Some(inc) = ep.accept().await {
            tokio::spawn(async move {
                let conn = inc.await.expect("handshake");
                let mut srv =
                    ::h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                        .await
                        .expect("h3 server");
                while let Ok(Some(resolver)) = srv.accept().await {
                    tokio::spawn(async move {
                        let (req, mut stream) = resolver.resolve_request().await.expect("request");
                        let mut n = 0;
                        while let Some(mut d) = stream.recv_data().await.expect("data") {
                            n += d.remaining();
                            d.advance(d.remaining());
                        }
                        let tr = stream.recv_trailers().await.expect("trailers");
                        let t = tr
                            .and_then(|t| {
                                t.get("x-trailer")
                                    .map(|v| v.to_str().unwrap_or("").to_owned())
                            })
                            .unwrap_or_else(|| "-".into());
                        let ua = req
                            .headers()
                            .get("user-agent")
                            .map(|v| v.to_str().unwrap_or("").to_owned())
                            .unwrap_or_default();
                        stream
                            .send_response(
                                Response::builder()
                                    .status(200)
                                    .header("x-ua", ua)
                                    .body(())
                                    .expect("response"),
                            )
                            .await
                            .expect("send response");
                        let body = format!("{} {} {n} {t}", req.method(), req.uri().path());
                        stream
                            .send_data(Bytes::from(body))
                            .await
                            .expect("send data");
                        let mut trailers = HeaderMap::new();
                        trailers.insert("x-done", HeaderValue::from_static("1"));
                        stream.send_trailers(trailers).await.expect("send trailers");
                        stream.finish().await.expect("finish");
                    });
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn kage_client_against_h3_server() {
    let addr = h3_origin();
    for spec in [ClientSpec::raw(), chrome_like()] {
        let conn = common::dial(addr).await;
        let (sr, driver) = h3::handshake(conn, &spec).await.expect("handshake");
        tokio::spawn(driver);

        let req = Request::get("https://localhost/get?q=1")
            .header("user-agent", "kage-test")
            .body(Empty::<Bytes>::new())
            .expect("request");
        let resp = sr.send(req).await.expect("GET");
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.version(), http::Version::HTTP_3);
        assert_eq!(resp.headers()["x-ua"], "kage-test");
        let collected = resp.into_body().collect().await.expect("body");
        assert_eq!(collected.trailers().expect("trailers")["x-done"], "1");
        assert_eq!(collected.to_bytes(), "GET /get 0 -");

        let req = Request::post("https://localhost/up")
            .body(upload())
            .expect("request");
        let resp = sr.send(req).await.expect("POST");
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(body, format!("POST /up {BIG} up"));
        assert!(!sr.is_closed());
    }
}

#[tokio::test]
async fn h3_client_against_kage_server() {
    let (ep, addr) = common::server_endpoint();
    let (cap_tx, cap_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let conn = ep
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("handshake");
        let mut sc = h3::accept(conn, h3::default_server_settings())
            .await
            .expect("accept");
        let mut cap = sc.capture();
        tokio::spawn(async move {
            let c = cap
                .wait_for(Option::is_some)
                .await
                .expect("capture")
                .clone();
            let _ = cap_tx.send(c);
        });
        while let Some(next) = sc.next_request().await {
            let (req, respond) = next.expect("request");
            tokio::spawn(async move {
                let (parts, body) = req.into_parts();
                assert_eq!(parts.version, http::Version::HTTP_3);
                let c = body.collect().await.expect("request body");
                let t = c
                    .trailers()
                    .and_then(|t| t.get("x-trailer"))
                    .map(|v| v.to_str().unwrap_or("").to_owned())
                    .unwrap_or_else(|| "-".into());
                let n = c.to_bytes().len();
                let mut trailers = HeaderMap::new();
                trailers.insert("x-done", HeaderValue::from_static("1"));
                let out = Frames(VecDeque::from([
                    Frame::data(Bytes::from(format!(
                        "{} {} {n} {t}",
                        parts.method, parts.uri
                    ))),
                    Frame::trailers(trailers),
                ]));
                respond
                    .send(Response::builder().status(201).body(out).expect("response"))
                    .await
                    .expect("send response");
            });
        }
    });

    let conn = common::dial(addr).await;
    let (mut driver, mut sr) = ::h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .expect("h3 client");
    tokio::spawn(async move { driver.wait_idle().await });

    let mut s = sr
        .send_request(
            Request::get("https://localhost/a?b=c")
                .body(())
                .expect("request"),
        )
        .await
        .expect("send");
    s.finish().await.expect("finish");
    let resp = s.recv_response().await.expect("response");
    assert_eq!(resp.status(), 201);
    let mut body = Vec::new();
    while let Some(mut d) = s.recv_data().await.expect("data") {
        body.extend_from_slice(&d.copy_to_bytes(d.remaining()));
    }
    assert_eq!(body, b"GET https://localhost/a?b=c 0 -");
    assert_eq!(
        s.recv_trailers().await.expect("trailers").expect("some")["x-done"],
        "1"
    );

    let mut s = sr
        .send_request(
            Request::post("https://localhost/up")
                .body(())
                .expect("request"),
        )
        .await
        .expect("send");
    s.send_data(Bytes::from(vec![1u8; BIG]))
        .await
        .expect("data");
    let mut t = HeaderMap::new();
    t.insert("x-trailer", HeaderValue::from_static("up"));
    s.send_trailers(t).await.expect("trailers");
    let resp = s.recv_response().await.expect("response");
    assert_eq!(resp.status(), 201);
    let mut body = Vec::new();
    while let Some(mut d) = s.recv_data().await.expect("data") {
        body.extend_from_slice(&d.copy_to_bytes(d.remaining()));
    }
    assert_eq!(
        body,
        format!("POST https://localhost/up {BIG} up").as_bytes()
    );

    let cap = cap_rx
        .await
        .expect("capture published")
        .expect("capture set");
    let spec = ClientSpec::from_capture(&cap).expect("capture parses");
    assert!(
        spec.settings
            .iter()
            .any(|s| matches!(s, SettingEntry::Grease { .. }))
    );
    assert!(
        spec.setting(0x06).is_some(),
        "h3 advertises MAX_FIELD_SECTION_SIZE: {spec:?}"
    );
    assert_eq!(
        cap.first_fields.first().map(String::as_str),
        Some(":method")
    );
}

#[tokio::test]
async fn server_rejects_authority_smuggling_path_and_accepts_options_star() {
    let (ep, addr) = common::server_endpoint();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let seen_srv = std::sync::Arc::clone(&seen);
    tokio::spawn(async move {
        let conn = ep
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("handshake");
        let mut sc = h3::accept(conn, h3::default_server_settings())
            .await
            .expect("accept");
        while let Some(next) = sc.next_request().await {
            let (req, respond) = next.expect("request");
            seen_srv
                .lock()
                .unwrap()
                .push((req.method().to_string(), req.uri().to_string()));
            let _ = respond
                .send(
                    Response::builder()
                        .status(200)
                        .body(Empty::<Bytes>::new())
                        .unwrap(),
                )
                .await;
        }
    });

    let conn = common::dial(addr).await;
    let (sr, driver) = h3::handshake(conn.clone(), &ClientSpec::raw())
        .await
        .expect("handshake");
    tokio::spawn(driver);

    // 1. Send a raw HEADERS frame with `:path = "@evil.example/x"` — server must reject with reset.
    let block = kage_quic::qpack::encode_fields(
        &[
            (b":method".to_vec(), b"GET".to_vec()),
            (b":scheme".to_vec(), b"https".to_vec()),
            (b":authority".to_vec(), b"localhost".to_vec()),
            (b":path".to_vec(), b"@evil.example/x".to_vec()),
        ],
        false,
    );
    let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
    let mut frame = Vec::new();
    kage_quic::varint::put(&mut frame, 0x01);
    kage_quic::varint::put(&mut frame, block.len() as u64);
    frame.extend_from_slice(&block);
    send.write_all(&frame).await.expect("write raw headers");
    send.finish().expect("finish");
    let res = recv.read_to_end(1024).await;
    assert!(res.is_err(), "smuggled :path must be reset, got {res:?}");

    // 2. OPTIONS * must be accepted and routed cleanly.
    let block = kage_quic::qpack::encode_fields(
        &[
            (b":method".to_vec(), b"OPTIONS".to_vec()),
            (b":scheme".to_vec(), b"https".to_vec()),
            (b":authority".to_vec(), b"localhost".to_vec()),
            (b":path".to_vec(), b"*".to_vec()),
        ],
        false,
    );
    let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
    let mut frame = Vec::new();
    kage_quic::varint::put(&mut frame, 0x01);
    kage_quic::varint::put(&mut frame, block.len() as u64);
    frame.extend_from_slice(&block);
    send.write_all(&frame).await.expect("write OPTIONS *");
    send.finish().expect("finish");
    let reply = recv.read_to_end(1024).await.expect("OPTIONS * response");
    assert!(!reply.is_empty());

    // Normal GET still works and only OPTIONS * + GET reached handler.
    let resp = sr
        .send(
            Request::get("https://localhost/ok")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .expect("GET /ok");
    assert_eq!(resp.status(), 200);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![
            ("OPTIONS".to_owned(), "*".to_owned()),
            ("GET".to_owned(), "https://localhost/ok".to_owned()),
        ]
    );
}

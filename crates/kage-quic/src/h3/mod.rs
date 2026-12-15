//! HTTP/3 (RFC 9114) client and server with browser-shaped connection start ([`spec`]).

pub mod body;
pub mod client;
pub mod error;
pub mod frame;
pub mod server;
pub mod spec;

pub use body::RecvBody;
pub use client::{ClientDriver, RawResponse, RawStream, ResponseReader, SendRequest, handshake};
pub use error::H3Error;
pub use server::{ResponseSender, ServerConn, accept, default_server_settings};
pub use spec::{ClientH3Capture, ClientSpec, ExtraFrame, SettingEntry, UniKind};

use crate::qpack::Decoder;

/// Maps peer reset/closure of a critical unidirectional stream to `H3_CLOSED_CRITICAL_STREAM`
/// (RFC 9114 §6.2.1, RFC 9204 §4.2).
pub(crate) fn critical_stream_err(e: H3Error, name: &str) -> H3Error {
    match e {
        H3Error::StreamReset(_) | H3Error::Closed => H3Error::protocol(
            frame::H3_CLOSED_CRITICAL_STREAM,
            format!("{name} stream closed"),
        ),
        other => other,
    }
}

/// Copies queued decoder-stream instructions to our QPACK decoder stream until it fails.
pub(crate) async fn decoder_writer(
    decoder: &Decoder,
    mut stream: quinn::SendStream,
) -> Result<(), H3Error> {
    loop {
        decoder.output_ready().await;
        let out = decoder.take_output();
        if !out.is_empty() {
            stream.write_all(&out).await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::{Arc, OnceLock};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use bytes::Bytes;
    use http::{Request, Response};
    use http_body::Frame;
    use http_body_util::{BodyExt, Empty};
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::sync::mpsc;

    use super::*;
    use crate::qpack;

    async fn quic_pair() -> (quinn::Connection, quinn::Connection) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert");
        let cert = CertificateDer::from(ck.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server cert");
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(srv_tls).expect("quic server config"),
        ));

        let c_addr: SocketAddr = "127.0.0.1:10001".parse().expect("c_addr");
        let s_addr: SocketAddr = "127.0.0.1:10002".parse().expect("s_addr");
        let s_tx_slot: Arc<OnceLock<mpsc::UnboundedSender<(SocketAddr, Bytes)>>> =
            Arc::new(OnceLock::new());
        let s_tx_for_c = Arc::clone(&s_tx_slot);
        let (c_sock, c_tx) = crate::quic::virtual_socket(
            c_addr,
            Arc::new(move |_dst, data| {
                if let Some(tx) = s_tx_for_c.get() {
                    let _ = tx.send((c_addr, data));
                }
            }),
        );
        let (s_sock, s_tx) = crate::quic::virtual_socket(
            s_addr,
            Arc::new(move |_dst, data| {
                let _ = c_tx.send((s_addr, data));
            }),
        );
        let _ = s_tx_slot.set(s_tx);

        let c_ep = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            c_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("client ep");
        let s_ep = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(srv_cfg),
            s_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("server ep");

        let cli_crypto = crate::quic::rustls_client_crypto(true, vec![b"h3".to_vec()]);
        let connecting = c_ep
            .connect_with(quinn::ClientConfig::new(cli_crypto), s_addr, "localhost")
            .expect("connect");
        let (c_conn, s_conn) = tokio::join!(
            async { connecting.await.expect("client handshake") },
            async {
                s_ep.accept()
                    .await
                    .expect("inc")
                    .await
                    .expect("server handshake")
            },
        );
        (c_conn, s_conn)
    }

    fn app_close_code(err: &quinn::ConnectionError) -> Option<u64> {
        match err {
            quinn::ConnectionError::ApplicationClosed(ac) => Some(ac.error_code.into_inner()),
            _ => None,
        }
    }

    /// Reads the peer's three critical uni streams by type.
    async fn accept_peer_uni_by_type(conn: &quinn::Connection, want: u64) -> quinn::RecvStream {
        loop {
            let mut recv = conn.accept_uni().await.expect("accept_uni");
            let mut b = [0u8; 1];
            recv.read_exact(&mut b).await.expect("uni type byte");
            if u64::from(b[0]) == want {
                return recv;
            }
        }
    }

    /// A body that yields one chunk, optionally waits for a signal, then errors or pends forever.
    struct FailingOrPendingBody {
        chunk: Option<Bytes>,
        gate: Option<tokio::sync::oneshot::Receiver<()>>,
        err: Option<&'static str>,
    }

    impl http_body::Body for FailingOrPendingBody {
        type Data = Bytes;
        type Error = &'static str;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            if let Some(data) = self.chunk.take() {
                return Poll::Ready(Some(Ok(Frame::data(data))));
            }
            if let Some(gate) = self.gate.as_mut() {
                match Pin::new(gate).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(_) => self.gate = None,
                }
            }
            if let Some(msg) = self.err.take() {
                return Poll::Ready(Some(Err(msg)));
            }
            Poll::Pending
        }
    }

    // --- 01_core_proto-01 ---

    #[tokio::test]
    async fn response_sender_resets_stream_on_body_error_cancel_and_drop() {
        let (c_conn, s_conn) = quic_pair().await;
        let mut sc = accept(s_conn, default_server_settings())
            .await
            .expect("accept");
        let (sr, driver) = handshake(c_conn, &ClientSpec::raw())
            .await
            .expect("handshake");
        tokio::spawn(driver);

        let (fail_tx, fail_rx) = tokio::sync::oneshot::channel();
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();

        let srv = tokio::spawn(async move {
            // 1. Body yields a chunk, waits until client receives it, then errors -> RESET_STREAM(H3_INTERNAL_ERROR).
            let (_req, respond) = sc.next_request().await.expect("req1").expect("ok");
            let body = FailingOrPendingBody {
                chunk: Some(Bytes::from_static(b"partial-1")),
                gate: Some(fail_rx),
                err: Some("upstream failed"),
            };
            let err = respond
                .send(Response::builder().status(200).body(body).expect("resp"))
                .await
                .expect_err("send must fail");
            assert!(matches!(err, H3Error::Body(_)));

            // 2. send() future cancelled mid-body after client received chunk -> Drop resets stream with H3_INTERNAL_ERROR.
            let (_req, respond) = sc.next_request().await.expect("req2").expect("ok");
            let body = FailingOrPendingBody {
                chunk: Some(Bytes::from_static(b"partial-2")),
                gate: None,
                err: None,
            };
            let send_fut = respond.send(Response::builder().status(200).body(body).expect("resp"));
            tokio::select! {
                _ = send_fut => panic!("pending body should not finish"),
                _ = cancel_rx => {}
            }

            // 3. Dropped ResponseSender without calling send() -> Drop resets with H3_INTERNAL_ERROR.
            let (_req, respond) = sc.next_request().await.expect("req3").expect("ok");
            drop(respond);

            // 4. Explicit reset(H3_REQUEST_CANCELLED) preserves the caller's code.
            let (_req, respond) = sc.next_request().await.expect("req4").expect("ok");
            respond.reset(frame::H3_REQUEST_CANCELLED);
        });

        // 1. Body error -> client sees HEADERS + "partial-1", then StreamReset(H3_INTERNAL_ERROR) (NOT clean EOF).
        let mut resp1 = sr
            .send(
                Request::get("https://localhost/1")
                    .body(Empty::new())
                    .unwrap(),
            )
            .await
            .expect("resp1 head");
        let first = resp1
            .body_mut()
            .frame()
            .await
            .expect("chunk1")
            .expect("ok")
            .into_data()
            .expect("data");
        assert_eq!(first, &b"partial-1"[..]);
        let _ = fail_tx.send(());
        let err1 = resp1
            .body_mut()
            .frame()
            .await
            .expect("error frame")
            .expect_err("reset");
        assert!(matches!(
            err1,
            H3Error::StreamReset(frame::H3_INTERNAL_ERROR)
        ));

        // 2. Cancelled send() -> client sees HEADERS + "partial-2", then StreamReset(H3_INTERNAL_ERROR) (NOT clean EOF).
        let mut resp2 = sr
            .send(
                Request::get("https://localhost/2")
                    .body(Empty::new())
                    .unwrap(),
            )
            .await
            .expect("resp2 head");
        let second = resp2
            .body_mut()
            .frame()
            .await
            .expect("chunk2")
            .expect("ok")
            .into_data()
            .expect("data");
        assert_eq!(second, &b"partial-2"[..]);
        let _ = cancel_tx.send(());
        let err2 = resp2
            .body_mut()
            .frame()
            .await
            .expect("error frame")
            .expect_err("reset");
        assert!(matches!(
            err2,
            H3Error::StreamReset(frame::H3_INTERNAL_ERROR)
        ));

        // 3. Dropped ResponseSender -> client sees StreamReset(H3_INTERNAL_ERROR).
        let err3 = sr
            .send(
                Request::get("https://localhost/3")
                    .body(Empty::new())
                    .unwrap(),
            )
            .await
            .expect_err("req3 must fail");
        assert!(matches!(
            err3,
            H3Error::StreamReset(frame::H3_INTERNAL_ERROR)
        ));

        // 4. Explicit reset -> client sees StreamReset(H3_REQUEST_CANCELLED).
        let err4 = sr
            .send(
                Request::get("https://localhost/4")
                    .body(Empty::new())
                    .unwrap(),
            )
            .await
            .expect_err("req4 must fail");
        assert!(matches!(
            err4,
            H3Error::StreamReset(frame::H3_REQUEST_CANCELLED)
        ));

        srv.await.expect("server task");
    }

    // --- 01_core_proto-03 ---

    #[tokio::test]
    async fn client_critical_stream_reset_closes_conn_and_unblocks_qpack() {
        // Case A: server resets STREAM_CONTROL after client receives its stream type + SETTINGS.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let (sr, driver) = handshake(c_conn, &ClientSpec::raw())
                .await
                .expect("handshake");
            tokio::spawn(driver);

            let mut ctrl = s_conn.open_uni().await.expect("open ctrl");
            let mut init = vec![frame::STREAM_CONTROL as u8];
            init.extend_from_slice(&frame::frame(frame::SETTINGS, &[]));
            ctrl.write_all(&init).await.expect("write settings");
            // Wait for peer to consume stream type + SETTINGS before resetting.
            tokio::time::sleep(Duration::from_millis(30)).await;
            ctrl.reset(frame::code(frame::H3_INTERNAL_ERROR))
                .expect("reset ctrl");

            let closed = tokio::time::timeout(Duration::from_secs(2), s_conn.closed())
                .await
                .expect("conn closes on control reset");
            assert_eq!(
                app_close_code(&closed),
                Some(frame::H3_CLOSED_CRITICAL_STREAM)
            );
            assert!(sr.is_closed());
        }

        // Case B: server resets STREAM_QPACK_ENCODER while client decode is blocked -> unblocks!
        {
            let (c_conn, s_conn) = quic_pair().await;
            let (sr, driver) = handshake(c_conn, &ClientSpec::firefox_like())
                .await
                .expect("handshake");
            tokio::spawn(driver);

            let mut enc = s_conn.open_uni().await.expect("open enc");
            // Stream type 0x02 + Set Dynamic Table Capacity (220), no insert yet.
            enc.write_all(&[frame::STREAM_QPACK_ENCODER as u8, 0x3f, 0xbd, 0x01])
                .await
                .expect("write enc");

            let sr_clone = sr.clone();
            let req_task = tokio::spawn(async move {
                sr_clone
                    .send(
                        Request::get("https://localhost/blocked")
                            .body(Empty::new())
                            .unwrap(),
                    )
                    .await
            });

            // Accept the request bi-stream and send HEADERS referencing uninserted dynamic entry 0.
            let (mut send, _recv) = s_conn.accept_bi().await.expect("accept_bi");
            // QPACK block: enc_ric=2 (ric=1), delta=0, indexed dynamic 0 -> blocks in wait_for(1).
            let blocked_block = [0x02u8, 0x00, 0x80];
            send.write_all(&frame::frame(frame::HEADERS, &blocked_block))
                .await
                .expect("write blocked headers");
            tokio::time::sleep(Duration::from_millis(30)).await;

            // Reset the QPACK encoder stream; client MUST close conn and unblock req_task!
            enc.reset(frame::code(frame::H3_INTERNAL_ERROR))
                .expect("reset enc");

            let closed = tokio::time::timeout(Duration::from_secs(2), s_conn.closed())
                .await
                .expect("conn closes on encoder reset");
            assert_eq!(
                app_close_code(&closed),
                Some(frame::H3_CLOSED_CRITICAL_STREAM)
            );
            assert!(sr.is_closed());

            let req_res = tokio::time::timeout(Duration::from_secs(2), req_task)
                .await
                .expect("blocked decode unblocks promptly")
                .expect("join");
            assert!(req_res.is_err());
        }

        // Case C: server resets STREAM_QPACK_DECODER after client reads stream type.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let (sr, driver) = handshake(c_conn, &ClientSpec::raw())
                .await
                .expect("handshake");
            tokio::spawn(driver);

            let mut dec = s_conn.open_uni().await.expect("open dec");
            dec.write_all(&[frame::STREAM_QPACK_DECODER as u8])
                .await
                .expect("write dec");
            tokio::time::sleep(Duration::from_millis(30)).await;
            dec.reset(frame::code(frame::H3_INTERNAL_ERROR))
                .expect("reset dec");

            let closed = tokio::time::timeout(Duration::from_secs(2), s_conn.closed())
                .await
                .expect("conn closes on decoder reset");
            assert_eq!(
                app_close_code(&closed),
                Some(frame::H3_CLOSED_CRITICAL_STREAM)
            );
            assert!(sr.is_closed());
        }
    }

    #[tokio::test]
    async fn server_critical_stream_reset_and_decoder_writer_failure_close_conn() {
        // Case A: client resets STREAM_CONTROL after server reads stream type + SETTINGS.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let _sc = accept(s_conn, default_server_settings())
                .await
                .expect("accept");

            let mut ctrl = c_conn.open_uni().await.expect("open ctrl");
            let mut init = vec![frame::STREAM_CONTROL as u8];
            init.extend_from_slice(&frame::frame(frame::SETTINGS, &[]));
            ctrl.write_all(&init).await.expect("write settings");
            tokio::time::sleep(Duration::from_millis(30)).await;
            ctrl.reset(frame::code(frame::H3_INTERNAL_ERROR))
                .expect("reset ctrl");

            let closed = tokio::time::timeout(Duration::from_secs(2), c_conn.closed())
                .await
                .expect("server closes on client control reset");
            assert_eq!(
                app_close_code(&closed),
                Some(frame::H3_CLOSED_CRITICAL_STREAM)
            );
        }

        // Case B: client resets STREAM_QPACK_ENCODER after server reads stream type.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let _sc = accept(s_conn, default_server_settings())
                .await
                .expect("accept");

            let mut enc = c_conn.open_uni().await.expect("open enc");
            enc.write_all(&[frame::STREAM_QPACK_ENCODER as u8])
                .await
                .expect("write enc");
            tokio::time::sleep(Duration::from_millis(30)).await;
            enc.reset(frame::code(frame::H3_INTERNAL_ERROR))
                .expect("reset enc");

            let closed = tokio::time::timeout(Duration::from_secs(2), c_conn.closed())
                .await
                .expect("server closes on client encoder reset");
            assert_eq!(
                app_close_code(&closed),
                Some(frame::H3_CLOSED_CRITICAL_STREAM)
            );
        }

        // Case C: client stops server's QPACK decoder stream -> server::drive closes with H3_CLOSED_CRITICAL_STREAM.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let settings = vec![
                SettingEntry::Known {
                    id: spec::SETTINGS_QPACK_MAX_TABLE_CAPACITY,
                    value: 4096,
                },
                SettingEntry::Known {
                    id: spec::SETTINGS_QPACK_BLOCKED_STREAMS,
                    value: 10,
                },
            ];
            let _sc = accept(s_conn, settings).await.expect("accept");

            // Find server's QPACK decoder uni stream and send STOP_SENDING on it.
            let mut srv_dec = accept_peer_uni_by_type(&c_conn, frame::STREAM_QPACK_DECODER).await;
            srv_dec
                .stop(frame::code(frame::H3_REQUEST_CANCELLED))
                .expect("stop server decoder stream");

            // Give quinn a moment to deliver STOP_SENDING, then trigger decoder_writer via an encoder insert.
            tokio::time::sleep(Duration::from_millis(30)).await;
            let mut enc = c_conn.open_uni().await.expect("open enc");
            let mut enc_bytes = vec![frame::STREAM_QPACK_ENCODER as u8];
            // Set capacity 220 + insert (:authority, www.example.com).
            enc_bytes.extend_from_slice(
                &hex::decode("3fbd01c00f7777772e6578616d706c652e636f6d").expect("hex"),
            );
            enc.write_all(&enc_bytes).await.expect("write insert");

            let closed = tokio::time::timeout(Duration::from_secs(2), c_conn.closed())
                .await
                .expect("server closes on decoder_writer failure");
            assert_eq!(
                app_close_code(&closed),
                Some(frame::H3_CLOSED_CRITICAL_STREAM)
            );
        }
    }

    // --- 01_core_proto-10 ---

    #[tokio::test]
    async fn server_capture_records_only_validated_uni_control_and_first_request() {
        // Case A: malformed first request does NOT pollute st.first; subsequent valid request is captured.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let mut sc = accept(s_conn, default_server_settings())
                .await
                .expect("accept");
            let mut cap_rx = sc.capture();

            // Client opens valid control stream with SETTINGS + GREASE.
            let mut ctrl = c_conn.open_uni().await.expect("open ctrl");
            let mut ctrl_bytes = vec![frame::STREAM_CONTROL as u8];
            ctrl_bytes.extend_from_slice(&frame::frame(frame::SETTINGS, &[]));
            ctrl_bytes.extend_from_slice(&frame::frame(0x21, &[0xaa, 0xbb]));
            ctrl.write_all(&ctrl_bytes).await.expect("write ctrl");

            // Send malformed first request (duplicate :method and smuggled :path).
            let bad_block = qpack::encode_fields(
                &[
                    (b":method".to_vec(), b"GET".to_vec()),
                    (b":method".to_vec(), b"POST".to_vec()),
                    (b":scheme".to_vec(), b"https".to_vec()),
                    (b":authority".to_vec(), b"localhost".to_vec()),
                    (b":path".to_vec(), b"@evil/x".to_vec()),
                ],
                false,
            );
            let (mut s1, mut r1) = c_conn.open_bi().await.expect("open_bi bad");
            s1.write_all(&frame::frame(frame::HEADERS, &bad_block))
                .await
                .expect("write bad");
            s1.finish().expect("finish bad");
            assert!(r1.read_to_end(1024).await.is_err());

            // Send valid second request with distinct pseudo order.
            let good_block = qpack::encode_fields(
                &[
                    (b":method".to_vec(), b"GET".to_vec()),
                    (b":authority".to_vec(), b"localhost".to_vec()),
                    (b":scheme".to_vec(), b"https".to_vec()),
                    (b":path".to_vec(), b"/good".to_vec()),
                    (b"x-test".to_vec(), b"1".to_vec()),
                ],
                false,
            );
            let (mut s2, _r2) = c_conn.open_bi().await.expect("open_bi good");
            s2.write_all(&frame::frame(frame::HEADERS, &good_block))
                .await
                .expect("write good");
            s2.finish().expect("finish good");

            let _req = sc.next_request().await.expect("req").expect("ok");
            let cap =
                tokio::time::timeout(Duration::from_secs(1), cap_rx.wait_for(Option::is_some))
                    .await
                    .expect("capture timeout")
                    .expect("watch")
                    .clone()
                    .expect("some");
            assert_eq!(
                cap.first_fields,
                vec![":method", ":authority", ":scheme", ":path", "x-test"]
            );
            let spec = ClientSpec::from_capture(&cap).expect("spec");
            assert_eq!(spec.control_extra, vec![ExtraFrame::Grease { len: 2 }]);
            assert_eq!(
                spec.pseudo_order,
                vec![":method", ":authority", ":scheme", ":path"]
            );
            drop(ctrl);
        }

        // Case B: invalid control frame (DATA after SETTINGS) is NOT recorded in capture.control.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let sc = accept(s_conn, default_server_settings())
                .await
                .expect("accept");
            let mut cap_rx = sc.capture();

            let mut ctrl = c_conn.open_uni().await.expect("open ctrl");
            let mut first_chunk = vec![frame::STREAM_CONTROL as u8];
            first_chunk.extend_from_slice(&frame::frame(frame::SETTINGS, &[]));
            ctrl.write_all(&first_chunk).await.expect("write settings");
            tokio::time::sleep(Duration::from_millis(30)).await;
            // Send forbidden DATA frame on control stream.
            let illegal = frame::frame(frame::DATA, b"FORBIDDEN");
            ctrl.write_all(&illegal).await.expect("write illegal");

            let closed = tokio::time::timeout(Duration::from_secs(2), c_conn.closed())
                .await
                .expect("conn closes on illegal control frame");
            assert_eq!(app_close_code(&closed), Some(frame::H3_FRAME_UNEXPECTED));

            let cap =
                tokio::time::timeout(Duration::from_secs(1), cap_rx.wait_for(Option::is_some))
                    .await
                    .expect("forced capture")
                    .expect("watch")
                    .clone()
                    .expect("some");
            // Only stream type + SETTINGS must be in capture.control, never the DATA payload.
            assert_eq!(cap.control, first_chunk);
        }

        // Case C: duplicate STREAM_CONTROL and STREAM_PUSH are NOT recorded in capture.uni_types.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let sc = accept(s_conn, default_server_settings())
                .await
                .expect("accept");
            let mut cap_rx = sc.capture();

            let mut c1 = c_conn.open_uni().await.expect("ctrl1");
            let mut init = vec![frame::STREAM_CONTROL as u8];
            init.extend_from_slice(&frame::frame(frame::SETTINGS, &[]));
            c1.write_all(&init).await.expect("write ctrl1");
            tokio::time::sleep(Duration::from_millis(30)).await;

            // Open duplicate control stream -> rejected with H3_STREAM_CREATION_ERROR before recording.
            let mut c2 = c_conn.open_uni().await.expect("ctrl2");
            c2.write_all(&[frame::STREAM_CONTROL as u8])
                .await
                .expect("write ctrl2");

            let closed = tokio::time::timeout(Duration::from_secs(2), c_conn.closed())
                .await
                .expect("conn closes on dup control");
            assert_eq!(
                app_close_code(&closed),
                Some(frame::H3_STREAM_CREATION_ERROR)
            );

            let cap =
                tokio::time::timeout(Duration::from_secs(1), cap_rx.wait_for(Option::is_some))
                    .await
                    .expect("forced capture")
                    .expect("watch")
                    .clone()
                    .expect("some");
            assert_eq!(
                cap.uni_types
                    .iter()
                    .filter(|&&t| t == frame::STREAM_CONTROL)
                    .count(),
                1
            );
            assert!(!cap.uni_types.contains(&frame::STREAM_PUSH));
            drop(c1);
        }
    }

    // --- 01_core_proto-11 ---

    #[tokio::test]
    async fn client_connection_errors_close_conn_and_mark_is_closed() {
        // Case A: PRIORITY_UPDATE write failure on stopped control stream closes conn.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let mut spec = ClientSpec::raw();
            spec.priority_update = Some("u=0, i".into());
            let (sr, driver) = handshake(c_conn, &spec).await.expect("handshake");
            tokio::spawn(driver);

            // Server stops client's control stream.
            let mut cli_ctrl = accept_peer_uni_by_type(&s_conn, frame::STREAM_CONTROL).await;
            cli_ctrl
                .stop(frame::code(frame::H3_REQUEST_CANCELLED))
                .expect("stop ctrl");
            tokio::time::sleep(Duration::from_millis(30)).await;

            let err = sr
                .send(
                    Request::get("https://localhost/p")
                        .body(Empty::new())
                        .unwrap(),
                )
                .await
                .expect_err("priority write must fail");
            assert!(matches!(err, H3Error::StreamReset(_)));
            assert!(sr.is_closed(), "SendRequest must be closed immediately");

            let closed = tokio::time::timeout(Duration::from_secs(2), s_conn.closed())
                .await
                .expect("server sees close");
            assert_eq!(
                app_close_code(&closed),
                Some(frame::H3_CLOSED_CRITICAL_STREAM)
            );
        }

        // Case B: stream-level error in read_head keeps conn open; connection-level error closes it.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let (sr, driver) = handshake(c_conn, &ClientSpec::raw())
                .await
                .expect("handshake");
            tokio::spawn(driver);

            let srv = tokio::spawn(async move {
                // Request 1: HEADERS missing :status -> stream-level H3_MESSAGE_ERROR.
                let (mut send1, _recv1) = s_conn.accept_bi().await.expect("bi1");
                let bad_head = qpack::encode_fields(&[(b"x-a".to_vec(), b"1".to_vec())], false);
                send1
                    .write_all(&frame::frame(frame::HEADERS, &bad_head))
                    .await
                    .expect("write bad_head");
                send1.finish().expect("finish1");

                // Request 2: SETTINGS frame on request stream -> connection-level H3_FRAME_UNEXPECTED.
                let (mut send2, _recv2) = s_conn.accept_bi().await.expect("bi2");
                send2
                    .write_all(&frame::frame(frame::SETTINGS, &[]))
                    .await
                    .expect("write settings");
                send2.finish().expect("finish2");

                s_conn.closed().await
            });

            let err1 = sr
                .send(
                    Request::get("https://localhost/1")
                        .body(Empty::new())
                        .unwrap(),
                )
                .await
                .expect_err("missing :status");
            assert!(matches!(
                err1,
                H3Error::Protocol {
                    code: frame::H3_MESSAGE_ERROR,
                    ..
                }
            ));
            assert!(!sr.is_closed(), "stream error must NOT close connection");

            let err2 = sr
                .send(
                    Request::get("https://localhost/2")
                        .body(Empty::new())
                        .unwrap(),
                )
                .await
                .expect_err("unexpected SETTINGS");
            assert!(matches!(
                err2,
                H3Error::Protocol {
                    code: frame::H3_FRAME_UNEXPECTED,
                    ..
                }
            ));
            assert!(
                sr.is_closed(),
                "connection error in read_head must close conn immediately"
            );

            let closed = tokio::time::timeout(Duration::from_secs(2), srv)
                .await
                .expect("srv timeout")
                .expect("join");
            assert_eq!(app_close_code(&closed), Some(frame::H3_FRAME_UNEXPECTED));
        }

        // Case C: connection-level error inside RecvBody::spawn closes conn immediately.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let (sr, driver) = handshake(c_conn, &ClientSpec::raw())
                .await
                .expect("handshake");
            tokio::spawn(driver);

            let srv = tokio::spawn(async move {
                let (mut send, _recv) = s_conn.accept_bi().await.expect("bi");
                let ok_head =
                    qpack::encode_fields(&[(b":status".to_vec(), b"200".to_vec())], false);
                let mut out = frame::frame(frame::HEADERS, &ok_head);
                out.extend_from_slice(&frame::frame(frame::SETTINGS, &[]));
                send.write_all(&out).await.expect("write");
                send.finish().expect("finish");
                s_conn.closed().await
            });

            let resp = sr
                .send(
                    Request::get("https://localhost/body")
                        .body(Empty::new())
                        .unwrap(),
                )
                .await
                .expect("head ok");
            let err = resp
                .into_body()
                .collect()
                .await
                .expect_err("SETTINGS in body must fail");
            assert!(matches!(
                err,
                H3Error::Protocol {
                    code: frame::H3_FRAME_UNEXPECTED,
                    ..
                }
            ));
            assert!(
                sr.is_closed(),
                "connection error in RecvBody must close conn immediately"
            );

            let closed = tokio::time::timeout(Duration::from_secs(2), srv)
                .await
                .expect("srv timeout")
                .expect("join");
            assert_eq!(app_close_code(&closed), Some(frame::H3_FRAME_UNEXPECTED));
        }

        // Case D: connection-level error inside ResponseReader::read closes conn immediately.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let (sr, driver) = handshake(c_conn, &ClientSpec::raw())
                .await
                .expect("handshake");
            tokio::spawn(driver);

            let srv = tokio::spawn(async move {
                let (mut send, _recv) = s_conn.accept_bi().await.expect("bi");
                let ok_head =
                    qpack::encode_fields(&[(b":status".to_vec(), b"200".to_vec())], false);
                let mut out = frame::frame(frame::HEADERS, &ok_head);
                out.extend_from_slice(&frame::frame(frame::SETTINGS, &[]));
                send.write_all(&out).await.expect("write");
                send.finish().expect("finish");
                s_conn.closed().await
            });

            let mut raw = sr.open_raw().await.expect("open_raw");
            let req_head = qpack::encode_fields(
                &[
                    (b":method".to_vec(), b"GET".to_vec()),
                    (b":scheme".to_vec(), b"https".to_vec()),
                    (b":authority".to_vec(), b"localhost".to_vec()),
                    (b":path".to_vec(), b"/raw".to_vec()),
                ],
                false,
            );
            raw.send
                .write_all(&frame::frame(frame::HEADERS, &req_head))
                .await
                .expect("write req");
            raw.send.finish().expect("finish req");

            let err = raw
                .recv
                .read(1024)
                .await
                .expect_err("SETTINGS in ResponseReader must fail");
            assert!(matches!(
                err,
                H3Error::Protocol {
                    code: frame::H3_FRAME_UNEXPECTED,
                    ..
                }
            ));
            assert!(
                sr.is_closed(),
                "connection error in ResponseReader must close conn immediately"
            );

            let closed = tokio::time::timeout(Duration::from_secs(2), srv)
                .await
                .expect("srv timeout")
                .expect("join");
            assert_eq!(app_close_code(&closed), Some(frame::H3_FRAME_UNEXPECTED));
        }
    }

    // --- 01_core_proto-12 ---

    async fn read_decoder_instruction(recv: &mut quinn::RecvStream) -> u8 {
        let mut b = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(2), recv.read_exact(&mut b))
            .await
            .expect("decoder stream instruction timeout")
            .expect("decoder stream read");
        b[0]
    }

    #[tokio::test]
    async fn qpack_stream_cancellation_emitted_on_stop_truncate_and_cancel() {
        // Client-side: RecvBody drop, ResponseReader truncation, and SendRequest::send cancellation.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let (sr, driver) = handshake(c_conn, &ClientSpec::firefox_like())
                .await
                .expect("handshake");
            tokio::spawn(driver);

            let mut cli_dec = accept_peer_uni_by_type(&s_conn, frame::STREAM_QPACK_DECODER).await;

            // 1. Drop RecvBody early while server holds stream open -> Stream Cancellation for stream 0 (0x40).
            let srv1 = tokio::spawn({
                let s_conn = s_conn.clone();
                async move {
                    let (mut send, _recv) = s_conn.accept_bi().await.expect("bi0");
                    let id = u64::from(send.id());
                    let ok_head =
                        qpack::encode_fields(&[(b":status".to_vec(), b"200".to_vec())], false);
                    let mut out = frame::frame(frame::HEADERS, &ok_head);
                    out.extend_from_slice(&frame::frame(frame::DATA, b"hello"));
                    send.write_all(&out).await.expect("write");
                    // Keep stream open until client stops it.
                    let _ = send.stopped().await;
                    id
                }
            });
            let resp = sr
                .send(
                    Request::get("https://localhost/drop")
                        .body(Empty::new())
                        .unwrap(),
                )
                .await
                .expect("resp");
            drop(resp);
            let id0 = srv1.await.expect("srv1");
            assert_eq!(
                read_decoder_instruction(&mut cli_dec).await,
                0x40 | id0 as u8
            );

            // 2. ResponseReader::read truncation -> Stream Cancellation for stream 4 (0x44).
            let srv2 = tokio::spawn({
                let s_conn = s_conn.clone();
                async move {
                    let (mut send, _recv) = s_conn.accept_bi().await.expect("bi1");
                    let id = u64::from(send.id());
                    let ok_head =
                        qpack::encode_fields(&[(b":status".to_vec(), b"200".to_vec())], false);
                    let mut out = frame::frame(frame::HEADERS, &ok_head);
                    out.extend_from_slice(&frame::frame(frame::DATA, &[b'x'; 64]));
                    send.write_all(&out).await.expect("write");
                    send.finish().expect("finish");
                    id
                }
            });
            let mut raw = sr.open_raw().await.expect("open_raw");
            let req_head = qpack::encode_fields(
                &[
                    (b":method".to_vec(), b"GET".to_vec()),
                    (b":scheme".to_vec(), b"https".to_vec()),
                    (b":authority".to_vec(), b"localhost".to_vec()),
                    (b":path".to_vec(), b"/trunc".to_vec()),
                ],
                false,
            );
            raw.send
                .write_all(&frame::frame(frame::HEADERS, &req_head))
                .await
                .expect("write");
            raw.send.finish().expect("finish");
            let raw_resp = raw.recv.read(4).await.expect("truncated ok");
            assert!(raw_resp.truncated);
            assert_eq!(raw_resp.body.len(), 4);
            let id1 = srv2.await.expect("srv2");
            assert_eq!(
                read_decoder_instruction(&mut cli_dec).await,
                0x40 | id1 as u8
            );

            // 3. SendRequest::send cancelled while awaiting read_head -> Stream Cancellation for stream 8 (0x48).
            let srv3 = tokio::spawn({
                let s_conn = s_conn.clone();
                async move {
                    let (send, _recv) = s_conn.accept_bi().await.expect("bi2");
                    let id = u64::from(send.id());
                    let _ = send.stopped().await;
                    id
                }
            });
            let timed_out = tokio::time::timeout(
                Duration::from_millis(50),
                sr.send(
                    Request::get("https://localhost/cancel")
                        .body(Empty::new())
                        .unwrap(),
                ),
            )
            .await;
            assert!(timed_out.is_err());
            let id2 = srv3.await.expect("srv3");
            assert_eq!(
                read_decoder_instruction(&mut cli_dec).await,
                0x40 | id2 as u8
            );
        }

        // Server-side: CONNECT 405 and malformed request emit Stream Cancellation on server decoder stream.
        {
            let (c_conn, s_conn) = quic_pair().await;
            let _sc = accept(s_conn, default_server_settings())
                .await
                .expect("accept");

            let mut srv_dec = accept_peer_uni_by_type(&c_conn, frame::STREAM_QPACK_DECODER).await;

            // 1. CONNECT request -> server stops recv and emits Stream Cancellation.
            let (mut s0, mut r0) = c_conn.open_bi().await.expect("bi0");
            let id0 = u64::from(s0.id());
            let connect_head = qpack::encode_fields(
                &[
                    (b":method".to_vec(), b"CONNECT".to_vec()),
                    (b":authority".to_vec(), b"localhost:443".to_vec()),
                ],
                false,
            );
            s0.write_all(&frame::frame(frame::HEADERS, &connect_head))
                .await
                .expect("write connect");
            let _ = r0.read_to_end(1024).await;
            assert_eq!(
                read_decoder_instruction(&mut srv_dec).await,
                0x40 | id0 as u8
            );

            // 2. Malformed request (missing :path) -> server stops recv and emits Stream Cancellation.
            let (mut s1, mut r1) = c_conn.open_bi().await.expect("bi1");
            let id1 = u64::from(s1.id());
            let bad_head = qpack::encode_fields(
                &[
                    (b":method".to_vec(), b"GET".to_vec()),
                    (b":scheme".to_vec(), b"https".to_vec()),
                    (b":authority".to_vec(), b"localhost".to_vec()),
                ],
                false,
            );
            s1.write_all(&frame::frame(frame::HEADERS, &bad_head))
                .await
                .expect("write bad");
            assert!(r1.read_to_end(1024).await.is_err());
            assert_eq!(
                read_decoder_instruction(&mut srv_dec).await,
                0x40 | id1 as u8
            );

            // 3. Extended CONNECT (RFC 9220 WebSocket) -> refused like CONNECT.
            let (mut s2, mut r2) = c_conn.open_bi().await.expect("bi2");
            let id2 = u64::from(s2.id());
            let ws_head = qpack::encode_fields(
                &[
                    (b":method".to_vec(), b"CONNECT".to_vec()),
                    (b":protocol".to_vec(), b"websocket".to_vec()),
                    (b":scheme".to_vec(), b"https".to_vec()),
                    (b":authority".to_vec(), b"localhost".to_vec()),
                    (b":path".to_vec(), b"/chat".to_vec()),
                ],
                false,
            );
            s2.write_all(&frame::frame(frame::HEADERS, &ws_head))
                .await
                .expect("write extended connect");
            let _ = r2.read_to_end(1024).await;
            assert_eq!(
                read_decoder_instruction(&mut srv_dec).await,
                0x40 | id2 as u8
            );
        }
    }
}

//! Public view of a client's captured TLS / HTTP-2 fingerprint.

/// A client's TLS ClientHello and HTTP/2 preface as captured on a MITM connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientFingerprint {
    /// Dedupe key: hash of the hello identity (no per-connection randomness) and the HTTP/2
    /// spec.
    pub id: String,
    /// The ClientHello TLS records as read from the client.
    pub raw_hello: Vec<u8>,
    /// FoxIO JA4 of the hello.
    pub ja4: String,
    /// The client's HTTP/2 connection start as JSON (`H2Spec`), when it spoke HTTP/2.
    pub h2_spec: Option<String>,
    /// Akamai HTTP/2 fingerprint string; empty without HTTP/2.
    pub akamai: String,
    /// The client's QUIC fingerprint, when it connected over QUIC.
    pub quic: Option<QuicFingerprint>,
}

/// A client's QUIC ClientHello and transport / HTTP/3 connection start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicFingerprint {
    /// The ClientHello handshake message (from CRYPTO frames).
    pub raw_hello: Vec<u8>,
    /// FoxIO JA4 (`q` prefix) of the hello.
    pub ja4: String,
    /// JSON `{"spec": QuicSpec, "h3": ClientSpec | null}`.
    pub spec: String,
}

use std::net::SocketAddr;
use std::time::Duration;

use super::h2tap::H2Spec;
use super::hello::HelloSpec;

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The QUIC hello of `fp`, if it was captured over QUIC.
fn quic_hello(fp: &ClientFingerprint) -> Option<HelloSpec> {
    HelloSpec::parse(&fp.quic.as_ref()?.raw_hello)
}

/// The fingerprint [`fingerprinted_h3_send`] presents for `fp`: `fp` itself when it has a QUIC
/// part, else the browser profile whose QUIC side matches its TCP hello; `None` when it falls
/// back to a plain rustls client.
pub fn h3_fingerprint(fp: &ClientFingerprint) -> Option<ClientFingerprint> {
    if quic_hello(fp).is_some() {
        return Some(fp.clone());
    }
    let tcp = HelloSpec::parse_records(&fp.raw_hello)?;
    let p = super::profiles::quic_profile_for_tcp(&tcp)?;
    super::profiles::profile_fingerprint(&p.profile.id)
}

/// The TCP hello and HTTP/2 start `fp` presents over TCP: its own, or for a QUIC-only client
/// those of the matching browser profile.
fn tcp_side(fp: &ClientFingerprint) -> Result<(HelloSpec, Option<H2Spec>), crate::ProxyError> {
    if fp.raw_hello.is_empty() {
        let quic = quic_hello(fp).ok_or_else(|| {
            crate::ProxyError::Tls("stored client hello does not parse".to_owned())
        })?;
        return super::profiles::tcp_for_quic(&quic).ok_or_else(|| {
            crate::ProxyError::Tls("no TCP fingerprint for this QUIC client".to_owned())
        });
    }
    let spec = HelloSpec::parse_records(&fp.raw_hello)
        .ok_or_else(|| crate::ProxyError::Tls("stored client hello does not parse".to_owned()))?;
    let h2 = fp
        .h2_spec
        .as_deref()
        .and_then(|s| serde_json::from_str::<H2Spec>(s).ok());
    Ok((spec, h2))
}

/// Runs a TLS handshake that mirrors `fp`'s ClientHello (BoringSSL), offering the client's own
/// ALPN list; returns the stream and the negotiated ALPN protocol. A QUIC-only `fp` uses the
/// TCP hello of its browser profile.
pub async fn connect_fingerprinted_tls(
    io: crate::BoxUpstreamIo,
    fp: &ClientFingerprint,
    host: &str,
    policy: &crate::UpstreamTlsPolicy,
) -> Result<(crate::BoxUpstreamIo, Option<Vec<u8>>), crate::ProxyError> {
    let (spec, _) = tcp_side(fp)?;
    let tls = super::tls::connect(io, &spec, host, &spec.alpn, policy).await?;
    let alpn = tls.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
    Ok((Box::new(tls), alpn))
}

/// [`connect_fingerprinted_tls`] offering only `http/1.1` (a WebSocket upgrade needs
/// HTTP/1.1); the hello is otherwise `fp`'s.
pub async fn connect_fingerprinted_tls_h1(
    io: crate::BoxUpstreamIo,
    fp: &ClientFingerprint,
    host: &str,
    policy: &crate::UpstreamTlsPolicy,
) -> Result<(crate::BoxUpstreamIo, Option<Vec<u8>>), crate::ProxyError> {
    let (spec, _) = tcp_side(fp)?;
    let tls = super::tls::connect(io, &spec, host, &[b"http/1.1".to_vec()], policy).await?;
    let alpn = tls.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
    Ok((Box::new(tls), alpn))
}

/// [`connect_fingerprinted_tls`] for an explicit HTTP/2 request: `fp`'s own ALPN list when it
/// offers `h2` (the hello stays identical), else only `h2`.
pub async fn connect_fingerprinted_tls_h2(
    io: crate::BoxUpstreamIo,
    fp: &ClientFingerprint,
    host: &str,
    policy: &crate::UpstreamTlsPolicy,
) -> Result<(crate::BoxUpstreamIo, Option<Vec<u8>>), crate::ProxyError> {
    let (spec, _) = tcp_side(fp)?;
    let h2_only = [b"h2".to_vec()];
    let alpn: &[Vec<u8>] = if spec.alpn.iter().any(|p| p == b"h2") {
        &spec.alpn
    } else {
        &h2_only
    };
    let tls = super::tls::connect(io, &spec, host, alpn, policy).await?;
    let alpn = tls.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
    Ok((Box::new(tls), alpn))
}

/// Sends `req` over HTTP/2 on `io` with `fp`'s HTTP/2 connection settings (Chrome's when it
/// has none) and reads at most `max_response` body bytes. Returns the response head, the body
/// and whether it was cut. HTTP/1 connection-specific headers, which HTTP/2 forbids, are
/// dropped.
pub async fn fingerprinted_h2_send(
    io: crate::BoxUpstreamIo,
    fp: &ClientFingerprint,
    mut req: http::Request<bytes::Bytes>,
    max_response: usize,
) -> Result<(http::response::Parts, Vec<u8>, bool), crate::ProxyError> {
    use http::header;
    use http_body_util::BodyExt as _;

    let headers = req.headers_mut();
    for name in [
        header::CONNECTION,
        header::HeaderName::from_static("keep-alive"),
        header::HeaderName::from_static("proxy-connection"),
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(name);
    }
    let te_trailers = headers
        .get_all(header::TE)
        .iter()
        .all(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"));
    if !te_trailers {
        headers.remove(header::TE);
    } else if headers.contains_key(header::TE) {
        headers.insert(header::TE, header::HeaderValue::from_static("trailers"));
    }

    let spec = if fp.raw_hello.is_empty() && fp.quic.is_some() {
        tcp_side(fp)?.1
    } else {
        fp.h2_spec
            .as_deref()
            .and_then(|s| serde_json::from_str::<H2Spec>(s).ok())
    }
    .unwrap_or_else(H2Spec::chrome);
    let (sender, conn) = spec
        .client_builder()
        .handshake::<_, bytes::Bytes>(io)
        .await
        .map_err(|e| crate::detect::map_h2_error(&e))?;
    let _driver = AbortOnDrop(tokio::spawn(conn));
    let req = req.map(crate::forward::full_body);
    let resp = super::h2client::send_request(sender.clone(), req)
        .await
        .map_err(|f| f.err);
    let result = async {
        let (parts, mut body) = resp?.into_parts();
        let wire_cap = if parts.headers.contains_key(http::header::CONTENT_ENCODING) {
            max_response.saturating_mul(4)
        } else {
            max_response
        };
        let mut data = Vec::new();
        let mut truncated = false;
        while let Some(frame) = body.frame().await {
            let Ok(chunk) = frame?.into_data() else {
                continue;
            };
            let room = wire_cap.saturating_sub(data.len());
            if chunk.len() > room {
                data.extend_from_slice(&chunk[..room]);
                truncated = true;
                break;
            }
            data.extend_from_slice(&chunk);
        }
        Ok((parts, data, truncated))
    }
    .await;
    drop(sender);
    result
}

/// Sends `req` over HTTP/3 to the first reachable of `addrs` with `fp`'s QUIC fingerprint: its
/// own QUIC capture, else the QUIC side of the profile matching its TCP hello, else a plain
/// (rustls) client, which is also what a `target` (`host:port`) needing a client certificate
/// gets. Reads at most `max_response` body bytes. Returns the response head, the body, whether
/// it was cut, and the QUIC JA4 presented (empty for the plain client). `socket` is what
/// [`crate::h3_socket`] gives for the target's upstream proxy.
#[allow(clippy::too_many_arguments)]
pub async fn fingerprinted_h3_send(
    fp: &ClientFingerprint,
    addrs: Vec<SocketAddr>,
    host: &str,
    target: &str,
    req: http::Request<bytes::Bytes>,
    max_response: usize,
    policy: &crate::UpstreamTlsPolicy,
    timeout: Duration,
    socket: Option<kage_quic::quic::SocketFactory>,
) -> Result<(http::response::Parts, Vec<u8>, bool, String), crate::ProxyError> {
    use http_body_util::BodyExt as _;
    use kage_quic::h3::ClientSpec;
    use kage_quic::quic;

    let mirror = match (fp.quic.as_ref(), quic_hello(fp)) {
        // The mirroring stack presents no client certificate.
        _ if policy.client_cert(target).is_some() => None,
        (Some(q), Some(hello)) => {
            let parsed: Option<(super::quicspec::QuicSpec, Option<ClientSpec>)> =
                serde_json::from_str::<serde_json::Value>(&q.spec)
                    .ok()
                    .and_then(|v| {
                        let spec = serde_json::from_value(v.get("spec")?.clone()).ok()?;
                        let h3 = v
                            .get("h3")
                            .and_then(|h| serde_json::from_value(h.clone()).ok());
                        Some((spec, h3))
                    });
            parsed.map(|(spec, h3)| {
                let h3 = h3.unwrap_or_else(|| super::profiles::h3_for_quic(&hello));
                (hello, spec, h3)
            })
        }
        _ => HelloSpec::parse_records(&fp.raw_hello).and_then(|tcp| {
            let (hello, spec) = super::profiles::quic_for_tcp(&tcp)?;
            let h3 = super::profiles::h3_for_quic(&hello);
            Some((hello, spec, h3))
        }),
    };
    let host_name = host.trim_matches(|c| c == '[' || c == ']');
    let (mut opts, h3_spec, ja4) = match mirror {
        Some((hello, spec, h3)) => {
            let ja4 = hello.ja4_quic();
            let m = super::quic::QuicMirror::new(hello, spec, std::sync::Arc::new(policy.clone()));
            let mut opts = quic::DialOptions::new(addrs, host_name, m.crypto, timeout);
            opts.transport = m.transport;
            opts.endpoint = m.endpoint;
            opts.dcid_len = m.dcid_len;
            (opts, h3, ja4)
        }
        None => (
            quic::DialOptions::new(
                addrs,
                host_name,
                crate::upstream::quic_crypto(policy, target)?,
                timeout,
            ),
            ClientSpec::raw(),
            String::new(),
        ),
    };
    opts.socket = socket;
    let exchange = async {
        let conn = quic::dial(opts)
            .await
            .map_err(|e| crate::ProxyError::UpstreamDial(format!("quic: {e}")))?;
        let (sender, driver) = kage_quic::h3::handshake(conn, &h3_spec)
            .await
            .map_err(|e| crate::ProxyError::UpstreamDial(format!("http/3: {e}")))?;
        let _driver = AbortOnDrop(tokio::spawn(driver));
        let resp = sender
            .send(req.map(http_body_util::Full::new))
            .await
            .map_err(|e| crate::ProxyError::UpstreamDial(format!("http/3: {e}")))?;
        let (parts, mut body) = resp.into_parts();
        let wire_cap = if parts.headers.contains_key(http::header::CONTENT_ENCODING) {
            max_response.saturating_mul(4)
        } else {
            max_response
        };
        let mut data = Vec::new();
        let mut truncated = false;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| crate::ProxyError::Other(e.to_string()))?;
            let Ok(chunk) = frame.into_data() else {
                continue;
            };
            let room = wire_cap.saturating_sub(data.len());
            if chunk.len() > room {
                data.extend_from_slice(&chunk[..room]);
                truncated = true;
                break;
            }
            data.extend_from_slice(&chunk);
        }
        Ok::<_, crate::ProxyError>((parts, data, truncated))
    };
    let (parts, data, truncated) = tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| crate::ProxyError::Other("context deadline exceeded".to_owned()))??;
    Ok((parts, data, truncated, ja4))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use tokio::net::{TcpListener, TcpStream};

    use super::{ClientFingerprint, fingerprinted_h2_send, h3_fingerprint};

    #[test]
    fn h3_fingerprint_names_what_quic_presents() {
        let chrome = crate::profile_fingerprint("chrome-158-windows").expect("embedded profile");
        assert_eq!(
            h3_fingerprint(&chrome).map(|f| f.id),
            Some(chrome.id.clone())
        );
        // A TCP-only capture presents the QUIC side of the browser profile it matches.
        let tcp_only = ClientFingerprint {
            id: "captured".into(),
            quic: None,
            ..chrome
        };
        let sent = h3_fingerprint(&tcp_only).expect("a chrome profile matches");
        assert!(sent.id.starts_with("profile:chrome-"), "{}", sent.id);
        assert!(sent.quic.is_some_and(|q| q.ja4.starts_with("q13")));
    }

    #[tokio::test]
    async fn fingerprinted_h2_send_drops_connection_specific_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut conn = http2::server::handshake(tcp).await.expect("h2 handshake");
            let (req, mut respond) = conn
                .accept()
                .await
                .expect("one request")
                .expect("request ok");
            let names: Vec<String> = req.headers().keys().map(|k| k.to_string()).collect();
            let resp = http::Response::builder()
                .status(200)
                .body(())
                .expect("resp");
            let mut send = respond.send_response(resp, false).expect("send response");
            send.send_data(Bytes::from_static(b"ok"), true)
                .expect("send data");
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                while conn.accept().await.is_some() {}
            })
            .await;
            names
        });

        let fp = ClientFingerprint {
            id: String::new(),
            raw_hello: vec![],
            ja4: String::new(),
            h2_spec: None,
            akamai: String::new(),
            quic: None,
        };
        let req = http::Request::builder()
            .method("GET")
            .uri(format!("http://{addr}/x"))
            .header("connection", "keep-alive")
            .header("keep-alive", "timeout=5")
            .header("te", "gzip")
            .header("upgrade", "h2c")
            .header("x-a", "1")
            .body(Bytes::new())
            .expect("request");
        let io = TcpStream::connect(addr).await.expect("connect");
        let (parts, body, truncated) = fingerprinted_h2_send(Box::new(io), &fp, req, 1024)
            .await
            .expect("h2 send");
        assert_eq!(parts.status, 200);
        assert_eq!(body, b"ok");
        assert!(!truncated);
        let names = server.await.expect("server");
        assert!(names.iter().any(|n| n == "x-a"), "{names:?}");
        for banned in ["connection", "keep-alive", "te", "upgrade"] {
            assert!(!names.iter().any(|n| n == banned), "{banned} in {names:?}");
        }
    }

    #[tokio::test]
    async fn fingerprinted_h2_send_aborts_driver_and_pipe_body_on_timeout() {
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let mut conn = http2::server::handshake(server_io)
                .await
                .expect("h2 server handshake");
            // Accept the request headers and intentionally hold the RecvStream without reading or
            // issuing WINDOW_UPDATE so the client's >65535-byte pipe_body parks in poll_capacity.
            let (_req, _respond) = conn
                .accept()
                .await
                .expect("one request")
                .expect("request ok");
            // Once the client times out and drops `fingerprinted_h2_send`, AbortOnDrop must abort
            // the driver task and close the underlying duplex so the server observes EOF promptly.
            tokio::time::timeout(Duration::from_secs(2), async {
                while let Some(res) = conn.accept().await {
                    if res.is_err() {
                        break;
                    }
                }
            })
            .await
        });

        let fp = ClientFingerprint {
            id: String::new(),
            raw_hello: vec![],
            ja4: String::new(),
            h2_spec: None,
            akamai: String::new(),
            quic: None,
        };
        let req = http::Request::builder()
            .method("POST")
            .uri("http://a.test/upload")
            .body(Bytes::from(vec![b'x'; 128 * 1024]))
            .expect("request");
        let timed_out = tokio::time::timeout(
            Duration::from_millis(100),
            fingerprinted_h2_send(Box::new(client_io), &fp, req, 1024),
        )
        .await;
        assert!(timed_out.is_err(), "expected timeout while stalled");
        server
            .await
            .expect("server join")
            .expect("driver/socket must close promptly on cancellation");
    }
}

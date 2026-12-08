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
}

/// Runs a TLS handshake that mirrors `fp`'s ClientHello (BoringSSL), offering the client's own
/// ALPN list; returns the stream and the negotiated ALPN protocol.
pub async fn connect_fingerprinted_tls(
    io: crate::BoxUpstreamIo,
    fp: &ClientFingerprint,
    host: &str,
    ssl_insecure: bool,
) -> Result<(crate::BoxUpstreamIo, Option<Vec<u8>>), crate::ProxyError> {
    let spec = super::hello::HelloSpec::parse_records(&fp.raw_hello)
        .ok_or_else(|| crate::ProxyError::Tls("stored client hello does not parse".to_owned()))?;
    let tls = super::tls::connect(io, &spec, host, &spec.alpn, ssl_insecure).await?;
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

    use super::h2tap::H2Spec;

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
    if headers
        .get(header::TE)
        .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"trailers"))
    {
        headers.remove(header::TE);
    }

    let spec = fp
        .h2_spec
        .as_deref()
        .and_then(|s| serde_json::from_str::<H2Spec>(s).ok())
        .unwrap_or_else(H2Spec::chrome);
    let (sender, conn) = spec
        .client_builder()
        .handshake::<_, bytes::Bytes>(io)
        .await
        .map_err(|e| crate::detect::map_h2_error(&e))?;
    let driver = tokio::spawn(conn);
    let req = req.map(crate::attacker::full_body);
    let resp = super::h2client::send_request(&sender, req).await;
    let result = async {
        let (parts, mut body) = resp?.into_parts();
        let mut data = Vec::new();
        let mut truncated = false;
        while let Some(frame) = body.frame().await {
            let Ok(chunk) = frame?.into_data() else {
                continue;
            };
            let room = max_response.saturating_sub(data.len());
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
    driver.abort();
    result
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use tokio::net::{TcpListener, TcpStream};

    use super::{ClientFingerprint, fingerprinted_h2_send};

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
            let resp = http::Response::builder().status(200).body(()).expect("resp");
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
}

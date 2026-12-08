//! Public view of a client's captured TLS / HTTP-2 fingerprint.

/// A client's TLS ClientHello and HTTP/2 preface as captured on a MITM connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientFingerprint {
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
/// and whether it was cut.
pub async fn fingerprinted_h2_send(
    io: crate::BoxUpstreamIo,
    fp: &ClientFingerprint,
    req: http::Request<bytes::Bytes>,
    max_response: usize,
) -> Result<(http::response::Parts, Vec<u8>, bool), crate::ProxyError> {
    use http_body_util::BodyExt as _;

    use super::h2tap::H2Spec;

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

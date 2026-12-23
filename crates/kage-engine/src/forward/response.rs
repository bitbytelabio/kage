//! Upstream response inspection and the client-facing response builders.

use http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode, Version};

use super::body::{
    HttpBody, SharedTrailers, declare_trailers, empty_body, full_body, full_body_with_trailers,
    stream_to_http_body_with_trailers, unsized_body,
};
use crate::addon::BodyStream;
use crate::detect::body_allowed_for_status;
use crate::flow::{Flow, FlowDoneGuard, FlowResponse, Headers};

pub(super) fn is_upstream_close<B>(resp: &Response<B>) -> bool {
    let has_close = resp
        .headers()
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        });
    if has_close {
        return true;
    }
    if resp.version() == Version::HTTP_10 {
        let has_keep_alive = resp
            .headers()
            .get_all(http::header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| {
                v.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("keep-alive"))
            });
        return !has_keep_alive;
    }
    false
}

/// Removes `"close"` from the `Connection` response header (deleting the header if no other
/// tokens remain).
pub(super) fn strip_connection_close_header(headers: &mut Headers) {
    let vals: Vec<Vec<u8>> = headers.values("Connection").to_vec();
    if vals.is_empty() {
        return;
    }
    let mut kept = Vec::new();
    for raw in vals {
        let s = String::from_utf8_lossy(&raw);
        let rest: Vec<&str> = s
            .split(',')
            .map(str::trim)
            .filter(|tok| !tok.is_empty() && !tok.eq_ignore_ascii_case("close"))
            .collect();
        if !rest.is_empty() {
            kept.push(rest.join(", ").into_bytes());
        }
    }
    headers.del("Connection");
    for v in kept {
        headers.add("Connection", v);
    }
}

/// Builds the client-facing HTTP response with `Content-Type` sniffing and canonical headers.
pub(crate) fn build_client_response(
    req_method: &str,
    mut resp: FlowResponse,
    stream: Option<BodyStream>,
    stream_trailers: Option<SharedTrailers>,
    done_guard: Option<FlowDoneGuard>,
    client_version: Version,
) -> Response<HttpBody> {
    let is_head = req_method.eq_ignore_ascii_case("HEAD");
    let status =
        StatusCode::from_u16(resp.status_code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

    let multiplexed = matches!(client_version, Version::HTTP_2 | Version::HTTP_3);
    if resp.close && !multiplexed {
        resp.header.set("Connection", b"close".to_vec());
    }

    let body: HttpBody = if let Some(s) = stream {
        // Streaming response (SSE or >= 5 MiB): drop Transfer-Encoding (let hyper frame it) and
        // drop Content-Length so stream modifiers / SSE never mismatch or collide with TE.
        resp.header.del("Transfer-Encoding");
        resp.header.del("Content-Length");
        stream_to_http_body_with_trailers(s, stream_trailers, done_guard)
    } else {
        let bytes = resp.body.take().unwrap_or_default();
        let buffered_trailers: Option<HeaderMap> = resp
            .trailers
            .as_ref()
            .filter(|t| !t.is_empty())
            .map(Headers::to_http_headers);
        // Content-Type sniffing:
        // when upstream response has none of Content-Type, Content-Encoding, Transfer-Encoding
        // and a body is written, sniff via `kage_mime::sniff_content_type`.
        if !is_head
            && body_allowed_for_status(resp.status_code)
            && !bytes.is_empty()
            && !resp.header.has("Content-Type")
            && !resp.header.has("Content-Encoding")
            && !resp.header.has("Transfer-Encoding")
        {
            let sniffed = kage_mime::sniff_content_type(&bytes);
            resp.header.set("Content-Type", sniffed.as_bytes().to_vec());
        }
        if is_head || !body_allowed_for_status(resp.status_code) {
            if (100..200).contains(&resp.status_code) || resp.status_code == 204 {
                resp.header.del("Content-Length");
                resp.header.del("Transfer-Encoding");
            }
            empty_body()
        } else if buffered_trailers.is_some() {
            // Preserve HTTP/2 and chunked HTTP/1.1 trailers (e.g. gRPC grpc-status).
            // Drop Content-Length on HTTP/1.1 so hyper uses chunked encoding for trailers.
            resp.header.del("Transfer-Encoding");
            let body_len = bytes.len();
            let body = full_body_with_trailers(bytes, buffered_trailers);
            if multiplexed {
                if resp.header.has("Content-Length") {
                    let typed = resp
                        .keep_length
                        .then(|| resp.header.values("Content-Length").first())
                        .flatten()
                        .and_then(|v| String::from_utf8_lossy(v).trim().parse::<u64>().ok());
                    match typed {
                        Some(n) => {
                            resp.header
                                .set("Content-Length", n.to_string().into_bytes());
                            unsized_body(body)
                        }
                        None => {
                            resp.header
                                .set("Content-Length", body_len.to_string().into_bytes());
                            body
                        }
                    }
                } else {
                    body
                }
            } else {
                resp.header.del("Content-Length");
                unsized_body(body)
            }
        } else {
            // Recompute Content-Length from actual buffered body (e.g. after rewrites), unless
            // an Intercept edit kept the one it typed: then the body goes out unsized, so
            // hyper frames it by that length instead of replacing it with the byte count.
            resp.header.del("Transfer-Encoding");
            let typed = resp
                .keep_length
                .then(|| resp.header.values("Content-Length").first())
                .flatten()
                .and_then(|v| String::from_utf8_lossy(v).trim().parse::<u64>().ok());
            match typed {
                Some(n) => {
                    resp.header
                        .set("Content-Length", n.to_string().into_bytes());
                    unsized_body(full_body(bytes))
                }
                None => {
                    resp.header
                        .set("Content-Length", bytes.len().to_string().into_bytes());
                    full_body(bytes)
                }
            }
        }
    };

    let mut out = Response::builder()
        .status(status)
        .body(body)
        .unwrap_or_else(|_| empty_response(StatusCode::BAD_GATEWAY));

    let out_headers = out.headers_mut();
    for (k, vs) in resp.header.iter() {
        if multiplexed
            && (k.eq_ignore_ascii_case("Connection")
                || k.eq_ignore_ascii_case("Keep-Alive")
                || k.eq_ignore_ascii_case("Proxy-Connection")
                || k.eq_ignore_ascii_case("TE")
                || k.eq_ignore_ascii_case("Transfer-Encoding")
                || k.eq_ignore_ascii_case("Upgrade"))
        {
            continue;
        }
        if let Ok(name) = HeaderName::from_bytes(k.as_bytes()) {
            for v in vs {
                if let Ok(val) = HeaderValue::from_bytes(v) {
                    out_headers.append(name.clone(), val);
                }
            }
        }
    }

    // HTTP/1.1 chunked trailers: hyper writes only the fields `Trailer` declares.
    if !multiplexed
        && !is_head
        && body_allowed_for_status(resp.status_code)
        && let Some(t) = resp.trailers.as_ref().filter(|t| !t.is_empty())
    {
        declare_trailers(out_headers, t.iter().map(|(k, _)| k));
    }

    out
}

/// The header fields the client of `flow` gets with its response as it stands: what
/// `build_client_response` sends. `None` without a response.
pub fn client_response_headers(flow: &Flow) -> Option<HeaderMap> {
    let mut resp = flow.response.clone()?;
    let stream: Option<BodyStream> = flow.stream.then(|| {
        resp.body = None;
        Box::pin(futures_util::stream::empty()) as BodyStream
    });
    let client_version = match flow.request.raw.proto.as_str() {
        "HTTP/2.0" => Version::HTTP_2,
        "HTTP/3" => Version::HTTP_3,
        "HTTP/1.0" => Version::HTTP_10,
        _ => Version::HTTP_11,
    };
    let (mut parts, _) = build_client_response(
        &flow.request.method,
        resp,
        stream,
        None,
        None,
        client_version,
    )
    .into_parts();
    if flow.stream && client_version == Version::HTTP_11 {
        // hyper frames it.
        parts.headers.insert(
            http::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    Some(parts.headers)
}

pub(crate) fn empty_response(status: StatusCode) -> Response<HttpBody> {
    Response::builder()
        .status(status)
        .body(empty_body())
        // INFALLIBLE: valid status code with empty headers and empty body.
        .expect("empty response")
}

/// The 407 response sent when proxy authentication fails.
pub(crate) fn proxy_auth_required_response() -> Response<HttpBody> {
    Response::builder()
        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(http::header::PROXY_AUTHENTICATE, "Basic realm=\"proxy\"")
        .body(full_body("\n"))
        // INFALLIBLE: static status and ASCII headers.
        .expect("407 response")
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// Serves `resp` over one HTTP/1.1 keep-alive connection to the pipelined `requests`; the
    /// raw bytes the client received.
    fn serve(resp: FlowResponse, requests: &str) -> String {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            let (mut client, srv) = tokio::io::duplex(1 << 16);
            let server = tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let resp = resp.clone();
                    async move {
                        Ok::<_, Infallible>(build_client_response(
                            req.method().as_str(),
                            resp,
                            None,
                            None,
                            None,
                            Version::HTTP_11,
                        ))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(srv), svc)
                    .await;
            });
            client.write_all(requests.as_bytes()).await.expect("write");
            // The connection stays open (a half-close ends hyper's responses early): read
            // until it goes quiet.
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(Ok(n)) =
                tokio::time::timeout(std::time::Duration::from_millis(300), client.read(&mut buf))
                    .await
            {
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            server.abort();
            String::from_utf8(out).expect("utf-8")
        })
    }

    const TWO_GETS: &str = "GET /a HTTP/1.1\r\nHost: t\r\n\r\nGET /b HTTP/1.1\r\nHost: t\r\n\r\n";

    fn typed(length: &str, body: &str) -> FlowResponse {
        let mut h = Headers::new();
        h.set("Content-Length", length.as_bytes().to_vec());
        h.set("Content-Type", b"text/plain".to_vec());
        let mut resp = FlowResponse::with_body(200, h, body.as_bytes().to_vec());
        resp.keep_length = true;
        resp
    }

    #[test]
    fn keep_length_response_frames_by_typed_content_length() {
        let out = serve(typed("3", "abcdef"), TWO_GETS);
        assert_eq!(out.matches("HTTP/1.1 200").count(), 2, "{out}");
        assert_eq!(out.matches("content-length: 3\r\n").count(), 2, "{out}");
        assert!(out.contains("\r\n\r\nabcHTTP/1.1 200"), "{out}");
        assert!(out.ends_with("\r\n\r\nabc"), "{out}");
    }

    #[test]
    fn keep_length_unparsable_content_length_is_recomputed() {
        let out = serve(typed("abc", "abcdef"), "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        assert!(out.contains("content-length: 6\r\n"), "{out}");
        assert!(out.ends_with("\r\n\r\nabcdef"), "{out}");
    }

    #[test]
    fn buffered_trailers_reach_http1_client_chunked() {
        let mut resp = FlowResponse::with_body(200, Headers::new(), b"hello".to_vec());
        let mut t = Headers::new();
        t.set("x-checksum", b"1".to_vec());
        resp.trailers = Some(t);
        let out = serve(resp, "GET / HTTP/1.1\r\nHost: t\r\nTE: trailers\r\n\r\n");
        assert!(out.contains("transfer-encoding: chunked\r\n"), "{out}");
        assert!(out.contains("trailer: x-checksum\r\n"), "{out}");
        assert!(!out.contains("content-length"), "{out}");
        assert!(out.ends_with("0\r\nx-checksum: 1\r\n\r\n"), "{out}");
    }

    #[test]
    fn multiplexed_trailers_recompute_stale_content_length_and_honor_keep_length() {
        use hyper::body::Body as _;

        let make_resp = |cl: Option<&str>, keep_length: bool, body: &[u8]| {
            let mut h = Headers::new();
            if let Some(cl) = cl {
                h.set("Content-Length", cl.as_bytes().to_vec());
            }
            let mut resp = FlowResponse::with_body(200, h, body.to_vec());
            let mut t = Headers::new();
            t.set("grpc-status", b"0".to_vec());
            resp.trailers = Some(t);
            resp.keep_length = keep_length;
            resp
        };

        for ver in [Version::HTTP_2, Version::HTTP_3] {
            // Addon mutated body length without removing Content-Length -> updated to actual len.
            let out = build_client_response(
                "POST",
                make_resp(Some("5"), false, b"hello world"),
                None,
                None,
                None,
                ver,
            );
            assert_eq!(out.headers()[http::header::CONTENT_LENGTH], "11");
            assert_eq!(out.body().size_hint().exact(), Some(11));

            // Response without Content-Length (e.g. standard gRPC) stays without Content-Length.
            let out = build_client_response(
                "POST",
                make_resp(None, false, b"hello"),
                None,
                None,
                None,
                ver,
            );
            assert!(out.headers().get(http::header::CONTENT_LENGTH).is_none());

            // Explicit keep_length keeps typed Content-Length and sends body unsized.
            let out = build_client_response(
                "POST",
                make_resp(Some("3"), true, b"abcdef"),
                None,
                None,
                None,
                ver,
            );
            assert_eq!(out.headers()[http::header::CONTENT_LENGTH], "3");
            assert_eq!(out.body().size_hint().exact(), None);

            // Unparsable keep_length falls back to recomputed body length.
            let out = build_client_response(
                "POST",
                make_resp(Some("abc"), true, b"abcdef"),
                None,
                None,
                None,
                ver,
            );
            assert_eq!(out.headers()[http::header::CONTENT_LENGTH], "6");
        }
    }
}

//! Upstream response inspection and the client-facing response builders.

use http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode, Version};

use super::body::{
    HttpBody, SharedTrailers, empty_body, full_body, full_body_with_trailers,
    stream_to_http_body_with_trailers,
};
use crate::addon::BodyStream;
use crate::detect::{body_allowed_for_status, detect_content_type};
use crate::flow::{FlowDoneGuard, FlowResponse, Headers};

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

/// Builds the client-facing HTTP response with WHATWG `Content-Type` sniffing and canonical headers.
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
        // and a body is written, sniff via WHATWG DetectContentType.
        if !is_head
            && body_allowed_for_status(resp.status_code)
            && !bytes.is_empty()
            && !resp.header.has("Content-Type")
            && !resp.header.has("Content-Encoding")
            && !resp.header.has("Transfer-Encoding")
        {
            let sniffed = detect_content_type(&bytes[..bytes.len().min(512)]);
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
            if !multiplexed {
                resp.header.del("Content-Length");
            }
            full_body_with_trailers(bytes, buffered_trailers)
        } else {
            // Recompute Content-Length from actual buffered body (e.g. after rewrites), unless
            // an Intercept edit kept the one it typed.
            resp.header.del("Transfer-Encoding");
            if !(resp.keep_length && resp.header.has("Content-Length")) {
                resp.header
                    .set("Content-Length", bytes.len().to_string().into_bytes());
            }
            full_body(bytes)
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

    out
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

//! gRPC, gRPC-Web and Connect calls over an [`http::Connection`](crate::http::Connection).

pub mod frame;
pub mod reflection;
pub mod schema;
pub mod view;

use std::str::FromStr;
use std::time::Duration;

use percent_encoding::percent_decode_str;

use crate::http::{Connection, HttpRequest, Version};

/// Response bodies are cut at this size.
pub const MAX_CALL_BODY: usize = 16 << 20;

/// Wire protocol of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wire {
    /// `application/grpc` over HTTP/2.
    Grpc,
    /// `application/grpc-web+proto` over HTTP/1.1, trailers in the body.
    GrpcWeb,
    /// Base64 `application/grpc-web-text` over HTTP/1.1.
    GrpcWebText,
    /// Connect unary `application/proto` over HTTP/1.1.
    Connect,
}

impl Wire {
    /// Name used by the CLI and the tools.
    pub fn name(self) -> &'static str {
        match self {
            Self::Grpc => "grpc",
            Self::GrpcWeb => "grpc-web",
            Self::GrpcWebText => "grpc-web-text",
            Self::Connect => "connect",
        }
    }

    /// HTTP version the wire runs over.
    pub fn http_version(self) -> Version {
        match self {
            Self::Grpc => Version::Http2,
            _ => Version::Http1,
        }
    }
}

impl FromStr for Wire {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "grpc" => Ok(Self::Grpc),
            "grpc-web" => Ok(Self::GrpcWeb),
            "grpc-web-text" => Ok(Self::GrpcWebText),
            "connect" => Ok(Self::Connect),
            other => Err(format!(
                "unknown transport {other} (grpc, grpc-web, grpc-web-text, connect)"
            )),
        }
    }
}

/// Outcome of one call, with the exact HTTP exchange for recording.
#[derive(Debug, Clone, Default)]
pub struct CallResult {
    pub http_status: u16,
    pub grpc_status: Option<i32>,
    pub grpc_message: String,
    pub headers: Vec<(String, String)>,
    /// HTTP/2 trailers or the gRPC-Web trailer frame.
    pub trailers: Vec<(String, String)>,
    /// Response messages (protobuf bytes).
    pub messages: Vec<Vec<u8>>,
    pub request: HttpRequest,
    pub response_body: Vec<u8>,
    pub truncated: bool,
    /// Why the body could not be split into messages (e.g. an HTML error page).
    pub decode_error: Option<String>,
}

/// A call made from JSON: the exact exchange and its JSON view.
#[derive(Debug, Clone)]
pub struct JsonCall {
    pub result: CallResult,
    /// `{path, transport, http_status, grpc_status, grpc_status_name, grpc_message, headers,
    /// trailers, messages, decode_error, duration_ms}`.
    pub view: serde_json::Value,
}

/// Calls `path` with the JSON `request` (an array sends one message per element), encoded and
/// decoded with the method's types from `pool`, or schema-less (JSON keyed by field number)
/// without one.
#[allow(clippy::too_many_arguments)]
pub async fn call_json(
    conn: &mut Connection,
    endpoint: &str,
    wire: Wire,
    path: &str,
    metadata: &[(String, String)],
    timeout: Duration,
    pool: Option<&schema::DescriptorPool>,
    request: &serde_json::Value,
    compression: frame::Compression,
) -> Result<JsonCall, String> {
    let path = normalize_path(path)?;
    let items: Vec<&serde_json::Value> = match request {
        serde_json::Value::Array(v) => v.iter().collect(),
        other => vec![other],
    };
    let types = match pool {
        Some(p) => {
            let m = schema::method(p, &path)?;
            Some((
                p,
                m.input().full_name().to_owned(),
                m.output().full_name().to_owned(),
            ))
        }
        None => None,
    };
    let mut messages = Vec::with_capacity(items.len());
    for item in items {
        messages.push(match &types {
            Some((p, input, _)) => schema::encode_json(p, input, item)?,
            None => kage_hook::protobuf::encode(item)?,
        });
    }
    let started = std::time::Instant::now();
    let res = call(
        conn,
        endpoint,
        wire,
        &path,
        metadata,
        &messages,
        timeout,
        compression,
    )
    .await?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let typed = types.as_ref().map(|(p, _, output)| (*p, output.as_str()));
    let decoded: Vec<serde_json::Value> = res
        .messages
        .iter()
        .map(|m| schema::message_json(typed, m))
        .collect();
    let view = serde_json::json!({
        "path": path,
        "transport": wire.name(),
        "http_status": res.http_status,
        "grpc_status": res.grpc_status,
        "grpc_status_name": res.grpc_status.map(status_name),
        "grpc_message": res.grpc_message,
        "headers": res.headers,
        "trailers": res.trailers,
        "messages": decoded,
        "decode_error": res.decode_error,
        "duration_ms": duration_ms,
    });
    Ok(JsonCall { result: res, view })
}

/// Decodes a captured body: gRPC frames (data and gRPC-Web trailers) when they cover the whole
/// input, else one bare message. `typed` is a schema and message type for a typed decode;
/// `encoding` is the body's `grpc-encoding`, for compressed frames.
pub fn decode_body(
    raw: &[u8],
    bare: bool,
    typed: Option<(&schema::DescriptorPool, &str)>,
    encoding: Option<&str>,
) -> Result<serde_json::Value, String> {
    use serde_json::json;
    let framed = !bare && frame::is_framed(raw);
    let (messages, trailer_pairs) = if framed {
        frame::decode_frames(raw, encoding)?
    } else {
        (vec![raw.to_vec()], Vec::new())
    };
    let decoded: Vec<serde_json::Value> = messages
        .iter()
        .map(|m| schema::message_json(typed, m))
        .collect();
    let mut out = json!({ "framed": framed, "messages": decoded });
    if !trailer_pairs.is_empty() {
        let trailers: std::collections::BTreeMap<String, String> =
            trailer_pairs.into_iter().collect();
        if let Some(code) = trailers
            .get("grpc-status")
            .and_then(|s| s.trim().parse::<i32>().ok())
        {
            out["grpc_status"] = json!(code);
            out["grpc_status_name"] = json!(status_name(code));
        }
        out["trailers"] = json!(trailers);
    }
    Ok(out)
}

/// Name of a gRPC status code.
pub fn status_name(code: i32) -> &'static str {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "UNKNOWN",
    }
}

/// gRPC status code of a Connect error code string (`canceled`, `invalid_argument`, ...).
pub fn connect_code(name: &str) -> Option<i32> {
    if name == "canceled" {
        return Some(1);
    }
    (1..=16).find(|&c| status_name(c).eq_ignore_ascii_case(name))
}

/// gRPC code inferred from the HTTP status when `grpc-status` is absent.
fn code_from_http(status: u16) -> i32 {
    match status {
        400 => 13,
        401 => 16,
        403 => 7,
        404 => 12,
        429 | 502..=504 => 14,
        _ => 2,
    }
}

/// `/pkg.Svc/Method` from `pkg.Svc/Method` or `/pkg.Svc/Method`.
pub fn normalize_path(path: &str) -> Result<String, String> {
    let p = path.trim().trim_start_matches('/');
    match p.split_once('/') {
        Some((svc, m)) if !svc.is_empty() && !m.is_empty() && !m.contains('/') => {
            Ok(format!("/{p}"))
        }
        _ => Err(format!("method {path} must look like pkg.Service/Method")),
    }
}

const FORBIDDEN_METADATA: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
];

fn header(k: &str, v: impl Into<String>) -> (String, String) {
    (k.to_owned(), v.into())
}

/// Calls `path` with `messages` (protobuf bytes), compressed with `compression`, and collects
/// the response; compressed replies decode whatever their coding.
#[allow(clippy::too_many_arguments)]
pub async fn call(
    conn: &mut Connection,
    base_url: &str,
    wire: Wire,
    path: &str,
    metadata: &[(String, String)],
    messages: &[Vec<u8>],
    timeout: Duration,
    compression: frame::Compression,
) -> Result<CallResult, String> {
    let compressed = compression != frame::Compression::Identity;
    let path = normalize_path(path)?;
    for (k, _) in metadata {
        let lower = k.to_ascii_lowercase();
        if lower.starts_with(':') || FORBIDDEN_METADATA.contains(&lower.as_str()) {
            return Err(format!("metadata header {k} is not allowed"));
        }
    }
    let secs = timeout.as_secs().clamp(1, 99_999_999);
    let (mut headers, body) = match wire {
        Wire::Grpc => (
            vec![
                header("content-type", "application/grpc"),
                header("te", "trailers"),
                header("grpc-timeout", format!("{secs}S")),
            ],
            frame::encode_frames_with(messages, compression)?,
        ),
        Wire::GrpcWeb => (
            vec![
                header("content-type", "application/grpc-web+proto"),
                header("accept", "application/grpc-web+proto"),
                header("x-grpc-web", "1"),
            ],
            frame::encode_frames_with(messages, compression)?,
        ),
        Wire::GrpcWebText => (
            vec![
                header("content-type", "application/grpc-web-text"),
                header("accept", "application/grpc-web-text"),
                header("x-grpc-web", "1"),
            ],
            frame::text_encode(&frame::encode_frames_with(messages, compression)?).into_bytes(),
        ),
        Wire::Connect => {
            if messages.len() > 1 {
                return Err("connect transport supports unary calls only".into());
            }
            let mut h = vec![
                header("content-type", "application/proto"),
                header("connect-protocol-version", "1"),
                header("connect-timeout-ms", (secs * 1000).to_string()),
                header("accept-encoding", "gzip, deflate, zstd"),
            ];
            let msg = messages.first().cloned().unwrap_or_default();
            let body = if compressed {
                h.push(header("content-encoding", compression.name()));
                compression.compress(&msg)?
            } else {
                msg
            };
            (h, body)
        }
    };
    if wire != Wire::Connect {
        headers.push(header("grpc-accept-encoding", frame::ACCEPT_ENCODING));
        if compressed {
            headers.push(header("grpc-encoding", compression.name()));
        }
    }
    // Avoid duplicating protocol-owned headers when caller metadata specifies them.
    for (k, v) in metadata {
        headers.retain(|(existing, _)| {
            !(existing.eq_ignore_ascii_case(k)
                && matches!(
                    existing.as_str(),
                    "content-type"
                        | "accept"
                        | "grpc-timeout"
                        | "x-grpc-web"
                        | "connect-protocol-version"
                        | "connect-timeout-ms"
                        | "grpc-accept-encoding"
                        | "grpc-encoding"
                ))
        });
        headers.push((k.clone(), v.clone()));
    }
    let request = HttpRequest {
        method: "POST".into(),
        url: format!("{}{path}", base_url.trim_end_matches('/')),
        headers,
        body,
    };
    let resp = tokio::time::timeout(timeout, conn.send(request.clone(), MAX_CALL_BODY))
        .await
        .map_err(|_| "gRPC call timed out".to_owned())??;
    let body = resp.body;
    let mut out = CallResult {
        http_status: resp.status,
        headers: resp.headers,
        trailers: resp.trailers,
        request,
        truncated: resp.truncated,
        ..CallResult::default()
    };
    let content_type = first(&out.headers, "content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    match wire {
        Wire::Connect => {
            let coding = first(&out.headers, "content-encoding")
                .and_then(frame::Compression::parse)
                .filter(|c| *c != frame::Compression::Identity);
            let plain = match coding {
                Some(c) => match c.decompress(&body, MAX_CALL_BODY) {
                    Ok(p) => p,
                    Err(e) => {
                        out.decode_error = Some(e);
                        Vec::new()
                    }
                },
                None => body.clone(),
            };
            if resp.status == 200 {
                out.grpc_status = Some(0);
                if out.decode_error.is_none() {
                    out.messages.push(plain);
                }
            } else {
                let err: Option<serde_json::Value> = serde_json::from_slice(&plain).ok();
                let code = err
                    .as_ref()
                    .and_then(|e| e.get("code"))
                    .and_then(|c| c.as_str())
                    .and_then(connect_code);
                out.grpc_status = Some(code.unwrap_or_else(|| code_from_http(out.http_status)));
                out.grpc_message = err
                    .as_ref()
                    .and_then(|e| e.get("message"))
                    .and_then(|m| m.as_str())
                    .unwrap_or_default()
                    .to_owned();
            }
        }
        _ => {
            let grpc_body = content_type.starts_with("application/grpc");
            let raw = if wire == Wire::GrpcWebText
                && content_type.starts_with("application/grpc-web-text")
            {
                frame::text_decode(&body)
            } else {
                Ok(body.clone())
            };
            let encoding = first(&out.headers, "grpc-encoding");
            let decoded = raw.and_then(|b| {
                if out.truncated {
                    frame::decode_frames_partial(&b, encoding)
                } else {
                    frame::decode_frames(&b, encoding)
                }
            });
            match decoded {
                Ok((msgs, trailer_frame)) => {
                    out.messages = msgs;
                    out.trailers.extend(trailer_frame);
                }
                Err(e) if grpc_body || !body.is_empty() => out.decode_error = Some(e),
                Err(_) => {}
            }
            let status = first(&out.trailers, "grpc-status")
                .map(|v| (v, first(&out.trailers, "grpc-message")))
                .or_else(|| {
                    first(&out.headers, "grpc-status")
                        .map(|v| (v, first(&out.headers, "grpc-message")))
                });
            match status {
                Some((code, msg)) => {
                    out.grpc_status = code.trim().parse().ok();
                    out.grpc_message = msg
                        .map(|m| percent_decode_str(m).decode_utf8_lossy().into_owned())
                        .unwrap_or_default();
                }
                None => {
                    out.grpc_status = Some(code_from_http(out.http_status));
                    if out.http_status == 200 {
                        out.grpc_message = "missing grpc-status".into();
                    }
                }
            }
        }
    }
    out.response_body = body;
    Ok(out)
}

/// First value of header `name` (lowercase) in `pairs`.
pub fn first<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_names() {
        assert_eq!(status_name(0), "OK");
        assert_eq!(status_name(12), "UNIMPLEMENTED");
        assert_eq!(status_name(16), "UNAUTHENTICATED");
        assert_eq!(status_name(99), "UNKNOWN");
        assert_eq!(connect_code("canceled"), Some(1));
        assert_eq!(connect_code("permission_denied"), Some(7));
        assert_eq!(code_from_http(404), 12);
    }

    #[test]
    fn paths() {
        assert_eq!(normalize_path("pkg.Svc/M").unwrap(), "/pkg.Svc/M");
        assert_eq!(normalize_path("/pkg.Svc/M").unwrap(), "/pkg.Svc/M");
        assert!(normalize_path("pkg.Svc").is_err());
        assert_eq!("grpc-web".parse::<Wire>().unwrap(), Wire::GrpcWeb);
    }
}

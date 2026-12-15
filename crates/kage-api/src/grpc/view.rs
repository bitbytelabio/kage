//! Decoded renderings of recorded gRPC, protobuf and msgpack bodies, for a history viewer.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use super::frame;
use super::schema::{self, DescriptorPool};

/// A decoded rendering of a gRPC, protobuf or msgpack body: `(view name, text)`. `None` when
/// the content type `ct` has no view (see [`has_structured_view`]) or the body does not decode.
///
/// `complete` says `data` is the whole body; only gRPC frames decode from a truncated window.
/// `schema` is the pool and message type of a typed protobuf decode; `encoding` the gRPC
/// message coding (see [`message_encoding`]).
pub fn structured_view(
    ct: &str,
    data: &[u8],
    complete: bool,
    schema: Option<(&DescriptorPool, &str)>,
    encoding: Option<&str>,
) -> Option<(&'static str, String)> {
    let mime = mime_of(ct);
    if mime.starts_with("application/grpc") {
        let framed = if mime == "application/grpc-web-text" {
            frame::text_decode(data).ok()?
        } else {
            data.to_vec()
        };
        let (msgs, trailers) = frame::decode_frames_partial(&framed, encoding).ok()?;
        if msgs.is_empty() && trailers.is_empty() {
            return None;
        }
        let mut out = String::new();
        for (i, m) in msgs.iter().enumerate() {
            let v = proto_json(schema, m)?;
            let _ = writeln!(out, "// message {i}\n{}", pretty(&v));
        }
        if !trailers.is_empty() {
            out.push_str("// trailers\n");
            for (k, v) in &trailers {
                let _ = writeln!(out, "{k}: {v}");
            }
        }
        return Some(("grpc", out));
    }
    if !complete || data.is_empty() {
        return None;
    }
    let node = kage_mime::lookup(ct);
    if node.is_some_and(|m| m.is(kage_mime::APPLICATION_X_PROTOBUF)) {
        Some(("protobuf", pretty(&proto_json(schema, data)?)))
    } else if node.is_some_and(|m| m.is(kage_mime::APPLICATION_MSGPACK)) {
        let mut rd = data;
        let v = rmpv::decode::read_value(&mut rd).ok()?;
        rd.is_empty().then(|| ("msgpack", pretty(&msgpack_json(v))))
    } else {
        None
    }
}

/// Whether `ct` is a content type [`structured_view`] renders.
pub fn has_structured_view(ct: &str) -> bool {
    let mime = mime_of(ct);
    mime.starts_with("application/grpc")
        || kage_mime::lookup(ct).is_some_and(|m| {
            m.is(kage_mime::APPLICATION_X_PROTOBUF) || m.is(kage_mime::APPLICATION_MSGPACK)
        })
}

/// The message coding of a gRPC (`grpc-encoding`) or Connect (`connect-content-encoding`)
/// body, from its side's raw header block `head`.
pub fn message_encoding(head: &str, ct: &str) -> Option<String> {
    let mime = ct.trim_start().to_ascii_lowercase();
    if mime.starts_with("application/grpc") {
        head_header(head, "grpc-encoding")
    } else if mime.starts_with("application/connect") {
        head_header(head, "connect-content-encoding")
    } else {
        None
    }
}

/// The message type of one side of an exchange: for gRPC, the input (`request`) or output type
/// of the method the URL path names; otherwise `message`.
pub fn schema_type(
    pool: &DescriptorPool,
    url: &str,
    ct: &str,
    request: bool,
    message: Option<&str>,
) -> Option<String> {
    if ct
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("application/grpc")
    {
        let path = url::Url::parse(url).ok()?.path().to_owned();
        let m = schema::method(pool, &path).ok()?;
        let t = if request { m.input() } else { m.output() };
        return Some(t.full_name().to_owned());
    }
    message.map(str::to_owned)
}

/// One protobuf message as JSON (typed by `schema` when given); `None` when it does not decode.
pub fn proto_json(schema: Option<(&DescriptorPool, &str)>, bytes: &[u8]) -> Option<Value> {
    let v = schema::message_json(schema, bytes);
    v.get("$error").is_none().then_some(v)
}

/// A msgpack value as JSON: non-string map keys become their JSON text, binary
/// `{"$b64": …}`, an extension `{"$ext": type, "$b64": …}`.
pub fn msgpack_json(v: rmpv::Value) -> Value {
    match v {
        rmpv::Value::Nil => Value::Null,
        rmpv::Value::Boolean(b) => json!(b),
        rmpv::Value::Integer(i) => i
            .as_i64()
            .map(Value::from)
            .or_else(|| i.as_u64().map(Value::from))
            .unwrap_or(Value::Null),
        rmpv::Value::F32(f) => json!(f),
        rmpv::Value::F64(f) => json!(f),
        rmpv::Value::String(s) => match s.into_str() {
            Some(s) => json!(s),
            None => Value::Null,
        },
        rmpv::Value::Binary(b) => json!({"$b64": STANDARD.encode(b)}),
        rmpv::Value::Array(a) => Value::Array(a.into_iter().map(msgpack_json).collect()),
        rmpv::Value::Map(m) => Value::Object(
            m.into_iter()
                .map(|(k, v)| {
                    let key = match msgpack_json(k) {
                        Value::String(s) => s,
                        other => other.to_string(),
                    };
                    (key, msgpack_json(v))
                })
                .collect(),
        ),
        rmpv::Value::Ext(t, b) => json!({"$ext": t, "$b64": STANDARD.encode(b)}),
    }
}

/// The lower-case media type of a `Content-Type` value, parameters dropped.
fn mime_of(ct: &str) -> String {
    ct.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// The first `name` header value of a raw header block (its start line skipped).
fn head_header(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
    })
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grpc::frame::{Compression, encode_frames, encode_frames_with};

    #[test]
    fn grpc_frames_render_their_messages() {
        // Field 1, length-delimited "hi".
        let msg = [0x0a, 0x02, b'h', b'i'];
        let body = encode_frames(&[msg.to_vec()]);
        let (name, text) =
            structured_view("application/grpc", &body, true, None, None).expect("a gRPC view");
        assert_eq!(name, "grpc");
        assert!(text.contains("// message 0"), "{text}");
        assert!(text.contains("\"hi\""), "{text}");
    }

    #[test]
    fn grpc_gzip_frames_render_their_messages() {
        let msg = [0x0a, 0x02, b'h', b'i'];
        let body = encode_frames_with(&[msg.to_vec()], Compression::Gzip).expect("gzip frame");
        let head = "HTTP/2 200\r\ncontent-type: application/grpc\r\nGRPC-Encoding: gzip\r\n";
        let encoding = message_encoding(head, "application/grpc");
        assert_eq!(encoding.as_deref(), Some("gzip"));
        let (name, text) =
            structured_view("application/grpc", &body, true, None, encoding.as_deref())
                .expect("a gRPC view");
        assert_eq!(name, "grpc");
        assert!(text.contains("\"hi\""), "{text}");
        assert!(structured_view("application/grpc", &body, true, None, None).is_none());
    }

    #[test]
    fn msgpack_map_renders_as_json() {
        let body = [0x81, 0xa1, b'a', 0x01];
        let (name, text) = structured_view("application/msgpack", &body, true, None, None)
            .expect("a msgpack view");
        assert_eq!(name, "msgpack");
        assert!(text.contains("\"a\": 1"), "{text}");
    }

    #[test]
    fn undecodable_or_partial_bodies_have_no_view() {
        // An array of two holding one element.
        assert!(structured_view("application/msgpack", &[0x92, 0x01], true, None, None).is_none());
        assert!(structured_view("application/msgpack", &[0x81, 0xa1], false, None, None).is_none());
        assert!(structured_view("text/html", b"<p>", true, None, None).is_none());
    }

    #[test]
    fn view_types_and_message_codings() {
        for ct in [
            "application/grpc+proto",
            "Application/GRPC-Web-Text; charset=x",
            "application/x-protobuf",
            "application/vnd.msgpack",
        ] {
            assert!(has_structured_view(ct), "{ct}");
        }
        assert!(!has_structured_view("application/json"));
        let head = "HTTP/1.1 200\r\nConnect-Content-Encoding: br\r\n";
        assert_eq!(
            message_encoding(head, "application/connect+json").as_deref(),
            Some("br")
        );
        assert_eq!(message_encoding(head, "application/json"), None);
        let pool = DescriptorPool::new();
        let ty = |url: &str, ct: &str| schema_type(&pool, url, ct, true, Some("p.M"));
        assert_eq!(
            ty("https://a.test/x", "application/x-protobuf").as_deref(),
            Some("p.M")
        );
        assert_eq!(
            ty("https://a.test/p.S/M", "application/grpc"),
            None,
            "an unknown gRPC method has no type"
        );
    }
}
